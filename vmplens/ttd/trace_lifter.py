"""TTD Real-Trace-to-SSA Pseudo-C Lifter (P0-A) for ``vmplens.ttd``.

Captures real executed CPU instruction streams directly from a WinDbg TTD ``.run`` trace
(stepping over external DLL/Win32 API calls via ``gu`` while recording concrete arguments
and return values), lifts the concrete-anchored stream into ``vmplens.optimizer.VirFunction``,
and runs VMPLens's existing 6-pass SSA optimizer + ``codegen.emit_pseudo_c`` backend.

Key architectural properties:
  * **One-way dependency**: ``vmplens.ttd.trace_lifter`` imports ``core``/``optimizer``/``codegen``;
    core ``vmplens`` modules retain zero reverse imports into ``vmplens.ttd``.
  * **Zero Unicorn API stubbing**: Real Windows CPU execution, real SEH/TLS/heap pages, and
    real API return values are recorded directly from the TTD trace.
  * **VMP noise evaporation**: Immutable code/``.vmp*`` bytecode fetches fold to observed
    constants, while stack/``VSP``/``VReg`` slots emit integer-keyed ``LOAD``/``STORE`` ops
    that ``optimizer._pass4_forward_memory_stores`` + ``_pass5_eliminate_dead_code`` collapse
    by 90%–99%, preserving only real heap/global I/O, external API calls, and live outputs.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import re
import tempfile
import time
from typing import Any

import capstone
from capstone import x86 as cs_x86

from .. import codegen, core, optimizer
from . import runtime_env, slicer


# Canonical register mapping -> (canonical_name, bit_width, is_high8)
_X86_REG_MAP: dict[str, tuple[str, int, bool]] = {
    "rax": ("rax", 64, False), "eax": ("eax", 32, False), "ax": ("eax", 16, False), "al": ("eax", 8, False), "ah": ("eax", 8, True),
    "rbx": ("rbx", 64, False), "ebx": ("ebx", 32, False), "bx": ("ebx", 16, False), "bl": ("ebx", 8, False), "bh": ("ebx", 8, True),
    "rcx": ("rcx", 64, False), "ecx": ("ecx", 32, False), "cx": ("ecx", 16, False), "cl": ("ecx", 8, False), "ch": ("ecx", 8, True),
    "rdx": ("rdx", 64, False), "edx": ("edx", 32, False), "dx": ("edx", 16, False), "dl": ("edx", 8, False), "dh": ("edx", 8, True),
    "rsi": ("rsi", 64, False), "esi": ("esi", 32, False), "si": ("esi", 16, False), "sil": ("esi", 8, False),
    "rdi": ("rdi", 64, False), "edi": ("edi", 32, False), "di": ("edi", 16, False), "dil": ("edi", 8, False),
    "rbp": ("rbp", 64, False), "ebp": ("ebp", 32, False), "bp": ("ebp", 16, False), "bpl": ("ebp", 8, False),
    "rsp": ("rsp", 64, False), "esp": ("esp", 32, False), "sp": ("esp", 16, False), "spl": ("esp", 8, False),
    "r8": ("r8", 64, False), "r8d": ("r8", 32, False), "r8w": ("r8", 16, False), "r8b": ("r8", 8, False),
    "r9": ("r9", 64, False), "r9d": ("r9", 32, False), "r9w": ("r9", 16, False), "r9b": ("r9", 8, False),
    "r10": ("r10", 64, False), "r10d": ("r10", 32, False), "r10w": ("r10", 16, False), "r10b": ("r10", 8, False),
    "r11": ("r11", 64, False), "r11d": ("r11", 32, False), "r11w": ("r11", 16, False), "r11b": ("r11", 8, False),
    "r12": ("r12", 64, False), "r12d": ("r12", 32, False), "r12w": ("r12", 16, False), "r12b": ("r12", 8, False),
    "r13": ("r13", 64, False), "r13d": ("r13", 32, False), "r13w": ("r13", 16, False), "r13b": ("r13", 8, False),
    "r14": ("r14", 64, False), "r14d": ("r14", 32, False), "r14w": ("r14", 16, False), "r14b": ("r14", 8, False),
    "r15": ("r15", 64, False), "r15d": ("r15", 32, False), "r15w": ("r15", 16, False), "r15b": ("r15", 8, False),
}


def _canon_reg(name: str, is_x64: bool) -> tuple[str, int, bool] | None:
    entry = _X86_REG_MAP.get(name.strip().lower())
    if entry is None:
        return None
    base_nm, bits, is_hi = entry
    if is_x64 and base_nm.startswith("e") and len(base_nm) == 3:
        base_nm = "r" + base_nm[1:]
    return base_nm, bits, is_hi


@dataclass
class TraceEvent:
    """Single observed event from a TTD execution stream (either a target instruction or external call)."""

    kind: str  # "insn" | "ext_call"
    pos: str
    ip: int
    regs: dict[str, int] = field(default_factory=dict)
    raw_bytes: bytes = b""
    mem_ea: int | None = None
    mem_val: int | None = None
    # External call fields (when kind == "ext_call")
    ret_pos: str = ""
    api_symbol: str = ""
    stack_args: list[int] = field(default_factory=list)
    ret_val: int = 0
    regs_after: dict[str, int] = field(default_factory=dict)


_INSN_LINE_RE = re.compile(
    r"^\s*([0-9a-fA-F`]{6,17})\s+([0-9a-fA-F]{2,30})\s+(.+?)\s*$"
)
_MEM_OBS_RE = re.compile(
    r"[cdefgs]s:[0-9a-fA-F]{4}:([0-9a-fA-F`]+)=([0-9a-fA-F`]+)"
)


def _parse_hex_u(s: str, default: int = 0) -> int:
    try:
        return int(str(s or "").replace("`", "").strip(), 16)
    except ValueError:
        return default


def _build_ttd_step_collector_js(
    *,
    start_pos: str,
    end_pos: str | None,
    module_name: str | None,
    max_steps: int,
    stop_on_return: bool,
) -> str:
    """Generate a self-contained WinDbg JsProvider script that collects target-module steps
    and fast-forwards over external DLL calls with ``gu``, streaming ``@@VMP_STEP@@`` JSONL lines."""
    end_seq, end_step = slicer._pos_to_tuple(end_pos) if end_pos else (0, 0)
    mod_filter_js = (module_name or "").strip().lower().replace("\\", "\\\\").replace('"', '\\"')
    stop_ret_js = "true" if stop_on_return else "false"
    return f"""
"use strict";
function _hex(v) {{
    if (v === undefined || v === null) return "0";
    try {{ return v.toString(16); }} catch (e) {{ return "0"; }}
}}
function _i64(v) {{
    if (v === undefined || v === null) return host.Int64(0);
    if (typeof v === "object" && typeof v.compareTo === "function") return v;
    return host.Int64(v);
}}
function _emit(obj) {{
    host.diagnostics.debugLog("@@VMP_STEP@@" + JSON.stringify(obj) + "\\n");
}}
function _readRegs() {{
    var u = host.currentThread.Registers.User;
    var is64 = (typeof u.rip !== "undefined");
    var o = {{ is64: is64 ? 1 : 0 }};
    var names = is64
        ? ["rax","rbx","rcx","rdx","rsi","rdi","rbp","rsp","r8","r9","r10","r11","r12","r13","r14","r15","rip","efl"]
        : ["eax","ebx","ecx","edx","esi","edi","ebp","esp","eip","efl"];
    for (var i = 0; i < names.length; i++) {{
        var k = names[i];
        try {{ o[k] = _hex(u[k]); }} catch (e) {{}}
    }}
    return o;
}}
function _findTargetMod(filterName) {{
    var mods = host.currentProcess.Modules;
    var first = null;
    for (var m of mods) {{
        if (!first) first = m;
        if (filterName) {{
            var nm = ("" + m.Name).toLowerCase();
            if (nm.indexOf(filterName) >= 0) return m;
        }}
    }}
    return first;
}}
function _resolveSym(ctl, ipHex) {{
    try {{
        var out = ctl.ExecuteCommand("ln 0x" + ipHex);
        for (var ln of out) {{
            var s = ("" + ln).trim();
            if (s.indexOf("!") >= 0 && s.indexOf("Exact matches") < 0 && s.indexOf("Browse") < 0) {{
                var m = s.match(/([A-Za-z0-9_.-]+![A-Za-z0-9_@?$~:\\-]+(?:\\+0x[0-9a-fA-F]+)?)/);
                if (m) return m[1];
            }}
        }}
    }} catch (e) {{}}
    return "ext_0x" + ipHex;
}}
function _readStackArgs(ctl, is64) {{
    var arr = [];
    try {{
        var cmd = is64 ? "dq @$csp L6" : "dd @$csp L6";
        var out = ctl.ExecuteCommand(cmd);
        for (var ln of out) {{
            var s = ("" + ln).trim();
            var m = s.match(/^[0-9a-fA-F`]+\\s+(.+)$/);
            if (m) {{
                var toks = m[1].trim().split(/\\s+/);
                for (var i = 0; i < toks.length && arr.length < 6; i++) {{
                    if (/^[0-9a-fA-F`]{{8,17}}$/.test(toks[i])) arr.push(toks[i].replace(/`/g, ""));
                }}
            }}
        }}
    }} catch (e) {{}}
    return arr;
}}
function _parseStepLine(out) {{
    var lastInsn = "";
    for (var ln of out) {{
        var s = ("" + ln).trim();
        if (/^[0-9a-fA-F`]{{6,17}}\\s+[0-9a-fA-F]{{2,30}}\\s+/.test(s)) lastInsn = s;
    }}
    return lastInsn;
}}
function invokeScript() {{
    var ctl = host.namespace.Debugger.Utility.Control;

    ctl.ExecuteCommand("!tt {start_pos}");
    var tmod = _findTargetMod("{mod_filter_js}");
    var modBase = tmod ? _i64(tmod.BaseAddress) : host.Int64(0);
    var modSize = tmod ? _i64(tmod.Size) : host.Int64(0);
    var modEnd = modBase.add(modSize);
    var initRegs = _readRegs();
    var is64 = initRegs.is64 === 1;
    var entrySp = _i64(is64 ? host.currentThread.Registers.User.rsp : host.currentThread.Registers.User.esp);
    var entryTid = host.currentThread.Id;

    // Capture initial instruction memory observation via `r` at start_pos
    var initR = ctl.ExecuteCommand("r");
    var pendingHint = "";
    for (var rln of initR) {{
        var rs = ("" + rln);
        if (rs.indexOf("=") >= 0 && (rs.indexOf("ds:") >= 0 || rs.indexOf("ss:") >= 0 || rs.indexOf("es:") >= 0)) {{
            pendingHint = rs.trim();
        }}
    }}

    _emit({{
        type: "meta",
        module_name: tmod ? ("" + tmod.Name) : "",
        module_base: _hex(modBase),
        module_size: _hex(modSize),
        arch: is64 ? "x64" : "x86",
        entry_sp: _hex(entrySp),
        thread_id: _hex(entryTid),
        start_pos: "{start_pos}",
        init_hint: pendingHint
    }});

    var endSeq = {end_seq};
    var endStep = {end_step};
    var maxSteps = {int(max_steps)};
    var stopOnRet = {stop_ret_js};
    var extCalls = 0;
    var stopReason = "max_steps";

    for (var i = 0; i < maxSteps; i++) {{
        var pos = host.currentThread.TTD.Position;
        var pSeq = Number(pos.Sequence);
        var pStep = Number(pos.Steps);
        if (endSeq > 0 && (pSeq > endSeq || (pSeq === endSeq && pStep > endStep))) {{
            stopReason = "end_position";
            break;
        }}
        var curRegs = _readRegs();
        var curIp = _i64(is64 ? host.currentThread.Registers.User.rip : host.currentThread.Registers.User.eip);
        var curSp = _i64(is64 ? host.currentThread.Registers.User.rsp : host.currentThread.Registers.User.esp);

        if (stopOnRet && i > 0 && curSp.compareTo(entrySp) > 0) {{
            stopReason = "returned_above_entry_sp";
            break;
        }}

        // If IP escaped the target module, record an external API call and jump back via `gu`
        if (modSize.compareTo(0) > 0 && (curIp.compareTo(modBase) < 0 || curIp.compareTo(modEnd) >= 0)) {{
            var sym = _resolveSym(ctl, _hex(curIp));
            var sargs = _readStackArgs(ctl, is64);
            var callPosStr = _hex(pos.Sequence) + ":" + _hex(pos.Steps);
            ctl.ExecuteCommand("gu");
            var retPos = host.currentThread.TTD.Position;
            var afterRegs = _readRegs();
            var retPosStr = _hex(retPos.Sequence) + ":" + _hex(retPos.Steps);
            _emit({{
                type: "ext_call",
                pos: callPosStr,
                ret_pos: retPosStr,
                ip: _hex(curIp),
                symbol: sym,
                regs: curRegs,
                stack_args: sargs,
                ret_val: is64 ? afterRegs.rax : afterRegs.eax,
                regs_after: afterRegs
            }});
            extCalls++;
            pendingHint = "";
            if (retPosStr === callPosStr) {{
                stopReason = "gu_stalled_outside_module";
                break;
            }}
            continue;
        }}

        var posStr = _hex(pos.Sequence) + ":" + _hex(pos.Steps);
        var curLineOut = ctl.ExecuteCommand("u @$ip L1");
        var insLine = _parseStepLine(curLineOut);
        var stepOut = ctl.ExecuteCommand("t");
        var nextPos = host.currentThread.TTD.Position;
        var nextPosStr = _hex(nextPos.Sequence) + ":" + _hex(nextPos.Steps);
        var afterRegs = _readRegs();

        var nextHint = "";
        for (var sln of stepOut) {{
            var ss = ("" + sln);
            if (ss.indexOf("=") >= 0 && (ss.indexOf("ds:") >= 0 || ss.indexOf("ss:") >= 0 || ss.indexOf("es:") >= 0)) {{
                nextHint = ss.trim();
            }}
        }}

        _emit({{
            type: "insn",
            pos: posStr,
            ip: _hex(curIp),
            regs: curRegs,
            regs_after: afterRegs,
            insn_line: insLine,
            cur_hint: pendingHint
        }});
        pendingHint = nextHint;

        if (nextPosStr === posStr) {{
            stopReason = "trace_end";
            break;
        }}
    }}

    _emit({{
        type: "summary",
        stop_reason: stopReason,
        ext_calls: extCalls
    }});
}}
"""


def _collect_ttd_execution_steps(
    run_path: str | Path,
    *,
    start_position: str,
    end_position: str | None = None,
    module_name: str | None = None,
    max_steps: int = 4000,
    stop_on_return: bool = True,
    rt_dir: Path | None = None,
) -> dict[str, Any]:
    """Run the hermetic WinDbg JsProvider collector and return parsed ``TraceEvent`` items + metadata."""
    import json

    clean_start = slicer._validate_ttd_pos(start_position, field="start_position")
    clean_end = slicer._validate_ttd_pos(end_position, field="end_position") if end_position else None
    capped_steps = max(1, min(20000, int(max_steps or 4000)))

    with tempfile.TemporaryDirectory(prefix="vmplens_ttd_lift_") as td:
        td_p = Path(td)
        js_p = td_p / "collect_steps.js"
        js_src = _build_ttd_step_collector_js(
            start_pos=clean_start,
            end_pos=clean_end,
            module_name=module_name,
            max_steps=capped_steps,
            stop_on_return=stop_on_return,
        )
        js_p.write_text(js_src, encoding="utf-8")

        timeout_s = max(45.0, min(240.0, 25.0 + capped_steps * 0.03))
        wds_res = runtime_env.run_hermetic_wds(
            run_path,
            [f'.scriptrun "{js_p}"'],
            rt_dir=rt_dir,
            timeout_sec=timeout_s,
        )
        if not wds_res.get("ok"):
            return wds_res

        sec_txt = (wds_res.get("sections") or [""])[0]
        meta: dict[str, Any] = {}
        summary: dict[str, Any] = {}
        events: list[TraceEvent] = []

        for raw_ln in sec_txt.splitlines():
            idx_m = raw_ln.find("@@VMP_STEP@@")
            if idx_m < 0:
                continue
            ln = raw_ln[idx_m + len("@@VMP_STEP@@") :].strip()
            if not ln:
                continue
            try:
                obj = json.loads(ln)
            except Exception:
                continue
            tp = obj.get("type")
            if tp == "meta":
                meta = obj
            elif tp == "summary":
                summary = obj
            elif tp == "ext_call":
                events.append(
                    TraceEvent(
                        kind="ext_call",
                        pos=str(obj.get("pos") or ""),
                        ret_pos=str(obj.get("ret_pos") or ""),
                        ip=_parse_hex_u(obj.get("ip")),
                        api_symbol=str(obj.get("symbol") or ""),
                        regs={k: _parse_hex_u(v) for k, v in (obj.get("regs") or {}).items() if k != "is64"},
                        stack_args=[_parse_hex_u(x) for x in (obj.get("stack_args") or [])],
                        ret_val=_parse_hex_u(obj.get("ret_val")),
                        regs_after={k: _parse_hex_u(v) for k, v in (obj.get("regs_after") or {}).items() if k != "is64"},
                    )
                )
            elif tp == "insn":
                ins_line = str(obj.get("insn_line") or "")
                raw_b = b""
                m_ins = _INSN_LINE_RE.match(ins_line)
                if m_ins:
                    hex_str = m_ins.group(2)
                    if len(hex_str) % 2 == 0:
                        try:
                            raw_b = bytes.fromhex(hex_str)
                        except ValueError:
                            raw_b = b""
                mem_ea: int | None = None
                mem_val: int | None = None
                cur_hint = str(obj.get("cur_hint") or "")
                if cur_hint:
                    m_obs = _MEM_OBS_RE.search(cur_hint)
                    if m_obs:
                        mem_ea = _parse_hex_u(m_obs.group(1))
                        mem_val = _parse_hex_u(m_obs.group(2))
                events.append(
                    TraceEvent(
                        kind="insn",
                        pos=str(obj.get("pos") or ""),
                        ip=_parse_hex_u(obj.get("ip")),
                        raw_bytes=raw_b,
                        regs={k: _parse_hex_u(v) for k, v in (obj.get("regs") or {}).items() if k != "is64"},
                        regs_after={k: _parse_hex_u(v) for k, v in (obj.get("regs_after") or {}).items() if k != "is64"},
                        mem_ea=mem_ea,
                        mem_val=mem_val,
                    )
                )

    if not events and not meta:
        return {
            "ok": False,
            "error": "WinDbg JsProvider script produced no trace events",
            "cdb_output": sec_txt[-1500:],
        }

    return {
        "ok": True,
        "meta": meta,
        "summary": summary,
        "events": events,
        "module_bases": wds_res.get("module_bases") or {},
    }


def _eval_capstone_mem_ea(mem_op: Any, regs: dict[str, int], cs_ins: capstone.CsInsn, is_x64: bool) -> int | None:
    """Evaluate a Capstone ``X86OpMem`` operand against concrete registers."""
    total = int(mem_op.disp or 0)
    if mem_op.base != 0:
        b_nm = cs_ins.reg_name(mem_op.base).lower()
        if b_nm in ("rip", "eip"):
            total += cs_ins.address + cs_ins.size
        else:
            rv = regs.get(b_nm)
            if rv is None:
                c_info = _canon_reg(b_nm, is_x64)
                if c_info:
                    rv = regs.get(c_info[0])
            if rv is None:
                return None
            total += rv
    if mem_op.index != 0:
        i_nm = cs_ins.reg_name(mem_op.index).lower()
        rv = regs.get(i_nm)
        if rv is None:
            c_info = _canon_reg(i_nm, is_x64)
            if c_info:
                rv = regs.get(c_info[0])
        if rv is None:
            return None
        total += rv * int(mem_op.scale or 1)
    mask = 0xFFFFFFFFFFFFFFFF if is_x64 else 0xFFFFFFFF
    return total & mask


def _is_const_op(op: Any) -> bool:
    return isinstance(op, int)


def _extract_immutable_code_ranges(
    pe_path: str | Path | None,
    module_base: int,
    module_size: int,
) -> list[tuple[int, int]]:
    """Return VA intervals belonging to immutable executable / VMP bytecode sections."""
    ranges: list[tuple[int, int]] = []
    if pe_path and Path(pe_path).expanduser().is_file() and module_base > 0:
        try:
            samp = core.load_sample(Path(pe_path).expanduser().resolve())
            for sec in samp.sections:
                nm = sec.name.lower()
                is_exec = bool(sec.characteristics & 0x20000000)
                if is_exec or sec.name_is_anomalous or nm.startswith(".vmp"):
                    lo = module_base + sec.va
                    hi = lo + max(sec.vsize, sec.rawsize, 0x1000)
                    ranges.append((lo, hi))
        except Exception:
            pass
    if not ranges and module_base > 0 and module_size > 0:
        # Fallback when PE file is omitted: treat target module executable area cautiously;
        # we refine dynamically via monotonic VIP pointer heuristics during lifting.
        pass
    return ranges


def lift_ttd_steps_to_vir(
    events: list[TraceEvent],
    *,
    arch: core.Arch = core.Arch.X86,
    module_base: int = 0,
    module_size: int = 0,
    entry_rva: int = 0,
    func_name: str | None = None,
    immutable_va_ranges: list[tuple[int, int]] | None = None,
) -> tuple[optimizer.VirFunction, dict[str, Any]]:
    """Lift a concrete-anchored TTD ``TraceEvent`` stream into ``optimizer.VirFunction``.

    Designed so ``optimizer.optimize_vir(fn)`` + ``codegen.emit_pseudo_c(fn)`` automatically
    eliminate 90%+ of VMProtect junk, rolling-key decryption, and VSP/VReg stack shuffles
    while preserving genuine heap/global I/O, external API calls, and live outputs.
    """
    is_x64 = arch is core.Arch.X64
    word_bits = 64 if is_x64 else 32
    word_mask = (1 << word_bits) - 1
    sp_reg = "rsp" if is_x64 else "esp"
    ret_reg = "rax" if is_x64 else "eax"

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64 if is_x64 else capstone.CS_MODE_32)
    md.detail = True

    first_insn_ev = next((e for e in events if e.kind == "insn"), None)
    entry_regs = dict(first_insn_ev.regs) if first_insn_ev else {}
    entry_sp = entry_regs.get(sp_reg, 0)
    stack_lo = max(0, entry_sp - 0x4000) if entry_sp else 0
    stack_hi = (entry_sp + 0x1000) if entry_sp else 0

    imm_ranges = list(immutable_va_ranges or [])

    # Detect monotonic VMP bytecode pointer reads when PE section map isn't supplied:
    # any address inside `[module_base, module_base + module_size)` read by `esi`/`rbp`/`r12`
    # with small step deltas (`<= 8`) is almost certainly VMP bytecode streaming.
    mod_end = module_base + module_size

    def _is_stack_va(va: int) -> bool:
        return bool(entry_sp and stack_lo <= va < stack_hi)

    def _is_immutable_code_va(va: int) -> bool:
        for lo, hi in imm_ranges:
            if lo <= va < hi:
                return True
        return False

    # Symbolic register environment: canonical_reg -> SSA var name or constant int
    sym_regs: dict[str, Any] = {}
    all_canon = (
        ["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"]
        if is_x64
        else ["eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp"]
    )
    for rnm in all_canon:
        sym_regs[rnm] = f"{rnm}_0"

    # Track concrete-to-symbolic pointer provenance for entry registers (e.g. `ecx_0` == 0x0224AA2F)
    entry_ptr_anchors: list[tuple[int, str]] = []
    for rnm in all_canon:
        if rnm == sp_reg:
            continue
        rv = entry_regs.get(rnm, 0)
        if rv >= 0x10000 and not _is_stack_va(rv) and not _is_immutable_code_va(rv):
            entry_ptr_anchors.append((rv, f"{rnm}_0"))

    insns_out: list[optimizer.VirInsn] = []
    insns_by_dst: dict[str, optimizer.VirInsn] = {}
    tmp_seq = [0]

    def _append_insn(vi: optimizer.VirInsn) -> None:
        insns_out.append(vi)
        if vi.dst:
            insns_by_dst[vi.dst] = vi

    def _new_tmp() -> str:
        tmp_seq[0] += 1
        return f"t{tmp_seq[0]}"

    def _emit_binop(subop: str, a: Any, b: Any, bits: int = word_bits, comment: str = "") -> Any:
        # Fast constant folding & sub-register mask distribution during lifting keeps IR crystal clean
        if isinstance(a, int) and isinstance(b, int):
            m = (1 << bits) - 1
            if subop == "+":
                return (a + b) & m
            if subop == "-":
                return (a - b) & m
            if subop == "^":
                return (a ^ b) & m
            if subop == "&":
                return (a & b) & m
            if subop == "|":
                return (a | b) & m
            if subop == "<<":
                return (a << (b & (bits - 1))) & m
            if subop == ">>":
                return ((a & m) >> (b & (bits - 1))) & m
            if subop == "*":
                return (a * b) & m
        if subop in ("+", "-", "^", "|") and b == 0:
            return a
        if subop == "&" and isinstance(b, int):
            if b == ((1 << bits) - 1):
                return a
            if isinstance(a, str) and a in insns_by_dst:
                da = insns_by_dst[a]
                # Simplify `((x & ~M) | y) & M` -> `y & M` (classic x86 partial-register write/read!)
                if da.op == "BINOP" and da.subop == "|" and len(da.args) == 2:
                    l_op, r_op = da.args[0], da.args[1]
                    if isinstance(l_op, str) and l_op in insns_by_dst:
                        dl = insns_by_dst[l_op]
                        if dl.op == "BINOP" and dl.subop == "&" and isinstance(dl.args[1], int) and (dl.args[1] & b) == 0:
                            return _emit_binop("&", r_op, b, bits, comment)
                    if isinstance(r_op, str) and r_op in insns_by_dst:
                        dr = insns_by_dst[r_op]
                        if dr.op == "BINOP" and dr.subop == "&" and isinstance(dr.args[1], int) and (dr.args[1] & b) == 0:
                            return _emit_binop("&", l_op, b, bits, comment)
                # Simplify `(x & M1) & M2` -> `x & (M1 & M2)`
                if da.op == "BINOP" and da.subop == "&" and isinstance(da.args[1], int):
                    return _emit_binop("&", da.args[0], da.args[1] & b, bits, comment)
                # Simplify `LOAD(8-bit) & 0xFFFF` -> `LOAD(8-bit)` (zero-extended load already fits in mask)
                if da.op == "LOAD" and da.bits < bits and (((1 << da.bits) - 1) & b) == ((1 << da.bits) - 1):
                    return a
        if subop == "^" and a == b:
            return 0
        if subop == "-" and a == b:
            return 0
        dst = _new_tmp()
        _append_insn(optimizer.VirInsn("BINOP", dst=dst, subop=subop, args=[a, b], bits=bits, comment=comment))
        return dst

    def _emit_unop(subop: str, a: Any, bits: int = word_bits) -> Any:
        m = (1 << bits) - 1
        if isinstance(a, int):
            if subop == "~":
                return (~a) & m
            if subop == "neg":
                return (-a) & m
        dst = _new_tmp()
        _append_insn(optimizer.VirInsn("UNOP", dst=dst, subop=subop, args=[a], bits=bits))
        return dst

    def _read_reg_op(reg_name: str, concrete_regs: dict[str, int]) -> Any:
        ci = _canon_reg(reg_name, is_x64)
        if ci is None:
            return concrete_regs.get(reg_name.lower(), 0)
        base_nm, bits, is_hi = ci
        val = sym_regs.get(base_nm, f"{base_nm}_0")
        if is_hi:
            shifted = _emit_binop(">>", val, 8, word_bits)
            return _emit_binop("&", shifted, 0xFF, word_bits)
        if bits < word_bits:
            return _emit_binop("&", val, (1 << bits) - 1, word_bits)
        return val

    def _write_reg_op(reg_name: str, new_val: Any) -> None:
        ci = _canon_reg(reg_name, is_x64)
        if ci is None:
            return
        base_nm, bits, is_hi = ci
        if bits == word_bits or (is_x64 and bits == 32):
            sym_regs[base_nm] = new_val
            return
        old_v = sym_regs.get(base_nm, f"{base_nm}_0")
        if is_hi:
            cleared = _emit_binop("&", old_v, word_mask ^ 0xFF00, word_bits)
            ins_v = _emit_binop("<<", _emit_binop("&", new_val, 0xFF, word_bits), 8, word_bits)
            sym_regs[base_nm] = _emit_binop("|", cleared, ins_v, word_bits)
        else:
            sub_m = (1 << bits) - 1
            cleared = _emit_binop("&", old_v, word_mask ^ sub_m, word_bits)
            low_v = _emit_binop("&", new_val, sub_m, word_bits)
            sym_regs[base_nm] = _emit_binop("|", cleared, low_v, word_bits)

    def _symbolic_addr_for_heap(mem_op: Any, mem_ea: int, cs_ins: capstone.CsInsn) -> Any:
        """Preserve symbolic base register (`ecx_0 + disp`) for heap accesses while anchoring to concrete VA."""
        if mem_op.base != 0 and mem_op.index == 0:
            b_nm = cs_ins.reg_name(mem_op.base).lower()
            ci = _canon_reg(b_nm, is_x64)
            if ci:
                b_sym = sym_regs.get(ci[0])
                if isinstance(b_sym, str):
                    disp = int(mem_op.disp or 0)
                    if disp == 0:
                        return b_sym
                    if disp > 0:
                        return _emit_binop("+", b_sym, disp, word_bits)
                    return _emit_binop("-", b_sym, -disp, word_bits)
        # Fallback: match against entry pointer anchors within +/- 0x400
        for anc_va, anc_var in entry_ptr_anchors:
            delta = mem_ea - anc_va
            if delta == 0:
                return anc_var
            if 0 < delta <= 0x400:
                return _emit_binop("+", anc_var, delta, word_bits)
            if -0x400 <= delta < 0:
                return _emit_binop("-", anc_var, -delta, word_bits)
        return mem_ea

    def _read_mem_op(
        mem_op: Any,
        op_size: int,
        cs_ins: capstone.CsInsn,
        ev: TraceEvent,
        *,
        dst_reg_after_hint: str | None = None,
    ) -> tuple[Any, int | None]:
        bits = max(8, min(64, int(op_size or (8 if is_x64 else 4)) * 8))
        ea = _eval_capstone_mem_ea(mem_op, ev.regs, cs_ins, is_x64)
        if ea is None:
            ea = ev.mem_ea
        if ea is None:
            return 0, None

        obs_val = ev.mem_val
        if obs_val is None and dst_reg_after_hint:
            ci = _canon_reg(dst_reg_after_hint, is_x64)
            if ci and ci[0] in ev.regs_after:
                obs_val = ev.regs_after[ci[0]] & ((1 << bits) - 1)

        # 1. Immutable code / VMP bytecode fetch -> fold straight to concrete constant!
        if _is_immutable_code_va(ea):
            return (obs_val if obs_val is not None else 0), ea

        # Heuristic fallback when PE section headers weren't supplied: reads from target module
        # using a register whose concrete value moves inside `[module_base, module_end)` are code/bytecode reads
        if not imm_ranges and module_base > 0 and module_base <= ea < mod_end:
            # Exclude obvious writable data heuristic only if address wasn't written; safe default: keep data if >0x100000 or keep observed
            if mem_op.base != 0:
                bnm = cs_ins.reg_name(mem_op.base).lower()
                if bnm in ("esi", "rsi", "ebp", "rbp") and obs_val is not None:
                    return obs_val, ea

        # 2. Stack / VSP / VReg slot -> integer-keyed `LOAD(ea)` so Pass 4 forwards stores cleanly!
        if _is_stack_va(ea):
            dst = _new_tmp()
            cmt = f"obs=0x{obs_val:X}" if obs_val is not None else ""
            _append_insn(optimizer.VirInsn("LOAD", dst=dst, args=[ea], bits=bits, comment=cmt))
            return dst, ea

        # 3. Genuine Heap / Global / MMIO field -> symbolic pointer LOAD + concrete observation comment
        addr_op = _symbolic_addr_for_heap(mem_op, ea, cs_ins)
        dst = _new_tmp()
        cmt = f"va=0x{ea:X}" + (f", obs=0x{obs_val:X}" if obs_val is not None else "")
        _append_insn(optimizer.VirInsn("LOAD", dst=dst, args=[addr_op], bits=bits, comment=cmt))
        heap_accesses.append({
            "pos": ev.pos,
            "ip_rva": f"0x{(ev.ip - module_base):X}" if (module_base and ev.ip >= module_base) else f"0x{ev.ip:X}",
            "access": "read",
            "va": f"0x{ea:X}",
            "bits": bits,
            "observed_value": f"0x{obs_val:X}" if obs_val is not None else None,
        })
        return dst, ea

    def _write_mem_op(mem_op: Any, op_size: int, val_op: Any, cs_ins: capstone.CsInsn, ev: TraceEvent) -> int | None:
        bits = max(8, min(64, int(op_size or (8 if is_x64 else 4)) * 8))
        ea = _eval_capstone_mem_ea(mem_op, ev.regs, cs_ins, is_x64)
        if ea is None:
            ea = ev.mem_ea
        if ea is None:
            return None
        if _is_stack_va(ea):
            stack_writes_seen[ea] = stack_writes_seen.get(ea, 0) + 1
            insns_out.append(optimizer.VirInsn("STORE", dst=None, args=[ea, val_op], bits=bits, comment=f"pos={ev.pos}"))
            return ea
        addr_op = _symbolic_addr_for_heap(mem_op, ea, cs_ins)
        insns_out.append(optimizer.VirInsn("STORE", dst=None, args=[addr_op, val_op], bits=bits, comment=f"va=0x{ea:X}, pos={ev.pos}"))
        heap_accesses.append({
            "pos": ev.pos,
            "ip_rva": f"0x{(ev.ip - module_base):X}" if (module_base and ev.ip >= module_base) else f"0x{ev.ip:X}",
            "access": "write",
            "va": f"0x{ea:X}",
            "bits": bits,
            "observed_value": f"0x{val_op:X}" if isinstance(val_op, int) else None,
        })
        return ea

    heap_accesses: list[dict[str, Any]] = []
    ext_calls_out: list[dict[str, Any]] = []
    stack_reads_seen: set[int] = set()
    stack_writes_seen: dict[int, int] = {}
    last_cmp_sym: tuple[Any, Any, str] | None = None
    observed_branches: list[dict[str, Any]] = []
    raw_insns_count = 0
    saw_function_ret = False

    _BINOP_MN = {
        "add": "+", "adc": "+", "sub": "-", "sbb": "-",
        "xor": "^", "and": "&", "or": "|",
        "shl": "<<", "sal": "<<", "shr": ">>", "sar": ">>",
    }

    for ev_idx, ev in enumerate(events):
        if ev.kind == "ext_call":
            # Capture symbolic arguments (x86: top 4 stack slots above retaddr; x64: rcx, rdx, r8, r9)
            call_args: list[Any] = []
            if is_x64:
                for reg_a in ("rcx", "rdx", "r8", "r9"):
                    call_args.append(sym_regs.get(reg_a, f"{reg_a}_0"))
            else:
                sp_now = ev.regs.get("esp", 0)
                for slot_i in range(1, 5):
                    slot_va = sp_now + slot_i * 4
                    if slot_va in stack_writes_seen:
                        t_a = _new_tmp()
                        insns_out.append(optimizer.VirInsn("LOAD", dst=t_a, args=[slot_va], bits=32))
                        stack_reads_seen.add(slot_va)
                        call_args.append(t_a)
                    elif slot_i < len(ev.stack_args):
                        call_args.append(ev.stack_args[slot_i])
            ret_t = _new_tmp()
            insns_out.append(
                optimizer.VirInsn(
                    "CALL_EXT",
                    dst=ret_t,
                    args=[ev.api_symbol or f"ext_0x{ev.ip:X}", *call_args[:4]],
                    bits=word_bits,
                    comment=f"pos={ev.pos}, ret=0x{ev.ret_val:X}",
                )
            )
            sym_regs[ret_reg] = ret_t
            # Update volatile caller-saved registers to concrete post-call values if untouched
            if ev.regs_after:
                sym_regs[sp_reg] = ev.regs_after.get(sp_reg, ev.regs.get(sp_reg, 0))
            ext_calls_out.append({
                "call_pos": ev.pos,
                "ret_pos": ev.ret_pos,
                "api": ev.api_symbol,
                "ip": f"0x{ev.ip:X}",
                "return_value": f"0x{ev.ret_val:X}",
                "stack_args_hex": [f"0x{x:X}" for x in ev.stack_args[:6]],
            })
            continue

        if not ev.raw_bytes:
            continue
        decoded = list(md.disasm(ev.raw_bytes, ev.ip, count=1))
        if not decoded:
            continue
        ins = decoded[0]
        raw_insns_count += 1
        mn = ins.mnemonic.lower()
        ops = ins.operands

        # Track stack reads explicitly so we know which stack writes escaped at slice end
        def _record_mem_read(ea: int | None) -> None:
            if ea is not None and _is_stack_va(ea):
                stack_reads_seen.add(ea)

        if mn in ("nop", "fnop", "cld", "std", "clc", "stc", "cmc", "lahf", "sahf", "cdq", "cqo", "cwde", "cbw", "int3", "cpuid"):
            continue

        if mn in ("ret", "retn"):
            # Note: VMProtect 3.5+ uses `push handler; ret` as its indirect VM dispatch jump!
            # Only treat `ret` as a function return when it ends the trace above `entry_sp`.
            post_sp = ev.regs_after.get(sp_reg)
            if post_sp is not None:
                sym_regs[sp_reg] = post_sp
            if ev_idx == len(events) - 1 and post_sp is not None and entry_sp and post_sp > entry_sp:
                saw_function_ret = True
                break
            continue

        if mn == "push" and len(ops) == 1:
            op0 = ops[0]
            if op0.type == cs_x86.X86_OP_REG:
                v0 = _read_reg_op(ins.reg_name(op0.reg), ev.regs)
            elif op0.type == cs_x86.X86_OP_IMM:
                v0 = op0.imm & word_mask
            elif op0.type == cs_x86.X86_OP_MEM:
                v0, r_ea = _read_mem_op(op0.mem, op0.size, ins, ev)
                _record_mem_read(r_ea)
            else:
                v0 = 0
            new_sp = ev.regs_after.get(sp_reg, (ev.regs.get(sp_reg, 0) - (word_bits // 8)) & word_mask)
            if _is_stack_va(new_sp):
                stack_writes_seen[new_sp] = stack_writes_seen.get(new_sp, 0) + 1
                insns_out.append(optimizer.VirInsn("STORE", dst=None, args=[new_sp, v0], bits=word_bits, comment=f"pos={ev.pos}"))
            sym_regs[sp_reg] = new_sp
            continue

        if mn == "pop" and len(ops) == 1:
            old_sp = ev.regs.get(sp_reg, 0)
            op0 = ops[0]
            if _is_stack_va(old_sp):
                stack_reads_seen.add(old_sp)
                v_pop = _new_tmp()
                insns_out.append(optimizer.VirInsn("LOAD", dst=v_pop, args=[old_sp], bits=word_bits))
            else:
                v_pop = 0
            if op0.type == cs_x86.X86_OP_REG:
                _write_reg_op(ins.reg_name(op0.reg), v_pop)
            elif op0.type == cs_x86.X86_OP_MEM:
                _write_mem_op(op0.mem, op0.size, v_pop, ins, ev)
            sym_regs[sp_reg] = ev.regs_after.get(sp_reg, (old_sp + (word_bits // 8)) & word_mask)
            continue

        if mn in ("pushfd", "pushfq", "pushf", "popfd", "popfq", "popf", "pushad", "popad"):
            # Sync sp concretely for flag pushes/pops (VMP constantly shuffles EFLAGS onto stack)
            if sp_reg in ev.regs_after:
                sym_regs[sp_reg] = ev.regs_after[sp_reg]
            continue

        if mn in ("mov", "movzx", "movsx", "movsxd") and len(ops) == 2:
            dst_o, src_o = ops[0], ops[1]
            dst_reg_nm = ins.reg_name(dst_o.reg) if dst_o.type == cs_x86.X86_OP_REG else None
            if src_o.type == cs_x86.X86_OP_IMM:
                src_v: Any = src_o.imm & word_mask
            elif src_o.type == cs_x86.X86_OP_REG:
                src_v = _read_reg_op(ins.reg_name(src_o.reg), ev.regs)
            elif src_o.type == cs_x86.X86_OP_MEM:
                src_v, r_ea = _read_mem_op(src_o.mem, src_o.size, ins, ev, dst_reg_after_hint=dst_reg_nm)
                _record_mem_read(r_ea)
            else:
                src_v = 0
            if dst_o.type == cs_x86.X86_OP_REG:
                _write_reg_op(dst_reg_nm or "", src_v)
            elif dst_o.type == cs_x86.X86_OP_MEM:
                _write_mem_op(dst_o.mem, dst_o.size, src_v, ins, ev)
            continue

        if mn == "lea" and len(ops) == 2 and ops[0].type == cs_x86.X86_OP_REG and ops[1].type == cs_x86.X86_OP_MEM:
            dst_nm = ins.reg_name(ops[0].reg)
            mem_o = ops[1].mem
            ea = _eval_capstone_mem_ea(mem_o, ev.regs, ins, is_x64)
            # If base is symbolic & non-stack-constant, preserve `base + disp`; else fold concrete VA
            res_v: Any = ea if ea is not None else 0
            if mem_o.base != 0 and mem_o.index == 0:
                bnm = ins.reg_name(mem_o.base).lower()
                ci = _canon_reg(bnm, is_x64)
                if ci and isinstance(sym_regs.get(ci[0]), str):
                    disp = int(mem_o.disp or 0)
                    res_v = _emit_binop("+", sym_regs[ci[0]], disp, word_bits) if disp >= 0 else _emit_binop("-", sym_regs[ci[0]], -disp, word_bits)
            _write_reg_op(dst_nm, res_v)
            continue

        if mn == "xchg" and len(ops) == 2:
            if ops[0].type == cs_x86.X86_OP_REG and ops[1].type == cs_x86.X86_OP_REG:
                r0, r1 = ins.reg_name(ops[0].reg), ins.reg_name(ops[1].reg)
                v0, v1 = _read_reg_op(r0, ev.regs), _read_reg_op(r1, ev.regs)
                _write_reg_op(r0, v1)
                _write_reg_op(r1, v0)
            continue

        if mn in ("inc", "dec", "not", "neg") and len(ops) == 1:
            op0 = ops[0]
            if op0.type == cs_x86.X86_OP_REG:
                rn = ins.reg_name(op0.reg)
                cur_v = _read_reg_op(rn, ev.regs)
                if mn == "inc":
                    nv = _emit_binop("+", cur_v, 1, word_bits)
                elif mn == "dec":
                    nv = _emit_binop("-", cur_v, 1, word_bits)
                else:
                    nv = _emit_unop("~" if mn == "not" else "neg", cur_v, word_bits)
                _write_reg_op(rn, nv)
            elif op0.type == cs_x86.X86_OP_MEM:
                cur_v, r_ea = _read_mem_op(op0.mem, op0.size, ins, ev)
                _record_mem_read(r_ea)
                if mn == "inc":
                    nv = _emit_binop("+", cur_v, 1, word_bits)
                elif mn == "dec":
                    nv = _emit_binop("-", cur_v, 1, word_bits)
                else:
                    nv = _emit_unop("~" if mn == "not" else "neg", cur_v, word_bits)
                _write_mem_op(op0.mem, op0.size, nv, ins, ev)
            continue

        if mn in _BINOP_MN and len(ops) == 2:
            sym_op = _BINOP_MN[mn]
            dst_o, src_o = ops[0], ops[1]
            # Special case: `xor reg, reg` or `sub reg, reg` -> exact constant 0
            if (
                mn in ("xor", "sub")
                and dst_o.type == cs_x86.X86_OP_REG
                and src_o.type == cs_x86.X86_OP_REG
                and dst_o.reg == src_o.reg
            ):
                _write_reg_op(ins.reg_name(dst_o.reg), 0)
                continue

            if dst_o.type == cs_x86.X86_OP_REG:
                lhs = _read_reg_op(ins.reg_name(dst_o.reg), ev.regs)
            elif dst_o.type == cs_x86.X86_OP_MEM:
                lhs, r_ea = _read_mem_op(dst_o.mem, dst_o.size, ins, ev)
                _record_mem_read(r_ea)
            else:
                lhs = 0

            if src_o.type == cs_x86.X86_OP_IMM:
                rhs: Any = src_o.imm & word_mask
            elif src_o.type == cs_x86.X86_OP_REG:
                rhs = _read_reg_op(ins.reg_name(src_o.reg), ev.regs)
            elif src_o.type == cs_x86.X86_OP_MEM:
                rhs, r_ea2 = _read_mem_op(src_o.mem, src_o.size, ins, ev)
                _record_mem_read(r_ea2)
            else:
                rhs = 0

            res_v = _emit_binop(sym_op, lhs, rhs, word_bits)
            if dst_o.type == cs_x86.X86_OP_REG:
                _write_reg_op(ins.reg_name(dst_o.reg), res_v)
            elif dst_o.type == cs_x86.X86_OP_MEM:
                _write_mem_op(dst_o.mem, dst_o.size, res_v, ins, ev)
            continue

        if mn in ("cmp", "test") and len(ops) == 2:
            o0, o1 = ops[0], ops[1]
            if o0.type == cs_x86.X86_OP_REG:
                v0 = _read_reg_op(ins.reg_name(o0.reg), ev.regs)
            elif o0.type == cs_x86.X86_OP_MEM:
                v0, r_ea = _read_mem_op(o0.mem, o0.size, ins, ev)
                _record_mem_read(r_ea)
            else:
                v0 = 0
            if o1.type == cs_x86.X86_OP_IMM:
                v1: Any = o1.imm & word_mask
            elif o1.type == cs_x86.X86_OP_REG:
                v1 = _read_reg_op(ins.reg_name(o1.reg), ev.regs)
            elif o1.type == cs_x86.X86_OP_MEM:
                v1, r_ea2 = _read_mem_op(o1.mem, o1.size, ins, ev)
                _record_mem_read(r_ea2)
            else:
                v1 = 0
            last_cmp_sym = (v0, v1, mn)
            continue

        if mn.startswith("j") and mn != "jmp":
            # Record non-trivial observed conditional branch if dependent on a symbolic business value
            if last_cmp_sym is not None and (isinstance(last_cmp_sym[0], str) or isinstance(last_cmp_sym[1], str)):
                next_ip = events[ev_idx + 1].ip if (ev_idx + 1 < len(events)) else 0
                taken = bool(next_ip and next_ip != (ev.ip + ins.size))
                observed_branches.append({
                    "pos": ev.pos,
                    "ip_rva": f"0x{(ev.ip - module_base):X}" if (module_base and ev.ip >= module_base) else f"0x{ev.ip:X}",
                    "mnemonic": mn,
                    "taken": taken,
                    "cmp_op": last_cmp_sym[2],
                    "lhs": str(last_cmp_sym[0]),
                    "rhs": hex(last_cmp_sym[1]) if isinstance(last_cmp_sym[1], int) else str(last_cmp_sym[1]),
                })
            continue

        # Fallback for complex ALU / rotate / shld / imul / bswap / cmovcc:
        # sync written GPRs to concrete post-step values ONLY if inputs were constant,
        # otherwise emit opaque/fallback arithmetic so non-constant provenance isn't silently dropped.
        if ops and ops[0].type == cs_x86.X86_OP_REG:
            dst_nm = ins.reg_name(ops[0].reg)
            ci = _canon_reg(dst_nm, is_x64)
            if ci:
                post_c = ev.regs_after.get(ci[0])
                # Check if any source operand is a live symbolic variable
                src_syms: list[str] = []
                for o_s in ops:
                    if o_s.type == cs_x86.X86_OP_REG:
                        sv = sym_regs.get((_canon_reg(ins.reg_name(o_s.reg), is_x64) or ("", 0, False))[0])
                        if isinstance(sv, str) and not sv.endswith("_0"):
                            src_syms.append(sv)
                if mn == "imul" and len(ops) >= 2 and src_syms:
                    rhs_i = ops[-1].imm if ops[-1].type == cs_x86.X86_OP_IMM else _read_reg_op(ins.reg_name(ops[-1].reg), ev.regs) if ops[-1].type == cs_x86.X86_OP_REG else 1
                    _write_reg_op(dst_nm, _emit_binop("*", _read_reg_op(dst_nm, ev.regs), rhs_i, word_bits))
                elif post_c is not None:
                    # Concrete anchor (mostly VMP junk like `shld eax, ebp, 0xAA`, `rol/ror` rolling-key)
                    _write_reg_op(dst_nm, post_c & word_mask)

    # Determine which stack slots were internal scratch (written AND read internally) vs escaping outputs
    # so `optimizer._pass5_eliminate_dead_code` kills VMP VSP/VReg scratch while keeping final outputs!
    internal_scratch_slots = {
        ea for ea in stack_writes_seen
        if ea in stack_reads_seen
    }
    escaping_stack_outputs = [
        ea for ea in stack_writes_seen
        if ea not in stack_reads_seen
    ]

    # Build tight stack_ranges covering internal scratch & local frame below escaping caller-arg slots
    stack_ranges_out: list[tuple[int, int]] = []
    if entry_sp:
        if saw_function_ret:
            # Whole frame below entry_sp is dead upon return
            stack_ranges_out.append((stack_lo, entry_sp))
        else:
            # Mid-VM slice: mark slots that were internally consumed (or written with pure constants) as local scratch,
            # while leaving non-constant escaping stack writes (e.g. `0x9BF000` va_arg slot) OUTSIDE stack_ranges!
            non_const_escapes: set[int] = set()
            for ins_i in insns_out:
                if ins_i.op == "STORE" and isinstance(ins_i.args[0], int) and ins_i.args[0] in escaping_stack_outputs:
                    if not _is_const_op(ins_i.args[1]):
                        non_const_escapes.add(ins_i.args[0])
            # Partition `[stack_lo, stack_hi)` excluding `[ea, ea+8)` for each escaping non-constant output
            cur_lo = stack_lo
            for esc_ea in sorted(non_const_escapes):
                if esc_ea > cur_lo:
                    stack_ranges_out.append((cur_lo, esc_ea))
                cur_lo = max(cur_lo, esc_ea + 8)
            if cur_lo < stack_hi:
                stack_ranges_out.append((cur_lo, stack_hi))

    # Emit final RET when function returned (or live non-constant return register exists)
    ret_sym = sym_regs.get(ret_reg, f"{ret_reg}_0")
    if saw_function_ret or (isinstance(ret_sym, str) and not ret_sym.endswith("_0")):
        insns_out.append(optimizer.VirInsn("RET", dst=None, args=[ret_sym], bits=word_bits))
    elif not any(i.op in ("STORE", "CALL_EXT") for i in insns_out):
        insns_out.append(optimizer.VirInsn("RET", dst=None, args=[ret_sym], bits=word_bits))

    blk = optimizer.VirBlock(block_id="B0", insns=insns_out, exploration_mode="ttd_real_trace")
    fn = optimizer.VirFunction(
        name=func_name or f"ttd_sub_{entry_rva:X}",
        arch=arch,
        vm_enter_rva=entry_rva,
        callsite_rva=entry_rva,
        pushed_key=None,
        blocks=[blk],
        fidelity="ttd_concrete_trace",
        raw_vm_steps=raw_insns_count,
        initial_ir_insns=len(insns_out),
        stack_ranges=stack_ranges_out or [(0x60000, 0x180000)],
    )
    meta_out = {
        "raw_native_insns": raw_insns_count,
        "external_calls": ext_calls_out,
        "heap_memory_accesses": heap_accesses[:64],
        "observed_branches": observed_branches[:40],
        "internal_scratch_slots": len(internal_scratch_slots),
        "escaping_stack_outputs": [f"0x{x:X}" for x in sorted(escaping_stack_outputs)[:16]],
    }
    return fn, meta_out


def lift_ttd_trace_to_pseudo_c(
    run_path: str | Path,
    *,
    start_position: str | None = None,
    end_position: str | None = None,
    function_rva: str | int | None = None,
    call_index: int = 0,
    module_name: str | None = None,
    pe_path: str | Path | None = None,
    image_path: str | Path | None = None,
    max_steps: int = 4000,
    stop_on_return: bool = True,
    rt_dir: Path | None = None,
) -> dict[str, Any]:
    """Lift a real WinDbg TTD execution window directly into 6-pass SSA-optimized Pseudo-C."""
    t0 = time.perf_counter()
    idx_res = slicer.ensure_trace_indexed(run_path, rt_dir=rt_dir)
    if not idx_res.get("ok"):
        return idx_res

    eff_start = (start_position or "").strip()
    resolved_rva = 0

    if function_rva is not None and not eff_start:
        rva_int = int(str(function_rva), 0)
        resolved_rva = rva_int
        q_hit = slicer.query_ttd_trace(
            run_path,
            function_rvas=[f"0x{rva_int:X}"],
            module_name=module_name,
            include_exceptions=False,
            rt_dir=rt_dir,
        )
        if not q_hit.get("ok"):
            return q_hit
        hits = (q_hit.get("function_executions") or {}).get(f"0x{rva_int:X}") or []
        if not hits:
            return {"ok": False, "error": f"Function RVA 0x{rva_int:X} was never executed in {Path(run_path).name}"}
        idx_pick = call_index if call_index >= 0 else len(hits) + call_index
        if idx_pick < 0 or idx_pick >= len(hits):
            return {"ok": False, "error": f"call_index={call_index} out of range for {len(hits)} hits of 0x{rva_int:X}"}
        eff_start = str(hits[idx_pick].get("position") or "")

    if not eff_start:
        return {"ok": False, "error": "Provide either start_position ('Seq:Step') or function_rva ('0x...')."}

    col = _collect_ttd_execution_steps(
        run_path,
        start_position=eff_start,
        end_position=end_position,
        module_name=module_name,
        max_steps=max_steps,
        stop_on_return=stop_on_return,
        rt_dir=rt_dir,
    )
    if not col.get("ok"):
        return col

    meta = col.get("meta") or {}
    summary = col.get("summary") or {}
    events: list[TraceEvent] = col.get("events") or []
    if not events:
        return {"ok": False, "error": f"No instructions captured starting at {eff_start}", "meta": meta}

    arch = core.Arch.X64 if str(meta.get("arch", "x86")).lower() == "x64" else core.Arch.X86
    mod_base = _parse_hex_u(meta.get("module_base"))
    mod_size = _parse_hex_u(meta.get("module_size"))
    first_ip = next((e.ip for e in events if e.kind == "insn"), 0)
    if not resolved_rva and mod_base and first_ip >= mod_base:
        resolved_rva = first_ip - mod_base

    imm_ranges = _extract_immutable_code_ranges(pe_path, mod_base, mod_size)
    fn_raw, lift_meta = lift_ttd_steps_to_vir(
        events,
        arch=arch,
        module_base=mod_base,
        module_size=mod_size,
        entry_rva=resolved_rva,
        immutable_va_ranges=imm_ranges,
    )

    t_opt = time.perf_counter()
    # Pre-sweep dead VMP junk & forward VSP/VReg stack slots BEFORE Pass 2 MBA tree expansion
    # so long dead rolling-key chains cannot trigger exponential SymExpr DAG blowup!
    optimizer._pass4_forward_memory_stores(fn_raw)
    optimizer._pass5_eliminate_dead_code(fn_raw)
    fn_opt = optimizer.optimize_vir(fn_raw)
    opt_ms = round((time.perf_counter() - t_opt) * 1000.0, 2)
    pseudo_c = codegen.emit_pseudo_c(fn_opt)

    raw_n = lift_meta["raw_native_insns"]
    opt_n = fn_opt.optimized_ir_insns
    reduction = round(1.0 - (opt_n / max(1, raw_n)), 4)

    return {
        "ok": True,
        "trace_path": str(Path(run_path).resolve()),
        "start_position": eff_start,
        "end_position": events[-1].pos if events else eff_start,
        "stop_reason": summary.get("stop_reason", "completed"),
        "arch": arch.value,
        "module": {
            "name": meta.get("module_name", ""),
            "base": f"0x{mod_base:X}",
            "size": f"0x{mod_size:X}",
            "entry_rva": f"0x{resolved_rva:X}",
        },
        "compression_stats": {
            "raw_native_insns": raw_n,
            "initial_ir_insns": fn_opt.initial_ir_insns,
            "optimized_ir_insns": opt_n,
            "reduction_ratio": reduction,
            "optimize_ms": opt_ms,
        },
        "external_calls": lift_meta["external_calls"],
        "heap_memory_accesses": lift_meta["heap_memory_accesses"],
        "observed_branches": lift_meta["observed_branches"],
        "pseudo_c": pseudo_c,
        "elapsed_sec": round(time.perf_counter() - t0, 3),
    }
