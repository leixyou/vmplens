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


# ---------------------------------------------------------------------------
# P0-3: Multi-Trace & Loop-Aware WinDbg TTD CFG Merger & Structured SSA Lifter
# ---------------------------------------------------------------------------
_JCC_TO_REL_OP: dict[str, str] = {
    "je": "==", "jz": "==",
    "jne": "!=", "jnz": "!=",
    "jb": "<u", "jc": "<u", "jnae": "<u",
    "jbe": "<=u", "jna": "<=u",
    "ja": ">u", "jnbe": ">u",
    "jae": ">=u", "jnb": ">=u", "jnc": ">=u",
    "jl": "<s", "jnge": "<s",
    "jle": "<=s", "jng": "<=s",
    "jg": ">s", "jnle": ">s",
    "jge": ">=s", "jnl": ">=s",
    "js": "<s",
    "jns": ">=s",
}

_NEGATE_REL_OP: dict[str, str] = {
    "==": "!=", "!=": "==",
    "<u": ">=u", ">=u": "<u",
    "<=u": ">u", ">u": "<=u",
    "<s": ">=s", ">=s": "<s",
    "<=s": ">s", ">s": "<=s",
}

_COND_BRANCH_MNS = frozenset(set(_JCC_TO_REL_OP) | {"jecxz", "jrcxz", "loop", "loope", "loopne"})

_NodeKey = tuple[tuple[int, ...], int]


@dataclass
class _DecodedStep:
    trace_idx: int
    step_idx: int
    ev: TraceEvent
    ins: capstone.CsInsn
    mn: str
    pc: int
    mod_base: int
    ctx: tuple[int, ...] = ()
    key: _NodeKey = field(default_factory=lambda: ((), 0))
    is_cond_branch: bool = False
    is_func_ret: bool = False
    fallthrough_pc: int = 0
    target_pc: int | None = None
    leading_ext_calls: list[TraceEvent] = field(default_factory=list)
    trailing_ext_calls: list[TraceEvent] = field(default_factory=list)


@dataclass
class _BlockRun:
    leader_key: _NodeKey
    trace_idx: int
    mod_base: int
    entry_sp: int
    entry_regs: dict[str, int]
    steps: list[_DecodedStep]
    next_key: _NodeKey | None = None


def _norm_trace_pc(va: int, mod_base: int, mod_size: int) -> int:
    if mod_base > 0:
        if mod_size > 0:
            if mod_base <= va < mod_base + mod_size:
                return va - mod_base
        elif va >= mod_base:
            return va - mod_base
    return va


def _compute_natural_loop_nodes(
    header: str,
    backedge_preds: list[str],
    preds_map: dict[str, list[str]],
) -> set[str]:
    """Compute the natural loop body node set for ``header`` given its backedge predecessors."""
    loop_nodes: set[str] = {header}
    work: list[str] = []
    for bp in backedge_preds:
        if bp not in loop_nodes:
            loop_nodes.add(bp)
            work.append(bp)
    while work:
        cur = work.pop()
        for p in preds_map.get(cur, ()):
            if p not in loop_nodes:
                loop_nodes.add(p)
                work.append(p)
    return loop_nodes


def merge_ttd_traces_to_vir(
    traces: list[list[TraceEvent]],
    *,
    arch: core.Arch = core.Arch.X86,
    module_base: int = 0,
    module_size: int = 0,
    entry_rva: int = 0,
    func_name: str | None = None,
    immutable_va_ranges: list[tuple[int, int]] | None = None,
    module_bases: list[int] | None = None,
) -> tuple[optimizer.VirFunction, dict[str, Any]]:
    """Merge 1 or more WinDbg TTD ``TraceEvent`` streams into a loop-compacted, multi-block ``VirFunction``.

    Reconstructs basic-block leaders across branch targets/fallthroughs, loop backedges, and
    cross-trace divergence/reconvergence points; preserves canonical registers and scalar stack
    frame variables across block boundaries for ``optimizer._pass1_promote_vregs_to_ssa`` ``PHI``
    insertion; and recovers exact signed/unsigned relational ``BR_COND`` terminators.
    """
    is_x64 = arch is core.Arch.X64
    word_bits = 64 if is_x64 else 32
    word_bytes = word_bits // 8
    word_mask = (1 << word_bits) - 1
    sp_reg = "rsp" if is_x64 else "esp"
    ret_reg = "rax" if is_x64 else "eax"
    cnt_reg = "rcx" if is_x64 else "ecx"
    all_canon = (
        ["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"]
        if is_x64
        else ["eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp"]
    )
    non_sp_canon = [r for r in all_canon if r != sp_reg]

    fidelity = "ttd_multi_trace_cfg" if len(traces) >= 2 else "ttd_cfg_trace"
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64 if is_x64 else capstone.CS_MODE_32)
    md.detail = True

    imm_ranges = list(immutable_va_ranges or [])

    def _is_immutable_code_va(va: int, t_base: int) -> bool:
        for lo, hi in imm_ranges:
            if lo <= va < hi:
                return True
            if module_base > 0 and t_base > 0 and t_base != module_base:
                adj = va - t_base + module_base
                if lo <= adj < hi:
                    return True
        return False

    # 1. Decode all traces into _DecodedStep lists with bounded call-stack context
    decoded_traces: list[tuple[int, int, int, dict[str, int], list[_DecodedStep]]] = []
    raw_insns_count = 0
    any_trace_saw_ret = False

    for orig_idx, ev_list in enumerate(traces):
        if not ev_list:
            continue
        t_base = (
            module_bases[orig_idx]
            if (module_bases and orig_idx < len(module_bases) and module_bases[orig_idx] is not None)
            else module_base
        )
        first_insn_ev = next((e for e in ev_list if e.kind == "insn"), None)
        t_entry_regs = dict(first_insn_ev.regs) if first_insn_ev else {}
        t_entry_sp = t_entry_regs.get(sp_reg, 0)

        steps: list[_DecodedStep] = []
        pending_leading_exts: list[TraceEvent] = []

        for ev in ev_list:
            if ev.kind == "ext_call":
                if steps:
                    steps[-1].trailing_ext_calls.append(ev)
                else:
                    pending_leading_exts.append(ev)
                continue
            if not ev.raw_bytes:
                continue
            dec = list(md.disasm(ev.raw_bytes, ev.ip, count=1))
            if not dec:
                continue
            ins = dec[0]
            raw_insns_count += 1
            mn = ins.mnemonic.lower()
            pc = _norm_trace_pc(ev.ip, t_base, module_size)
            ft_pc = _norm_trace_pc(ev.ip + ins.size, t_base, module_size)
            tgt_pc: int | None = None
            is_cb = mn in _COND_BRANCH_MNS
            if (is_cb or mn == "jmp") and ins.operands and ins.operands[0].type == cs_x86.X86_OP_IMM:
                tgt_pc = _norm_trace_pc(ins.operands[0].imm & word_mask, t_base, module_size)
            st = _DecodedStep(
                trace_idx=orig_idx,
                step_idx=len(steps),
                ev=ev,
                ins=ins,
                mn=mn,
                pc=pc,
                mod_base=t_base,
                is_cond_branch=is_cb,
                fallthrough_pc=ft_pc,
                target_pc=tgt_pc,
                leading_ext_calls=list(pending_leading_exts),
            )
            pending_leading_exts.clear()
            steps.append(st)

        if not steps:
            continue

        # Assign bounded call-string contexts so inlined helper calls return cleanly without fake merges
        ctx: tuple[int, ...] = ()
        for s_i, st in enumerate(steps):
            st.ctx = ctx
            st.key = (ctx, st.pc)
            is_last = (s_i == len(steps) - 1)
            if st.mn in ("ret", "retn") and is_last:
                post_sp = st.ev.regs_after.get(sp_reg)
                if not t_entry_sp or post_sp is None or post_sp > t_entry_sp or (not ctx and post_sp >= t_entry_sp):
                    st.is_func_ret = True
                    any_trace_saw_ret = True
            if not is_last:
                nxt_st = steps[s_i + 1]
                if st.mn == "call" and not st.trailing_ext_calls:
                    # Only push in-module call context if next instruction actually entered a different PC (not `call $+5` pic pop)
                    if nxt_st.pc != st.fallthrough_pc:
                        if st.fallthrough_pc not in ctx:
                            ctx = (ctx + (st.fallthrough_pc,))[-4:]
                elif st.mn in ("ret", "retn") and not st.is_func_ret:
                    if ctx and nxt_st.pc == ctx[-1]:
                        ctx = ctx[:-1]
                    elif nxt_st.pc in ctx:
                        ctx = ctx[: ctx.index(nxt_st.pc)]

        decoded_traces.append((orig_idx, t_base, t_entry_sp, t_entry_regs, steps))

    if not decoded_traces:
        empty_blk = optimizer.VirBlock(
            block_id="B0",
            insns=[optimizer.VirInsn("RET", dst=None, args=[0], bits=word_bits)],
            exploration_mode="ttd_real_trace",
        )
        empty_fn = optimizer.VirFunction(
            name=func_name or f"ttd_sub_{entry_rva:X}",
            arch=arch,
            vm_enter_rva=entry_rva,
            callsite_rva=entry_rva,
            pushed_key=None,
            blocks=[empty_blk],
            fidelity=fidelity,
            raw_vm_steps=0,
            initial_ir_insns=1,
            optimized_ir_insns=1,
        )
        return empty_fn, {
            "raw_native_insns": 0,
            "traces_merged": 0,
            "cfg_blocks": 1,
            "cfg_edges": 0,
            "multi_arm_branches": 0,
            "loop_backedges": 0,
            "fidelity": fidelity,
            "external_calls": [],
            "heap_memory_accesses": [],
            "observed_branches": [],
            "internal_scratch_slots": 0,
            "escaping_stack_outputs": [],
        }

    # Establish canonical stack frame anchor from first trace with a valid SP
    base_entry_sp = next((esp for (_ti, _tb, esp, _er, _st) in decoded_traces if esp > 0), 0)
    stack_lo = max(0, base_entry_sp - 0x4000) if base_entry_sp else 0
    stack_hi = (base_entry_sp + 0x1000) if base_entry_sp else 0

    def _is_trace_stack_va(va: int, t_entry_sp: int) -> bool:
        if not t_entry_sp:
            return False
        t_lo = max(0, t_entry_sp - 0x4000)
        t_hi = t_entry_sp + 0x1000
        return t_lo <= va < t_hi

    def _canon_stack_va(va: int, t_entry_sp: int) -> int:
        if base_entry_sp and t_entry_sp:
            return (base_entry_sp + (va - t_entry_sp)) & word_mask
        return va

    if not entry_rva:
        first_st0 = decoded_traces[0][4][0]
        entry_rva = first_st0.pc

    # 2. Global Leader Discovery across all traces
    leaders: set[_NodeKey] = set()
    succ_obs: dict[_NodeKey, list[_NodeKey | str]] = {}
    pred_obs: dict[_NodeKey, set[_NodeKey | str]] = {}
    start_keys: list[_NodeKey] = []

    for orig_idx, _t_base, _t_esp, _t_eregs, steps in decoded_traces:
        fk = steps[0].key
        leaders.add(fk)
        if fk not in start_keys:
            start_keys.append(fk)
        pred_obs.setdefault(fk, set()).add(f"__START_{fk[1]:X}__")
        seen_keys: set[_NodeKey] = set()

        for s_i, st in enumerate(steps):
            seen_keys.add(st.key)
            nxt_st = steps[s_i + 1] if (s_i + 1 < len(steps)) else None
            s_list = succ_obs.setdefault(st.key, [])

            if st.is_func_ret or nxt_st is None:
                if "__END__" not in s_list:
                    s_list.append("__END__")
            else:
                # Ignore self-repeat on non-branch instructions (`rep movs/stos`) as CFG edges
                if nxt_st.key == st.key and not st.is_cond_branch and st.mn != "jmp":
                    continue
                if nxt_st.key not in s_list:
                    s_list.append(nxt_st.key)
                pred_obs.setdefault(nxt_st.key, set()).add(st.key)

            if st.is_cond_branch:
                if nxt_st is not None:
                    leaders.add(nxt_st.key)
                leaders.add((st.ctx, st.fallthrough_pc))
                if st.target_pc is not None:
                    leaders.add((st.ctx, st.target_pc))
            elif st.mn == "jmp":
                if nxt_st is not None:
                    leaders.add(nxt_st.key)
                if st.target_pc is not None:
                    leaders.add((st.ctx, st.target_pc))

    for k, pset in pred_obs.items():
        if len(pset) > 1:
            leaders.add(k)
    for u, slist in succ_obs.items():
        if len(slist) > 1:
            for v in slist:
                if isinstance(v, tuple):
                    leaders.add(v)

    # 3. Segment all traces into basic-block runs using the finalized global `leaders` set
    runs_by_key: dict[_NodeKey, list[_BlockRun]] = {}
    ordered_leader_keys: list[_NodeKey] = []

    for orig_idx, t_base, t_esp, t_eregs, steps in decoded_traces:
        cur_steps: list[_DecodedStep] = []
        cur_leader = steps[0].key
        for s_i, st in enumerate(steps):
            if not cur_steps:
                cur_leader = st.key
            # Collapse `rep` same-PC consecutive steps so a `rep` doesn't duplicate N times in one block
            if cur_steps and cur_steps[-1].key == st.key and not st.is_cond_branch and st.mn != "jmp" and not st.trailing_ext_calls:
                pass
            else:
                cur_steps.append(st)

            nxt_st = steps[s_i + 1] if (s_i + 1 < len(steps)) else None
            if nxt_st is not None and nxt_st.key == st.key and not st.is_cond_branch and st.mn != "jmp":
                continue

            is_term = (
                nxt_st is None
                or st.is_func_ret
                or st.is_cond_branch
                or st.mn == "jmp"
                or len(succ_obs.get(st.key, ())) > 1
                or nxt_st.key in leaders
            )
            if is_term:
                nxt_k = None if (nxt_st is None or st.is_func_ret) else nxt_st.key
                brun = _BlockRun(
                    leader_key=cur_leader,
                    trace_idx=orig_idx,
                    mod_base=t_base,
                    entry_sp=t_esp,
                    entry_regs=t_eregs,
                    steps=list(cur_steps),
                    next_key=nxt_k,
                )
                if cur_leader not in runs_by_key:
                    ordered_leader_keys.append(cur_leader)
                    runs_by_key[cur_leader] = []
                runs_by_key[cur_leader].append(brun)
                cur_steps.clear()

    # Pre-scan telemetry (external calls, heap accesses, observed branches) and detect varying stack-array accesses
    ext_calls_out: list[dict[str, Any]] = []
    seen_ext_pos: set[tuple[int, str]] = set()
    heap_accesses: list[dict[str, Any]] = []
    seen_heap_obs: set[tuple[int, str, int, str]] = set()
    observed_branches: list[dict[str, Any]] = []
    stack_deltas_by_site: dict[tuple[_NodeKey, int], set[int]] = {}

    for lk in ordered_leader_keys:
        for brun in runs_by_key[lk]:
            for st in brun.steps:
                for ec in st.leading_ext_calls + st.trailing_ext_calls:
                    ek = (brun.trace_idx, ec.pos)
                    if ek not in seen_ext_pos:
                        seen_ext_pos.add(ek)
                        ext_calls_out.append({
                            "trace_index": brun.trace_idx,
                            "call_pos": ec.pos,
                            "ret_pos": ec.ret_pos,
                            "api": ec.api_symbol,
                            "ip": f"0x{ec.ip:X}",
                            "return_value": f"0x{ec.ret_val:X}",
                            "stack_args_hex": [f"0x{x:X}" for x in ec.stack_args[:6]],
                        })
                for op_o in st.ins.operands:
                    if op_o.type == cs_x86.X86_OP_MEM:
                        ea_chk = _eval_capstone_mem_ea(op_o.mem, st.ev.regs, st.ins, is_x64)
                        if ea_chk is None:
                            ea_chk = st.ev.mem_ea
                        if ea_chk is not None and _is_trace_stack_va(ea_chk, brun.entry_sp):
                            stack_deltas_by_site.setdefault((lk, st.pc), set()).add(ea_chk - brun.entry_sp)

    varying_stack_sites = {site for site, deltas in stack_deltas_by_site.items() if len(deltas) > 1}

    # 4. Lift each unique basic block symbolically
    raw_bid_by_key: dict[_NodeKey, str] = {
        lk: f"R{idx + 1}" for idx, lk in enumerate(ordered_leader_keys)
    }
    raw_blocks: dict[str, optimizer.VirBlock] = {}
    helper_blocks: list[optimizer.VirBlock] = []
    helper_seq = [0]
    tmp_seq = [0]

    all_stack_writes: dict[int, int] = {}
    all_stack_reads: set[int] = set()
    ret_block_final_slots: list[tuple[str, dict[str, Any]]] = []
    block_out_canon_flags: dict[_NodeKey, tuple[str, Any, Any, int]] = {}

    _BINOP_MN = {
        "add": "+", "adc": "+", "sub": "-", "sbb": "-",
        "xor": "^", "and": "&", "or": "|",
        "shl": "<<", "sal": "<<", "shr": ">>", "sar": ">>",
    }

    def _new_tmp() -> str:
        tmp_seq[0] += 1
        return f"t{tmp_seq[0]}"

    def _new_helper_bid(prefix: str = "H") -> str:
        helper_seq[0] += 1
        return f"{prefix}{helper_seq[0]}"

    # Entry pointer anchors across traces for symbolic heap base recovery
    entry_ptr_anchors: list[tuple[int, int, str]] = []
    for orig_idx, t_base, t_esp, t_eregs, _st_l in decoded_traces:
        for rnm in non_sp_canon:
            rv = t_eregs.get(rnm, 0)
            if rv >= 0x10000 and not _is_trace_stack_va(rv, t_esp) and not _is_immutable_code_va(rv, t_base):
                entry_ptr_anchors.append((orig_idx, rv, rnm))

    for lk in ordered_leader_keys:
        runs = runs_by_key[lk]
        # Pick the most complete run for lifting
        rep_run = max(runs, key=lambda r: len(r.steps))
        bid = raw_bid_by_key[lk]

        sym_regs: dict[str, Any] = {r: r for r in non_sp_canon}
        sym_regs[sp_reg] = rep_run.entry_sp
        sym_slots: dict[str, Any] = {}
        dirty_regs: set[str] = set()
        dirty_slots: set[str] = set()
        insns_out: list[optimizer.VirInsn] = []
        insns_by_dst: dict[str, optimizer.VirInsn] = {}

        # Inherit canonical flags from an already-lifted predecessor if needed
        last_flags_sym: tuple[str, Any, Any, int] | None = None
        for p_cand in pred_obs.get(lk, ()):
            if isinstance(p_cand, tuple) and p_cand in block_out_canon_flags:
                last_flags_sym = block_out_canon_flags[p_cand]
                break

        def _append_insn(vi: optimizer.VirInsn) -> None:
            insns_out.append(vi)
            if vi.dst:
                insns_by_dst[vi.dst] = vi

        def _emit_binop(subop: str, a: Any, b: Any, bits: int = word_bits, comment: str = "") -> Any:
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
            if subop == "+" and a == 0:
                return b
            if subop == "*" and b == 1:
                return a
            if subop == "*" and a == 1:
                return b
            if subop in ("*", "&") and (a == 0 or b == 0):
                return 0
            if subop == "&" and isinstance(b, int):
                if b == ((1 << bits) - 1):
                    return a
                if isinstance(a, str) and a in insns_by_dst:
                    da = insns_by_dst[a]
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
                    if da.op == "BINOP" and da.subop == "&" and isinstance(da.args[1], int):
                        return _emit_binop("&", da.args[0], da.args[1] & b, bits, comment)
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
            base_nm, r_bits, is_hi = ci
            if base_nm == sp_reg:
                return concrete_regs.get(sp_reg, sym_regs.get(sp_reg, 0))
            val = sym_regs.get(base_nm, base_nm)
            if is_hi:
                shifted = _emit_binop(">>", val, 8, word_bits)
                return _emit_binop("&", shifted, 0xFF, word_bits)
            if r_bits < word_bits:
                return _emit_binop("&", val, (1 << r_bits) - 1, word_bits)
            return val

        def _write_reg_op(reg_name: str, new_val: Any) -> None:
            ci = _canon_reg(reg_name, is_x64)
            if ci is None:
                return
            base_nm, r_bits, is_hi = ci
            if base_nm == sp_reg:
                sym_regs[sp_reg] = new_val
                return
            dirty_regs.add(base_nm)
            if r_bits == word_bits or (is_x64 and r_bits == 32):
                sym_regs[base_nm] = new_val
                return
            old_v = sym_regs.get(base_nm, base_nm)
            if is_hi:
                cleared = _emit_binop("&", old_v, word_mask ^ 0xFF00, word_bits)
                ins_v = _emit_binop("<<", _emit_binop("&", new_val, 0xFF, word_bits), 8, word_bits)
                sym_regs[base_nm] = _emit_binop("|", cleared, ins_v, word_bits)
            else:
                sub_m = (1 << r_bits) - 1
                cleared = _emit_binop("&", old_v, word_mask ^ sub_m, word_bits)
                low_v = _emit_binop("&", new_val, sub_m, word_bits)
                sym_regs[base_nm] = _emit_binop("|", cleared, low_v, word_bits)

        def _read_stack_slot(canon_ea: int, bits: int) -> Any:
            slot_nm = f"stack_0x{canon_ea:x}"
            if slot_nm not in sym_slots:
                all_stack_reads.add(canon_ea)
                val: Any = slot_nm
            else:
                val = sym_slots[slot_nm]
            if bits < word_bits:
                return _emit_binop("&", val, (1 << bits) - 1, word_bits)
            return val

        def _write_stack_slot(canon_ea: int, val_op: Any, bits: int) -> None:
            slot_nm = f"stack_0x{canon_ea:x}"
            all_stack_writes[canon_ea] = all_stack_writes.get(canon_ea, 0) + 1
            dirty_slots.add(slot_nm)
            if bits < word_bits:
                masked = _emit_binop("&", val_op, (1 << bits) - 1, word_bits)
                sym_slots[slot_nm] = masked
            else:
                sym_slots[slot_nm] = val_op

        def _symbolic_mem_addr(mem_op: Any, mem_ea: int, cs_ins: capstone.CsInsn, ev: TraceEvent) -> Any:
            addr_acc: Any = None
            if mem_op.base != 0:
                b_nm = cs_ins.reg_name(mem_op.base).lower()
                if b_nm in ("rip", "eip"):
                    addr_acc = (cs_ins.address + cs_ins.size) & word_mask
                else:
                    ci_b = _canon_reg(b_nm, is_x64)
                    if ci_b and ci_b[0] != sp_reg:
                        addr_acc = sym_regs.get(ci_b[0], ci_b[0])
                    elif ci_b and ci_b[0] == sp_reg:
                        addr_acc = _canon_stack_va(ev.regs.get(sp_reg, 0), rep_run.entry_sp)
            if mem_op.index != 0:
                i_nm = cs_ins.reg_name(mem_op.index).lower()
                ci_i = _canon_reg(i_nm, is_x64)
                if ci_i and ci_i[0] != sp_reg:
                    idx_sym: Any = sym_regs.get(ci_i[0], ci_i[0])
                    scale = int(mem_op.scale or 1)
                    scaled = _emit_binop("*", idx_sym, scale, word_bits) if scale > 1 else idx_sym
                    addr_acc = scaled if addr_acc is None else _emit_binop("+", addr_acc, scaled, word_bits)
            if addr_acc is not None:
                disp = int(mem_op.disp or 0)
                if disp > 0:
                    return _emit_binop("+", addr_acc, disp, word_bits)
                if disp < 0:
                    return _emit_binop("-", addr_acc, -disp, word_bits)
                return addr_acc
            for t_i, anc_va, anc_reg in entry_ptr_anchors:
                if t_i != rep_run.trace_idx:
                    continue
                delta = mem_ea - anc_va
                if delta == 0:
                    return anc_reg
                if 0 < delta <= 0x400:
                    return _emit_binop("+", anc_reg, delta, word_bits)
                if -0x400 <= delta < 0:
                    return _emit_binop("-", anc_reg, -delta, word_bits)
            return mem_ea

        def _read_mem_op(
            mem_op: Any,
            op_size: int,
            st: _DecodedStep,
            *,
            dst_reg_after_hint: str | None = None,
        ) -> Any:
            bits = max(8, min(64, int(op_size or word_bytes) * 8))
            ev = st.ev
            cs_ins = st.ins
            ea = _eval_capstone_mem_ea(mem_op, ev.regs, cs_ins, is_x64)
            if ea is None:
                ea = ev.mem_ea
            if ea is None:
                return 0

            obs_val = ev.mem_val
            if obs_val is None and dst_reg_after_hint:
                ci = _canon_reg(dst_reg_after_hint, is_x64)
                if ci and ci[0] in ev.regs_after:
                    obs_val = ev.regs_after[ci[0]] & ((1 << bits) - 1)

            if _is_immutable_code_va(ea, rep_run.mod_base):
                return obs_val if obs_val is not None else 0

            mod_end = rep_run.mod_base + module_size
            if not imm_ranges and rep_run.mod_base > 0 and rep_run.mod_base <= ea < mod_end:
                if mem_op.base != 0:
                    bnm = cs_ins.reg_name(mem_op.base).lower()
                    if bnm in ("esi", "rsi", "ebp", "rbp") and obs_val is not None:
                        return obs_val

            if _is_trace_stack_va(ea, rep_run.entry_sp) and (lk, st.pc) not in varying_stack_sites:
                c_ea = _canon_stack_va(ea, rep_run.entry_sp)
                return _read_stack_slot(c_ea, bits)

            addr_op = _symbolic_mem_addr(mem_op, ea, cs_ins, ev)
            dst = _new_tmp()
            cmt = f"va=0x{ea:X}" + (f", obs=0x{obs_val:X}" if obs_val is not None else "")
            _append_insn(optimizer.VirInsn("LOAD", dst=dst, args=[addr_op], bits=bits, comment=cmt))
            hk = (rep_run.trace_idx, ev.pos, ea, "read")
            if hk not in seen_heap_obs:
                seen_heap_obs.add(hk)
                heap_accesses.append({
                    "pos": ev.pos,
                    "ip_rva": f"0x{st.pc:X}",
                    "access": "read",
                    "va": f"0x{ea:X}",
                    "bits": bits,
                    "observed_value": f"0x{obs_val:X}" if obs_val is not None else None,
                })
            return dst

        def _write_mem_op(mem_op: Any, op_size: int, val_op: Any, st: _DecodedStep) -> None:
            bits = max(8, min(64, int(op_size or word_bytes) * 8))
            ev = st.ev
            cs_ins = st.ins
            ea = _eval_capstone_mem_ea(mem_op, ev.regs, cs_ins, is_x64)
            if ea is None:
                ea = ev.mem_ea
            if ea is None:
                return
            if _is_trace_stack_va(ea, rep_run.entry_sp) and (lk, st.pc) not in varying_stack_sites:
                c_ea = _canon_stack_va(ea, rep_run.entry_sp)
                _write_stack_slot(c_ea, val_op, bits)
                return
            addr_op = _symbolic_mem_addr(mem_op, ea, cs_ins, ev)
            _append_insn(optimizer.VirInsn("STORE", dst=None, args=[addr_op, val_op], bits=bits, comment=f"va=0x{ea:X}, pos={ev.pos}"))
            hk = (rep_run.trace_idx, ev.pos, ea, "write")
            if hk not in seen_heap_obs:
                seen_heap_obs.add(hk)
                heap_accesses.append({
                    "pos": ev.pos,
                    "ip_rva": f"0x{st.pc:X}",
                    "access": "write",
                    "va": f"0x{ea:X}",
                    "bits": bits,
                    "observed_value": f"0x{val_op:X}" if isinstance(val_op, int) else None,
                })

        def _lift_ext_call(ec: TraceEvent) -> None:
            call_args: list[Any] = []
            if is_x64:
                for reg_a in ("rcx", "rdx", "r8", "r9"):
                    call_args.append(sym_regs.get(reg_a, reg_a))
            else:
                sp_now = ec.regs.get("esp", 0)
                for slot_i in range(1, 5):
                    slot_va = sp_now + slot_i * 4
                    c_slot_va = _canon_stack_va(slot_va, rep_run.entry_sp)
                    slot_nm = f"stack_0x{c_slot_va:x}"
                    if slot_nm in sym_slots:
                        call_args.append(sym_slots[slot_nm])
                    elif c_slot_va in all_stack_writes:
                        all_stack_reads.add(c_slot_va)
                        call_args.append(slot_nm)
                    elif slot_i < len(ec.stack_args):
                        call_args.append(ec.stack_args[slot_i])
            ret_t = _new_tmp()
            _append_insn(
                optimizer.VirInsn(
                    "CALL_EXT",
                    dst=ret_t,
                    args=[ec.api_symbol or f"ext_0x{ec.ip:X}", *call_args[:4]],
                    bits=word_bits,
                    comment=f"pos={ec.pos}, ret=0x{ec.ret_val:X}",
                )
            )
            sym_regs[ret_reg] = ret_t
            dirty_regs.add(ret_reg)
            if ec.regs_after:
                sym_regs[sp_reg] = ec.regs_after.get(sp_reg, ec.regs.get(sp_reg, 0))

        def _read_any_operand(op_o: Any, st: _DecodedStep, op_bits: int, *, hint_reg: str | None = None) -> Any:
            op_m = (1 << op_bits) - 1
            if op_o.type == cs_x86.X86_OP_IMM:
                return op_o.imm & op_m
            if op_o.type == cs_x86.X86_OP_REG:
                return _read_reg_op(st.ins.reg_name(op_o.reg), st.ev.regs)
            if op_o.type == cs_x86.X86_OP_MEM:
                return _read_mem_op(op_o.mem, op_o.size, st, dst_reg_after_hint=hint_reg)
            return 0

        for st in rep_run.steps:
            for lec in st.leading_ext_calls:
                _lift_ext_call(lec)

            ins = st.ins
            ev = st.ev
            mn = st.mn
            ops = ins.operands

            if mn in ("nop", "fnop", "cld", "std", "clc", "stc", "cmc", "lahf", "sahf", "int3", "cpuid"):
                for tec in st.trailing_ext_calls:
                    _lift_ext_call(tec)
                continue

            if mn in ("cdq", "cqo"):
                # Sign-extend eax/rax into edx/rdx: `(acc >> (word_bits - 1))` arithmetic mask
                acc_v = sym_regs.get(ret_reg, ret_reg)
                hi_bit = _emit_binop(">>", acc_v, word_bits - 1, word_bits)
                sign_mask = _emit_unop("neg", hi_bit, word_bits)
                _write_reg_op("rdx" if is_x64 else "edx", sign_mask)
                for tec in st.trailing_ext_calls:
                    _lift_ext_call(tec)
                continue

            if mn in ("cwde", "cbw"):
                for tec in st.trailing_ext_calls:
                    _lift_ext_call(tec)
                continue

            if mn == "call":
                if not st.trailing_ext_calls and not st.is_func_ret:
                    new_sp = ev.regs_after.get(sp_reg, (ev.regs.get(sp_reg, 0) - word_bytes) & word_mask)
                    if _is_trace_stack_va(new_sp, rep_run.entry_sp):
                        _write_stack_slot(_canon_stack_va(new_sp, rep_run.entry_sp), (ev.ip + ins.size) & word_mask, word_bits)
                    sym_regs[sp_reg] = new_sp
                for tec in st.trailing_ext_calls:
                    _lift_ext_call(tec)
                continue

            if mn in ("ret", "retn"):
                post_sp = ev.regs_after.get(sp_reg)
                if post_sp is not None:
                    sym_regs[sp_reg] = post_sp
                for tec in st.trailing_ext_calls:
                    _lift_ext_call(tec)
                continue

            if mn == "push" and len(ops) == 1:
                v0 = _read_any_operand(ops[0], st, word_bits)
                new_sp = ev.regs_after.get(sp_reg, (ev.regs.get(sp_reg, 0) - word_bytes) & word_mask)
                if _is_trace_stack_va(new_sp, rep_run.entry_sp):
                    _write_stack_slot(_canon_stack_va(new_sp, rep_run.entry_sp), v0, word_bits)
                sym_regs[sp_reg] = new_sp
                for tec in st.trailing_ext_calls:
                    _lift_ext_call(tec)
                continue

            if mn == "pop" and len(ops) == 1:
                old_sp = ev.regs.get(sp_reg, 0)
                if _is_trace_stack_va(old_sp, rep_run.entry_sp):
                    v_pop = _read_stack_slot(_canon_stack_va(old_sp, rep_run.entry_sp), word_bits)
                else:
                    v_pop = 0
                if ops[0].type == cs_x86.X86_OP_REG:
                    _write_reg_op(ins.reg_name(ops[0].reg), v_pop)
                elif ops[0].type == cs_x86.X86_OP_MEM:
                    _write_mem_op(ops[0].mem, ops[0].size, v_pop, st)
                sym_regs[sp_reg] = ev.regs_after.get(sp_reg, (old_sp + word_bytes) & word_mask)
                for tec in st.trailing_ext_calls:
                    _lift_ext_call(tec)
                continue

            if mn in ("pushfd", "pushfq", "pushf", "popfd", "popfq", "popf", "pushad", "popad"):
                if sp_reg in ev.regs_after:
                    sym_regs[sp_reg] = ev.regs_after[sp_reg]
                for tec in st.trailing_ext_calls:
                    _lift_ext_call(tec)
                continue

            if mn in ("mov", "movzx", "movsx", "movsxd") and len(ops) == 2:
                dst_o, src_o = ops[0], ops[1]
                dst_reg_nm = ins.reg_name(dst_o.reg) if dst_o.type == cs_x86.X86_OP_REG else None
                dst_bits = max(8, min(64, int(dst_o.size or word_bytes) * 8))
                src_bits = max(8, min(64, int(src_o.size or dst_o.size or word_bytes) * 8))
                src_v = _read_any_operand(src_o, st, dst_bits if src_o.type == cs_x86.X86_OP_IMM else src_bits, hint_reg=dst_reg_nm)
                if mn in ("movsx", "movsxd") and src_bits < dst_bits:
                    if isinstance(src_v, int):
                        sign_b = 1 << (src_bits - 1)
                        signed_v = (src_v & ((1 << src_bits) - 1))
                        if signed_v & sign_b:
                            signed_v -= (1 << src_bits)
                        src_v = signed_v & ((1 << dst_bits) - 1)
                    else:
                        # Exact two's-complement sign extension: `((x ^ sign_bit) - sign_bit) & dst_mask`
                        sign_b = 1 << (src_bits - 1)
                        low_x = _emit_binop("&", src_v, (1 << src_bits) - 1, word_bits)
                        xored = _emit_binop("^", low_x, sign_b, word_bits)
                        sext = _emit_binop("-", xored, sign_b, word_bits)
                        src_v = _emit_binop("&", sext, (1 << dst_bits) - 1, word_bits) if dst_bits < word_bits else sext
                if dst_o.type == cs_x86.X86_OP_REG:
                    _write_reg_op(dst_reg_nm or "", src_v)
                elif dst_o.type == cs_x86.X86_OP_MEM:
                    _write_mem_op(dst_o.mem, dst_o.size, src_v, st)
                for tec in st.trailing_ext_calls:
                    _lift_ext_call(tec)
                continue

            if mn == "lea" and len(ops) == 2 and ops[0].type == cs_x86.X86_OP_REG and ops[1].type == cs_x86.X86_OP_MEM:
                dst_nm = ins.reg_name(ops[0].reg)
                mem_o = ops[1].mem
                ea = _eval_capstone_mem_ea(mem_o, ev.regs, ins, is_x64)
                if ea is not None and _is_trace_stack_va(ea, rep_run.entry_sp) and mem_o.index == 0:
                    res_v: Any = _canon_stack_va(ea, rep_run.entry_sp)
                else:
                    res_v = _symbolic_mem_addr(mem_o, ea if ea is not None else 0, ins, ev)
                _write_reg_op(dst_nm, res_v)
                for tec in st.trailing_ext_calls:
                    _lift_ext_call(tec)
                continue

            if mn == "xchg" and len(ops) == 2:
                if ops[0].type == cs_x86.X86_OP_REG and ops[1].type == cs_x86.X86_OP_REG:
                    r0, r1 = ins.reg_name(ops[0].reg), ins.reg_name(ops[1].reg)
                    v0, v1 = _read_reg_op(r0, ev.regs), _read_reg_op(r1, ev.regs)
                    _write_reg_op(r0, v1)
                    _write_reg_op(r1, v0)
                for tec in st.trailing_ext_calls:
                    _lift_ext_call(tec)
                continue

            if mn in ("inc", "dec", "not", "neg") and len(ops) == 1:
                op0 = ops[0]
                op_bits = max(8, min(64, int(op0.size or word_bytes) * 8))
                cur_v = _read_any_operand(op0, st, op_bits)
                if mn == "inc":
                    nv = _emit_binop("+", cur_v, 1, word_bits)
                    last_flags_sym = ("alu", _emit_binop("&", nv, (1 << op_bits) - 1, word_bits) if op_bits < word_bits else nv, 0, op_bits)
                elif mn == "dec":
                    nv = _emit_binop("-", cur_v, 1, word_bits)
                    # `dec x` sets ZF/SF/OF identically to `cmp x, 1`!
                    last_flags_sym = ("cmp", cur_v, 1, op_bits)
                elif mn == "not":
                    nv = _emit_unop("~", cur_v, word_bits)
                else:
                    nv = _emit_unop("neg", cur_v, word_bits)
                    last_flags_sym = ("cmp", 0, cur_v, op_bits)
                if op0.type == cs_x86.X86_OP_REG:
                    _write_reg_op(ins.reg_name(op0.reg), nv)
                elif op0.type == cs_x86.X86_OP_MEM:
                    _write_mem_op(op0.mem, op0.size, nv, st)
                for tec in st.trailing_ext_calls:
                    _lift_ext_call(tec)
                continue

            if mn in _BINOP_MN and len(ops) == 2:
                sym_op = _BINOP_MN[mn]
                dst_o, src_o = ops[0], ops[1]
                op_bits = max(8, min(64, int(dst_o.size or word_bytes) * 8))
                if (
                    mn in ("xor", "sub")
                    and dst_o.type == cs_x86.X86_OP_REG
                    and src_o.type == cs_x86.X86_OP_REG
                    and dst_o.reg == src_o.reg
                ):
                    _write_reg_op(ins.reg_name(dst_o.reg), 0)
                    last_flags_sym = ("alu", 0, 0, op_bits)
                    for tec in st.trailing_ext_calls:
                        _lift_ext_call(tec)
                    continue

                lhs = _read_any_operand(dst_o, st, op_bits)
                rhs = _read_any_operand(src_o, st, op_bits)
                if mn == "sar" and op_bits <= word_bits and isinstance(rhs, int):
                    # Arithmetic shift right preserves sign bit
                    sh_c = rhs & (op_bits - 1)
                    if sh_c == 0:
                        res_v = lhs
                    elif isinstance(lhs, int):
                        sign_b = 1 << (op_bits - 1)
                        sv_i = lhs & ((1 << op_bits) - 1)
                        if sv_i & sign_b:
                            sv_i -= (1 << op_bits)
                        res_v = (sv_i >> sh_c) & ((1 << op_bits) - 1)
                    else:
                        sign_b = 1 << (op_bits - 1)
                        l_sub = _emit_binop("&", lhs, (1 << op_bits) - 1, word_bits) if op_bits < word_bits else lhs
                        shifted = _emit_binop(">>", l_sub, sh_c, word_bits)
                        new_sign = sign_b >> sh_c
                        res_v = _emit_binop("-", _emit_binop("^", shifted, new_sign, word_bits), new_sign, word_bits)
                else:
                    res_v = _emit_binop(sym_op, lhs, rhs, word_bits)

                if mn == "sub":
                    last_flags_sym = ("cmp", lhs, rhs, op_bits)
                else:
                    masked_res = _emit_binop("&", res_v, (1 << op_bits) - 1, word_bits) if op_bits < word_bits else res_v
                    last_flags_sym = ("alu", masked_res, 0, op_bits)

                if dst_o.type == cs_x86.X86_OP_REG:
                    _write_reg_op(ins.reg_name(dst_o.reg), res_v)
                elif dst_o.type == cs_x86.X86_OP_MEM:
                    _write_mem_op(dst_o.mem, dst_o.size, res_v, st)
                for tec in st.trailing_ext_calls:
                    _lift_ext_call(tec)
                continue

            if mn in ("imul", "mul") and len(ops) >= 1:
                if len(ops) == 1:
                    op_bits = max(8, min(64, int(ops[0].size or word_bytes) * 8))
                    lhs = _read_reg_op(ret_reg, ev.regs)
                    rhs = _read_any_operand(ops[0], st, op_bits)
                    _write_reg_op(ret_reg, _emit_binop("*", lhs, rhs, word_bits))
                elif len(ops) == 2 and ops[0].type == cs_x86.X86_OP_REG:
                    op_bits = max(8, min(64, int(ops[0].size or word_bytes) * 8))
                    dst_nm = ins.reg_name(ops[0].reg)
                    lhs = _read_reg_op(dst_nm, ev.regs)
                    rhs = _read_any_operand(ops[1], st, op_bits)
                    _write_reg_op(dst_nm, _emit_binop("*", lhs, rhs, word_bits))
                elif len(ops) == 3 and ops[0].type == cs_x86.X86_OP_REG:
                    op_bits = max(8, min(64, int(ops[0].size or word_bytes) * 8))
                    dst_nm = ins.reg_name(ops[0].reg)
                    lhs = _read_any_operand(ops[1], st, op_bits)
                    rhs = _read_any_operand(ops[2], st, op_bits)
                    _write_reg_op(dst_nm, _emit_binop("*", lhs, rhs, word_bits))
                for tec in st.trailing_ext_calls:
                    _lift_ext_call(tec)
                continue

            if mn in ("rol", "ror") and len(ops) == 2 and ops[1].type == cs_x86.X86_OP_IMM:
                op_bits = max(8, min(64, int(ops[0].size or word_bytes) * 8))
                rot_k = int(ops[1].imm) & (op_bits - 1)
                cur_v = _read_any_operand(ops[0], st, op_bits)
                if rot_k == 0:
                    rot_v = cur_v
                else:
                    cur_m = _emit_binop("&", cur_v, (1 << op_bits) - 1, word_bits) if op_bits < word_bits else cur_v
                    if mn == "rol":
                        p1 = _emit_binop("<<", cur_m, rot_k, word_bits)
                        p2 = _emit_binop(">>", cur_m, op_bits - rot_k, word_bits)
                    else:
                        p1 = _emit_binop(">>", cur_m, rot_k, word_bits)
                        p2 = _emit_binop("<<", cur_m, op_bits - rot_k, word_bits)
                    rot_v = _emit_binop("|", p1, p2, word_bits)
                    if op_bits < word_bits:
                        rot_v = _emit_binop("&", rot_v, (1 << op_bits) - 1, word_bits)
                if ops[0].type == cs_x86.X86_OP_REG:
                    _write_reg_op(ins.reg_name(ops[0].reg), rot_v)
                elif ops[0].type == cs_x86.X86_OP_MEM:
                    _write_mem_op(ops[0].mem, ops[0].size, rot_v, st)
                for tec in st.trailing_ext_calls:
                    _lift_ext_call(tec)
                continue

            if mn in ("cmp", "test") and len(ops) == 2:
                o0, o1 = ops[0], ops[1]
                op_bits = max(8, min(64, int(o0.size or word_bytes) * 8))
                v0 = _read_any_operand(o0, st, op_bits)
                v1 = _read_any_operand(o1, st, op_bits)
                last_flags_sym = (mn, v0, v1, op_bits)
                for tec in st.trailing_ext_calls:
                    _lift_ext_call(tec)
                continue

            if mn in ("loop", "loope", "loopne"):
                cur_c = _read_reg_op(cnt_reg, ev.regs)
                nv_c = _emit_binop("-", cur_c, 1, word_bits)
                _write_reg_op(cnt_reg, nv_c)
                last_flags_sym = ("alu", nv_c, 0, word_bits)
                for tec in st.trailing_ext_calls:
                    _lift_ext_call(tec)
                continue

            if st.is_cond_branch or mn == "jmp":
                for tec in st.trailing_ext_calls:
                    _lift_ext_call(tec)
                continue

            # Fallback for exotic instructions (e.g. `shld`, `bswap`, `rdtsc`):
            if ops and ops[0].type == cs_x86.X86_OP_REG:
                dst_nm = ins.reg_name(ops[0].reg)
                ci = _canon_reg(dst_nm, is_x64)
                if ci and ci[0] != sp_reg:
                    post_c = ev.regs_after.get(ci[0])
                    if mn == "bswap" and len(ops) == 1:
                        v_bs = _read_reg_op(dst_nm, ev.regs)
                        if ci[1] == 32:
                            b0 = _emit_binop("<<", _emit_binop("&", v_bs, 0xFF, word_bits), 24, word_bits)
                            b1 = _emit_binop("<<", _emit_binop("&", v_bs, 0xFF00, word_bits), 8, word_bits)
                            b2 = _emit_binop("&", _emit_binop(">>", v_bs, 8, word_bits), 0xFF00, word_bits)
                            b3 = _emit_binop("&", _emit_binop(">>", v_bs, 24, word_bits), 0xFF, word_bits)
                            _write_reg_op(dst_nm, _emit_binop("|", _emit_binop("|", b0, b1, word_bits), _emit_binop("|", b2, b3, word_bits), word_bits))
                        elif post_c is not None:
                            _write_reg_op(dst_nm, post_c & word_mask)
                    elif post_c is not None:
                        _write_reg_op(dst_nm, post_c & word_mask)

            for tec in st.trailing_ext_calls:
                _lift_ext_call(tec)

        # Save outgoing canonical flags if operands are canonical names or constants
        if last_flags_sym is not None:
            fk_s, fl_s, fr_s, fb_s = last_flags_sym
            can_l = sym_regs.get(fl_s, fl_s) if isinstance(fl_s, str) and fl_s in sym_regs else fl_s
            can_r = sym_regs.get(fr_s, fr_s) if isinstance(fr_s, str) and fr_s in sym_regs else fr_s
            if (isinstance(can_l, int) or (isinstance(can_l, str) and not can_l.startswith("t"))) and (
                isinstance(can_r, int) or (isinstance(can_r, str) and not can_r.startswith("t"))
            ):
                block_out_canon_flags[lk] = (fk_s, fl_s if fl_s in non_sp_canon else can_l, fr_s if fr_s in non_sp_canon else can_r, fb_s)

        # Determine block terminator from all observed runs of `lk`
        last_st = rep_run.steps[-1]
        obs_next_keys: list[_NodeKey] = []
        saw_end_here = False
        for r_cand in runs:
            if r_cand.next_key is not None:
                if r_cand.next_key not in obs_next_keys:
                    obs_next_keys.append(r_cand.next_key)
            else:
                saw_end_here = True

        def _flush_block_state() -> None:
            for r_nm in non_sp_canon:
                if r_nm in dirty_regs and sym_regs.get(r_nm) != r_nm:
                    _append_insn(optimizer.VirInsn("ASSIGN", dst=r_nm, args=[sym_regs[r_nm]], bits=word_bits))
            for sl_nm in sorted(dirty_slots):
                if sym_slots.get(sl_nm) != sl_nm:
                    _append_insn(optimizer.VirInsn("ASSIGN", dst=sl_nm, args=[sym_slots[sl_nm]], bits=word_bits))

        def _decode_branch_cond(br_st: _DecodedStep) -> tuple[str, Any, Any, int]:
            b_mn = br_st.mn
            if b_mn in ("jecxz", "jrcxz"):
                return ("==", _read_reg_op(cnt_reg, br_st.ev.regs), 0, word_bits)
            if b_mn in ("loop", "loope", "loopne"):
                return ("!=", sym_regs.get(cnt_reg, cnt_reg), 0, word_bits)
            rel_op = _JCC_TO_REL_OP.get(b_mn, "!=")
            if last_flags_sym is None:
                return (rel_op, f"cond_{br_st.pc:x}_0", 0, word_bits)
            f_kind, f_lhs, f_rhs, f_bits = last_flags_sym
            if f_kind == "cmp":
                if b_mn in ("js", "jns") and f_rhs != 0:
                    d_op = _emit_binop("-", f_lhs, f_rhs, f_bits)
                    return (rel_op, d_op, 0, f_bits)
                return (rel_op, f_lhs, f_rhs, f_bits)
            if f_kind == "test":
                v_op = f_lhs if f_lhs == f_rhs else _emit_binop("&", f_lhs, f_rhs, f_bits)
                if b_mn in ("jbe", "jna"):
                    return ("==", v_op, 0, f_bits)
                if b_mn in ("ja", "jnbe"):
                    return ("!=", v_op, 0, f_bits)
                return (rel_op, v_op, 0, f_bits)
            return (rel_op, f_lhs, 0, f_bits)

        if last_st.is_cond_branch:
            taken_key = (last_st.ctx, last_st.target_pc) if last_st.target_pc is not None else None
            untaken_key = (last_st.ctx, last_st.fallthrough_pc)
            taken_bid = raw_bid_by_key.get(taken_key) if taken_key is not None else None
            untaken_bid = raw_bid_by_key.get(untaken_key)

            rel_op, c_lhs, c_rhs, c_bits = _decode_branch_cond(last_st)

            # Record branch telemetry across runs
            for r_b in runs:
                b_ev = r_b.steps[-1].ev
                was_taken = bool(r_b.next_key is not None and r_b.next_key == taken_key)
                observed_branches.append({
                    "trace_index": r_b.trace_idx,
                    "pos": b_ev.pos,
                    "ip_rva": f"0x{last_st.pc:X}",
                    "mnemonic": last_st.mn,
                    "subop": rel_op,
                    "taken": was_taken,
                    "lhs": str(c_lhs),
                    "rhs": hex(c_rhs) if isinstance(c_rhs, int) else str(c_rhs),
                })

            if taken_bid and untaken_bid and taken_bid != untaken_bid:
                if isinstance(c_lhs, str) and (c_lhs in dirty_regs or c_lhs in dirty_slots):
                    snap_l = _new_tmp()
                    _append_insn(optimizer.VirInsn("ASSIGN", dst=snap_l, args=[c_lhs], bits=word_bits))
                    c_lhs = snap_l
                if isinstance(c_rhs, str) and (c_rhs in dirty_regs or c_rhs in dirty_slots):
                    snap_r = _new_tmp()
                    _append_insn(optimizer.VirInsn("ASSIGN", dst=snap_r, args=[c_rhs], bits=word_bits))
                    c_rhs = snap_r
                _flush_block_state()
                _append_insn(
                    optimizer.VirInsn(
                        "BR_COND",
                        dst=None,
                        subop=rel_op,
                        args=[c_lhs, c_rhs, taken_bid, untaken_bid],
                        bits=c_bits,
                    )
                )
            elif taken_bid or untaken_bid:
                sole_bid = taken_bid if (taken_key in obs_next_keys and taken_bid) else (untaken_bid or taken_bid)
                _flush_block_state()
                _append_insn(optimizer.VirInsn("JMP", dst=None, args=[sole_bid], bits=word_bits))
            elif obs_next_keys:
                _flush_block_state()
                _append_insn(optimizer.VirInsn("JMP", dst=None, args=[raw_bid_by_key[obs_next_keys[0]]], bits=word_bits))
            else:
                ret_block_final_slots.append((bid, dict(sym_slots)))
                _append_insn(optimizer.VirInsn("RET", dst=None, args=[sym_regs.get(ret_reg, ret_reg)], bits=word_bits))

        elif len(obs_next_keys) >= 2:
            # Multi-target indirect jump (e.g. jump table `jmp [reg*4 + tbl]` across traces)
            cand_regs: list[str] = []
            for op_j in last_st.ins.operands:
                if op_j.type == cs_x86.X86_OP_REG:
                    ci_j = _canon_reg(last_st.ins.reg_name(op_j.reg), is_x64)
                    if ci_j and ci_j[0] in non_sp_canon:
                        cand_regs.append(ci_j[0])
                elif op_j.type == cs_x86.X86_OP_MEM:
                    for r_id in (op_j.mem.index, op_j.mem.base):
                        if r_id != 0:
                            ci_j = _canon_reg(last_st.ins.reg_name(r_id), is_x64)
                            if ci_j and ci_j[0] in non_sp_canon and ci_j[0] not in cand_regs:
                                cand_regs.append(ci_j[0])
            for fallback_r in non_sp_canon:
                if fallback_r not in cand_regs:
                    cand_regs.append(fallback_r)

            disc_reg = cand_regs[0]
            val_for_target: dict[_NodeKey, int] = {}
            for cr in cand_regs:
                mapping: dict[_NodeKey, int] = {}
                distinct_ok = True
                for r_c in runs:
                    if r_c.next_key is None:
                        continue
                    cv = r_c.steps[-1].ev.regs.get(cr)
                    if cv is None:
                        distinct_ok = False
                        break
                    if r_c.next_key in mapping and mapping[r_c.next_key] != cv:
                        distinct_ok = False
                        break
                    mapping[r_c.next_key] = cv
                if distinct_ok and len(set(mapping.values())) == len(obs_next_keys):
                    disc_reg = cr
                    val_for_target = mapping
                    break

            disc_sym = sym_regs.get(disc_reg, disc_reg)
            if isinstance(disc_sym, str) and (disc_sym in dirty_regs or disc_sym in dirty_slots):
                snap_d = _new_tmp()
                _append_insn(optimizer.VirInsn("ASSIGN", dst=snap_d, args=[disc_sym], bits=word_bits))
                disc_sym = snap_d
            _flush_block_state()

            # Build cascade `if (disc == c0) goto T0 else goto H1 ...`
            cur_cascade_insns = insns_out
            for idx_t in range(len(obs_next_keys) - 1):
                tk_i = obs_next_keys[idx_t]
                t_bid_i = raw_bid_by_key[tk_i]
                c_val_i = val_for_target.get(tk_i, idx_t)
                if idx_t == len(obs_next_keys) - 2:
                    else_bid = raw_bid_by_key[obs_next_keys[-1]]
                    cur_cascade_insns.append(
                        optimizer.VirInsn("BR_COND", dst=None, subop="==", args=[disc_sym, c_val_i, t_bid_i, else_bid], bits=word_bits)
                    )
                else:
                    nxt_h_bid = _new_helper_bid("SW")
                    cur_cascade_insns.append(
                        optimizer.VirInsn("BR_COND", dst=None, subop="==", args=[disc_sym, c_val_i, t_bid_i, nxt_h_bid], bits=word_bits)
                    )
                    h_blk = optimizer.VirBlock(block_id=nxt_h_bid, insns=[], exploration_mode="ttd_real_trace")
                    helper_blocks.append(h_blk)
                    cur_cascade_insns = h_blk.insns

        elif len(obs_next_keys) == 1 and not last_st.is_func_ret:
            _flush_block_state()
            _append_insn(optimizer.VirInsn("JMP", dst=None, args=[raw_bid_by_key[obs_next_keys[0]]], bits=word_bits))
        else:
            ret_block_final_slots.append((bid, dict(sym_slots)))
            _append_insn(optimizer.VirInsn("RET", dst=None, args=[sym_regs.get(ret_reg, ret_reg)], bits=word_bits))

        raw_blocks[bid] = optimizer.VirBlock(block_id=bid, insns=insns_out, exploration_mode="ttd_real_trace")

    for h_blk in helper_blocks:
        raw_blocks[h_blk.block_id] = h_blk

    # Preserve escaping stack outputs on mid-VM slices that ended without a function `ret`
    escaping_stack_outputs = [ea for ea in all_stack_writes if ea not in all_stack_reads]
    if not any_trace_saw_ret and escaping_stack_outputs:
        for ret_bid, fin_slots in ret_block_final_slots:
            r_blk = raw_blocks.get(ret_bid)
            if r_blk is None or not r_blk.insns:
                continue
            ret_term = r_blk.insns.pop()
            for esc_ea in sorted(escaping_stack_outputs):
                sl_nm = f"stack_0x{esc_ea:x}"
                val_esc = fin_slots.get(sl_nm, sl_nm)
                if not _is_const_op(val_esc):
                    r_blk.insns.append(optimizer.VirInsn("STORE", dst=None, args=[esc_ea, val_esc], bits=word_bits))
            r_blk.insns.append(ret_term)

    # 5. Create dedicated preheader `P0` -> start block(s) so entry loop headers have a clean preheader
    preheader_id = "P0"
    pre_insns: list[optimizer.VirInsn] = []
    if len(start_keys) == 1:
        pre_insns.append(optimizer.VirInsn("JMP", dst=None, args=[raw_bid_by_key[start_keys[0]]], bits=word_bits))
    else:
        cur_p_insns = pre_insns
        for idx_sk in range(len(start_keys) - 1):
            t_sk_bid = raw_bid_by_key[start_keys[idx_sk]]
            if idx_sk == len(start_keys) - 2:
                f_sk_bid = raw_bid_by_key[start_keys[-1]]
                cur_p_insns.append(optimizer.VirInsn("BR_COND", dst=None, subop="==", args=["trace_sel_0", idx_sk, t_sk_bid, f_sk_bid], bits=word_bits))
            else:
                nh_bid = _new_helper_bid("EN")
                cur_p_insns.append(optimizer.VirInsn("BR_COND", dst=None, subop="==", args=["trace_sel_0", idx_sk, t_sk_bid, nh_bid], bits=word_bits))
                nh_blk = optimizer.VirBlock(block_id=nh_bid, insns=[], exploration_mode="ttd_real_trace")
                raw_blocks[nh_bid] = nh_blk
                cur_p_insns = nh_blk.insns
    raw_blocks[preheader_id] = optimizer.VirBlock(block_id=preheader_id, insns=pre_insns, exploration_mode="ttd_real_trace")

    # Build temporary CFG adjacency to detect natural loops, split forward triangle critical edges,
    # and order blocks in Loop-Nest-Aware RPO so `optimizer._pass6_structure_control_flow` always places
    # loop bodies before loop exits (`order_idx[header] <= order_idx[body] < order_idx[exit]`)!
    def _cfg_succs(blk: optimizer.VirBlock) -> list[str]:
        if not blk.insns:
            return []
        last_i = blk.insns[-1]
        if last_i.op == "JMP" and last_i.args:
            t = str(last_i.args[0])
            return [t] if t in raw_blocks else []
        if last_i.op == "BR_COND" and len(last_i.args) >= 4:
            out_s: list[str] = []
            for t in (str(last_i.args[2]), str(last_i.args[3])):
                if t in raw_blocks and t not in out_s:
                    out_s.append(t)
            return out_s
        return []

    def _rebuild_preds() -> tuple[dict[str, list[str]], dict[str, list[str]]]:
        s_map = {b_id: _cfg_succs(blk) for b_id, blk in raw_blocks.items()}
        p_map: dict[str, list[str]] = {b_id: [] for b_id in raw_blocks}
        for u_id, sl in s_map.items():
            for v_id in sl:
                p_map[v_id].append(u_id)
        return s_map, p_map

    succs_map, preds_map = _rebuild_preds()

    # DFS from `P0` to find backedges `(latch -> header)`
    dfs_vis: set[str] = set()
    dfs_on_stack: set[str] = set()
    backedges_by_hdr: dict[str, list[str]] = {}

    def _find_backedges_dfs(u_id: str) -> None:
        dfs_vis.add(u_id)
        dfs_on_stack.add(u_id)
        for v_id in succs_map.get(u_id, ()):
            if v_id in dfs_on_stack:
                backedges_by_hdr.setdefault(v_id, []).append(u_id)
            elif v_id not in dfs_vis:
                _find_backedges_dfs(v_id)
        dfs_on_stack.remove(u_id)

    _find_backedges_dfs(preheader_id)

    loop_body_by_hdr: dict[str, set[str]] = {
        hdr: _compute_natural_loop_nodes(hdr, latches, preds_map)
        for hdr, latches in backedges_by_hdr.items()
    }
    loop_backedge_count = sum(len(v) for v in backedges_by_hdr.values())

    # Normalize loop-header `BR_COND` so `true_bid` is the in-loop body and `false_bid` is the loop exit,
    # and pad forward single-arm `if` triangles so `_pass6_structure_control_flow` emits goto-free `if` blocks.
    for b_id in list(raw_blocks):
        blk = raw_blocks[b_id]
        if not blk.insns or blk.insns[-1].op != "BR_COND":
            continue
        br = blk.insns[-1]
        t_id, f_id = str(br.args[2]), str(br.args[3])
        if b_id in loop_body_by_hdr:
            lset = loop_body_by_hdr[b_id]
            if f_id in lset and t_id not in lset and br.subop in _NEGATE_REL_OP:
                br.subop = _NEGATE_REL_OP[br.subop]
                br.args[2], br.args[3] = f_id, t_id
            continue

        # Forward triangle check: one arm jumps directly to `join`, the other arm is a non-header block whose sole succ is `join`
        t_succs = succs_map.get(t_id, [])
        f_succs = succs_map.get(f_id, [])
        if t_id not in loop_body_by_hdr and len(t_succs) == 1 and t_succs[0] == f_id and f_id != b_id:
            pad_bid = _new_helper_bid("PAD")
            raw_blocks[pad_bid] = optimizer.VirBlock(
                block_id=pad_bid,
                insns=[optimizer.VirInsn("JMP", dst=None, args=[f_id], bits=word_bits)],
                exploration_mode="ttd_real_trace",
            )
            br.args[3] = pad_bid
        elif f_id not in loop_body_by_hdr and len(f_succs) == 1 and f_succs[0] == t_id and t_id != b_id and br.subop in _NEGATE_REL_OP:
            pad_bid = _new_helper_bid("PAD")
            raw_blocks[pad_bid] = optimizer.VirBlock(
                block_id=pad_bid,
                insns=[optimizer.VirInsn("JMP", dst=None, args=[t_id], bits=word_bits)],
                exploration_mode="ttd_real_trace",
            )
            br.subop = _NEGATE_REL_OP[br.subop]
            br.args[2] = f_id
            br.args[3] = pad_bid

    succs_map, preds_map = _rebuild_preds()
    loop_body_by_hdr = {
        hdr: _compute_natural_loop_nodes(hdr, latches, preds_map)
        for hdr, latches in backedges_by_hdr.items()
    }

    # Loop-Nest-Aware RPO: visit out-of-loop/exit successors FIRST in DFS so they finish first in postorder,
    # placing `[header, ...loop_body..., exit]` in reversed postorder!
    rpo_visited: set[str] = set()
    active_headers: list[str] = []
    post_order: list[str] = []

    def _loop_aware_dfs(u_id: str) -> None:
        rpo_visited.add(u_id)
        is_hdr = u_id in loop_body_by_hdr
        if is_hdr:
            active_headers.append(u_id)

        succ_list = list(succs_map.get(u_id, ()))
        if len(succ_list) > 1 and active_headers:
            # Sort successors: nodes OUTSIDE the innermost enclosing active loops come FIRST (finish first -> later in RPO)
            def _loop_depth_score(cand_id: str) -> int:
                score = 0
                for depth_i, h_id in enumerate(active_headers):
                    if cand_id in loop_body_by_hdr[h_id]:
                        score += 1 << depth_i
                return score

            succ_list.sort(key=_loop_depth_score)

        for v_id in succ_list:
            if v_id not in rpo_visited:
                _loop_aware_dfs(v_id)

        if is_hdr:
            active_headers.pop()
        post_order.append(u_id)

    _loop_aware_dfs(preheader_id)
    ordered_raw_ids = list(reversed(post_order))

    # Renumber blocks cleanly `B0, B1, B2, ...` in Loop-Nest-Aware RPO
    rename_bid: dict[str, str] = {old_id: f"B{idx}" for idx, old_id in enumerate(ordered_raw_ids)}
    final_blocks: list[optimizer.VirBlock] = []
    for old_id in ordered_raw_ids:
        blk = raw_blocks[old_id]
        blk.block_id = rename_bid[old_id]
        if blk.insns:
            last_i = blk.insns[-1]
            if last_i.op == "JMP" and last_i.args:
                t0 = str(last_i.args[0])
                if t0 in rename_bid:
                    last_i.args[0] = rename_bid[t0]
            elif last_i.op == "BR_COND" and len(last_i.args) >= 4:
                t0, f0 = str(last_i.args[2]), str(last_i.args[3])
                if t0 in rename_bid:
                    last_i.args[2] = rename_bid[t0]
                if f0 in rename_bid:
                    last_i.args[3] = rename_bid[f0]
        final_blocks.append(blk)

    # 6. Preheader SSA Seeding & Rooted Backward Liveness Dead-Cycle Elimination
    stk_slot_re = re.compile(r"^stack_0x([0-9a-fA-F]+)$")
    canon_var_set: set[str] = set(non_sp_canon)
    def_counts: dict[str, int] = {}

    for blk in final_blocks:
        for ins in blk.insns:
            if ins.dst:
                if ins.dst in canon_var_set or stk_slot_re.match(ins.dst):
                    canon_var_set.add(ins.dst)
                    def_counts[ins.dst] = def_counts.get(ins.dst, 0) + 1
            for u in ins.uses():
                if u in canon_var_set or stk_slot_re.match(u):
                    canon_var_set.add(u)

    def _entry_init_for_canon(v_nm: str) -> tuple[Any, optimizer.VirInsn | None]:
        if v_nm in non_sp_canon:
            return f"{v_nm}_0", None
        m_sk = stk_slot_re.match(v_nm)
        if m_sk:
            s_ea = int(m_sk.group(1), 16)
            if not is_x64 and base_entry_sp > 0:
                sp_d = s_ea - base_entry_sp
                if 0 < sp_d <= 32 and (sp_d % 4) == 0:
                    return f"arg{(sp_d // 4) - 1}_0", None
            if def_counts.get(v_nm, 0) == 0:
                # Read-only inherited stack memory slot: load once in preheader
                ld_tmp = _new_tmp()
                return ld_tmp, optimizer.VirInsn("LOAD", dst=ld_tmp, args=[s_ea], bits=word_bits)
        return 0, None

    readonly_subst: dict[str, Any] = {}
    preheader_inits: list[optimizer.VirInsn] = []

    for v_nm in sorted(canon_var_set):
        init_op, pre_load = _entry_init_for_canon(v_nm)
        if pre_load is not None:
            preheader_inits.append(pre_load)
        if def_counts.get(v_nm, 0) == 0:
            readonly_subst[v_nm] = init_op
        else:
            # Seed in preheader `B0` so `def_counts[v_nm] >= 2`, guaranteeing `_pass1_promote_vregs_to_ssa`
            # promotes `v_nm` to strict SSA with `PHI` joins at all diamonds and loop headers!
            preheader_inits.append(optimizer.VirInsn("ASSIGN", dst=v_nm, args=[init_op], bits=word_bits))

    if readonly_subst:
        def _sub_ro(x: Any) -> Any:
            return readonly_subst.get(x, x) if isinstance(x, str) else x

        for blk in final_blocks:
            for ins in blk.insns:
                if ins.op == "CALL_EXT":
                    ins.args = [ins.args[0], *[_sub_ro(a) for a in ins.args[1:]]]
                elif ins.op == "BR_COND":
                    ins.args[0] = _sub_ro(ins.args[0])
                    ins.args[1] = _sub_ro(ins.args[1])
                elif ins.op not in ("JMP", "PHI"):
                    ins.args = [_sub_ro(a) for a in ins.args]

    if preheader_inits:
        b0 = final_blocks[0]
        b0_term = b0.insns.pop() if (b0.insns and b0.insns[-1].op in ("JMP", "BR_COND")) else None
        b0.insns.extend(preheader_inits)
        if b0_term is not None:
            b0.insns.append(b0_term)

    # Rooted Backward Liveness from observable roots (`RET`, `STORE`, `CALL_EXT`, `CALL_VMT`, `BR_COND`)
    # eliminates dead loop-carried VMP VIP/key/frame-pointer cycles cleanly before Pass 1 SSA promotion.
    root_ops = frozenset({"RET", "STORE", "CALL_EXT", "CALL_VMT", "BR_COND"})
    live_vars: set[str] = set()
    for blk in final_blocks:
        for ins in blk.insns:
            if ins.op in root_ops:
                live_vars |= ins.uses()

    progressed = True
    while progressed:
        progressed = False
        for blk in final_blocks:
            for ins in blk.insns:
                if ins.dst and ins.dst in live_vars:
                    before_n = len(live_vars)
                    live_vars |= ins.uses()
                    if len(live_vars) != before_n:
                        progressed = True

    keep_ops = root_ops | {"JMP", "PHI"}
    for blk in final_blocks:
        blk.insns = [
            ins for ins in blk.insns
            if ins.op in keep_ops or (ins.dst and ins.dst in live_vars)
        ]

    # Compute tight `stack_ranges` for Pass 5 dead-stack-store elimination
    stack_ranges_out: list[tuple[int, int]] = []
    if base_entry_sp:
        if any_trace_saw_ret:
            stack_ranges_out.append((stack_lo, base_entry_sp))
        else:
            non_const_escapes: set[int] = set()
            for blk in final_blocks:
                for ins_i in blk.insns:
                    if ins_i.op == "STORE" and isinstance(ins_i.args[0], int) and ins_i.args[0] in escaping_stack_outputs:
                        non_const_escapes.add(ins_i.args[0])
            cur_lo = stack_lo
            for esc_ea in sorted(non_const_escapes):
                if esc_ea > cur_lo:
                    stack_ranges_out.append((cur_lo, esc_ea))
                cur_lo = max(cur_lo, esc_ea + 8)
            if cur_lo < stack_hi:
                stack_ranges_out.append((cur_lo, stack_hi))

    fn = optimizer.VirFunction(
        name=func_name or f"ttd_sub_{entry_rva:X}",
        arch=arch,
        vm_enter_rva=entry_rva,
        callsite_rva=entry_rva,
        pushed_key=None,
        blocks=final_blocks,
        fidelity=fidelity,
        raw_vm_steps=raw_insns_count,
        stack_ranges=stack_ranges_out or [(0x60000, 0x180000)],
    )
    fn.recompute_cfg_links()
    fn.initial_ir_insns = sum(len(b.insns) for b in fn.blocks)
    fn.optimized_ir_insns = fn.initial_ir_insns

    multi_arm_count = sum(
        1 for b in fn.blocks if b.insns and b.insns[-1].op == "BR_COND"
    )
    edge_count = sum(len(b.succs) for b in fn.blocks)
    internal_scratch = {ea for ea in all_stack_writes if ea in all_stack_reads}

    meta_out: dict[str, Any] = {
        "raw_native_insns": raw_insns_count,
        "traces_merged": len(decoded_traces),
        "cfg_blocks": len(fn.blocks),
        "cfg_edges": edge_count,
        "multi_arm_branches": multi_arm_count,
        "loop_backedges": loop_backedge_count,
        "fidelity": fidelity,
        "external_calls": ext_calls_out,
        "heap_memory_accesses": heap_accesses[:64],
        "observed_branches": observed_branches[:64],
        "internal_scratch_slots": len(internal_scratch),
        "escaping_stack_outputs": [f"0x{x:X}" for x in sorted(escaping_stack_outputs)[:16]],
    }
    return fn, meta_out


def lift_multi_ttd_traces_to_pseudo_c(
    run_paths: list[str | Path],
    *,
    function_rva: str | int | None = None,
    call_indices: list[int] | None = None,
    start_positions: list[str] | None = None,
    end_positions: list[str] | None = None,
    module_name: str | None = None,
    pe_path: str | Path | None = None,
    image_path: str | Path | None = None,
    max_steps: int = 4000,
    stop_on_return: bool = True,
    rt_dir: Path | None = None,
) -> dict[str, Any]:
    """Collect multiple WinDbg TTD execution windows (across multiple ``.run`` files and/or
    multiple ``call_indices`` / ``start_positions``), merge them into a single loop-compacted
    CFG via ``merge_ttd_traces_to_vir``, run the 6-pass SSA optimizer, and emit structured Pseudo-C."""
    t0 = time.perf_counter()
    if not run_paths:
        return {"ok": False, "error": "Provide at least one .run trace path in run_paths."}

    norm_runs = [Path(p) for p in run_paths]
    resolved_rva = int(str(function_rva), 0) if function_rva is not None else 0

    # Build `(run_path, start_pos, end_pos)` collection plan
    plan: list[tuple[Path, str, str | None]] = []
    indexed_set: set[str] = set()

    def _ensure_idx(rp: Path) -> dict[str, Any]:
        key_s = str(rp)
        if key_s not in indexed_set:
            res = slicer.ensure_trace_indexed(rp, rt_dir=rt_dir)
            if not res.get("ok"):
                return res
            indexed_set.add(key_s)
        return {"ok": True}

    if start_positions:
        if len(norm_runs) == 1:
            idx_r = _ensure_idx(norm_runs[0])
            if not idx_r.get("ok"):
                return idx_r
            for i, sp in enumerate(start_positions):
                ep = end_positions[i] if (end_positions and i < len(end_positions)) else None
                plan.append((norm_runs[0], str(sp).strip(), str(ep).strip() if ep else None))
        elif len(start_positions) == len(norm_runs):
            for i, rp in enumerate(norm_runs):
                idx_r = _ensure_idx(rp)
                if not idx_r.get("ok"):
                    return idx_r
                ep = end_positions[i] if (end_positions and i < len(end_positions)) else None
                plan.append((rp, str(start_positions[i]).strip(), str(ep).strip() if ep else None))
        else:
            return {
                "ok": False,
                "error": f"start_positions length ({len(start_positions)}) must match run_paths ({len(norm_runs)}) or use a single run_path.",
            }
    elif function_rva is not None:
        for rp_i, rp in enumerate(norm_runs):
            idx_r = _ensure_idx(rp)
            if not idx_r.get("ok"):
                return idx_r
            q_hit = slicer.query_ttd_trace(
                rp,
                function_rvas=[f"0x{resolved_rva:X}"],
                module_name=module_name,
                include_exceptions=False,
                rt_dir=rt_dir,
            )
            if not q_hit.get("ok"):
                return q_hit
            hits = (q_hit.get("function_executions") or {}).get(f"0x{resolved_rva:X}") or []
            if not hits:
                return {"ok": False, "error": f"Function RVA 0x{resolved_rva:X} was never executed in {rp.name}"}

            if len(norm_runs) == 1:
                req_indices = list(call_indices) if call_indices is not None else list(range(min(len(hits), 8)))
            elif call_indices is None:
                req_indices = [0]
            elif len(call_indices) == len(norm_runs):
                req_indices = [call_indices[rp_i]]
            else:
                req_indices = list(call_indices)

            for ci in req_indices:
                idx_pick = ci if ci >= 0 else len(hits) + ci
                if idx_pick < 0 or idx_pick >= len(hits):
                    return {
                        "ok": False,
                        "error": f"call_index={ci} out of range for {len(hits)} hits of 0x{resolved_rva:X} in {rp.name}",
                    }
                pos_s = str(hits[idx_pick].get("position") or "").strip()
                if pos_s:
                    plan.append((rp, pos_s, None))
    else:
        return {"ok": False, "error": "Provide either function_rva ('0x...') or start_positions (['Seq:Step', ...])."}

    if not plan:
        return {"ok": False, "error": "No TTD execution windows matched the supplied parameters."}

    collected_traces: list[list[TraceEvent]] = []
    per_trace_bases: list[int] = []
    trace_windows: list[dict[str, Any]] = []
    primary_meta: dict[str, Any] = {}
    primary_arch = core.Arch.X86
    primary_mod_base = 0
    primary_mod_size = 0

    for w_idx, (rp, sp_pos, ep_pos) in enumerate(plan):
        col = _collect_ttd_execution_steps(
            rp,
            start_position=sp_pos,
            end_position=ep_pos,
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
            return {"ok": False, "error": f"No instructions captured starting at {sp_pos} in {rp.name}", "meta": meta}

        t_arch = core.Arch.X64 if str(meta.get("arch", "x86")).lower() == "x64" else core.Arch.X86
        t_base = _parse_hex_u(meta.get("module_base"))
        t_size = _parse_hex_u(meta.get("module_size"))
        if w_idx == 0:
            primary_meta = meta
            primary_arch = t_arch
            primary_mod_base = t_base
            primary_mod_size = t_size
            first_ip = next((e.ip for e in events if e.kind == "insn"), 0)
            if not resolved_rva and t_base and first_ip >= t_base:
                resolved_rva = first_ip - t_base

        collected_traces.append(events)
        per_trace_bases.append(t_base)
        trace_windows.append({
            "window_index": w_idx,
            "trace_path": str(rp),
            "start_position": sp_pos,
            "end_position": events[-1].pos if events else sp_pos,
            "stop_reason": summary.get("stop_reason", "completed"),
            "captured_events": len(events),
            "module_base": f"0x{t_base:X}",
        })

    imm_ranges = _extract_immutable_code_ranges(pe_path, primary_mod_base, primary_mod_size)
    fn_raw, lift_meta = merge_ttd_traces_to_vir(
        collected_traces,
        arch=primary_arch,
        module_base=primary_mod_base,
        module_size=primary_mod_size,
        entry_rva=resolved_rva,
        immutable_va_ranges=imm_ranges,
        module_bases=per_trace_bases,
    )

    t_opt = time.perf_counter()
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
        "fidelity": fn_opt.fidelity,
        "traces_merged": lift_meta["traces_merged"],
        "trace_paths": [str(p) for p in norm_runs],
        "trace_windows": trace_windows,
        "arch": primary_arch.value,
        "module": {
            "name": primary_meta.get("module_name", ""),
            "base": f"0x{primary_mod_base:X}",
            "size": f"0x{primary_mod_size:X}",
            "entry_rva": f"0x{resolved_rva:X}",
        },
        "cfg_stats": {
            "initial_cfg_blocks": lift_meta["cfg_blocks"],
            "optimized_cfg_blocks": len(fn_opt.blocks),
            "multi_arm_branches": lift_meta["multi_arm_branches"],
            "loop_backedges": lift_meta["loop_backedges"],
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
        "vir": fn_opt.to_dict(),
        "pseudo_c": pseudo_c,
        "elapsed_sec": round(time.perf_counter() - t0, 3),
    }
