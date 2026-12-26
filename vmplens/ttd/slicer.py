"""Automated TTD backward data-flow slicer & Unicorn context exporter for ``vmplens.ttd``.

Implements index-accelerated reverse taint tracking across CRT formatting routines,
native frames, and VMProtect virtual-stack / virtual-register handlers without touching
target memory or tripping hardware breakpoint alignment restrictions:

  1. ``query_ttd_trace``: Ensures ``.idx`` creation, queries ``TTD.Calls`` and ``TTD.Memory``,
     and inspects CPU/memory state at arbitrary ``Seq:Step`` coordinates.
  2. ``backward_slice``: Starting from a high-level sink (e.g. ``user32!MessageBoxW`` with
     UTF-16 substring ``"39"``) or an explicit ``(position, address, size)``, iteratively
     queries ``TTD.Memory(..., "w")`` backwards in time and applies 4 Capstone-guided taint
     transfer rules:
       - **Rule A (Memory-to-Memory Copy)**: ``mov reg, [src]; mov [dst], reg`` / ``movs``
         (penetrates ``ucrtbase!memcpy`` and struct copies).
       - **Rule B (Printf/vswprintf Format Stack Arg)**: Detects CRT integer-to-digit loops
         (``+ 0x30``) and scans the active stack frame for a format string (``%lu``/``%d``/``%x``)
         followed by the matching ``va_list`` integer argument slot.
       - **Rule C (VMProtect VReg / VSP Spill & Pop)**: Penetrates ``mov reg, [esp+idx];
         mov [edi], reg`` (``vPushReg``) and cross-handler ``VSP`` pops via preceding stack
         ``TTD.Memory(..., "r")`` value matching.
       - **Rule D (Heap / MMIO Origin Terminal)**: Stops when ``mov/movzx/movsx reg, [ptr]``
         reads a heap/MMIO address with no prior writes in the trace, and automatically
         aggregates sibling ``TTD.Memory(..., "rw")`` events on the surrounding object!
  3. ``extract_vm_context``: Exports registers + stack + referenced heap pages at any TTD
     position into ``emulate._parse_json_context``'s exact ``{"registers", "memory_pages"}``
     JSON schema so ``vmp_decompile`` / ``vmp_emulate`` can run with real runtime state.
"""

from __future__ import annotations

from pathlib import Path
import re
import struct
import time
from typing import Any

import capstone

from . import runtime_env


_POS_RE = re.compile(r"\b([0-9A-Fa-f]+):([0-9A-Fa-f]+)\b")
_STRICT_POS_RE = re.compile(r"^[0-9A-Fa-f]{1,16}:[0-9A-Fa-f]{1,16}$")
_STRICT_SYM_RE = re.compile(r"^[A-Za-z0-9_*!?.\-:@$]+$")
_STRICT_ADDR_RE = re.compile(r"^(?:0[xX])?[0-9A-Fa-f`]{1,18}$")
_STRICT_MODE_RE = re.compile(r"^[rweRWE]{1,4}$")
_REG_KV_RE = re.compile(r"\b([a-z0-9]{2,4})=([0-9a-fA-F`]+)\b")


def _validate_ttd_pos(pos: str, *, field: str = "position") -> str:
    s = str(pos or "").strip()
    if not _STRICT_POS_RE.match(s):
        raise ValueError(f"Invalid TTD {field!r} coordinate: {pos!r} (expected hex 'Seq:Step')")
    return s


def _validate_ttd_symbol(sym: str, *, field: str = "symbol") -> str:
    s = str(sym or "").strip()
    if not s or len(s) > 256 or not _STRICT_SYM_RE.match(s):
        raise ValueError(f"Invalid TTD {field!r} pattern: {sym!r}")
    return s


def _validate_ttd_addr(raw_addr: str | int, *, field: str = "address") -> str:
    if isinstance(raw_addr, int):
        if raw_addr < 0:
            raise ValueError(f"Negative TTD {field!r}: {raw_addr}")
        return f"0x{raw_addr:X}"
    s = str(raw_addr or "").strip()
    if not s or not _STRICT_ADDR_RE.match(s):
        raise ValueError(f"Invalid TTD {field!r}: {raw_addr!r} (expected hex address)")
    val = int(s.replace("`", ""), 16)
    return f"0x{val:X}"


def _validate_ttd_mode(mode: str | None) -> str:
    s = str(mode or "rw").strip().lower()
    if not _STRICT_MODE_RE.match(s):
        raise ValueError(f"Invalid TTD memory mode: {mode!r} (allowed characters: r, w, e)")
    # Deduplicate preserving order
    return "".join(dict.fromkeys(s))


def _pos_to_tuple(pos: str) -> tuple[int, int]:
    m = _POS_RE.search(str(pos or ""))
    if not m:
        return (0, 0)
    return (int(m.group(1), 16), int(m.group(2), 16))


def _dx_mem_before_expr(start_va: int, end_va: int, mode: str, before_pos: str, *, inclusive: bool = False) -> str:
    """Build a WinDbg ``dx`` LINQ query filtered strictly before (or ``<=``) ``before_pos`` and
    reversed so index ``[0]`` is always the latest event, immune to ``dx``'s 100-item display cap."""
    seq, step = _pos_to_tuple(before_pos)
    if seq > 0:
        cmp_op = "<=" if inclusive else "<"
        pred = f"x.TimeStart.Sequence < 0x{seq:X} || (x.TimeStart.Sequence == 0x{seq:X} && x.TimeStart.Steps {cmp_op} 0x{step:X})"
        return f'dx -r2 @$cursession.TTD.Memory(0x{start_va:X}, 0x{end_va:X}, "{mode}").Where(x => {pred}).Reverse()'
    return f'dx -r2 @$cursession.TTD.Memory(0x{start_va:X}, 0x{end_va:X}, "{mode}").Reverse()'


def _parse_dx_blocks(text: str) -> list[dict[str, str]]:
    """Parse ``dx -r2 @$cursession.TTD.Calls/Memory(...)`` output into dicts."""
    items: list[dict[str, str]] = []
    cur: dict[str, str] | None = None
    for raw_ln in (text or "").splitlines():
        ln = raw_ln.rstrip()
        if re.match(r"^\s*\[0x[0-9a-fA-F]+\]", ln):
            if cur:
                items.append(cur)
            cur = {}
            continue
        if cur is not None:
            m = re.match(r"^\s*([A-Za-z0-9_]+)\s*:\s*(.+?)\s*$", ln)
            if m:
                cur[m.group(1)] = m.group(2)
    if cur:
        items.append(cur)
    return items


def _parse_registers(text: str) -> dict[str, int]:
    regs: dict[str, int] = {}
    for m in _REG_KV_RE.finditer(text or ""):
        k = m.group(1).lower()
        v_s = m.group(2).replace("`", "")
        try:
            regs[k] = int(v_s, 16)
        except ValueError:
            pass
    return regs


def _parse_db_bytes(text: str) -> tuple[int | None, bytes]:
    """Parse WinDbg ``db <addr> L<n>`` hex output into ``(start_va, raw_bytes)``."""
    base_va: int | None = None
    out = bytearray()
    for ln in (text or "").splitlines():
        # Example: `0229eda8  4d 00 52 00 54 00 20 00-43 00 61 00 72 00 64 00  M.R.T...`
        m = re.match(r"^\s*([0-9a-fA-F`]{6,17})\s+((?:[0-9a-fA-F]{2}[-\s])+)", ln)
        if not m:
            continue
        if base_va is None:
            base_va = int(m.group(1).replace("`", ""), 16)
        hex_part = m.group(2)[:48]
        for b_tok in re.findall(r"\b[0-9a-fA-F]{2}\b", hex_part):
            out.append(int(b_tok, 16))
    return base_va, bytes(out)


def _parse_hex_safe(raw: Any, default: int = 0) -> int:
    """Parse a hex integer tolerating WinDbg 64-bit backtick separators (``00007ff7`12345678``)."""
    if isinstance(raw, int):
        return raw
    s = str(raw or "").strip().replace("`", "")
    if not s:
        return default
    try:
        return int(s, 16)
    except ValueError:
        try:
            return int(s, 0)
        except ValueError:
            return default


def _is_x64_regs(regs: dict[str, int]) -> bool:
    return any(k in regs for k in ("rip", "rsp", "rax", "rcx", "rdx", "r8", "r9"))


def _parse_dd_dwords(text: str) -> list[tuple[int, int]]:
    """Parse WinDbg ``dd <addr> L<n>`` output into ``[(slot_va, dword_val), ...]``."""
    slots: list[tuple[int, int]] = []
    for ln in (text or "").splitlines():
        m = re.match(r"^\s*([0-9a-fA-F`]{6,17})\s+(.+)$", ln)
        if not m:
            continue
        row_va = int(m.group(1).replace("`", ""), 16)
        vals = re.findall(r"\b[0-9a-fA-F]{8}\b", m.group(2))
        for i, v_hex in enumerate(vals[:4]):
            slots.append((row_va + i * 4, int(v_hex, 16)))
    return slots


def _parse_dq_qwords(text: str) -> list[tuple[int, int]]:
    """Parse WinDbg ``dq <addr> L<n>`` output into ``[(slot_va, qword_val), ...]``."""
    slots: list[tuple[int, int]] = []
    for ln in (text or "").splitlines():
        m = re.match(r"^\s*([0-9a-fA-F`]{6,17})\s+(.+)$", ln)
        if not m:
            continue
        row_va = int(m.group(1).replace("`", ""), 16)
        vals = re.findall(r"\b([0-9a-fA-F]{8}`[0-9a-fA-F]{8}|[0-9a-fA-F]{16})\b", m.group(2))
        for i, v_hex in enumerate(vals[:2]):
            slots.append((row_va + i * 8, int(v_hex.replace("`", ""), 16)))
    return slots


def _format_module_offset(ip: int, mod_bases_int: list[tuple[str, int]]) -> str:
    best_nm = ""
    best_off = ip
    for nm, b_va in mod_bases_int:
        if b_va <= ip < b_va + 0x08000000:
            off = ip - b_va
            if not best_nm or off < best_off:
                best_nm = nm
                best_off = off
    return f"{best_nm}+0x{best_off:X}" if best_nm else f"0x{ip:X}"


def _eval_x86_mem_operand(op_str: str, regs: dict[str, int]) -> int | None:
    """Evaluate a Capstone x86/x64 ``[...]`` memory operand against live ``regs``."""
    m = re.search(r"\[([^\]]+)\]", op_str.lower())
    if not m:
        return None
    expr = m.group(1).strip()
    total = 0
    # Tokenize signed terms `+ term` / `- term`
    for tok_m in re.finditer(r"([+\-]?)\s*([a-z0-9_]+(?:\*[1248])?)", expr):
        sign = -1 if tok_m.group(1) == "-" else 1
        term = tok_m.group(2).strip()
        if not term:
            continue
        if "*" in term:
            r_part, sc_part = term.split("*", 1)
            rv = regs.get(r_part)
            if rv is None:
                return None
            total += sign * rv * int(sc_part, 0)
        elif term.startswith("0x") or term.isdigit():
            total += sign * int(term, 0)
        else:
            rv = regs.get(term)
            if rv is None:
                return None
            total += sign * rv
    mask = 0xFFFFFFFFFFFFFFFF if "rip" in regs or "rsp" in regs else 0xFFFFFFFF
    return total & mask


def _reg_family(reg_name: str) -> str:
    r = reg_name.strip().lower()
    for fam, members in (
        ("a", ("rax", "eax", "ax", "al", "ah")),
        ("b", ("rbx", "ebx", "bx", "bl", "bh")),
        ("c", ("rcx", "ecx", "cx", "cl", "ch")),
        ("d", ("rdx", "edx", "dx", "dl", "dh")),
        ("si", ("rsi", "esi", "si", "sil")),
        ("di", ("rdi", "edi", "di", "dil")),
        ("bp", ("rbp", "ebp", "bp", "bpl")),
        ("sp", ("rsp", "esp", "sp", "spl")),
        ("r8", ("r8", "r8d", "r8w", "r8b")),
        ("r9", ("r9", "r9d", "r9w", "r9b")),
        ("r10", ("r10", "r10d", "r10w", "r10b")),
        ("r11", ("r11", "r11d", "r11w", "r11b")),
        ("r12", ("r12", "r12d", "r12w", "r12b")),
        ("r13", ("r13", "r13d", "r13w", "r13b")),
        ("r14", ("r14", "r14d", "r14w", "r14b")),
        ("r15", ("r15", "r15d", "r15w", "r15b")),
    ):
        if r in members:
            return fam
    return r


def ensure_trace_indexed(run_path: str | Path, *, rt_dir: Path | None = None) -> dict[str, Any]:
    trace_p = Path(run_path).expanduser().resolve()
    idx_p = trace_p.with_suffix(".idx")
    if idx_p.is_file() and idx_p.stat().st_size > 0:
        return {"ok": True, "indexed": True, "idx_path": str(idx_p), "cached": True}
    res = runtime_env.run_hermetic_wds(trace_p, ["!index"], rt_dir=rt_dir, timeout_sec=120.0)
    ok = idx_p.is_file() and idx_p.stat().st_size > 0
    return {
        "ok": ok,
        "indexed": ok,
        "idx_path": str(idx_p) if ok else "",
        "cached": False,
        "cdb_output": (res.get("sections") or [""])[0][-1000:],
    }


def _build_time_window_pred(var_name: str, time_start: str | None, time_end: str | None) -> str:
    clauses: list[str] = []
    if time_start:
        s_seq, s_stp = _pos_to_tuple(time_start)
        if s_seq > 0:
            clauses.append(
                f"({var_name}.TimeStart.Sequence > 0x{s_seq:X} || "
                f"({var_name}.TimeStart.Sequence == 0x{s_seq:X} && {var_name}.TimeStart.Steps >= 0x{s_stp:X}))"
            )
    if time_end:
        e_seq, e_stp = _pos_to_tuple(time_end)
        if e_seq > 0:
            clauses.append(
                f"({var_name}.TimeStart.Sequence < 0x{e_seq:X} || "
                f"({var_name}.TimeStart.Sequence == 0x{e_seq:X} && {var_name}.TimeStart.Steps <= 0x{e_stp:X}))"
            )
    return " && ".join(clauses)


def _parse_lifetime_block(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    m_min = re.search(r"MinPosition\s*:\s*([0-9A-Fa-f]+:[0-9A-Fa-f]+)", text or "")
    m_max = re.search(r"MaxPosition\s*:\s*([0-9A-Fa-f]+:[0-9A-Fa-f]+)", text or "")
    if m_min:
        out["min_position"] = m_min.group(1)
    if m_max:
        out["max_position"] = m_max.group(1)
    return out


def _parse_exception_events(text: str, mod_bases_int: list[tuple[str, int]]) -> list[dict[str, Any]]:
    raw_items = _parse_dx_blocks(text)
    events: list[dict[str, Any]] = []
    for it in raw_items:
        pos = it.get("Position", "").split()[0].strip()
        code_s = it.get("Code", "").strip()
        pc_s = it.get("ProgramCounter", "").strip()
        ex_type = it.get("Type", "Exception").strip()
        if not code_s and "Exception" in it:
            m_hdr = re.search(r"Exception\s+(0x[0-9A-Fa-f]+).*?PC:\s*(0x[0-9A-Fa-f]+)", it["Exception"], re.I)
            if m_hdr:
                code_s = m_hdr.group(1)
                pc_s = m_hdr.group(2)
        pc_int = int(pc_s.replace("`", ""), 16) if pc_s.startswith(("0x", "0X")) else 0
        events.append({
            "position": pos,
            "exception_type": ex_type,
            "exception_code": code_s,
            "pc": f"0x{pc_int:X}" if pc_int else pc_s,
            "symbol": _format_module_offset(pc_int, mod_bases_int) if pc_int else pc_s,
        })
    return events


def query_ttd_trace(
    run_path: str | Path,
    *,
    calls: list[str] | None = None,
    memory_ranges: list[dict[str, Any]] | None = None,
    function_rvas: list[str] | None = None,
    module_name: str | None = None,
    time_start: str | None = None,
    time_end: str | None = None,
    position: str | None = None,
    positions: list[str] | None = None,
    dump_addresses: list[str] | None = None,
    include_exceptions: bool = True,
    compare_run_path: str | Path | None = None,
    rt_dir: Path | None = None,
) -> dict[str, Any]:
    """Run structured non-blocking TTD queries (`TTD.Calls`, `TTD.Memory`, symbol-less `function_rvas`
    execute sweeps, `Lifetime` + `Exception` events, multi-position snapshots, and two-trace diffing)."""
    idx_res = ensure_trace_indexed(run_path, rt_dir=rt_dir)
    if not idx_res.get("ok"):
        return idx_res

    cmds: list[str] = []
    tags: list[tuple[str, Any]] = []

    if include_exceptions:
        cmds.append("dx -r2 @$cursession.Processes.First().TTD.Lifetime")
        tags.append(("lifetime", "lifetime"))
        cmds.append('dx -r3 @$cursession.Processes.First().TTD.Events.Where(e => e.Type == "Exception")')
        tags.append(("exceptions", "exceptions"))

    try:
        if time_start:
            _validate_ttd_pos(time_start, field="time_start")
        if time_end:
            _validate_ttd_pos(time_end, field="time_end")

        tw_call_pred = _build_time_window_pred("c", time_start, time_end)
        for sym in calls or []:
            clean_sym = _validate_ttd_symbol(sym, field="call")
            base_q = f'@$cursession.TTD.Calls("{clean_sym}")'
            if tw_call_pred:
                base_q += f".Where(c => {tw_call_pred})"
            cmds.append(f"dx -r2 {base_q}")
            tags.append(("call", clean_sym))

        tw_mem_pred = _build_time_window_pred("m", time_start, time_end)
        for mr in memory_ranges or []:
            s_va = _validate_ttd_addr(mr.get("start") if mr.get("start") is not None else "0", field="memory_range.start")
            e_va = _validate_ttd_addr(mr.get("end") if mr.get("end") is not None else s_va, field="memory_range.end")
            mode = _validate_ttd_mode(mr.get("mode"))
            base_m = f'@$cursession.TTD.Memory({s_va}, {e_va}, "{mode}")'
            if tw_mem_pred:
                base_m += f".Where(m => {tw_mem_pred})"
            cmds.append(f"dx -r2 {base_m}")
            tags.append(("mem", f"{s_va}..{e_va}:{mode}"))

        # Symbol-less internal function RVA execution tracing via `TTD.Memory(..., "e")`
        parsed_fn_rvas: list[int] = []
        for raw_r in function_rvas or []:
            s_r = str(raw_r).strip()
            if s_r:
                parsed_fn_rvas.append(int(s_r, 0))
        if parsed_fn_rvas:
            mod_clean = re.sub(r"[^A-Za-z0-9_.-]", "", str(module_name or "").strip().lower())
            if mod_clean:
                stem_only = Path(mod_clean).stem
                s_variants = list(dict.fromkeys([stem_only.lower(), stem_only.capitalize(), stem_only.upper()]))
                name_or = " || ".join(f'x.Name.Contains("{sv}")' for sv in s_variants if sv)
                mod_expr = f"@$cursession.Processes.First().Modules.Where(x => {name_or}).First().BaseAddress"
            else:
                mod_expr = "@$cursession.Processes.First().Modules.First().BaseAddress"

            # Query each RVA as a tight 1-byte `TTD.Memory(addr, addr+1, "e")` index lookup!
            # Spanning distant RVAs into `[min, max]` scans millions of unrelated hot code hits.
            unique_rvas = sorted(set(parsed_fn_rvas))
            cmds.append(f"dx @$b = {mod_expr}")
            tags.append(("fn_base", None))
            for r_one in unique_rvas:
                base_e = f'@$cursession.TTD.Memory(@$b + 0x{r_one:X}, @$b + 0x{r_one + 1:X}, "e")'
                if tw_mem_pred:
                    base_e += f".Where(m => {tw_mem_pred})"
                cmds.append(f"dx -r2 {base_e}")
                tags.append(("fn_exec", r_one))

        all_positions: list[str] = []
        if position and str(position).strip():
            all_positions.append(_validate_ttd_pos(str(position).strip(), field="position"))
        for p_it in positions or []:
            ps = str(p_it or "").strip()
            if ps:
                clean_ps = _validate_ttd_pos(ps, field="positions")
                if clean_ps not in all_positions:
                    all_positions.append(clean_ps)

        clean_dump_addrs = [_validate_ttd_addr(da, field="dump_addresses") for da in (dump_addresses or [])]
        for pos_str in all_positions[:20]:
            cmds.append(f"!tt {pos_str}\nr\nu @$ip L10\ndd @$csp L18")
            tags.append(("pos", pos_str))
            for da in clean_dump_addrs:
                cmds.append(f"db {da} L60")
                tags.append(("dump", f"{pos_str}@{da}" if len(all_positions) > 1 else da))
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}

    if not cmds:
        cmds.append("r")
        tags.append(("init", "r"))

    wds_res = runtime_env.run_hermetic_wds(run_path, cmds, rt_dir=rt_dir, timeout_sec=75.0)
    if not wds_res.get("ok"):
        return wds_res

    mod_bases = wds_res.get("module_bases") or {}
    mod_bases_int = [(k, int(v, 16)) for k, v in mod_bases.items()]
    main_base_int = mod_bases_int[0][1] if mod_bases_int else 0
    if module_name:
        m_stem = Path(str(module_name)).stem.lower()
        for k_m, b_v in mod_bases_int:
            if m_stem in k_m:
                main_base_int = b_v
                break

    lifetime_out: dict[str, str] = {}
    exceptions_out: list[dict[str, Any]] = []
    call_results: dict[str, list[dict[str, str]]] = {}
    mem_results: dict[str, list[dict[str, str]]] = {}
    fn_exec_hits: dict[str, list[dict[str, str]]] = {f"0x{r:X}": [] for r in parsed_fn_rvas}
    pos_snapshots: list[dict[str, Any]] = []
    dumps_out: dict[str, str] = {}

    for (kind, key), sec_txt in zip(tags, wds_res["sections"]):
        if kind == "lifetime":
            lifetime_out = _parse_lifetime_block(sec_txt)
        elif kind == "exceptions":
            exceptions_out = _parse_exception_events(sec_txt, mod_bases_int)
        elif kind == "call":
            call_results[str(key)] = _parse_dx_blocks(sec_txt)
        elif kind == "mem":
            mem_results[str(key)] = _parse_dx_blocks(sec_txt)
        elif kind == "fn_base":
            m_base_ln = re.search(r"@\$b\s*=.*?:\s*(0x[0-9a-fA-F]+)", sec_txt)
            if m_base_ln:
                main_base_int = int(m_base_ln.group(1), 16)
        elif kind == "fn_exec":
            r_one = int(key)
            r_key = f"0x{r_one:X}"
            for ev in _parse_dx_blocks(sec_txt):
                ip_s = ev.get("IP") or ev.get("Address") or ""
                fn_exec_hits.setdefault(r_key, []).append({
                    "position": ev.get("TimeStart", ""),
                    "ip": ip_s,
                    "thread_id": ev.get("ThreadId", ""),
                })
        elif kind == "pos":
            snap_item = {
                "position": str(key),
                "registers": {k: f"0x{v:X}" for k, v in _parse_registers(sec_txt).items()},
                "raw": sec_txt,
            }
            pos_snapshots.append(snap_item)
        elif kind == "dump":
            dumps_out[str(key)] = sec_txt

    out_payload: dict[str, Any] = {
        "ok": True,
        "trace_path": str(Path(run_path).resolve()),
        "lifetime": lifetime_out,
        "exceptions": exceptions_out,
        "module_bases": mod_bases,
        "calls": call_results,
        "function_executions": fn_exec_hits if parsed_fn_rvas else {},
        "memory_events": mem_results,
        "position_snapshot": pos_snapshots[0] if pos_snapshots else {},
        "position_snapshots": pos_snapshots,
        "memory_dumps": dumps_out,
        "elapsed_sec": wds_res.get("elapsed_sec"),
    }

    if compare_run_path and Path(compare_run_path).expanduser().is_file():
        cmp_res = query_ttd_trace(
            compare_run_path,
            calls=calls,
            function_rvas=function_rvas,
            module_name=module_name,
            include_exceptions=include_exceptions,
            rt_dir=rt_dir,
        )
        if cmp_res.get("ok"):
            call_deltas: dict[str, dict[str, int]] = {}
            only_prim_calls: list[str] = []
            only_cmp_calls: list[str] = []
            for sym_k in set(call_results.keys()) | set((cmp_res.get("calls") or {}).keys()):
                c1 = len(call_results.get(sym_k) or [])
                c2 = len((cmp_res.get("calls") or {}).get(sym_k) or [])
                call_deltas[sym_k] = {"primary": c1, "compare": c2, "delta": c1 - c2}
                if c1 > 0 and c2 == 0:
                    only_prim_calls.append(sym_k)
                elif c2 > 0 and c1 == 0:
                    only_cmp_calls.append(sym_k)

            fn_deltas: dict[str, dict[str, int]] = {}
            only_prim_fns: list[str] = []
            only_cmp_fns: list[str] = []
            cmp_fns = cmp_res.get("function_executions") or {}
            for fk in set(fn_exec_hits.keys()) | set(cmp_fns.keys()):
                f1 = len(fn_exec_hits.get(fk) or [])
                f2 = len(cmp_fns.get(fk) or [])
                fn_deltas[fk] = {"primary": f1, "compare": f2, "delta": f1 - f2}
                if f1 > 0 and f2 == 0:
                    only_prim_fns.append(fk)
                elif f2 > 0 and f1 == 0:
                    only_cmp_fns.append(fk)

            out_payload["trace_diff"] = {
                "compare_trace_path": str(Path(compare_run_path).expanduser().resolve()),
                "only_in_primary_calls": sorted(only_prim_calls),
                "only_in_compare_calls": sorted(only_cmp_calls),
                "call_count_deltas": call_deltas,
                "only_in_primary_functions": sorted(only_prim_fns),
                "only_in_compare_functions": sorted(only_cmp_fns),
                "function_count_deltas": fn_deltas,
                "primary_exceptions": exceptions_out,
                "compare_exceptions": cmp_res.get("exceptions") or [],
            }

    return out_payload


def extract_vm_context(
    run_path: str | Path,
    position: str,
    *,
    stack_bytes: int = 0x1000,
    extra_page_bases: list[str | int] | None = None,
    rt_dir: Path | None = None,
) -> dict[str, Any]:
    """Export live CPU registers + stack + pointed-to heap pages at ``position`` into
    ``vmplens.emulate._parse_json_context``'s exact ``{"registers", "memory_pages"}`` format."""
    try:
        clean_pos = _validate_ttd_pos(position, field="position")
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}

    idx_res = ensure_trace_indexed(run_path, rt_dir=rt_dir)
    if not idx_res.get("ok"):
        return idx_res

    r0 = runtime_env.run_hermetic_wds(run_path, [f"!tt {clean_pos}\nr"], rt_dir=rt_dir)
    if not r0.get("ok"):
        return r0
    regs = _parse_registers(r0["sections"][0])
    if not regs:
        return {"ok": False, "error": f"Failed to read registers at position {clean_pos}"}

    is_x64 = _is_x64_regs(regs)
    sp_val = regs.get("rsp", regs.get("esp", 0))
    page_bases: set[int] = set()
    if sp_val:
        sp_pg = sp_val & ~0xFFF
        for pg in range(sp_pg - 0x1000, sp_pg + max(0x1000, stack_bytes), 0x1000):
            if pg > 0:
                page_bases.add(pg)

    # Also include 4KB pages pointed to by general-purpose registers (e.g. `ecx`/`rcx` = `this`/`cardObj`)
    max_user_va = 0x00007FFFFFFFFFFF if is_x64 else 0x7FFF0000
    for r_nm in (
        "eax", "ebx", "ecx", "edx", "esi", "edi", "ebp",
        "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp",
        "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
    ):
        rv = regs.get(r_nm)
        if rv and 0x00010000 <= rv < max_user_va:
            page_bases.add(rv & ~0xFFF)

    for eb in extra_page_bases or []:
        iv = int(eb, 0) if isinstance(eb, str) else int(eb)
        page_bases.add(iv & ~0xFFF)

    sorted_pages = sorted(page_bases)[:16]
    # Run in one batch with markers per page
    page_cmds = [f"!tt {clean_pos}"]
    for pg in sorted_pages:
        page_cmds.append(f"db 0x{pg:X} L1000")

    r_pages = runtime_env.run_hermetic_wds(run_path, page_cmds, rt_dir=rt_dir, timeout_sec=60.0)
    mem_pages: list[dict[str, str]] = []
    if r_pages.get("ok"):
        for pg, sec_txt in zip(sorted_pages, r_pages["sections"][1:]):
            b_va, raw_b = _parse_db_bytes(sec_txt)
            if raw_b and len(raw_b) >= 256:
                mem_pages.append({
                    "base": f"0x{(b_va if b_va is not None else pg):X}",
                    "hex": raw_b.hex(),
                })

    context_obj = {
        "source": "vmplens.ttd",
        "trace_path": str(Path(run_path).resolve()),
        "position": position,
        "registers": {k: f"0x{v:X}" for k, v in regs.items()},
        "memory_pages": mem_pages,
    }
    return {"ok": True, "context_data": context_obj}


def _mem_operand_size(op_text: str, is_x64: bool) -> int:
    low = (op_text or "").lower()
    if "qword" in low:
        return 8
    if "dword" in low:
        return 4
    if "word" in low:
        return 2
    if "byte" in low:
        return 1
    return 8 if is_x64 else 4


def _trace_local_reg_to_mem_load(
    prev_insns: list[capstone.CsInsn],
    src_reg: str,
    regs: dict[str, int],
    is_x64: bool,
    *,
    follow_arithmetic: bool = True,
) -> dict[str, Any]:
    """Walk backwards through ``prev_insns`` from ``src_reg`` across register moves and
    arithmetic/bitwise transforms (Rule A2) to locate the feeding memory load or confirm
    a pure constant assignment."""
    start_fam = _reg_family(src_reg)
    if not start_fam or start_fam[0].isdigit() or start_fam.startswith("0x"):
        return {"found": False, "is_constant_assign": True, "arith_ops": []}

    tainted: set[str] = {start_fam}
    arith_ops: list[str] = []
    saw_const_assign = False
    arith_mns = frozenset({
        "xor", "add", "adc", "sub", "sbb", "and", "or",
        "shl", "sal", "shr", "sar", "rol", "ror", "imul",
        "not", "neg", "inc", "dec", "bswap",
    })

    for p_ins in reversed(prev_insns):
        p_mn = p_ins.mnemonic.lower()
        p_ops = [x.strip() for x in p_ins.op_str.split(",")] if p_ins.op_str else []
        if not p_ops:
            continue
        dst_fam = _reg_family(p_ops[0])
        if dst_fam not in tainted:
            continue

        if p_mn in ("mov", "movzx", "movsx", "movsxd") and len(p_ops) == 2:
            rhs = p_ops[1]
            if "[" in rhs:
                mem_va = _eval_x86_mem_operand(rhs, regs)
                if mem_va is not None:
                    return {
                        "found": True,
                        "insn": p_ins,
                        "mem_va": mem_va,
                        "load_sz": _mem_operand_size(rhs, is_x64),
                        "arith_ops": list(reversed(arith_ops)),
                        "is_constant_assign": False,
                    }
            elif rhs.lower().startswith("0x") or rhs.lstrip("-").isdigit():
                tainted.discard(dst_fam)
                saw_const_assign = True
                if not tainted:
                    break
            else:
                # Register-to-register move
                tainted.discard(dst_fam)
                tainted.add(_reg_family(rhs))
            continue

        if p_mn in ("xor", "sub") and len(p_ops) == 2 and _reg_family(p_ops[1]) == dst_fam and "[" not in p_ops[1]:
            # `xor reg, reg` / `sub reg, reg` -> pure constant 0
            tainted.discard(dst_fam)
            saw_const_assign = True
            if not tainted:
                break
            continue

        if not follow_arithmetic:
            if p_mn in ("xor", "sub", "mov", "add"):
                break
            continue

        if p_mn in arith_mns:
            if len(p_ops) >= 2 and "[" in p_ops[-1]:
                mem_va = _eval_x86_mem_operand(p_ops[-1], regs)
                if mem_va is not None:
                    arith_ops.append(f"{p_mn} {p_ins.op_str}")
                    return {
                        "found": True,
                        "insn": p_ins,
                        "mem_va": mem_va,
                        "load_sz": _mem_operand_size(p_ops[-1], is_x64),
                        "arith_ops": list(reversed(arith_ops)),
                        "is_constant_assign": False,
                    }
            arith_ops.append(f"{p_mn} {p_ins.op_str}")
            if len(p_ops) >= 2:
                rhs = p_ops[1]
                if not (rhs.lower().startswith("0x") or rhs.lstrip("-").isdigit()) and "[" not in rhs:
                    tainted.add(_reg_family(rhs))
            continue

        if p_mn == "lea" and len(p_ops) == 2 and "[" in p_ops[1]:
            arith_ops.append(f"lea {p_ins.op_str}")
            tainted.discard(dst_fam)
            for r_tok in re.findall(r"\b(?:r(?:1[0-5]|[89]|[abcd]x|[sd]i|[sb]p)|e(?:[abcd]x|[sd]i|[sb]p))\b", p_ops[1].lower()):
                if _reg_family(r_tok) not in ("sp", "bp"):
                    tainted.add(_reg_family(r_tok))
            if not tainted:
                break

    return {"found": False, "is_constant_assign": saw_const_assign, "arith_ops": list(reversed(arith_ops))}


def _find_controlling_branch_operand(
    rev_steps: list[dict[str, Any]],
    is_x64: bool,
) -> dict[str, Any] | None:
    """Inspect reverse-executed steps ``[(pos, ip, regs, insn)]`` before a constant assignment
    to locate the nearest executed conditional branch (``jcc``) and the memory operand feeding
    its ``cmp``/``test`` predicate (Rule E: Control-Dependence Pivot)."""
    if not rev_steps:
        return None
    # `rev_steps` is ordered backward from `w_pos` (index 0 = immediately before `w_pos`).
    for idx, st in enumerate(rev_steps):
        ins: capstone.CsInsn | None = st.get("insn")
        if ins is None:
            continue
        mn = ins.mnemonic.lower()
        if mn.startswith("j") and mn != "jmp":
            # Look immediately earlier (indices `idx + 1 .. idx + 12`) for the flag-setting cmp/test
            for c_idx in range(idx + 1, min(len(rev_steps), idx + 14)):
                c_st = rev_steps[c_idx]
                c_ins: capstone.CsInsn | None = c_st.get("insn")
                if c_ins is None:
                    continue
                c_mn = c_ins.mnemonic.lower()
                if c_mn in ("cmp", "test"):
                    c_ops = [x.strip() for x in c_ins.op_str.split(",")] if c_ins.op_str else []
                    c_regs = c_st.get("regs") or {}
                    for op_txt in c_ops:
                        if "[" in op_txt:
                            va = _eval_x86_mem_operand(op_txt, c_regs)
                            if va is not None:
                                return {
                                    "branch_pos": st.get("pos", ""),
                                    "branch_ip": st.get("ip", 0),
                                    "branch_insn": f"{ins.mnemonic} {ins.op_str}".strip(),
                                    "cmp_pos": c_st.get("pos", ""),
                                    "cmp_insn": f"{c_ins.mnemonic} {c_ins.op_str}".strip(),
                                    "cond_address": va,
                                    "cond_size": _mem_operand_size(op_txt, is_x64),
                                }
                    # Otherwise trace the register tested by `cmp`/`test` backwards over earlier steps
                    for op_txt in c_ops:
                        if not (op_txt.lower().startswith("0x") or op_txt.lstrip("-").isdigit()):
                            prior_cs = [
                                rev_steps[k]["insn"]
                                for k in range(min(len(rev_steps) - 1, c_idx + 12), c_idx, -1)
                                if rev_steps[k].get("insn") is not None
                            ]
                            tr = _trace_local_reg_to_mem_load(prior_cs, op_txt, c_regs, is_x64, follow_arithmetic=True)
                            if tr.get("found"):
                                return {
                                    "branch_pos": st.get("pos", ""),
                                    "branch_ip": st.get("ip", 0),
                                    "branch_insn": f"{ins.mnemonic} {ins.op_str}".strip(),
                                    "cmp_pos": c_st.get("pos", ""),
                                    "cmp_insn": f"{c_ins.mnemonic} {c_ins.op_str}".strip(),
                                    "cond_address": tr["mem_va"],
                                    "cond_size": tr["load_sz"],
                                }
                    break
    return None


def _probe_controlling_branch_in_trace(
    run_path: str | Path,
    w_pos: str,
    is_x64: bool,
    *,
    max_back_steps: int = 44,
    rt_dir: Path | None = None,
) -> dict[str, Any] | None:
    """Reverse-step ``t-`` up to ``max_back_steps`` instructions before ``w_pos`` to find the
    controlling conditional branch feeding a constant assignment."""
    q = runtime_env.run_hermetic_wds(
        run_path,
        [f"!tt {w_pos}", f"t- {max_back_steps}"],
        rt_dir=rt_dir,
        timeout_sec=30.0,
    )
    if not q.get("ok") or len(q.get("sections") or []) < 2:
        return None
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64 if is_x64 else capstone.CS_MODE_32)
    raw_txt = q["sections"][1]
    rev_steps: list[dict[str, Any]] = []
    cur_regs: dict[str, int] = {}
    cur_pos_s = w_pos
    insn_re = re.compile(r"^\s*([0-9a-fA-F`]{6,17})\s+([0-9a-fA-F]{2,30})\s+(.+?)\s*$")
    for ln in raw_txt.splitlines():
        if "Time Travel Position:" in ln:
            m_p = _POS_RE.search(ln)
            if m_p:
                cur_pos_s = f"{m_p.group(1)}:{m_p.group(2)}"
            continue
        if "=" in ln and any(r_k in ln for r_k in ("eax=", "rax=", "eip=", "rip=")):
            cur_regs.update(_parse_registers(ln))
            continue
        m_i = insn_re.match(ln)
        if m_i:
            ip_v = _parse_hex_safe(m_i.group(1))
            hex_b = m_i.group(2)
            if len(hex_b) % 2 == 0:
                try:
                    raw_b = bytes.fromhex(hex_b)
                    dec = list(md.disasm(raw_b, ip_v, count=1))
                    if dec:
                        rev_steps.append({
                            "pos": cur_pos_s,
                            "ip": ip_v,
                            "regs": dict(cur_regs),
                            "insn": dec[0],
                        })
                except ValueError:
                    pass
    return _find_controlling_branch_operand(rev_steps, is_x64)


def backward_slice(
    run_path: str | Path,
    *,
    sink_call: str | None = None,
    call_index: int = 0,
    arg_index: int = 1,
    match_utf16: str | None = None,
    match_ascii: str | None = None,
    start_position: str | None = None,
    target_address: str | int | None = None,
    target_size: int = 2,
    max_hops: int = 10,
    follow_arithmetic: bool = True,
    follow_control_deps: bool = True,
    rt_dir: Path | None = None,
) -> dict[str, Any]:
    """Automatically reverse-trace a sink buffer/value back to its physical/heap origin."""
    t0 = time.perf_counter()
    try:
        cur_pos = _validate_ttd_pos(start_position, field="start_position") if start_position else ""
        clean_sink_call = _validate_ttd_symbol(sink_call, field="sink_call") if sink_call else None
        cur_addr: int | None = (
            int(_validate_ttd_addr(target_address, field="target_address"), 16)
            if target_address is not None
            else None
        )
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}

    idx_res = ensure_trace_indexed(run_path, rt_dir=rt_dir)
    if not idx_res.get("ok"):
        return idx_res

    cur_size = max(1, min(8, int(target_size or 2)))
    sink_summary: dict[str, Any] = {}
    mod_bases_map: dict[str, str] = {}

    # 1. Resolve high-level API sink (e.g. `user32!MessageBoxW` + `match_utf16="39"`)
    if clean_sink_call and (not cur_pos or cur_addr is None):
        r_call = runtime_env.run_hermetic_wds(
            run_path,
            [f'dx -r2 @$cursession.TTD.Calls("{clean_sink_call}")'],
            rt_dir=rt_dir,
        )
        if not r_call.get("ok"):
            return r_call
        mod_bases_map.update(r_call.get("module_bases") or {})
        calls_list = _parse_dx_blocks(r_call["sections"][0])
        if not calls_list:
            return {"ok": False, "error": f"No TTD.Calls hit for {clean_sink_call!r} (index={call_index})"}
        eff_idx = (len(calls_list) + call_index) if call_index < 0 else call_index
        if eff_idx < 0 or eff_idx >= len(calls_list):
            return {"ok": False, "error": f"No TTD.Calls hit for {clean_sink_call!r} (index={call_index})"}

        chosen = calls_list[eff_idx]
        cur_pos = _validate_ttd_pos(chosen.get("TimeStart", ""), field="TimeStart")
        sink_call = clean_sink_call
        r_arg = runtime_env.run_hermetic_wds(
            run_path,
            [f"!tt {cur_pos}\nr", "dd @$csp L10", "dq @$csp L10"],
            rt_dir=rt_dir,
        )
        if not r_arg.get("ok"):
            return r_arg
        arg_secs = r_arg.get("sections") or [""]
        regs_at_call = _parse_registers(arg_secs[0])
        is_x64_call = _is_x64_regs(regs_at_call)
        if is_x64_call:
            # Win64 fastcall: arg 0..3 -> rcx, rdx, r8, r9; arg >= 4 -> [rsp + 8*(arg_index + 1)]
            fast_regs = ("rcx", "rdx", "r8", "r9")
            if 0 <= arg_index < len(fast_regs):
                buf_ptr = regs_at_call.get(fast_regs[arg_index], 0)
            else:
                q_sec = arg_secs[2] if len(arg_secs) > 2 else arg_secs[0]
                qwords = _parse_dq_qwords(q_sec)
                buf_ptr = qwords[arg_index + 1][1] if len(qwords) > arg_index + 1 else 0
        else:
            d_sec = arg_secs[1] if len(arg_secs) > 1 else arg_secs[0]
            dwords = _parse_dd_dwords(d_sec)
            # x86 stdcall: `[esp + 4*(arg_index + 1)]` (since `[esp]` is return address)
            # e.g. MessageBoxW(hWnd=0, lpText=1, lpCaption=2, uType=3) -> arg_index=1 is `[esp+8]`
            if len(dwords) > arg_index + 1:
                buf_ptr = dwords[arg_index + 1][1]
            else:
                buf_ptr = regs_at_call.get("edx", 0)

        r_buf = runtime_env.run_hermetic_wds(
            run_path,
            [f"!tt {cur_pos}\ndb 0x{buf_ptr:X} L120"],
            rt_dir=rt_dir,
        )
        _, raw_buf = _parse_db_bytes(r_buf["sections"][0])
        if match_utf16:
            needle = match_utf16.encode("utf-16le")
            off = raw_buf.find(needle)
            if off < 0:
                return {
                    "ok": False,
                    "error": f"UTF-16 substring {match_utf16!r} not found in buffer 0x{buf_ptr:X}",
                    "buffer_preview_utf16": raw_buf.decode("utf-16le", errors="ignore")[:120],
                }
            m_tail_num = re.match(r"^(.*?\D)(\d+)$", match_utf16)
            if m_tail_num:
                pref_b = m_tail_num.group(1).encode("utf-16le")
                num_b = m_tail_num.group(2).encode("utf-16le")
                cur_addr = buf_ptr + off + len(pref_b)
                cur_size = min(4, len(num_b))
            else:
                cur_addr = buf_ptr + off
                cur_size = min(4, len(needle))
        elif match_ascii:
            needle = match_ascii.encode("ascii", errors="ignore")
            off = raw_buf.find(needle)
            if off < 0:
                return {"ok": False, "error": f"ASCII substring {match_ascii!r} not found in buffer 0x{buf_ptr:X}"}
            m_tail_num = re.match(r"^(.*?\D)(\d+)$", match_ascii)
            if m_tail_num:
                pref_b = m_tail_num.group(1).encode("ascii", errors="ignore")
                num_b = m_tail_num.group(2).encode("ascii", errors="ignore")
                cur_addr = buf_ptr + off + len(pref_b)
                cur_size = min(4, len(num_b))
            else:
                cur_addr = buf_ptr + off
                cur_size = min(4, len(needle))
        else:
            cur_addr = buf_ptr

        sink_summary = {
            "sink_call": sink_call,
            "position": cur_pos,
            "buffer_va": f"0x{buf_ptr:X}",
            "buffer_text": raw_buf.decode("utf-16le", errors="ignore").split("\x00")[0][:160],
            "matched_target_va": f"0x{cur_addr:X}",
            "matched_size": cur_size,
        }

    if not cur_pos or cur_addr is None:
        return {"ok": False, "error": "Either sink_call or both (start_position, target_address) must be provided."}

    md32 = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md64 = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    hops: list[dict[str, Any]] = []
    expected_int_val: int | None = None
    for cand_match in (match_utf16, match_ascii):
        if cand_match:
            m_d = re.search(r"(\d+)\s*$", cand_match.strip())
            if m_d:
                expected_int_val = int(m_d.group(1), 10)
                break

    origin_info: dict[str, Any] = {}
    mod_bases_int: list[tuple[str, int]] = []
    ctrl_pivots_used = 0
    seen_targets: set[tuple[int, str]] = set()

    for hop_idx in range(1, max_hops + 1):
        if (cur_addr, cur_pos) in seen_targets:
            break
        seen_targets.add((cur_addr, cur_pos))
        # Query writes overlapping `[cur_addr, cur_addr + cur_size)` strictly before `cur_pos` (latest first)
        q_res = runtime_env.run_hermetic_wds(
            run_path,
            [_dx_mem_before_expr(cur_addr, cur_addr + cur_size, "w", cur_pos, inclusive=False)],
            rt_dir=rt_dir,
        )
        if not q_res.get("ok"):
            break
        if not mod_bases_int and q_res.get("module_bases"):
            mod_bases_map.update(q_res["module_bases"])
            mod_bases_int = [(k, _parse_hex_safe(v)) for k, v in mod_bases_map.items()]

        writes = _parse_dx_blocks(q_res["sections"][0])
        cur_pt = _pos_to_tuple(cur_pos)
        earlier = [w for w in writes if _pos_to_tuple(w.get("TimeStart", "")) < cur_pt]

        if not earlier:
            # No write before `cur_pos` inside the TTD trace -> `cur_addr` is our pre-trace / physical origin!
            origin_info = {
                "status": "PRE_TRACE_OR_MMIO_BUFFER_ORIGIN",
                "origin_address": f"0x{cur_addr:X}",
                "at_or_before_position": cur_pos,
            }
            break

        last_w = max(earlier, key=lambda w: _pos_to_tuple(w.get("TimeStart", "")))
        w_pos = last_w["TimeStart"]
        w_ip = _parse_hex_safe(last_w.get("IP", "0"))
        w_val = _parse_hex_safe(last_w.get("Value", "0"))
        w_addr = _parse_hex_safe(last_w.get("Address"), cur_addr)
        w_size = _parse_hex_safe(last_w.get("Size"), cur_size)

        # Inspect registers, instruction bytes around EIP/RIP, and stack window right at `w_pos`
        snap_res = runtime_env.run_hermetic_wds(
            run_path,
            [
                f"!tt {w_pos}\nr",
                f"db 0x{max(0, w_ip - 32):X} L60",
                "dd @$csp L1A0",
                "dq @$csp L100",
            ],
            rt_dir=rt_dir,
        )
        if not snap_res.get("ok"):
            break
        snap_secs = snap_res.get("sections") or ["", "", ""]
        regs = _parse_registers(snap_secs[0])
        is_x64 = _is_x64_regs(regs)
        md = md64 if is_x64 else md32
        code_base, code_bytes = _parse_db_bytes(snap_secs[1] if len(snap_secs) > 1 else "")
        if is_x64 and len(snap_secs) > 3 and snap_secs[3].strip():
            stack_slots = _parse_dq_qwords(snap_secs[3])
        else:
            stack_slots = _parse_dd_dwords(snap_secs[2] if len(snap_secs) > 2 else "")

        # Disassemble at exact `w_ip` and also recover preceding instructions safely
        eip_off = w_ip - (code_base or (w_ip - 32))
        at_insns = list(md.disasm(code_bytes[max(0, eip_off) :], w_ip))
        write_ins = at_insns[0] if at_insns else None

        # Find best backward disassembly alignment that lands cleanly on `w_ip`
        prev_insns: list[capstone.CsInsn] = []
        for back in range(28, 4, -1):
            start_o = eip_off - back
            if start_o < 0:
                continue
            cand = list(md.disasm(code_bytes[start_o:eip_off], (code_base or 0) + start_o))
            if cand and (cand[-1].address + cand[-1].size) == w_ip:
                prev_insns = cand
                break

        sym_loc = _format_module_offset(w_ip, mod_bases_int)
        ins_text = f"{write_ins.mnemonic} {write_ins.op_str}".strip() if write_ins else "<unknown>"

        hop_rec: dict[str, Any] = {
            "hop": hop_idx,
            "position": w_pos,
            "ip": f"0x{w_ip:X}",
            "symbol_or_rva": sym_loc,
            "instruction": ins_text,
            "watched_address": f"0x{cur_addr:X}",
            "write_address": f"0x{w_addr:X}",
            "write_size": w_size,
            "written_value": f"0x{w_val:X}",
        }

        next_addr: int | None = None
        next_size: int = cur_size
        next_pos: str = w_pos
        rule_applied = ""

        # --- Rule B: CRT Digit Conversion Loop (`+ 0x30` inside ucrtbase/msvcrt) -> Format Stack Argument ---
        has_ascii_zero_add = any(
            p.mnemonic.lower() == "add" and ", 0x30" in p.op_str.lower()
            for p in prev_insns[-8:]
        )
        if has_ascii_zero_add and ("ucrtbase" in sym_loc.lower() or "msvcrt" in sym_loc.lower()) and expected_int_val is not None:
            # Scan stack_slots for `(fmt_ptr, ..., expected_int_val)` where `fmt_ptr` points to a `%` format string
            cand_arg_slots: list[int] = []
            ptr_hi = 0x00007FFFFFFFFFFF if is_x64 else 0x70000000
            for s_i in range(len(stack_slots)):
                s_va, s_val = stack_slots[s_i]
                if s_val == expected_int_val and s_i >= 1:
                    # Check 1..3 slots immediately above `s_va` for a pointer inside the main module `.rdata`
                    prev_vals = [stack_slots[k][1] for k in range(max(0, s_i - 3), s_i)]
                    if any(0x00400000 <= pv < ptr_hi for pv in prev_vals):
                        cand_arg_slots.append(s_va)
            if cand_arg_slots:
                # Prefer the highest caller frame argument slot matching the format call
                next_addr = cand_arg_slots[-1]
                next_size = 8 if is_x64 else 4
                rule_applied = f"CRT_PRINTF_VA_ARG(value=0x{expected_int_val:X} -> stack_arg=0x{next_addr:X})"

        # --- Rule A & C & D: Disassembly-Guided Source Register -> Preceding Memory Load ---
        if next_addr is None and write_ins is not None:
            ops = [x.strip() for x in write_ins.op_str.split(",")] if write_ins.op_str else []
            if write_ins.mnemonic.lower().startswith("movs"):
                esi_v = regs.get("rsi", regs.get("esi"))
                edi_v = regs.get("rdi", regs.get("edi"))
                if esi_v is not None and edi_v is not None:
                    next_addr = esi_v + (cur_addr - edi_v)
                    rule_applied = f"REP_MOVS_SRC(0x{next_addr:X})"
            elif len(ops) == 2 and "[" in ops[0]:
                src_op = ops[1].lower()
                is_direct_imm_write = src_op.startswith("0x") or src_op.lstrip("-").isdigit()
                local_tr = (
                    {"found": False, "is_constant_assign": True, "arith_ops": []}
                    if is_direct_imm_write
                    else _trace_local_reg_to_mem_load(
                        prev_insns, src_op, regs, is_x64, follow_arithmetic=follow_arithmetic
                    )
                )
                if local_tr.get("found"):
                    p_ins = local_tr["insn"]
                    mem_va = int(local_tr["mem_va"])
                    load_sz = int(local_tr["load_sz"])
                    arith_chain = local_tr.get("arith_ops") or []
                    delta_in_word = max(0, cur_addr - w_addr) if (load_sz >= cur_size and not arith_chain) else 0
                    next_addr = mem_va + delta_in_word
                    next_size = min(8 if is_x64 else 4, load_sz)
                    next_pos = w_pos
                    if arith_chain:
                        rule_applied = (
                            f"ARITHMETIC_TAINT_PROP({' -> '.join(arith_chain[:3])} <- "
                            f"{p_ins.mnemonic} {p_ins.op_str} @ 0x{p_ins.address:X} -> 0x{next_addr:X})"
                        )
                        expected_int_val = None
                    else:
                        rule_applied = (
                            f"BACKWARD_LOAD({p_ins.mnemonic} {p_ins.op_str} @ 0x{p_ins.address:X} -> 0x{next_addr:X})"
                        )
                    # Check if `next_addr` is a non-stack heap/MMIO address with 0 prior writes!
                    sp_cur = regs.get("rsp", regs.get("esp", 0))
                    is_stack = sp_cur and (sp_cur - 0x4000) <= next_addr <= (sp_cur + 0x10000)
                    if not is_stack:
                        chk = runtime_env.run_hermetic_wds(
                            run_path,
                            [
                                _dx_mem_before_expr(next_addr, next_addr + next_size, "w", w_pos, inclusive=False),
                                _dx_mem_before_expr(next_addr, next_addr + next_size, "r", w_pos, inclusive=True),
                            ],
                            rt_dir=rt_dir,
                        )
                        w_earlier = [
                            ev for ev in _parse_dx_blocks(chk["sections"][0])
                            if _pos_to_tuple(ev.get("TimeStart", "")) < _pos_to_tuple(w_pos)
                        ]
                        r_events = [
                            ev for ev in _parse_dx_blocks(chk["sections"][1])
                            if _pos_to_tuple(ev.get("TimeStart", "")) <= _pos_to_tuple(w_pos)
                        ]
                        if not w_earlier:
                            read_ev = max(r_events, key=lambda ev: _pos_to_tuple(ev.get("TimeStart", ""))) if r_events else {}
                            hop_rec["rule"] = rule_applied + " [HEAP/MMIO ORIGIN REACHED]"
                            hops.append(hop_rec)
                            origin_ip = _parse_hex_safe(read_ev.get("IP"), p_ins.address)
                            origin_info = {
                                "status": "HEAP_OR_MMIO_FIELD_ORIGIN_FOUND",
                                "origin_read_position": read_ev.get("TimeStart", w_pos),
                                "origin_read_ip": f"0x{origin_ip:X}",
                                "origin_read_symbol": _format_module_offset(origin_ip, mod_bases_int),
                                "origin_read_instruction": f"{p_ins.mnemonic} {p_ins.op_str}",
                                "origin_address": f"0x{next_addr:X}",
                                "origin_size": next_size,
                                "origin_value": read_ev.get("Value", f"0x{(w_val & ((1 << (next_size * 8)) - 1)):X}"),
                            }
                            next_addr = None

                # --- Rule C2: Cross-Handler VMProtect VSP Pop Fallback ---
                # When `mov [esp+ecx], edx` writes a VReg slot (`edx == 0x27`), and `edx` was popped from
                # `VSP` in the preceding VM handler block (before `jmp`), locate the latest VSP stack read
                # immediately before `w_pos` whose read value matches `src_val`!
                if next_addr is None and not origin_info and not is_direct_imm_write:
                    src_val = regs.get(src_op)
                    sp_cur = regs.get("rsp", regs.get("esp", 0))
                    if src_val is not None and sp_cur:
                        target_low = expected_int_val if expected_int_val is not None else (src_val & 0xFFFF)
                        vsp_q = runtime_env.run_hermetic_wds(
                            run_path,
                            [_dx_mem_before_expr(sp_cur, sp_cur + 0x120, "r", w_pos, inclusive=False)],
                            rt_dir=rt_dir,
                        )
                        if vsp_q.get("ok"):
                            r_evs = _parse_dx_blocks(vsp_q["sections"][0])
                            w_pt = _pos_to_tuple(w_pos)
                            matching_reads = [
                                ev for ev in r_evs
                                if _pos_to_tuple(ev.get("TimeStart", "")) < w_pt
                                and _parse_hex_safe(ev.get("Address")) != cur_addr
                                and _parse_hex_safe(ev.get("Value"), 0xFFFFFFFF) == target_low
                            ]
                            if matching_reads:
                                best_r = max(matching_reads, key=lambda ev: _pos_to_tuple(ev.get("TimeStart", "")))
                                next_addr = _parse_hex_safe(best_r.get("Address"))
                                next_size = _parse_hex_safe(best_r.get("Size"), 2)
                                next_pos = best_r["TimeStart"]
                                rule_applied = (
                                    f"VMP_CROSS_HANDLER_VSP_POP(read@0x{next_addr:X} pos={next_pos} val=0x{target_low:X})"
                                )

                # --- Rule E: Control-Dependence Branch Pivot on Constant Assignment ---
                if (
                    next_addr is None
                    and not origin_info
                    and follow_control_deps
                    and ctrl_pivots_used < 2
                    and (is_direct_imm_write or local_tr.get("is_constant_assign"))
                ):
                    ctrl = _probe_controlling_branch_in_trace(run_path, w_pos, is_x64, rt_dir=rt_dir)
                    if ctrl is not None and ctrl.get("cond_address"):
                        ctrl_pivots_used += 1
                        next_addr = int(ctrl["cond_address"])
                        next_size = int(ctrl.get("cond_size") or 4)
                        next_pos = str(ctrl.get("cmp_pos") or ctrl.get("branch_pos") or w_pos)
                        expected_int_val = None
                        rule_applied = (
                            f"CONTROL_DEPENDENCE_PIVOT(branch={ctrl['branch_insn']}@{ctrl['branch_pos']} "
                            f"<- {ctrl['cmp_insn']} -> cond_va=0x{next_addr:X})"
                        )

        if origin_info:
            break

        hop_rec["rule"] = rule_applied or "TERMINAL_OR_CONSTANT_ASSIGN"
        hops.append(hop_rec)

        if next_addr is None:
            origin_info = {
                "status": "IN_TRACE_INSTRUCTION_ORIGIN",
                "origin_position": w_pos,
                "origin_ip": f"0x{w_ip:X}",
                "origin_symbol": sym_loc,
                "origin_instruction": ins_text,
                "written_value": f"0x{w_val:X}",
            }
            break

        cur_addr = next_addr
        cur_size = next_size
        cur_pos = next_pos

    # If we landed on a heap/MMIO field origin, automatically gather sibling R/W events on the surrounding object!
    sibling_events: list[dict[str, str]] = []
    if origin_info.get("origin_address"):
        orig_va = int(origin_info["origin_address"], 16)
        win_lo = max(0, orig_va - 0x200)
        win_hi = orig_va + 0x60
        end_pos_str = sink_summary.get("position") or start_position or ""
        sib_q = runtime_env.run_hermetic_wds(
            run_path,
            [
                _dx_mem_before_expr(win_lo, win_hi, "rw", end_pos_str, inclusive=True) if end_pos_str else f'dx -r2 @$cursession.TTD.Memory(0x{win_lo:X}, 0x{win_hi:X}, "rw")',
                f"!tt {origin_info.get('origin_read_position', cur_pos)}\ndb 0x{orig_va - 0x1F:X} L30",
            ],
            rt_dir=rt_dir,
        )
        if sib_q.get("ok"):
            end_pt = _pos_to_tuple(sink_summary.get("position") or start_position or "FFFFF:FFFFF")
            for ev in _parse_dx_blocks(sib_q["sections"][0]):
                if _pos_to_tuple(ev.get("TimeStart", "")) <= end_pt:
                    ev_ip = _parse_hex_safe(ev.get("IP"))
                    sibling_events.append({
                        "position": ev.get("TimeStart", ""),
                        "access": ev.get("AccessType", ""),
                        "ip": ev.get("IP", ""),
                        "symbol": _format_module_offset(ev_ip, mod_bases_int),
                        "address": ev.get("Address", ""),
                        "delta_from_origin": hex(_parse_hex_safe(ev.get("Address")) - orig_va),
                        "size": ev.get("Size", ""),
                        "value": ev.get("Value", ""),
                    })
            _, neigh_bytes = _parse_db_bytes(sib_q["sections"][1])
            if neigh_bytes:
                origin_info["neighborhood_hex_window"] = neigh_bytes.hex()

    return {
        "ok": bool(origin_info or hops),
        "trace_path": str(Path(run_path).resolve()),
        "sink": sink_summary,
        "hop_count": len(hops),
        "hops": hops,
        "origin": origin_info,
        "object_neighborhood_timeline": sibling_events[:24],
        "elapsed_sec": round(time.perf_counter() - t0, 3),
    }
