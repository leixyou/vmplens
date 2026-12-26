"""Business-logic semantic triage & decision-gate pinpointer (v1.1 — Module P0).

Ranks functions and virtualized ``VM_ENTER`` entrypoints across a VMProtect-protected
binary so an analyst or agent can locate core business logic (hardware I/O, licensing/crypto,
network protocols, environment checks, and UI/error decision gates) in a single pass:

  1. **IDF × Capability-Domain Scoring**: Suppresses high-frequency CRT/allocator noise
     (``free``, ``operator new``, ``memcpy``, ``EnterCriticalSection`` -> weight 0) while
     amplifying rare, high-signal OS APIs across 6 capability domains.
  2. **VM-Sandwich & Return-Gate Detection**: Disassembles the post-call instructions
     immediately following native ``-> VM_ENTER`` callsites to spot ``call vm_stub ->
     test al/eax -> jcc`` enforcement gates, and checks 0..1-hop reachability to UI/error
     or I/O sinks.
  3. **Conditional VMT & IOCTL Constant Fusion**: Incorporates ``jcc -> call [reg + slot]``
     virtual method gates and Win32 ``CTL_CODE`` IOCTL immediates.
  4. **Ranked Virtual Entrypoints & Non-Invasive Fringe Hooks**: Surfaces the top
     ``(vm_enter_rva, pushed_key)`` pairs for ``vmplens devirt`` alongside external DLL
     exports suitable for zero-tamper runtime callstack capture.
"""

from __future__ import annotations

from collections import Counter, defaultdict
import math
from pathlib import Path
import re
from typing import Any

from capstone import CS_ARCH_X86, CS_MODE_32, CS_MODE_64, Cs

from . import core, devirt, vmt, xrefs


_CRT_BOILERPLATE_SUBSTRS = (
    "operator new", "operator delete", "??2@", "??3@", "??_u@", "??_v@",
    "_free_base", "_malloc_base", "_calloc_base", "_initterm", "__cxxframehandler",
    "__acrt_iob_func", "__stdio_common_", "_cxxthrowexception", "_purecall",
    "entercriticalsection", "leavecriticalsection", "initializecriticalsection",
    "deletecriticalsection", "tlsgetvalue", "tlssetvalue", "flsgetvalue", "flssetvalue",
    "encodepointer", "decodepointer", "getlasterror", "setlasterror", "heapalloc",
    "heapfree", "heaprealloc", "getprocessheap", "interlocked", "widechartomultibyte",
    "multibytetowidechar", " initialize_onexit_table", "_register_onexit_function",
    "_crt_atexit", "_cexit", "_lock_file", "_unlock_file",
    "~cstring_release", "[~cstring_release]", "__security_check_cookie",
)

_CRT_EXACT_NAMES = frozenset({
    "free", "malloc", "calloc", "realloc", "memcpy", "memmove", "memset", "memcmp",
    "strlen", "wcslen", "strcpy", "wcscpy", "strncpy", "wcsncpy", "strcmp", "wcscmp",
    "_stricmp", "_wcsicmp", "atexit", "abort", "qsort", "bsearch",
})

# (Domain, BaseWeight, SubstringPatterns)
_DOMAIN_RULES: tuple[tuple[str, float, tuple[str, ...]], ...] = (
    (
        "HARDWARE_IO",
        5.5,
        (
            "deviceiocontrol", "ntdeviceiocontrolfile", "setupdienumdeviceinterfaces",
            "setupdigetdeviceinterfacedetail", "setupdigetclassdevs",
            "setupdigetdeviceregistryproperty", "setupdidestroydeviceinfolist",
            "cm_get_device_id", "cm_locate_devnode", "hidd_", "winusb_",
            "createfile", "ntcreatefile", "zwcreatefile", "readfile", "writefile",
        ),
    ),
    (
        "CRYPTO_VERIFY",
        5.5,
        (
            "cryptverifysignature", "cryptdecrypt", "cryptencrypt", "crypthashdata",
            "cryptcreatehash", "cryptderivekey", "cryptimportkey", "cryptacquirecontext",
            "cryptstringtobinary", "bcryptverify", "bcryptdecrypt", "bcryptencrypt",
            "bcrypthash", "ncrypt", "winverifytrust", "certverify", "certfind",
            "rtlcompute", "crc32",
        ),
    ),
    (
        "NETWORK_IPC",
        4.8,
        (
            "winhttpconnect", "winhttpopen", "winhttpopenrequest", "winhttpsendrequest",
            "winhttpreceiveresponse", "winhttpread", "internetopen", "internetconnect",
            "httpopenrequest", "httpsendrequest", "urldownload", "wsaconnect",
            "wsasend", "wsarecv", "getaddrinfo", "gethostbyname", "createnamedpipe",
            "connectnamedpipe", "callnamedpipe", "rpcbinding",
        ),
    ),
    (
        "UI_ERROR_SINK",
        4.5,
        (
            "messagebox", "afxmessagebox", "shmessageboxcheck", "taskdialog",
            "dialogbox", "createdialog", "enddialog", "setdlgitemtext", "getdlgitemtext",
            "ntraiseharderror", "zwraiseharderror", "exitprocess", "terminateprocess",
            "ntterminateprocess", "postquitmessage", "fatalappexit",
        ),
    ),
    (
        "ENV_PERSISTENCE",
        3.8,
        (
            "regopenkey", "regqueryvalue", "regsetvalue", "regcreatekey", "ntopenkey",
            "ntqueryvaluekey", "getvolumeinformation", "getadaptersinfo",
            "getadaptersaddresses", "getcomputername", "getusername",
            "getsystemfirmwaretable", "getsystemtime", "getlocaltime",
            "ntquerysysteminformation", "getprivateprofilestring", "getfileattributes",
        ),
    ),
    (
        "ANTI_ANALYSIS",
        3.5,
        (
            "isdebuggerpresent", "checkremotedebuggerpresent", "ntqueryinformationprocess",
            "ntsetinformationthread", "ntcontinue", "ntsetcontextthread",
            "ntgetcontextthread", "outputdebugstring", "addvectoredexceptionhandler",
            "setunhandledexceptionfilter", "virtualprotect", "ntprotectvirtualmemory",
        ),
    ),
)

_HIGH_SIGNAL_STR_RE = re.compile(
    r"(?:error|fail|locked|code\s*=|invalid|license|serial|auth|key|card|device|"
    r"expired?|corrupt|version|driver|upgrade|register|trial|dongle|activate|"
    r"\\\\\.\\|\\\\\?\\|http://|https://|\{[0-9a-fA-F]{8}-)",
    re.I,
)

_TEST_RET_RE = re.compile(
    r"^(?:test|or|and)\s+(al|ax|eax|rax)\s*,\s*\1$"
    r"|^(?:cmp|test)\s+(al|ax|eax|rax)\s*,",
    re.I,
)


def classify_api_domain(api_name: str, demangled: str | None = None) -> tuple[str, float]:
    """Classify a resolved ``dll!symbol`` (and optional C++ demangled name) into a capability
    domain and base weight. Boilerplate runtime helpers receive weight ``0.0``."""
    combined = f"{api_name} {demangled or ''}".lower()
    bare = api_name.split("->")[-1].split("!")[-1].split("(")[0].split("[")[0].rstrip("]").strip().lower()

    if bare in _CRT_EXACT_NAMES or any(tok in combined for tok in _CRT_BOILERPLATE_SUBSTRS):
        return ("CRT_BOILERPLATE", 0.0)

    # Exact socket verbs that could substring-collide if not checked on `bare`
    if bare in ("connect", "send", "recv", "sendto", "recvfrom", "socket", "bind"):
        return ("NETWORK_IPC", 4.8)

    for dom, weight, patterns in _DOMAIN_RULES:
        if any(p in combined for p in patterns):
            return (dom, weight)

    # MFC / Qt / GUI framework calls often carry dialog/window/string semantics
    if any(mfc_k in combined for mfc_k in ("cdialog", "cwnd", "domodal", "messagebox", "cwinapp")):
        return ("UI_ERROR_SINK", 4.2)

    return ("GENERAL_API", 0.8)


def _check_post_call_return_gate(
    image: core.ImagePort,
    sample: core.SampleIdentity,
    caller_insn_rva: int,
    md: Cs,
) -> tuple[bool, str | None]:
    """Inspect instructions immediately following a ``call`` at ``caller_insn_rva`` to detect
    a return-value gate (e.g. ``call vm_stub; mov esi, eax; test al, al; jne ...``).

    Stops immediately at control-flow terminators (``ret``/``retn``/``jmp``/``int3``) and
    tracks clobbers of ``eax``/``rax`` (e.g. ``xor eax, eax``, ``mov eax, 0``, ``or eax, -1``)
    so epilogue returns never bleed into adjacent cold blocks.
    """
    raw = image.read(caller_insn_rva, 28)
    if not raw or len(raw) < 7:
        return (False, None)
    insns = list(md.disasm(raw, caller_insn_rva))
    if not insns:
        return (False, None)
    # Skip the call instruction itself if aligned at index 0
    start_idx = 1 if insns[0].mnemonic.lower() in ("call", "jmp") else 0
    window = insns[start_idx : start_idx + 5]
    if not window:
        return (False, None)

    ret_aliases = {"al", "ax", "eax", "rax"}
    saw_ret_test = False
    preview_parts: list[str] = []
    for ins in window:
        mn = ins.mnemonic.lower()
        op_s = ins.op_str.strip()
        text = f"{mn} {op_s}".strip()
        preview_parts.append(f"0x{ins.address:X}: {text}")

        # Never scan past `ret`/`jmp`/`int3` into an unrelated cold block!
        if mn in ("ret", "retn", "retf", "iret", "iretd", "iretq", "jmp", "int3", "ud2", "hlt"):
            break

        # Track `mov esi, eax` return-value save before `test`/`cmp`, and drop clobbered aliases
        if mn in ("mov", "movzx", "movsx", "movsxd", "lea") and "," in op_s:
            dst, src = [x.strip().lower() for x in op_s.split(",", 1)]
            if src in ret_aliases and re.fullmatch(r"[er]?[abcds][xip]|r\d+[dwb]?|[abcd][hl]", dst):
                ret_aliases.add(dst)
            elif dst in ret_aliases:
                ret_aliases.discard(dst)
                if dst in ("eax", "rax"):
                    ret_aliases -= {"al", "ax", "eax", "rax"}
        elif mn in ("xor", "sub", "or", "pop") and op_s:
            parts_o = [x.strip().lower() for x in op_s.split(",", 1)]
            lhs = parts_o[0]
            rhs = parts_o[1] if len(parts_o) > 1 else ""
            if (
                (mn in ("xor", "sub") and lhs == rhs)
                or (mn == "or" and rhs in ("-1", "0xffffffff", "0xff"))
                or mn == "pop"
            ):
                if lhs in ("al", "ax", "eax", "rax"):
                    ret_aliases -= {"al", "ax", "eax", "rax"}
                else:
                    ret_aliases.discard(lhs)

        if mn in ("test", "cmp") and "," in op_s:
            lhs = op_s.split(",", 1)[0].strip().lower()
            if lhs in ret_aliases:
                saw_ret_test = True
        elif mn in ("or", "and") and "," in op_s:
            lhs, rhs = [x.strip().lower() for x in op_s.split(",", 1)]
            if lhs == rhs and lhs in ret_aliases:
                saw_ret_test = True
        elif saw_ret_test and mn.startswith("j") and mn != "jmp":
            return (True, " ; ".join(preview_parts))

    return (False, None)


def triage_binary(
    pe_path: str | Path,
    image_path: str | Path | None = None,
    lab_dir: str | Path | None = None,
    funcs_dump_path: str | Path | None = None,
    top_k: int = 20,
    preview_devirt_top: int = 5,
    ctx: core.AnalysisContext | None = None,
    diff_rep: dict[str, Any] | None = None,
    xrefs_rep: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Rank business-logic candidate functions, virtualized entrypoints, and external hooks."""
    if ctx is None:
        ctx = core.build_context(pe_path, image_path, verbose=False)
    sample = ctx.sample
    image = ctx.image
    eff_base = ctx.effective_base

    eff_lab_dir = lab_dir
    if eff_lab_dir is None:
        mj = core.find_modules_json(image_path)
        if mj is not None:
            eff_lab_dir = str(mj.parent)

    xr = xrefs_rep if xrefs_rep is not None else xrefs.build_xrefs(
        pe_path,
        image_path=image_path,
        lab_dir=eff_lab_dir,
        funcs_dump_path=funcs_dump_path,
        limit=0,
        ctx=ctx,
    )

    cookie_vm_pairs: set[tuple[str, str]] = {
        (p["vm_enter_rva"], p["pushed_key"])
        for p in (xr.get("security_cookie_vm_pairs") or [])
        if p.get("vm_enter_rva") and p.get("pushed_key")
    }
    cookie_funcs: set[str] = set(xr.get("security_cookie_functions") or [])
    vmt_slot_methods: dict[str, list[dict[str, Any]]] = xr.get("vmt_slot_methods") or {}
    # Index best VM_BRIDGE (or first method) per VMT slot byte offset
    vmt_slot_best: dict[int, dict[str, Any]] = {}
    for slot_hex, m_list in vmt_slot_methods.items():
        try:
            s_off_i = int(slot_hex, 0)
        except ValueError:
            continue
        chosen_m = next((m for m in m_list if m.get("target_vm_callsite")), None) or (
            next((m for m in m_list if "VM_BRIDGE" in str(m.get("archetype") or "")), None)
        ) or (m_list[0] if m_list else None)
        if chosen_m is not None:
            vmt_slot_best[s_off_i] = chosen_m

    total_funcs = max(10, int(xr["summary"].get("discovered_code_functions") or 10))
    func_map: dict[str, dict[str, Any]] = {
        f["function_rva"]: f for f in xr.get("function_xrefs", []) if f.get("function_rva")
    }

    # Document frequency: how many distinct functions call each canonical API
    api_df: Counter[str] = Counter()
    api_meta: dict[str, dict[str, Any]] = {}
    for a_item in xr.get("api_xrefs", []):
        api_nm = a_item["api"]
        api_meta[api_nm] = a_item
        fn_set = {
            c["enclosing_function"]
            for c in a_item.get("callsites", [])
            if c.get("enclosing_function")
        }
        api_df[api_nm] = max(len(fn_set), 1)

    # Scan conditional VMT decision gates (`jcc -> call [reg + slot]`) and map to enclosing functions
    vmt_gates_by_fn: dict[str, list[dict[str, Any]]] = defaultdict(list)
    try:
        vmt_cs_list = vmt.find_vmt_callsites(image, sample, slot_offset=None, max_results=250)
        # Build sorted start list from func_map + xrefs helper for fast lookup
        known_starts = sorted(int(k, 16) for k in func_map)
        for vcs in vmt_cs_list:
            if not vcs.is_conditional_decision:
                continue
            sec_v = sample.section_of(vcs.rva)
            if sec_v is None or sec_v.name_is_anomalous:
                continue
            if known_starts:
                from bisect import bisect_right
                idx = bisect_right(known_starts, vcs.rva) - 1
                if idx >= 0 and vcs.rva - known_starts[idx] <= 0x8000:
                    sec_fn = sample.section_of(known_starts[idx])
                    if sec_fn is not None and sec_fn.name == sec_v.name:
                        fn_key = f"0x{known_starts[idx]:X}"
                        vmt_gates_by_fn[fn_key].append(vcs.to_dict())
    except Exception:
        pass

    md = Cs(CS_ARCH_X86, CS_MODE_64 if sample.arch is core.Arch.X64 else CS_MODE_32)

    # First pass: compute per-function domain profile & local API IDF score
    fn_domains: dict[str, set[str]] = defaultdict(set)
    fn_scored_apis: dict[str, list[dict[str, Any]]] = defaultdict(list)

    for fn_rva_s, f_obj in func_map.items():
        seen_apis_in_fn: Counter[str] = Counter()
        for ac in f_obj.get("api_calls", []):
            seen_apis_in_fn[ac["api"]] += 1

        for api_nm, call_cnt in seen_apis_in_fn.items():
            meta = api_meta.get(api_nm) or {}
            dem = meta.get("demangled")
            dom, base_w = classify_api_domain(api_nm, dem)
            if base_w <= 0.0:
                continue
            if dom != "GENERAL_API":
                fn_domains[fn_rva_s].add(dom)
            idf = math.log2(1.0 + total_funcs / (1.0 + api_df[api_nm]))
            # Sublinear multiplicity so 10 repeated calls don't drown distinct rare APIs
            contrib = base_w * idf * (1.0 + 0.25 * math.log2(call_cnt))
            fn_scored_apis[fn_rva_s].append({
                "api": api_nm,
                "demangled": dem,
                "domain": dom,
                "calls_in_fn": call_cnt,
                "global_fn_df": api_df[api_nm],
                "score": round(contrib, 2),
            })
        fn_scored_apis[fn_rva_s].sort(key=lambda x: -x["score"])

        if f_obj.get("constants"):
            fn_domains[fn_rva_s].add("HARDWARE_IO")

    # Second pass: structural patterns (VM-Sandwich, 1-hop sink reachability, IOCTLs, strings, VMT gates)
    ranked_functions: list[dict[str, Any]] = []
    vm_caller_best_score: dict[tuple[int, int], tuple[float, str, str, str]] = {}

    for fn_rva_s, f_obj in func_map.items():
        if fn_rva_s in cookie_funcs or f_obj.get("is_security_cookie_check"):
            continue
        fn_rva_int = int(fn_rva_s, 16)
        api_items = fn_scored_apis.get(fn_rva_s, [])
        api_score = sum(x["score"] for x in api_items[:12])  # cap top 12 distinct APIs per function

        domains_here = set(fn_domains.get(fn_rva_s, set()))
        callee_domains: set[str] = set()
        for callee_s in f_obj.get("callees", []):
            callee_domains |= fn_domains.get(callee_s, set())

        patterns: list[str] = []
        bonus = 0.0

        # 1. Win32 IOCTL `CTL_CODE` constants
        consts = f_obj.get("constants") or []
        unique_ioctls = sorted({c["value"] for c in consts})
        if unique_ioctls:
            bonus += 18.0 * min(len(unique_ioctls), 4)
            patterns.append(f"IOCTL_CONSTANTS({','.join(unique_ioctls[:4])})")

        # 2. High-signal strings
        strs = f_obj.get("strings") or []
        sig_strs = [s["value"] for s in strs if _HIGH_SIGNAL_STR_RE.search(s["value"])]
        if sig_strs:
            bonus += 8.0 * min(len(sig_strs), 3)
            patterns.append("HIGH_SIGNAL_STRINGS")

        # 3. VM-Return Gate & VM-Sandwich Gate (excluding virtualized MSVC `@__security_check_cookie@4`!)
        vm_calls_all = f_obj.get("vm_calls") or []
        vm_calls = [
            vc for vc in vm_calls_all
            if not vc.get("is_security_cookie_check")
            and (vc["vm_enter_rva"], vc["pushed_key"]) not in cookie_vm_pairs
        ]
        gate_previews: list[str] = []
        if vm_calls:
            seen_insns: set[int] = set()
            for vc in vm_calls:
                c_ins_s = vc.get("caller_insn_rva") or vc.get("callsite_rva")
                if not c_ins_s:
                    continue
                c_ins_rva = int(c_ins_s, 16)
                if c_ins_rva in seen_insns:
                    continue
                seen_insns.add(c_ins_rva)
                is_gate, g_prev = _check_post_call_return_gate(image, sample, c_ins_rva, md)
                if is_gate and g_prev:
                    gate_previews.append(g_prev)

            all_reach_domains = domains_here | callee_domains
            has_trampoline_entry = any(bool(vc.get("via_trampoline")) for vc in vm_calls)
            if has_trampoline_entry:
                bonus += 22.0
                patterns.append("VM_TRAMPOLINE_ENTRY")
            if gate_previews and (all_reach_domains & {"UI_ERROR_SINK", "HARDWARE_IO", "CRYPTO_VERIFY", "NETWORK_IPC", "ENV_PERSISTENCE"}):
                bonus += 28.0
                patterns.append("VM_SANDWICH_GATE")
            elif gate_previews:
                bonus += 16.0
                patterns.append("VM_RETURN_GATE")
            elif all_reach_domains & {"UI_ERROR_SINK", "HARDWARE_IO", "CRYPTO_VERIFY", "NETWORK_IPC"}:
                bonus += 10.0
                patterns.append("VM_HYBRID_CALLER")
            elif not has_trampoline_entry:
                bonus += 4.0 * min(len(vm_calls), 4)
                patterns.append(f"VM_PROTECTED_CALLER(x{len(vm_calls)})")

        # 4. Conditional VMT decision callsites inside this function (+ VMT slot -> VM_BRIDGE linking)
        vmt_gates = vmt_gates_by_fn.get(fn_rva_s, [])
        enriched_vmt_gates: list[dict[str, Any]] = []
        linked_vmt_vm_targets: list[tuple[int, int, str, str]] = []
        if vmt_gates:
            bonus += 14.0
            patterns.append(f"CONDITIONAL_VMT_GATE(x{len(vmt_gates)})")
            for g in vmt_gates:
                slot_off_s = str(g.get("slot_offset") or "0x0")
                try:
                    slot_off_i = int(slot_off_s, 0)
                except ValueError:
                    slot_off_i = -1
                slot_m = vmt_slot_best.get(slot_off_i)
                g_out: dict[str, Any] = {
                    "rva": g["rva"],
                    "slot_offset": slot_off_s,
                    "condition": g["condition_mnemonic"],
                    "call": g["call_insn"],
                }
                if slot_m is not None:
                    g_out["vmt_label"] = slot_m.get("label")
                    if slot_m.get("target_vm_callsite"):
                        g_out["target_vm_callsite"] = slot_m["target_vm_callsite"]
                        g_out["vm_enter_rva"] = slot_m.get("vm_enter_rva")
                        g_out["pushed_key"] = slot_m.get("pushed_key")
                        if (slot_m.get("vm_enter_rva"), slot_m.get("pushed_key")) not in cookie_vm_pairs:
                            linked_vmt_vm_targets.append((
                                int(slot_m["vm_enter_rva"], 16),
                                int(slot_m["pushed_key"], 16),
                                str(slot_m["target_vm_callsite"]),
                                f"{slot_m.get('label')} (+{slot_off_s})",
                            ))
                enriched_vmt_gates.append(g_out)
            if linked_vmt_vm_targets:
                bonus += 10.0
                first_vmt_cs = linked_vmt_vm_targets[0][2]
                patterns.append(f"VMT_VM_SLOT({first_vmt_cs})")

        # 5. VMT `VM_BRIDGE` or `FLAG_EXTRACTOR` method bonus
        lbl = str(f_obj.get("label") or "")
        if "VM_BRIDGE" in lbl:
            bonus += 12.0
            patterns.append("VMT_VM_BRIDGE")
        elif "FLAG_EXTRACTOR" in lbl:
            bonus += 8.0
            patterns.append("VMT_FLAG_EXTRACTOR")

        # 6. Multi-domain convergence bonus (e.g. HARDWARE_IO + UI_ERROR_SINK in same/1-hop function)
        combined_doms = (domains_here | callee_domains) - {"ANTI_ANALYSIS"}
        if len(combined_doms) >= 2:
            bonus += 10.0 * (len(combined_doms) - 1)
            patterns.append(f"MULTI_DOMAIN({'+'.join(sorted(combined_doms))})")

        total_score = round(api_score + bonus, 2)
        if total_score <= 0.0:
            continue

        # Deduplicate `(vm_enter_rva, pushed_key)` pairs referenced by this function
        dedup_vm: list[dict[str, Any]] = []
        seen_vm_pair: set[tuple[str, str]] = set()
        for vc in vm_calls:
            pair = (vc["vm_enter_rva"], vc["pushed_key"])
            if pair not in seen_vm_pair:
                seen_vm_pair.add(pair)
                dedup_vm.append(vc)
                ve_int = int(vc["vm_enter_rva"], 16)
                pk_int = int(vc["pushed_key"], 16)
                prev_best = vm_caller_best_score.get((ve_int, pk_int))
                if prev_best is None or total_score > prev_best[0]:
                    vm_caller_best_score[(ve_int, pk_int)] = (total_score, fn_rva_s, lbl, vc["callsite_rva"])

        # Propagate host function triage score into linked VMT `VM_BRIDGE` targets (e.g. slot +0x5C -> 0x4250B6)
        for ve_int, pk_int, vmt_cs_hex, vmt_desc in linked_vmt_vm_targets:
            prev_best = vm_caller_best_score.get((ve_int, pk_int))
            if prev_best is None or total_score > prev_best[0]:
                vm_caller_best_score[(ve_int, pk_int)] = (
                    total_score,
                    fn_rva_s,
                    f"{lbl} via {vmt_desc}" if lbl else vmt_desc,
                    vmt_cs_hex,
                )

        ranked_functions.append({
            "function_rva": fn_rva_s,
            "function_va": f"0x{eff_base + fn_rva_int:X}",
            "label": lbl,
            "triage_score": total_score,
            "api_idf_score": round(api_score, 2),
            "structural_bonus": round(bonus, 2),
            "domains": sorted(domains_here | callee_domains),
            "patterns": patterns,
            "top_apis": api_items[:6],
            "ioctl_constants": unique_ioctls[:8],
            "matched_strings": list(dict.fromkeys(sig_strs or [s["value"] for s in strs]))[:6],
            "vm_return_gates": gate_previews[:4],
            "vmt_decision_gates": enriched_vmt_gates[:6],
            "vm_calls": dedup_vm[:8],
            "callees": f_obj.get("callees", [])[:10],
            "callers": f_obj.get("callers", [])[:10],
        })

    ranked_functions.sort(key=lambda x: (-x["triage_score"], x["function_rva"]))

    # Rank virtualized `(vm_enter_rva, pushed_key)` entrypoints by caller score + hub rarity
    hub_caller_counts = {vi.enter_rva: max(vi.caller_count, 1) for vi in ctx.vm_enters}
    vm_candidates: list[dict[str, Any]] = []
    seen_vm_cand: set[tuple[int, int]] = set()
    demoted_cookie_cnt = 0

    for vi in ctx.vm_enters:
        hub_rarity = math.log2(1.0 + 200.0 / (1.0 + hub_caller_counts[vi.enter_rva]))
        ent_hex_v = f"0x{vi.enter_rva:X}"
        for cs in vi.callsites:
            pair_k = (vi.enter_rva, cs.pushed_key)
            if pair_k in seen_vm_cand:
                continue
            seen_vm_cand.add(pair_k)
            key_hex_v = f"0x{cs.pushed_key:08X}"
            is_cookie_vm = (ent_hex_v, key_hex_v) in cookie_vm_pairs
            if is_cookie_vm:
                demoted_cookie_cnt += 1
                vm_candidates.append({
                    "callsite_rva": f"0x{cs.callsite_rva:X}",
                    "bridge_rva": f"0x{cs.bridge_rva:X}" if cs.bridge_rva is not None else None,
                    "vm_enter_rva": ent_hex_v,
                    "pushed_key": key_hex_v,
                    "arch": vi.arch.value,
                    "hub_caller_count": vi.caller_count,
                    "caller_function": None,
                    "caller_label": "__security_check_cookie_vm",
                    "tag": "MSVC_GS_COOKIE",
                    "triage_score": 0.5,
                    "devirt_cmd": f"vmplens devirt <pe> --at 0x{cs.callsite_rva:X} --cfg",
                })
                continue
            caller_info = vm_caller_best_score.get(pair_k)
            c_score = caller_info[0] if caller_info else 0.0
            c_fn = caller_info[1] if caller_info else None
            c_lbl = caller_info[2] if caller_info else None
            chosen_cs_hex = caller_info[3] if caller_info else f"0x{cs.callsite_rva:X}"
            # Embedded 64-bit Heaven's Gate sub-VMs or native-attributed `.text` callers rank above
            # unattributed internal VM hubs!
            arch_boost = 12.0 if vi.arch != sample.arch else 0.0
            native_caller_boost = 16.0 if c_fn is not None else 0.0
            vm_score = round(c_score + 4.0 * hub_rarity + arch_boost + native_caller_boost, 2)
            vm_candidates.append({
                "callsite_rva": chosen_cs_hex,
                "bridge_rva": f"0x{cs.bridge_rva:X}" if cs.bridge_rva is not None else None,
                "vm_enter_rva": ent_hex_v,
                "pushed_key": key_hex_v,
                "arch": vi.arch.value,
                "hub_caller_count": vi.caller_count,
                "caller_function": c_fn,
                "caller_label": c_lbl,
                "triage_score": vm_score,
                "devirt_cmd": f"vmplens devirt <pe> --at {chosen_cs_hex} --cfg",
            })

    # Also include `.text` trampoline-resolved VM entries that were attributed directly in `xrefs`
    for (ve_int, pk_int), (c_score, c_fn, c_lbl, chosen_cs_hex) in vm_caller_best_score.items():
        if (ve_int, pk_int) in seen_vm_cand:
            continue
        ent_hex_t = f"0x{ve_int:X}"
        key_hex_t = f"0x{pk_int:08X}"
        if (ent_hex_t, key_hex_t) in cookie_vm_pairs:
            continue
        seen_vm_cand.add((ve_int, pk_int))
        h_cnt = hub_caller_counts.get(ve_int, 1)
        hub_rarity = math.log2(1.0 + 200.0 / (1.0 + h_cnt))
        vm_score = round(c_score + 4.0 * hub_rarity + 16.0, 2)
        vm_candidates.append({
            "callsite_rva": chosen_cs_hex,
            "bridge_rva": None,
            "vm_enter_rva": ent_hex_t,
            "pushed_key": key_hex_t,
            "arch": sample.arch.value,
            "hub_caller_count": h_cnt,
            "caller_function": c_fn,
            "caller_label": c_lbl,
            "triage_score": vm_score,
            "devirt_cmd": f"vmplens devirt <pe> --at {chosen_cs_hex} --cfg",
        })

    vm_candidates.sort(key=lambda x: (-x["triage_score"], x["vm_enter_rva"], x["callsite_rva"]))

    # Identify high-signal runtime strings with ZERO `.text` native xrefs (likely referenced inside pure VM bytecode)
    referenced_str_rvas = {int(s["string_rva"], 16) for s in (xr.get("string_xrefs") or []) if s.get("string_rva")}
    referenced_str_vals = {str(s.get("value") or "") for s in (xr.get("string_xrefs") or [])}
    unref_high_sig: list[dict[str, Any]] = []
    seen_unref_vals: set[str] = set()
    if diff_rep is not None and diff_rep.get("new_runtime_strings"):
        for s_it in diff_rep.get("new_runtime_strings") or []:
            val = str(s_it.get("value") or "").strip()
            if not val or val in referenced_str_vals or val in seen_unref_vals:
                continue
            try:
                s_rva_i = int(str(s_it.get("rva", "0")), 0)
            except ValueError:
                s_rva_i = -1
            if s_rva_i in referenced_str_rvas:
                continue
            if _HIGH_SIGNAL_STR_RE.search(val):
                seen_unref_vals.add(val)
                unref_high_sig.append({
                    "string_rva": s_it.get("rva") or f"0x{max(0, s_rva_i):X}",
                    "section": s_it.get("section") or "",
                    "encoding": s_it.get("encoding") or "ascii",
                    "value": val,
                    "note": "likely_inside_vm_or_resource",
                })
                if len(unref_high_sig) >= 40:
                    break
    else:
        extracted_all = xrefs._extract_section_strings(image, sample)
        for s_rva_i, (val, enc) in extracted_all.items():
            if s_rva_i in referenced_str_rvas or val in referenced_str_vals or val in seen_unref_vals:
                continue
            sec_s = sample.section_of(s_rva_i)
            if sec_s is None or sec_s.name.lower() not in (".rdata", ".data", ".rodata", "data"):
                continue
            if _HIGH_SIGNAL_STR_RE.search(val):
                seen_unref_vals.add(val)
                unref_high_sig.append({
                    "string_rva": f"0x{s_rva_i:X}",
                    "section": sec_s.name,
                    "encoding": enc,
                    "value": val,
                    "note": "likely_inside_vm_or_resource",
                })
                if len(unref_high_sig) >= 40:
                    break

    # Attach lightweight static `devirt` previews to the top `preview_devirt_top` VM entrypoints
    shared_h_cache: dict[Any, Any] = {}
    for vc_item in vm_candidates[: max(0, preview_devirt_top)]:
        try:
            dv = devirt.trace_bytecode(
                pe_path,
                image_path=image_path,
                at_rva=vc_item["callsite_rva"],
                max_steps=20,
                ctx=ctx,
                handler_cache=shared_h_cache,
            )
            vc_item["preview_steps"] = dv.get("steps_decoded", 0)
            vc_item["preview_stop_reason"] = dv.get("stop_reason")
            vc_item["preview_archetypes"] = dv.get("archetype_histogram", {})
            vc_item["vreg_initial_map"] = dv.get("vreg_initial_map", {})
        except Exception:
            pass

    # Build recommended non-invasive external DLL hooks sorted by domain weight * IDF
    ext_hooks: list[dict[str, Any]] = []
    for api_nm, a_item in api_meta.items():
        dom, base_w = classify_api_domain(api_nm, a_item.get("demangled"))
        if dom in ("CRT_BOILERPLATE", "GENERAL_API") or base_w <= 0.0:
            continue
        df_v = api_df[api_nm]
        idf_v = math.log2(1.0 + total_funcs / (1.0 + df_v))
        h_score = round(base_w * idf_v, 2)
        ext_hooks.append({
            "api": api_nm,
            "demangled": a_item.get("demangled"),
            "domain": dom,
            "callsite_count": a_item["callsite_count"],
            "distinct_caller_functions": df_v,
            "priority_score": h_score,
            "sample_callers": [
                c["enclosing_function"]
                for c in a_item.get("callsites", [])
                if c.get("enclosing_function")
            ][:5],
        })
    ext_hooks.sort(key=lambda x: (-x["priority_score"], x["callsite_count"], x["api"]))

    domain_summary: Counter[str] = Counter()
    for rf in ranked_functions:
        for d in rf["domains"]:
            domain_summary[d] += 1

    cap = top_k if top_k > 0 else len(ranked_functions)
    return {
        "sample": str(sample.path),
        "arch": sample.arch.value,
        "effective_image_base": f"0x{eff_base:X}",
        "summary": {
            "discovered_functions": xr["summary"]["discovered_code_functions"],
            "scored_business_functions": len(ranked_functions),
            "vm_sandwich_gates": sum(1 for r in ranked_functions if "VM_SANDWICH_GATE" in r["patterns"]),
            "vm_return_gates": sum(1 for r in ranked_functions if "VM_RETURN_GATE" in r["patterns"]),
            "conditional_vmt_gates": sum(1 for r in ranked_functions if any(p.startswith("CONDITIONAL_VMT_GATE") for p in r["patterns"])),
            "ioctl_constants_found": xr["summary"]["total_ioctl_constants"],
            "security_cookie_vm_entries_demoted": demoted_cookie_cnt,
            "unreferenced_high_signal_strings_count": len(unref_high_sig),
            "domain_function_counts": dict(domain_summary.most_common()),
        },
        "ranked_functions": ranked_functions[:cap],
        "ranked_vm_entries": vm_candidates[:cap],
        "recommended_external_hooks": ext_hooks[: min(cap, 25)],
        "unreferenced_high_signal_strings": unref_high_sig,
    }
