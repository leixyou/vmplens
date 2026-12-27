"""Strictly Read-Only IDE Annotation & Static Reverse-Engineering Report Exporters (v1.18.0).

Exports VMPLens static decompilation results, reconstructed C structs, VMT layouts, resolved
import stubs, and unified call-graph intelligence into:
  1. ``export_c_header``: Self-contained C99 ``.h`` header with deduplicated ``struct``s,
     VMT vtable layouts, Win32 fallback typedefs, and typed function prototypes.
  2. ``export_ida_script``: Pure read-only IDAPython annotation script (IDA 7.x / 8.x / 9.x)
     applying symbols, parsed C types, function prototypes, and repeatable comments relative to
     ``ida_nalt.get_imagebase()``.
  3. ``export_ghidra_script``: Pure read-only Ghidra annotation script applying labels,
     ``CParser`` data types, plate comments, and EOL comments relative to ``currentProgram``.
  4. ``export_binja_script``: Pure read-only Binary Ninja annotation script applying parsed
     types, user symbols, and address/function comments on ``bv``.
  5. ``export_static_report`` & ``write_annotation_bundle``: Structured Markdown dossier
     (with Mermaid call-graph, prototype matrix, struct catalog, API/string/IOCTL xrefs, and
     IR reduction fidelity metrics) + JSON summary and multi-format bundle writer.

All exporters operate strictly on metadata, symbols, types, and comments without mutating
any binary image bytes on disk or in tool databases.
"""

from __future__ import annotations

import json
from pathlib import Path
import re
from typing import Any

from . import core as F
from . import query_ops


_IDENT_CLEAN_RE = re.compile(r"[^A-Za-z0-9_]")
_PROTO_LINE_RE = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_\s\*]+?\([^\)]*\))\s*\{", re.M)

_WIN32_FALLBACK_TYPEDEFS = """\
#ifndef _WINDOWS_
typedef void VOID;
typedef void* PVOID;
typedef void* LPVOID;
typedef const void* LPCVOID;
typedef int32_t BOOL;
typedef uint8_t BYTE;
typedef uint8_t UCHAR;
typedef uint16_t WORD;
typedef uint16_t USHORT;
typedef uint32_t DWORD;
typedef uint32_t UINT;
typedef uint64_t QWORD;
typedef uint32_t ULONG;
typedef int32_t LONG;
typedef int32_t NTSTATUS;
typedef int32_t LSTATUS;
typedef int32_t HRESULT;
typedef uintptr_t SIZE_T;
typedef uintptr_t ULONG_PTR;
typedef intptr_t LONG_PTR;
typedef uintptr_t UINT_PTR;
typedef intptr_t INT_PTR;
typedef uintptr_t DWORD_PTR;
typedef uintptr_t SOCKET;
typedef uintptr_t WPARAM;
typedef intptr_t LPARAM;
typedef intptr_t LRESULT;
typedef void* HANDLE;
typedef void* HMODULE;
typedef void* HINSTANCE;
typedef void* HWND;
typedef void* HKEY;
typedef void* HINTERNET;
typedef void* BCRYPT_ALG_HANDLE;
typedef void* BCRYPT_KEY_HANDLE;
typedef void* BCRYPT_HASH_HANDLE;
typedef uintptr_t HCRYPTPROV;
typedef uintptr_t HCRYPTHASH;
typedef uintptr_t HCRYPTKEY;
typedef const char* LPCSTR;
typedef char* LPSTR;
typedef const wchar_t* LPCWSTR;
typedef wchar_t* LPWSTR;
typedef BYTE* PBYTE;
typedef BYTE* LPBYTE;
typedef DWORD* PDWORD;
typedef DWORD* LPDWORD;
typedef ULONG* PULONG;
typedef HANDLE* PHANDLE;
typedef HKEY* PHKEY;
#endif

#ifndef _MSC_VER
#ifndef __cdecl
#define __cdecl
#endif
#ifndef __stdcall
#define __stdcall
#endif
#ifndef __thiscall
#define __thiscall
#endif
#ifndef __fastcall
#define __fastcall
#endif
#endif"""


def _standalone_ide_typedef_preamble(is_x64: bool = False) -> str:
    """Self-contained `#include`-free C99 + Win32 base typedefs for IDA / Ghidra / Binary Ninja C parsers."""
    uptr_t = "unsigned long long" if is_x64 else "unsigned int"
    iptr_t = "long long" if is_x64 else "int"
    return "\n".join([
        "typedef unsigned char bool;",
        "typedef unsigned short wchar_t;",
        "typedef signed char int8_t;",
        "typedef unsigned char uint8_t;",
        "typedef short int16_t;",
        "typedef unsigned short uint16_t;",
        "typedef int int32_t;",
        "typedef unsigned int uint32_t;",
        "typedef long long int64_t;",
        "typedef unsigned long long uint64_t;",
        f"typedef {uptr_t} uintptr_t;",
        f"typedef {iptr_t} intptr_t;",
        f"typedef {uptr_t} size_t;",
        "typedef void VOID;",
        "typedef void* PVOID;",
        "typedef void* LPVOID;",
        "typedef const void* LPCVOID;",
        "typedef int32_t BOOL;",
        "typedef uint8_t BYTE;",
        "typedef uint8_t UCHAR;",
        "typedef uint16_t WORD;",
        "typedef uint16_t USHORT;",
        "typedef uint32_t DWORD;",
        "typedef uint32_t UINT;",
        "typedef uint64_t QWORD;",
        "typedef uint32_t ULONG;",
        "typedef int32_t LONG;",
        "typedef int32_t NTSTATUS;",
        "typedef int32_t LSTATUS;",
        "typedef int32_t HRESULT;",
        "typedef uintptr_t SIZE_T;",
        "typedef uintptr_t ULONG_PTR;",
        "typedef intptr_t LONG_PTR;",
        "typedef uintptr_t UINT_PTR;",
        "typedef intptr_t INT_PTR;",
        "typedef uintptr_t DWORD_PTR;",
        "typedef uintptr_t SOCKET;",
        "typedef uintptr_t WPARAM;",
        "typedef intptr_t LPARAM;",
        "typedef intptr_t LRESULT;",
        "typedef void* HANDLE;",
        "typedef void* HMODULE;",
        "typedef void* HINSTANCE;",
        "typedef void* HWND;",
        "typedef void* HKEY;",
        "typedef void* HINTERNET;",
        "typedef void* BCRYPT_ALG_HANDLE;",
        "typedef void* BCRYPT_KEY_HANDLE;",
        "typedef void* BCRYPT_HASH_HANDLE;",
        "typedef uintptr_t HCRYPTPROV;",
        "typedef uintptr_t HCRYPTHASH;",
        "typedef uintptr_t HCRYPTKEY;",
        "typedef const char* LPCSTR;",
        "typedef char* LPSTR;",
        "typedef const wchar_t* LPCWSTR;",
        "typedef wchar_t* LPWSTR;",
        "typedef BYTE* PBYTE;",
        "typedef BYTE* LPBYTE;",
        "typedef DWORD* PDWORD;",
        "typedef DWORD* LPDWORD;",
        "typedef ULONG* PULONG;",
        "typedef HANDLE* PHANDLE;",
        "typedef HKEY* PHKEY;",
    ])


def _sanitize_c_ident(raw: str, fallback: str = "vmp_sym") -> str:
    s = _IDENT_CLEAN_RE.sub("_", str(raw or "").strip())
    s = re.sub(r"_+", "_", s).strip("_")
    if not s:
        return fallback
    if s[0].isdigit():
        s = f"_{s}"
    return s


def _parse_rva_int(raw_val: Any) -> int | None:
    if raw_val is None:
        return None
    if isinstance(raw_val, int):
        return raw_val if raw_val >= 0 else None
    s = str(raw_val).strip()
    if not s:
        return None
    try:
        v = int(s, 0)
        return v if v >= 0 else None
    except ValueError:
        return None


def _normalize_decompiled_item(item: dict[str, Any], index: int = 0) -> dict[str, Any]:
    fn_meta = item.get("function") if isinstance(item.get("function"), dict) else {}
    t_info = item.get("type_info") if isinstance(item.get("type_info"), dict) else {}
    cs_rva = _parse_rva_int(fn_meta.get("callsite_rva") or item.get("callsite_rva"))
    ve_rva = _parse_rva_int(fn_meta.get("vm_enter_rva") or item.get("vm_enter_rva") or item.get("function_rva"))
    primary_rva = cs_rva if cs_rva is not None else ve_rva

    raw_name = (
        t_info.get("func_name")
        or fn_meta.get("name")
        or (item.get("function") if isinstance(item.get("function"), str) else None)
        or (f"vmp_sub_{primary_rva:X}" if primary_rva is not None else f"vmp_sub_{index}")
    )
    name = _sanitize_c_ident(str(raw_name), fallback=f"vmp_sub_{index}")
    arch = str(fn_meta.get("arch") or item.get("arch") or "x86").lower()
    is_x64 = arch == "x64"

    pseudo_c = str(item.get("pseudo_c") or "").strip()
    typed_pseudo_c = str(item.get("typed_pseudo_c") or "").strip()
    best_c = typed_pseudo_c or pseudo_c

    proto = str(t_info.get("prototype") or "").strip().rstrip(";").strip()
    if not proto and best_c:
        m_p = _PROTO_LINE_RE.search(best_c)
        if m_p:
            proto = re.sub(r"\s+", " ", m_p.group(1)).strip()
    if not proto:
        ret_t = str(t_info.get("return_type") or ("uint64_t" if is_x64 else "uint32_t")).strip()
        cc = str(t_info.get("calling_conv") or ("__fastcall" if is_x64 else "__cdecl")).strip()
        params = t_info.get("params")
        if isinstance(params, list) and params:
            p_strs: list[str] = []
            for p_idx, p_entry in enumerate(params):
                if isinstance(p_entry, dict):
                    pt = str(p_entry.get("type") or p_entry.get("c_type") or ("uint64_t" if is_x64 else "uint32_t"))
                    pn = _sanitize_c_ident(str(p_entry.get("name") or f"arg{p_idx}"), f"arg{p_idx}")
                    p_strs.append(f"{pt} {pn}")
                elif isinstance(p_entry, (list, tuple)) and len(p_entry) >= 2:
                    p_strs.append(f"{p_entry[0]} {_sanitize_c_ident(str(p_entry[1]), f'arg{p_idx}')}")
                else:
                    p_strs.append(str(p_entry))
            sig_params = ", ".join(p_strs)
        else:
            sig_params = "void"
        proto = f"{ret_t} {cc} {name}({sig_params})".strip()

    fidelity = str(fn_meta.get("fidelity") or item.get("fidelity") or "static_complete")
    init_ir = int(fn_meta.get("initial_ir_insns") or item.get("initial_ir_insns") or 0)
    opt_ir = int(fn_meta.get("optimized_ir_insns") or item.get("optimized_ir_insns") or 0)
    ratio = fn_meta.get("ir_reduction_ratio")
    if ratio is None and init_ir > 0:
        ratio = round(max(0.0, 1.0 - (opt_ir / max(init_ir, 1))), 4)

    ftel = item.get("frontend_telemetry") if isinstance(item.get("frontend_telemetry"), dict) else {}
    ext_calls = list(ftel.get("external_calls") or item.get("external_calls") or [])
    const_ann = list(t_info.get("const_annotations") or [])

    return {
        "name": name,
        "arch": arch,
        "primary_rva": primary_rva,
        "callsite_rva": cs_rva,
        "vm_enter_rva": ve_rva,
        "pushed_key": fn_meta.get("pushed_key") or item.get("pushed_key"),
        "fidelity": fidelity,
        "initial_ir_insns": init_ir,
        "optimized_ir_insns": opt_ir,
        "ir_reduction_ratio": float(ratio or 0.0),
        "prototype": proto,
        "pseudo_c": pseudo_c,
        "typed_pseudo_c": typed_pseudo_c,
        "best_c": best_c,
        "external_calls": ext_calls,
        "const_annotations": const_ann,
        "type_info": t_info,
    }


def _render_struct_decl_from_dict(st: dict[str, Any], ptr_bits: int = 32) -> tuple[str, str, int]:
    """Return ``(struct_name, c_decl, field_score)`` from a ``StructDef`` dict representation."""
    name = _sanitize_c_ident(str(st.get("name") or "vmp_struct_t"), "vmp_struct_t")
    fields_raw = st.get("fields") if isinstance(st.get("fields"), list) else []
    explicit_decl = str(st.get("c_decl") or "").strip()
    if explicit_decl and not fields_raw:
        if not explicit_decl.endswith(";"):
            explicit_decl += ";"
        return name, explicit_decl, explicit_decl.count(";")

    parsed_fields: list[tuple[int, int, str, str, str]] = []
    default_w = 8 if ptr_bits == 64 else 4
    for idx_f, f_item in enumerate(fields_raw):
        if not isinstance(f_item, dict):
            continue
        off = _parse_rva_int(f_item.get("offset"))
        if off is None:
            off = idx_f * default_w
        sz = int(f_item.get("size") or default_w)
        sz = max(1, sz)
        f_name = _sanitize_c_ident(str(f_item.get("name") or f"field_{off:X}"), f"field_{off:X}")
        f_type = str(f_item.get("c_type") or f_item.get("type") or {1: "uint8_t", 2: "uint16_t", 4: "uint32_t", 8: "uint64_t"}.get(sz, "uint8_t")).strip()
        f_cmt = str(f_item.get("comment") or "").strip()
        parsed_fields.append((off, sz, f_type, f_name, f_cmt))

    if explicit_decl and parsed_fields:
        if not explicit_decl.endswith(";"):
            explicit_decl += ";"
        return name, explicit_decl, len(parsed_fields) * 10 + int(st.get("total_size") or 0)

    parsed_fields.sort(key=lambda x: (x[0], -x[1]))
    lines = [f"typedef struct {name} {{"]
    cursor = 0
    seen_fnames: set[str] = set()
    for off, sz, f_type, f_name, f_cmt in parsed_fields:
        if off < cursor:
            continue
        if off > cursor:
            gap = off - cursor
            lines.append(f"    uint8_t _pad_0x{cursor:X}[0x{gap:X}];")
            cursor = off
        uniq_fn = f_name
        dup_i = 1
        while uniq_fn in seen_fnames:
            dup_i += 1
            uniq_fn = f"{f_name}_{dup_i}"
        seen_fnames.add(uniq_fn)
        cmt_sfx = f" /* +0x{off:X} {f_cmt} */" if f_cmt else f" /* +0x{off:X} */"
        if "[" in f_type and f_type.endswith("]"):
            base_t, arr_part = f_type.split("[", 1)
            lines.append(f"    {base_t.strip()} {uniq_fn}[{arr_part};{cmt_sfx}")
        else:
            lines.append(f"    {f_type} {uniq_fn};{cmt_sfx}")
        cursor = off + sz

    total_sz = int(st.get("total_size") or cursor)
    if total_sz > cursor:
        gap = total_sz - cursor
        lines.append(f"    uint8_t _pad_0x{cursor:X}[0x{gap:X}];")
    if len(lines) == 1:
        lines.append("    uint8_t _opaque[1];")
    lines.append(f"}} {name};")
    return name, "\n".join(lines), len(parsed_fields) * 10 + max(total_sz, cursor)


def _collect_deduplicated_structs(
    decompiled_items: list[dict[str, Any]],
    vmt_rep: dict[str, Any] | None = None,
) -> list[tuple[str, str]]:
    """Collect and deduplicate all reconstructed C structs and VMT vtable layouts."""
    best_by_name: dict[str, tuple[str, int, int]] = {}
    order_seq = 0

    is_x64 = str((vmt_rep or {}).get("arch") or "").lower() == "x64"
    for item in decompiled_items or []:
        if not isinstance(item, dict):
            continue
        fn_m = item.get("function") if isinstance(item.get("function"), dict) else {}
        p_bits = 64 if str(fn_m.get("arch") or item.get("arch") or ("x64" if is_x64 else "x86")).lower() == "x64" else 32
        t_info = item.get("type_info") if isinstance(item.get("type_info"), dict) else {}
        candidates: list[Any] = []
        if isinstance(item.get("reconstructed_structs"), list):
            candidates.extend(item["reconstructed_structs"])
        if isinstance(t_info.get("structs"), list):
            candidates.extend(t_info["structs"])
        for st in candidates:
            if not isinstance(st, dict):
                continue
            s_name, s_decl, score = _render_struct_decl_from_dict(st, ptr_bits=p_bits)
            prev = best_by_name.get(s_name)
            if prev is None:
                order_seq += 1
                best_by_name[s_name] = (s_decl, score, order_seq)
            elif score > prev[1]:
                best_by_name[s_name] = (s_decl, score, prev[2])

    # Synthesize VMT vtable struct (and object layout if not already emitted) from `vmt_rep`
    if isinstance(vmt_rep, dict):
        methods = [m for m in (vmt_rep.get("methods") or []) if isinstance(m, dict)]
        val_d = vmt_rep.get("validation") if isinstance(vmt_rep.get("validation"), dict) else {}
        tbl_rva = _parse_rva_int(val_d.get("table_rva") or vmt_rep.get("table_rva")) or 0
        v_arch_64 = str(vmt_rep.get("arch") or "").lower() == "x64"
        ptr_sz = 8 if v_arch_64 else 4
        cc_v = "__fastcall" if v_arch_64 else "__thiscall"
        ret_v = "uint64_t" if v_arch_64 else "uint32_t"

        if methods:
            vt_name = f"VmtTable_{tbl_rva:X}_vtbl" if tbl_rva else "VmtTable_vtbl"
            if vt_name not in best_by_name:
                vt_lines = [f"typedef struct {vt_name} {{"]
                cursor = 0
                sorted_ms = sorted(methods, key=lambda m: _parse_rva_int(m.get("slot_offset")) or (int(m.get("index") or 0) * ptr_sz))
                for m in sorted_ms:
                    idx_m = int(m.get("index") or 0)
                    slot_off = _parse_rva_int(m.get("slot_offset"))
                    if slot_off is None:
                        slot_off = idx_m * ptr_sz
                    if slot_off < cursor:
                        continue
                    if slot_off > cursor:
                        vt_lines.append(f"    uint8_t _pad_0x{cursor:X}[0x{slot_off - cursor:X}];")
                        cursor = slot_off
                    arch_tag = str(m.get("archetype") or "METHOD")
                    m_rva = str(m.get("rva") or "")
                    vt_lines.append(
                        f"    {ret_v} ({cc_v} *slot_0x{slot_off:X})(void* this_ptr); /* [{idx_m}] {m_rva} {arch_tag} */"
                    )
                    cursor = slot_off + ptr_sz
                vt_lines.append(f"}} {vt_name};")
                order_seq += 1
                best_by_name[vt_name] = ("\n".join(vt_lines), len(methods) * 10, order_seq)

            obj_layout = [f for f in (vmt_rep.get("object_layout") or []) if isinstance(f, dict)]
            obj_name = f"VmtObject_{tbl_rva:X}" if tbl_rva else "VmtObject"
            if obj_layout and obj_name not in best_by_name:
                obj_fields: list[dict[str, Any]] = [
                    {"offset": 0, "size": ptr_sz, "type": f"const {vt_name}*", "name": "vtable", "comment": "VMT pointer"}
                ]
                for fl in obj_layout:
                    foff = fl.get("offset_int")
                    if foff is None:
                        foff = _parse_rva_int(str(fl.get("offset") or "").lstrip("+"))
                    if foff is None or foff <= 0:
                        continue
                    widths = [int(w) for w in (fl.get("access_widths") or []) if int(w) in (1, 2, 4, 8)]
                    w_sz = max(widths) if widths else 4
                    c_tp = {1: "uint8_t", 2: "uint16_t", 4: "uint32_t", 8: "uint64_t"}.get(w_sz, "uint32_t")
                    obj_fields.append({"offset": int(foff), "size": w_sz, "type": c_tp, "name": f"field_{int(foff):X}"})
                _, o_decl, o_score = _render_struct_decl_from_dict({"name": obj_name, "fields": obj_fields}, ptr_bits=ptr_sz * 8)
                order_seq += 1
                best_by_name[obj_name] = (o_decl, o_score, order_seq)

    ordered = sorted(best_by_name.items(), key=lambda kv: kv[1][2])
    return [(nm, val[0]) for nm, val in ordered]


def _extract_stub_annotations(stubs_rep: dict[str, Any] | None) -> list[dict[str, Any]]:
    if not isinstance(stubs_rep, dict):
        return []
    out: list[dict[str, Any]] = []
    seen_rvas: set[int] = set()
    for r in stubs_rep.get("results") or []:
        if not isinstance(r, dict):
            continue
        e_rva = _parse_rva_int(r.get("entry_rva"))
        if e_rva is None or e_rva in seen_rvas:
            continue
        sym = r.get("symbol") if isinstance(r.get("symbol"), dict) else {}
        sym_name = str(sym.get("name") or sym.get("demangled") or r.get("resolved_symbol") or "").strip()
        mod_name = str(sym.get("module") or "").strip()
        stub_type = str(r.get("stub_type") or "STUB")
        if not sym_name and not r.get("resolved") and stub_type != "MUTATED_FUNC_CALL":
            continue
        seen_rvas.add(e_rva)
        full_sym = f"{mod_name}!{sym_name}" if (mod_name and sym_name and "!" not in sym_name) else (sym_name or stub_type)
        clean_lbl = _sanitize_c_ident(f"vmp_stub_{sym_name or stub_type}_{e_rva:X}", f"vmp_stub_{e_rva:X}")
        out.append({
            "rva": e_rva,
            "label": clean_lbl,
            "comment": f"[VMPLens {stub_type}] -> {full_sym}",
        })
    return out


def _extract_vmt_annotations(vmt_rep: dict[str, Any] | None) -> tuple[int | None, list[dict[str, Any]]]:
    if not isinstance(vmt_rep, dict):
        return None, []
    val_d = vmt_rep.get("validation") if isinstance(vmt_rep.get("validation"), dict) else {}
    tbl_rva = _parse_rva_int(val_d.get("table_rva") or vmt_rep.get("table_rva"))
    methods_out: list[dict[str, Any]] = []
    seen_m: set[int] = set()
    for m in vmt_rep.get("methods") or []:
        if not isinstance(m, dict):
            continue
        m_rva = _parse_rva_int(m.get("rva"))
        if m_rva is None or m_rva in seen_m:
            continue
        seen_m.add(m_rva)
        idx_m = int(m.get("index") or 0)
        slot_s = str(m.get("slot_offset") or f"0x{idx_m * 4:X}")
        arch_s = str(m.get("archetype") or "METHOD")
        sum_s = str(m.get("summary") or "").strip()
        methods_out.append({
            "rva": m_rva,
            "index": idx_m,
            "label": f"vmt_slot_{idx_m}_{m_rva:X}",
            "comment": f"[VMPLens VMT[{idx_m}] +{slot_s} {arch_s}] {sum_s}".strip(),
        })
    return tbl_rva, methods_out


def export_c_header(
    decompiled_items: list[dict[str, Any]],
    *,
    vmt_rep: dict[str, Any] | None = None,
    header_guard: str = "VMPLENS_TYPES_H",
) -> str:
    """Emit a deduplicated, self-contained C99 header containing Win32 fallback typedefs,
    reconstructed C structs, VMT vtable structs, and typed function prototypes."""
    guard = _sanitize_c_ident(header_guard, "VMPLENS_TYPES_H").upper()
    norm_items = [_normalize_decompiled_item(it, i) for i, it in enumerate(decompiled_items or []) if isinstance(it, dict)]
    structs = _collect_deduplicated_structs(decompiled_items or [], vmt_rep=vmt_rep)

    lines: list[str] = [
        "/* Auto-generated by VMPLens v1.18.0 (Read-Only Static Type & Prototype Header) */",
        f"#ifndef {guard}",
        f"#define {guard}",
        "",
        "#include <stdint.h>",
        "#include <stdbool.h>",
        "#include <stddef.h>",
        "",
        _WIN32_FALLBACK_TYPEDEFS,
        "",
        "#ifdef __cplusplus",
        'extern "C" {',
        "#endif",
        "",
    ]

    if structs:
        lines.append("/* Reconstructed Structures & VMT Layouts */")
        for s_name, _ in structs:
            lines.append(f"typedef struct {s_name} {s_name};")
        lines.append("")
        for _s_name, s_decl in structs:
            lines.append(s_decl)
            lines.append("")

    lines.append("/* Decompiled Function Prototypes */")
    seen_protos: set[str] = set()
    for nf in norm_items:
        proto = nf["prototype"].rstrip(";").strip()
        p_key = nf["name"]
        if not proto or p_key in seen_protos:
            continue
        seen_protos.add(p_key)
        rva_tag = f"0x{nf['primary_rva']:X}" if nf["primary_rva"] is not None else "N/A"
        lines.append(f"/* RVA: {rva_tag} | Fidelity: {nf['fidelity']} */")
        lines.append(f"{proto};")

    lines.extend([
        "",
        "#ifdef __cplusplus",
        "}",
        "#endif",
        "",
        f"#endif /* {guard} */",
        "",
    ])
    return "\n".join(lines)


def _build_ide_payload(
    decompiled_items: list[dict[str, Any]],
    *,
    stubs_rep: dict[str, Any] | None = None,
    vmt_rep: dict[str, Any] | None = None,
) -> tuple[str, list[dict[str, Any]], list[dict[str, Any]], int | None, list[dict[str, Any]]]:
    structs = _collect_deduplicated_structs(decompiled_items or [], vmt_rep=vmt_rep)
    norm_items = [_normalize_decompiled_item(it, i) for i, it in enumerate(decompiled_items or []) if isinstance(it, dict)]
    is_x64 = any(nf["arch"] == "x64" for nf in norm_items) or str((vmt_rep or {}).get("arch") or "").lower() == "x64"
    if structs:
        fwd_decls = "\n".join(f"typedef struct {nm} {nm};" for nm, _decl in structs)
        cleaned_decls = "\n\n".join(
            re.sub(r"\b__(?:thiscall|fastcall|stdcall|cdecl)\s+", "", decl)
            for _nm, decl in structs
        )
        c_types_only = f"{_standalone_ide_typedef_preamble(is_x64=is_x64)}\n\n{fwd_decls}\n\n{cleaned_decls}"
    else:
        c_types_only = ""

    fn_entries: list[dict[str, Any]] = []
    for nf in norm_items:
        if nf["primary_rva"] is None:
            continue
        body_preview = nf["best_c"][:3500]
        cmt = (
            f"[VMPLens] {nf['prototype']}\n"
            f"Fidelity: {nf['fidelity']} | IR: {nf['initial_ir_insns']} -> {nf['optimized_ir_insns']}\n"
            f"{body_preview}"
        ).strip()
        fn_entries.append({
            "rva": nf["primary_rva"],
            "vm_enter_rva": nf["vm_enter_rva"],
            "name": nf["name"],
            "prototype": nf["prototype"].rstrip(";") + ";",
            "comment": cmt,
        })

    stub_entries = _extract_stub_annotations(stubs_rep)
    vmt_tbl_rva, vmt_methods = _extract_vmt_annotations(vmt_rep)
    return c_types_only, fn_entries, stub_entries, vmt_tbl_rva, vmt_methods


def export_ida_script(
    decompiled_items: list[dict[str, Any]],
    *,
    stubs_rep: dict[str, Any] | None = None,
    vmt_rep: dict[str, Any] | None = None,
    image_base: int | None = None,
) -> str:
    """Generate a strictly read-only Python 3 IDAPython annotation script (IDA 7.x / 8.x / 9.x).

    Applies symbols, local C struct types, function prototypes, and repeatable comments
    rebased dynamically via ``ida_nalt.get_imagebase()``. Never modifies database bytes.
    """
    c_types_decl, fn_entries, stub_entries, vmt_tbl_rva, vmt_methods = _build_ide_payload(
        decompiled_items, stubs_rep=stubs_rep, vmt_rep=vmt_rep
    )
    fallback_base = int(image_base) if image_base is not None else 0x400000

    script_lines = [
        '"""Auto-generated by VMPLens v1.18.0 — Read-Only IDAPython Annotation Script."""',
        "from __future__ import annotations",
        "",
        "import ida_bytes",
        "import ida_funcs",
        "import ida_nalt",
        "import ida_name",
        "import ida_typeinf",
        "import idc",
        "",
        f"FALLBACK_IMAGE_BASE = 0x{fallback_base:X}",
        f"C_TYPES_DECL = {c_types_decl!r}",
        f"FUNCTIONS = {fn_entries!r}",
        f"STUBS = {stub_entries!r}",
        f"VMT_TABLE_RVA = {vmt_tbl_rva!r}",
        f"VMT_METHODS = {vmt_methods!r}",
        "",
        "",
        "def apply_vmplens_annotations() -> dict[str, int]:",
        "    base = int(ida_nalt.get_imagebase() or FALLBACK_IMAGE_BASE)",
        "    stats = {'types_parsed': 0, 'functions': 0, 'stubs': 0, 'vmt_methods': 0}",
        "    if C_TYPES_DECL.strip():",
        "        err_cnt = ida_typeinf.idc_parse_types(C_TYPES_DECL, 0)",
        "        if err_cnt == 0:",
        "            stats['types_parsed'] = 1",
        "",
        "    name_flags = ida_name.SN_NOWARN | getattr(ida_name, 'SN_NOCHECK', 0)",
        "    for item in FUNCTIONS:",
        "        ea = base + int(item['rva'])",
        "        ida_name.set_name(ea, str(item['name']), name_flags)",
        "        proto = str(item.get('prototype') or '').strip()",
        "        if proto:",
        "            idc.SetType(ea, proto)",
        "        cmt = str(item.get('comment') or '')",
        "        fn = ida_funcs.get_func(ea)",
        "        if fn is not None:",
        "            ida_funcs.set_func_cmt(fn, cmt, True)",
        "        else:",
        "            ida_bytes.set_cmt(ea, cmt, True)",
        "        stats['functions'] += 1",
        "",
        "    for st in STUBS:",
        "        ea = base + int(st['rva'])",
        "        ida_name.set_name(ea, str(st['label']), name_flags)",
        "        ida_bytes.set_cmt(ea, str(st['comment']), True)",
        "        stats['stubs'] += 1",
        "",
        "    if VMT_TABLE_RVA is not None:",
        "        vt_ea = base + int(VMT_TABLE_RVA)",
        "        ida_name.set_name(vt_ea, f'g_vmt_{int(VMT_TABLE_RVA):X}', name_flags)",
        "        ida_bytes.set_cmt(vt_ea, '[VMPLens] Reconstructed C++ VMT Table', True)",
        "",
        "    for vm in VMT_METHODS:",
        "        ea = base + int(vm['rva'])",
        "        ida_name.set_name(ea, str(vm['label']), name_flags)",
        "        fn = ida_funcs.get_func(ea)",
        "        if fn is not None:",
        "            ida_funcs.set_func_cmt(fn, str(vm['comment']), True)",
        "        else:",
        "            ida_bytes.set_cmt(ea, str(vm['comment']), True)",
        "        stats['vmt_methods'] += 1",
        "",
        "    print(f'[VMPLens] Applied read-only IDA annotations at base 0x{base:X}: {stats}')",
        "    return stats",
        "",
        "",
        "if __name__ == '__main__':",
        "    apply_vmplens_annotations()",
        "",
    ]
    return "\n".join(script_lines)


def export_ghidra_script(
    decompiled_items: list[dict[str, Any]],
    *,
    stubs_rep: dict[str, Any] | None = None,
    vmt_rep: dict[str, Any] | None = None,
) -> str:
    """Generate a strictly read-only Ghidra Python annotation script.

    Imports C structs via ``CParser`` and applies labels, plate comments, and EOL comments
    at ``toAddr(base + rva)``. Never modifies program memory bytes.
    """
    c_types_decl, fn_entries, stub_entries, vmt_tbl_rva, vmt_methods = _build_ide_payload(
        decompiled_items, stubs_rep=stubs_rep, vmt_rep=vmt_rep
    )

    script_lines = [
        "# Auto-generated by VMPLens v1.18.0 — Read-Only Ghidra Annotation Script",
        "# @category VMPLens",
        "",
        "from ghidra.app.util.cparser.C import CParser",
        "from ghidra.program.model.data import DataTypeConflictHandler",
        "",
        f"C_TYPES_DECL = {c_types_decl!r}",
        f"FUNCTIONS = {fn_entries!r}",
        f"STUBS = {stub_entries!r}",
        f"VMT_TABLE_RVA = {vmt_tbl_rva!r}",
        f"VMT_METHODS = {vmt_methods!r}",
        "",
        "",
        "def apply_vmplens_ghidra_annotations():",
        "    base = int(currentProgram.getImageBase().getOffset())",
        "    dtm = currentProgram.getDataTypeManager()",
        "    if C_TYPES_DECL.strip():",
        "        tx = dtm.startTransaction('VMPLens Import Reconstructed C Types')",
        "        try:",
        "            parser = CParser(dtm)",
        "            parsed_dt = parser.parse(C_TYPES_DECL)",
        "            if parsed_dt is not None:",
        "                dtm.addDataType(parsed_dt, DataTypeConflictHandler.REPLACE_HANDLER)",
        "        except Exception as exc:",
        "            println('[VMPLens] CParser warning: ' + str(exc))",
        "        finally:",
        "            dtm.endTransaction(tx, True)",
        "",
        "    for item in FUNCTIONS:",
        "        addr = toAddr(base + int(item['rva']))",
        "        createLabel(addr, str(item['name']), True)",
        "        setPlateComment(addr, str(item.get('comment') or ''))",
        "        proto = str(item.get('prototype') or '').strip()",
        "        if proto:",
        "            setEOLComment(addr, proto)",
        "",
        "    for st in STUBS:",
        "        addr = toAddr(base + int(st['rva']))",
        "        createLabel(addr, str(st['label']), True)",
        "        setEOLComment(addr, str(st['comment']))",
        "",
        "    if VMT_TABLE_RVA is not None:",
        "        vt_addr = toAddr(base + int(VMT_TABLE_RVA))",
        "        createLabel(vt_addr, 'g_vmt_%X' % int(VMT_TABLE_RVA), True)",
        "        setPlateComment(vt_addr, '[VMPLens] Reconstructed C++ VMT Table')",
        "",
        "    for vm in VMT_METHODS:",
        "        addr = toAddr(base + int(vm['rva']))",
        "        createLabel(addr, str(vm['label']), True)",
        "        setPlateComment(addr, str(vm['comment']))",
        "",
        "    println('[VMPLens] Applied read-only Ghidra annotations for %d functions' % len(FUNCTIONS))",
        "",
        "",
        "if __name__ == '__main__':",
        "    apply_vmplens_ghidra_annotations()",
        "",
    ]
    return "\n".join(script_lines)


def export_binja_script(
    decompiled_items: list[dict[str, Any]],
    *,
    stubs_rep: dict[str, Any] | None = None,
    vmt_rep: dict[str, Any] | None = None,
) -> str:
    """Generate a strictly read-only Binary Ninja Python annotation script.

    Uses ``bv.parse_types_from_string``, ``bv.define_user_type``, ``bv.define_user_symbol``,
    and ``func.set_comment_at`` without modifying ``BinaryView`` bytes.
    """
    c_types_decl, fn_entries, stub_entries, vmt_tbl_rva, vmt_methods = _build_ide_payload(
        decompiled_items, stubs_rep=stubs_rep, vmt_rep=vmt_rep
    )

    script_lines = [
        '"""Auto-generated by VMPLens v1.18.0 — Read-Only Binary Ninja Annotation Script."""',
        "from __future__ import annotations",
        "",
        "from binaryninja import Symbol, SymbolType",
        "",
        f"C_TYPES_DECL = {c_types_decl!r}",
        f"FUNCTIONS = {fn_entries!r}",
        f"STUBS = {stub_entries!r}",
        f"VMT_TABLE_RVA = {vmt_tbl_rva!r}",
        f"VMT_METHODS = {vmt_methods!r}",
        "",
        "",
        "def apply_vmplens_binja_annotations(target_bv) -> dict[str, int]:",
        "    base = int(target_bv.start)",
        "    stats = {'types': 0, 'functions': 0, 'stubs': 0, 'vmt_methods': 0}",
        "    if C_TYPES_DECL.strip():",
        "        try:",
        "            parsed = target_bv.parse_types_from_string(C_TYPES_DECL)",
        "            for t_name, t_obj in parsed.types.items():",
        "                target_bv.define_user_type(t_name, t_obj)",
        "                stats['types'] += 1",
        "        except Exception as exc:",
        "            print(f'[VMPLens] Type parse warning: {exc}')",
        "",
        "    for item in FUNCTIONS:",
        "        addr = base + int(item['rva'])",
        "        nm = str(item['name'])",
        "        target_bv.define_user_symbol(Symbol(SymbolType.FunctionSymbol, addr, nm, raw_name=nm))",
        "        func = target_bv.get_function_at(addr)",
        "        cmt = str(item.get('comment') or '')",
        "        if func is not None:",
        "            func.set_comment_at(addr, cmt)",
        "        else:",
        "            target_bv.set_comment_at(addr, cmt)",
        "        stats['functions'] += 1",
        "",
        "    for st in STUBS:",
        "        addr = base + int(st['rva'])",
        "        lbl = str(st['label'])",
        "        target_bv.define_user_symbol(Symbol(SymbolType.FunctionSymbol, addr, lbl, raw_name=lbl))",
        "        func = target_bv.get_function_at(addr)",
        "        if func is not None:",
        "            func.set_comment_at(addr, str(st['comment']))",
        "        else:",
        "            target_bv.set_comment_at(addr, str(st['comment']))",
        "        stats['stubs'] += 1",
        "",
        "    if VMT_TABLE_RVA is not None:",
        "        vt_addr = base + int(VMT_TABLE_RVA)",
        "        vt_nm = f'g_vmt_{int(VMT_TABLE_RVA):X}'",
        "        target_bv.define_user_symbol(Symbol(SymbolType.DataSymbol, vt_addr, vt_nm, raw_name=vt_nm))",
        "        target_bv.set_comment_at(vt_addr, '[VMPLens] Reconstructed C++ VMT Table')",
        "",
        "    for vm in VMT_METHODS:",
        "        addr = base + int(vm['rva'])",
        "        lbl = str(vm['label'])",
        "        target_bv.define_user_symbol(Symbol(SymbolType.FunctionSymbol, addr, lbl, raw_name=lbl))",
        "        func = target_bv.get_function_at(addr)",
        "        if func is not None:",
        "            func.set_comment_at(addr, str(vm['comment']))",
        "        else:",
        "            target_bv.set_comment_at(addr, str(vm['comment']))",
        "        stats['vmt_methods'] += 1",
        "",
        "    return stats",
        "",
        "",
        "if 'bv' in globals():",
        "    apply_vmplens_binja_annotations(bv)  # type: ignore[name-defined]  # noqa: F821",
        "",
    ]
    return "\n".join(script_lines)


def export_static_report(
    ctx: F.AnalysisContext | None,
    decompiled_items: list[dict[str, Any]],
    *,
    callgraph_rep: dict[str, Any] | None = None,
    vmt_rep: dict[str, Any] | None = None,
    stubs_rep: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a unified read-only Markdown reverse-engineering dossier and JSON summary."""
    norm_items = [_normalize_decompiled_item(it, i) for i, it in enumerate(decompiled_items or []) if isinstance(it, dict)]
    structs = _collect_deduplicated_structs(decompiled_items or [], vmt_rep=vmt_rep)

    cg_rep = callgraph_rep
    if cg_rep is None and ctx is not None:
        try:
            cg_rep = query_ops.analyze_static_callgraph(ctx, ctx.sample.path)
        except Exception:
            cg_rep = None

    xrefs_cached = getattr(ctx, "_vmplens_xrefs_full", None) if ctx is not None else None

    sample_info: dict[str, Any] = {}
    if ctx is not None:
        sample_info = {
            "path": str(ctx.sample.path),
            "file_name": ctx.sample.path.name,
            "sha256": ctx.sample.sha256,
            "arch": ctx.sample.arch.value,
            "effective_image_base": f"0x{ctx.effective_base:X}",
            "size_of_image": f"0x{ctx.sample.size_of_image:X}",
            "sections": [s.name for s in ctx.sample.sections],
        }
    elif norm_items:
        sample_info = {
            "arch": norm_items[0]["arch"],
            "function_count": len(norm_items),
        }

    total_init_ir = sum(nf["initial_ir_insns"] for nf in norm_items)
    total_opt_ir = sum(nf["optimized_ir_insns"] for nf in norm_items)
    overall_reduction = round(max(0.0, 1.0 - (total_opt_ir / max(total_init_ir, 1))), 4) if total_init_ir > 0 else 0.0
    fidelity_counts: dict[str, int] = {}
    all_const_ann: list[dict[str, Any]] = []
    for nf in norm_items:
        fid = nf["fidelity"]
        fidelity_counts[fid] = fidelity_counts.get(fid, 0) + 1
        for ca in nf["const_annotations"]:
            if isinstance(ca, dict):
                all_const_ann.append({"function": nf["name"], **ca})
            else:
                all_const_ann.append({"function": nf["name"], "annotation": str(ca)})

    md_lines: list[str] = [
        "# VMPLens Static Reverse-Engineering Dossier",
        "",
    ]

    if sample_info:
        md_lines.extend([
            "## 1. Sample Identity & Fidelity Overview",
            "",
            f"- **Target**: `{sample_info.get('file_name') or sample_info.get('path') or 'synthetic'}`",
            f"- **Architecture**: `{sample_info.get('arch', 'x86')}`",
        ])
        if sample_info.get("sha256"):
            md_lines.append(f"- **SHA-256**: `{sample_info['sha256']}`")
        if sample_info.get("effective_image_base"):
            md_lines.append(f"- **Effective Image Base**: `{sample_info['effective_image_base']}`")
        md_lines.extend([
            f"- **Decompiled Functions**: `{len(norm_items)}` (`{total_init_ir}` -> `{total_opt_ir}` IR insns, `{overall_reduction * 100:.1f}%` reduction)",
            f"- **Reconstructed Structs / VTables**: `{len(structs)}`",
            "",
        ])

    md_lines.extend([
        "## 2. Decompiled Function Prototype & Fidelity Table",
        "",
        "| Function | RVA | Prototype | Fidelity | IR Reduction |",
        "| :--- | :--- | :--- | :--- | :--- |",
    ])
    for nf in norm_items:
        rva_s = f"`0x{nf['primary_rva']:X}`" if nf["primary_rva"] is not None else "`N/A`"
        proto_esc = nf["prototype"].replace("|", "\\|")
        ir_s = f"{nf['initial_ir_insns']} -> {nf['optimized_ir_insns']} ({nf['ir_reduction_ratio'] * 100:.1f}%)"
        md_lines.append(f"| `{nf['name']}` | {rva_s} | `{proto_esc}` | `{nf['fidelity']}` | {ir_s} |")
    md_lines.append("")

    if isinstance(cg_rep, dict):
        md_lines.extend([
            "## 3. Unified Static Call-Graph & Capability Paths",
            "",
        ])
        cg_sum = cg_rep.get("summary") or {}
        md_lines.append(
            f"- **Nodes**: `{cg_sum.get('total_nodes', 0)}` | **Edges**: `{cg_sum.get('total_edges', 0)}` | "
            f"**Recursive SCCs**: `{cg_sum.get('recursive_scc_count', 0)}`"
        )
        bu_ord = cg_rep.get("bottom_up_order") or []
        if bu_ord:
            md_lines.append(f"- **Bottom-Up Decompilation Order (Leaf-First)**: {', '.join(f'`{x}`' for x in bu_ord[:20])}")
        md_lines.append("")
        m_graph = str(cg_rep.get("mermaid_graph") or "").strip()
        if m_graph:
            md_lines.extend([
                "```mermaid",
                m_graph,
                "```",
                "",
            ])
        sinks = cg_rep.get("paths_to_sinks") or []
        if sinks:
            md_lines.extend([
                "### Shortest Paths to High-Interest API Sinks",
                "",
                "| Source | Domain | Sink API | Hops | Call Chain |",
                "| :--- | :--- | :--- | :--- | :--- |",
            ])
            for sp in sinks[:20]:
                chain_s = " -> ".join(str(x) for x in (sp.get("path_labels") or sp.get("path") or []))
                md_lines.append(
                    f"| `{sp.get('source')}` | `{sp.get('domain')}` | `{sp.get('sink_api')}` | {sp.get('hop_count')} | `{chain_s.replace('|', '/')}` |"
                )
            md_lines.append("")

    if structs:
        md_lines.extend([
            "## 4. Reconstructed Structures & C++ VMT Catalog",
            "",
            "```c",
            *(decl for _nm, decl in structs),
            "```",
            "",
        ])

    stub_anns = _extract_stub_annotations(stubs_rep)
    api_xr = (xrefs_cached.get("api_xrefs") or [])[:15] if isinstance(xrefs_cached, dict) else []
    str_xr = (xrefs_cached.get("string_xrefs") or [])[:15] if isinstance(xrefs_cached, dict) else []
    cst_xr = (xrefs_cached.get("constant_xrefs") or [])[:15] if isinstance(xrefs_cached, dict) else []
    if stub_anns or api_xr or str_xr or cst_xr or all_const_ann:
        md_lines.extend([
            "## 5. Import Stubs, Strings & IOCTL / Constant Xrefs",
            "",
        ])
        for sa in stub_anns[:20]:
            md_lines.append(f"- `0x{sa['rva']:X}` (`{sa['label']}`): {sa['comment']}")
        for ax in api_xr:
            md_lines.append(f"- **API** `{ax.get('api')}` (`{ax.get('callsite_count', 0)}` callsites)")
        for sx in str_xr:
            val_preview = str(sx.get("value") or "").replace("\n", " ")[:80]
            md_lines.append(f"- **String** `{sx.get('string_rva')}`: `{val_preview}`")
        for cx in cst_xr:
            md_lines.append(f"- **Constant/IOCTL** `{cx.get('value')}` (`{cx.get('kind')}`, `{cx.get('ref_count', 0)}` refs)")
        for ca in all_const_ann[:20]:
            md_lines.append(f"- **Typed Constant** (`{ca.get('function')}`): `{json.dumps(ca, ensure_ascii=False)}`")
        md_lines.append("")

    if norm_items:
        md_lines.extend([
            "## 6. Decompiled Pseudo-C Listings",
            "",
        ])
        for nf in norm_items:
            if not nf["best_c"]:
                continue
            md_lines.extend([
                f"### `{nf['name']}`",
                "",
                "```c",
                nf["best_c"],
                "```",
                "",
            ])

    json_summary: dict[str, Any] = {
        "sample": sample_info,
        "metrics": {
            "function_count": len(norm_items),
            "struct_count": len(structs),
            "total_initial_ir_insns": total_init_ir,
            "total_optimized_ir_insns": total_opt_ir,
            "overall_ir_reduction_ratio": overall_reduction,
            "fidelity_breakdown": fidelity_counts,
        },
        "functions": [
            {
                "name": nf["name"],
                "rva": f"0x{nf['primary_rva']:X}" if nf["primary_rva"] is not None else None,
                "vm_enter_rva": f"0x{nf['vm_enter_rva']:X}" if nf["vm_enter_rva"] is not None else None,
                "prototype": nf["prototype"],
                "fidelity": nf["fidelity"],
                "initial_ir_insns": nf["initial_ir_insns"],
                "optimized_ir_insns": nf["optimized_ir_insns"],
                "ir_reduction_ratio": nf["ir_reduction_ratio"],
            }
            for nf in norm_items
        ],
        "structs": [{"name": nm, "c_decl": decl} for nm, decl in structs],
        "callgraph_summary": cg_rep.get("summary") if isinstance(cg_rep, dict) else None,
        "bottom_up_order": cg_rep.get("bottom_up_order") if isinstance(cg_rep, dict) else [],
        "paths_to_sinks": (cg_rep.get("paths_to_sinks") or [])[:30] if isinstance(cg_rep, dict) else [],
        "resolved_stubs_count": len(stub_anns),
        "vmt_method_count": len((vmt_rep or {}).get("methods") or []) if isinstance(vmt_rep, dict) else 0,
        "const_annotations": all_const_ann[:50],
    }

    return {
        "markdown": "\n".join(md_lines),
        "summary": json_summary,
    }


def write_annotation_bundle(
    out_dir: str | Path,
    *,
    ctx: F.AnalysisContext | None = None,
    decompiled_items: list[dict[str, Any]] | None = None,
    callgraph_rep: dict[str, Any] | None = None,
    vmt_rep: dict[str, Any] | None = None,
    stubs_rep: dict[str, Any] | None = None,
    formats: tuple[str, ...] | list[str] = ("ida", "ghidra", "binja", "header", "markdown", "json"),
) -> dict[str, str]:
    """Write selected read-only IDE annotation scripts, C99 header, and static reports into ``out_dir``."""
    target_dir = Path(out_dir).expanduser().resolve()
    target_dir.mkdir(parents=True, exist_ok=True)
    items = list(decompiled_items or [])
    req_formats = [str(f).strip().lower() for f in formats if str(f).strip()]
    img_base = ctx.effective_base if ctx is not None else None

    written: dict[str, str] = {}
    static_rep: dict[str, Any] | None = None

    for fmt in req_formats:
        if fmt == "header":
            p = target_dir / "vmplens_types.h"
            p.write_text(export_c_header(items, vmt_rep=vmt_rep), encoding="utf-8")
            written["header"] = str(p)
        elif fmt == "ida":
            p = target_dir / "vmplens_annotate_ida.py"
            p.write_text(
                export_ida_script(items, stubs_rep=stubs_rep, vmt_rep=vmt_rep, image_base=img_base),
                encoding="utf-8",
            )
            written["ida"] = str(p)
        elif fmt == "ghidra":
            p = target_dir / "vmplens_annotate_ghidra.py"
            p.write_text(export_ghidra_script(items, stubs_rep=stubs_rep, vmt_rep=vmt_rep), encoding="utf-8")
            written["ghidra"] = str(p)
        elif fmt == "binja":
            p = target_dir / "vmplens_annotate_binja.py"
            p.write_text(export_binja_script(items, stubs_rep=stubs_rep, vmt_rep=vmt_rep), encoding="utf-8")
            written["binja"] = str(p)
        elif fmt in ("markdown", "md"):
            if static_rep is None:
                static_rep = export_static_report(
                    ctx, items, callgraph_rep=callgraph_rep, vmt_rep=vmt_rep, stubs_rep=stubs_rep
                )
            p = target_dir / "vmplens_report.md"
            p.write_text(static_rep["markdown"], encoding="utf-8")
            written[fmt] = str(p)
        elif fmt == "json":
            if static_rep is None:
                static_rep = export_static_report(
                    ctx, items, callgraph_rep=callgraph_rep, vmt_rep=vmt_rep, stubs_rep=stubs_rep
                )
            p = target_dir / "vmplens_report.json"
            p.write_text(json.dumps(static_rep["summary"], indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            written["json"] = str(p)

    return written
