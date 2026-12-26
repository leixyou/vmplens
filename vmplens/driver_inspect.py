r"""Kernel `.sys` driver inspector, companion module profiler & smart dependency discovery (v1.13).

Provides fast (<200ms) pure-static / runtime-aware inspection for secondary project targets:
  - Kernel `.sys` drivers: `DriverEntry`, WDM/WDF/NDIS/FltMgr classification,
    `\Device\*` / `\DosDevices\*` / `\??\*` symbolic links, categorized kernel APIs,
    IOCTL `CTL_CODE` dispatch immediate scanning, and cross-module IOCTL matching
    against the primary PE's `DeviceIoControl` constants.
  - Companion `.dll` & `.exe` modules: export/import inventory and VMP quick check.
  - Non-PE auxiliary attachments (`.bin`, `.reg`, `.log`, `.txt`, `.json`, `.js`, `.py`):
    safe format detection, size/line stats, and compact preview.
  - Smart dependency discovery: aggregates `modules.json`, primary PE IAT, and
    app-directory / driver subdirs while filtering out Windows `api-ms-win-*`,
    system DLLs, CRT/MFC boilerplate, and VMPLens `*_devirt.exe` outputs.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import struct
import time
from pathlib import Path
from typing import Any

from . import core, xrefs
from .ui.fast_pe import fast_pe_inspect


_DEVICE_TYPE_NAMES: dict[int, str] = {
    0x0001: "FILE_DEVICE_BEEP",
    0x0002: "FILE_DEVICE_CD_ROM",
    0x0004: "FILE_DEVICE_CONTROLLER",
    0x0007: "FILE_DEVICE_DISK",
    0x0008: "FILE_DEVICE_DISK_FILE_SYSTEM",
    0x0009: "FILE_DEVICE_FILE_SYSTEM",
    0x000B: "FILE_DEVICE_KEYBOARD",
    0x0011: "FILE_DEVICE_NAMED_PIPE",
    0x0012: "FILE_DEVICE_NETWORK",
    0x0014: "FILE_DEVICE_NETWORK_FILE_SYSTEM",
    0x0015: "FILE_DEVICE_NULL",
    0x001B: "FILE_DEVICE_SERIAL_PORT",
    0x0021: "FILE_DEVICE_TRANSPORT",
    0x0022: "FILE_DEVICE_UNKNOWN",
    0x0023: "FILE_DEVICE_VIDEO",
    0x0024: "FILE_DEVICE_VIRTUAL_DISK",
    0x0027: "FILE_DEVICE_KS",
    0x0029: "FILE_DEVICE_BATTERY",
    0x002A: "FILE_DEVICE_BUS_EXTENDER",
    0x002D: "FILE_DEVICE_MASS_STORAGE",
    0x002F: "FILE_DEVICE_KS",
    0x0032: "FILE_DEVICE_ACPI",
    0x0033: "FILE_DEVICE_DVD",
    0x0034: "FILE_DEVICE_FULLSCREEN_VIDEO",
    0x0038: "FILE_DEVICE_SMARTCARD",
    0x0039: "FILE_DEVICE_KSEC",
    0x003A: "FILE_DEVICE_FIPS",
    0x003B: "FILE_DEVICE_INFINIBAND",
    0x0041: "FILE_DEVICE_BLUETOOTH",
    0x004D: "FILE_DEVICE_MOUNTDEV",
}

_IOCTL_METHODS: tuple[str, ...] = (
    "METHOD_BUFFERED",
    "METHOD_IN_DIRECT",
    "METHOD_OUT_DIRECT",
    "METHOD_NEITHER",
)

_IOCTL_ACCESS: tuple[str, ...] = (
    "FILE_ANY_ACCESS",
    "FILE_READ_ACCESS",
    "FILE_WRITE_ACCESS",
    "FILE_READ|WRITE",
)

_KERNEL_API_CATEGORIES: dict[str, tuple[str, ...]] = {
    "device_io": (
        "iocreatedevice", "iocreatedevicesecure", "iocreatesymboliclink",
        "iodeletedevice", "iodeletesymboliclink", "iofcompleterequest",
        "iocompleterequest", "iogetcurrentirpstacklocation", "ioattachdevicetodevicestack",
        "wdfdevicecreate", "wdfdevicecreatesymboliclink", "wdfioqueuecreate",
        "wdfrequestretrieveinputbuffer", "wdfrequestretrieveoutputbuffer",
        "wdfrequestcomplete", "wdfrequestcompletewithinformation",
    ),
    "hardware_pcie_mmio": (
        "mmmapiospace", "mmmapiospaceex", "mmunmapiospace", "mmgetphysicaladdress",
        "mmallocatecontiguousmemory", "halgetbusdata", "halgetbusdatabyoffset",
        "halsetbusdata", "halsetbusdatabyoffset", "haltranslatebusaddress",
        "iogetdmaadapter", "mmmaplockedpages", "mmprobeandlockpages",
        "read_port_uchar", "read_port_ushort", "read_port_ulong",
        "write_port_uchar", "write_port_ushort", "write_port_ulong",
        "zwmapviewofsection", "zwopendirectoryobject",
    ),
    "registry_file": (
        "zwcreatefile", "zwopenfile", "zwreadfile", "zwwritefile",
        "zwopenkey", "zwcreatekey", "zwqueryvaluekey", "zwsetvaluekey",
        "rtlqueryregistryvalues", "zwclose",
    ),
    "security_hooks": (
        "pssetcreateprocessnotifyroutine", "pssetloadimagenotifyroutine",
        "obregistercallbacks", "cmregistercallback", "kebugcheck",
        "zwquerysysteminformation", "pslookupprocessbyprocessid",
        "mmcopyvirtualmemory", "kestackattachprocess", "fltrregisterfilter",
        "fltregisterfilter",
    ),
    "memory_sync": (
        "exallocatepool", "exallocatepool2", "exallocatepoolwithtag", "exfreepool",
        "keacquirespinlock", "kereleasespinlock", "keinitializeevent",
        "kewaitforsingleobject", "exacquirefastmutex", "zwdeviceiocontrolfile",
    ),
}

# Standard Windows / CRT / MFC / API-Set DLL prefixes excluded from private dependency discovery
_NOISE_DLL_PREFIXES: tuple[str, ...] = (
    "api-ms-win-",
    "ext-ms-win-",
    "vcruntime",
    "msvcp",
    "msvcr",
    "ucrtbase",
    "mfc1",
    "mfcm1",
    "atl1",
    "concrt",
    "vcomp",
    "vccorlib",
    "d3dcompiler_",
    "d3dx",
    "xinput",
    "libstdc++",
    "libgcc_",
    "libwinpthread",
)

_SYSTEM_DLL_EXACT: frozenset[str] = frozenset({
    "ntdll.dll", "kernel32.dll", "kernelbase.dll", "user32.dll", "gdi32.dll",
    "gdi32full.dll", "advapi32.dll", "sechost.dll", "rpcrt4.dll", "shell32.dll",
    "shlwapi.dll", "shcore.dll", "ole32.dll", "oleaut32.dll", "combase.dll",
    "comctl32.dll", "comdlg32.dll", "ws2_32.dll", "winhttp.dll", "wininet.dll",
    "crypt32.dll", "bcrypt.dll", "bcryptprimitives.dll", "ncrypt.dll", "wintrust.dll",
    "setupapi.dll", "cfgmgr32.dll", "version.dll", "psapi.dll", "dbghelp.dll",
    "imagehlp.dll", "winmm.dll", "imm32.dll", "msimg32.dll", "uxtheme.dll",
    "dwmapi.dll", "winspool.drv", "iphlpapi.dll", "dnsapi.dll", "netapi32.dll",
    "userenv.dll", "wtsapi32.dll", "powrprof.dll", "propsys.dll", "clbcatq.dll",
    "msasn1.dll", "sspicli.dll", "cryptbase.dll", "cryptsp.dll", "rsaenh.dll",
    "profapi.dll", "umpdc.dll", "win32u.dll", "msvcp_win.dll", "ucrtbase.dll",
    "msvcrt.dll", "wow64.dll", "wow64win.dll", "wow64cpu.dll", "wow64con.dll",
    "ntoskrnl.exe", "hal.dll", "wdfldr.sys", "ndis.sys", "fltmgr.sys", "storport.sys",
    "pci.sys", "acpi.sys", "usbd.sys", "hidclass.sys", "ks.sys", "cng.sys",
})

_DRIVER_SUBDIR_NAMES: frozenset[str] = frozenset({
    "driver", "drivers", "drv", "sys", "x64", "x86", "amd64", "i386",
    "bin", "bins", "plugins", "plugin", "modules", "tools", "tool", "firmware",
})

_PE_EXTS: frozenset[str] = frozenset({".exe", ".dll", ".sys", ".ocx", ".drv", ".cpl", ".scr"})

_DEVICE_STR_RE = re.compile(
    r"(?:\\Device\\|\\DosDevices\\|\\\?\?\\|\\\\\.\\|\\Registry\\Machine\\)[A-Za-z0-9_.\-\\\{\}]{2,96}",
    re.IGNORECASE,
)
_ASCII_SCAN_RE = re.compile(rb"[\x20-\x7e]{6,120}")
_UTF16_SCAN_RE = re.compile(rb"(?:[\x20-\x7e]\x00){6,120}")
_HIGH_SIG_STR_RE = re.compile(
    r"(?:ioctl|device|dosdevices|driver|pcie?|bar\d|card|lock|license|serial|auth|key|chip|flash|eeprom|firmware|fpga|usb|register|version|error|fail|mrt)",
    re.IGNORECASE,
)


def decode_ctl_code(code: int) -> dict[str, Any]:
    """Decode a 32-bit Windows ``CTL_CODE(DeviceType, Function, Method, Access)``."""
    v = int(code) & 0xFFFFFFFF
    dev_type = (v >> 16) & 0xFFFF
    access = (v >> 14) & 0x3
    func = (v >> 2) & 0x0FFF
    method = v & 0x3
    dev_name = _DEVICE_TYPE_NAMES.get(
        dev_type,
        f"VENDOR_0x{dev_type:04X}" if dev_type >= 0x8000 else f"DEV_0x{dev_type:04X}",
    )
    return {
        "code": f"0x{v:08X}",
        "device_type": f"0x{dev_type:04X}",
        "device_name": dev_name,
        "function": f"0x{func:03X}",
        "method": _IOCTL_METHODS[method],
        "access": _IOCTL_ACCESS[access],
    }


def normalize_ioctl_list(raw_ioctls: list[Any] | None) -> set[int]:
    out: set[int] = set()
    if not raw_ioctls:
        return out
    for item in raw_ioctls:
        val = item
        if isinstance(item, dict):
            val = item.get("value") or item.get("code") or item.get("ioctl")
        if isinstance(val, int):
            if 0x10000 <= val <= 0xFFFFFFFF:
                out.add(val & 0xFFFFFFFF)
        elif isinstance(val, str):
            s = val.strip()
            try:
                iv = int(s, 0)
                if 0x10000 <= iv <= 0xFFFFFFFF:
                    out.add(iv & 0xFFFFFFFF)
            except ValueError:
                pass
    return out


def _rva_to_file_off(rva: int, sections: list[tuple[int, int, int, int]]) -> int | None:
    for va, vsize, rawptr, rawsize in sections:
        span = max(vsize, rawsize)
        if va <= rva < va + span:
            off = rawptr + (rva - va)
            if off < rawptr + rawsize:
                return off
    return None


def _read_cstr(buf: bytes, off: int, max_len: int = 256) -> str:
    if off < 0 or off >= len(buf):
        return ""
    end = buf.find(b"\x00", off, min(len(buf), off + max_len))
    if end < 0:
        end = min(len(buf), off + max_len)
    return buf[off:end].decode("ascii", errors="replace")


def _parse_pe_imports_exports_raw(raw: bytes) -> tuple[dict[str, list[str]], list[dict[str, Any]]]:
    """Pure-Python PE import/export directory parser used as reliable fallback when LIEF declines."""
    imports: dict[str, list[str]] = {}
    exports: list[dict[str, Any]] = []
    if len(raw) < 0x100 or raw[:2] != b"MZ":
        return imports, exports
    pe_off = struct.unpack_from("<I", raw, 0x3C)[0]
    if pe_off + 24 > len(raw) or raw[pe_off : pe_off + 4] != b"PE\x00\x00":
        return imports, exports
    _machine, num_sec, _ts, _psym, _nsym, opt_sz, _chars = struct.unpack_from("<HHIIIHH", raw, pe_off + 4)
    opt_off = pe_off + 24
    if opt_off + 2 > len(raw):
        return imports, exports
    magic = struct.unpack_from("<H", raw, opt_off)[0]
    is64 = magic == 0x20B
    dd_off = opt_off + (112 if is64 else 96)
    num_rva_off = opt_off + (108 if is64 else 92)
    num_rva_sizes = (
        struct.unpack_from("<I", raw, num_rva_off)[0]
        if (opt_sz >= (112 if is64 else 96) and num_rva_off + 4 <= len(raw))
        else 0
    )
    sec_off = opt_off + opt_sz
    sections: list[tuple[int, int, int, int]] = []
    for i in range(min(num_sec, 96)):
        so = sec_off + i * 40
        if so + 40 > len(raw):
            break
        vsize, va, rawsize, rawptr = struct.unpack_from("<IIII", raw, so + 8)
        sections.append((va, vsize, rawptr, rawsize))

    # DataDirectory[0] = Export, DataDirectory[1] = Import
    dd_end_limit = opt_off + opt_sz
    if num_rva_sizes >= 1 and dd_off + 8 <= min(len(raw), dd_end_limit):
        exp_rva, exp_sz = struct.unpack_from("<II", raw, dd_off)
        if num_rva_sizes >= 2 and dd_off + 16 <= min(len(raw), dd_end_limit):
            imp_rva, imp_sz = struct.unpack_from("<II", raw, dd_off + 8)
        else:
            imp_rva, imp_sz = 0, 0

        if exp_rva and exp_sz:
            eoff = _rva_to_file_off(exp_rva, sections)
            if eoff is not None and eoff + 40 <= len(raw):
                ord_base, n_funcs, n_names, rva_funcs, rva_names, rva_ords = struct.unpack_from("<IIIIII", raw, eoff + 16)
                off_funcs = _rva_to_file_off(rva_funcs, sections)
                off_names = _rva_to_file_off(rva_names, sections)
                off_ords = _rva_to_file_off(rva_ords, sections)
                named_by_idx: dict[int, str] = {}
                if off_names is not None and off_ords is not None:
                    for ni in range(min(n_names, 4096)):
                        if off_names + ni * 4 + 4 > len(raw) or off_ords + ni * 2 + 2 > len(raw):
                            break
                        nrva = struct.unpack_from("<I", raw, off_names + ni * 4)[0]
                        fidx = struct.unpack_from("<H", raw, off_ords + ni * 2)[0]
                        noff = _rva_to_file_off(nrva, sections)
                        if noff is not None:
                            named_by_idx[fidx] = _read_cstr(raw, noff)
                if off_funcs is not None:
                    for fi in range(min(n_funcs, 4096)):
                        if off_funcs + fi * 4 + 4 > len(raw):
                            break
                        frva = struct.unpack_from("<I", raw, off_funcs + fi * 4)[0]
                        if frva == 0:
                            continue
                        nm = named_by_idx.get(fi, f"ord_{ord_base + fi}")
                        exports.append({"name": nm, "rva": f"0x{frva:X}", "ordinal": ord_base + fi})

        if imp_rva and imp_sz:
            ioff = _rva_to_file_off(imp_rva, sections)
            if ioff is not None:
                idx = 0
                while ioff + (idx + 1) * 20 <= len(raw) and idx < 256:
                    oft, _ts2, _fwd, name_rva, ft = struct.unpack_from("<IIIII", raw, ioff + idx * 20)
                    idx += 1
                    if not (oft or name_rva or ft):
                        break
                    noff = _rva_to_file_off(name_rva, sections)
                    dll_nm = _read_cstr(raw, noff) if noff is not None else ""
                    if not dll_nm:
                        continue
                    fns = imports.setdefault(dll_nm, [])
                    thunk_rva = oft or ft
                    toff = _rva_to_file_off(thunk_rva, sections)
                    if toff is None:
                        continue
                    step = 8 if is64 else 4
                    ord_flag = (1 << 63) if is64 else (1 << 31)
                    fmt = "<Q" if is64 else "<I"
                    ti = 0
                    while toff + (ti + 1) * step <= len(raw) and ti < 2048:
                        val = struct.unpack_from(fmt, raw, toff + ti * step)[0]
                        ti += 1
                        if val == 0:
                            break
                        if val & ord_flag:
                            fns.append(f"ord_{val & 0xFFFF}")
                        else:
                            hoff = _rva_to_file_off(val & 0x7FFFFFFF, sections)
                            if hoff is not None and hoff + 2 < len(raw):
                                fn_nm = _read_cstr(raw, hoff + 2)
                                if fn_nm:
                                    fns.append(fn_nm)
    return imports, exports


def _parse_pe_imports_exports(pe_path: Path, raw: bytes) -> tuple[dict[str, list[str]], list[dict[str, Any]]]:
    imports: dict[str, list[str]] = {}
    exports: list[dict[str, Any]] = []
    try:
        import lief

        lief.logging.disable()
        pe = lief.PE.parse(str(pe_path))
        if pe is not None:
            base = int(getattr(pe.optional_header, "imagebase", 0) or 0)
            for imp in pe.imports:
                dll = str(imp.name or "").strip()
                if not dll:
                    continue
                fns = imports.setdefault(dll, [])
                for ent in imp.entries:
                    fn = str(ent.name or "").strip() or f"ord_{ent.ordinal}"
                    fns.append(fn)
            exp = pe.get_export()
            if exp is not None:
                for ent in exp.entries:
                    # LIEF ExportEntry.address is already an RVA (never subtract ImageBase!)
                    rva = int(ent.address or 0)
                    nm = str(ent.name or "").strip() or f"ord_{ent.ordinal}"
                    exports.append({
                        "name": nm,
                        "rva": f"0x{rva:X}",
                        "ordinal": int(ent.ordinal),
                    })
            if imports or exports:
                return imports, exports
    except Exception:
        pass
    return _parse_pe_imports_exports_raw(raw)


def _extract_device_and_signal_strings(
    blobs: list[tuple[int, bytes]],
    *,
    max_devices: int = 32,
    max_signals: int = 24,
) -> tuple[list[str], list[str], list[str]]:
    """Extract kernel device paths, symbolic links, registry keys, and notable strings."""
    devices: list[str] = []
    symlinks: list[str] = []
    registry_keys: list[str] = []
    signals: list[str] = []
    seen_dev: set[str] = set()
    seen_sym: set[str] = set()
    seen_reg: set[str] = set()
    seen_sig: set[str] = set()

    def _classify_str(s: str) -> None:
        s_clean = s.strip()
        if len(s_clean) < 5:
            return
        for m in _DEVICE_STR_RE.finditer(s_clean):
            hit = m.group(0).rstrip("\\.,;:'\"")
            low = hit.lower()
            if low.startswith("\\device\\"):
                if low not in seen_dev and len(devices) < max_devices:
                    seen_dev.add(low)
                    devices.append(hit)
            elif low.startswith(("\\dosdevices\\", "\\??\\", "\\\\.\\")):
                if low not in seen_sym and len(symlinks) < max_devices:
                    seen_sym.add(low)
                    symlinks.append(hit)
            elif low.startswith("\\registry\\"):
                if low not in seen_reg and len(registry_keys) < max_devices:
                    seen_reg.add(low)
                    registry_keys.append(hit)

        if len(signals) < max_signals and len(s_clean) <= 110 and _HIGH_SIG_STR_RE.search(s_clean):
            # Reject noisy gibberish with too many non-alnum symbols
            alnum = sum(1 for ch in s_clean if ch.isalnum() or ch in " _-\\/.:()[]=")
            if alnum >= len(s_clean) * 0.85:
                k = s_clean.lower()
                if k not in seen_sig:
                    seen_sig.add(k)
                    signals.append(s_clean)

    for _base_rva, buf in blobs:
        if not buf:
            continue
        # Cap per-section scan to 4 MB so huge resource/packed blobs stay sub-100ms
        view = buf[: 4 * 1024 * 1024]
        for m in _UTF16_SCAN_RE.finditer(view):
            try:
                _classify_str(m.group(0).decode("utf-16le", errors="ignore"))
            except Exception:
                pass
        for m in _ASCII_SCAN_RE.finditer(view):
            try:
                _classify_str(m.group(0).decode("ascii", errors="ignore"))
            except Exception:
                pass

    return devices, symlinks, (registry_keys + signals)[:max_signals]


def _scan_ioctl_candidates(
    sample: core.SampleIdentity,
    exec_blobs: list[tuple[str, int, bytes]],
    ref_blobs: list[tuple[str, int, bytes]],
    eff_base: int,
    ref_ioctls: set[int],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Scan non-anomalous executable sections for IOCTL dispatch immediates (`cmp`/`sub`/`mov`/`push`)
    plus exact 4-byte lookup for explicit ``reference_ioctls`` without duplicating instruction immediates."""
    found: dict[int, dict[str, Any]] = {}
    covered_imm_rvas: set[tuple[int, int]] = set()
    is_x64 = sample.arch is core.Arch.X64

    def _record(
        code: int,
        insn_rva: int,
        pattern: str,
        section_name: str,
        imm_rva: int | None = None,
    ) -> None:
        if imm_rva is not None:
            covered_imm_rvas.add((code, imm_rva))
        rec = found.get(code)
        if rec is None:
            info = decode_ctl_code(code)
            info["refs"] = []
            info["matched_primary"] = code in ref_ioctls
            found[code] = info
            rec = info
        if len(rec["refs"]) < 16:
            rva_hex = f"0x{insn_rva:X}"
            if not any(r["rva"] == rva_hex for r in rec["refs"]):
                rec["refs"].append({"rva": rva_hex, "pattern": pattern, "section": section_name})

    def _accept(val: int) -> bool:
        if val in ref_ioctls:
            return True
        return xrefs._is_plausible_ioctl(val, eff_base, sample)

    # 1. Fast opcode-guided immediate scan across non-anomalous native code sections
    for sec_name, sec_rva, raw in exec_blobs:
        n = len(raw)
        if n < 6:
            continue
        view = raw[: 6 * 1024 * 1024]
        vn = len(view)

        # `3D <imm32>` (cmp eax, imm32), `2D <imm32>` (sub eax, imm32), `68 <imm32>` (push imm32), `B8..BB <imm32>` (mov r32, imm32)
        for op_b, pat_lbl in (
            (b"\x3d", "cmp_eax"),
            (b"\x2d", "sub_eax"),
            (b"\x68", "push_imm"),
            (b"\xb8", "mov_eax"),
            (b"\xb9", "mov_ecx"),
            (b"\xba", "mov_edx"),
            (b"\xbb", "mov_ebx"),
        ):
            pos = 0
            while pos < vn - 5:
                i = view.find(op_b, pos)
                if i < 0 or i >= vn - 5:
                    break
                pos = i + 1
                imm32 = struct.unpack_from("<I", view, i + 1)[0]
                if _accept(imm32):
                    has_rex = is_x64 and op_b in (b"\xb8", b"\xb9", b"\xba", b"\xbb") and i > 0 and view[i - 1] == 0x41
                    ins_rva = sec_rva + (i - 1 if has_rex else i)
                    _record(imm32, ins_rva, pat_lbl, sec_name, imm_rva=sec_rva + i + 1)

        # `81 F8..FF <imm32>` (cmp r32, imm32), `81 E8..EF <imm32>` (sub r32, imm32), and `81 /7 [reg+disp8], imm32`
        pos = 0
        while pos < vn - 6:
            i = view.find(b"\x81", pos)
            if i < 0 or i >= vn - 6:
                break
            pos = i + 1
            modrm = view[i + 1]
            has_rex = is_x64 and i > 0 and (0x40 <= view[i - 1] <= 0x4F)
            ins_rva = sec_rva + (i - 1 if has_rex else i)
            if 0xF8 <= modrm <= 0xFF:
                imm32 = struct.unpack_from("<I", view, i + 2)[0]
                if _accept(imm32):
                    _record(imm32, ins_rva, "cmp_reg", sec_name, imm_rva=sec_rva + i + 2)
            elif 0xE8 <= modrm <= 0xEF:
                imm32 = struct.unpack_from("<I", view, i + 2)[0]
                if _accept(imm32):
                    _record(imm32, ins_rva, "sub_reg", sec_name, imm_rva=sec_rva + i + 2)
            elif (modrm & 0x38) == 0x38 and (modrm & 0xC0) == 0x40:
                sib_extra = 1 if (modrm & 0x07) == 4 else 0
                imm_off = i + 3 + sib_extra
                if imm_off + 4 <= vn:
                    imm32 = struct.unpack_from("<I", view, imm_off)[0]
                    if _accept(imm32):
                        _record(imm32, ins_rva, "cmp_mem_disp8", sec_name, imm_rva=sec_rva + imm_off)

    # 2. Exact 4-byte little-endian sweep for explicit primary reference IOCTLs across non-anomalous sections
    #    (catches jump/binary-search tables & custom vendor DeviceType >= 0x8000, while skipping covered opcode immediates!)
    for ref_code in sorted(ref_ioctls):
        needle = struct.pack("<I", ref_code)
        for sec_name, sec_rva, raw in ref_blobs:
            view = raw[: 8 * 1024 * 1024]
            pos = 0
            hits_in_sec = 0
            while hits_in_sec < 8:
                i = view.find(needle, pos)
                if i < 0:
                    break
                pos = i + 4
                hit_rva = sec_rva + i
                if (ref_code, hit_rva) in covered_imm_rvas:
                    continue
                hits_in_sec += 1
                _record(ref_code, hit_rva, "exact_ref_match", sec_name)

    all_list = sorted(
        found.values(),
        key=lambda item: (
            0 if item["matched_primary"] else 1,
            -len(item["refs"]),
            item["code"],
        ),
    )
    for item in all_list:
        item["ref_count"] = len(item["refs"])
    matched_list = [item for item in all_list if item["matched_primary"]]
    return all_list[:80], matched_list[:40]


def inspect_driver_or_module(
    pe_path: str | Path,
    *,
    image_path: str | Path | None = None,
    reference_ioctls: list[Any] | None = None,
) -> dict[str, Any]:
    """Perform fast (<200ms) kernel `.sys` driver / `.dll` / `.exe` inspection and IOCTL cross-matching."""
    t0 = time.perf_counter()
    p = Path(pe_path).expanduser().resolve()
    if not p.is_file():
        raise FileNotFoundError(f"Module file not found: {p}")

    fp = fast_pe_inspect(p, image_path=image_path)
    pe_info = fp.get("pe") or {}
    pe_kind = str(pe_info.get("pe_kind") or "EXE").upper()
    if p.suffix.lower() == ".sys":
        pe_kind = "SYS"

    raw = p.read_bytes()
    imports_map, exports_list = _parse_pe_imports_exports(p, raw)

    # Identify driver framework & categorize kernel APIs
    imp_dlls_low = {d.lower(): [f.lower() for f in fns] for d, fns in imports_map.items()}
    all_imp_fns_low = {fn for fns in imp_dlls_low.values() for fn in fns}
    is_kernel_driver = (
        pe_kind == "SYS"
        or "ntoskrnl.exe" in imp_dlls_low
        or "wdfldr.sys" in imp_dlls_low
        or "fltmgr.sys" in imp_dlls_low
        or "ndis.sys" in imp_dlls_low
        or "hal.dll" in imp_dlls_low
    )
    framework = "User-Mode PE"
    if is_kernel_driver:
        fw_tags: list[str] = []
        if "wdfldr.sys" in imp_dlls_low or any("wdf" in fn for fn in all_imp_fns_low):
            fw_tags.append("WDF/KMDF")
        if "fltmgr.sys" in imp_dlls_low or any(fn.startswith("flt") for fn in all_imp_fns_low):
            fw_tags.append("Minifilter")
        if "ndis.sys" in imp_dlls_low:
            fw_tags.append("NDIS")
        if "storport.sys" in imp_dlls_low:
            fw_tags.append("StorPort")
        if not fw_tags:
            fw_tags.append("WDM")
        framework = " + ".join(fw_tags)

    kernel_api_groups: dict[str, list[str]] = {}
    if is_kernel_driver:
        for cat, needles in _KERNEL_API_CATEGORIES.items():
            hits: list[str] = []
            seen_h: set[str] = set()
            for dll, fns in imports_map.items():
                for fn in fns:
                    fl = fn.lower()
                    if any(fl == nd or fl.startswith(nd) for nd in needles):
                        lbl = f"{dll}!{fn}"
                        if lbl not in seen_h:
                            seen_h.add(lbl)
                            hits.append(lbl)
            if hits:
                kernel_api_groups[cat] = hits[:20]

    # Build section byte views (preferring runtime image if bound for unpacked .vmp/.text sections)
    sample = core.load_sample(p)
    eff_base = sample.base
    img_port: core.ImagePort | None = None
    if image_path and Path(image_path).expanduser().exists():
        img_port = core.resolve_image(sample, image_path)
        eff_base = core.effective_image_base(img_port, sample)

    is_vmp_flag = bool((fp.get("fingerprint") or {}).get("is_vmp"))
    sec_ent_map = {
        (str(s.get("name") or ""), int(s.get("rva_int") or 0)): float(s.get("sampled_entropy") or 0.0)
        for s in (fp.get("sections") or [])
    }
    _NON_CODE_SECS = frozenset({".rdata", ".data", ".rsrc", ".reloc", ".pdata", ".idata", ".edata", ".tls", ".bss"})
    _NO_REF_SECS = frozenset({".rsrc", ".reloc"})
    _STD_CODE_SECS = frozenset({".text", "page", "init", "code"})

    exec_blobs: list[tuple[str, int, bytes]] = []
    ref_blobs: list[tuple[str, int, bytes]] = []
    str_blobs: list[tuple[int, bytes]] = []
    for sec in sample.sections:
        if img_port is not None:
            sbytes = core.section_bytes(img_port, sec)
        else:
            sbytes = raw[sec.rawptr : sec.rawptr + sec.rawsize] if sec.rawsize > 0 else b""
        if not sbytes:
            continue
        sec_low = sec.name.lower()
        is_anom = bool(sec.name_is_anomalous)
        ent = sec_ent_map.get((sec.name, sec.va), 0.0)
        # Skip encrypted/packed anomalous VMP sections from string & IOCTL scans to prevent noise explosion
        if not is_anom:
            str_blobs.append((sec.va, sbytes))
            if sec_low not in _NO_REF_SECS:
                ref_blobs.append((sec.name, sec.va, sbytes))
            is_exec = (
                sec_low not in _NON_CODE_SECS
                and (bool(sec.characteristics & 0x20000000) or sec_low in _STD_CODE_SECS)
            )
            if is_exec and not (is_vmp_flag and img_port is None and ent >= 7.2 and sec_low not in _STD_CODE_SECS):
                exec_blobs.append((sec.name, sec.va, sbytes))

    devices, symlinks, notable_strings = _extract_device_and_signal_strings(str_blobs)
    ref_ioctl_set = normalize_ioctl_list(reference_ioctls)
    ioctl_candidates, matched_ioctls = _scan_ioctl_candidates(
        sample, exec_blobs, ref_blobs, eff_base, ref_ioctl_set
    )

    private_imported_dlls = [
        dll for dll in sorted(imports_map.keys())
        if not _is_noise_or_system_dll(dll)
    ]

    vmp_tag = "VMP" if (fp.get("fingerprint") or {}).get("is_vmp") else "Plain"
    arch_s = str(pe_info.get("arch") or sample.arch.value)
    if is_kernel_driver:
        parts = [f"SYS {arch_s} {framework} ({vmp_tag})"]
        if symlinks:
            parts.append(symlinks[0])
        elif devices:
            parts.append(devices[0])
        if matched_ioctls:
            m_codes = ", ".join(m["code"] for m in matched_ioctls[:3])
            parts.append(f"匹配主程序 IOCTL×{len(matched_ioctls)} ({m_codes})")
        elif ioctl_candidates:
            parts.append(f"检出 IOCTL×{len(ioctl_candidates)}")
        summary_line = " · ".join(parts)
    else:
        parts = [f"{pe_kind} {arch_s} ({vmp_tag})"]
        if exports_list:
            parts.append(f"{len(exports_list)} 导出")
        if imports_map:
            parts.append(f"{len(imports_map)} 导入 DLL")
        if matched_ioctls:
            parts.append(f"匹配 IOCTL×{len(matched_ioctls)}")
        summary_line = " · ".join(parts)

    compact_sections = [
        {
            "name": s.get("name"),
            "rva": s.get("rva"),
            "vsize": s.get("vsize"),
            "rawsize": s.get("rawsize"),
            "permissions": s.get("permissions"),
            "is_zero_raw": bool(s.get("is_zero_raw")),
            "is_anomalous": bool(s.get("is_anomalous")),
            "sampled_entropy": s.get("sampled_entropy"),
        }
        for s in (fp.get("sections") or [])
    ]

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return {
        "pe_path": str(p),
        "file_name": p.name,
        "pe_kind": pe_kind,
        "arch": arch_s,
        "is_kernel_driver": is_kernel_driver,
        "driver_framework": framework,
        "driver_entry_rva": pe_info.get("entry_point_rva", "0x0"),
        "image_base": f"0x{eff_base:X}",
        "is_vmp": is_vmp_flag,
        "vmp_summary": f"{'VMProtect' if is_vmp_flag else 'Plain PE'} ({arch_s}, {pe_kind})",
        "sections": compact_sections,
        "device_names": devices,
        "symbolic_links": symlinks,
        "notable_strings": notable_strings,
        "kernel_api_groups": kernel_api_groups,
        "ioctl_candidates": ioctl_candidates,
        "matched_ioctls": matched_ioctls,
        "matched_ioctl_count": len(matched_ioctls),
        "imports_dll_count": len(imports_map),
        "imports_total_functions": sum(len(v) for v in imports_map.values()),
        "imported_dlls": sorted(imports_map.keys())[:40],
        "private_imported_dlls": private_imported_dlls[:20],
        "exports_count": len(exports_list),
        "top_exports": exports_list[:40],
        "summary_line": summary_line,
        "elapsed_ms": elapsed_ms,
    }


def inspect_attachment(file_path: str | Path) -> dict[str, Any]:
    """Lightweight metadata + safe preview for non-PE project attachments (`.bin`, `.reg`, `.log`, `.json`, etc.)."""
    p = Path(file_path).expanduser().resolve()
    if not p.is_file():
        raise FileNotFoundError(f"Attachment file not found: {p}")
    sz = int(p.stat().st_size)
    ext = p.suffix.lower()
    with p.open("rb") as f:
        head = f.read(65536)
    sha_prefix = hashlib.sha256(head).hexdigest()[:16]

    text_exts = {".txt", ".log", ".json", ".jsonl", ".reg", ".ini", ".cfg", ".xml", ".yaml", ".yml", ".csv", ".md", ".py", ".js", ".c", ".h", ".idc", ".asm"}
    is_utf16_bom = head.startswith((b"\xff\xfe", b"\xfe\xff"))
    non_print = sum(1 for b in head[:1024] if b < 9 or (13 < b < 32) or b == 0)
    is_text = is_utf16_bom or (ext in text_exts and non_print < len(head[:1024]) * 0.15) or (len(head) > 0 and non_print == 0)

    preview = ""
    line_count = 0
    if is_text:
        try:
            if head.startswith(b"\xff\xfe"):
                txt = head.decode("utf-16le", errors="replace")
            elif head.startswith(b"\xfe\xff"):
                txt = head.decode("utf-16be", errors="replace")
            else:
                txt = head.decode("utf-8", errors="replace")
            line_count = txt.count("\n") + (1 if txt else 0)
            preview = txt[:400].strip()
        except Exception:
            preview = ""
        kind_lbl = ext.lstrip(".").upper() or "TEXT"
        summary_line = f"FILE {kind_lbl} · {sz:,} B · ~{line_count} 行"
    else:
        hex_snip = " ".join(f"{b:02X}" for b in head[:24])
        preview = f"HEX: {hex_snip}"
        if ext == ".run":
            kind_lbl = "TTD_TRACE"
            has_idx = p.with_suffix(".idx").is_file()
            mb = sz / (1024.0 * 1024.0)
            summary_line = f"TTD_TRACE · {mb:.1f} MB · indexed={has_idx} · head={sha_prefix}"
        elif head[:4] == b"MDMP":
            kind_lbl = "MINIDUMP"
            try:
                from . import emulate as _emu_dmp

                dmp_meta = _emu_dmp.fast_minidump_summary(p)
            except Exception:
                dmp_meta = {}
            exc_d = dmp_meta.get("exception") if isinstance(dmp_meta.get("exception"), dict) else None
            arch_d = dmp_meta.get("arch") or "PE"
            n_mods = dmp_meta.get("module_count", 0)
            if exc_d:
                summary_line = (
                    f"MINIDUMP ({arch_d}) · exc={exc_d.get('exception_code')} @ {exc_d.get('fault_symbol')} "
                    f"· tid={exc_d.get('thread_id')} · mods={n_mods}"
                )
                preview = (
                    f"{exc_d.get('exception_name')} ({exc_d.get('exception_code')}) at {exc_d.get('fault_symbol')}"
                    + (
                        f" [{exc_d.get('access_operation')} {exc_d.get('access_target_va')}]"
                        if exc_d.get("access_target_va")
                        else ""
                    )
                )
            else:
                summary_line = f"MINIDUMP ({arch_d}) · snapshot · threads={dmp_meta.get('thread_count', 0)} · mods={n_mods}"
        else:
            dmp_meta = {}
            kind_lbl = ext.lstrip(".").upper() or "BIN"
            summary_line = f"BIN {kind_lbl} · {sz:,} B · head={sha_prefix}"

    out_att: dict[str, Any] = {
        "file_path": str(p),
        "file_name": p.name,
        "pe_kind": "FILE",
        "format": kind_lbl,
        "is_text": is_text,
        "file_size": sz,
        "line_count_sample": line_count,
        "sha256_head16": sha_prefix,
        "preview": preview,
        "summary_line": summary_line,
    }
    if not is_text and head[:4] == b"MDMP" and dmp_meta:
        out_att["minidump"] = dmp_meta
    return out_att


def _is_noise_or_system_dll(name: str) -> bool:
    low = Path(name).name.lower()
    if low in _SYSTEM_DLL_EXACT:
        return True
    if any(low.startswith(pref) for pref in _NOISE_DLL_PREFIXES):
        return True
    if low.endswith("_devirt.exe") or low.endswith("_devirt.dll"):
        return True
    return False


def _is_windows_system_path(path_str: str) -> bool:
    low = str(path_str or "").replace("/", "\\").lower()
    return any(
        seg in low
        for seg in ("\\windows\\system32\\", "\\windows\\syswow64\\", "\\windows\\winsxs\\", "\\windows\\systemapps\\")
    )


def discover_project_dependencies(
    pe_path: str | Path,
    *,
    image_path: str | Path | None = None,
    lab_dir: str | Path | None = None,
    existing_paths: set[str] | None = None,
    max_results: int = 40,
) -> dict[str, Any]:
    """Auto-discover private companion `.sys` drivers, `.dll`s, and `.exe`s for a project.

    Combines:
      1. ``modules.json`` (runtime-loaded non-system modules in app directory),
      2. Primary PE IAT imports matching files in the application directory,
      3. Application directory + 1-level driver/plugin subdirectories (`.sys` prioritized).

    Filters out Windows system DLLs, ``api-ms-win-*`` forwarders, CRT/MFC boilerplate,
    and VMPLens ``*_devirt.exe`` outputs.
    """
    t0 = time.perf_counter()
    p_main = Path(pe_path).expanduser().resolve()
    app_dir = p_main.parent
    main_norm = os.path.normcase(str(p_main))
    exist_norms = {os.path.normcase(str(Path(x).expanduser().resolve())) for x in (existing_paths or set()) if x}
    exist_norms.add(main_norm)

    candidates: dict[str, dict[str, Any]] = {}

    def _consider(
        fp: Path,
        *,
        source: str,
        reason: str,
        priority: int,
    ) -> None:
        try:
            rp = fp.resolve()
            if not rp.is_file():
                return
        except OSError:
            return
        norm = os.path.normcase(str(rp))
        if norm == main_norm:
            return
        ext = rp.suffix.lower()
        if ext not in _PE_EXTS:
            return
        if _is_noise_or_system_dll(rp.name):
            return
        if ext != ".sys" and _is_windows_system_path(str(rp)):
            return

        role = "driver" if ext == ".sys" else ("dll" if ext == ".dll" else "exe")
        pe_kind = "SYS" if ext == ".sys" else ("DLL" if ext == ".dll" else "EXE")
        prev = candidates.get(norm)
        if prev is not None:
            if source not in prev["sources"]:
                prev["sources"].append(source)
            if priority > prev["priority"]:
                prev["priority"] = priority
                prev["reason"] = reason
            return

        try:
            st = rp.stat()
            sz = int(st.st_size)
        except OSError:
            sz = 0
        # Ultra-fast 4KB PE header check (full VMP quick-check runs only on top ranked candidates below!)
        try:
            with rp.open("rb") as fh:
                hdr = fh.read(4096)
            if len(hdr) < 0x80 or hdr[:2] != b"MZ":
                return
            pe_off = struct.unpack_from("<I", hdr, 0x3C)[0]
            if pe_off + 24 > len(hdr) or hdr[pe_off : pe_off + 4] != b"PE\x00\x00":
                return
            machine = struct.unpack_from("<H", hdr, pe_off + 4)[0]
            arch_s = "x64" if machine == 0x8664 else ("x86" if machine == 0x014C else f"0x{machine:X}")
        except OSError:
            return

        candidates[norm] = {
            "path": str(rp),
            "name": rp.name,
            "role": role,
            "pe_kind": pe_kind,
            "arch": arch_s,
            "is_vmp": False,
            "size_bytes": sz,
            "sources": [source],
            "reason": reason,
            "priority": priority,
            "already_added": norm in exist_norms,
            "recommended": priority >= 70 and (norm not in exist_norms),
        }

    # Source 1: `modules.json` from lab_dir or image_path.parent
    mod_json_cands: list[Path] = []
    if lab_dir:
        mod_json_cands.append(Path(lab_dir).expanduser() / "modules.json")
    if image_path:
        mod_json_cands.append(Path(image_path).expanduser().parent / "modules.json")
    mod_json_cands.append(app_dir / "modules.json")

    seen_mj: set[str] = set()
    for mj in mod_json_cands:
        try:
            if not mj.is_file():
                continue
            key = os.path.normcase(str(mj.resolve()))
            if key in seen_mj:
                continue
            seen_mj.add(key)
            mods = json.loads(mj.read_text(encoding="utf-8", errors="replace"))
            if not isinstance(mods, list):
                continue
            for m in mods:
                if not isinstance(m, dict):
                    continue
                mp = str(m.get("path") or m.get("full_path") or "").strip()
                mname = str(m.get("name") or "").strip()
                cand_p = Path(mp) if mp else (app_dir / mname if mname else None)
                if cand_p is None:
                    continue
                if _is_windows_system_path(str(cand_p)) or _is_noise_or_system_dll(cand_p.name):
                    continue
                in_app = os.path.normcase(str(cand_p.parent)).startswith(os.path.normcase(str(app_dir)))
                prio = 82 if in_app else 60
                _consider(
                    cand_p,
                    source="modules.json",
                    reason="运行期已加载私有模块 (modules.json)",
                    priority=prio,
                )
        except Exception:
            continue

    # Source 2: Primary PE IAT imports present in app_dir
    if p_main.is_file():
        try:
            imp_map, _ = _parse_pe_imports_exports(p_main, p_main.read_bytes())
            for dll_nm in imp_map.keys():
                if _is_noise_or_system_dll(dll_nm):
                    continue
                local_dll = app_dir / dll_nm
                if local_dll.is_file():
                    _consider(
                        local_dll,
                        source="PE_IAT",
                        reason=f"主程序 PE 直接导入 ({dll_nm})",
                        priority=90,
                    )
        except Exception:
            pass

    # Source 3: Application directory + up to 2 levels inside driver/plugin subdirs
    scan_dirs: list[tuple[Path, bool]] = [(app_dir, False)]
    if app_dir.is_dir():
        try:
            for sub in app_dir.iterdir():
                if sub.is_dir() and not sub.name.lower().startswith("vmplens_out_"):
                    is_drv_dir = sub.name.lower() in _DRIVER_SUBDIR_NAMES
                    if is_drv_dir:
                        scan_dirs.append((sub, True))
                        try:
                            for sub2 in sub.iterdir():
                                if sub2.is_dir():
                                    scan_dirs.append((sub2, True))
                        except OSError:
                            pass
        except OSError:
            pass

    # Source 4: Matching vendor kernel driver in Windows System32\drivers (stem match, e.g. *vendor*.sys)
    stem_low = p_main.stem.lower()
    if os.name == "nt" and len(stem_low) >= 3:
        sys_drv_dir = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "drivers"
        if sys_drv_dir.is_dir():
            try:
                for drv_f in sys_drv_dir.iterdir():
                    if drv_f.is_file() and drv_f.suffix.lower() == ".sys" and stem_low in drv_f.stem.lower():
                        _consider(
                            drv_f,
                            source="system_drivers",
                            reason=f"系统驱动目录名称匹配 ({drv_f.name})",
                            priority=98,
                        )
            except OSError:
                pass

    for d_path, is_sub in scan_dirs:
        if not d_path.is_dir():
            continue
        try:
            for child in d_path.iterdir():
                if not child.is_file():
                    continue
                ext = child.suffix.lower()
                if ext == ".sys":
                    _consider(
                        child,
                        source="driver_dir" if is_sub else "app_dir",
                        reason=f"内核驱动文件 ({child.parent.name}\\{child.name})",
                        priority=100,
                    )
                elif ext == ".exe":
                    _consider(
                        child,
                        source="app_dir",
                        reason="同目录伴随可执行程序 (.exe)",
                        priority=72 if not is_sub else 62,
                    )
                elif ext == ".dll":
                    _consider(
                        child,
                        source="app_dir" if not is_sub else "sub_dir",
                        reason="同目录私有动态库 (.dll)",
                        priority=68 if not is_sub else 55,
                    )
        except OSError:
            continue

    ranked = sorted(
        candidates.values(),
        key=lambda c: (
            1 if c["already_added"] else 0,
            -int(c["priority"]),
            c["name"].lower(),
        ),
    )[:max_results]

    # Enrich only top 15 candidates with fast VMP/kind detection so total scan stays <150ms
    for c in ranked[:15]:
        try:
            q = fast_pe_inspect(c["path"])
            q_pe = q.get("pe") or {}
            c["arch"] = str(q_pe.get("arch") or c["arch"])
            c["is_vmp"] = bool((q.get("fingerprint") or {}).get("is_vmp"))
            if q_pe.get("pe_kind") == "SYS":
                c["role"] = "driver"
                c["pe_kind"] = "SYS"
        except Exception:
            pass

    return {
        "pe_path": str(p_main),
        "app_dir": str(app_dir),
        "total_discovered": len(ranked),
        "drivers_count": sum(1 for c in ranked if c["role"] == "driver"),
        "dlls_count": sum(1 for c in ranked if c["role"] == "dll"),
        "exes_count": sum(1 for c in ranked if c["role"] == "exe"),
        "candidates": ranked,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
    }
