"""Bounded sub-10ms PE header & sampled-entropy inspector for instant UI file loading.

Why this module exists:
  ``core.LiefPe.load()`` reads the entire PE into memory, hashes all bytes with SHA-256, and
  parses full LIEF data directories; ``core.analyze()`` additionally disassembles multi-megabyte
  on-disk VM handler sections (such as 13+ MB VMP 3.8.7 binaries). Running either on file open
  stalls a GUI for seconds.

  ``fast_pe_inspect()`` reads at most the PE header (4 KB–64 KB) plus up to 3x16 KB entropy
  samples per section via ``seek()``, completing in ``< 10 ms`` regardless of whether the target
  binary is 50 KB or 2 GB.
"""

from __future__ import annotations

from collections import Counter
import math
from pathlib import Path
import struct
import time
from typing import Any

from .. import core, profiles

_SUBSYSTEM_NAMES: dict[int, str] = {
    1: "NATIVE (Driver/System)",
    2: "WINDOWS_GUI",
    3: "WINDOWS_CUI (Console)",
    9: "WINDOWS_CE_GUI",
    10: "EFI_APPLICATION",
}

IMAGE_SCN_CNT_CODE = 0x00000020
IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_SCN_MEM_READ = 0x40000000
IMAGE_SCN_MEM_WRITE = 0x80000000


def _shannon_entropy(buf: bytes) -> float:
    if not buf:
        return 0.0
    n = len(buf)
    counts = Counter(buf)
    ent = -sum((c / n) * math.log2(c / n) for c in counts.values())
    return round(ent, 3)


def _sample_section_bytes(f: Any, file_size: int, rawptr: int, rawsize: int, slice_sz: int = 16384) -> bytes:
    """Read up to 3x16 KB (head, middle, tail) of a section on disk without loading huge blobs."""
    if rawsize <= 0 or rawptr < 0 or rawptr >= file_size:
        return b""
    avail = min(rawsize, file_size - rawptr)
    if avail <= 0:
        return b""
    if avail <= slice_sz * 3:
        f.seek(rawptr)
        return f.read(avail)

    chunks: list[bytes] = []
    offsets = (
        rawptr,
        rawptr + (avail // 2) - (slice_sz // 2),
        rawptr + avail - slice_sz,
    )
    for off in offsets:
        f.seek(max(rawptr, off))
        chunks.append(f.read(slice_sz))
    return b"".join(chunks)


def _perm_string(chars: int) -> str:
    r = "R" if (chars & IMAGE_SCN_MEM_READ) else "-"
    w = "W" if (chars & IMAGE_SCN_MEM_WRITE) else "-"
    x = "X" if (chars & (IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_CNT_CODE)) else "-"
    return f"{r}{w}{x}"


def _infer_static_profile_preview(sample: core.SampleIdentity, fp: core.VmpFingerprint) -> dict[str, Any]:
    """Fast O(#sections) VMP lineage preview from section topology (refined later by M2 scan)."""
    if not fp.is_vmp:
        prof = profiles.PROFILES[profiles.VmpGeneration.GENERIC_OR_SYNTHETIC]
        d = prof.to_dict()
        d["preview_basis"] = "non_vmp_or_low_confidence"
        return d

    anom = [s for s in sample.sections if s.name_is_anomalous]
    if len(anom) >= 3:
        # Check VMP 3.8–3.11+ signature: [zero-raw body, tiny metadata section <= 0x400, large handler section]
        tiny_mid = any(0 < s.vsize <= 0x400 or (0 < s.rawsize <= 0x400 and s.vsize <= 0x2000) for s in anom[1:])
        has_zero = any(s.is_zero_raw for s in anom)
        if tiny_mid and has_zero:
            prof = profiles.PROFILES[profiles.VmpGeneration.VMP_38_PLUS_TABLE_REL]
            d = prof.to_dict()
            d["display_name"] = "VMProtect 3.8–3.11+ (3-Section Layout Preview)"
            d["preview_basis"] = "three_section_tiny_meta_topology"
            return d

    if anom and all(not s.is_zero_raw for s in sample.sections if s.vsize > 0):
        prof = profiles.PROFILES[profiles.VmpGeneration.VMP_1X_2X_CLASSIC]
        d = prof.to_dict()
        d["display_name"] = "VMProtect 1.7–2.x / On-Disk Materialised"
        d["preview_basis"] = "all_sections_materialised_on_disk"
        return d

    prof = profiles.PROFILES[profiles.VmpGeneration.VMP_35_37_HARDENED]
    d = prof.to_dict()
    d["display_name"] = "VMProtect 3.x (Zero-Raw Packed Topology)"
    d["preview_basis"] = "zero_raw_vmp3_topology"
    return d


def _fast_inspect_runtime_image(
    image_path: Path,
    sample: core.SampleIdentity,
) -> dict[str, Any]:
    """Validate and inspect a bound ``image.bin`` in ``< 2 ms`` without reading the full dump."""
    if not image_path.is_file():
        return {"bound": False, "error": f"Image file not found: {image_path}"}

    st = image_path.stat()
    eff_base = sample.base
    hdr_ok = False
    tail_non_zero_ratio = 0.0

    with image_path.open("rb") as f:
        hdr = f.read(4096)
        if len(hdr) >= 0x100 and hdr[:2] == b"MZ":
            e_lfanew = struct.unpack_from("<I", hdr, 0x3C)[0]
            if 0x40 <= e_lfanew <= len(hdr) - 0x60 and hdr[e_lfanew : e_lfanew + 4] == b"PE\x00\x00":
                hdr_ok = True
                magic = struct.unpack_from("<H", hdr, e_lfanew + 24)[0]
                if magic == 0x10B:
                    rt_b = struct.unpack_from("<I", hdr, e_lfanew + 24 + 28)[0]
                    if rt_b and (rt_b & 0xFFFF) == 0:
                        eff_base = rt_b
                elif magic == 0x20B:
                    rt_b = struct.unpack_from("<Q", hdr, e_lfanew + 24 + 24)[0]
                    if rt_b and (rt_b & 0xFFFF) == 0:
                        eff_base = rt_b

        # Sample `.text` or first zero-raw section in the dump to verify unpacking
        probe_sec = next((s for s in sample.sections if s.is_zero_raw and s.vsize >= 0x1000), None)
        if probe_sec is None and sample.sections:
            probe_sec = sample.sections[0]
        if probe_sec is not None and probe_sec.va < st.st_size:
            tail_off = min(
                st.st_size - min(4096, st.st_size),
                probe_sec.va + max(0, int(probe_sec.vsize * 0.85)),
            )
            f.seek(max(0, tail_off))
            tail_buf = f.read(4096)
            if tail_buf:
                non_zero = sum(1 for b in tail_buf if b != 0)
                tail_non_zero_ratio = round(non_zero / len(tail_buf), 3)

    parent = image_path.parent
    has_modules = (parent / "modules.json").is_file()
    has_minidump = (parent / "context.dmp").is_file()

    return {
        "bound": True,
        "path": str(image_path.resolve()),
        "size_bytes": st.st_size,
        "size_covers_image": st.st_size >= sample.size_of_image,
        "header_valid": hdr_ok,
        "effective_image_base": f"0x{eff_base:X}",
        "tail_non_zero_ratio": tail_non_zero_ratio,
        "lab_dir": str(parent.resolve()) if has_modules else None,
        "modules_json_path": str((parent / "modules.json").resolve()) if has_modules else None,
        "minidump_path": str((parent / "context.dmp").resolve()) if has_minidump else None,
    }


def discover_companion_files(pe_path: str | Path) -> list[dict[str, Any]]:
    """Fast metadata-only scan (``< 3 ms``) for adjacent ``image.bin`` / ``context.dmp`` artefacts."""
    p = Path(pe_path).resolve()
    parent = p.parent
    stem_low = p.stem.lower()
    # Extract short tokens (e.g. `x86_vmp38` from `sample_app_x86_vmp38`) to match `out_x86_vmp38`
    parts = [tok for tok in stem_low.split("_") if len(tok) >= 3]
    tail_hint = "_".join(parts[-2:]) if len(parts) >= 2 else stem_low

    candidate_dirs: list[Path] = [
        parent,
        parent / "dump",
        parent / f"vmplens_out_{p.stem}",
        parent / f"vmplens_out_{p.stem}" / "dump",
        parent / f"vmplens_dump_{p.stem}",
    ]

    try:
        scanned = 0
        for child in parent.iterdir():
            if scanned >= 48:
                break
            scanned += 1
            try:
                if not child.is_dir():
                    continue
            except OSError:
                continue
            nm = child.name.lower()
            if stem_low in nm or (tail_hint and len(tail_hint) >= 5 and tail_hint in nm):
                candidate_dirs.append(child)
                candidate_dirs.append(child / "dump")
    except OSError:
        pass

    seen_imgs: set[str] = set()
    found: list[dict[str, Any]] = []
    for d in candidate_dirs:
        img_p = d / "image.bin"
        try:
            if not img_p.is_file():
                continue
            resolved_s = str(img_p.resolve())
            if resolved_s in seen_imgs:
                continue
            seen_imgs.add(resolved_s)
            st = img_p.stat()
            mod_p = d / "modules.json"
            dmp_p = d / "context.dmp"
            found.append({
                "image_path": resolved_s,
                "size_bytes": st.st_size,
                "dir_label": str(d.relative_to(parent)) if d.is_relative_to(parent) else str(d),
                "modules_json_path": str(mod_p.resolve()) if mod_p.is_file() else None,
                "minidump_path": str(dmp_p.resolve()) if dmp_p.is_file() else None,
            })
        except OSError:
            continue

    return found[:8]


def fast_pe_inspect(
    pe_path: str | Path,
    image_path: str | Path | None = None,
) -> dict[str, Any]:
    """Parse PE headers, section entropy samples, VMP fingerprint & companions in ``< 10 ms``."""
    t0 = time.perf_counter()
    p = Path(pe_path).expanduser().resolve()
    if not p.is_file():
        raise FileNotFoundError(f"PE file does not exist: {p}")

    st = p.stat()
    file_size = st.st_size
    if file_size < 0x100:
        raise ValueError(f"File too small to be a valid PE ({file_size} bytes): {p.name}")

    bytes_read_total = 0
    with p.open("rb") as f:
        hdr = f.read(4096)
        bytes_read_total += len(hdr)
        if len(hdr) < 0x40 or hdr[:2] != b"MZ":
            raise ValueError(f"Missing MZ DOS signature in {p.name}")

        e_lfanew = struct.unpack_from("<I", hdr, 0x3C)[0]
        if e_lfanew < 0x40 or e_lfanew > min(file_size - 0x60, 0x100000):
            raise ValueError(f"Invalid e_lfanew offset 0x{e_lfanew:X} in {p.name}")

        if e_lfanew + 0x120 > len(hdr):
            f.seek(0)
            hdr = f.read(min(file_size, e_lfanew + 0x1000))
            bytes_read_total = len(hdr)

        if hdr[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
            raise ValueError(f"Missing PE\\0\\0 signature at 0x{e_lfanew:X} in {p.name}")

        coff_off = e_lfanew + 4
        machine, num_secs, timestamp, _sym_ptr, _num_syms, opt_size, coff_chars = struct.unpack_from(
            "<HHIIIHH", hdr, coff_off
        )
        if num_secs > 128:
            raise ValueError(f"Unreasonable section count ({num_secs}) in {p.name}")

        opt_off = coff_off + 20
        sec_table_off = opt_off + opt_size
        needed_hdr = sec_table_off + num_secs * 40
        if needed_hdr > len(hdr):
            f.seek(0)
            hdr = f.read(min(file_size, max(needed_hdr, 8192)))
            bytes_read_total = len(hdr)

        magic = struct.unpack_from("<H", hdr, opt_off)[0]
        if magic == 0x20B or machine == 0x8664:
            arch = core.Arch.X64
            entry_rva = struct.unpack_from("<I", hdr, opt_off + 16)[0]
            image_base = struct.unpack_from("<Q", hdr, opt_off + 24)[0]
            size_of_image = struct.unpack_from("<I", hdr, opt_off + 56)[0]
            size_of_headers = struct.unpack_from("<I", hdr, opt_off + 60)[0]
            subsystem = struct.unpack_from("<H", hdr, opt_off + 68)[0]
            dll_chars = struct.unpack_from("<H", hdr, opt_off + 70)[0]
        elif magic == 0x10B or machine == 0x014C:
            arch = core.Arch.X86
            entry_rva = struct.unpack_from("<I", hdr, opt_off + 16)[0]
            image_base = struct.unpack_from("<I", hdr, opt_off + 28)[0]
            size_of_image = struct.unpack_from("<I", hdr, opt_off + 56)[0]
            size_of_headers = struct.unpack_from("<I", hdr, opt_off + 60)[0]
            subsystem = struct.unpack_from("<H", hdr, opt_off + 68)[0]
            dll_chars = struct.unpack_from("<H", hdr, opt_off + 70)[0]
        else:
            raise ValueError(f"Unsupported PE OptionalHeader Magic 0x{magic:X} in {p.name}")

        domain_sections: list[core.Section] = []
        section_rows: list[dict[str, Any]] = []

        for idx in range(num_secs):
            sh_off = sec_table_off + idx * 40
            if sh_off + 40 > len(hdr):
                break
            raw_nm = hdr[sh_off : sh_off + 8].split(b"\x00", 1)[0].decode("latin-1", errors="replace")
            vsize, va, rawsize, rawptr = struct.unpack_from("<IIII", hdr, sh_off + 8)
            s_chars = struct.unpack_from("<I", hdr, sh_off + 36)[0]

            sec_obj = core.Section(
                name=raw_nm,
                va=va,
                vsize=vsize,
                rawptr=rawptr,
                rawsize=rawsize,
                characteristics=s_chars,
            )
            domain_sections.append(sec_obj)

            sample_buf = _sample_section_bytes(f, file_size, rawptr, rawsize)
            bytes_read_total += len(sample_buf)
            ent = _shannon_entropy(sample_buf)

            section_rows.append({
                "index": idx,
                "name": raw_nm or "(unnamed)",
                "rva": f"0x{va:X}",
                "rva_int": va,
                "vsize": f"0x{vsize:X}",
                "vsize_int": vsize,
                "rawsize": f"0x{rawsize:X}",
                "rawsize_int": rawsize,
                "rawptr": f"0x{rawptr:X}",
                "is_zero_raw": sec_obj.is_zero_raw,
                "raw_ratio": round(sec_obj.raw_ratio, 3),
                "sampled_entropy": ent,
                "permissions": _perm_string(s_chars),
                "is_anomalous": sec_obj.name_is_anomalous,
                "contains_entry": sec_obj.contains(entry_rva),
            })

    sample = core.SampleIdentity(
        path=p,
        sha256="deferred (click Compute SHA-256)",
        size=file_size,
        base=image_base,
        sections=tuple(domain_sections),
        arch=arch,
        headers_size=size_of_headers or 0x400,
    )
    fp = core.detect(sample)
    profile_preview = _infer_static_profile_preview(sample, fp)

    text_zero_raw = any(
        s.name.lower() in (".text", "code") and s.is_zero_raw and s.vsize > 0
        for s in domain_sections
    )
    zero_raw_vm = any(
        s.name in fp.vm_bodies and s.is_zero_raw and s.vsize > 0
        for s in domain_sections
    )
    needs_runtime_dump = bool(text_zero_raw or zero_raw_vm)

    runtime_info: dict[str, Any] = {"bound": False}
    if image_path:
        runtime_info = _fast_inspect_runtime_image(Path(image_path).expanduser(), sample)

    companions = discover_companion_files(p)
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    is_dll = bool(coff_chars & 0x2000)
    aslr_enabled = bool(dll_chars & 0x0040)

    return {
        "ok": True,
        "inspect_ms": elapsed_ms,
        "bytes_sampled": bytes_read_total,
        "pe": {
            "path": str(p),
            "name": p.name,
            "stem": p.stem,
            "file_size_bytes": file_size,
            "arch": arch.value,
            "pe_kind": "DLL" if is_dll else ("SYS" if subsystem == 1 else "EXE"),
            "entry_point_rva": f"0x{entry_rva:X}",
            "disk_image_base": f"0x{image_base:X}",
            "size_of_image": f"0x{max(size_of_image, sample.size_of_image):X}",
            "size_of_image_int": max(size_of_image, sample.size_of_image),
            "size_of_headers": f"0x{size_of_headers:X}",
            "subsystem": _SUBSYSTEM_NAMES.get(subsystem, f"0x{subsystem:X}"),
            "aslr_dynamic_base": aslr_enabled,
            "timestamp": timestamp,
            "section_count": len(section_rows),
        },
        "fingerprint": {
            "is_vmp": fp.is_vmp,
            "confidence": round(fp.confidence, 2),
            "signals": fp.signals,
            "vm_bodies": list(fp.vm_bodies),
            "handler_areas": list(fp.handler_areas),
            "needs_runtime_dump": needs_runtime_dump,
            "ready_for_deep_analysis": bool(runtime_info.get("bound")) or not needs_runtime_dump,
        },
        "vmp_profile_preview": profile_preview,
        "sections": section_rows,
        "runtime_image": runtime_info,
        "companion_candidates": companions,
        "equivalent_cli": (
            f'vmplens detect "{p}"'
            if not runtime_info.get("bound")
            else f'vmplens triage "{p}" --image "{runtime_info["path"]}"'
        ),
    }
