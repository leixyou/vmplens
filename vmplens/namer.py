"""Symbol authority for resolved VMP dispatch targets (x86 and x64).

Turns a ``(module_name, rva)`` pair or a ``RegionSetImage`` virtual address into a
verifiable symbol verdict without guessing:

  1. Exact export table hit                  -> ``EXPORT``       ``dll!func``
  2. ``ff 25`` / ``e9`` thunk into IAT slot  -> ``IMPORT_THUNK`` ``dll!thunk -> target_dll!func``
  3. Export forwarder string                 -> ``FORWARDER``    ``dll!func -> target``
  4. Target inside the protected module      -> ``INTERNAL``     ``exe+0xRVA``
  5. Otherwise                               -> ``NO_SYMBOL`` / ``MODULE_MISSING`` / ``OUT_OF_IMAGE``

Architecture is enforced: an ``Arch.X86`` sample resolves against ``lab_dir`` + ``SysWOW64``
(rejecting non-I386 DLLs), whereas ``Arch.X64`` resolves against ``lab_dir`` + ``System32``
(rejecting non-AMD64 DLLs).  On x86, ``ff 25 <imm32>`` addresses the IAT slot via
``imm32 - imagebase``; on x64, ``ff 25 <rel32>`` is RIP-relative (``rva + 6 + rel32``).
"""
from __future__ import annotations

import ctypes
import os
import struct
import threading
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any

import lief

from . import core


_DEMANGLE_FN: Any = None
_DEMANGLE_INIT = False
_DEMANGLE_LOCK = threading.Lock()


def demangle_msvc(sym: str) -> str:
    """Demangle an MSVC C++ decorated symbol (``?Func@Class@@...``) via ``dbghelp.dll``
    when running on Windows (thread-safe), returning ``""`` if not decorated or unavailable."""
    global _DEMANGLE_FN, _DEMANGLE_INIT
    if not sym:
        return ""
    # Extract `?name@...` portion if prefixed with `dll!`
    raw = sym.split("!", 1)[-1].split(" -> ", 1)[0].strip()
    if not raw.startswith("?"):
        return ""
    with _DEMANGLE_LOCK:
        if not _DEMANGLE_INIT:
            _DEMANGLE_INIT = True
            try:
                dbg = ctypes.windll.dbghelp  # type: ignore[attr-defined]
                fn = dbg.UnDecorateSymbolName
                fn.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint32, ctypes.c_uint32]
                fn.restype = ctypes.c_uint32
                _DEMANGLE_FN = fn
            except Exception:
                _DEMANGLE_FN = None
        if _DEMANGLE_FN is None:
            return ""
        buf = ctypes.create_string_buffer(512)
        n = _DEMANGLE_FN(raw.encode("ascii", errors="ignore"), buf, 512, 0)
        if n > 0:
            out = buf.value.decode("utf-8", errors="replace")
            if out and out != raw:
                return out
    return ""


_KNOWN_SYSTEM_DLLS = frozenset({
    "ntdll.dll", "kernel32.dll", "kernelbase.dll", "ucrtbase.dll", "msvcp_win.dll",
    "user32.dll", "gdi32.dll", "gdi32full.dll", "advapi32.dll", "msvcrt.dll",
    "ole32.dll", "oleaut32.dll", "shell32.dll", "setupapi.dll", "ws2_32.dll",
    "rpcrt4.dll", "combase.dll", "sechost.dll", "win32u.dll", "imm32.dll",
    "uxtheme.dll", "crypt32.dll", "version.dll", "shlwapi.dll", "comdlg32.dll",
})

_WRAPPER_HINT_DLLS = frozenset({
    "user32.dll", "kernel32.dll", "kernelbase.dll", "advapi32.dll",
    "winhttp.dll", "wininet.dll", "shell32.dll", "comdlg32.dll",
    "comctl32.dll", "gdi32.dll", "crypt32.dll", "ws2_32.dll",
    "shlwapi.dll", "ole32.dll", "oleaut32.dll", "ntdll.dll",
    "ucrtbase.dll", "msvcrt.dll",
})


def _map_apiset_dll(dll_name: str) -> str | None:
    low = dll_name.lower()
    if low.startswith("api-ms-win-crt-"):
        return "ucrtbase.dll"
    if low.startswith(("api-ms-win-core-", "ext-ms-win-")):
        return "kernelbase.dll"
    return None


class SymbolKind(Enum):
    EXPORT = "export"
    IMPORT_THUNK = "import_thunk"
    FORWARDER = "forwarder"
    INTERNAL = "internal"
    MODULE_MISSING = "module_missing"
    OUT_OF_IMAGE = "out_of_image"
    NO_SYMBOL = "no_symbol"


@dataclass(frozen=True)
class SymbolVerdict:
    kind: SymbolKind
    name: str
    module: str
    rva: int
    detail: str = ""
    demangled: str = ""

    @property
    def symbol(self) -> str:
        return self.name

    def as_text(self) -> str:
        if self.name:
            dem = f" ({self.demangled})" if self.demangled else ""
            return f"{self.name}{dem} <{self.module}+0x{self.rva:X}>"
        return f"{self.kind.value} <{self.module}+0x{self.rva:X}>"

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "kind": self.kind.value,
            "name": self.name,
            "symbol": self.name,
            "module": self.module,
            "rva": f"0x{self.rva:X}",
            "detail": self.detail,
        }
        if self.demangled:
            d["demangled"] = self.demangled
        return d


@dataclass
class LoadedModule:
    name: str
    path: Path
    arch: core.Arch
    imagebase: int
    sizeofimage: int
    sections: tuple[core.Section, ...]
    headers_size: int
    exports: dict[int, str] = field(default_factory=dict)
    forwarders: dict[int, str] = field(default_factory=dict)
    imports: dict[int, tuple[str, str]] = field(default_factory=dict)
    raw: bytes = b""
    ordinal_hints: dict[int, str] = field(default_factory=dict)

    def read_rva(self, rva: int, n: int) -> bytes | None:
        if rva < 0 or n < 0:
            return None
        if rva < self.headers_size:
            return self.raw[rva:rva + n] if rva + n <= len(self.raw) else None
        for s in self.sections:
            if s.contains(rva):
                delta = rva - s.va
                if delta + n > s.rawsize:
                    return None
                off = s.rawptr + delta
                return self.raw[off:off + n] if off + n <= len(self.raw) else None
        # Fallback for flat memory dump blobs where offset == rva
        if rva + n <= len(self.raw):
            return self.raw[rva:rva + n]
        return None


class SymbolAuthority:
    """Thread-safe symbol authority for a target sample and optional lab directory."""

    def __init__(
        self,
        arch: core.Arch = core.Arch.X86,
        lab_dir: str | Path | None = None,
        host_name: str = "",
    ) -> None:
        self.arch = arch
        self.host_name = host_name.lower()
        sysroot = Path(os.environ.get("SystemRoot", r"C:\Windows"))
        self.sys_dirs: list[Path] = []
        self.search_dirs: list[Path] = []
        if lab_dir and Path(lab_dir).is_dir():
            self.search_dirs.append(Path(lab_dir))
        if arch is core.Arch.X86:
            if (sysroot / "SysWOW64").is_dir():
                self.sys_dirs.append(sysroot / "SysWOW64")
                self.search_dirs.append(sysroot / "SysWOW64")
            if (sysroot / "System32").is_dir():
                self.sys_dirs.append(sysroot / "System32")
                self.search_dirs.append(sysroot / "System32")
        else:
            if (sysroot / "System32").is_dir():
                self.sys_dirs.append(sysroot / "System32")
                self.search_dirs.append(sysroot / "System32")
        self._cache: dict[str, LoadedModule | None] = {}
        self._explicit_module_paths: dict[str, Path] = {}
        self._runtime_modules: list[tuple[int, str, Path | None]] = []
        self._runtime_module_sizes: dict[tuple[int, str], int] = {}
        self._ordinal_maps: dict[str, dict[str, str]] = {}
        self._lock = threading.Lock()
        self.notes: list[str] = []
        if lab_dir:
            l_p = Path(lab_dir)
            mod_json = l_p if l_p.name == "modules.json" else (l_p / "modules.json")
            if mod_json.is_file():
                self._load_modules_json(mod_json)
            ord_json = l_p / "ordinals.json" if l_p.is_dir() else l_p.parent / "ordinals.json"
            if ord_json.is_file():
                self.load_ordinal_map(ord_json)

    def add_search_dir(self, directory: str | Path, *, high_priority: bool = True) -> None:
        """Register an additional DLL search directory (before SysWOW64/System32 by default)."""
        d = Path(directory)
        if not d.is_dir():
            return
        if d in self.sys_dirs:
            if d not in self.search_dirs:
                self.search_dirs.append(d)
            return
        if d in self.search_dirs:
            if not high_priority:
                return
            self.search_dirs.remove(d)
        if high_priority:
            # Insert strictly before system directories so app-bundled DLLs (e.g. mfc140u.dll)
            # are never shadowed by mismatched copies in SysWOW64/System32.
            insert_idx = 0
            for idx, cur_d in enumerate(self.search_dirs):
                if cur_d in self.sys_dirs:
                    insert_idx = idx
                    break
                insert_idx = idx + 1
            self.search_dirs.insert(insert_idx, d)
        else:
            self.search_dirs.append(d)

    def _load_modules_json(self, mod_json: Path) -> None:
        import json
        try:
            items = json.loads(mod_json.read_text(encoding="utf-8"))
        except Exception as exc:
            self.notes.append(f"failed to parse {mod_json}: {exc}")
            return
        seen_rt = {(b, n.lower()) for b, n, _ in self._runtime_modules}
        for entry in items:
            if not isinstance(entry, dict):
                continue
            raw_b = entry.get("base")
            if raw_b is None:
                continue
            b_val = int(str(raw_b), 0) if isinstance(raw_b, str) else int(raw_b)
            m_name = entry.get("name") or Path(entry.get("path") or "").name
            m_path = Path(entry["path"]) if entry.get("path") else None
            raw_sz = entry.get("size") or entry.get("size_of_image")
            m_size = int(str(raw_sz), 0) if raw_sz is not None else 0
            if m_name and m_path:
                m_low = m_name.lower()
                if m_path.is_file():
                    prev_p = self._explicit_module_paths.get(m_low)
                    self._explicit_module_paths[m_low] = m_path
                    if prev_p != m_path:
                        with self._lock:
                            cached = self._cache.get(m_low)
                            if cached is None or cached.path != m_path:
                                self._cache.pop(m_low, None)
                if m_path.parent.is_dir():
                    self.add_search_dir(m_path.parent, high_priority=True)
            if m_name and b_val:
                key_rt = (b_val, m_name.lower())
                if m_size > 0:
                    self._runtime_module_sizes[key_rt] = m_size
                if key_rt not in seen_rt:
                    seen_rt.add(key_rt)
                    self._runtime_modules.append((b_val, m_name, m_path))
        self._runtime_modules.sort(key=lambda x: x[0])

    @classmethod
    def from_lab_dir(
        cls,
        lab_dir: str | Path,
        arch: core.Arch = core.Arch.X86,
        host_name: str = "",
    ) -> "SymbolAuthority":
        return cls(arch=arch, lab_dir=lab_dir, host_name=host_name)

    def register_module(self, mod: LoadedModule) -> None:
        with self._lock:
            self._cache[Path(mod.name).name.lower()] = mod

    def load_ordinal_map(self, ordinals: dict[str, dict[str, str]] | str | Path) -> None:
        """Load an external ordinal map ``{"mfc140u.dll": {"1506": "AfxThrowMemoryException", ...}}``."""
        import json
        if isinstance(ordinals, (str, Path)):
            data = json.loads(Path(ordinals).read_text(encoding="utf-8"))
        else:
            data = ordinals
        for mod_k, mapping in data.items():
            if isinstance(mapping, dict):
                dst = self._ordinal_maps.setdefault(mod_k.lower(), {})
                for k, v in mapping.items():
                    key_norm = str(k) if str(k).startswith("ord_") else f"ord_{k}"
                    dst[key_norm] = str(v)

    def _enrich_symbol(self, mod_low: str, raw_sym: str) -> tuple[str, str]:
        """Apply optional ordinal alias and C++ MSVC demangling."""
        ord_map = self._ordinal_maps.get(mod_low)
        if ord_map and raw_sym in ord_map:
            alias = ord_map[raw_sym]
            dem = demangle_msvc(alias) or alias
            return f"{mod_low}!{raw_sym} ({alias})", dem
        full = f"{mod_low}!{raw_sym}"
        return full, demangle_msvc(raw_sym)

    def infer_bases_from_vas(
        self,
        target_vas: list[int] | set[int],
        sample_pe_path: str | Path | None = None,
    ) -> dict[str, str]:
        """Infer ASLR runtime module bases from decrypted stub target VAs when ``modules.json``
        is unavailable, exploiting Windows 64 KB (``0x10000``) allocation granularity.
        """
        if self._runtime_modules or not target_vas:
            return {}

        vas = sorted({v for v in target_vas if v > 0x10000})
        if not vas:
            return {}

        candidate_dlls: set[str] = set(_KNOWN_SYSTEM_DLLS) | {
            "vcruntime140.dll", "winhttp.dll", "wininet.dll",
            "dbghelp.dll", "comctl32.dll", "wtsapi32.dll",
        }
        explicit_imports: dict[str, set[str]] = {}
        if sample_pe_path is not None and Path(sample_pe_path).is_file():
            try:
                pe = lief.PE.parse(str(sample_pe_path))
                if pe is not None:
                    for imp in pe.imports:
                        d_low = (imp.name or "").lower()
                        if not d_low:
                            continue
                        mapped = _map_apiset_dll(d_low)
                        target_dll = mapped if mapped else d_low
                        if target_dll.startswith("api-ms-"):
                            continue
                        candidate_dlls.add(target_dll)
                        fn_set = explicit_imports.setdefault(target_dll, set())
                        for e in imp.entries:
                            if e.name:
                                fn_set.add(e.name)
                            else:
                                fn_set.add(f"ord_{e.ordinal}")
            except Exception:
                pass

        scored_candidates: list[tuple[int, int, int, str, int, int]] = []
        for d_name in sorted(candidate_dlls):
            mod = self.get_module(d_name)
            if mod is None or not mod.sizeofimage:
                continue
            all_rvas = set(mod.exports.keys()) | {r for r in mod.forwarders.keys() if r > 0}
            if not all_rvas:
                continue
            by_low16: dict[int, list[tuple[int, str]]] = {}
            for rva, sym in mod.exports.items():
                if rva > 0:
                    by_low16.setdefault(rva & 0xFFFF, []).append((rva, sym))
            for rva, sym in mod.forwarders.items():
                if rva > 0:
                    by_low16.setdefault(rva & 0xFFFF, []).append((rva, sym))

            base_to_vas: dict[int, set[int]] = {}
            base_to_explicit: dict[int, int] = {}
            exp_imp_set = explicit_imports.get(d_name, set())

            for va in vas:
                for rva, sym in by_low16.get(va & 0xFFFF, ()):
                    cand_b = va - rva
                    if cand_b <= 0 or (cand_b & 0xFFFF) != 0:
                        continue
                    base_to_vas.setdefault(cand_b, set()).add(va)
                    if sym in exp_imp_set:
                        base_to_explicit[cand_b] = base_to_explicit.get(cand_b, 0) + 1

            for cand_b, hit_vas in base_to_vas.items():
                n_hits = len(hit_vas)
                n_exp = base_to_explicit.get(cand_b, 0)
                if n_hits >= 3 or (n_hits >= 2 and len(all_rvas) < 2500) or (n_exp >= 1 and len(all_rvas) < 3500):
                    scored_candidates.append(
                        (n_hits, n_exp, -len(all_rvas), d_name, cand_b, mod.sizeofimage)
                    )

        scored_candidates.sort(reverse=True)
        claimed_ranges: list[tuple[int, int]] = []
        claimed_dlls: set[str] = set()
        inferred: dict[str, str] = {}

        for n_hits, n_exp, _neg_sz, d_name, cand_b, img_sz in scored_candidates:
            if d_name in claimed_dlls:
                continue
            cand_end = cand_b + img_sz
            if any(not (cand_end <= lo or cand_b >= hi) for lo, hi in claimed_ranges):
                continue
            claimed_dlls.add(d_name)
            claimed_ranges.append((cand_b, cand_end))
            mod = self.get_module(d_name)
            self._runtime_modules.append((cand_b, d_name, mod.path if mod else None))
            inferred[d_name] = f"0x{cand_b:08X} (hits={n_hits}, explicit_imp={n_exp})"

        self._runtime_modules.sort(key=lambda x: x[0])
        return inferred

    def lookup(
        self,
        va: int,
        memory_image: core.ImagePort | None = None,
        sample: core.SampleIdentity | None = None,
    ) -> SymbolVerdict:
        return self.resolve_va(va, sample=sample, image=memory_image)

    def _locate_candidates(self, module_name: str) -> list[Path]:
        candidates = [module_name]
        if "." not in module_name:
            candidates.append(f"{module_name}.dll")
        is_known = any(c.lower() in _KNOWN_SYSTEM_DLLS for c in candidates)
        found: list[Path] = []
        seen: set[Path] = set()

        def _add(p: Path | None) -> None:
            if p is not None and p.is_file():
                rp = p.resolve()
                if rp not in seen:
                    seen.add(rp)
                    found.append(p)

        if not is_known:
            for c in candidates:
                _add(self._explicit_module_paths.get(c.lower()))
        dirs = (self.sys_dirs + [d for d in self.search_dirs if d not in self.sys_dirs]) if is_known else self.search_dirs
        for d in dirs:
            for c in candidates:
                _add(d / c)
        if is_known:
            for c in candidates:
                _add(self._explicit_module_paths.get(c.lower()))
        return found

    def _locate(self, module_name: str) -> Path | None:
        cands = self._locate_candidates(module_name)
        return cands[0] if cands else None

    def get_module(self, module_name: str) -> LoadedModule | None:
        key = module_name.lower()
        with self._lock:
            if key in self._cache:
                return self._cache[key]
        mod = self._load_module(module_name)
        with self._lock:
            self._cache[key] = mod
        return mod

    def _load_module(self, module_name: str) -> LoadedModule | None:
        cand_paths = self._locate_candidates(module_name)
        if not cand_paths:
            self.notes.append(f"module not found: {module_name}")
            return None

        pe = None
        path: Path | None = None
        mod_arch = self.arch
        for cand_p in cand_paths:
            try:
                pe_try = lief.PE.parse(str(cand_p))
            except Exception as exc:
                self.notes.append(f"lief parse failed for {cand_p}: {exc}")
                continue
            if pe_try is None:
                continue
            machine_name = getattr(pe_try.header.machine, "name", str(pe_try.header.machine)).upper()
            if machine_name in ("AMD64", "X86_64"):
                cand_arch: core.Arch | None = core.Arch.X64
            elif machine_name.startswith(("I386", "I486", "I586", "I686")):
                cand_arch = core.Arch.X86
            else:
                cand_arch = None
            if cand_arch != self.arch:
                self.notes.append(
                    f"architecture mismatch for {cand_p}: got {machine_name}, expected {self.arch.value}"
                )
                continue
            pe = pe_try
            path = cand_p
            mod_arch = cand_arch
            break

        if pe is None or path is None:
            return None

        base = int(pe.optional_header.imagebase or 0)
        sizeofimage = int(pe.optional_header.sizeof_image or 0)
        headers_size = int(pe.optional_header.sizeof_headers or 0)
        secs = tuple(
            core.Section(
                name=getattr(s, "name", ""),
                va=int(s.virtual_address),
                vsize=int(s.virtual_size),
                rawptr=int(s.pointerto_raw_data),
                rawsize=int(s.sizeof_raw_data),
            )
            for s in pe.sections
        )

        exports: dict[int, str] = {}
        forwarders: dict[int, str] = {}
        try:
            exp = pe.get_export()
            if exp is not None:
                for e in exp.entries:
                    # LIEF ExportEntry.address is already an RVA (never subtract imagebase!)
                    rva = int(e.address)
                    nm = e.name or f"ord_{e.ordinal}"
                    if getattr(e, "is_forwarded", False):
                        if rva > 0:
                            forwarders[rva] = nm
                    elif rva > 0:
                        exports[rva] = nm
        except Exception:
            pass

        imports: dict[int, tuple[str, str]] = {}
        try:
            for imp in pe.imports:
                dll = imp.name or "<unknown>"
                for entry in imp.entries:
                    # LIEF ImportEntry.iat_address is already an RVA
                    iat_rva = int(entry.iat_address)
                    fn = entry.name or f"ord_{entry.ordinal}"
                    if iat_rva > 0:
                        imports[iat_rva] = (dll, fn)
        except Exception:
            pass

        return LoadedModule(
            name=module_name,
            path=path,
            arch=mod_arch,
            imagebase=base,
            sizeofimage=sizeofimage,
            sections=secs,
            headers_size=headers_size,
            exports=exports,
            forwarders=forwarders,
            imports=imports,
            raw=path.read_bytes(),
        )

    def _inspect_ordinal_wrapper_hint(self, mod: LoadedModule, rva: int) -> str:
        """Lazy 1-hop empirical semantic hint for unnamed ordinal exports (e.g. ``mfc140u.dll!ord_N``).

        Scans at most 12 instructions (following at most 1 unconditional internal ``jmp``):
          - Detects ATL/MFC ``CStringData::Release`` destructor prologues (``mov r, [ecx/rcx];
            sub/add r, 0x10/-0x10; jmp/lock ...``) -> ``[~CString_Release]``
          - Detects direct ``call/jmp [IAT]`` to named OS/CRT APIs -> ``[-> DLL!ApiName]``
        """
        if rva in mod.ordinal_hints:
            return mod.ordinal_hints[rva]

        hint = ""
        try:
            md = core._md_for(mod.arch)
            cur_rva = rva
            remaining = 12
            followed_jmp = False
            saw_deref_this = False
            saw_sub_10 = False

            while remaining > 0 and 0 < cur_rva < (mod.sizeofimage or len(mod.raw)):
                raw = mod.read_rva(cur_rva, 64)
                if not raw:
                    break
                insns = list(md.disasm(raw, cur_rva))
                if not insns:
                    break
                jumped = False
                for ins in insns:
                    if remaining <= 0:
                        break
                    remaining -= 1
                    mn = ins.mnemonic.lower()
                    ops = ins.op_str.lower().replace(" ", "")
                    ib = bytes(ins.bytes)

                    # 1. Check direct `call/jmp [IAT]` (`FF 15` / `FF 25`)
                    if len(ib) >= 6 and ib[0] == 0xFF and ib[1] in (0x15, 0x25):
                        if mod.arch is core.Arch.X64:
                            rel = struct.unpack_from("<i", ib, 2)[0]
                            iat_rva = (ins.address + ins.size + rel) & 0xFFFFFFFF
                        else:
                            imm = struct.unpack_from("<I", ib, 2)[0]
                            iat_rva = (imm - mod.imagebase) & 0xFFFFFFFF
                        imp_hit = mod.imports.get(iat_rva)
                        if imp_hit:
                            imp_dll, imp_fn = imp_hit
                            if imp_fn and not imp_fn.startswith("ord_"):
                                mapped_dll = _map_apiset_dll(imp_dll) or imp_dll
                                if mapped_dll.lower() in _WRAPPER_HINT_DLLS:
                                    hint = f"[-> {mapped_dll}!{imp_fn}]"
                                    break

                    # 2. Check ATL/MFC `CStringData::Release` (`mov reg, [ecx/rcx]; sub/add reg, 0x10/-0x10; jmp/lock`)
                    if mn == "mov" and ("[ecx]" in ops or "[rcx]" in ops) and ops.split(",")[0] in ("ecx", "eax", "edx", "rcx", "rax", "rdx"):
                        saw_deref_this = True
                    if saw_deref_this and (
                        (mn == "sub" and ops.endswith(",0x10"))
                        or (mn == "add" and (ops.endswith(",-0x10") or ops.endswith(",0xfffffff0") or ops.endswith(",0xfffffffffffffff0")))
                        or (mn == "lea" and "-0x10]" in ops)
                    ):
                        saw_sub_10 = True
                    if saw_deref_this and saw_sub_10 and (
                        mn in ("jmp", "call", "ret", "retn") or mn.startswith("lock")
                    ):
                        hint = "[~CString_Release]"
                        break

                    # 3. Follow at most 1 unconditional internal `jmp rel8/rel32`
                    if mn == "jmp" and "[" not in ops and not followed_jmp:
                        try:
                            nxt = int(ins.op_str.strip(), 0)
                            if 0 < nxt < (mod.sizeofimage or len(mod.raw)):
                                followed_jmp = True
                                cur_rva = nxt
                                jumped = True
                                break
                        except ValueError:
                            pass
                        break
                    if mn in ("ret", "retn", "int3", "ud2"):
                        break
                if hint or not jumped:
                    break
        except Exception:
            hint = ""

        mod.ordinal_hints[rva] = hint
        return hint

    def resolve_rva(self, module_name: str, rva: int, max_hops: int = 4) -> SymbolVerdict:
        """Resolve ``module_name + rva`` via export table and up to ``max_hops`` thunk jumps."""
        mod_low = Path(module_name).name.lower()
        if self.host_name and mod_low == self.host_name:
            return SymbolVerdict(SymbolKind.INTERNAL, f"{mod_low}+0x{rva:X}", mod_low, rva, "host internal target")

        mod = self.get_module(mod_low)
        if mod is None:
            return SymbolVerdict(SymbolKind.MODULE_MISSING, "", mod_low, rva, "module not located on disk")

        if mod.sizeofimage and (rva < 0 or rva >= mod.sizeofimage):
            return SymbolVerdict(
                SymbolKind.OUT_OF_IMAGE, "", mod_low, rva,
                f"rva 0x{rva:X} outside sizeofimage 0x{mod.sizeofimage:X}",
            )

        cur_rva = rva
        visited: set[int] = set()
        trail: list[str] = []

        for _ in range(max_hops):
            if cur_rva in visited:
                break
            visited.add(cur_rva)

            if cur_rva in mod.forwarders:
                fn = mod.forwarders[cur_rva]
                return SymbolVerdict(
                    SymbolKind.FORWARDER,
                    f"{mod_low}!{fn}",
                    mod_low,
                    rva,
                    " -> ".join(trail + [f"forwarder:{fn}"]),
                )

            exp_name = mod.exports.get(cur_rva)

            # Check if this location is a `jmp [IAT]` (FF 25) or `jmp rel32` (E9) thunk
            head = mod.read_rva(cur_rva, 6)
            if head and len(head) >= 6 and head[0] == 0xFF and head[1] == 0x25:
                if mod.arch is core.Arch.X64:
                    rel = struct.unpack_from("<i", head, 2)[0]
                    iat_rva = (cur_rva + 6 + rel) & 0xFFFFFFFF
                else:
                    imm = struct.unpack_from("<I", head, 2)[0]
                    iat_rva = (imm - mod.imagebase) & 0xFFFFFFFF
                imp_hit = mod.imports.get(iat_rva)
                if imp_hit:
                    dll, fn = imp_hit
                    resolved_dll = _map_apiset_dll(dll) or Path(dll).stem
                    sym = f"{resolved_dll}!{fn}"
                    if exp_name:
                        sym = f"{mod_low}!{exp_name} -> {sym}"
                    return SymbolVerdict(
                        SymbolKind.IMPORT_THUNK,
                        sym,
                        mod_low,
                        rva,
                        f"jmp [IAT+0x{iat_rva:X}] -> {dll}!{fn}",
                        demangled=demangle_msvc(fn),
                    )

            if exp_name:
                full_sym, dem = self._enrich_symbol(mod_low, exp_name)
                if exp_name.startswith("ord_") and not dem:
                    hint = self._inspect_ordinal_wrapper_hint(mod, cur_rva)
                    if hint:
                        full_sym = f"{full_sym} {hint}"
                return SymbolVerdict(
                    SymbolKind.EXPORT,
                    full_sym,
                    mod_low,
                    rva,
                    " -> ".join(trail) if trail else "direct export",
                    demangled=dem,
                )

            if head and len(head) >= 5 and head[0] == 0xE9:
                rel = struct.unpack_from("<i", head, 1)[0]
                nxt_rva = (cur_rva + 5 + rel) & 0xFFFFFFFF
                trail.append(f"jmp 0x{nxt_rva:X}")
                cur_rva = nxt_rva
                continue
            break

        return SymbolVerdict(
            SymbolKind.NO_SYMBOL,
            f"{mod_low}+0x{rva:X}",
            mod_low,
            rva,
            "no export or IAT thunk match",
        )

    def resolve_va(
        self,
        va: int,
        sample: core.SampleIdentity | None = None,
        image: core.ImagePort | None = None,
    ) -> SymbolVerdict:
        """Resolve an absolute VA or RVA using ``RegionSetImage`` ownership, ``modules.json``, or ``sample``."""
        if isinstance(image, core.RegionSetImage):
            owner = image.owner(va)
            if "+" in owner:
                mod_name, off_str = owner.rsplit("+", 1)
                try:
                    rva = int(off_str, 16)
                    return self.resolve_rva(mod_name, rva)
                except ValueError:
                    pass
        if self._runtime_modules:
            import bisect
            bases = [m[0] for m in self._runtime_modules]
            idx = bisect.bisect_right(bases, va) - 1
            if idx >= 0:
                m_base, m_name, _ = self._runtime_modules[idx]
                rva_cand = va - m_base
                mod_l = m_name.lower()
                m_sz = self._runtime_module_sizes.get((m_base, mod_l), 0)
                if self.host_name and mod_l == self.host_name:
                    host_limit = m_sz or (sample.size_of_image if sample is not None else 0)
                    if host_limit > 0 and rva_cand >= host_limit:
                        rva_cand = -1
                if 0 <= rva_cand < 0x10000000:
                    verdict = self.resolve_rva(m_name, rva_cand)
                    if verdict.kind not in (SymbolKind.OUT_OF_IMAGE, SymbolKind.MODULE_MISSING):
                        return verdict
                    if verdict.kind is SymbolKind.MODULE_MISSING:
                        if m_sz > 0 and rva_cand < m_sz:
                            return SymbolVerdict(
                                SymbolKind.MODULE_MISSING,
                                f"{mod_l}+0x{rva_cand:X}",
                                mod_l,
                                rva_cand,
                                "module not located on disk",
                            )
        if sample is not None:
            eff_base = core.effective_image_base(image, sample)
            hi = max((s.end for s in sample.sections), default=0)
            if eff_base <= va < eff_base + hi:
                rva = va - eff_base
                return SymbolVerdict(
                    SymbolKind.INTERNAL,
                    f"{sample.path.name}+0x{rva:X}",
                    sample.path.name,
                    rva,
                    "inside protected sample VA range",
                )
            if any(s.contains(va) for s in sample.sections):
                return SymbolVerdict(
                    SymbolKind.INTERNAL,
                    f"{sample.path.name}+0x{va:X}",
                    sample.path.name,
                    va,
                    "inside protected sample RVA range",
                )
        return SymbolVerdict(SymbolKind.NO_SYMBOL, "", "unknown", va, "owner unknown")
