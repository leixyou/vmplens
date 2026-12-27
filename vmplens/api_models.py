"""Minimal semantic CRT/Win32 API models & deterministic offline TTD/JSON API mock replay.

Provides pure user-mode library semantics (memory/buffer routines, ASCII & UTF-16LE string
operations, codepage/integer conversions, and TEB-synchronized ``GetLastError``/``SetLastError``)
plus ``ApiMockRegistry`` and ``extract_api_mocks_from_ttd`` for deterministic sandbox replay
during virtualized and hybrid concolic micro-emulation.
"""

from __future__ import annotations

import json
import struct
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import core

MAX_API_BUFFER_BYTES = 65536          # 64 KiB cap on any single modeled memory scan/copy
MAX_RECORDED_WRITE_BYTES = 4096       # Cap serialized `mem_writes` payload per write in trace reports
TEB32_LAST_ERROR_OFFSET = 0x34        # 32-bit `_TEB.LastErrorValue` (`fs:[0x34]`)
TEB64_LAST_ERROR_OFFSET = 0x68        # 64-bit `_TEB.LastErrorValue` (`gs:[0x68]`)
SYNTH_IAT_STUBS_BASE_VA = 0x71000000  # Synthetic external stub VA range for unrelocated PE IAT entries

ERROR_INVALID_PARAMETER = 87
ERROR_INSUFFICIENT_BUFFER = 122
ERROR_NO_UNICODE_TRANSLATION = 1113


def _align_down(addr: int, page: int = 0x1000) -> int:
    return addr & ~(page - 1)


def _to_i32(val: int) -> int:
    v32 = int(val) & 0xFFFFFFFF
    return v32 - 0x100000000 if (v32 & 0x80000000) else v32


def _parse_int_any(val: Any, default: int = 0) -> int:
    if isinstance(val, bool):
        return int(val)
    if isinstance(val, int):
        return val
    if isinstance(val, str):
        s = val.strip().replace("`", "")
        if not s:
            return default
        try:
            return int(s, 0)
        except ValueError:
            try:
                return int(s, 16)
            except ValueError:
                return default
    return default


def normalize_qualified_api_name(api_name: str) -> tuple[str | None, str]:
    """Normalize ``'KERNEL32.dll!_lstrlenA@4'`` -> ``('kernel32', 'lstrlena')``."""
    raw = str(api_name or "").strip()
    if not raw:
        return None, ""
    if "->" in raw:
        raw = raw.split("->")[-1].strip()
    if " [" in raw:
        raw = raw.split(" [", 1)[0].strip()

    dll_part: str | None = None
    fn_part = raw
    if "!" in raw:
        d_raw, fn_part = raw.split("!", 1)
        d_low = Path(d_raw.strip()).name.lower()
        if d_low.endswith(".dll"):
            d_low = d_low[:-4]
        dll_part = d_low or None

    fn_low = fn_part.strip().lower()
    if "@" in fn_low:
        base_fn, _, tail = fn_low.partition("@")
        if base_fn:
            fn_low = base_fn
        elif tail and "@" in tail:
            # fastcall `@Func@8`
            fn_low = tail.split("@", 1)[0]
    for pref in ("__imp__", "__imp_", "imp_"):
        if fn_low.startswith(pref) and len(fn_low) > len(pref):
            fn_low = fn_low[len(pref):]
            break
    fn_low = fn_low.lstrip("_")
    return dll_part, fn_low


def normalize_api_name(api_name: str) -> str:
    """Return canonical bare API identifier (e.g. ``'msvcrt!_stricmp'`` -> ``'stricmp'``)."""
    _, fn = normalize_qualified_api_name(api_name)
    return fn


def _extract_decorated_stdcall_bytes(api_name: str) -> int | None:
    raw = str(api_name or "").strip()
    if "!" in raw:
        raw = raw.split("!", 1)[1]
    if "@" in raw:
        _, _, tail = raw.rpartition("@")
        if tail.isdigit():
            val = int(tail)
            if 0 <= val <= 128 and (val % 4) == 0:
                # Exclude fastcall `@Func@8` where 2 regs (8 bytes) aren't on stack
                fn_part = raw.split("!")[-1]
                if fn_part.startswith("@"):
                    return max(0, val - 8)
                return val
    return None


# Explicit x86 `cdecl` CRT routines (caller cleans stack -> 0 pop bytes)
_CDECL_CRT_APIS: frozenset[str] = frozenset({
    "memcpy", "memmove", "memset", "memcmp",
    "strlen", "strnlen", "strnlen_s", "wcslen", "wcsnlen", "wcsnlen_s",
    "strcmp", "strncmp", "stricmp", "strnicmp",
    "wcscmp", "wcsncmp", "wcsicmp", "wcsnicmp",
    "strcpy", "strncpy", "strcat", "strncat",
    "wcscpy", "wcsncpy", "wcscat", "wcsncat",
    "strchr", "strrchr", "wcschr", "wcsrchr", "strstr", "wcsstr",
    "atoi", "atol", "atoll", "wtoi", "wtol", "wtoll",
    "strtol", "strtoul", "wcstol", "wcstoul",
    "malloc", "calloc", "realloc", "free",
})

# Win32 / NTDLL x86 `stdcall` stack cleanup byte counts
_WIN32_STDCALL_BYTES: dict[str, int] = {
    "getlasterror": 0,
    "rtlgetlastwin32error": 0,
    "setlasterror": 4,
    "rtlsetlastwin32error": 4,
    "lstrlena": 4,
    "lstrlenw": 4,
    "lstrcmpa": 8,
    "lstrcmpw": 8,
    "lstrcmpia": 8,
    "lstrcmpiw": 8,
    "lstrcpya": 8,
    "lstrcpyw": 8,
    "lstrcata": 8,
    "lstrcatw": 8,
    "lstrcpyna": 12,
    "lstrcpynw": 12,
    "rtlzeromemory": 8,
    "zeromemory": 8,
    "rtlmovememory": 12,
    "rtlcopymemory": 12,
    "rtlfillmemory": 12,
    "rtlcomparememory": 12,
    "multibytetowidechar": 24,
    "widechartomultibyte": 32,
}

# Known parameter counts for clean IR / external_calls capture
_API_ARITY: dict[str, int] = {
    "getlasterror": 0,
    "rtlgetlastwin32error": 0,
    "getprocessheap": 0,
    "isdebuggerpresent": 0,
    "setlasterror": 1,
    "rtlsetlastwin32error": 1,
    "strlen": 1,
    "lstrlena": 1,
    "wcslen": 1,
    "lstrlenw": 1,
    "atoi": 1,
    "atol": 1,
    "wtoi": 1,
    "wtol": 1,
    "malloc": 1,
    "free": 1,
    "strnlen": 2,
    "strnlen_s": 2,
    "wcsnlen": 2,
    "wcsnlen_s": 2,
    "strcmp": 2,
    "lstrcmpa": 2,
    "stricmp": 2,
    "lstrcmpia": 2,
    "wcscmp": 2,
    "lstrcmpw": 2,
    "wcsicmp": 2,
    "lstrcmpiw": 2,
    "strcpy": 2,
    "lstrcpya": 2,
    "strcat": 2,
    "lstrcata": 2,
    "wcscpy": 2,
    "lstrcpyw": 2,
    "wcscat": 2,
    "lstrcatw": 2,
    "strchr": 2,
    "strrchr": 2,
    "wcschr": 2,
    "wcsrchr": 2,
    "strstr": 2,
    "wcsstr": 2,
    "rtlzeromemory": 2,
    "zeromemory": 2,
    "calloc": 2,
    "realloc": 2,
    "localalloc": 2,
    "globalalloc": 2,
    "memcpy": 3,
    "memmove": 3,
    "rtlmovememory": 3,
    "rtlcopymemory": 3,
    "memset": 3,
    "rtlfillmemory": 3,
    "memcmp": 3,
    "rtlcomparememory": 3,
    "strncmp": 3,
    "strnicmp": 3,
    "wcsncmp": 3,
    "wcsnicmp": 3,
    "strncpy": 3,
    "lstrcpyna": 3,
    "wcsncpy": 3,
    "lstrcpynw": 3,
    "strncat": 3,
    "wcsncat": 3,
    "strtol": 3,
    "strtoul": 3,
    "wcstol": 3,
    "wcstoul": 3,
    "heapalloc": 3,
    "rtlallocateheap": 3,
    "heapfree": 3,
    "rtlfreeheap": 3,
    "virtualfree": 3,
    "virtualalloc": 4,
    "virtualprotect": 4,
    "heaprealloc": 4,
    "rtlreallocateheap": 4,
    "readfile": 5,
    "writefile": 5,
    "multibytetowidechar": 6,
    "createfilea": 7,
    "createfilew": 7,
    "widechartomultibyte": 8,
}


def get_stdcall_pop_bytes(
    api_name: str,
    *,
    is_64: bool = False,
    fallback_table: dict[str, int] | None = None,
) -> int:
    """Return accurate x86 stack cleanup byte count (``0`` on x64 and ``cdecl`` CRT APIs)."""
    if is_64:
        return 0
    dec = _extract_decorated_stdcall_bytes(api_name)
    fn = normalize_api_name(api_name)
    if fn in _CDECL_CRT_APIS:
        return 0
    if dec is not None:
        return dec
    if fn in _WIN32_STDCALL_BYTES:
        return _WIN32_STDCALL_BYTES[fn]
    if fallback_table and fn in fallback_table:
        return fallback_table[fn]
    return 0


def get_api_arity(api_name: str, default: int = 4) -> int:
    """Return known argument count for ``api_name`` (or ``default`` when unknown)."""
    fn = normalize_api_name(api_name)
    return _API_ARITY.get(fn, default)


@dataclass
class ApiCallOutcome:
    """Result of handling an external API call via ``ApiMockRegistry`` or ``emulate_semantic_api``."""

    handled: bool
    mode: str  # "mock" | "semantic_model" | "default_stub"
    api_name: str
    return_value: int
    args: list[int] = field(default_factory=list)
    stdcall_pop_bytes: int | None = None
    summary: str = ""
    mem_writes: list[dict[str, str]] = field(default_factory=list)
    last_error: int | None = None


class ApiExecutionEnv:
    """Fault-tolerant Unicorn memory, argument, and TEB accessor for API SimProcedures and mocks."""

    def __init__(
        self,
        mu: Any,
        *,
        is_64: bool,
        sp_va: int,
        teb_va: int,
        ensure_mapped: Callable[[int, int], None] | None = None,
        mapped_pages: set[int] | None = None,
        demand_pages: list[int] | None = None,
        demand_limit: int = 64,
        protected_ranges: tuple[tuple[int, int], ...] = (),
    ) -> None:
        self.mu = mu
        self.is_64 = is_64
        self.word_size = 8 if is_64 else 4
        self.full_mask = 0xFFFFFFFFFFFFFFFF if is_64 else 0xFFFFFFFF
        self.sp_va = sp_va & self.full_mask
        self.teb_va = teb_va & self.full_mask
        self._ensure_mapped = ensure_mapped
        self._mapped_pages = mapped_pages
        self._demand_pages = demand_pages
        self._demand_limit = demand_limit
        self._protected_ranges = protected_ranges
        self.mem_writes: list[dict[str, str]] = []
        self.last_error_set: int | None = None

    def _is_valid_data_va(self, va: int) -> bool:
        if va < 0x1000:
            return False
        if self.is_64:
            if va > self.full_mask:
                return False
            top17 = (va >> 47) & 0x1FFFF
            if top17 not in (0, 0x1FFFF):
                return False
        else:
            if va > 0xFFFFFFFF:
                return False
        return True

    def _is_protected_va(self, va: int, size: int) -> bool:
        end_va = va + max(1, size)
        for lo, hi in self._protected_ranges:
            if va < hi and end_va > lo:
                return True
        return False

    def _ensure_page_accessible(self, page_va: int, *, for_write: bool) -> bool:
        if page_va < 0x1000:
            return False
        if self._mapped_pages is not None and page_va in self._mapped_pages:
            return True
        if self._mapped_pages is None:
            try:
                self.mu.mem_read(page_va, 1)
                return True
            except Exception:
                if not for_write or self._ensure_mapped is None:
                    return False
        if page_va < 0x10000 or self._ensure_mapped is None:
            return False
        if self._demand_pages is not None and len(self._demand_pages) >= self._demand_limit:
            return False
        try:
            self._ensure_mapped(page_va, 0x1000)
            if self._demand_pages is not None:
                self._demand_pages.append(page_va)
            return True
        except Exception:
            return False

    def read_arg(self, index: int) -> int:
        import unicorn.x86_const as x86

        if index < 0:
            return 0
        if self.is_64:
            if index == 0:
                return int(self.mu.reg_read(x86.UC_X86_REG_RCX)) & self.full_mask
            if index == 1:
                return int(self.mu.reg_read(x86.UC_X86_REG_RDX)) & self.full_mask
            if index == 2:
                return int(self.mu.reg_read(x86.UC_X86_REG_R8)) & self.full_mask
            if index == 3:
                return int(self.mu.reg_read(x86.UC_X86_REG_R9)) & self.full_mask
            # Microsoft x64 ABI: [RSP] = retaddr, [RSP+8..RSP+0x20] = 32-byte shadow space, arg4 at [RSP+0x28]
            slot_va = (self.sp_va + 0x28 + (index - 4) * 8) & self.full_mask
            raw = self.read_bytes(slot_va, 8)
            return struct.unpack("<Q", raw)[0] if len(raw) == 8 else 0
        slot_va = (self.sp_va + 4 + index * 4) & self.full_mask
        raw = self.read_bytes(slot_va, 4)
        return struct.unpack("<I", raw)[0] if len(raw) == 4 else 0

    def read_args(self, count: int) -> list[int]:
        return [self.read_arg(i) for i in range(max(0, count))]

    def read_bytes(self, va: int, size: int) -> bytes:
        va = int(va) & self.full_mask
        clamped = min(max(0, int(size)), MAX_API_BUFFER_BYTES)
        if clamped == 0 or not self._is_valid_data_va(va):
            return b""
        out = bytearray()
        cur = va
        rem = clamped
        while rem > 0:
            pg = _align_down(cur)
            chunk = min(rem, (pg + 0x1000) - cur)
            if not self._ensure_page_accessible(pg, for_write=False):
                break
            try:
                out.extend(bytes(self.mu.mem_read(cur, chunk)))
            except Exception:
                break
            cur = (cur + chunk) & self.full_mask
            rem -= chunk
        return bytes(out)

    def write_bytes(self, va: int, data: bytes, *, record: bool = True) -> bool:
        va = int(va) & self.full_mask
        payload = bytes(data)[:MAX_API_BUFFER_BYTES]
        if not payload:
            return self._is_valid_data_va(va)
        if not self._is_valid_data_va(va) or self._is_protected_va(va, len(payload)):
            return False
        cur = va
        off = 0
        rem = len(payload)
        while rem > 0:
            pg = _align_down(cur)
            chunk = min(rem, (pg + 0x1000) - cur)
            if not self._ensure_page_accessible(pg, for_write=True):
                return False
            try:
                self.mu.mem_write(cur, payload[off : off + chunk])
            except Exception:
                return False
            cur = (cur + chunk) & self.full_mask
            off += chunk
            rem -= chunk
        if record:
            capped = payload[:MAX_RECORDED_WRITE_BYTES]
            self.mem_writes.append({"va": f"0x{va:X}", "bytes_hex": capped.hex()})
        return True

    def read_c_string(self, va: int, max_bytes: int = MAX_API_BUFFER_BYTES) -> bytes:
        va = int(va) & self.full_mask
        limit = min(max(0, int(max_bytes)), MAX_API_BUFFER_BYTES)
        if limit == 0 or not self._is_valid_data_va(va):
            return b""
        out = bytearray()
        cur = va
        while len(out) < limit:
            pg = _align_down(cur)
            if not self._ensure_page_accessible(pg, for_write=False):
                break
            chunk = min(limit - len(out), (pg + 0x1000) - cur)
            try:
                blk = bytes(self.mu.mem_read(cur, chunk))
            except Exception:
                break
            nul = blk.find(0)
            if nul >= 0:
                out.extend(blk[:nul])
                break
            out.extend(blk)
            cur = (cur + chunk) & self.full_mask
        return bytes(out)

    def read_w_string(self, va: int, max_chars: int = MAX_API_BUFFER_BYTES // 2) -> list[int]:
        va = int(va) & self.full_mask
        limit = min(max(0, int(max_chars)), MAX_API_BUFFER_BYTES // 2)
        if limit == 0 or not self._is_valid_data_va(va):
            return []
        units: list[int] = []
        cur = va
        while len(units) < limit:
            raw = self.read_bytes(cur, 2)
            if len(raw) < 2:
                break
            u16 = struct.unpack("<H", raw)[0]
            if u16 == 0:
                break
            units.append(u16)
            cur = (cur + 2) & self.full_mask
        return units

    def get_last_error(self) -> int:
        if not self._is_valid_data_va(self.teb_va):
            return 0
        off = TEB64_LAST_ERROR_OFFSET if self.is_64 else TEB32_LAST_ERROR_OFFSET
        raw = self.read_bytes(self.teb_va + off, 4)
        return struct.unpack("<I", raw)[0] if len(raw) == 4 else 0

    def set_last_error(self, err_code: int) -> None:
        code32 = int(err_code) & 0xFFFFFFFF
        self.last_error_set = code32
        if self._is_valid_data_va(self.teb_va):
            off = TEB64_LAST_ERROR_OFFSET if self.is_64 else TEB32_LAST_ERROR_OFFSET
            self.write_bytes(self.teb_va + off, struct.pack("<I", code32), record=True)


def _codepage_to_codec(codepage: int) -> str:
    cp = int(codepage) & 0xFFFFFFFF
    if cp == 65001:
        return "utf-8"
    if cp in (0, 1, 2, 3, 1252):
        return "cp1252"
    if cp == 20127:
        return "ascii"
    if cp == 28591:
        return "latin-1"
    if cp == 1200:
        return "utf-16-le"
    return f"cp{cp}"


def _decode_mb(data: bytes, codepage: int) -> str:
    codec = _codepage_to_codec(codepage)
    try:
        return data.decode(codec, errors="replace")
    except LookupError:
        return data.decode("utf-8", errors="replace")


def _encode_mb(text: str, codepage: int) -> bytes:
    codec = _codepage_to_codec(codepage)
    try:
        return text.encode(codec, errors="replace")
    except LookupError:
        return text.encode("utf-8", errors="replace")


def _ascii_lower_byte(b: int) -> int:
    return b + 32 if 0x41 <= b <= 0x5A else b


def _wchar_lower(u: int) -> int:
    if 0x41 <= u <= 0x5A:
        return u + 32
    try:
        lo = chr(u).lower()
        return ord(lo[0]) if lo else u
    except ValueError:
        return u


def _cmp_sign(diff: int, full_mask: int) -> int:
    if diff == 0:
        return 0
    return 1 if diff > 0 else ((-1) & full_mask)


def _parse_c_integer(text: str, base: int, *, signed: bool, bits: int = 32) -> tuple[int, int]:
    """Parse C ``strtol``/``strtoul`` prefix from ``text``, returning ``(clamped_val, end_char_idx)``."""
    n = len(text)
    idx = 0
    while idx < n and text[idx] in " \t\n\r\v\f":
        idx += 1
    if idx >= n:
        return 0, 0

    neg = False
    sign_idx = idx
    if text[idx] == "-":
        neg = True
        idx += 1
    elif text[idx] == "+":
        idx += 1

    b = int(base)
    if b != 0 and not (2 <= b <= 36):
        return 0, 0

    if b in (0, 16):
        if idx + 2 <= n and text[idx : idx + 2] in ("0x", "0X"):
            # Only consume `0x` if followed by a valid hex digit; otherwise `0` alone is matched
            if idx + 2 < n and text[idx + 2] in "0123456789abcdefABCDEF":
                b = 16
                idx += 2
            elif b == 0:
                b = 10
        elif b == 0:
            b = 8 if (idx < n and text[idx] == "0") else 10

    digits_start = idx
    acc = 0
    while idx < n:
        ch = text[idx]
        if "0" <= ch <= "9":
            dv = ord(ch) - ord("0")
        elif "a" <= ch <= "z":
            dv = ord(ch) - ord("a") + 10
        elif "A" <= ch <= "Z":
            dv = ord(ch) - ord("A") + 10
        else:
            break
        if dv >= b:
            break
        acc = acc * b + dv
        idx += 1

    if idx == digits_start:
        # Check if `0x` failed after `0`: if text[sign_idx..] had a single `'0'` before `'x'`
        return 0, 0

    mask = (1 << bits) - 1
    if signed:
        max_pos = (1 << (bits - 1)) - 1
        min_neg = 1 << (bits - 1)
        if neg:
            val = (-min(acc, min_neg)) & mask
        else:
            val = min(acc, max_pos) & mask
    else:
        if acc > mask:
            val = mask
        else:
            val = ((-acc) & mask) if neg else (acc & mask)
    return val, idx


SUPPORTED_SEMANTIC_APIS: tuple[str, ...] = (
    # Memory / buffer
    "memcpy", "memmove", "rtlmovememory", "rtlcopymemory",
    "memset", "rtlfillmemory", "rtlzeromemory", "zeromemory",
    "memcmp", "rtlcomparememory",
    # String length
    "strlen", "lstrlena", "strnlen", "strnlen_s",
    "wcslen", "lstrlenw", "wcsnlen", "wcsnlen_s",
    # String compare
    "strcmp", "lstrcmpa", "strncmp", "stricmp", "strnicmp", "lstrcmpia",
    "wcscmp", "lstrcmpw", "wcsncmp", "wcsicmp", "wcsnicmp", "lstrcmpiw",
    # String copy / concat / search
    "strcpy", "lstrcpya", "strncpy", "lstrcpyna", "strcat", "lstrcata",
    "wcscpy", "lstrcpyw", "wcsncpy", "lstrcpynw", "wcscat", "lstrcatw",
    "strchr", "strrchr", "wcschr", "wcsrchr", "strstr", "wcsstr",
    # Encoding & numeric conversions
    "multibytetowidechar", "widechartomultibyte",
    "atoi", "atol", "wtoi", "wtol", "strtol", "strtoul", "wcstol", "wcstoul",
    # Thread error
    "getlasterror", "rtlgetlastwin32error", "setlasterror", "rtlsetlastwin32error",
)
_SUPPORTED_SEMANTIC_SET: frozenset[str] = frozenset(SUPPORTED_SEMANTIC_APIS)


def has_semantic_api_model(api_name: str) -> bool:
    return normalize_api_name(api_name) in _SUPPORTED_SEMANTIC_SET


def emulate_semantic_api(api_name: str, env: ApiExecutionEnv) -> ApiCallOutcome | None:
    """Execute a built-in CRT/Win32 SimProcedure against ``env`` if supported."""
    fn = normalize_api_name(api_name)
    if fn not in _SUPPORTED_SEMANTIC_SET:
        return None

    mask = env.full_mask

    # 1. Thread LastError (`TEB + 0x34` on x86, `TEB + 0x68` on x64)
    if fn in ("getlasterror", "rtlgetlastwin32error"):
        err = env.get_last_error()
        return ApiCallOutcome(
            handled=True,
            mode="semantic_model",
            api_name=api_name,
            return_value=err,
            args=[],
            summary=f"{fn}() -> 0x{err:X}",
        )

    if fn in ("setlasterror", "rtlsetlastwin32error"):
        args = env.read_args(1)
        code = args[0] & 0xFFFFFFFF
        env.set_last_error(code)
        return ApiCallOutcome(
            handled=True,
            mode="semantic_model",
            api_name=api_name,
            return_value=0,
            args=args,
            summary=f"{fn}(0x{code:X})",
            mem_writes=list(env.mem_writes),
            last_error=code,
        )

    # 2. Memory & Buffer Models
    if fn in ("memcpy", "memmove", "rtlmovememory", "rtlcopymemory"):
        args = env.read_args(3)
        dst, src, count = args[0], args[1], min(args[2], MAX_API_BUFFER_BYTES)
        if count > 0 and dst >= 0x1000 and src >= 0x1000:
            buf = env.read_bytes(src, count)
            if buf:
                env.write_bytes(dst, buf)
        return ApiCallOutcome(
            handled=True,
            mode="semantic_model",
            api_name=api_name,
            return_value=dst & mask,
            args=args,
            summary=f"{fn}(0x{dst:X}, 0x{src:X}, {count})",
            mem_writes=list(env.mem_writes),
        )

    if fn == "memset":
        args = env.read_args(3)
        dst, fill_b, count = args[0], args[1] & 0xFF, min(args[2], MAX_API_BUFFER_BYTES)
        if count > 0 and dst >= 0x1000:
            env.write_bytes(dst, bytes([fill_b]) * count)
        return ApiCallOutcome(
            handled=True,
            mode="semantic_model",
            api_name=api_name,
            return_value=dst & mask,
            args=args,
            summary=f"memset(0x{dst:X}, 0x{fill_b:02X}, {count})",
            mem_writes=list(env.mem_writes),
        )

    if fn == "rtlfillmemory":
        # VOID RtlFillMemory(VOID *Destination, SIZE_T Length, UCHAR Fill)
        args = env.read_args(3)
        dst, count, fill_b = args[0], min(args[1], MAX_API_BUFFER_BYTES), args[2] & 0xFF
        if count > 0 and dst >= 0x1000:
            env.write_bytes(dst, bytes([fill_b]) * count)
        return ApiCallOutcome(
            handled=True,
            mode="semantic_model",
            api_name=api_name,
            return_value=dst & mask,
            args=args,
            summary=f"RtlFillMemory(0x{dst:X}, {count}, 0x{fill_b:02X})",
            mem_writes=list(env.mem_writes),
        )

    if fn in ("rtlzeromemory", "zeromemory"):
        args = env.read_args(2)
        dst, count = args[0], min(args[1], MAX_API_BUFFER_BYTES)
        if count > 0 and dst >= 0x1000:
            env.write_bytes(dst, b"\x00" * count)
        return ApiCallOutcome(
            handled=True,
            mode="semantic_model",
            api_name=api_name,
            return_value=dst & mask,
            args=args,
            summary=f"{fn}(0x{dst:X}, {count})",
            mem_writes=list(env.mem_writes),
        )

    if fn == "memcmp":
        args = env.read_args(3)
        s1, s2, count = args[0], args[1], min(args[2], MAX_API_BUFFER_BYTES)
        res = 0
        if count > 0:
            b1 = env.read_bytes(s1, count)
            b2 = env.read_bytes(s2, count)
            lim = min(len(b1), len(b2))
            for i in range(lim):
                if b1[i] != b2[i]:
                    res = _cmp_sign(b1[i] - b2[i], mask)
                    break
            else:
                if len(b1) != len(b2):
                    res = _cmp_sign(len(b1) - len(b2), mask)
        return ApiCallOutcome(
            handled=True,
            mode="semantic_model",
            api_name=api_name,
            return_value=res,
            args=args,
            summary=f"memcmp(0x{s1:X}, 0x{s2:X}, {count}) -> {_to_i32(res)}",
        )

    if fn == "rtlcomparememory":
        # SIZE_T RtlCompareMemory(const VOID *Source1, const VOID *Source2, SIZE_T Length) -> matching byte count
        args = env.read_args(3)
        s1, s2, count = args[0], args[1], min(args[2], MAX_API_BUFFER_BYTES)
        matched = 0
        if count > 0:
            b1 = env.read_bytes(s1, count)
            b2 = env.read_bytes(s2, count)
            for x, y in zip(b1, b2):
                if x != y:
                    break
                matched += 1
        return ApiCallOutcome(
            handled=True,
            mode="semantic_model",
            api_name=api_name,
            return_value=matched & mask,
            args=args,
            summary=f"RtlCompareMemory(0x{s1:X}, 0x{s2:X}, {count}) -> {matched}",
        )

    # 3. String Length Models
    if fn in ("strlen", "lstrlena"):
        args = env.read_args(1)
        s = env.read_c_string(args[0]) if args[0] >= 0x1000 else b""
        return ApiCallOutcome(
            handled=True,
            mode="semantic_model",
            api_name=api_name,
            return_value=len(s),
            args=args,
            summary=f"{fn}(0x{args[0]:X}) -> {len(s)}",
        )

    if fn in ("strnlen", "strnlen_s"):
        args = env.read_args(2)
        cap = min(args[1], MAX_API_BUFFER_BYTES)
        s = env.read_c_string(args[0], max_bytes=cap) if (args[0] >= 0x1000 and cap > 0) else b""
        return ApiCallOutcome(
            handled=True,
            mode="semantic_model",
            api_name=api_name,
            return_value=len(s),
            args=args,
            summary=f"{fn}(0x{args[0]:X}, {cap}) -> {len(s)}",
        )

    if fn in ("wcslen", "lstrlenw"):
        args = env.read_args(1)
        w = env.read_w_string(args[0]) if args[0] >= 0x1000 else []
        return ApiCallOutcome(
            handled=True,
            mode="semantic_model",
            api_name=api_name,
            return_value=len(w),
            args=args,
            summary=f"{fn}(0x{args[0]:X}) -> {len(w)}",
        )

    if fn in ("wcsnlen", "wcsnlen_s"):
        args = env.read_args(2)
        cap = min(args[1], MAX_API_BUFFER_BYTES // 2)
        w = env.read_w_string(args[0], max_chars=cap) if (args[0] >= 0x1000 and cap > 0) else []
        return ApiCallOutcome(
            handled=True,
            mode="semantic_model",
            api_name=api_name,
            return_value=len(w),
            args=args,
            summary=f"{fn}(0x{args[0]:X}, {cap}) -> {len(w)}",
        )

    # 4. String Comparison Models (ASCII & UTF-16LE, case-sensitive & case-insensitive)
    if fn in ("strcmp", "lstrcmpa", "stricmp", "lstrcmpia", "strncmp", "strnicmp"):
        is_n = fn in ("strncmp", "strnicmp")
        icase = fn in ("stricmp", "lstrcmpia", "strnicmp")
        args = env.read_args(3 if is_n else 2)
        limit = min(args[2], MAX_API_BUFFER_BYTES) if is_n else MAX_API_BUFFER_BYTES
        if is_n and limit == 0:
            res = 0
        elif args[0] < 0x1000 or args[1] < 0x1000:
            res = 0 if (args[0] < 0x1000 and args[1] < 0x1000) else _cmp_sign(args[0] - args[1], mask)
        else:
            b1 = env.read_c_string(args[0], max_bytes=limit)
            b2 = env.read_c_string(args[1], max_bytes=limit)
            res = 0
            for c1, c2 in zip(b1, b2):
                x = _ascii_lower_byte(c1) if icase else c1
                y = _ascii_lower_byte(c2) if icase else c2
                if x != y:
                    res = _cmp_sign(x - y, mask)
                    break
            else:
                if len(b1) != len(b2) and not (is_n and len(b1) >= limit and len(b2) >= limit):
                    tail1 = (_ascii_lower_byte(b1[len(b2)]) if icase else b1[len(b2)]) if len(b1) > len(b2) else 0
                    tail2 = (_ascii_lower_byte(b2[len(b1)]) if icase else b2[len(b1)]) if len(b2) > len(b1) else 0
                    res = _cmp_sign(tail1 - tail2, mask)
        return ApiCallOutcome(
            handled=True,
            mode="semantic_model",
            api_name=api_name,
            return_value=res,
            args=args,
            summary=f"{fn}(0x{args[0]:X}, 0x{args[1]:X}) -> {_to_i32(res)}",
        )

    if fn in ("wcscmp", "lstrcmpw", "wcsicmp", "lstrcmpiw", "wcsncmp", "wcsnicmp"):
        is_n = fn in ("wcsncmp", "wcsnicmp")
        icase = fn in ("wcsicmp", "lstrcmpiw", "wcsnicmp")
        args = env.read_args(3 if is_n else 2)
        limit = min(args[2], MAX_API_BUFFER_BYTES // 2) if is_n else (MAX_API_BUFFER_BYTES // 2)
        if is_n and limit == 0:
            res = 0
        elif args[0] < 0x1000 or args[1] < 0x1000:
            res = 0 if (args[0] < 0x1000 and args[1] < 0x1000) else _cmp_sign(args[0] - args[1], mask)
        else:
            w1 = env.read_w_string(args[0], max_chars=limit)
            w2 = env.read_w_string(args[1], max_chars=limit)
            res = 0
            for u1, u2 in zip(w1, w2):
                x = _wchar_lower(u1) if icase else u1
                y = _wchar_lower(u2) if icase else u2
                if x != y:
                    res = _cmp_sign(x - y, mask)
                    break
            else:
                if len(w1) != len(w2) and not (is_n and len(w1) >= limit and len(w2) >= limit):
                    tail1 = (_wchar_lower(w1[len(w2)]) if icase else w1[len(w2)]) if len(w1) > len(w2) else 0
                    tail2 = (_wchar_lower(w2[len(w1)]) if icase else w2[len(w1)]) if len(w2) > len(w1) else 0
                    res = _cmp_sign(tail1 - tail2, mask)
        return ApiCallOutcome(
            handled=True,
            mode="semantic_model",
            api_name=api_name,
            return_value=res,
            args=args,
            summary=f"{fn}(0x{args[0]:X}, 0x{args[1]:X}) -> {_to_i32(res)}",
        )

    # 5. String Copy / Concat / Search Models
    if fn in ("strcpy", "lstrcpya"):
        args = env.read_args(2)
        dst, src = args[0], args[1]
        if dst >= 0x1000:
            s = env.read_c_string(src, max_bytes=MAX_API_BUFFER_BYTES - 1) if src >= 0x1000 else b""
            env.write_bytes(dst, s + b"\x00")
            ret = dst & mask
        else:
            ret = 0
        return ApiCallOutcome(
            handled=True,
            mode="semantic_model",
            api_name=api_name,
            return_value=ret,
            args=args,
            summary=f"{fn}(0x{dst:X}, 0x{src:X})",
            mem_writes=list(env.mem_writes),
        )

    if fn == "strncpy":
        args = env.read_args(3)
        dst, src, count = args[0], args[1], min(args[2], MAX_API_BUFFER_BYTES)
        if dst >= 0x1000 and count > 0:
            s = env.read_c_string(src, max_bytes=count) if src >= 0x1000 else b""
            padded = s[:count] + (b"\x00" * max(0, count - len(s)))
            env.write_bytes(dst, padded)
        return ApiCallOutcome(
            handled=True,
            mode="semantic_model",
            api_name=api_name,
            return_value=dst & mask,
            args=args,
            summary=f"strncpy(0x{dst:X}, 0x{src:X}, {count})",
            mem_writes=list(env.mem_writes),
        )

    if fn == "lstrcpyna":
        args = env.read_args(3)
        dst, src, max_len = args[0], args[1], _to_i32(args[2])
        if dst >= 0x1000 and max_len > 0:
            cap = min(max_len - 1, MAX_API_BUFFER_BYTES - 1)
            s = env.read_c_string(src, max_bytes=cap) if (src >= 0x1000 and cap > 0) else b""
            env.write_bytes(dst, s + b"\x00")
            ret = dst & mask
        else:
            ret = 0 if dst < 0x1000 or max_len <= 0 else (dst & mask)
        return ApiCallOutcome(
            handled=True,
            mode="semantic_model",
            api_name=api_name,
            return_value=ret,
            args=args,
            summary=f"lstrcpynA(0x{dst:X}, 0x{src:X}, {max_len})",
            mem_writes=list(env.mem_writes),
        )

    if fn in ("strcat", "lstrcata"):
        args = env.read_args(2)
        dst, src = args[0], args[1]
        if dst >= 0x1000:
            d_existing = env.read_c_string(dst, max_bytes=MAX_API_BUFFER_BYTES - 1)
            rem = max(0, (MAX_API_BUFFER_BYTES - 1) - len(d_existing))
            s = env.read_c_string(src, max_bytes=rem) if (src >= 0x1000 and rem > 0) else b""
            env.write_bytes(dst + len(d_existing), s + b"\x00")
            ret = dst & mask
        else:
            ret = 0
        return ApiCallOutcome(
            handled=True,
            mode="semantic_model",
            api_name=api_name,
            return_value=ret,
            args=args,
            summary=f"{fn}(0x{dst:X}, 0x{src:X})",
            mem_writes=list(env.mem_writes),
        )

    if fn in ("wcscpy", "lstrcpyw"):
        args = env.read_args(2)
        dst, src = args[0], args[1]
        if dst >= 0x1000:
            w = env.read_w_string(src, max_chars=(MAX_API_BUFFER_BYTES // 2) - 1) if src >= 0x1000 else []
            payload = b"".join(struct.pack("<H", u) for u in w) + b"\x00\x00"
            env.write_bytes(dst, payload)
            ret = dst & mask
        else:
            ret = 0
        return ApiCallOutcome(
            handled=True,
            mode="semantic_model",
            api_name=api_name,
            return_value=ret,
            args=args,
            summary=f"{fn}(0x{dst:X}, 0x{src:X})",
            mem_writes=list(env.mem_writes),
        )

    if fn == "wcsncpy":
        args = env.read_args(3)
        dst, src, count = args[0], args[1], min(args[2], MAX_API_BUFFER_BYTES // 2)
        if dst >= 0x1000 and count > 0:
            w = env.read_w_string(src, max_chars=count) if src >= 0x1000 else []
            units = w[:count] + [0] * max(0, count - len(w))
            env.write_bytes(dst, b"".join(struct.pack("<H", u) for u in units))
        return ApiCallOutcome(
            handled=True,
            mode="semantic_model",
            api_name=api_name,
            return_value=dst & mask,
            args=args,
            summary=f"wcsncpy(0x{dst:X}, 0x{src:X}, {count})",
            mem_writes=list(env.mem_writes),
        )

    if fn == "lstrcpynw":
        args = env.read_args(3)
        dst, src, max_cch = args[0], args[1], _to_i32(args[2])
        if dst >= 0x1000 and max_cch > 0:
            cap = min(max_cch - 1, (MAX_API_BUFFER_BYTES // 2) - 1)
            w = env.read_w_string(src, max_chars=cap) if (src >= 0x1000 and cap > 0) else []
            env.write_bytes(dst, b"".join(struct.pack("<H", u) for u in w) + b"\x00\x00")
            ret = dst & mask
        else:
            ret = 0
        return ApiCallOutcome(
            handled=True,
            mode="semantic_model",
            api_name=api_name,
            return_value=ret,
            args=args,
            summary=f"lstrcpynW(0x{dst:X}, 0x{src:X}, {max_cch})",
            mem_writes=list(env.mem_writes),
        )

    if fn in ("wcscat", "lstrcatw"):
        args = env.read_args(2)
        dst, src = args[0], args[1]
        if dst >= 0x1000:
            d_w = env.read_w_string(dst, max_chars=(MAX_API_BUFFER_BYTES // 2) - 1)
            rem = max(0, ((MAX_API_BUFFER_BYTES // 2) - 1) - len(d_w))
            s_w = env.read_w_string(src, max_chars=rem) if (src >= 0x1000 and rem > 0) else []
            payload = b"".join(struct.pack("<H", u) for u in s_w) + b"\x00\x00"
            env.write_bytes(dst + 2 * len(d_w), payload)
            ret = dst & mask
        else:
            ret = 0
        return ApiCallOutcome(
            handled=True,
            mode="semantic_model",
            api_name=api_name,
            return_value=ret,
            args=args,
            summary=f"{fn}(0x{dst:X}, 0x{src:X})",
            mem_writes=list(env.mem_writes),
        )

    if fn in ("strchr", "strrchr"):
        args = env.read_args(2)
        s_va, ch = args[0], args[1] & 0xFF
        ret = 0
        if s_va >= 0x1000:
            b = env.read_c_string(s_va)
            if ch == 0:
                ret = (s_va + len(b)) & mask
            else:
                pos = b.rfind(ch) if fn == "strrchr" else b.find(ch)
                if pos >= 0:
                    ret = (s_va + pos) & mask
        return ApiCallOutcome(
            handled=True,
            mode="semantic_model",
            api_name=api_name,
            return_value=ret,
            args=args,
            summary=f"{fn}(0x{s_va:X}, 0x{ch:02X}) -> 0x{ret:X}",
        )

    if fn in ("wcschr", "wcsrchr"):
        args = env.read_args(2)
        s_va, wc = args[0], args[1] & 0xFFFF
        ret = 0
        if s_va >= 0x1000:
            w = env.read_w_string(s_va)
            if wc == 0:
                ret = (s_va + 2 * len(w)) & mask
            else:
                indices = [i for i, u in enumerate(w) if u == wc]
                if indices:
                    pos = indices[-1] if fn == "wcsrchr" else indices[0]
                    ret = (s_va + 2 * pos) & mask
        return ApiCallOutcome(
            handled=True,
            mode="semantic_model",
            api_name=api_name,
            return_value=ret,
            args=args,
            summary=f"{fn}(0x{s_va:X}, 0x{wc:04X}) -> 0x{ret:X}",
        )

    if fn == "strstr":
        args = env.read_args(2)
        h_va, n_va = args[0], args[1]
        ret = 0
        if h_va >= 0x1000 and n_va >= 0x1000:
            h = env.read_c_string(h_va)
            needle = env.read_c_string(n_va)
            if not needle:
                ret = h_va & mask
            else:
                pos = h.find(needle)
                if pos >= 0:
                    ret = (h_va + pos) & mask
        return ApiCallOutcome(
            handled=True,
            mode="semantic_model",
            api_name=api_name,
            return_value=ret,
            args=args,
            summary=f"strstr(0x{h_va:X}, 0x{n_va:X}) -> 0x{ret:X}",
        )

    if fn == "wcsstr":
        args = env.read_args(2)
        h_va, n_va = args[0], args[1]
        ret = 0
        if h_va >= 0x1000 and n_va >= 0x1000:
            h = env.read_w_string(h_va)
            needle = env.read_w_string(n_va)
            if not needle:
                ret = h_va & mask
            elif len(needle) <= len(h):
                nlen = len(needle)
                for i in range(len(h) - nlen + 1):
                    if h[i : i + nlen] == needle:
                        ret = (h_va + 2 * i) & mask
                        break
        return ApiCallOutcome(
            handled=True,
            mode="semantic_model",
            api_name=api_name,
            return_value=ret,
            args=args,
            summary=f"wcsstr(0x{h_va:X}, 0x{n_va:X}) -> 0x{ret:X}",
        )

    # 6. Encoding & Numeric Conversion Models
    if fn == "multibytetowidechar":
        # int MultiByteToWideChar(UINT CodePage, DWORD dwFlags, LPCCH lpMultiByteStr,
        #                         int cbMultiByte, LPWSTR lpWideCharStr, int cchWideChar)
        args = env.read_args(6)
        cp, _flags, mb_ptr, cb_mb_raw, wc_ptr, cch_wc_raw = args
        cb_mb = _to_i32(cb_mb_raw)
        cch_wc = _to_i32(cch_wc_raw)

        if mb_ptr < 0x1000 or cb_mb == 0 or cch_wc < 0:
            env.set_last_error(ERROR_INVALID_PARAMETER)
            return ApiCallOutcome(
                handled=True,
                mode="semantic_model",
                api_name=api_name,
                return_value=0,
                args=args,
                summary="MultiByteToWideChar -> 0 (ERROR_INVALID_PARAMETER)",
                mem_writes=list(env.mem_writes),
                last_error=ERROR_INVALID_PARAMETER,
            )

        if cb_mb < 0:
            raw_mb = env.read_c_string(mb_ptr)
            decoded = _decode_mb(raw_mb, cp) + "\x00"
        else:
            raw_mb = env.read_bytes(mb_ptr, min(cb_mb, MAX_API_BUFFER_BYTES))
            decoded = _decode_mb(raw_mb, cp)

        w_bytes = decoded.encode("utf-16-le")
        req_cch = len(w_bytes) // 2

        if cch_wc == 0:
            # Size-query mode!
            return ApiCallOutcome(
                handled=True,
                mode="semantic_model",
                api_name=api_name,
                return_value=req_cch,
                args=args,
                summary=f"MultiByteToWideChar(cp={cp}, query_size) -> {req_cch}",
            )

        if wc_ptr < 0x1000:
            env.set_last_error(ERROR_INVALID_PARAMETER)
            return ApiCallOutcome(
                handled=True,
                mode="semantic_model",
                api_name=api_name,
                return_value=0,
                args=args,
                summary="MultiByteToWideChar -> 0 (NULL dst)",
                mem_writes=list(env.mem_writes),
                last_error=ERROR_INVALID_PARAMETER,
            )

        if cch_wc < req_cch:
            env.write_bytes(wc_ptr, w_bytes[: cch_wc * 2])
            env.set_last_error(ERROR_INSUFFICIENT_BUFFER)
            return ApiCallOutcome(
                handled=True,
                mode="semantic_model",
                api_name=api_name,
                return_value=0,
                args=args,
                summary=f"MultiByteToWideChar -> 0 (ERROR_INSUFFICIENT_BUFFER, need={req_cch})",
                mem_writes=list(env.mem_writes),
                last_error=ERROR_INSUFFICIENT_BUFFER,
            )

        env.write_bytes(wc_ptr, w_bytes)
        return ApiCallOutcome(
            handled=True,
            mode="semantic_model",
            api_name=api_name,
            return_value=req_cch,
            args=args,
            summary=f"MultiByteToWideChar(cp={cp}, 0x{mb_ptr:X} -> 0x{wc_ptr:X}) -> {req_cch}",
            mem_writes=list(env.mem_writes),
        )

    if fn == "widechartomultibyte":
        # int WideCharToMultiByte(UINT CodePage, DWORD dwFlags, LPCWCH lpWideCharStr, int cchWideChar,
        #                         LPSTR lpMultiByteStr, int cbMultiByte, LPCCH lpDefaultChar, LPBOOL lpUsedDefaultChar)
        args = env.read_args(8)
        cp, _flags, wc_ptr, cch_wc_raw, mb_ptr, cb_mb_raw, _def_ch, used_def_ptr = args
        cch_wc = _to_i32(cch_wc_raw)
        cb_mb = _to_i32(cb_mb_raw)

        if wc_ptr < 0x1000 or cch_wc == 0 or cb_mb < 0:
            env.set_last_error(ERROR_INVALID_PARAMETER)
            return ApiCallOutcome(
                handled=True,
                mode="semantic_model",
                api_name=api_name,
                return_value=0,
                args=args,
                summary="WideCharToMultiByte -> 0 (ERROR_INVALID_PARAMETER)",
                mem_writes=list(env.mem_writes),
                last_error=ERROR_INVALID_PARAMETER,
            )

        if used_def_ptr >= 0x1000:
            env.write_bytes(used_def_ptr, b"\x00\x00\x00\x00")

        if cch_wc < 0:
            w_units = env.read_w_string(wc_ptr)
            w_raw = b"".join(struct.pack("<H", u) for u in w_units)
            text = w_raw.decode("utf-16-le", errors="replace")
            mb_bytes = _encode_mb(text, cp) + b"\x00"
        else:
            w_raw = env.read_bytes(wc_ptr, min(cch_wc * 2, MAX_API_BUFFER_BYTES))
            text = w_raw.decode("utf-16-le", errors="replace")
            mb_bytes = _encode_mb(text, cp)

        req_cb = len(mb_bytes)
        if cb_mb == 0:
            # Size-query mode!
            return ApiCallOutcome(
                handled=True,
                mode="semantic_model",
                api_name=api_name,
                return_value=req_cb,
                args=args,
                summary=f"WideCharToMultiByte(cp={cp}, query_size) -> {req_cb}",
                mem_writes=list(env.mem_writes),
            )

        if mb_ptr < 0x1000:
            env.set_last_error(ERROR_INVALID_PARAMETER)
            return ApiCallOutcome(
                handled=True,
                mode="semantic_model",
                api_name=api_name,
                return_value=0,
                args=args,
                summary="WideCharToMultiByte -> 0 (NULL dst)",
                mem_writes=list(env.mem_writes),
                last_error=ERROR_INVALID_PARAMETER,
            )

        if cb_mb < req_cb:
            env.write_bytes(mb_ptr, mb_bytes[:cb_mb])
            env.set_last_error(ERROR_INSUFFICIENT_BUFFER)
            return ApiCallOutcome(
                handled=True,
                mode="semantic_model",
                api_name=api_name,
                return_value=0,
                args=args,
                summary=f"WideCharToMultiByte -> 0 (ERROR_INSUFFICIENT_BUFFER, need={req_cb})",
                mem_writes=list(env.mem_writes),
                last_error=ERROR_INSUFFICIENT_BUFFER,
            )

        env.write_bytes(mb_ptr, mb_bytes)
        return ApiCallOutcome(
            handled=True,
            mode="semantic_model",
            api_name=api_name,
            return_value=req_cb,
            args=args,
            summary=f"WideCharToMultiByte(cp={cp}, 0x{wc_ptr:X} -> 0x{mb_ptr:X}) -> {req_cb}",
            mem_writes=list(env.mem_writes),
        )

    if fn in ("atoi", "atol"):
        args = env.read_args(1)
        s = env.read_c_string(args[0], max_bytes=256).decode("latin-1", errors="ignore") if args[0] >= 0x1000 else ""
        val32, _ = _parse_c_integer(s, 10, signed=True, bits=32)
        ret = (val32 - 0x100000000) & mask if (val32 & 0x80000000) else val32
        return ApiCallOutcome(
            handled=True,
            mode="semantic_model",
            api_name=api_name,
            return_value=ret,
            args=args,
            summary=f"{fn}({s!r}) -> {_to_i32(val32)}",
        )

    if fn in ("wtoi", "wtol"):
        args = env.read_args(1)
        w = env.read_w_string(args[0], max_chars=256) if args[0] >= 0x1000 else []
        s = (b"".join(struct.pack("<H", u) for u in w)).decode("utf-16-le", errors="ignore")
        val32, _ = _parse_c_integer(s, 10, signed=True, bits=32)
        ret = (val32 - 0x100000000) & mask if (val32 & 0x80000000) else val32
        return ApiCallOutcome(
            handled=True,
            mode="semantic_model",
            api_name=api_name,
            return_value=ret,
            args=args,
            summary=f"_{fn}({s!r}) -> {_to_i32(val32)}",
        )

    if fn in ("strtol", "strtoul", "wcstol", "wcstoul"):
        is_wide = fn.startswith("wcs")
        is_signed = fn in ("strtol", "wcstol")
        args = env.read_args(3)
        nptr, endptr, base_raw = args[0], args[1], _to_i32(args[2])
        if nptr >= 0x1000:
            if is_wide:
                w = env.read_w_string(nptr, max_chars=512)
                s = (b"".join(struct.pack("<H", u) for u in w)).decode("utf-16-le", errors="ignore")
                stride = 2
            else:
                s = env.read_c_string(nptr, max_bytes=512).decode("latin-1", errors="ignore")
                stride = 1
            val32, end_idx = _parse_c_integer(s, base_raw, signed=is_signed, bits=32)
            if endptr >= 0x1000:
                end_va = (nptr + end_idx * stride) & mask
                ptr_b = struct.pack("<Q" if env.is_64 else "<I", end_va)
                env.write_bytes(endptr, ptr_b)
        else:
            val32 = 0
        ret = ((val32 - 0x100000000) & mask) if (is_signed and (val32 & 0x80000000)) else (val32 & 0xFFFFFFFF)
        return ApiCallOutcome(
            handled=True,
            mode="semantic_model",
            api_name=api_name,
            return_value=ret,
            args=args,
            summary=f"{fn}(0x{nptr:X}, 0x{endptr:X}, {base_raw}) -> 0x{val32:X}",
            mem_writes=list(env.mem_writes),
        )

    return None


# ---------------------------------------------------------------------------
# Deterministic Offline API Mock Replay (`ApiMockRegistry`)
# ---------------------------------------------------------------------------
def _encode_out_write_payload(spec: dict[str, Any]) -> bytes:
    if "bytes" in spec:
        raw_b = spec["bytes"]
        if isinstance(raw_b, (bytes, bytearray)):
            return bytes(raw_b)
        if isinstance(raw_b, list):
            return bytes(int(x) & 0xFF for x in raw_b)
    for hk in ("bytes_hex", "hex"):
        if hk in spec and spec[hk] is not None:
            cleaned = str(spec[hk]).strip().replace(" ", "").replace("0x", "")
            return bytes.fromhex(cleaned) if cleaned else b""
    for sk in ("utf8", "ascii", "str"):
        if sk in spec and spec[sk] is not None:
            enc = "ascii" if sk == "ascii" else "utf-8"
            b = str(spec[sk]).encode(enc, errors="replace")
            if spec.get("null_terminate", True):
                b += b"\x00"
            return b
    for wk in ("utf16le", "wide", "wstr"):
        if wk in spec and spec[wk] is not None:
            b = str(spec[wk]).encode("utf-16-le", errors="replace")
            if spec.get("null_terminate", True):
                b += b"\x00\x00"
            return b
    if "u8" in spec and spec["u8"] is not None:
        return struct.pack("<B", _parse_int_any(spec["u8"]) & 0xFF)
    if "u16" in spec and spec["u16"] is not None:
        return struct.pack("<H", _parse_int_any(spec["u16"]) & 0xFFFF)
    if "u32" in spec and spec["u32"] is not None:
        return struct.pack("<I", _parse_int_any(spec["u32"]) & 0xFFFFFFFF)
    if "u64" in spec and spec["u64"] is not None:
        return struct.pack("<Q", _parse_int_any(spec["u64"]) & 0xFFFFFFFFFFFFFFFF)
    return b""


@dataclass(frozen=True)
class _MockQueueDef:
    queue: tuple[dict[str, Any], ...] = ()
    default_spec: dict[str, Any] | None = None
    on_exhaust: str = "repeat_last"  # "repeat_last" | "default" | "fallthrough"
    api_alias: str | None = None
    stdcall_pop_bytes: int | None = None


class ApiMockRegistry:
    """Per-API FIFO queue & fallback registry for deterministic offline API mock replay."""

    def __init__(
        self,
        entries: dict[str, _MockQueueDef] | None = None,
        va_entries: dict[int, _MockQueueDef] | None = None,
    ) -> None:
        self._entries: dict[str, _MockQueueDef] = dict(entries or {})
        self._va_entries: dict[int, _MockQueueDef] = dict(va_entries or {})
        self._cursors: dict[str, int] = {}
        self._va_cursors: dict[int, int] = {}

    @property
    def is_empty(self) -> bool:
        return not self._entries and not self._va_entries

    def clone(self) -> ApiMockRegistry:
        """Return an independent per-path cursor session sharing immutable mock definitions."""
        return ApiMockRegistry(self._entries, self._va_entries)

    @classmethod
    def from_any(cls, source: Any) -> ApiMockRegistry:
        """Construct an ``ApiMockRegistry`` from a dict, list of call specs, JSON path/string, or None."""
        if source is None:
            return cls()
        if isinstance(source, cls):
            return source.clone()

        data: Any = source
        if isinstance(source, Path):
            data = json.loads(source.read_text(encoding="utf-8"))
        elif isinstance(source, str):
            s = source.strip()
            if not s:
                return cls()
            if s.startswith(("{", "[")):
                data = json.loads(s)
            else:
                p = Path(s)
                data = json.loads(p.read_text(encoding="utf-8"))

        if isinstance(data, dict):
            if "api_mocks" in data and isinstance(data["api_mocks"], (dict, list)) and len(data) <= 3:
                data = data["api_mocks"]
            elif "mocks" in data and isinstance(data["mocks"], (dict, list)) and len(data) <= 3:
                data = data["mocks"]
            elif "calls" in data and isinstance(data["calls"], list) and len(data) <= 3:
                data = data["calls"]

        entries: dict[str, _MockQueueDef] = {}
        va_entries: dict[int, _MockQueueDef] = {}

        def _norm_spec(item: Any) -> dict[str, Any]:
            if isinstance(item, dict):
                return dict(item)
            return {"return_value": _parse_int_any(item, 1)}

        def _register_key(raw_key: str, qdef: _MockQueueDef) -> None:
            k_str = str(raw_key).strip()
            if not k_str:
                return
            k_low = k_str.lower()
            if k_low.startswith("ext_0x") or k_low.startswith("0x"):
                hex_part = k_low[4:] if k_low.startswith("ext_") else k_low
                try:
                    va_entries[int(hex_part, 16)] = qdef
                    return
                except ValueError:
                    pass
            dll_p, fn_p = normalize_qualified_api_name(k_str)
            if not fn_p:
                return
            if dll_p:
                entries[f"{dll_p}!{fn_p}"] = qdef
                if fn_p not in entries:
                    entries[fn_p] = qdef
            else:
                entries[fn_p] = qdef

        if isinstance(data, list):
            grouped: dict[str, list[dict[str, Any]]] = {}
            for item in data:
                if not isinstance(item, dict):
                    continue
                k = str(item.get("api") or item.get("api_symbol") or item.get("target_va") or item.get("ip") or "").strip()
                if not k:
                    continue
                grouped.setdefault(k, []).append(dict(item))
            for k, specs in grouped.items():
                alias = next((str(s["api"]) for s in specs if s.get("api")), None)
                pop_b = next((int(s["stdcall_pop_bytes"]) for s in specs if s.get("stdcall_pop_bytes") is not None), None)
                _register_key(
                    k,
                    _MockQueueDef(
                        queue=tuple(specs),
                        default_spec=None,
                        on_exhaust="repeat_last",
                        api_alias=alias,
                        stdcall_pop_bytes=pop_b,
                    ),
                )
            return cls(entries, va_entries)

        if isinstance(data, dict):
            for raw_k, raw_v in data.items():
                if isinstance(raw_v, list):
                    specs = [_norm_spec(x) for x in raw_v]
                    alias = next((str(s["api"]) for s in specs if s.get("api")), None)
                    pop_b = next((int(s["stdcall_pop_bytes"]) for s in specs if s.get("stdcall_pop_bytes") is not None), None)
                    qdef = _MockQueueDef(
                        queue=tuple(specs),
                        default_spec=None,
                        on_exhaust="repeat_last",
                        api_alias=alias,
                        stdcall_pop_bytes=pop_b,
                    )
                elif isinstance(raw_v, dict) and ("queue" in raw_v or "calls" in raw_v or "default" in raw_v):
                    q_items = [_norm_spec(x) for x in (raw_v.get("queue") or raw_v.get("calls") or [])]
                    def_sp = _norm_spec(raw_v["default"]) if "default" in raw_v and raw_v["default"] is not None else None
                    ex_pol = str(raw_v.get("on_exhaust") or ("default" if def_sp is not None else "repeat_last"))
                    alias = str(raw_v["api"]) if raw_v.get("api") else None
                    pop_b = int(raw_v["stdcall_pop_bytes"]) if raw_v.get("stdcall_pop_bytes") is not None else None
                    qdef = _MockQueueDef(
                        queue=tuple(q_items),
                        default_spec=def_sp,
                        on_exhaust=ex_pol,
                        api_alias=alias,
                        stdcall_pop_bytes=pop_b,
                    )
                else:
                    sp = _norm_spec(raw_v)
                    alias = str(sp["api"]) if sp.get("api") else None
                    pop_b = int(sp["stdcall_pop_bytes"]) if sp.get("stdcall_pop_bytes") is not None else None
                    qdef = _MockQueueDef(
                        queue=(),
                        default_spec=sp,
                        on_exhaust="default",
                        api_alias=alias,
                        stdcall_pop_bytes=pop_b,
                    )
                _register_key(str(raw_k), qdef)

        return cls(entries, va_entries)

    def _lookup_qdef(self, api_name: str, target_va: int) -> tuple[str | int | None, _MockQueueDef | None]:
        if target_va in self._va_entries:
            return target_va, self._va_entries[target_va]
        dll_p, fn_p = normalize_qualified_api_name(api_name)
        if dll_p and f"{dll_p}!{fn_p}" in self._entries:
            return f"{dll_p}!{fn_p}", self._entries[f"{dll_p}!{fn_p}"]
        if fn_p and fn_p in self._entries:
            return fn_p, self._entries[fn_p]
        return None, None

    def resolve_symbol_override(self, target_va: int, current_label: str) -> str:
        _, qdef = self._lookup_qdef(current_label, target_va)
        if qdef is not None and qdef.api_alias:
            return qdef.api_alias
        return current_label

    def get_stdcall_pop_override(self, api_name: str, target_va: int, *, is_64: bool = False) -> int | None:
        if is_64:
            return 0
        _, qdef = self._lookup_qdef(api_name, target_va)
        return qdef.stdcall_pop_bytes if qdef is not None else None

    def try_apply(self, api_name: str, target_va: int, env: ApiExecutionEnv) -> ApiCallOutcome | None:
        """Match ``(api_name, target_va)`` against FIFO queues / default specs and apply side effects."""
        key, qdef = self._lookup_qdef(api_name, target_va)
        if key is None or qdef is None:
            return None

        if isinstance(key, int):
            idx = self._va_cursors.get(key, 0)
            self._va_cursors[key] = idx + 1
        else:
            idx = self._cursors.get(key, 0)
            self._cursors[key] = idx + 1

        spec: dict[str, Any] | None = None
        if idx < len(qdef.queue):
            spec = qdef.queue[idx]
        elif qdef.default_spec is not None:
            spec = qdef.default_spec
        elif qdef.on_exhaust == "repeat_last" and qdef.queue:
            spec = qdef.queue[-1]
        else:
            return None

        eff_api = str(spec.get("api") or qdef.api_alias or api_name)
        arity = int(spec["arity"]) if spec.get("arity") is not None else get_api_arity(eff_api, default=4)

        out_list: list[dict[str, Any]] = []
        for ok in ("out_writes", "out_Writes", "out_params", "out_buffers"):
            if isinstance(spec.get(ok), list):
                out_list.extend(x for x in spec[ok] if isinstance(x, dict))

        max_arg_needed = arity
        for ow in out_list:
            ai = ow.get("arg_index", ow.get("arg"))
            if ai is not None:
                max_arg_needed = max(max_arg_needed, int(ai) + 1)

        args = env.read_args(max_arg_needed)

        for ow in out_list:
            payload = _encode_out_write_payload(ow)
            if not payload:
                continue
            ai = ow.get("arg_index", ow.get("arg"))
            off = _parse_int_any(ow.get("offset", 0), 0)
            if ai is not None:
                a_idx = int(ai)
                base_ptr = args[a_idx] if 0 <= a_idx < len(args) else env.read_arg(a_idx)
                if base_ptr < 0x1000:
                    continue
                if ow.get("deref"):
                    raw_p = env.read_bytes(base_ptr, env.word_size)
                    if len(raw_p) != env.word_size:
                        continue
                    base_ptr = struct.unpack("<Q" if env.is_64 else "<I", raw_p)[0]
                dst_va = (base_ptr + off) & env.full_mask
            elif ow.get("va") is not None or ow.get("address") is not None:
                dst_va = (_parse_int_any(ow.get("va", ow.get("address")), 0) + off) & env.full_mask
            else:
                continue
            env.write_bytes(dst_va, payload)

        last_err: int | None = None
        for lek in ("last_error", "set_last_error"):
            if lek in spec and spec[lek] is not None:
                last_err = _parse_int_any(spec[lek], 0) & 0xFFFFFFFF
                env.set_last_error(last_err)
                break

        raw_ret: Any = 1
        for rk in ("return_value", "ret_val", "retval", "return"):
            if rk in spec and spec[rk] is not None:
                raw_ret = spec[rk]
                break
        ret_val = _parse_int_any(raw_ret, 1) & env.full_mask
        pop_override = int(spec["stdcall_pop_bytes"]) if spec.get("stdcall_pop_bytes") is not None else qdef.stdcall_pop_bytes

        return ApiCallOutcome(
            handled=True,
            mode="mock",
            api_name=eff_api,
            return_value=ret_val,
            args=args[:arity],
            stdcall_pop_bytes=pop_override,
            summary=f"mock[{idx}] {eff_api} -> 0x{ret_val:X} (writes={len(env.mem_writes)})",
            mem_writes=list(env.mem_writes),
            last_error=last_err,
        )


# ---------------------------------------------------------------------------
# Offline TTD External Call -> `api_mocks` Extractor
# ---------------------------------------------------------------------------
def _extract_event_args(ev_regs: dict[str, int], stack_args: list[int], is_64: bool) -> list[int]:
    if is_64:
        r_args = [
            int(ev_regs.get("rcx", ev_regs.get("ecx", 0))),
            int(ev_regs.get("rdx", ev_regs.get("edx", 0))),
            int(ev_regs.get("r8", 0)),
            int(ev_regs.get("r9", 0)),
        ]
        # Note: in `TraceEvent`, `stack_args` may hold `[rsp+0x28..]` or `[rsp+8..]`; include trailing args
        extra = [int(x) for x in stack_args[4:]] if len(stack_args) > 4 else [int(x) for x in stack_args]
        return r_args + extra
    return [int(x) for x in stack_args]


def _is_probable_store_only_insn(raw_bytes: bytes) -> bool:
    """Quick conservative check for common direct memory-store opcodes (`mov [mem], reg/imm`) so we
    only infer TTD out-buffer contents from post-return memory *reads*."""
    if not raw_bytes:
        return False
    b0 = raw_bytes[0]
    if b0 in (0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4A, 0x4B, 0x4C, 0x4D, 0x4E, 0x4F) and len(raw_bytes) > 1:
        b0 = raw_bytes[1]
    # 0x88/0x89: MOV r/m, r; 0xC6/0xC7: MOV r/m, imm
    return b0 in (0x88, 0x89, 0xC6, 0xC7)


def extract_api_mocks_from_ttd(
    events_or_report: Any,
    *,
    is_64: bool | None = None,
) -> dict[str, list[dict[str, Any]]]:
    """Convert recorded TTD ``TraceEvent`` streams or TTD lifter reports into an ``api_mocks`` dict
    directly consumable by ``emulate.emulate_vm_function(..., api_mocks=...)``."""
    if events_or_report is None:
        return {}

    data = events_or_report
    if isinstance(data, Path):
        data = json.loads(data.read_text(encoding="utf-8"))
    elif isinstance(data, str):
        s = data.strip()
        if not s:
            return {}
        data = json.loads(s) if s.startswith(("{", "[")) else json.loads(Path(s).read_text(encoding="utf-8"))

    mocks: dict[str, list[dict[str, Any]]] = {}

    # Case 1: Report dict with `events` or `external_calls`
    if isinstance(data, dict):
        if is_64 is None:
            arch_s = str(data.get("arch") or "").lower()
            if "64" in arch_s:
                is_64 = True
            elif "86" in arch_s or "32" in arch_s:
                is_64 = False
        if isinstance(data.get("events"), list) and data["events"]:
            return extract_api_mocks_from_ttd(data["events"], is_64=is_64)
        ext_list = data.get("external_calls")
        if isinstance(ext_list, list):
            for ec in ext_list:
                if not isinstance(ec, dict):
                    continue
                api_sym = str(ec.get("api") or ec.get("api_symbol") or ec.get("ip") or ec.get("target_va") or "").strip()
                if not api_sym:
                    continue
                ret_v = _parse_int_any(ec.get("return_value", ec.get("ret_val", 0)), 0)
                entry: dict[str, Any] = {"return_value": f"0x{ret_v:X}"}

                raw_args = [_parse_int_any(a, 0) for a in (ec.get("args") or ec.get("stack_args_hex") or ec.get("stack_args") or [])]
                out_w: list[dict[str, Any]] = []
                for ok in ("out_writes", "out_Writes", "out_params", "out_buffers"):
                    if isinstance(ec.get(ok), list):
                        out_w.extend(dict(x) for x in ec[ok] if isinstance(x, dict))
                if not out_w and isinstance(ec.get("mem_writes"), list):
                    for mw in ec["mem_writes"]:
                        if not isinstance(mw, dict) or "bytes_hex" not in mw:
                            continue
                        w_va = _parse_int_any(mw.get("va"), 0)
                        matched_arg = None
                        for ai, av in enumerate(raw_args):
                            if av >= 0x10000 and 0 <= (w_va - av) < 256:
                                matched_arg = (ai, w_va - av)
                                break
                        if matched_arg is not None:
                            out_w.append({"arg_index": matched_arg[0], "offset": matched_arg[1], "bytes_hex": str(mw["bytes_hex"])})
                        elif w_va >= 0x10000:
                            out_w.append({"va": f"0x{w_va:X}", "bytes_hex": str(mw["bytes_hex"])})
                if out_w:
                    entry["out_writes"] = out_w
                if ec.get("last_error") is not None:
                    entry["last_error"] = _parse_int_any(ec["last_error"], 0) & 0xFFFFFFFF
                mocks.setdefault(api_sym, []).append(entry)
        return mocks

    # Case 2: Sequence / iterable of `TraceEvent` objects or event dicts
    if not isinstance(data, Iterable):
        return {}
    ev_list = list(data)
    if not ev_list:
        return {}

    def _ev_field(obj: Any, name: str, default: Any = None) -> Any:
        if isinstance(obj, dict):
            return obj.get(name, default)
        return getattr(obj, name, default)

    if is_64 is None:
        for ev0 in ev_list[:16]:
            r0 = _ev_field(ev0, "regs") or {}
            if any(k.lower() in ("rax", "rcx", "rdx", "rsp", "rip", "r8", "r9") for k in r0):
                is_64 = True
                break
        if is_64 is None:
            is_64 = False

    for idx, ev in enumerate(ev_list):
        kind = str(_ev_field(ev, "kind", "")).lower()
        api_sym = str(_ev_field(ev, "api_symbol") or _ev_field(ev, "api") or "").strip()
        if kind != "ext_call" and not api_sym:
            continue
        ip_v = _parse_int_any(_ev_field(ev, "ip", 0), 0)
        if not api_sym:
            api_sym = f"ext_0x{ip_v:X}"
        regs_before = {str(k).lower(): _parse_int_any(v, 0) for k, v in (_ev_field(ev, "regs") or {}).items()}
        regs_after = {str(k).lower(): _parse_int_any(v, 0) for k, v in (_ev_field(ev, "regs_after") or {}).items()}
        stk_args = [_parse_int_any(x, 0) for x in (_ev_field(ev, "stack_args") or [])]

        ret_raw = _ev_field(ev, "ret_val", _ev_field(ev, "return_value", None))
        if ret_raw is not None:
            ret_v = _parse_int_any(ret_raw, 0)
        else:
            ret_v = regs_after.get("rax" if is_64 else "eax", 0)

        entry = {"return_value": f"0x{ret_v:X}"}
        call_args = _extract_event_args(regs_before, stk_args, bool(is_64))

        out_w = []
        for ok in ("out_writes", "out_Writes", "out_params", "out_buffers"):
            ov = _ev_field(ev, ok, None)
            if isinstance(ov, list):
                out_w.extend(dict(x) for x in ov if isinstance(x, dict))

        # Infer post-return out-buffer reads on pointer arguments if not explicitly attached
        if not out_w and call_args:
            ptr_cands = [(ai, av) for ai, av in enumerate(call_args[:6]) if av >= 0x10000]
            if ptr_cands:
                clobbered_eas: set[int] = set()
                seen_arg_offs: set[tuple[int, int]] = set()
                for nxt in ev_list[idx + 1 : idx + 20]:
                    n_kind = str(_ev_field(nxt, "kind", "")).lower()
                    if n_kind == "ext_call":
                        break
                    m_ea = _ev_field(nxt, "mem_ea", None)
                    m_val = _ev_field(nxt, "mem_val", None)
                    if m_ea is None or m_val is None:
                        continue
                    ea_i = _parse_int_any(m_ea, 0)
                    val_i = _parse_int_any(m_val, 0)
                    raw_b = _ev_field(nxt, "raw_bytes", b"") or b""
                    if isinstance(raw_b, str):
                        raw_b = bytes.fromhex(raw_b)
                    if _is_probable_store_only_insn(raw_b):
                        clobbered_eas.add(ea_i)
                        continue
                    if ea_i in clobbered_eas:
                        continue
                    for ai, av in ptr_cands:
                        off = ea_i - av
                        if 0 <= off < 64 and (ai, off) not in seen_arg_offs:
                            seen_arg_offs.add((ai, off))
                            if val_i > 0xFFFFFFFF:
                                out_w.append({"arg_index": ai, "offset": off, "u64": f"0x{val_i:X}"})
                            else:
                                out_w.append({"arg_index": ai, "offset": off, "u32": f"0x{val_i:X}"})
                            break

        if out_w:
            entry["out_writes"] = out_w
        le = _ev_field(ev, "last_error", None)
        if le is not None:
            entry["last_error"] = _parse_int_any(le, 0) & 0xFFFFFFFF
        mocks.setdefault(api_sym, []).append(entry)

    return mocks


# ---------------------------------------------------------------------------
# PE Import Table (`IMAGE_DIRECTORY_ENTRY_IMPORT`) Scanner for Unrelocated PEs
# ---------------------------------------------------------------------------
def scan_pe_iat_symbols(
    image: core.ImagePort,
    sample: core.SampleIdentity,
    eff_base: int,
) -> tuple[dict[int, str], dict[int, int]]:
    """Scan PE DataDirectory[1] (`IMAGE_DIRECTORY_ENTRY_IMPORT`) from ``image``.

    Returns ``(va_to_symbol, unrelocated_iat_patches)`` where:
      - ``va_to_symbol`` maps external target VAs (both already-resolved dump VAs and
        synthetic ``SYNTH_IAT_STUBS_BASE_VA + k*16`` stubs) to ``'dll!func'``.
      - ``unrelocated_iat_patches`` maps ``eff_base + iat_slot_rva -> stub_va`` for disk PEs
        whose IAT slots still hold unrelocated Import Lookup Table RVAs.
    """
    va_to_sym: dict[int, str] = {}
    iat_patches: dict[int, int] = {}

    dos = image.read(0, 0x40)
    if not dos or len(dos) < 0x40 or dos[:2] != b"MZ":
        return va_to_sym, iat_patches
    e_lfanew = struct.unpack_from("<I", dos, 0x3C)[0]
    if e_lfanew < 0x40 or e_lfanew + 0x90 > max(sample.size_of_image, 0x4000):
        return va_to_sym, iat_patches

    nt = image.read(e_lfanew, 0x110)
    if not nt or len(nt) < 0x80 or nt[:4] != b"PE\x00\x00":
        return va_to_sym, iat_patches

    opt_magic = struct.unpack_from("<H", nt, 24)[0]
    if opt_magic == 0x20B:
        is_64 = True
        num_rvas = struct.unpack_from("<I", nt, 24 + 108)[0] if len(nt) >= 24 + 112 else 0
        dd_off = 24 + 112
    elif opt_magic == 0x10B:
        is_64 = False
        num_rvas = struct.unpack_from("<I", nt, 24 + 92)[0] if len(nt) >= 24 + 96 else 0
        dd_off = 24 + 96
    else:
        return va_to_sym, iat_patches

    if num_rvas < 2 or len(nt) < dd_off + 16:
        return va_to_sym, iat_patches
    imp_rva, imp_size = struct.unpack_from("<II", nt, dd_off + 8)
    if imp_rva == 0 or imp_size < 20 or imp_rva >= sample.size_of_image:
        return va_to_sym, iat_patches

    word_sz = 8 if is_64 else 4
    ord_flag = (1 << 63) if is_64 else (1 << 31)
    unpack_w = "<Q" if is_64 else "<I"
    stub_seq = 0

    def _read_rva_cstr(rva_s: int, max_len: int = 128) -> str:
        if rva_s <= 0 or rva_s >= sample.size_of_image:
            return ""
        raw_s = image.read(rva_s, max_len)
        if not raw_s:
            return ""
        nul = raw_s.find(0)
        if nul >= 0:
            raw_s = raw_s[:nul]
        return raw_s.decode("latin-1", errors="ignore").strip()

    for desc_i in range(256):
        d_raw = image.read(imp_rva + desc_i * 20, 20)
        if not d_raw or len(d_raw) < 20:
            break
        oft, _tds, _fwd, name_rva, ft = struct.unpack("<IIIII", d_raw)
        if oft == 0 and name_rva == 0 and ft == 0:
            break
        if ft == 0 or ft >= sample.size_of_image:
            continue
        dll_name = _read_rva_cstr(name_rva) or "unknown.dll"
        ilt_base = oft if (0 < oft < sample.size_of_image) else ft

        for slot_i in range(2048):
            ilt_rva = ilt_base + slot_i * word_sz
            iat_rva = ft + slot_i * word_sz
            if iat_rva + word_sz > sample.size_of_image:
                break
            ilt_b = image.read(ilt_rva, word_sz)
            iat_b = image.read(iat_rva, word_sz)
            if not ilt_b or len(ilt_b) < word_sz or not iat_b or len(iat_b) < word_sz:
                break
            ilt_v = struct.unpack(unpack_w, ilt_b)[0]
            iat_v = struct.unpack(unpack_w, iat_b)[0]
            if ilt_v == 0:
                break

            fn_name = ""
            if ilt_v & ord_flag:
                fn_name = f"ord_{ilt_v & 0xFFFF}"
            else:
                hint_name_rva = ilt_v & 0x7FFFFFFF
                if 0 < hint_name_rva + 2 < sample.size_of_image:
                    fn_name = _read_rva_cstr(hint_name_rva + 2)
            if not fn_name:
                continue

            full_sym = f"{dll_name}!{fn_name}"
            in_self_image = (0 <= iat_v < sample.size_of_image) or (eff_base <= iat_v < eff_base + sample.size_of_image)
            if iat_v >= 0x10000 and not in_self_image:
                va_to_sym.setdefault(iat_v, full_sym)
            else:
                # Place each synthetic IAT stub on its own 4 KiB page so lazy `UC_MEM_FETCH_UNMAPPED`
                # traps every distinct imported API cleanly on first invocation!
                stub_va = SYNTH_IAT_STUBS_BASE_VA + stub_seq * 0x1000
                stub_seq += 1
                va_to_sym[stub_va] = full_sym
                iat_patches[eff_base + iat_rva] = stub_va

    return va_to_sym, iat_patches
