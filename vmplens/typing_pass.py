"""Static Type, Struct & Array Inference + Binary String/Constant Enrichment (v1.18.0 — Track B).

Performs read-only dataflow type recovery over an SSA-optimized ``optimizer.VirFunction``:
  1. **Type Lattice (`CType` & `meet_type`)**: Primitives, signed/unsigned integers, pointers,
     arrays, reconstructed ``struct`` types, and Win32 domain typedefs (``HANDLE``, ``NTSTATUS``,
     ``HRESULT``, ``LSTATUS``, ``BOOL``, ``DWORD``, ``SIZE_T``, ``LPCSTR``, ``LPCWSTR``, etc.).
  2. **Win32 / NTDLL / CRT Prototype Database (`API_PROTOTYPE_DB`)**: 145+ normalized signatures
     propagating parameter/return types and collision-free semantic variable names.
  3. **Struct & VMT Layout Reconstruction**: Groups ``base + const_off`` memory accesses and
     optional ``vmt.analyze_vmt`` object layouts into byte-padded C ``struct`` + vtable definitions.
  4. **Strided Array & Signedness Refinement**: Recognizes ``base + idx * stride`` (``1, 2, 4, 8``)
     as ``arr[idx]`` and upgrades integers participating in ``<s / <=s / >s / >=s`` to ``int{W}_t``.
  5. **Read-Only Binary Enrichment**: Extracts printable ``.rdata``/``.data`` ASCII & UTF-16LE
     string literals and annotates ``NTSTATUS``, ``PAGE_*``, ``MEM_*``, ``GENERIC_*``, ``WM_*``,
     and Windows ``CTL_CODE`` IOCTL constants.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import re
from typing import Any

from . import api_models, core, optimizer

# ---------------------------------------------------------------------------
# 1. CType Data Model & Meet-Semilattice
# ---------------------------------------------------------------------------
_WIN32_TYPEDEF_META: dict[str, tuple[int, bool, int]] = {
    # alias: (bits_32_mode, is_signed, implied_ptr_depth)  (0 bits => ptr_bits)
    "HANDLE": (0, False, 1),
    "HMODULE": (0, False, 1),
    "HINSTANCE": (0, False, 1),
    "HWND": (0, False, 1),
    "HKEY": (0, False, 1),
    "HINTERNET": (0, False, 1),
    "BCRYPT_ALG_HANDLE": (0, False, 1),
    "BCRYPT_KEY_HANDLE": (0, False, 1),
    "BCRYPT_HASH_HANDLE": (0, False, 1),
    "HCRYPTPROV": (0, False, 0),
    "HCRYPTHASH": (0, False, 0),
    "HCRYPTKEY": (0, False, 0),
    "PVOID": (0, False, 1),
    "LPVOID": (0, False, 1),
    "LPCVOID": (0, False, 1),
    "LPCSTR": (0, False, 1),
    "LPSTR": (0, False, 1),
    "LPCWSTR": (0, False, 1),
    "LPWSTR": (0, False, 1),
    "SIZE_T": (0, False, 0),
    "ULONG_PTR": (0, False, 0),
    "LONG_PTR": (0, True, 0),
    "SOCKET": (0, False, 0),
    "WPARAM": (0, False, 0),
    "LPARAM": (0, True, 0),
    "LRESULT": (0, True, 0),
    "BOOL": (32, True, 0),
    "NTSTATUS": (32, True, 0),
    "HRESULT": (32, True, 0),
    "LSTATUS": (32, True, 0),
    "DWORD": (32, False, 0),
    "UINT": (32, False, 0),
    "ULONG": (32, False, 0),
    "LONG": (32, True, 0),
    "WORD": (16, False, 0),
    "USHORT": (16, False, 0),
    "BYTE": (8, False, 0),
    "UCHAR": (8, False, 0),
}

_PRIM_BITS_SIGNED: dict[str, tuple[int, bool]] = {
    "void": (0, False),
    "bool": (8, False),
    "char": (8, True),
    "wchar_t": (16, False),
    "int8_t": (8, True),
    "uint8_t": (8, False),
    "int16_t": (16, True),
    "uint16_t": (16, False),
    "int32_t": (32, True),
    "uint32_t": (32, False),
    "int64_t": (64, True),
    "uint64_t": (64, False),
}

_C_KEYWORDS: frozenset[str] = frozenset({
    "auto", "break", "case", "char", "const", "continue", "default", "do", "double",
    "else", "enum", "extern", "float", "for", "goto", "if", "inline", "int", "long",
    "register", "restrict", "return", "short", "signed", "sizeof", "static", "struct",
    "switch", "typedef", "union", "unsigned", "void", "volatile", "while", "bool",
    "true", "false",
})


@dataclass(frozen=True)
class CType:
    """Immutable representation of an inferred C99 / Win32 type."""

    base: str = "unknown"
    ptr_depth: int = 0
    is_const: bool = False
    is_signed: bool = False
    bits: int = 32
    is_struct: bool = False
    array_len: int | None = None
    typedef_alias: str | None = None

    @classmethod
    def unknown(cls, bits: int = 32) -> CType:
        return cls(base="unknown", bits=bits)

    @classmethod
    def void(cls) -> CType:
        return cls(base="void", bits=0)

    @classmethod
    def prim(cls, name: str, *, bits: int | None = None, is_signed: bool | None = None) -> CType:
        b_def, s_def = _PRIM_BITS_SIGNED.get(name, (bits or 32, bool(is_signed)))
        return cls(
            base=name,
            bits=bits if bits is not None else b_def,
            is_signed=is_signed if is_signed is not None else s_def,
        )

    @classmethod
    def int_width(cls, bits: int, *, signed: bool = False) -> CType:
        w = 8 if bits <= 8 else (16 if bits <= 16 else (32 if bits <= 32 else 64))
        nm = f"{'int' if signed else 'uint'}{w}_t"
        return cls(base=nm, bits=w, is_signed=signed)

    @classmethod
    def win32(cls, alias: str, *, ptr_bits: int = 32) -> CType:
        raw_b, is_s, imp_ptr = _WIN32_TYPEDEF_META.get(alias, (32, False, 0))
        eff_b = ptr_bits if raw_b == 0 else raw_b
        if alias == "LPCSTR":
            return cls(base="char", ptr_depth=1, is_const=True, is_signed=True, bits=ptr_bits, typedef_alias="LPCSTR")
        if alias == "LPSTR":
            return cls(base="char", ptr_depth=1, is_const=False, is_signed=True, bits=ptr_bits, typedef_alias="LPSTR")
        if alias == "LPCWSTR":
            return cls(base="wchar_t", ptr_depth=1, is_const=True, is_signed=False, bits=ptr_bits, typedef_alias="LPCWSTR")
        if alias == "LPWSTR":
            return cls(base="wchar_t", ptr_depth=1, is_const=False, is_signed=False, bits=ptr_bits, typedef_alias="LPWSTR")
        if alias in ("PVOID", "LPVOID", "LPCVOID"):
            return cls(
                base="void",
                ptr_depth=1,
                is_const=(alias == "LPCVOID"),
                is_signed=False,
                bits=ptr_bits,
                typedef_alias=alias,
            )
        return cls(
            base=alias,
            ptr_depth=imp_ptr,
            is_signed=is_s,
            bits=eff_b,
            typedef_alias=alias,
        )

    @classmethod
    def pointer_to(cls, target: CType, *, ptr_bits: int = 32, is_const: bool = False) -> CType:
        if target.base == "unknown":
            return cls.win32("PVOID", ptr_bits=ptr_bits)
        return cls(
            base=target.base,
            ptr_depth=max(1, target.ptr_depth + (0 if target.typedef_alias in _WIN32_TYPEDEF_META and _WIN32_TYPEDEF_META[target.typedef_alias][2] > 0 and target.base == target.typedef_alias else 1))
            if not (target.typedef_alias and target.base == target.typedef_alias and target.ptr_depth > 0)
            else target.ptr_depth + 1,
            is_const=is_const or target.is_const,
            is_signed=target.is_signed,
            bits=ptr_bits,
            is_struct=target.is_struct,
            typedef_alias=None,
        )

    @classmethod
    def struct_ptr(cls, struct_name: str, *, ptr_bits: int = 32) -> CType:
        return cls(base=struct_name, ptr_depth=1, bits=ptr_bits, is_struct=True)

    @classmethod
    def array_of(cls, elem: CType, length: int | None = None) -> CType:
        return cls(
            base=elem.base if elem.base != "unknown" else "uint8_t",
            ptr_depth=elem.ptr_depth,
            is_const=elem.is_const,
            is_signed=elem.is_signed,
            bits=elem.bits,
            is_struct=elem.is_struct,
            array_len=length if length is not None else 0,
        )

    @property
    def is_pointer_like(self) -> bool:
        return self.ptr_depth > 0 or self.array_len is not None

    @property
    def is_plain_uint(self) -> bool:
        return (
            self.ptr_depth == 0
            and self.array_len is None
            and self.typedef_alias is None
            and self.base in ("uint8_t", "uint16_t", "uint32_t", "uint64_t")
        )

    def render(self, *, fallback_bits: int = 32) -> str:
        if self.base == "unknown":
            w = 64 if (self.bits or fallback_bits) >= 64 else (8 if self.bits == 8 else (16 if self.bits == 16 else 32))
            return f"uint{w}_t"
        if self.typedef_alias and self.array_len is None:
            # Handle pointers to Win32 typedefs (e.g. `HANDLE *` where HANDLE has implied depth 1 -> ptr_depth==2)
            imp = _WIN32_TYPEDEF_META.get(self.typedef_alias, (0, False, 0))[2]
            extra_stars = max(0, self.ptr_depth - max(imp, 1 if self.typedef_alias in ("LPCSTR", "LPSTR", "LPCWSTR", "LPWSTR", "PVOID", "LPVOID", "LPCVOID") else 0))
            if extra_stars == 0:
                return self.typedef_alias
            return f"{self.typedef_alias} {'*' * extra_stars}"
        prefix = "const " if (self.is_const and self.ptr_depth > 0) else ""
        imp_base = _WIN32_TYPEDEF_META.get(self.base, (0, False, 0))[2] if self.base in _WIN32_TYPEDEF_META else 0
        stars = max(0, self.ptr_depth - imp_base)
        if stars > 0:
            return f"{prefix}{self.base} {'*' * stars}"
        return f"{prefix}{self.base}"

    def format_decl(self, var_name: str, *, fallback_bits: int = 32) -> str:
        if self.array_len is not None:
            elem_s = CType(
                base=self.base,
                ptr_depth=self.ptr_depth,
                is_const=self.is_const,
                is_signed=self.is_signed,
                bits=self.bits,
                is_struct=self.is_struct,
            ).render(fallback_bits=fallback_bits)
            len_s = str(self.array_len) if self.array_len > 0 else ""
            return f"{elem_s} {var_name}[{len_s}]"
        ty_s = self.render(fallback_bits=fallback_bits)
        if ty_s.endswith("*"):
            return f"{ty_s}{var_name}"
        return f"{ty_s} {var_name}"


def parse_c_type(type_str: str, *, ptr_bits: int = 32) -> CType:
    """Parse a C / Win32 type string (e.g. ``'DWORD *'``, ``'LPCWSTR'``, ``'const uint8_t *'``) into ``CType``."""
    s = type_str.strip()
    if not s or s == "unknown":
        return CType.unknown(ptr_bits)
    is_c = False
    if s.startswith("const "):
        is_c = True
        s = s[6:].strip()
    stars = s.count("*")
    base_s = s.replace("*", "").strip()
    if base_s.startswith("struct "):
        st_nm = base_s[7:].strip()
        return CType(base=st_nm, ptr_depth=stars, is_const=is_c, bits=ptr_bits if stars else 32, is_struct=True)
    if stars == 0 and base_s in _WIN32_TYPEDEF_META:
        return CType.win32(base_s, ptr_bits=ptr_bits)
    if stars > 0 and base_s in _WIN32_TYPEDEF_META:
        base_t = CType.win32(base_s, ptr_bits=ptr_bits)
        return CType(
            base=base_t.base,
            ptr_depth=base_t.ptr_depth + stars,
            is_const=is_c or base_t.is_const,
            is_signed=base_t.is_signed,
            bits=ptr_bits,
            typedef_alias=base_s,
        )
    if base_s in _PRIM_BITS_SIGNED:
        b_w, b_sig = _PRIM_BITS_SIGNED[base_s]
        return CType(
            base=base_s,
            ptr_depth=stars,
            is_const=is_c,
            is_signed=b_sig,
            bits=ptr_bits if stars > 0 else b_w,
        )
    return CType(base=base_s, ptr_depth=stars, is_const=is_c, bits=ptr_bits if stars > 0 else 32, is_struct=base_s.endswith("_t"))


def _type_rank(t: CType) -> int:
    """Specificity rank in the type lattice (higher = more informative)."""
    if t.base == "unknown":
        return 0
    if t.is_plain_uint:
        return 1
    if t.ptr_depth == 0 and t.array_len is None and t.base in ("int8_t", "int16_t", "int32_t", "int64_t", "bool", "char", "wchar_t"):
        return 2
    if t.typedef_alias in ("DWORD", "UINT", "ULONG", "WORD", "BYTE", "SIZE_T", "ULONG_PTR"):
        return 3
    if t.typedef_alias in ("BOOL", "NTSTATUS", "HRESULT", "LSTATUS", "LONG", "LONG_PTR", "SOCKET", "WPARAM", "LPARAM", "LRESULT"):
        return 4
    if t.typedef_alias in ("PVOID", "LPVOID", "LPCVOID") or (t.base == "void" and t.ptr_depth == 1):
        return 5
    if t.typedef_alias in ("HANDLE", "HMODULE", "HINSTANCE", "HWND", "HKEY", "HINTERNET", "BCRYPT_ALG_HANDLE", "BCRYPT_KEY_HANDLE", "BCRYPT_HASH_HANDLE"):
        return 6
    if t.array_len is not None or (t.ptr_depth > 0 and not t.is_struct):
        return 7
    if t.is_struct:
        return 8
    return 3


def meet_type(a: CType, b: CType, *, ptr_bits: int = 32) -> CType:
    """Combine two type observations ``a`` and ``b``, returning the most informative consistent ``CType``."""
    if a == b or b.base == "unknown":
        return a
    if a.base == "unknown":
        return b

    ra, rb = _type_rank(a), _type_rank(b)
    if a.is_struct and b.is_struct:
        return a if a.ptr_depth >= b.ptr_depth else b
    if ra != rb:
        return a if ra > rb else b

    # Same specificity tier:
    # 1. Two plain unsigned ints -> keep wider width
    if a.is_plain_uint and b.is_plain_uint:
        return a if a.bits >= b.bits else b
    # 2. Two signed ints -> keep wider width
    if a.is_signed and b.is_signed and a.ptr_depth == 0 and b.ptr_depth == 0 and not a.typedef_alias and not b.typedef_alias:
        return a if a.bits >= b.bits else b
    # 3. `const` vs non-`const` pointer to same base -> non-const if mutated, else const string typedef
    if a.ptr_depth == b.ptr_depth and a.base == b.base:
        if a.typedef_alias and not b.typedef_alias:
            return a
        if b.typedef_alias and not a.typedef_alias:
            return b
    # 4. Specific element pointer (`uint32_t *`, `LPCWSTR`) beats `uint8_t *`
    if a.ptr_depth > 0 and b.ptr_depth > 0:
        if a.typedef_alias in ("LPCSTR", "LPSTR", "LPCWSTR", "LPWSTR"):
            return a
        if b.typedef_alias in ("LPCSTR", "LPSTR", "LPCWSTR", "LPWSTR"):
            return b
        if b.base == "uint8_t" and a.base != "uint8_t":
            return a
        if a.base == "uint8_t" and b.base != "uint8_t":
            return b
    return a


# ---------------------------------------------------------------------------
# 2. Win32 / NTDLL / CRT API Prototype Database (145+ Signatures)
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class ApiPrototype:
    name: str
    return_type: str
    params: tuple[tuple[str, str], ...]
    calling_conv: str = "stdcall"


_RAW_PROTOTYPES: tuple[ApiPrototype, ...] = (
    # --- CRT Memory & String (`cdecl`) ---
    ApiPrototype("memcpy", "PVOID", (("PVOID", "pDst"), ("LPCVOID", "pSrc"), ("SIZE_T", "cbSize")), "cdecl"),
    ApiPrototype("memmove", "PVOID", (("PVOID", "pDst"), ("LPCVOID", "pSrc"), ("SIZE_T", "cbSize")), "cdecl"),
    ApiPrototype("memset", "PVOID", (("PVOID", "pDst"), ("int32_t", "fillByte"), ("SIZE_T", "cbSize")), "cdecl"),
    ApiPrototype("memcmp", "int32_t", (("LPCVOID", "pBuf1"), ("LPCVOID", "pBuf2"), ("SIZE_T", "cbSize")), "cdecl"),
    ApiPrototype("strlen", "SIZE_T", (("LPCSTR", "pszStr"),), "cdecl"),
    ApiPrototype("strnlen", "SIZE_T", (("LPCSTR", "pszStr"), ("SIZE_T", "cchMax")), "cdecl"),
    ApiPrototype("strnlen_s", "SIZE_T", (("LPCSTR", "pszStr"), ("SIZE_T", "cchMax")), "cdecl"),
    ApiPrototype("wcslen", "SIZE_T", (("LPCWSTR", "pwzStr"),), "cdecl"),
    ApiPrototype("wcsnlen", "SIZE_T", (("LPCWSTR", "pwzStr"), ("SIZE_T", "cchMax")), "cdecl"),
    ApiPrototype("wcsnlen_s", "SIZE_T", (("LPCWSTR", "pwzStr"), ("SIZE_T", "cchMax")), "cdecl"),
    ApiPrototype("strcmp", "int32_t", (("LPCSTR", "pszStr1"), ("LPCSTR", "pszStr2")), "cdecl"),
    ApiPrototype("strncmp", "int32_t", (("LPCSTR", "pszStr1"), ("LPCSTR", "pszStr2"), ("SIZE_T", "cchCount")), "cdecl"),
    ApiPrototype("_stricmp", "int32_t", (("LPCSTR", "pszStr1"), ("LPCSTR", "pszStr2")), "cdecl"),
    ApiPrototype("_strnicmp", "int32_t", (("LPCSTR", "pszStr1"), ("LPCSTR", "pszStr2"), ("SIZE_T", "cchCount")), "cdecl"),
    ApiPrototype("wcscmp", "int32_t", (("LPCWSTR", "pwzStr1"), ("LPCWSTR", "pwzStr2")), "cdecl"),
    ApiPrototype("wcsncmp", "int32_t", (("LPCWSTR", "pwzStr1"), ("LPCWSTR", "pwzStr2"), ("SIZE_T", "cchCount")), "cdecl"),
    ApiPrototype("_wcsicmp", "int32_t", (("LPCWSTR", "pwzStr1"), ("LPCWSTR", "pwzStr2")), "cdecl"),
    ApiPrototype("_wcsnicmp", "int32_t", (("LPCWSTR", "pwzStr1"), ("LPCWSTR", "pwzStr2"), ("SIZE_T", "cchCount")), "cdecl"),
    ApiPrototype("strcpy", "LPSTR", (("LPSTR", "pszDst"), ("LPCSTR", "pszSrc")), "cdecl"),
    ApiPrototype("strncpy", "LPSTR", (("LPSTR", "pszDst"), ("LPCSTR", "pszSrc"), ("SIZE_T", "cchCount")), "cdecl"),
    ApiPrototype("strcat", "LPSTR", (("LPSTR", "pszDst"), ("LPCSTR", "pszSrc")), "cdecl"),
    ApiPrototype("strncat", "LPSTR", (("LPSTR", "pszDst"), ("LPCSTR", "pszSrc"), ("SIZE_T", "cchCount")), "cdecl"),
    ApiPrototype("wcscpy", "LPWSTR", (("LPWSTR", "pwzDst"), ("LPCWSTR", "pwzSrc")), "cdecl"),
    ApiPrototype("wcsncpy", "LPWSTR", (("LPWSTR", "pwzDst"), ("LPCWSTR", "pwzSrc"), ("SIZE_T", "cchCount")), "cdecl"),
    ApiPrototype("wcscat", "LPWSTR", (("LPWSTR", "pwzDst"), ("LPCWSTR", "pwzSrc")), "cdecl"),
    ApiPrototype("wcsncat", "LPWSTR", (("LPWSTR", "pwzDst"), ("LPCWSTR", "pwzSrc"), ("SIZE_T", "cchCount")), "cdecl"),
    ApiPrototype("strchr", "LPSTR", (("LPCSTR", "pszStr"), ("int32_t", "chTarget")), "cdecl"),
    ApiPrototype("strrchr", "LPSTR", (("LPCSTR", "pszStr"), ("int32_t", "chTarget")), "cdecl"),
    ApiPrototype("wcschr", "LPWSTR", (("LPCWSTR", "pwzStr"), ("wchar_t", "wcTarget")), "cdecl"),
    ApiPrototype("wcsrchr", "LPWSTR", (("LPCWSTR", "pwzStr"), ("wchar_t", "wcTarget")), "cdecl"),
    ApiPrototype("strstr", "LPSTR", (("LPCSTR", "pszHaystack"), ("LPCSTR", "pszNeedle")), "cdecl"),
    ApiPrototype("wcsstr", "LPWSTR", (("LPCWSTR", "pwzHaystack"), ("LPCWSTR", "pwzNeedle")), "cdecl"),
    ApiPrototype("atoi", "int32_t", (("LPCSTR", "pszNum"),), "cdecl"),
    ApiPrototype("atol", "int32_t", (("LPCSTR", "pszNum"),), "cdecl"),
    ApiPrototype("atoll", "int64_t", (("LPCSTR", "pszNum"),), "cdecl"),
    ApiPrototype("_wtoi", "int32_t", (("LPCWSTR", "pwzNum"),), "cdecl"),
    ApiPrototype("_wtol", "int32_t", (("LPCWSTR", "pwzNum"),), "cdecl"),
    ApiPrototype("strtol", "int32_t", (("LPCSTR", "pszNum"), ("LPSTR *", "ppEndPtr"), ("int32_t", "nBase")), "cdecl"),
    ApiPrototype("strtoul", "uint32_t", (("LPCSTR", "pszNum"), ("LPSTR *", "ppEndPtr"), ("int32_t", "nBase")), "cdecl"),
    ApiPrototype("wcstol", "int32_t", (("LPCWSTR", "pwzNum"), ("LPWSTR *", "ppEndPtr"), ("int32_t", "nBase")), "cdecl"),
    ApiPrototype("wcstoul", "uint32_t", (("LPCWSTR", "pwzNum"), ("LPWSTR *", "ppEndPtr"), ("int32_t", "nBase")), "cdecl"),
    ApiPrototype("malloc", "PVOID", (("SIZE_T", "cbAlloc"),), "cdecl"),
    ApiPrototype("calloc", "PVOID", (("SIZE_T", "nCount"), ("SIZE_T", "cbElem")), "cdecl"),
    ApiPrototype("realloc", "PVOID", (("PVOID", "pOldBuf"), ("SIZE_T", "cbNewSize")), "cdecl"),
    ApiPrototype("free", "void", (("PVOID", "pBuf"),), "cdecl"),
    # --- Win32 / NTDLL Memory & String Helpers (`stdcall`) ---
    ApiPrototype("RtlMoveMemory", "void", (("PVOID", "pDst"), ("LPCVOID", "pSrc"), ("SIZE_T", "cbSize"))),
    ApiPrototype("RtlCopyMemory", "void", (("PVOID", "pDst"), ("LPCVOID", "pSrc"), ("SIZE_T", "cbSize"))),
    ApiPrototype("RtlFillMemory", "void", (("PVOID", "pDst"), ("SIZE_T", "cbSize"), ("BYTE", "fillByte"))),
    ApiPrototype("RtlZeroMemory", "void", (("PVOID", "pDst"), ("SIZE_T", "cbSize"))),
    ApiPrototype("ZeroMemory", "void", (("PVOID", "pDst"), ("SIZE_T", "cbSize"))),
    ApiPrototype("RtlCompareMemory", "SIZE_T", (("LPCVOID", "pBuf1"), ("LPCVOID", "pBuf2"), ("SIZE_T", "cbSize"))),
    ApiPrototype("lstrlenA", "int32_t", (("LPCSTR", "pszStr"),)),
    ApiPrototype("lstrlenW", "int32_t", (("LPCWSTR", "pwzStr"),)),
    ApiPrototype("lstrcmpA", "int32_t", (("LPCSTR", "pszStr1"), ("LPCSTR", "pszStr2"))),
    ApiPrototype("lstrcmpiA", "int32_t", (("LPCSTR", "pszStr1"), ("LPCSTR", "pszStr2"))),
    ApiPrototype("lstrcmpW", "int32_t", (("LPCWSTR", "pwzStr1"), ("LPCWSTR", "pwzStr2"))),
    ApiPrototype("lstrcmpiW", "int32_t", (("LPCWSTR", "pwzStr1"), ("LPCWSTR", "pwzStr2"))),
    ApiPrototype("lstrcpyA", "LPSTR", (("LPSTR", "pszDst"), ("LPCSTR", "pszSrc"))),
    ApiPrototype("lstrcpynA", "LPSTR", (("LPSTR", "pszDst"), ("LPCSTR", "pszSrc"), ("int32_t", "cchMax"))),
    ApiPrototype("lstrcatA", "LPSTR", (("LPSTR", "pszDst"), ("LPCSTR", "pszSrc"))),
    ApiPrototype("lstrcpyW", "LPWSTR", (("LPWSTR", "pwzDst"), ("LPCWSTR", "pwzSrc"))),
    ApiPrototype("lstrcpynW", "LPWSTR", (("LPWSTR", "pwzDst"), ("LPCWSTR", "pwzSrc"), ("int32_t", "cchMax"))),
    ApiPrototype("lstrcatW", "LPWSTR", (("LPWSTR", "pwzDst"), ("LPCWSTR", "pwzSrc"))),
    ApiPrototype("MultiByteToWideChar", "int32_t", (("UINT", "uCodePage"), ("DWORD", "dwFlags"), ("LPCSTR", "pszMbStr"), ("int32_t", "cbMultiByte"), ("LPWSTR", "pwzWideBuf"), ("int32_t", "cchWideChar"))),
    ApiPrototype("WideCharToMultiByte", "int32_t", (("UINT", "uCodePage"), ("DWORD", "dwFlags"), ("LPCWSTR", "pwzWideStr"), ("int32_t", "cchWideChar"), ("LPSTR", "pszMbBuf"), ("int32_t", "cbMultiByte"), ("LPCSTR", "pszDefaultChar"), ("BOOL *", "pbUsedDefault"))),
    ApiPrototype("GetLastError", "DWORD", ()),
    ApiPrototype("RtlGetLastWin32Error", "DWORD", ()),
    ApiPrototype("SetLastError", "void", (("DWORD", "dwErrCode"),)),
    ApiPrototype("RtlSetLastWin32Error", "void", (("DWORD", "dwErrCode"),)),
    # --- File, Device I/O & Filesystem ---
    ApiPrototype("CreateFileA", "HANDLE", (("LPCSTR", "pszFileName"), ("DWORD", "dwDesiredAccess"), ("DWORD", "dwShareMode"), ("PVOID", "lpSecurityAttributes"), ("DWORD", "dwCreationDisposition"), ("DWORD", "dwFlagsAndAttributes"), ("HANDLE", "hTemplateFile"))),
    ApiPrototype("CreateFileW", "HANDLE", (("LPCWSTR", "pwzFileName"), ("DWORD", "dwDesiredAccess"), ("DWORD", "dwShareMode"), ("PVOID", "lpSecurityAttributes"), ("DWORD", "dwCreationDisposition"), ("DWORD", "dwFlagsAndAttributes"), ("HANDLE", "hTemplateFile"))),
    ApiPrototype("ReadFile", "BOOL", (("HANDLE", "hFile"), ("PVOID", "pBuffer"), ("DWORD", "dwBytesToRead"), ("DWORD *", "pdwBytesRead"), ("PVOID", "lpOverlapped"))),
    ApiPrototype("WriteFile", "BOOL", (("HANDLE", "hFile"), ("LPCVOID", "pBuffer"), ("DWORD", "dwBytesToWrite"), ("DWORD *", "pdwBytesWritten"), ("PVOID", "lpOverlapped"))),
    ApiPrototype("DeviceIoControl", "BOOL", (("HANDLE", "hDevice"), ("DWORD", "dwIoControlCode"), ("PVOID", "pInBuffer"), ("DWORD", "cbInBuffer"), ("PVOID", "pOutBuffer"), ("DWORD", "cbOutBuffer"), ("DWORD *", "pdwBytesReturned"), ("PVOID", "lpOverlapped"))),
    ApiPrototype("CloseHandle", "BOOL", (("HANDLE", "hObject"),)),
    ApiPrototype("GetFileSize", "DWORD", (("HANDLE", "hFile"), ("DWORD *", "pdwFileSizeHigh"))),
    ApiPrototype("GetFileSizeEx", "BOOL", (("HANDLE", "hFile"), ("int64_t *", "pliFileSize"))),
    ApiPrototype("SetFilePointer", "DWORD", (("HANDLE", "hFile"), ("LONG", "lDistanceToMove"), ("LONG *", "plDistanceHigh"), ("DWORD", "dwMoveMethod"))),
    ApiPrototype("DeleteFileA", "BOOL", (("LPCSTR", "pszFileName"),)),
    ApiPrototype("DeleteFileW", "BOOL", (("LPCWSTR", "pwzFileName"),)),
    ApiPrototype("CopyFileA", "BOOL", (("LPCSTR", "pszExisting"), ("LPCSTR", "pszNew"), ("BOOL", "bFailIfExists"))),
    ApiPrototype("CopyFileW", "BOOL", (("LPCWSTR", "pwzExisting"), ("LPCWSTR", "pwzNew"), ("BOOL", "bFailIfExists"))),
    ApiPrototype("MoveFileA", "BOOL", (("LPCSTR", "pszExisting"), ("LPCSTR", "pszNew"))),
    ApiPrototype("MoveFileW", "BOOL", (("LPCWSTR", "pwzExisting"), ("LPCWSTR", "pwzNew"))),
    ApiPrototype("GetFileAttributesA", "DWORD", (("LPCSTR", "pszFileName"),)),
    ApiPrototype("GetFileAttributesW", "DWORD", (("LPCWSTR", "pwzFileName"),)),
    ApiPrototype("FindFirstFileA", "HANDLE", (("LPCSTR", "pszPattern"), ("PVOID", "pFindData"))),
    ApiPrototype("FindFirstFileW", "HANDLE", (("LPCWSTR", "pwzPattern"), ("PVOID", "pFindData"))),
    ApiPrototype("FindNextFileA", "BOOL", (("HANDLE", "hFindFile"), ("PVOID", "pFindData"))),
    ApiPrototype("FindNextFileW", "BOOL", (("HANDLE", "hFindFile"), ("PVOID", "pFindData"))),
    ApiPrototype("FindClose", "BOOL", (("HANDLE", "hFindFile"),)),
    ApiPrototype("GetTempPathA", "DWORD", (("DWORD", "cchBuf"), ("LPSTR", "pszBuf"))),
    ApiPrototype("GetTempPathW", "DWORD", (("DWORD", "cchBuf"), ("LPWSTR", "pwzBuf"))),
    ApiPrototype("GetSystemDirectoryA", "UINT", (("LPSTR", "pszBuf"), ("UINT", "cchBuf"))),
    ApiPrototype("GetSystemDirectoryW", "UINT", (("LPWSTR", "pwzBuf"), ("UINT", "cchBuf"))),
    ApiPrototype("GetWindowsDirectoryA", "UINT", (("LPSTR", "pszBuf"), ("UINT", "cchBuf"))),
    ApiPrototype("GetWindowsDirectoryW", "UINT", (("LPWSTR", "pwzBuf"), ("UINT", "cchBuf"))),
    # --- Virtual Memory & Heap ---
    ApiPrototype("VirtualAlloc", "PVOID", (("PVOID", "pAddress"), ("SIZE_T", "cbSize"), ("DWORD", "flAllocationType"), ("DWORD", "flProtect"))),
    ApiPrototype("VirtualAllocEx", "PVOID", (("HANDLE", "hProcess"), ("PVOID", "pAddress"), ("SIZE_T", "cbSize"), ("DWORD", "flAllocationType"), ("DWORD", "flProtect"))),
    ApiPrototype("VirtualFree", "BOOL", (("PVOID", "pAddress"), ("SIZE_T", "cbSize"), ("DWORD", "dwFreeType"))),
    ApiPrototype("VirtualFreeEx", "BOOL", (("HANDLE", "hProcess"), ("PVOID", "pAddress"), ("SIZE_T", "cbSize"), ("DWORD", "dwFreeType"))),
    ApiPrototype("VirtualProtect", "BOOL", (("PVOID", "pAddress"), ("SIZE_T", "cbSize"), ("DWORD", "flNewProtect"), ("DWORD *", "pflOldProtect"))),
    ApiPrototype("VirtualProtectEx", "BOOL", (("HANDLE", "hProcess"), ("PVOID", "pAddress"), ("SIZE_T", "cbSize"), ("DWORD", "flNewProtect"), ("DWORD *", "pflOldProtect"))),
    ApiPrototype("VirtualQuery", "SIZE_T", (("LPCVOID", "pAddress"), ("PVOID", "pMemInfo"), ("SIZE_T", "cbLength"))),
    ApiPrototype("VirtualQueryEx", "SIZE_T", (("HANDLE", "hProcess"), ("LPCVOID", "pAddress"), ("PVOID", "pMemInfo"), ("SIZE_T", "cbLength"))),
    ApiPrototype("GetProcessHeap", "HANDLE", ()),
    ApiPrototype("HeapCreate", "HANDLE", (("DWORD", "flOptions"), ("SIZE_T", "dwInitialSize"), ("SIZE_T", "dwMaximumSize"))),
    ApiPrototype("HeapAlloc", "PVOID", (("HANDLE", "hHeap"), ("DWORD", "dwFlags"), ("SIZE_T", "dwBytes"))),
    ApiPrototype("HeapReAlloc", "PVOID", (("HANDLE", "hHeap"), ("DWORD", "dwFlags"), ("PVOID", "pMem"), ("SIZE_T", "dwBytes"))),
    ApiPrototype("HeapFree", "BOOL", (("HANDLE", "hHeap"), ("DWORD", "dwFlags"), ("PVOID", "pMem"))),
    ApiPrototype("HeapSize", "SIZE_T", (("HANDLE", "hHeap"), ("DWORD", "dwFlags"), ("LPCVOID", "pMem"))),
    ApiPrototype("LocalAlloc", "HANDLE", (("UINT", "uFlags"), ("SIZE_T", "uBytes"))),
    ApiPrototype("LocalFree", "HANDLE", (("HANDLE", "hMem"),)),
    ApiPrototype("GlobalAlloc", "HANDLE", (("UINT", "uFlags"), ("SIZE_T", "dwBytes"))),
    ApiPrototype("GlobalFree", "HANDLE", (("HANDLE", "hMem"),)),
    ApiPrototype("GlobalLock", "PVOID", (("HANDLE", "hMem"),)),
    ApiPrototype("GlobalUnlock", "BOOL", (("HANDLE", "hMem"),)),
    ApiPrototype("CreateFileMappingA", "HANDLE", (("HANDLE", "hFile"), ("PVOID", "lpAttr"), ("DWORD", "flProtect"), ("DWORD", "dwMaxHigh"), ("DWORD", "dwMaxLow"), ("LPCSTR", "pszName"))),
    ApiPrototype("CreateFileMappingW", "HANDLE", (("HANDLE", "hFile"), ("PVOID", "lpAttr"), ("DWORD", "flProtect"), ("DWORD", "dwMaxHigh"), ("DWORD", "dwMaxLow"), ("LPCWSTR", "pwzName"))),
    ApiPrototype("MapViewOfFile", "PVOID", (("HANDLE", "hFileMapping"), ("DWORD", "dwDesiredAccess"), ("DWORD", "dwOffHigh"), ("DWORD", "dwOffLow"), ("SIZE_T", "cbToMap"))),
    ApiPrototype("UnmapViewOfFile", "BOOL", (("LPCVOID", "pBaseAddr"),)),
    ApiPrototype("ReadProcessMemory", "BOOL", (("HANDLE", "hProcess"), ("LPCVOID", "pBaseAddr"), ("PVOID", "pBuffer"), ("SIZE_T", "cbSize"), ("SIZE_T *", "pcbRead"))),
    ApiPrototype("WriteProcessMemory", "BOOL", (("HANDLE", "hProcess"), ("PVOID", "pBaseAddr"), ("LPCVOID", "pBuffer"), ("SIZE_T", "cbSize"), ("SIZE_T *", "pcbWritten"))),
    ApiPrototype("FlushInstructionCache", "BOOL", (("HANDLE", "hProcess"), ("LPCVOID", "pBaseAddr"), ("SIZE_T", "cbSize"))),
    # --- Modules, Processes, Threads & Sync ---
    ApiPrototype("LoadLibraryA", "HMODULE", (("LPCSTR", "pszLibName"),)),
    ApiPrototype("LoadLibraryW", "HMODULE", (("LPCWSTR", "pwzLibName"),)),
    ApiPrototype("LoadLibraryExA", "HMODULE", (("LPCSTR", "pszLibName"), ("HANDLE", "hFile"), ("DWORD", "dwFlags"))),
    ApiPrototype("LoadLibraryExW", "HMODULE", (("LPCWSTR", "pwzLibName"), ("HANDLE", "hFile"), ("DWORD", "dwFlags"))),
    ApiPrototype("GetModuleHandleA", "HMODULE", (("LPCSTR", "pszModuleName"),)),
    ApiPrototype("GetModuleHandleW", "HMODULE", (("LPCWSTR", "pwzModuleName"),)),
    ApiPrototype("GetModuleHandleExA", "BOOL", (("DWORD", "dwFlags"), ("LPCSTR", "pszModuleName"), ("HMODULE *", "phModule"))),
    ApiPrototype("GetModuleHandleExW", "BOOL", (("DWORD", "dwFlags"), ("LPCWSTR", "pwzModuleName"), ("HMODULE *", "phModule"))),
    ApiPrototype("FreeLibrary", "BOOL", (("HMODULE", "hModule"),)),
    ApiPrototype("GetProcAddress", "PVOID", (("HMODULE", "hModule"), ("LPCSTR", "pszProcName"))),
    ApiPrototype("GetModuleFileNameA", "DWORD", (("HMODULE", "hModule"), ("LPSTR", "pszFilename"), ("DWORD", "cchSize"))),
    ApiPrototype("GetModuleFileNameW", "DWORD", (("HMODULE", "hModule"), ("LPWSTR", "pwzFilename"), ("DWORD", "cchSize"))),
    ApiPrototype("OpenProcess", "HANDLE", (("DWORD", "dwDesiredAccess"), ("BOOL", "bInheritHandle"), ("DWORD", "dwProcessId"))),
    ApiPrototype("CreateProcessA", "BOOL", (("LPCSTR", "pszAppName"), ("LPSTR", "pszCmdLine"), ("PVOID", "pProcAttr"), ("PVOID", "pThreadAttr"), ("BOOL", "bInherit"), ("DWORD", "dwCreationFlags"), ("PVOID", "pEnv"), ("LPCSTR", "pszCurDir"), ("PVOID", "pStartupInfo"), ("PVOID", "pProcInfo"))),
    ApiPrototype("CreateProcessW", "BOOL", (("LPCWSTR", "pwzAppName"), ("LPWSTR", "pwzCmdLine"), ("PVOID", "pProcAttr"), ("PVOID", "pThreadAttr"), ("BOOL", "bInherit"), ("DWORD", "dwCreationFlags"), ("PVOID", "pEnv"), ("LPCWSTR", "pwzCurDir"), ("PVOID", "pStartupInfo"), ("PVOID", "pProcInfo"))),
    ApiPrototype("TerminateProcess", "BOOL", (("HANDLE", "hProcess"), ("UINT", "uExitCode"))),
    ApiPrototype("ExitProcess", "void", (("UINT", "uExitCode"),)),
    ApiPrototype("GetCurrentProcess", "HANDLE", ()),
    ApiPrototype("GetCurrentProcessId", "DWORD", ()),
    ApiPrototype("GetCurrentThread", "HANDLE", ()),
    ApiPrototype("GetCurrentThreadId", "DWORD", ()),
    ApiPrototype("CreateThread", "HANDLE", (("PVOID", "pThreadAttr"), ("SIZE_T", "cbStack"), ("PVOID", "pStartAddr"), ("PVOID", "pParam"), ("DWORD", "dwCreationFlags"), ("DWORD *", "pdwThreadId"))),
    ApiPrototype("CreateRemoteThread", "HANDLE", (("HANDLE", "hProcess"), ("PVOID", "pThreadAttr"), ("SIZE_T", "cbStack"), ("PVOID", "pStartAddr"), ("PVOID", "pParam"), ("DWORD", "dwCreationFlags"), ("DWORD *", "pdwThreadId"))),
    ApiPrototype("Sleep", "void", (("DWORD", "dwMilliseconds"),)),
    ApiPrototype("WaitForSingleObject", "DWORD", (("HANDLE", "hHandle"), ("DWORD", "dwMilliseconds"))),
    ApiPrototype("WaitForMultipleObjects", "DWORD", (("DWORD", "nCount"), ("HANDLE *", "phHandles"), ("BOOL", "bWaitAll"), ("DWORD", "dwMilliseconds"))),
    ApiPrototype("CreateMutexA", "HANDLE", (("PVOID", "pAttr"), ("BOOL", "bInitialOwner"), ("LPCSTR", "pszName"))),
    ApiPrototype("CreateMutexW", "HANDLE", (("PVOID", "pAttr"), ("BOOL", "bInitialOwner"), ("LPCWSTR", "pwzName"))),
    ApiPrototype("CreateEventA", "HANDLE", (("PVOID", "pAttr"), ("BOOL", "bManualReset"), ("BOOL", "bInitialState"), ("LPCSTR", "pszName"))),
    ApiPrototype("CreateEventW", "HANDLE", (("PVOID", "pAttr"), ("BOOL", "bManualReset"), ("BOOL", "bInitialState"), ("LPCWSTR", "pwzName"))),
    ApiPrototype("SetEvent", "BOOL", (("HANDLE", "hEvent"),)),
    ApiPrototype("ResetEvent", "BOOL", (("HANDLE", "hEvent"),)),
    ApiPrototype("ReleaseMutex", "BOOL", (("HANDLE", "hMutex"),)),
    ApiPrototype("InitializeCriticalSection", "void", (("PVOID", "pCritSec"),)),
    ApiPrototype("EnterCriticalSection", "void", (("PVOID", "pCritSec"),)),
    ApiPrototype("LeaveCriticalSection", "void", (("PVOID", "pCritSec"),)),
    ApiPrototype("DeleteCriticalSection", "void", (("PVOID", "pCritSec"),)),
    ApiPrototype("TlsAlloc", "DWORD", ()),
    ApiPrototype("TlsGetValue", "PVOID", (("DWORD", "dwTlsIndex"),)),
    ApiPrototype("TlsSetValue", "BOOL", (("DWORD", "dwTlsIndex"), ("PVOID", "pTlsValue"))),
    ApiPrototype("TlsFree", "BOOL", (("DWORD", "dwTlsIndex"),)),
    ApiPrototype("IsDebuggerPresent", "BOOL", ()),
    ApiPrototype("CheckRemoteDebuggerPresent", "BOOL", (("HANDLE", "hProcess"), ("BOOL *", "pbDebuggerPresent"))),
    ApiPrototype("OutputDebugStringA", "void", (("LPCSTR", "pszOutputString"),)),
    ApiPrototype("OutputDebugStringW", "void", (("LPCWSTR", "pwzOutputString"),)),
    ApiPrototype("QueryPerformanceCounter", "BOOL", (("int64_t *", "pliPerformanceCount"),)),
    ApiPrototype("GetTickCount", "DWORD", ()),
    ApiPrototype("GetTickCount64", "uint64_t", ()),
    ApiPrototype("GetSystemTimeAsFileTime", "void", (("PVOID", "pFileTime"),)),
    # --- Registry (`advapi32`) ---
    ApiPrototype("RegOpenKeyExA", "LSTATUS", (("HKEY", "hKey"), ("LPCSTR", "pszSubKey"), ("DWORD", "ulOptions"), ("DWORD", "samDesired"), ("HKEY *", "phkResult"))),
    ApiPrototype("RegOpenKeyExW", "LSTATUS", (("HKEY", "hKey"), ("LPCWSTR", "pwzSubKey"), ("DWORD", "ulOptions"), ("DWORD", "samDesired"), ("HKEY *", "phkResult"))),
    ApiPrototype("RegCreateKeyExA", "LSTATUS", (("HKEY", "hKey"), ("LPCSTR", "pszSubKey"), ("DWORD", "dwReserved"), ("LPSTR", "pszClass"), ("DWORD", "dwOptions"), ("DWORD", "samDesired"), ("PVOID", "pSecAttr"), ("HKEY *", "phkResult"), ("DWORD *", "pdwDisposition"))),
    ApiPrototype("RegCreateKeyExW", "LSTATUS", (("HKEY", "hKey"), ("LPCWSTR", "pwzSubKey"), ("DWORD", "dwReserved"), ("LPWSTR", "pwzClass"), ("DWORD", "dwOptions"), ("DWORD", "samDesired"), ("PVOID", "pSecAttr"), ("HKEY *", "phkResult"), ("DWORD *", "pdwDisposition"))),
    ApiPrototype("RegQueryValueExA", "LSTATUS", (("HKEY", "hKey"), ("LPCSTR", "pszValueName"), ("DWORD *", "lpReserved"), ("DWORD *", "pdwType"), ("BYTE *", "pData"), ("DWORD *", "pcbData"))),
    ApiPrototype("RegQueryValueExW", "LSTATUS", (("HKEY", "hKey"), ("LPCWSTR", "pwzValueName"), ("DWORD *", "lpReserved"), ("DWORD *", "pdwType"), ("BYTE *", "pData"), ("DWORD *", "pcbData"))),
    ApiPrototype("RegSetValueExA", "LSTATUS", (("HKEY", "hKey"), ("LPCSTR", "pszValueName"), ("DWORD", "dwReserved"), ("DWORD", "dwType"), ("const BYTE *", "pData"), ("DWORD", "cbData"))),
    ApiPrototype("RegSetValueExW", "LSTATUS", (("HKEY", "hKey"), ("LPCWSTR", "pwzValueName"), ("DWORD", "dwReserved"), ("DWORD", "dwType"), ("const BYTE *", "pData"), ("DWORD", "cbData"))),
    ApiPrototype("RegDeleteValueA", "LSTATUS", (("HKEY", "hKey"), ("LPCSTR", "pszValueName"))),
    ApiPrototype("RegDeleteValueW", "LSTATUS", (("HKEY", "hKey"), ("LPCWSTR", "pwzValueName"))),
    ApiPrototype("RegCloseKey", "LSTATUS", (("HKEY", "hKey"),)),
    # --- Native NTDLL (`Nt*`, automatically aliased for `Zw*`) ---
    ApiPrototype("NtQueryInformationProcess", "NTSTATUS", (("HANDLE", "hProcess"), ("ULONG", "processInfoClass"), ("PVOID", "pProcessInfo"), ("ULONG", "cbInfoLength"), ("ULONG *", "pulReturnLength"))),
    ApiPrototype("NtQuerySystemInformation", "NTSTATUS", (("ULONG", "systemInfoClass"), ("PVOID", "pSystemInfo"), ("ULONG", "cbInfoLength"), ("ULONG *", "pulReturnLength"))),
    ApiPrototype("NtCreateFile", "NTSTATUS", (("HANDLE *", "phFile"), ("ULONG", "desiredAccess"), ("PVOID", "pObjAttr"), ("PVOID", "pIoStatus"), ("int64_t *", "pAllocSize"), ("ULONG", "fileAttributes"), ("ULONG", "shareAccess"), ("ULONG", "createDisposition"), ("ULONG", "createOptions"), ("PVOID", "pEaBuffer"), ("ULONG", "cbEaLength"))),
    ApiPrototype("NtOpenFile", "NTSTATUS", (("HANDLE *", "phFile"), ("ULONG", "desiredAccess"), ("PVOID", "pObjAttr"), ("PVOID", "pIoStatus"), ("ULONG", "shareAccess"), ("ULONG", "openOptions"))),
    ApiPrototype("NtReadFile", "NTSTATUS", (("HANDLE", "hFile"), ("HANDLE", "hEvent"), ("PVOID", "pApcRoutine"), ("PVOID", "pApcCtx"), ("PVOID", "pIoStatus"), ("PVOID", "pBuffer"), ("ULONG", "cbLength"), ("int64_t *", "pByteOffset"), ("ULONG *", "pulKey"))),
    ApiPrototype("NtWriteFile", "NTSTATUS", (("HANDLE", "hFile"), ("HANDLE", "hEvent"), ("PVOID", "pApcRoutine"), ("PVOID", "pApcCtx"), ("PVOID", "pIoStatus"), ("LPCVOID", "pBuffer"), ("ULONG", "cbLength"), ("int64_t *", "pByteOffset"), ("ULONG *", "pulKey"))),
    ApiPrototype("NtDeviceIoControlFile", "NTSTATUS", (("HANDLE", "hFile"), ("HANDLE", "hEvent"), ("PVOID", "pApcRoutine"), ("PVOID", "pApcCtx"), ("PVOID", "pIoStatus"), ("ULONG", "dwIoControlCode"), ("PVOID", "pInBuffer"), ("ULONG", "cbInBuffer"), ("PVOID", "pOutBuffer"), ("ULONG", "cbOutBuffer"))),
    ApiPrototype("NtAllocateVirtualMemory", "NTSTATUS", (("HANDLE", "hProcess"), ("PVOID *", "ppBaseAddr"), ("ULONG_PTR", "zeroBits"), ("SIZE_T *", "pcbRegionSize"), ("ULONG", "allocationType"), ("ULONG", "protect"))),
    ApiPrototype("NtFreeVirtualMemory", "NTSTATUS", (("HANDLE", "hProcess"), ("PVOID *", "ppBaseAddr"), ("SIZE_T *", "pcbRegionSize"), ("ULONG", "freeType"))),
    ApiPrototype("NtProtectVirtualMemory", "NTSTATUS", (("HANDLE", "hProcess"), ("PVOID *", "ppBaseAddr"), ("SIZE_T *", "pcbRegionSize"), ("ULONG", "newProtect"), ("ULONG *", "pulOldProtect"))),
    ApiPrototype("NtQueryVirtualMemory", "NTSTATUS", (("HANDLE", "hProcess"), ("PVOID", "pBaseAddr"), ("ULONG", "memInfoClass"), ("PVOID", "pMemInfo"), ("SIZE_T", "cbMemInfo"), ("SIZE_T *", "pcbResult"))),
    ApiPrototype("NtClose", "NTSTATUS", (("HANDLE", "hHandle"),)),
    ApiPrototype("NtOpenProcess", "NTSTATUS", (("HANDLE *", "phProcess"), ("ULONG", "desiredAccess"), ("PVOID", "pObjAttr"), ("PVOID", "pClientId"))),
    ApiPrototype("NtDelayExecution", "NTSTATUS", (("BOOL", "bAlertable"), ("int64_t *", "pliDelayInterval"))),
    ApiPrototype("RtlAllocateHeap", "PVOID", (("HANDLE", "hHeap"), ("ULONG", "flags"), ("SIZE_T", "cbSize"))),
    ApiPrototype("RtlReAllocateHeap", "PVOID", (("HANDLE", "hHeap"), ("ULONG", "flags"), ("PVOID", "pOld"), ("SIZE_T", "cbSize"))),
    ApiPrototype("RtlFreeHeap", "BOOL", (("HANDLE", "hHeap"), ("ULONG", "flags"), ("PVOID", "pMem"))),
    ApiPrototype("RtlInitUnicodeString", "void", (("PVOID", "pDestinationString"), ("LPCWSTR", "pwzSourceString"))),
    ApiPrototype("RtlInitAnsiString", "void", (("PVOID", "pDestinationString"), ("LPCSTR", "pszSourceString"))),
    # --- BCrypt & CryptoAPI ---
    ApiPrototype("BCryptOpenAlgorithmProvider", "NTSTATUS", (("BCRYPT_ALG_HANDLE *", "phAlgorithm"), ("LPCWSTR", "pwzAlgId"), ("LPCWSTR", "pwzImpl"), ("ULONG", "dwFlags"))),
    ApiPrototype("BCryptCloseAlgorithmProvider", "NTSTATUS", (("BCRYPT_ALG_HANDLE", "hAlgorithm"), ("ULONG", "dwFlags"))),
    ApiPrototype("BCryptGenerateSymmetricKey", "NTSTATUS", (("BCRYPT_ALG_HANDLE", "hAlgorithm"), ("BCRYPT_KEY_HANDLE *", "phKey"), ("BYTE *", "pbKeyObject"), ("ULONG", "cbKeyObject"), ("BYTE *", "pbSecret"), ("ULONG", "cbSecret"), ("ULONG", "dwFlags"))),
    ApiPrototype("BCryptEncrypt", "NTSTATUS", (("BCRYPT_KEY_HANDLE", "hKey"), ("BYTE *", "pbInput"), ("ULONG", "cbInput"), ("PVOID", "pPaddingInfo"), ("BYTE *", "pbIV"), ("ULONG", "cbIV"), ("BYTE *", "pbOutput"), ("ULONG", "cbOutput"), ("ULONG *", "pcbResult"), ("ULONG", "dwFlags"))),
    ApiPrototype("BCryptDecrypt", "NTSTATUS", (("BCRYPT_KEY_HANDLE", "hKey"), ("BYTE *", "pbInput"), ("ULONG", "cbInput"), ("PVOID", "pPaddingInfo"), ("BYTE *", "pbIV"), ("ULONG", "cbIV"), ("BYTE *", "pbOutput"), ("ULONG", "cbOutput"), ("ULONG *", "pcbResult"), ("ULONG", "dwFlags"))),
    ApiPrototype("BCryptDestroyKey", "NTSTATUS", (("BCRYPT_KEY_HANDLE", "hKey"),)),
    ApiPrototype("BCryptCreateHash", "NTSTATUS", (("BCRYPT_ALG_HANDLE", "hAlgorithm"), ("BCRYPT_HASH_HANDLE *", "phHash"), ("BYTE *", "pbHashObject"), ("ULONG", "cbHashObject"), ("BYTE *", "pbSecret"), ("ULONG", "cbSecret"), ("ULONG", "dwFlags"))),
    ApiPrototype("BCryptHashData", "NTSTATUS", (("BCRYPT_HASH_HANDLE", "hHash"), ("BYTE *", "pbInput"), ("ULONG", "cbInput"), ("ULONG", "dwFlags"))),
    ApiPrototype("BCryptFinishHash", "NTSTATUS", (("BCRYPT_HASH_HANDLE", "hHash"), ("BYTE *", "pbOutput"), ("ULONG", "cbOutput"), ("ULONG", "dwFlags"))),
    ApiPrototype("BCryptDestroyHash", "NTSTATUS", (("BCRYPT_HASH_HANDLE", "hHash"),)),
    ApiPrototype("BCryptGenRandom", "NTSTATUS", (("BCRYPT_ALG_HANDLE", "hAlgorithm"), ("BYTE *", "pbBuffer"), ("ULONG", "cbBuffer"), ("ULONG", "dwFlags"))),
    ApiPrototype("CryptAcquireContextA", "BOOL", (("HCRYPTPROV *", "phProv"), ("LPCSTR", "pszContainer"), ("LPCSTR", "pszProvider"), ("DWORD", "dwProvType"), ("DWORD", "dwFlags"))),
    ApiPrototype("CryptAcquireContextW", "BOOL", (("HCRYPTPROV *", "phProv"), ("LPCWSTR", "pwzContainer"), ("LPCWSTR", "pwzProvider"), ("DWORD", "dwProvType"), ("DWORD", "dwFlags"))),
    ApiPrototype("CryptCreateHash", "BOOL", (("HCRYPTPROV", "hProv"), ("UINT", "algId"), ("HCRYPTKEY", "hKey"), ("DWORD", "dwFlags"), ("HCRYPTHASH *", "phHash"))),
    ApiPrototype("CryptHashData", "BOOL", (("HCRYPTHASH", "hHash"), ("const BYTE *", "pbData"), ("DWORD", "cbData"), ("DWORD", "dwFlags"))),
    ApiPrototype("CryptGetHashParam", "BOOL", (("HCRYPTHASH", "hHash"), ("DWORD", "dwParam"), ("BYTE *", "pbData"), ("DWORD *", "pcbDataLen"), ("DWORD", "dwFlags"))),
    ApiPrototype("CryptDeriveKey", "BOOL", (("HCRYPTPROV", "hProv"), ("UINT", "algId"), ("HCRYPTHASH", "hBaseData"), ("DWORD", "dwFlags"), ("HCRYPTKEY *", "phKey"))),
    ApiPrototype("CryptEncrypt", "BOOL", (("HCRYPTKEY", "hKey"), ("HCRYPTHASH", "hHash"), ("BOOL", "bFinal"), ("DWORD", "dwFlags"), ("BYTE *", "pbData"), ("DWORD *", "pcbDataLen"), ("DWORD", "cbBufLen"))),
    ApiPrototype("CryptDecrypt", "BOOL", (("HCRYPTKEY", "hKey"), ("HCRYPTHASH", "hHash"), ("BOOL", "bFinal"), ("DWORD", "dwFlags"), ("BYTE *", "pbData"), ("DWORD *", "pcbDataLen"))),
    ApiPrototype("CryptDestroyHash", "BOOL", (("HCRYPTHASH", "hHash"),)),
    ApiPrototype("CryptDestroyKey", "BOOL", (("HCRYPTKEY", "hKey"),)),
    ApiPrototype("CryptReleaseContext", "BOOL", (("HCRYPTPROV", "hProv"), ("DWORD", "dwFlags"))),
    # --- Winsock / WinHTTP / WinINet ---
    ApiPrototype("WSAStartup", "int32_t", (("WORD", "wVersionRequested"), ("PVOID", "pWsaData"))),
    ApiPrototype("WSACleanup", "int32_t", ()),
    ApiPrototype("socket", "SOCKET", (("int32_t", "af"), ("int32_t", "sockType"), ("int32_t", "protocol"))),
    ApiPrototype("connect", "int32_t", (("SOCKET", "s"), ("LPCVOID", "pSockAddr"), ("int32_t", "cbNameLen"))),
    ApiPrototype("bind", "int32_t", (("SOCKET", "s"), ("LPCVOID", "pSockAddr"), ("int32_t", "cbNameLen"))),
    ApiPrototype("listen", "int32_t", (("SOCKET", "s"), ("int32_t", "backlog"))),
    ApiPrototype("accept", "SOCKET", (("SOCKET", "s"), ("PVOID", "pSockAddr"), ("int32_t *", "pcbAddrLen"))),
    ApiPrototype("send", "int32_t", (("SOCKET", "s"), ("LPCSTR", "pBuf"), ("int32_t", "cbLen"), ("int32_t", "flags"))),
    ApiPrototype("recv", "int32_t", (("SOCKET", "s"), ("LPSTR", "pBuf"), ("int32_t", "cbLen"), ("int32_t", "flags"))),
    ApiPrototype("closesocket", "int32_t", (("SOCKET", "s"),)),
    ApiPrototype("htons", "uint16_t", (("uint16_t", "hostshort"),)),
    ApiPrototype("htonl", "uint32_t", (("uint32_t", "hostlong"),)),
    ApiPrototype("ntohs", "uint16_t", (("uint16_t", "netshort"),)),
    ApiPrototype("ntohl", "uint32_t", (("uint32_t", "netlong"),)),
    ApiPrototype("WinHttpOpen", "HINTERNET", (("LPCWSTR", "pwzAgent"), ("DWORD", "dwAccessType"), ("LPCWSTR", "pwzProxy"), ("LPCWSTR", "pwzProxyBypass"), ("DWORD", "dwFlags"))),
    ApiPrototype("WinHttpConnect", "HINTERNET", (("HINTERNET", "hSession"), ("LPCWSTR", "pwzServerName"), ("WORD", "nServerPort"), ("DWORD", "dwReserved"))),
    ApiPrototype("WinHttpOpenRequest", "HINTERNET", (("HINTERNET", "hConnect"), ("LPCWSTR", "pwzVerb"), ("LPCWSTR", "pwzObjectName"), ("LPCWSTR", "pwzVersion"), ("LPCWSTR", "pwzReferrer"), ("LPCWSTR *", "ppwzAcceptTypes"), ("DWORD", "dwFlags"))),
    ApiPrototype("WinHttpSendRequest", "BOOL", (("HINTERNET", "hRequest"), ("LPCWSTR", "pwzHeaders"), ("DWORD", "cchHeaders"), ("PVOID", "pOptional"), ("DWORD", "cbOptional"), ("DWORD", "cbTotal"), ("ULONG_PTR", "dwContext"))),
    ApiPrototype("WinHttpReceiveResponse", "BOOL", (("HINTERNET", "hRequest"), ("PVOID", "lpReserved"))),
    ApiPrototype("WinHttpQueryDataAvailable", "BOOL", (("HINTERNET", "hRequest"), ("DWORD *", "pdwBytesAvailable"))),
    ApiPrototype("WinHttpReadData", "BOOL", (("HINTERNET", "hRequest"), ("PVOID", "pBuffer"), ("DWORD", "dwBytesToRead"), ("DWORD *", "pdwBytesRead"))),
    ApiPrototype("WinHttpCloseHandle", "BOOL", (("HINTERNET", "hInternet"),)),
    ApiPrototype("InternetOpenA", "HINTERNET", (("LPCSTR", "pszAgent"), ("DWORD", "dwAccessType"), ("LPCSTR", "pszProxy"), ("LPCSTR", "pszProxyBypass"), ("DWORD", "dwFlags"))),
    ApiPrototype("InternetOpenW", "HINTERNET", (("LPCWSTR", "pwzAgent"), ("DWORD", "dwAccessType"), ("LPCWSTR", "pwzProxy"), ("LPCWSTR", "pwzProxyBypass"), ("DWORD", "dwFlags"))),
    ApiPrototype("InternetOpenUrlA", "HINTERNET", (("HINTERNET", "hInternet"), ("LPCSTR", "pszUrl"), ("LPCSTR", "pszHeaders"), ("DWORD", "cchHeaders"), ("DWORD", "dwFlags"), ("ULONG_PTR", "dwContext"))),
    ApiPrototype("InternetOpenUrlW", "HINTERNET", (("HINTERNET", "hInternet"), ("LPCWSTR", "pwzUrl"), ("LPCWSTR", "pwzHeaders"), ("DWORD", "cchHeaders"), ("DWORD", "dwFlags"), ("ULONG_PTR", "dwContext"))),
    ApiPrototype("InternetReadFile", "BOOL", (("HINTERNET", "hFile"), ("PVOID", "pBuffer"), ("DWORD", "dwBytesToRead"), ("DWORD *", "pdwBytesRead"))),
    ApiPrototype("InternetCloseHandle", "BOOL", (("HINTERNET", "hInternet"),)),
    # --- User32 / Shell32 ---
    ApiPrototype("MessageBoxA", "int32_t", (("HWND", "hWnd"), ("LPCSTR", "pszText"), ("LPCSTR", "pszCaption"), ("UINT", "uType"))),
    ApiPrototype("MessageBoxW", "int32_t", (("HWND", "hWnd"), ("LPCWSTR", "pwzText"), ("LPCWSTR", "pwzCaption"), ("UINT", "uType"))),
    ApiPrototype("FindWindowA", "HWND", (("LPCSTR", "pszClassName"), ("LPCSTR", "pszWindowName"))),
    ApiPrototype("FindWindowW", "HWND", (("LPCWSTR", "pwzClassName"), ("LPCWSTR", "pwzWindowName"))),
    ApiPrototype("SendMessageA", "LRESULT", (("HWND", "hWnd"), ("UINT", "uMsg"), ("WPARAM", "wParam"), ("LPARAM", "lParam"))),
    ApiPrototype("SendMessageW", "LRESULT", (("HWND", "hWnd"), ("UINT", "uMsg"), ("WPARAM", "wParam"), ("LPARAM", "lParam"))),
    ApiPrototype("PostMessageA", "BOOL", (("HWND", "hWnd"), ("UINT", "uMsg"), ("WPARAM", "wParam"), ("LPARAM", "lParam"))),
    ApiPrototype("PostMessageW", "BOOL", (("HWND", "hWnd"), ("UINT", "uMsg"), ("WPARAM", "wParam"), ("LPARAM", "lParam"))),
    ApiPrototype("GetDlgItem", "HWND", (("HWND", "hDlg"), ("int32_t", "nIDDlgItem"))),
    ApiPrototype("IsWindow", "BOOL", (("HWND", "hWnd"),)),
    ApiPrototype("ShellExecuteA", "HINSTANCE", (("HWND", "hWnd"), ("LPCSTR", "pszOp"), ("LPCSTR", "pszFile"), ("LPCSTR", "pszParams"), ("LPCSTR", "pszDir"), ("int32_t", "nShowCmd"))),
    ApiPrototype("ShellExecuteW", "HINSTANCE", (("HWND", "hWnd"), ("LPCWSTR", "pwzOp"), ("LPCWSTR", "pwzFile"), ("LPCWSTR", "pwzParams"), ("LPCWSTR", "pwzDir"), ("int32_t", "nShowCmd"))),
)

API_PROTOTYPE_DB: dict[str, ApiPrototype] = {}
for _p in _RAW_PROTOTYPES:
    _norm_k = api_models.normalize_api_name(_p.name)
    API_PROTOTYPE_DB[_norm_k] = _p
    if _norm_k.startswith("nt") and len(_norm_k) > 2:
        _zw_name = "Zw" + _p.name[2:]
        API_PROTOTYPE_DB["zw" + _norm_k[2:]] = ApiPrototype(_zw_name, _p.return_type, _p.params, _p.calling_conv)


def lookup_api_prototype(api_name: str) -> ApiPrototype | None:
    """Case-insensitive normalized lookup stripping ``dll!`` prefix, ``__imp_``, and ``@N`` suffix."""
    key = api_models.normalize_api_name(api_name)
    if not key:
        return None
    hit = API_PROTOTYPE_DB.get(key)
    if hit is not None:
        return hit
    if key.startswith("zw") and len(key) > 2:
        return API_PROTOTYPE_DB.get("nt" + key[2:])
    return None


# ---------------------------------------------------------------------------
# 3. Struct Layout & VMT Definitions (`StructField`, `StructDef`, `FunctionTypeInfo`)
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class StructField:
    offset: int
    name: str
    c_type: CType
    size: int
    is_padding: bool = False
    comment: str = ""
    raw_decl_override: str | None = None

    def format_c_member(self, *, ptr_bits: int = 32) -> str:
        cmt = f" /* +0x{self.offset:X}" + (f" ({self.comment})" if self.comment else "") + " */"
        if self.raw_decl_override:
            return f"    {self.raw_decl_override};{cmt}"
        return f"    {self.c_type.format_decl(self.name, fallback_bits=ptr_bits)};{cmt}"

    def to_dict(self, *, ptr_bits: int = 32) -> dict[str, Any]:
        return {
            "offset": f"0x{self.offset:X}",
            "offset_int": self.offset,
            "name": self.name,
            "c_type": self.raw_decl_override or self.c_type.render(fallback_bits=ptr_bits),
            "size": self.size,
            "is_padding": self.is_padding,
            "comment": self.comment,
        }


@dataclass
class StructDef:
    name: str
    fields: list[StructField] = field(default_factory=list)
    ptr_bits: int = 32
    is_vtable: bool = False

    def padded_fields(self) -> list[StructField]:
        """Return offset-sorted fields interleaved with ``uint8_t _pad_0x...[...]`` gap fillers."""
        ordered = sorted(self.fields, key=lambda f: (f.offset, -f.size))
        out: list[StructField] = []
        cursor = 0
        for fld in ordered:
            if fld.offset < cursor:
                continue
            if fld.offset > cursor:
                gap = fld.offset - cursor
                pad_t = CType.array_of(CType.prim("uint8_t"), gap)
                out.append(
                    StructField(
                        offset=cursor,
                        name=f"_pad_0x{cursor:X}",
                        c_type=pad_t,
                        size=gap,
                        is_padding=True,
                    )
                )
            out.append(fld)
            cursor = fld.offset + max(1, fld.size)
        return out

    @property
    def total_size(self) -> int:
        pf = self.padded_fields()
        return (pf[-1].offset + max(1, pf[-1].size)) if pf else 0

    def format_c_decl(self) -> str:
        pf = self.padded_fields()
        lines = [f"typedef struct {self.name} {{"]
        if not pf:
            lines.append("    uint8_t _opaque[1];")
        else:
            for fld in pf:
                lines.append(fld.format_c_member(ptr_bits=self.ptr_bits))
        lines.append(f"}} {self.name};")
        return "\n".join(lines)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "total_size": self.total_size,
            "is_vtable": self.is_vtable,
            "fields": [f.to_dict(ptr_bits=self.ptr_bits) for f in self.padded_fields()],
            "c_decl": self.format_c_decl(),
        }


@dataclass
class FunctionTypeInfo:
    func_name: str
    calling_conv: str
    return_type: CType
    params: list[tuple[CType, str, str]]  # (ctype, semantic_name, orig_var)
    var_types: dict[str, CType] = field(default_factory=dict)
    var_names: dict[str, str] = field(default_factory=dict)
    structs: list[StructDef] = field(default_factory=list)
    struct_ptr_vars: dict[str, str] = field(default_factory=dict)  # orig_var -> struct_name
    # addr_operand_key -> (base_orig_var, field_name, offset)
    field_access_map: dict[str, tuple[str, str, int]] = field(default_factory=dict)
    # addr_operand_key -> (base_orig_var, index_operand, stride)
    array_index_exprs: dict[str, tuple[str, Any, int]] = field(default_factory=dict)
    array_vars: dict[str, dict[str, Any]] = field(default_factory=dict)
    string_literals: dict[int, dict[str, Any]] = field(default_factory=dict)
    const_annotations: dict[int, str] = field(default_factory=dict)
    ptr_bits: int = 32

    def prototype(self) -> str:
        ret_s = self.return_type.render(fallback_bits=self.ptr_bits)
        if self.params:
            args_s = ", ".join(ct.format_decl(sem_nm, fallback_bits=self.ptr_bits) for ct, sem_nm, _orig in self.params)
        else:
            args_s = "void"
        return f"{ret_s} {self.calling_conv} {self.func_name}({args_s})"

    def is_var_signed(self, var_or_const: Any) -> bool:
        if isinstance(var_or_const, str) and var_or_const in self.var_types:
            return self.var_types[var_or_const].is_signed and not self.var_types[var_or_const].is_pointer_like
        return False

    def to_dict(self) -> dict[str, Any]:
        param_origs = {orig for _, _, orig in self.params}
        locals_out: dict[str, dict[str, str]] = {}
        for orig_v, ct in sorted(self.var_types.items()):
            if orig_v in param_origs:
                continue
            locals_out[orig_v] = {
                "name": self.var_names.get(orig_v, orig_v),
                "c_type": ct.render(fallback_bits=self.ptr_bits),
            }
        return {
            "func_name": self.func_name,
            "calling_conv": self.calling_conv,
            "return_type": self.return_type.render(fallback_bits=self.ptr_bits),
            "params": [
                {
                    "name": sem_nm,
                    "orig_var": orig_v,
                    "c_type": ct.render(fallback_bits=self.ptr_bits),
                }
                for ct, sem_nm, orig_v in self.params
            ],
            "prototype": self.prototype(),
            "locals": locals_out,
            "structs": [s.to_dict() for s in self.structs],
            "const_annotations": [
                {"value": f"0x{k:X}", "annotation": v}
                for k, v in sorted(self.const_annotations.items())
            ],
            "const_annotations_map": {f"0x{k:X}": v for k, v in sorted(self.const_annotations.items())},
            "string_literals": {f"0x{k:X}": dict(v) for k, v in sorted(self.string_literals.items())},
            "array_vars": {self.var_names.get(k, k): dict(v) for k, v in sorted(self.array_vars.items())},
            "var_names": dict(self.var_names),
        }


# ---------------------------------------------------------------------------
# 4. Win32 Constant, NTSTATUS, IOCTL (`CTL_CODE`), & `.rdata` String Enrichers
# ---------------------------------------------------------------------------
_NTSTATUS_NAMES: dict[int, str] = {
    0x00000103: "STATUS_PENDING",
    0x40000000: "STATUS_OBJECT_NAME_EXISTS",
    0x80000003: "STATUS_BREAKPOINT",
    0x80000004: "STATUS_SINGLE_STEP",
    0x80000005: "STATUS_BUFFER_OVERFLOW",
    0x80000006: "STATUS_NO_MORE_FILES",
    0xC0000001: "STATUS_UNSUCCESSFUL",
    0xC0000002: "STATUS_NOT_IMPLEMENTED",
    0xC0000003: "STATUS_INVALID_INFO_CLASS",
    0xC0000004: "STATUS_INFO_LENGTH_MISMATCH",
    0xC0000005: "STATUS_ACCESS_VIOLATION",
    0xC0000008: "STATUS_INVALID_HANDLE",
    0xC000000D: "STATUS_INVALID_PARAMETER",
    0xC000000F: "STATUS_NO_SUCH_FILE",
    0xC0000017: "STATUS_NO_MEMORY",
    0xC0000022: "STATUS_ACCESS_DENIED",
    0xC0000023: "STATUS_BUFFER_TOO_SMALL",
    0xC0000034: "STATUS_OBJECT_NAME_NOT_FOUND",
    0xC0000035: "STATUS_OBJECT_NAME_COLLISION",
    0xC000003A: "STATUS_OBJECT_PATH_NOT_FOUND",
    0xC0000043: "STATUS_SHARING_VIOLATION",
    0xC00000BB: "STATUS_NOT_SUPPORTED",
    0xC0000135: "STATUS_DLL_NOT_FOUND",
    0xC0000139: "STATUS_ENTRYPOINT_NOT_FOUND",
    0xC0000353: "STATUS_PORT_NOT_SET",
}

_PAGE_PROTECT_FLAGS: dict[int, str] = {
    0x01: "PAGE_NOACCESS",
    0x02: "PAGE_READONLY",
    0x04: "PAGE_READWRITE",
    0x08: "PAGE_WRITECOPY",
    0x10: "PAGE_EXECUTE",
    0x20: "PAGE_EXECUTE_READ",
    0x40: "PAGE_EXECUTE_READWRITE",
    0x80: "PAGE_EXECUTE_WRITECOPY",
}

_MEM_ALLOC_FLAGS: dict[int, str] = {
    0x1000: "MEM_COMMIT",
    0x2000: "MEM_RESERVE",
    0x3000: "MEM_COMMIT|MEM_RESERVE",
    0x4000: "MEM_DECOMMIT",
    0x8000: "MEM_RELEASE",
}

_GENERIC_ACCESS_FLAGS: dict[int, str] = {
    0x80000000: "GENERIC_READ",
    0x40000000: "GENERIC_WRITE",
    0x20000000: "GENERIC_EXECUTE",
    0x10000000: "GENERIC_ALL",
    0xC0000000: "GENERIC_READ|GENERIC_WRITE",
    0xE0000000: "GENERIC_READ|GENERIC_WRITE|GENERIC_EXECUTE",
}

_HKEY_ROOTS: dict[int, str] = {
    0x80000000: "HKEY_CLASSES_ROOT",
    0x80000001: "HKEY_CURRENT_USER",
    0x80000002: "HKEY_LOCAL_MACHINE",
    0x80000003: "HKEY_USERS",
}

_WM_MESSAGES: dict[int, str] = {
    0x0001: "WM_CREATE",
    0x0002: "WM_DESTROY",
    0x000C: "WM_SETTEXT",
    0x000D: "WM_GETTEXT",
    0x0010: "WM_CLOSE",
    0x0012: "WM_QUIT",
    0x004A: "WM_COPYDATA",
    0x0100: "WM_KEYDOWN",
    0x0101: "WM_KEYUP",
    0x0102: "WM_CHAR",
    0x0111: "WM_COMMAND",
    0x0112: "WM_SYSCOMMAND",
}

_IOCTL_DEVICES: dict[int, str] = {
    0x0004: "FILE_DEVICE_CONTROLLER",
    0x0007: "FILE_DEVICE_DISK",
    0x0008: "FILE_DEVICE_DISK_FILE_SYSTEM",
    0x0009: "FILE_DEVICE_FILE_SYSTEM",
    0x000B: "FILE_DEVICE_KEYBOARD",
    0x000F: "FILE_DEVICE_MOUSE",
    0x0012: "FILE_DEVICE_NETWORK",
    0x0014: "FILE_DEVICE_NULL",
    0x0022: "FILE_DEVICE_UNKNOWN",
    0x002D: "FILE_DEVICE_MASS_STORAGE",
    0x0039: "FILE_DEVICE_KSEC",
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
    "FILE_READ_ACCESS|FILE_WRITE_ACCESS",
)


def decode_win32_ioctl(code: int) -> str:
    """Decode a 32-bit Windows ``CTL_CODE(DeviceType, Function, Method, Access)`` constant."""
    u32 = int(code) & 0xFFFFFFFF
    dev = (u32 >> 16) & 0xFFFF
    acc = (u32 >> 14) & 0x3
    fn_num = (u32 >> 2) & 0xFFF
    meth = u32 & 0x3
    dev_s = _IOCTL_DEVICES.get(dev, f"0x{dev:X}")
    return f"CTL_CODE({dev_s}, 0x{fn_num:X}, {_IOCTL_METHODS[meth]}, {_IOCTL_ACCESS[acc]})"


def _escape_c_string(text: str) -> str:
    out: list[str] = []
    for ch in text:
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif 0x20 <= ord(ch) <= 0x7E:
            out.append(ch)
        else:
            out.append(f"\\x{ord(ch):02X}")
    return "".join(out)


def try_extract_rdata_string(ctx: core.AnalysisContext, va: int, *, max_chars: int = 128) -> dict[str, Any] | None:
    """Safely probe ``va`` inside ``ctx.image`` for a printable NUL-terminated ASCII or UTF-16LE string."""
    if va < 0x1000:
        return None
    sample = ctx.sample
    rva: int | None = None
    for base_cand in (ctx.effective_base, sample.base):
        if base_cand <= va < base_cand + sample.size_of_image:
            rva = va - base_cand
            break
    if rva is None or rva < 0x100:
        return None

    sec = sample.section_of(rva)
    # Only extract strings from read-only/data sections (or non-code regions) to avoid misinterpreting x86 opcodes
    if sec is not None and sec.name.lower() in (".text", "code") and not sec.name_is_anomalous:
        # Allow `.text` only if string is >= 5 printable chars and contains no common prologue bytes
        min_len_req = 5
    elif sec is not None and sec.name_is_anomalous:
        min_len_req = 5
    else:
        min_len_req = 3

    raw = ctx.image.read(rva, (max_chars + 1) * 2)
    if not raw or len(raw) < 4:
        return None

    # 1. Probe UTF-16LE (`c0 00 c1 00 ... 00 00`)
    if len(raw) >= 6 and raw[1] == 0 and raw[0] != 0:
        w_chars: list[str] = []
        printable_w = 0
        found_wnul = False
        for off in range(0, min(len(raw) - 1, max_chars * 2 + 2), 2):
            u16 = raw[off] | (raw[off + 1] << 8)
            if u16 == 0:
                found_wnul = True
                break
            if u16 in (9, 10, 13) or (0x20 <= u16 <= 0x7E):
                printable_w += 1
                w_chars.append(chr(u16))
            elif 0xA0 <= u16 <= 0xFFFD and (u16 >> 8) != 0xCC:
                w_chars.append(chr(u16))
            else:
                w_chars.clear()
                break
        if found_wnul and len(w_chars) >= min_len_req and (printable_w / len(w_chars)) >= 0.9:
            txt_w = "".join(w_chars)
            return {
                "kind": "utf16le",
                "text": txt_w,
                "c_literal": f'L"{_escape_c_string(txt_w)}"',
            }

    # 2. Probe ASCII C-string (`c0 c1 ... 00`)
    nul_idx = raw.find(0)
    if min_len_req <= nul_idx <= max_chars:
        chunk = raw[:nul_idx]
        printable_a = sum(1 for b in chunk if b in (9, 10, 13) or 0x20 <= b <= 0x7E)
        if (printable_a / len(chunk)) >= 0.92 and all(b in (9, 10, 13) or 0x20 <= b <= 0x7E for b in chunk):
            txt_a = chunk.decode("ascii", errors="ignore")
            return {
                "kind": "ascii",
                "text": txt_a,
                "c_literal": f'"{_escape_c_string(txt_a)}"',
            }
    return None


# ---------------------------------------------------------------------------
# 5. Whole-Function Type, Struct, Array & Naming Pass (`infer_function_types`)
# ---------------------------------------------------------------------------
_STACK_BASE_NAMES: frozenset[str] = frozenset({
    "esp_0", "rsp_0", "ebp_0", "rbp_0", "esp", "rsp", "ebp", "rbp",
})


def _insn_uses_safe(ins: optimizer.VirInsn) -> set[str]:
    if ins.op == "SWITCH":
        return {ins.args[0]} if (ins.args and isinstance(ins.args[0], str)) else set()
    if ins.op == "INTRINSIC":
        return {a for a in ins.args if isinstance(a, str)}
    return ins.uses()


def _sanitize_c_ident(raw: str) -> str:
    cleaned = re.sub(r"[^0-9a-zA-Z_]", "_", raw.strip())
    if not cleaned:
        return "v_tmp"
    if cleaned[0].isdigit():
        cleaned = "v_" + cleaned
    if cleaned in _C_KEYWORDS:
        cleaned = cleaned + "_v"
    return cleaned


def _return_semantic_hint(api_norm: str, ret_ct: CType) -> str | None:
    if "file" in api_norm and ret_ct.typedef_alias == "HANDLE":
        return "hFile"
    if "mutex" in api_norm and ret_ct.typedef_alias == "HANDLE":
        return "hMutex"
    if "event" in api_norm and ret_ct.typedef_alias == "HANDLE":
        return "hEvent"
    if "process" in api_norm and ret_ct.typedef_alias == "HANDLE":
        return "hProcess"
    if "thread" in api_norm and ret_ct.typedef_alias == "HANDLE":
        return "hThread"
    if "heap" in api_norm and ret_ct.typedef_alias == "HANDLE":
        return "hHeap"
    if ret_ct.typedef_alias == "HANDLE":
        return "hHandle"
    if ret_ct.typedef_alias in ("HMODULE", "HINSTANCE"):
        return "hModule"
    if ret_ct.typedef_alias == "HWND":
        return "hWnd"
    if ret_ct.typedef_alias == "HKEY":
        return "hKey"
    if ret_ct.typedef_alias == "HINTERNET":
        return "hNet"
    if ret_ct.typedef_alias == "SOCKET":
        return "sock"
    if ret_ct.typedef_alias == "NTSTATUS":
        return "status"
    if ret_ct.typedef_alias == "HRESULT":
        return "hr"
    if ret_ct.typedef_alias == "LSTATUS":
        return "lStatus"
    if ret_ct.typedef_alias == "BOOL":
        return "bOk"
    if api_norm in ("strlen", "lstrlena", "strnlen", "strnlen_s", "wcslen", "lstrlenw", "wcsnlen", "wcsnlen_s"):
        return "nLen"
    if api_norm in ("getlasterror", "rtlgetlastwin32error"):
        return "dwErr"
    if api_norm in ("virtualalloc", "virtualallocex", "heapalloc", "rtlallocateheap", "malloc", "calloc", "realloc", "mapviewoffile"):
        return "pBuf"
    if api_norm == "getprocaddress":
        return "pfnProc"
    if ret_ct.typedef_alias in ("LPSTR", "LPCSTR"):
        return "pszRes"
    if ret_ct.typedef_alias in ("LPWSTR", "LPCWSTR"):
        return "pwzRes"
    return None


def infer_function_types(
    fn: optimizer.VirFunction,
    *,
    ctx: core.AnalysisContext | None = None,
    vmt_rep: dict[str, Any] | None = None,
    callee_return_types: dict[str, str | CType] | None = None,
) -> FunctionTypeInfo:
    """Infer C types, structs, VMT layouts, arrays, string literals, and semantic names for ``fn``."""
    is_64 = fn.arch is core.Arch.X64
    ptr_bits = 64 if is_64 else 32
    full_mask = (1 << ptr_bits) - 1

    var_types: dict[str, CType] = {}
    name_hints: dict[str, tuple[int, str]] = {}  # orig_var -> (priority, suggested_name)
    def_map: dict[str, optimizer.VirInsn] = {}
    all_vars_order: list[str] = []
    seen_vars: set[str] = set()

    def _touch_var(v: str, default_bits: int = ptr_bits) -> None:
        if v not in seen_vars:
            seen_vars.add(v)
            all_vars_order.append(v)
        if v not in var_types:
            var_types[v] = CType.unknown(default_bits)

    def _refine(v: str, ct: CType) -> None:
        _touch_var(v, ct.bits or ptr_bits)
        var_types[v] = meet_type(var_types[v], ct, ptr_bits=ptr_bits)

    def _hint_name(v: str, suggested: str, priority: int) -> None:
        if not suggested or v in _STACK_BASE_NAMES:
            return
        cur = name_hints.get(v)
        if cur is None or priority > cur[0]:
            name_hints[v] = (priority, suggested)

    # 1. Index definitions & live-in `*_0` entry parameters (excluding locally defined `*_0` SSA vars)
    all_defined: set[str] = {ins.dst for blk in fn.blocks for ins in blk.insns if ins.dst}
    entry_used: set[str] = set()
    defined_in_entry: set[str] = set()
    for blk_idx, blk in enumerate(fn.blocks):
        for ins in blk.insns:
            if ins.op == "PHI":
                if blk_idx == 0:
                    for pred_b, val_p in ins.args:
                        if isinstance(val_p, str):
                            _touch_var(val_p, ins.bits or ptr_bits)
                            if (
                                val_p.endswith("_0")
                                and pred_b == "__entry__"
                                and val_p not in defined_in_entry
                            ):
                                entry_used.add(val_p)
                            elif val_p.endswith("_0") and val_p not in all_defined:
                                entry_used.add(val_p)
                    if ins.dst:
                        _touch_var(ins.dst, ins.bits or ptr_bits)
                        def_map[ins.dst] = ins
                        defined_in_entry.add(ins.dst)
                else:
                    if ins.dst:
                        _touch_var(ins.dst, ins.bits or ptr_bits)
                        def_map[ins.dst] = ins
                    for u in _insn_uses_safe(ins):
                        _touch_var(u, ins.bits or ptr_bits)
                        if u.endswith("_0") and u not in all_defined:
                            entry_used.add(u)
                continue

            for u in _insn_uses_safe(ins):
                _touch_var(u, ins.bits or ptr_bits)
                if u.endswith("_0") and (
                    u not in all_defined or (blk_idx == 0 and u not in defined_in_entry)
                ):
                    entry_used.add(u)
            if ins.dst:
                _touch_var(ins.dst, ins.bits or ptr_bits)
                def_map[ins.dst] = ins
                if blk_idx == 0:
                    defined_in_entry.add(ins.dst)

    def _resolve_root_var(op_v: Any, max_hops: int = 6) -> Any:
        cur = op_v
        for _ in range(max_hops):
            if not isinstance(cur, str):
                return cur
            d_ins = def_map.get(cur)
            if d_ins is not None and d_ins.op == "ASSIGN" and len(d_ins.args) == 1:
                nxt = d_ins.args[0]
                if nxt != cur:
                    cur = nxt
                    continue
            break
        return cur

    # 2. Binary `.rdata`/`.data` String & Constant Enrichment + API Signature Propagation
    string_literals: dict[int, dict[str, Any]] = {}
    const_annotations: dict[int, str] = {}

    def _probe_const_string(val: int) -> dict[str, Any] | None:
        uval = val & full_mask
        if uval in string_literals:
            return string_literals[uval]
        if ctx is not None and uval >= 0x1000:
            hit = try_extract_rdata_string(ctx, uval)
            if hit is not None:
                string_literals[uval] = hit
                return hit
        return None

    def _annotate_const(val: int, *, role: str = "", peer_type: CType | None = None) -> None:
        uval = val & full_mask
        u32 = uval & 0xFFFFFFFF
        if uval in string_literals:
            return
        if role == "ioctl":
            const_annotations[uval] = decode_win32_ioctl(u32)
            return
        if role == "page_protect" and u32 in _PAGE_PROTECT_FLAGS:
            const_annotations[uval] = _PAGE_PROTECT_FLAGS[u32]
            return
        if role == "mem_alloc" and u32 in _MEM_ALLOC_FLAGS:
            const_annotations[uval] = _MEM_ALLOC_FLAGS[u32]
            return
        if role == "desired_access" and u32 in _GENERIC_ACCESS_FLAGS:
            const_annotations[uval] = _GENERIC_ACCESS_FLAGS[u32]
            return
        if role == "hkey" and u32 in _HKEY_ROOTS:
            const_annotations[uval] = _HKEY_ROOTS[u32]
            return
        if role == "wm_msg" and u32 in _WM_MESSAGES:
            const_annotations[uval] = _WM_MESSAGES[u32]
            return
        if peer_type is not None:
            if peer_type.typedef_alias == "HANDLE" and uval in (0xFFFFFFFF, 0xFFFFFFFFFFFFFFFF):
                const_annotations[uval] = "INVALID_HANDLE_VALUE"
                return
            if peer_type.typedef_alias == "NTSTATUS" and u32 in _NTSTATUS_NAMES:
                const_annotations[uval] = _NTSTATUS_NAMES[u32]
                return
        # Unambiguous high-entropy 32-bit NTSTATUS / GENERIC / IOCTL constants
        if u32 in _NTSTATUS_NAMES and (u32 & 0xC0000000) in (0x80000000, 0xC0000000):
            const_annotations.setdefault(uval, _NTSTATUS_NAMES[u32])
        elif u32 in _GENERIC_ACCESS_FLAGS:
            const_annotations.setdefault(uval, _GENERIC_ACCESS_FLAGS[u32])
        elif ((u32 >> 16) & 0xFFFF) == 0x0022 and 0x800 <= ((u32 >> 2) & 0xFFF) <= 0xFFF:
            const_annotations.setdefault(uval, decode_win32_ioctl(u32))

    # Scan constants for `.rdata` strings and API call signatures
    for blk in fn.blocks:
        for ins in blk.insns:
            for a_op in ins.args:
                if isinstance(a_op, int) and a_op >= 0x1000:
                    s_hit = _probe_const_string(a_op)
                    if s_hit is not None and ins.op == "ASSIGN" and ins.dst:
                        _refine(ins.dst, CType.win32("LPCWSTR" if s_hit["kind"] == "utf16le" else "LPCSTR", ptr_bits=ptr_bits))

            if ins.op == "CALL_EXT" and ins.args:
                api_raw = str(ins.args[0])
                api_norm = api_models.normalize_api_name(api_raw)
                c_args = ins.args[1:]
                proto = lookup_api_prototype(api_raw)
                if proto is not None:
                    ret_ct = parse_c_type(proto.return_type, ptr_bits=ptr_bits)
                    if ins.dst and ret_ct.base != "void":
                        _refine(ins.dst, ret_ct)
                        r_hint = _return_semantic_hint(api_norm, ret_ct)
                        if r_hint:
                            _hint_name(ins.dst, r_hint, 7)

                    for p_idx, a_val in enumerate(c_args):
                        if p_idx >= len(proto.params):
                            break
                        p_ty_s, p_sem_nm = proto.params[p_idx]
                        p_ct = parse_c_type(p_ty_s, ptr_bits=ptr_bits)
                        if isinstance(a_val, str):
                            _refine(a_val, p_ct)
                            _hint_name(a_val, p_sem_nm, 8 if a_val in entry_used else 6)
                            root_a = _resolve_root_var(a_val)
                            if isinstance(root_a, str) and root_a != a_val:
                                _refine(root_a, p_ct)
                                _hint_name(root_a, p_sem_nm, 7 if root_a in entry_used else 5)
                        elif isinstance(a_val, int):
                            _probe_const_string(a_val)
                            if "iocontrolcode" in p_sem_nm.lower():
                                _annotate_const(a_val, role="ioctl")
                            elif "protect" in p_sem_nm.lower():
                                _annotate_const(a_val, role="page_protect")
                            elif "allocationtype" in p_sem_nm.lower() or "freetype" in p_sem_nm.lower():
                                _annotate_const(a_val, role="mem_alloc")
                            elif "desiredaccess" in p_sem_nm.lower():
                                _annotate_const(a_val, role="desired_access")
                            elif p_ty_s == "HKEY":
                                _annotate_const(a_val, role="hkey")
                            elif p_sem_nm == "uMsg":
                                _annotate_const(a_val, role="wm_msg")
                            else:
                                _annotate_const(a_val, peer_type=p_ct)
                elif callee_return_types and ins.dst:
                    cal_t = callee_return_types.get(api_raw) or callee_return_types.get(api_norm)
                    if cal_t is not None:
                        ct_cal = cal_t if isinstance(cal_t, CType) else parse_c_type(str(cal_t), ptr_bits=ptr_bits)
                        if ct_cal.base != "void":
                            _refine(ins.dst, ct_cal)

    # 3. Struct Layout & Strided Array Recognition from `LOAD` / `STORE` / `CALL_VMT`
    def _decompose_addr(addr_op: Any) -> tuple[str, Any, int, int] | None:
        """Decompose ``addr_op`` into either:
          - ``('field', base_var, offset_int, 0)`` for ``base + const_off``
          - ``('array', base_var, index_op, stride)`` for ``base + idx * stride``
        """
        if not isinstance(addr_op, str):
            return None
        root = _resolve_root_var(addr_op)
        if not isinstance(root, str):
            return None
        if root in _STACK_BASE_NAMES:
            return None
        d_ins = def_map.get(root)
        if d_ins is None or d_ins.op != "BINOP" or len(d_ins.args) < 2:
            return ("field", root, 0, 0)

        op = d_ins.subop
        lhs, rhs = d_ins.args[0], d_ins.args[1]

        def _extract_scaled_idx(term: Any) -> tuple[Any, int] | None:
            t_r = _resolve_root_var(term)
            if not isinstance(t_r, str):
                return None
            ti = def_map.get(t_r)
            if ti is not None and ti.op == "BINOP" and len(ti.args) == 2:
                if ti.subop == "*" and isinstance(ti.args[1], int) and ti.args[1] in (1, 2, 4, 8):
                    return (_resolve_root_var(ti.args[0]), int(ti.args[1]))
                if ti.subop == "*" and isinstance(ti.args[0], int) and ti.args[0] in (1, 2, 4, 8):
                    return (_resolve_root_var(ti.args[1]), int(ti.args[0]))
                if ti.subop == "<<" and isinstance(ti.args[1], int) and ti.args[1] in (0, 1, 2, 3):
                    return (_resolve_root_var(ti.args[0]), 1 << int(ti.args[1]))
            return None

        if op in ("+", "-"):
            # Constant offset `base +/- off` (including chained `(base + c1) + c2`)
            if isinstance(rhs, int):
                off1 = rhs if op == "+" else -rhs
                sub_d = _decompose_addr(lhs)
                if sub_d is not None and sub_d[0] == "field":
                    tot_off = (sub_d[2] + off1) & full_mask
                    if tot_off > (full_mask >> 1):
                        tot_off = tot_off - (1 << ptr_bits)
                    return ("field", sub_d[1], tot_off, 0)
                base_c = _resolve_root_var(lhs)
                if isinstance(base_c, str) and base_c not in _STACK_BASE_NAMES:
                    return ("field", base_c, off1, 0)
            if op == "+" and isinstance(lhs, int):
                base_c = _resolve_root_var(rhs)
                if isinstance(base_c, str) and base_c not in _STACK_BASE_NAMES:
                    return ("field", base_c, lhs, 0)

            # Scaled index `base + idx * stride` (or `idx * stride + base`)
            if op == "+":
                sc_r = _extract_scaled_idx(rhs)
                if sc_r is not None:
                    base_c = _resolve_root_var(lhs)
                    if isinstance(base_c, str) and base_c not in _STACK_BASE_NAMES:
                        return ("array", base_c, sc_r[0], sc_r[1])
                sc_l = _extract_scaled_idx(lhs)
                if sc_l is not None:
                    base_c = _resolve_root_var(rhs)
                    if isinstance(base_c, str) and base_c not in _STACK_BASE_NAMES:
                        return ("array", base_c, sc_l[0], sc_l[1])
                # Unscaled byte array `base + idx` where both are variables
                b_l = _resolve_root_var(lhs)
                b_r = _resolve_root_var(rhs)
                if isinstance(b_l, str) and isinstance(b_r, str) and b_l not in _STACK_BASE_NAMES and b_r not in _STACK_BASE_NAMES:
                    # Prefer entry pointer or known pointer as `base`, loop counter/index as `idx`
                    if var_types.get(b_r, CType.unknown()).is_pointer_like and not var_types.get(b_l, CType.unknown()).is_pointer_like:
                        return ("array", b_r, b_l, 1)
                    if b_r in entry_used and b_l not in entry_used:
                        return ("array", b_r, b_l, 1)
                    return ("array", b_l, b_r, 1)

        return ("field", root, 0, 0)

    # Collect field & array observations
    # base_var -> {offset: {"bits": set[int], "linked_vars": list[str]}}
    struct_obs: dict[str, dict[int, dict[str, Any]]] = {}
    vmt_slots_by_base: dict[str, set[int]] = {}
    raw_field_sites: list[tuple[str, str, int, int, str | None]] = []  # (addr_var, base_var, off, bits, val_var)
    array_index_exprs: dict[str, tuple[str, Any, int]] = {}
    array_vars: dict[str, dict[str, Any]] = {}

    for blk in fn.blocks:
        for ins in blk.insns:
            if ins.op == "CALL_VMT" and len(ins.args) >= 2:
                this_root = _resolve_root_var(ins.args[0])
                if isinstance(this_root, str) and this_root not in _STACK_BASE_NAMES:
                    _hint_name(this_root, "this_ptr", 10)
                    slot_v = ins.args[1] if isinstance(ins.args[1], int) else 0
                    vmt_slots_by_base.setdefault(this_root, set()).add(int(slot_v))
                    struct_obs.setdefault(this_root, {}).setdefault(0, {"bits": {ptr_bits}, "vars": []})
            elif ins.op in ("LOAD", "STORE") and ins.args:
                addr_arg = ins.args[0]
                if not isinstance(addr_arg, str):
                    continue
                dec = _decompose_addr(addr_arg)
                if dec is None:
                    continue
                kind_d, base_v, off_or_idx, stride_v = dec
                w_bits = ins.bits or ptr_bits
                val_var = ins.dst if ins.op == "LOAD" else (ins.args[1] if len(ins.args) > 1 and isinstance(ins.args[1], str) else None)

                if kind_d == "array" and stride_v == max(1, w_bits // 8):
                    array_index_exprs[addr_arg] = (base_v, off_or_idx, stride_v)
                    elem_ct = CType.int_width(w_bits, signed=False)
                    if val_var and val_var in var_types and var_types[val_var].base != "unknown":
                        cand_e = var_types[val_var]
                        if cand_e.bits == w_bits and not cand_e.is_pointer_like:
                            elem_ct = cand_e
                    _refine(base_v, CType.pointer_to(elem_ct, ptr_bits=ptr_bits))
                    _hint_name(base_v, "pArr" if stride_v > 1 else "pBuf", 5)
                    if isinstance(off_or_idx, str):
                        _hint_name(off_or_idx, "idx", 5)
                        if val_var:
                            _refine(val_var, elem_ct)
                    array_vars[base_v] = {"elem_type": elem_ct.render(fallback_bits=w_bits), "stride": stride_v}
                elif kind_d == "field" and isinstance(off_or_idx, int) and 0 <= off_or_idx <= 0x4000:
                    rec = struct_obs.setdefault(base_v, {}).setdefault(off_or_idx, {"bits": set(), "vars": []})
                    rec["bits"].add(w_bits)
                    if val_var:
                        rec["vars"].append(val_var)
                    raw_field_sites.append((addr_arg, base_v, off_or_idx, w_bits, val_var))

    # Merge optional `vmt_rep` object layout onto `this_ptr` (`ecx_0`/`rcx_0` or `CALL_VMT` receiver)
    if isinstance(vmt_rep, dict):
        this_cand = next(iter(vmt_slots_by_base), None)
        if this_cand is None:
            def_this = "rcx_0" if is_64 else "ecx_0"
            if def_this in seen_vars or vmt_rep.get("object_layout"):
                this_cand = def_this
                _touch_var(this_cand, ptr_bits)
        if this_cand is not None:
            _hint_name(this_cand, "this_ptr", 10)
            v_slots = vmt_slots_by_base.setdefault(this_cand, set())
            for cs_d in vmt_rep.get("callsites") or []:
                if isinstance(cs_d, dict) and cs_d.get("slot_offset"):
                    try:
                        v_slots.add(int(str(cs_d["slot_offset"]), 0))
                    except ValueError:
                        pass
            for m_d in vmt_rep.get("methods") or []:
                if isinstance(m_d, dict):
                    for ds in m_d.get("dispatched_slots") or ():
                        try:
                            v_slots.add(int(str(ds).lstrip("+"), 0))
                        except ValueError:
                            pass
            obs_t = struct_obs.setdefault(this_cand, {})
            obs_t.setdefault(0, {"bits": {ptr_bits}, "vars": []})
            for fld_d in vmt_rep.get("object_layout") or []:
                if not isinstance(fld_d, dict):
                    continue
                f_off = fld_d.get("offset_int")
                if not isinstance(f_off, int) or not (0 <= f_off <= 0x4000):
                    continue
                widths = [int(w) * 8 if int(w) in (1, 2, 4, 8) else int(w) for w in (fld_d.get("access_widths") or [4])]
                w_pick = max((w for w in widths if w in (8, 16, 32, 64)), default=32)
                obs_t.setdefault(f_off, {"bits": set(), "vars": []})["bits"].add(w_pick)

    # 4. Signedness & Copy/PHI Type Propagation (3 fixed-point rounds)
    def _scan_ast_conds(nodes: list[dict[str, Any]]) -> list[tuple[Any, str, Any, int]]:
        found: list[tuple[Any, str, Any, int]] = []
        for nd in nodes:
            ce = nd.get("cond_expr")
            if isinstance(ce, dict):
                stack_ce = [ce]
                while stack_ce:
                    cur_c = stack_ce.pop()
                    if cur_c.get("kind") == "cmp":
                        found.append((cur_c.get("lhs"), str(cur_c.get("op") or "=="), cur_c.get("rhs"), int(cur_c.get("bits") or ptr_bits)))
                    elif cur_c.get("kind") == "logic":
                        if isinstance(cur_c.get("left"), dict):
                            stack_ce.append(cur_c["left"])
                        if isinstance(cur_c.get("right"), dict):
                            stack_ce.append(cur_c["right"])
            elif "op" in nd and "lhs" in nd and "rhs" in nd:
                found.append((nd["lhs"], str(nd["op"]), nd["rhs"], int(nd.get("bits") or ptr_bits)))
            for sub_k in ("then", "else", "body", "default"):
                if isinstance(nd.get(sub_k), list):
                    found.extend(_scan_ast_conds(nd[sub_k]))
            for cs in nd.get("cases") or []:
                if isinstance(cs, dict) and isinstance(cs.get("body"), list):
                    found.extend(_scan_ast_conds(cs["body"]))
        return found

    ast_conds = _scan_ast_conds(fn.structured_ast) if fn.structured_ast else []

    for _round in range(3):
        for blk in fn.blocks:
            for ins in blk.insns:
                if ins.op == "ASSIGN" and ins.dst and len(ins.args) == 1 and isinstance(ins.args[0], str):
                    src_v = ins.args[0]
                    merged = meet_type(var_types[ins.dst], var_types[src_v], ptr_bits=ptr_bits)
                    var_types[ins.dst] = merged
                    var_types[src_v] = merged
                elif ins.op == "PHI" and ins.dst:
                    acc_t = var_types[ins.dst]
                    for _pr, pv in ins.args:
                        if isinstance(pv, str) and pv in var_types:
                            acc_t = meet_type(acc_t, var_types[pv], ptr_bits=ptr_bits)
                    var_types[ins.dst] = acc_t
                    for _pr, pv in ins.args:
                        if isinstance(pv, str) and pv in var_types and not acc_t.is_struct:
                            var_types[pv] = meet_type(var_types[pv], acc_t, ptr_bits=ptr_bits)
                elif ins.op == "UNOP" and ins.subop == "neg" and ins.dst:
                    _refine(ins.dst, CType.int_width(ins.bits or ptr_bits, signed=True))
                    if ins.args and isinstance(ins.args[0], str):
                        _refine(ins.args[0], CType.int_width(ins.bits or ptr_bits, signed=True))
                elif ins.op == "INTRINSIC" and ins.subop == "sdiv_const" and ins.dst:
                    _refine(ins.dst, CType.int_width(ins.bits or ptr_bits, signed=True))
                    if ins.args and isinstance(ins.args[0], str):
                        _refine(ins.args[0], CType.int_width(ins.bits or ptr_bits, signed=True))
                elif ins.op == "BR_COND" and len(ins.args) >= 2:
                    rel_op = optimizer.normalize_rel_op(ins.subop)
                    l_op, r_op = ins.args[0], ins.args[1]
                    if rel_op in ("<s", "<=s", ">s", ">=s"):
                        st_s = CType.int_width(ins.bits or ptr_bits, signed=True)
                        for side in (l_op, r_op):
                            if isinstance(side, str) and not var_types[side].is_pointer_like:
                                _refine(side, st_s)
                    if isinstance(l_op, str) and isinstance(r_op, int):
                        _annotate_const(r_op, peer_type=var_types.get(l_op))
                    elif isinstance(r_op, str) and isinstance(l_op, int):
                        _annotate_const(l_op, peer_type=var_types.get(r_op))

        for l_c, op_c, r_c, bits_c in ast_conds:
            rop = optimizer.normalize_rel_op(op_c)
            if rop in ("<s", "<=s", ">s", ">=s"):
                st_s = CType.int_width(bits_c, signed=True)
                for side in (l_c, r_c):
                    if isinstance(side, str) and side in var_types and not var_types[side].is_pointer_like:
                        _refine(side, st_s)
            if isinstance(l_c, str) and isinstance(r_c, int):
                _annotate_const(r_c, peer_type=var_types.get(l_c))
            elif isinstance(r_c, str) and isinstance(l_c, int):
                _annotate_const(l_c, peer_type=var_types.get(r_c))

    # 5. Materialize Reconstructed `StructDef`s (and companion VMT vtable structs)
    structs: list[StructDef] = []
    struct_ptr_vars: dict[str, str] = {}
    field_access_map: dict[str, tuple[str, str, int]] = {}
    struct_idx = 0

    for base_v, off_dict in struct_obs.items():
        if base_v in array_vars and base_v not in vmt_slots_by_base:
            continue
        cur_bt = var_types.get(base_v, CType.unknown())
        if cur_bt.typedef_alias in ("LPCSTR", "LPSTR", "LPCWSTR", "LPWSTR"):
            continue
        is_vmt_host = base_v in vmt_slots_by_base
        has_struct_shape = is_vmt_host or len(off_dict) >= 2 or any(off > 0 for off in off_dict)
        if not has_struct_shape:
            # Single offset-0 dereference `*p` -> type `base_v` as typed scalar pointer!
            if 0 in off_dict:
                w0 = max(off_dict[0]["bits"]) if off_dict[0]["bits"] else 32
                elem0 = CType.int_width(w0, signed=False)
                for lv in off_dict[0]["vars"]:
                    if lv in var_types and var_types[lv].base != "unknown" and not var_types[lv].is_pointer_like:
                        elem0 = meet_type(elem0, var_types[lv], ptr_bits=ptr_bits)
                _refine(base_v, CType.pointer_to(elem0, ptr_bits=ptr_bits))
            continue

        st_prefix = re.sub(r"[^0-9a-zA-Z_]", "_", fn.name)
        st_name = f"{st_prefix}_this_t" if (is_vmt_host and struct_idx == 0) else f"{st_prefix}_obj_{struct_idx}_t"
        struct_idx += 1

        vtbl_name: str | None = None
        if is_vmt_host:
            vtbl_name = f"{st_name[:-2]}_vtbl_t"
            slots_sorted = sorted(vmt_slots_by_base.get(base_v) or {0})
            vt_fields: list[StructField] = []
            ptr_sz = ptr_bits // 8
            cc_vt = "__fastcall" if is_64 else "__thiscall"
            ret_vt = "uint64_t" if is_64 else "uint32_t"
            for sl_off in slots_sorted:
                vt_fields.append(
                    StructField(
                        offset=sl_off,
                        name=f"slot_0x{sl_off:X}",
                        c_type=CType.win32("PVOID", ptr_bits=ptr_bits),
                        size=ptr_sz,
                        raw_decl_override=f"{ret_vt} ({cc_vt} *slot_0x{sl_off:X})(void *this_ptr)",
                    )
                )
            structs.append(StructDef(name=vtbl_name, fields=vt_fields, ptr_bits=ptr_bits, is_vtable=True))

        st_fields: list[StructField] = []
        field_name_by_off: dict[int, tuple[str, CType]] = {}
        for off_k in sorted(off_dict):
            info_f = off_dict[off_k]
            if off_k == 0 and vtbl_name is not None:
                f_ct = CType.struct_ptr(vtbl_name, ptr_bits=ptr_bits)
                f_nm = "vtable"
                f_sz = ptr_bits // 8
            else:
                w_f = max(info_f["bits"]) if info_f["bits"] else 32
                f_sz = max(1, w_f // 8)
                f_ct = CType.int_width(w_f, signed=False)
                for lv in info_f["vars"]:
                    if lv in var_types and var_types[lv].bits == w_f:
                        f_ct = meet_type(f_ct, var_types[lv], ptr_bits=ptr_bits)
                f_nm = f"field_{off_k:X}"
            st_fields.append(StructField(offset=off_k, name=f_nm, c_type=f_ct, size=f_sz))
            field_name_by_off[off_k] = (f_nm, f_ct)
            for lv in info_f["vars"]:
                if off_k != 0 or vtbl_name is None:
                    _refine(lv, f_ct)

        structs.append(StructDef(name=st_name, fields=st_fields, ptr_bits=ptr_bits, is_vtable=False))
        struct_ptr_vars[base_v] = st_name
        _refine(base_v, CType.struct_ptr(st_name, ptr_bits=ptr_bits))
        if not is_vmt_host:
            _hint_name(base_v, "pObj", 6)

        for addr_v, site_base, site_off, _site_bits, _val_v in raw_field_sites:
            if site_base == base_v and site_off in field_name_by_off:
                field_access_map[addr_v] = (base_v, field_name_by_off[site_off][0], site_off)

    # Also propagate `struct_ptr_vars` across trivial `ASSIGN` copies (`p2 = this_ptr`)
    for v_nm, ins_d in def_map.items():
        if ins_d.op == "ASSIGN" and len(ins_d.args) == 1 and isinstance(ins_d.args[0], str):
            r_src = _resolve_root_var(ins_d.args[0])
            if isinstance(r_src, str) and r_src in struct_ptr_vars:
                struct_ptr_vars[v_nm] = struct_ptr_vars[r_src]
                var_types[v_nm] = CType.struct_ptr(struct_ptr_vars[r_src], ptr_bits=ptr_bits)

    # 6. Infer Return Type
    ret_insns = [ins for b in fn.blocks for ins in b.insns if ins.op == "RET"]
    if not ret_insns or all(len(r.args) == 0 for r in ret_insns):
        ret_type = CType.void()
    else:
        ret_type = CType.unknown(ptr_bits)
        for r_ins in ret_insns:
            if not r_ins.args:
                continue
            r_op = r_ins.args[0]
            if isinstance(r_op, str) and r_op in var_types:
                ret_type = meet_type(ret_type, var_types[r_op], ptr_bits=ptr_bits)
            elif isinstance(r_op, int):
                _annotate_const(r_op)
                if (r_op & 0xFFFFFFFF) in _NTSTATUS_NAMES and ((r_op & 0xC0000000) == 0xC0000000):
                    ret_type = meet_type(ret_type, CType.win32("NTSTATUS", ptr_bits=ptr_bits), ptr_bits=ptr_bits)
        if ret_type.base == "unknown":
            ret_type = CType.int_width(ptr_bits, signed=False)

    # 7. Assign Deterministic Collision-Free Semantic Variable Names & Parameter List
    canon_order = (
        ["rcx_0", "rdx_0", "r8_0", "r9_0", "rax_0", "rbx_0", "rsi_0", "rdi_0"]
        if is_64
        else ["ecx_0", "edx_0", "arg0_0", "arg1_0", "arg2_0", "arg3_0", "eax_0", "ebx_0", "esi_0", "edi_0"]
    )
    ordered_param_origs: list[str] = []
    rem_entry = set(entry_used) - set(_STACK_BASE_NAMES)
    for cand_p in canon_order:
        if cand_p in rem_entry:
            ordered_param_origs.append(cand_p)
            rem_entry.discard(cand_p)
    for extra_p in sorted(rem_entry):
        ordered_param_origs.append(extra_p)

    used_c_names: set[str] = {fn.name} | {s.name for s in structs}
    var_names: dict[str, str] = {}

    def _alloc_unique_name(base_nm: str) -> str:
        clean = _sanitize_c_ident(base_nm)
        if clean not in used_c_names:
            used_c_names.add(clean)
            return clean
        suffix = 2
        while f"{clean}_{suffix}" in used_c_names:
            suffix += 1
        picked = f"{clean}_{suffix}"
        used_c_names.add(picked)
        return picked

    params_out: list[tuple[CType, str, str]] = []
    for p_idx, orig_p in enumerate(ordered_param_origs):
        p_ct = var_types.get(orig_p, CType.unknown(ptr_bits))
        if p_ct.base == "unknown":
            p_ct = CType.int_width(ptr_bits, signed=False)
            var_types[orig_p] = p_ct
        if orig_p in name_hints:
            sug_p = name_hints[orig_p][1]
        elif orig_p in ("ecx_0", "rcx_0") and orig_p in struct_ptr_vars:
            sug_p = "this_ptr"
        else:
            sug_p = f"arg{p_idx + 1}" if orig_p.startswith("arg") else orig_p[:-2]
        sem_p = _alloc_unique_name(sug_p)
        var_names[orig_p] = sem_p
        params_out.append((p_ct, sem_p, orig_p))

    for orig_v in all_vars_order:
        if orig_v in var_names:
            continue
        if orig_v in _STACK_BASE_NAMES:
            var_names[orig_v] = orig_v
            continue
        v_ct = var_types.get(orig_v, CType.unknown(ptr_bits))
        if v_ct.base == "unknown":
            var_types[orig_v] = CType.int_width(v_ct.bits or ptr_bits, signed=False)
        if orig_v in name_hints:
            sug_v = name_hints[orig_v][1]
        elif orig_v.startswith("call_ret_"):
            sug_v = f"res_{orig_v.split('_')[-1]}"
        else:
            sug_v = orig_v
        var_names[orig_v] = _alloc_unique_name(sug_v)

    calling_conv = (
        "__fastcall"
        if is_64
        else (
            "__thiscall"
            if any(orig == "ecx_0" for _, _, orig in params_out)
            else ("__stdcall" if fn.ret_pop_bytes > 0 else "__cdecl")
        )
    )

    return FunctionTypeInfo(
        func_name=fn.name,
        calling_conv=calling_conv,
        return_type=ret_type,
        params=params_out,
        var_types=var_types,
        var_names=var_names,
        structs=structs,
        struct_ptr_vars=struct_ptr_vars,
        field_access_map=field_access_map,
        array_index_exprs=array_index_exprs,
        array_vars=array_vars,
        string_literals=string_literals,
        const_annotations=const_annotations,
        ptr_bits=ptr_bits,
    )
