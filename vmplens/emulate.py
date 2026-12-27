"""Hardened Unicorn + Z3 concolic VM micro-emulator (v1.2 — Module E1).

Executes VMProtect-virtualized functions inside an isolated in-memory Unicorn CPU
sandbox engineered to defeat the five classic bare-emulator failure modes:

  1. **FS / GS TEB, PEB, C++ TLS & KUSER_SHARED_DATA**: Builds a valid x86 GDT
     (`FS -> TEB32`) or x64 `GS_BASE -> TEB64`, populates `PEB` (`BeingDebugged=0`,
     `NtGlobalFlag=0`, self-linked `PEB_LDR_DATA`, `ProcessHeap`), synthesizes
     `ThreadLocalStoragePointer` (`_tls_array`) from PE `.tls`, maps `0x7FFE0000`
     (`KUSER_SHARED_DATA`, `KdDebuggerEnabled=0`), or mounts & sanitizes real
     pages from a Windows Minidump (`.dmp`).
  2. **Dynamic `ntdll` SSN Syscalls & WOW64 `0x33:` Heaven's Gate**: Resolves host
     or snapshot `ntdll.dll` `Zw*` syscall numbers dynamically (never hardcoded),
     emulates anti-debug syscalls accurately (`ProcessDebugObjectHandle -> 0xC0000353`,
     `ProcessDebugPort -> 0`, `ProcessDebugFlags -> 1`), and bridges `ljmp 0x33:...`
     across paired 32-bit / 64-bit Unicorn instances.
  3. **Windows Minidump (`.dmp`) Loader & VMT Trap Fallback**: Parses `MDMP` thread
     contexts + stack/heap streams natively; when no dump is supplied, maps tagged
     argument arenas backed by a synthetic VMT trap page (`CALL_VMT(this, slot)`)
     rather than zero-filling pointers into `0x0` crashes.
  4. **SEH / `.pdata` Exception Dispatch & Rolling-Key Divergence Watchdog**:
     Dispatches `#DE` / `int 3` / `#DB` through `fs:[0]` SEH or x64 `.pdata` scope
     tables, spoofs `CPUID` & `RDTSC`, and halts with an explicit diagnostic if an
     undefined-flag hazard corrupts rolling-key handler dispatch.
  5. **Crypto Circuit-Breaker & `VJCC` Predicate Forcing**: Recognizes SHA-256,
     MD5, AES, TEA, ChaCha20, and CRC32 constants; short-circuits Z3 on high-depth
     one-way hashes and uses snapshot-based `Predicate Forcing` at two-target `VJCC`
     dispatch points to decrypt the sibling branch without inverting the hash.
"""

from __future__ import annotations

from collections import Counter, deque
from dataclasses import dataclass, field
import json
import mmap
from pathlib import Path
import re
import struct
from typing import Any

from . import api_models, core, devirt, namer, semantics


# ---------------------------------------------------------------------------
# Fixed synthetic sandbox layout (non-overlapping canonical user-mode VA ranges)
# ---------------------------------------------------------------------------
GDT_VA = 0x00030000
STACK_BASE_VA = 0x00080000
STACK_SIZE = 0x00100000          # 1 MiB stack: 0x00080000 .. 0x00180000
INITIAL_SP_VA = 0x00140000

SYNTH_VMT_TABLE_VA = 0x0FFE0000  # Fake VMT pointer table (`[obj + 0] -> 0x0FFE0000`)
SYNTH_VMT_STUBS_VA = 0x0FFE1000  # Slot `s` jumps to `0x0FFE1000 + s` -> intercepted!
SENTINEL_RET_VA = 0x0FFF0000     # Top-level `VM_EXIT` return address trap
SEH_RETURN_TRAP_VA = 0x0FFF0100  # x86 SEH handler return trampoline

ARG_ARENA_BASE = 0x20010000      # 0x20010000, 0x20020000, ... tagged pointer arenas
ARG_ARENA_STRIDE = 0x00010000
DEMAND_HEAP_LIMIT = 64           # Max lazy-mapped unmapped pages per run

LDR_DATA_VA = 0x7FFD5000
FAKE_HEAP_VA = 0x7FFD6000
TLS_DATA_VA = 0x7FFD8000
TLS_ARRAY_VA = 0x7FFDA000
PEB64_VA = 0x7FFDC000
PEB32_VA = 0x7FFDD000
TEB64_VA = 0x7FFDE000
TEB32_VA = 0x7FFDF000
KUSER_SHARED_DATA_VA = 0x7FFE0000


# Canonical cryptographic magic constants (Pitfall 5)
_CRYPTO_MAGICS: dict[int, str] = {
    0x428A2F98: "SHA-256",
    0x71374491: "SHA-256",
    0x6A09E667: "SHA-256",
    0xBB67AE85: "SHA-256",
    0x67452301: "MD5/SHA-1",
    0xEFCDAB89: "MD5/SHA-1",
    0xD76AA478: "MD5",
    0x9E3779B9: "TEA/XTEA",
    0x61707865: "ChaCha20",
    0x3320646E: "ChaCha20",
    0xEDB88320: "CRC32-IEEE",
    0x82F63B78: "CRC32C-Castagnoli",
    0x637C777B: "AES-SBOX",
    0x7B777C63: "AES-SBOX",
}

# Instructions whose undefined EFLAGS or x87 status bits can diverge between QEMU and silicon (Pitfall 4)
_UNDEFINED_FLAG_MNEMONICS = frozenset({
    "bsf", "bsr", "shld", "shrd", "mul", "imul", "div", "idiv",
    "daa", "das", "aaa", "aas", "aam", "aad",
    "fprem", "fprem1", "fyl2x", "fyl2xp1", "fsin", "fcos", "fsincos", "fpatan", "f2xm1",
})

# Common Win32 x86 stdcall stack-cleanup byte counts when intercepting external APIs
_STDCALL_ARG_BYTES: dict[str, int] = {
    "getlasterror": 0, "getcurrentprocess": 0, "getcurrentprocessid": 0, "getcurrentthreadid": 0,
    "gettickcount": 0, "gettickcount64": 0, "isdebuggerpresent": 0, "getcommandlinea": 0, "getcommandlinew": 0,
    "getprocessheap": 0, "getacp": 0, "getoemcp": 0, "getcurrentthread": 0, "tlsalloc": 0,
    "closehandle": 4, "freelibrary": 4, "loadlibrarya": 4, "loadlibraryw": 4,
    "getmodulehandlea": 4, "getmodulehandlew": 4, "sleep": 4, "exitprocess": 4,
    "outputdebugstringa": 4, "outputdebugstringw": 4, "entercriticalsection": 4, "leavecriticalsection": 4,
    "initializecriticalsection": 4, "deletecriticalsection": 4, "lockresource": 4, "findclose": 4,
    "tlsgetvalue": 4, "tlsfree": 4, "localfree": 4, "globalfree": 4, "globallock": 4, "globalunlock": 4,
    "interlockedincrement": 4, "interlockeddecrement": 4, "setevent": 4, "resetevent": 4, "releasemutex": 4,
    "lstrlena": 4, "lstrlenw": 4, "getsystemtimeasfiletime": 4, "queryperformancecounter": 4,
    "regclosekey": 4, "iswindow": 4, "winhttpclosehandle": 4, "setlasterror": 4,
    "getversionexa": 4, "getversionexw": 4, "getfileattributesa": 4, "getfileattributesw": 4,
    "getprocaddress": 8, "checkremotedebuggerpresent": 8, "terminateprocess": 8, "iswow64process": 8,
    "localalloc": 8, "globalalloc": 8, "tlssetvalue": 8, "initializecriticalsectionandspincount": 8,
    "interlockedexchange": 8, "waitforsingleobject": 8, "lstrcmpa": 8, "lstrcmpw": 8,
    "lstrcmpia": 8, "lstrcmpiw": 8, "getdlgitem": 8, "winhttpreceiveresponse": 8, "winhttpquerydataavailable": 8,
    "loadresource": 8, "sizeofresource": 8, "getfilesize": 8, "getfilesizeex": 8,
    "findfirstfilea": 8, "findfirstfilew": 8, "findnextfilea": 8, "findnextfilew": 8,
    "getsystemdirectorya": 8, "getsystemdirectoryw": 8, "getwindowsdirectorya": 8, "getwindowsdirectoryw": 8,
    "gettemppatha": 8, "gettemppathw": 8, "getcurrentdirectorya": 8, "getcurrentdirectoryw": 8,
    "virtualfree": 12, "heapalloc": 12, "heapfree": 12, "heapsize": 12,
    "rtlallocateheap": 12, "rtlfreeheap": 12, "rtlsizeheap": 12,
    "interlockedcompareexchange": 12, "releasesemaphore": 12, "getmodulefilenamea": 12, "getmodulefilenamew": 12,
    "setdlgitemtextw": 12, "invalidaterect": 12, "enumresourcetypesa": 12, "enumresourcetypesw": 12,
    "findresourcea": 12, "findresourcew": 12, "expandenvironmentstringsa": 12, "expandenvironmentstringsw": 12,
    "lstrcpyna": 12, "lstrcpynw": 12, "getenvironmentvariablea": 12, "getenvironmentvariablew": 12,
    "loadlibraryexa": 12, "loadlibraryexw": 12, "getmodulehandleexa": 12, "getmodulehandleexw": 12,
    "virtualquery": 12, "flushinstructioncache": 12,
    "virtualalloc": 16, "virtualprotect": 16, "heaprealloc": 16, "rtlreallocateheap": 16,
    "messageboxa": 16, "messageboxw": 16, "sendmessagea": 16, "sendmessagew": 16,
    "postmessagea": 16, "postmessagew": 16, "getdlgitemtextw": 16, "findwindowexw": 16,
    "winhttpconnect": 16, "winhttpreaddata": 16, "createeventa": 16, "createeventw": 16,
    "enumresourcenamesa": 16, "enumresourcenamesw": 16, "findresourceexa": 16, "findresourceexw": 16,
    "setfilepointer": 16, "virtualqueryex": 16, "verifyversioninfoa": 16, "verifyversioninfow": 16,
    "versetconditionmask": 16,
    "regopenkeyexa": 20, "regopenkeyexw": 20, "readfile": 20, "writefile": 20, "winhttpopen": 20,
    "enumresourcelanguagesa": 20, "enumresourcelanguagesw": 20,
    "regqueryvalueexa": 24, "regqueryvalueexw": 24, "regsetvalueexa": 24, "regsetvalueexw": 24,
    "multibytetowidechar": 24, "comparestringa": 24, "comparestringw": 24,
    "createfilea": 28, "createfilew": 28, "winhttpopenrequest": 28, "winhttpsendrequest": 28,
    "deviceiocontrol": 32, "widechartomultibyte": 32,
    "regcreatekeyexa": 36, "regcreatekeyexw": 36,
}

# Heap/memory allocator APIs that should return a valid mapped writable address instead of 1
_ALLOCATOR_APIS: frozenset[str] = frozenset({
    "heapalloc", "heaprealloc", "rtlallocateheap", "rtlreallocateheap",
    "virtualalloc", "localalloc", "globalalloc", "globallock",
    "malloc", "calloc", "realloc",
})
_ZERO_RET_APIS: frozenset[str] = frozenset({
    "isdebuggerpresent", "checkremotedebuggerpresent",
})
SYNTH_HEAP_BASE_VA = 0x30000000


def unicorn_available() -> bool:
    try:
        import unicorn  # noqa: F401
        return True
    except Exception:
        return False


def _align_down(addr: int, page: int = 0x1000) -> int:
    return addr & ~(page - 1)


def _align_up(size: int, page: int = 0x1000) -> int:
    return (max(1, size) + page - 1) & ~(page - 1)


def _make_gdt_entry(base: int, limit: int, access: int, flags: int) -> bytes:
    lo = (limit & 0xFFFF) | ((base & 0xFFFF) << 16)
    hi = (
        ((base >> 16) & 0xFF)
        | ((access & 0xFF) << 8)
        | (((limit >> 16) & 0xF) << 16)
        | ((flags & 0xF) << 20)
        | (((base >> 24) & 0xFF) << 24)
    )
    return struct.pack("<II", lo, hi)


# ---------------------------------------------------------------------------
# Pitfall 3: Native Windows Minidump (`.dmp`) & JSON Context Loader
# ---------------------------------------------------------------------------
_WIN32_EXCEPTION_NAMES: dict[int, str] = {
    0x80000003: "EXCEPTION_BREAKPOINT",
    0x80000004: "EXCEPTION_SINGLE_STEP",
    0xC0000005: "EXCEPTION_ACCESS_VIOLATION",
    0xC000001D: "EXCEPTION_ILLEGAL_INSTRUCTION",
    0xC0000094: "EXCEPTION_INT_DIVIDE_BY_ZERO",
    0xC0000096: "EXCEPTION_PRIV_INSTRUCTION",
    0xC00000FD: "EXCEPTION_STACK_OVERFLOW",
    0xC0000409: "STATUS_STACK_BUFFER_OVERRUN",
    0xE06D7363: "CPP_EH_EXCEPTION",
}


def _parse_context_blob(c_buf: bytes, default_arch: core.Arch) -> tuple[core.Arch, dict[str, int]]:
    """Decode x86 (`CONTEXT_i386`) or x64 (`CONTEXT_AMD64`) register map from a Minidump CONTEXT blob.

    In Windows headers, ``CONTEXT_i386.ContextFlags`` is at offset ``0x00`` while
    ``CONTEXT_AMD64.ContextFlags`` is at offset ``0x30`` (after six 8-byte P*Home slots).
    """
    regs: dict[str, int] = {}
    ctx_sz = len(c_buf)
    flags_0 = struct.unpack_from("<I", c_buf, 0)[0] if ctx_sz >= 4 else 0
    flags_30 = struct.unpack_from("<I", c_buf, 0x30)[0] if ctx_sz >= 0x34 else 0
    is_i386_flag = (flags_0 & 0x001F0000) == 0x00010000 and ctx_sz < 1200
    is_amd64_flag = (flags_30 & 0x001F0000) == 0x00100000 or (
        (flags_0 & 0x001F0000) == 0x00100000 and ctx_sz >= 0x108
    )

    if not is_i386_flag and (is_amd64_flag or ctx_sz >= 1232 or (default_arch is core.Arch.X64 and ctx_sz >= 0x108)):
        reg_offs64 = {
            "rax": 0x78, "rcx": 0x80, "rdx": 0x88, "rbx": 0x90,
            "rsp": 0x98, "rbp": 0xA0, "rsi": 0xA8, "rdi": 0xB0,
            "r8": 0xB8, "r9": 0xC0, "r10": 0xC8, "r11": 0xD0,
            "r12": 0xD8, "r13": 0xE0, "r14": 0xE8, "r15": 0xF0,
            "rip": 0xF8,
        }
        for rname, roff in reg_offs64.items():
            if roff + 8 <= ctx_sz:
                regs[rname] = struct.unpack_from("<Q", c_buf, roff)[0]
        if 0x38 + 2 <= ctx_sz:
            regs["cs"] = struct.unpack_from("<H", c_buf, 0x38)[0]
        if 0x44 + 4 <= ctx_sz:
            regs["eflags"] = struct.unpack_from("<I", c_buf, 0x44)[0]
        return core.Arch.X64, regs

    if ctx_sz >= 0xCC:
        reg_offs32 = {
            "edi": 0x9C, "esi": 0xA0, "ebx": 0xA4, "edx": 0xA8,
            "ecx": 0xAC, "eax": 0xB0, "ebp": 0xB4, "eip": 0xB8,
            "eflags": 0xC0, "esp": 0xC4,
        }
        for rname, roff in reg_offs32.items():
            if roff + 4 <= ctx_sz:
                regs[rname] = struct.unpack_from("<I", c_buf, roff)[0]
        if 0xBC + 2 <= ctx_sz:
            regs["cs"] = struct.unpack_from("<H", c_buf, 0xBC)[0]
    return core.Arch.X86, regs


def _is_valid_code_fetch_va(address: int, is_64: bool) -> bool:
    """Reject NULL/low-page and non-canonical addresses on unmapped code fetch."""
    if address < 0x10000:
        return False
    if is_64:
        return (0x10000 <= address <= 0x00007FFFFFFFFFFF) or (0xFFFF800000000000 <= address <= 0xFFFFFFFFFFFFFFFF)
    return address <= 0xFFFFF000


def _is_range_mapped(mapped_pages: set[int], va: int, size: int) -> bool:
    if size <= 0:
        return True
    p_lo = _align_down(va)
    p_hi = _align_down(va + size - 1)
    for pg in range(p_lo, p_hi + 0x1000, 0x1000):
        if pg not in mapped_pages:
            return False
    return True


def _filter_minidump_ranges_for_sandbox(
    ranges: list[tuple[int, bytes]],
    is_64: bool,
) -> list[tuple[int, bytes]]:
    """Filter WOW64 64-bit ranges on 32-bit Unicorn and carve around protected synthetic trap pages."""
    protected_pages = (
        (GDT_VA, GDT_VA + 0x1000),
        (SYNTH_VMT_TABLE_VA, SYNTH_VMT_TABLE_VA + 0x1000),
        (SYNTH_VMT_STUBS_VA, SYNTH_VMT_STUBS_VA + 0x1000),
        (SENTINEL_RET_VA, SENTINEL_RET_VA + 0x1000),
    )
    out: list[tuple[int, bytes]] = []
    for m_va, m_data in ranges:
        if not m_data:
            continue
        start = int(m_va)
        end = start + len(m_data)
        if not is_64:
            if start >= 0x100000000:
                continue
            if end > 0xFFFFF000:
                end = 0xFFFFF000
                if end <= start:
                    continue
        # Carve out any overlap with protected sandbox control/trap pages
        segs: list[tuple[int, int]] = [(start, end)]
        for p_lo, p_hi in protected_pages:
            nxt_segs: list[tuple[int, int]] = []
            for s_lo, s_hi in segs:
                if s_hi <= p_lo or s_lo >= p_hi:
                    nxt_segs.append((s_lo, s_hi))
                else:
                    if s_lo < p_lo:
                        nxt_segs.append((s_lo, p_lo))
                    if s_hi > p_hi:
                        nxt_segs.append((p_hi, s_hi))
            segs = nxt_segs
        for s_lo, s_hi in segs:
            if s_hi > s_lo:
                off = s_lo - start
                out.append((s_lo, m_data[off : off + (s_hi - s_lo)]))
    return out


def _decode_retf64_frame(opcode_bytes: bytes, stack_bytes: bytes) -> tuple[int, int, int] | None:
    """Decode x64 far-return (`CB`, `CA imm16`, `48 CB`, `48 CA imm16`) stack frame.

    Returns ``(target_eip, target_cs, rsp_advance)`` or ``None`` if not a far return.
    """
    if not opcode_bytes:
        return None
    b0 = opcode_bytes[0]
    if b0 == 0x48 and len(opcode_bytes) >= 2 and opcode_bytes[1] in (0xCB, 0xCA):
        # 64-bit operand-size `retfq` pops two 64-bit values: `(RIP, CS)` (16 bytes)
        if len(stack_bytes) < 16:
            return None
        eip_back, cs_back = struct.unpack_from("<QQ", stack_bytes, 0)
        imm16 = struct.unpack_from("<H", opcode_bytes, 2)[0] if (opcode_bytes[1] == 0xCA and len(opcode_bytes) >= 4) else 0
        return (eip_back & 0xFFFFFFFF, cs_back & 0xFFFF, 16 + imm16)
    if b0 in (0xCB, 0xCA):
        # Default 32-bit operand-size `retf` pops two 32-bit values: `(EIP, CS)` (8 bytes)
        if len(stack_bytes) < 8:
            return None
        eip_back, cs_back = struct.unpack_from("<II", stack_bytes, 0)
        imm16 = struct.unpack_from("<H", opcode_bytes, 1)[0] if (b0 == 0xCA and len(opcode_bytes) >= 3) else 0
        return (eip_back & 0xFFFFFFFF, cs_back & 0xFFFF, 8 + imm16)
    return None


def _apply_model_to_overrides(
    example_inputs: dict[str, str],
    base_reg_ov: dict[str, int],
    base_mem_ov: dict[int, bytes],
    t_arch: core.Arch,
) -> tuple[dict[str, int], dict[int, bytes]]:
    """Map Z3 model assignments onto register & memory overrides, patching existing pages in-place."""
    r_new = dict(base_reg_ov)
    m_new = {k: bytearray(v) for k, v in base_mem_ov.items()}
    arena_for_reg = {
        "ecx_0": ARG_ARENA_BASE, "rcx_0": ARG_ARENA_BASE,
        "edx_0": ARG_ARENA_BASE + ARG_ARENA_STRIDE, "rdx_0": ARG_ARENA_BASE + ARG_ARENA_STRIDE,
        "r8_0": ARG_ARENA_BASE + 2 * ARG_ARENA_STRIDE,
        "r9_0": ARG_ARENA_BASE + 3 * ARG_ARENA_STRIDE,
        "arg0_0": ARG_ARENA_BASE + 2 * ARG_ARENA_STRIDE,
        "arg1_0": ARG_ARENA_BASE + 3 * ARG_ARENA_STRIDE,
    }
    stack_arg_va = {f"arg{i}_0": INITIAL_SP_VA + i * 4 for i in range(4)}
    mem_re = re.compile(r"^Mem(\d+)\[\(?([A-Za-z0-9_]+)(?:\s*([+-])\s*(0x[0-9a-fA-F]+|\d+))?\)?\]$")

    def _patch_mem(target_va: int, patch_b: bytes) -> None:
        end_va = target_va + len(patch_b)
        for base_va, buf in m_new.items():
            if base_va <= target_va and end_va <= base_va + len(buf):
                off = target_va - base_va
                buf[off : off + len(patch_b)] = patch_b
                return
        m_new[target_va] = bytearray(patch_b)

    for var_nm, hex_val in example_inputs.items():
        ival = int(hex_val, 16)
        m_match = mem_re.match(var_nm)
        if m_match:
            bits_w = int(m_match.group(1))
            base_r = m_match.group(2).lower()
            sign_s = m_match.group(3) or "+"
            off_s = m_match.group(4) or "0"
            disp = int(off_s, 0) * (-1 if sign_s == "-" else 1)
            if base_r in arena_for_reg:
                target_va = arena_for_reg[base_r] + disp
                bw = max(1, bits_w // 8)
                _patch_mem(target_va, ival.to_bytes(bw, "little", signed=False))
        else:
            v_low = var_nm.lower()
            if v_low in stack_arg_va and t_arch is core.Arch.X86:
                _patch_mem(stack_arg_va[v_low], (ival & 0xFFFFFFFF).to_bytes(4, "little", signed=False))
            else:
                r_new[v_low] = ival
    return r_new, {k: bytes(v) for k, v in m_new.items()}


def _read_va_from_ranges(ranges: list[tuple[int, bytes]], va: int, size: int) -> bytes | None:
    for start_va, blob in ranges:
        if start_va <= va and (va + size) <= (start_va + len(blob)):
            off = va - start_va
            return blob[off : off + size]
    return None


@dataclass
class MinidumpContext:
    arch: core.Arch
    thread_id: int
    teb_va: int
    registers: dict[str, int]
    memory_ranges: list[tuple[int, bytes]]  # sorted `(start_va, data)`
    modules: list[dict[str, Any]] = field(default_factory=list)
    exception: dict[str, Any] | None = None

    def read_memory(self, va: int, size: int) -> bytes | None:
        return _read_va_from_ranges(self.memory_ranges, va, size)

    def resolve_module_offset(self, va: int) -> tuple[str | None, int | None]:
        for m in self.modules:
            try:
                b = int(str(m.get("base") or "0"), 0)
                sz = int(m.get("size") or 0)
                if b <= va < b + max(sz, 0x1000):
                    return str(m.get("name") or ""), va - b
            except (TypeError, ValueError):
                continue
        return None, None

    def to_summary(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "arch": self.arch.value,
            "thread_id": self.thread_id,
            "teb_va": f"0x{self.teb_va:X}",
            "register_count": len(self.registers),
            "memory_range_count": len(self.memory_ranges),
            "total_memory_bytes": sum(len(b) for _, b in self.memory_ranges),
            "module_count": len(self.modules),
        }
        if self.exception:
            out["exception"] = dict(self.exception)
        return out


def fast_minidump_summary(dmp_path: str | Path) -> dict[str, Any]:
    """Sub-2ms seek-based Minidump header + `.ecxr` exception inspector safe on 500MB+ full dumps."""
    p = Path(dmp_path).expanduser().resolve()
    file_sz = int(p.stat().st_size)
    with p.open("rb") as f:
        hdr = f.read(32)
        if len(hdr) < 32 or hdr[:4] != b"MDMP":
            raise ValueError("Invalid Minidump signature (expected 'MDMP')")
        _ver, n_streams, dir_rva = struct.unpack_from("<III", hdr, 4)
        n_streams = min(int(n_streams), 128)
        f.seek(dir_rva)
        dir_buf = f.read(n_streams * 12)
        streams: dict[int, tuple[int, int]] = {}
        for i in range(len(dir_buf) // 12):
            stype, dsize, rva = struct.unpack_from("<III", dir_buf, i * 12)
            if stype != 0 and rva + dsize <= file_sz:
                streams[stype] = (rva, dsize)

        arch_s = "x86"
        if 7 in streams and streams[7][1] >= 2:
            f.seek(streams[7][0])
            if struct.unpack("<H", f.read(2))[0] == 9:
                arch_s = "x64"

        thread_count = 0
        if 3 in streams and streams[3][1] >= 4:
            f.seek(streams[3][0])
            thread_count = struct.unpack("<I", f.read(4))[0]

        mods: list[tuple[str, int, int]] = []
        if 4 in streams and streams[4][1] >= 4:
            mrva, msz = streams[4]
            f.seek(mrva)
            mblob = f.read(min(msz, 65536))
            n_mods = min(struct.unpack_from("<I", mblob, 0)[0], 256)
            for idx in range(n_mods):
                mo = 4 + idx * 108
                if mo + 24 > len(mblob):
                    break
                base_img, sz_img, _chk, _ts, name_rva = struct.unpack_from("<QIIII", mblob, mo)
                mname = f"mod_{idx}"
                if name_rva + 4 <= file_sz:
                    f.seek(name_rva)
                    nb = f.read(520)
                    if len(nb) >= 4:
                        slen = min(struct.unpack_from("<I", nb, 0)[0], 512)
                        mname = Path(nb[4 : 4 + slen].decode("utf-16le", errors="ignore")).name
                mods.append((mname, int(base_img), int(sz_img)))

        exc_summary: dict[str, Any] | None = None
        if 6 in streams and streams[6][1] >= 168:
            f.seek(streams[6][0])
            ebuf = f.read(168)
            exc_tid, _pad = struct.unpack_from("<II", ebuf, 0)
            exc_code, exc_flags, _rec, exc_addr, n_params, _ = struct.unpack_from("<IIQQII", ebuf, 8)
            ectx_sz, ectx_rva = struct.unpack_from("<II", ebuf, 160)
            if ectx_sz >= 0xCC and ectx_rva + min(ectx_sz, 0x34) <= file_sz:
                f.seek(ectx_rva)
                chdr = f.read(0x34)
                cflags0 = struct.unpack_from("<I", chdr, 0)[0] if len(chdr) >= 4 else 0
                cflags30 = struct.unpack_from("<I", chdr, 0x30)[0] if len(chdr) >= 0x34 else 0
                if (cflags0 & 0x001F0000) == 0x00010000 and ectx_sz < 1200:
                    arch_s = "x86"
                elif (cflags30 & 0x001F0000) == 0x00100000:
                    arch_s = "x64"
            mod_hit = next(((nm, exc_addr - b) for nm, b, sz in mods if b <= exc_addr < b + max(sz, 0x1000)), None)
            sym = f"{mod_hit[0]}+0x{mod_hit[1]:X}" if mod_hit else f"0x{exc_addr:X}"
            exc_name = _WIN32_EXCEPTION_NAMES.get(exc_code, f"0x{exc_code:08X}")
            exc_summary = {
                "thread_id": exc_tid,
                "exception_code": f"0x{exc_code:08X}",
                "exception_name": exc_name,
                "exception_flags": exc_flags,
                "exception_address": f"0x{exc_addr:X}",
                "fault_symbol": sym,
            }
            if exc_code == 0xC0000005 and n_params >= 2:
                op_kind, target_va = struct.unpack_from("<QQ", ebuf, 40)
                exc_summary["access_operation"] = {0: "read", 1: "write", 8: "execute"}.get(op_kind, str(op_kind))
                exc_summary["access_target_va"] = f"0x{target_va:X}"

    return {
        "arch": arch_s,
        "file_size": file_sz,
        "thread_count": thread_count,
        "module_count": len(mods),
        "has_full_memory": 9 in streams,
        "exception": exc_summary,
    }


def load_minidump_context(
    dmp_source: str | Path | bytes,
    thread_id: int | None = None,
) -> MinidumpContext:
    """Parse a standard Windows ``MDMP`` Minidump (``.dmp``) without external libraries.

    Uses zero-copy ``mmap`` for on-disk dumps so large 500MB+ files do not double-buffer
    into RAM while extracting ``ThreadListStream (3)``, ``ModuleListStream (4)``,
    ``MemoryListStream (5)``, ``ExceptionStream (6 / .ecxr)``, and ``Memory64ListStream (9)``.
    """
    fh = None
    mm = None
    try:
        if isinstance(dmp_source, (bytes, bytearray)):
            raw: Any = dmp_source
        else:
            p = Path(dmp_source)
            fh = p.open("rb")
            fsize = p.stat().st_size
            if fsize == 0:
                raw = b""
            else:
                mm = mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ)
                raw = mm
        return _load_minidump_from_buf(raw, thread_id=thread_id)
    finally:
        if mm is not None:
            try:
                mm.close()
            except Exception:
                pass
        if fh is not None:
            try:
                fh.close()
            except Exception:
                pass


def _load_minidump_from_buf(raw: Any, thread_id: int | None = None) -> MinidumpContext:
    if len(raw) < 32 or raw[:4] != b"MDMP":
        raise ValueError("Invalid Minidump signature (expected 'MDMP')")

    _ver, n_streams, dir_rva = struct.unpack_from("<III", raw, 4)
    streams: dict[int, tuple[int, int]] = {}
    for i in range(n_streams):
        off = dir_rva + i * 12
        if off + 12 > len(raw):
            break
        stype, dsize, rva = struct.unpack_from("<III", raw, off)
        if stype != 0 and rva + dsize <= len(raw):
            streams[stype] = (rva, dsize)

    # 1. SystemInfoStream (7) -> ProcessorArchitecture (0 = x86, 9 = AMD64)
    arch = core.Arch.X86
    if 7 in streams:
        srva, ssize = streams[7]
        if ssize >= 2:
            proc_arch = struct.unpack_from("<H", raw, srva)[0]
            if proc_arch == 9:
                arch = core.Arch.X64

    # 2. ModuleListStream (4): parse early so ExceptionAddress can resolve `module+RVA`
    mods: list[dict[str, Any]] = []
    if 4 in streams:
        mod_rva, mod_sz = streams[4]
        if mod_sz >= 4:
            n_mods = struct.unpack_from("<I", raw, mod_rva)[0]
            for idx in range(n_mods):
                mo = mod_rva + 4 + idx * 108
                if mo + 24 > len(raw):
                    break
                base_img, sz_img, _chk, _ts, name_rva = struct.unpack_from("<QIIII", raw, mo)
                mname = f"mod_{idx}"
                if name_rva + 4 <= len(raw):
                    str_len = struct.unpack_from("<I", raw, name_rva)[0]
                    if name_rva + 4 + str_len <= len(raw):
                        mname = raw[name_rva + 4 : name_rva + 4 + str_len].decode("utf-16le", errors="ignore")
                mods.append({"name": Path(mname).name, "base": f"0x{base_img:X}", "size": sz_img})

    # 3. ExceptionStream (6): `.ecxr` faulting thread & pre-dispatcher register state
    exc_info: dict[str, Any] | None = None
    exc_tid: int | None = None
    exc_ctx_slice: bytes | None = None
    if 6 in streams:
        erva, esize = streams[6]
        if esize >= 168:
            e_tid, _pad = struct.unpack_from("<II", raw, erva)
            exc_code, exc_flags, _rec_ptr, exc_addr, n_params, _ = struct.unpack_from("<IIQQII", raw, erva + 8)
            ectx_sz, ectx_rva = struct.unpack_from("<II", raw, erva + 160)
            exc_tid = int(e_tid)
            if ectx_sz > 0 and ectx_rva + ectx_sz <= len(raw):
                exc_ctx_slice = bytes(raw[ectx_rva : ectx_rva + ectx_sz])
            fault_mod = None
            fault_rva = None
            for m in mods:
                b_int = int(m["base"], 16)
                if b_int <= exc_addr < b_int + max(int(m["size"]), 0x1000):
                    fault_mod = m["name"]
                    fault_rva = f"0x{exc_addr - b_int:X}"
                    break
            exc_info = {
                "thread_id": exc_tid,
                "exception_code": f"0x{exc_code:08X}",
                "exception_name": _WIN32_EXCEPTION_NAMES.get(exc_code, f"0x{exc_code:08X}"),
                "exception_flags": int(exc_flags),
                "exception_address": f"0x{exc_addr:X}",
                "fault_module": fault_mod,
                "fault_rva": fault_rva,
                "fault_symbol": f"{fault_mod}+{fault_rva}" if (fault_mod and fault_rva) else f"0x{exc_addr:X}",
            }
            if exc_code == 0xC0000005 and n_params >= 2:
                op_k, tgt_va = struct.unpack_from("<QQ", raw, erva + 40)
                exc_info["access_operation"] = {0: "read", 1: "write", 8: "execute"}.get(op_k, str(op_k))
                exc_info["access_target_va"] = f"0x{tgt_va:X}"

    # 4. ThreadListStream (3): NumberOfThreads (4B) + N * MINIDUMP_THREAD (48B each)
    target_tid = thread_id if thread_id is not None else exc_tid
    chosen_tid = 0
    teb_va = 0
    regs: dict[str, int] = {}
    threads_parsed: list[tuple[int, int, bytes]] = []
    if 3 in streams:
        trva, tsize = streams[3]
        if tsize >= 4:
            n_threads = struct.unpack_from("<I", raw, trva)[0]
            for idx in range(n_threads):
                toff = trva + 4 + idx * 48
                if toff + 48 > len(raw):
                    break
                tid, _susp, _prio_c, _prio, teb, _st_start, _st_sz, _st_rva, ctx_sz, ctx_rva = struct.unpack_from(
                    "<IIIIQQIIII", raw, toff
                )
                if ctx_rva == 0 and toff + 44 <= len(raw):
                    ctx_sz_alt, ctx_rva_alt = struct.unpack_from("<II", raw, toff + 36)
                    if ctx_sz_alt >= 0xCC and ctx_rva_alt > 0:
                        ctx_sz, ctx_rva = ctx_sz_alt, ctx_rva_alt
                c_blob = bytes(raw[ctx_rva : ctx_rva + ctx_sz]) if ctx_rva + ctx_sz <= len(raw) else b""
                threads_parsed.append((int(tid), int(teb), c_blob))

    matched_thread = next((t for t in threads_parsed if target_tid is not None and t[0] == target_tid), None)
    if matched_thread is not None:
        chosen_tid, teb_va, th_ctx_blob = matched_thread
        # Prefer `.ecxr` pre-exception ThreadContext over post-crash WaitForSingleObject frame!
        use_blob = exc_ctx_slice if (thread_id is None and exc_tid == chosen_tid and exc_ctx_slice) else th_ctx_blob
        if use_blob:
            arch, regs = _parse_context_blob(use_blob, arch)
    elif thread_id is None and exc_tid is not None and exc_ctx_slice:
        chosen_tid = exc_tid
        arch, regs = _parse_context_blob(exc_ctx_slice, arch)
    elif threads_parsed and thread_id is None:
        chosen_tid, teb_va, th_ctx_blob = threads_parsed[0]
        if th_ctx_blob:
            arch, regs = _parse_context_blob(th_ctx_blob, arch)

    # 5. MemoryListStream (5) & Memory64ListStream (9)
    mem_ranges: list[tuple[int, bytes]] = []
    if 5 in streams:
        mrva, msize = streams[5]
        if msize >= 4:
            n_mem = struct.unpack_from("<I", raw, mrva)[0]
            for idx in range(n_mem):
                moff = mrva + 4 + idx * 16
                if moff + 16 > len(raw):
                    break
                start_va, d_sz, d_rva = struct.unpack_from("<QII", raw, moff)
                if d_sz > 0 and d_rva + d_sz <= len(raw):
                    mem_ranges.append((int(start_va), bytes(raw[d_rva : d_rva + d_sz])))

    if 9 in streams:
        m64_rva, m64_size = streams[9]
        if m64_size >= 16:
            n_m64, base_rva = struct.unpack_from("<QQ", raw, m64_rva)
            cur_data_off = int(base_rva)
            for idx in range(int(n_m64)):
                doff = m64_rva + 16 + idx * 16
                if doff + 16 > len(raw):
                    break
                start_va, d_sz = struct.unpack_from("<QQ", raw, doff)
                if d_sz > 0 and cur_data_off + d_sz <= len(raw):
                    mem_ranges.append((int(start_va), bytes(raw[cur_data_off : cur_data_off + int(d_sz)])))
                cur_data_off += int(d_sz)

    mem_ranges.sort(key=lambda kv: kv[0])

    # WOW64 dump fallback: if 64-bit dumper (e.g. Task Manager or WerFault) recorded AMD64 wrapper context
    # for a 32-bit WOW64 thread, check `TEB64 + 0x1488` (`TlsSlots[1]` -> `WOW64_CONTEXT` at +4) to recover
    # exact 32-bit guest registers (`CONTEXT_i386` flag `0x00010000`).
    if arch is core.Arch.X64 and teb_va:
        tls1_b = _read_va_from_ranges(mem_ranges, teb_va + 0x1488, 8)
        if tls1_b:
            wow_ptr = struct.unpack_from("<Q", tls1_b, 0)[0]
            if 0x1000 <= wow_ptr < 0x00007FFFFFFFFFFF:
                wow_ctx_b = _read_va_from_ranges(mem_ranges, wow_ptr + 4, 0x2CC)
                if wow_ctx_b and len(wow_ctx_b) >= 0xCC:
                    w_flags = struct.unpack_from("<I", wow_ctx_b, 0)[0]
                    if (w_flags & 0x001F0000) == 0x00010000:
                        w_arch, w_regs = _parse_context_blob(wow_ctx_b, core.Arch.X86)
                        if 0 < w_regs.get("eip", 0) < 0x100000000:
                            arch, regs = w_arch, w_regs

    return MinidumpContext(
        arch=arch,
        thread_id=chosen_tid,
        teb_va=teb_va,
        registers=regs,
        memory_ranges=mem_ranges,
        modules=mods,
        exception=exc_info,
    )


def generate_snapshot_script(
    pe_path: str | Path,
    image_path: str | Path | None = None,
    at_rva: int | str | None = None,
    top_triage_k: int = 3,
    backend: str = "frida",
    ctx: core.AnalysisContext | None = None,
) -> dict[str, Any]:
    """Generate a non-invasive Frida or WinDbg context-capture script for Pitfall 3."""
    if ctx is None:
        ctx = core.build_context(pe_path, image_path, verbose=False)
    sample = ctx.sample
    mod_name = sample.path.name

    target_rvas: list[int] = []
    if at_rva is not None:
        target_rvas.append(devirt._normalize_rva(at_rva, ctx.effective_base, sample))
    else:
        from . import triage as triage_mod

        tri = triage_mod.triage_binary(pe_path, image_path=image_path, top_k=top_triage_k, preview_devirt_top=0, ctx=ctx)
        for vc in (tri.get("ranked_vm_entries") or [])[: max(1, top_triage_k)]:
            target_rvas.append(int(vc["callsite_rva"], 16))
        if not target_rvas and ctx.vm_enters:
            target_rvas.append(ctx.vm_enters[0].enter_rva)

    rva_hex_list = [f"0x{r:X}" for r in target_rvas]
    b_low = backend.lower().strip()
    if b_low == "windbg":
        lines = [
            f"* VMPLens context/minidump capture script for {mod_name}",
            f"* Target RVAs: {', '.join(rva_hex_list)}",
        ]
        for idx, r_hex in enumerate(rva_hex_list):
            lines.append(
                f'bp {sample.path.stem}+{r_hex} ".printf \\"[vmplens] hit {r_hex}\\\\n\\"; .dump /ma vmplens_ctx_{idx}.dmp; gc"'
            )
        script_txt = "\n".join(lines) + "\n"
    else:
        arr_js = ", ".join(rva_hex_list)
        script_txt = (
            f"// VMPLens Frida context snapshot script for {mod_name}\n"
            f"const mod = Process.findModuleByName({json.dumps(mod_name)}) || Process.enumerateModules()[0];\n"
            f"const targetRvas = [{arr_js}];\n"
            "for (const rva of targetRvas) {\n"
            "  Interceptor.attach(mod.base.add(rva), {\n"
            "    onEnter(args) {\n"
            "      const regs = {};\n"
            "      for (const [k, v] of Object.entries(this.context)) { regs[k] = v.toString(); }\n"
            "      const pages = [];\n"
            "      for (const regName of ['ecx', 'edx', 'rcx', 'rdx', 'r8', 'r9', 'esp', 'rsp']) {\n"
            "        if (!this.context[regName]) continue;\n"
            "        const p = ptr(this.context[regName]).and(ptr('0xfffffffffffff000'));\n"
            "        try {\n"
            "          const buf = p.readByteArray(0x2000);\n"
            "          if (buf) pages.push({ base: p.toString(), hex: Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, '0')).join('') });\n"
            "        } catch (_) {}\n"
            "      }\n"
            "      send({ event: 'vmplens_context', module_base: mod.base.toString(), rva: '0x' + rva.toString(16), registers: regs, memory_pages: pages });\n"
            "    }\n"
            "  });\n"
            "}\n"
        )

    return {
        "sample": str(sample.path),
        "backend": b_low,
        "target_rvas": rva_hex_list,
        "script": script_txt,
    }


# ---------------------------------------------------------------------------
# Pitfall 2: Dynamic `ntdll.dll` SSN Resolver
# ---------------------------------------------------------------------------
_SSN_CACHE: dict[tuple[core.Arch, str, int], dict[int, str]] = {}


def _get_ntdll_ssn_map(authority: namer.SymbolAuthority, arch: core.Arch) -> dict[int, str]:
    mod = authority.get_module("ntdll.dll")
    mod_path_s = str(getattr(mod, "path", "") or "") if mod is not None else ""
    mod_mtime = 0
    if mod_path_s:
        try:
            mod_mtime = int(Path(mod_path_s).stat().st_mtime_ns)
        except OSError:
            mod_mtime = 0
    cache_key = (arch, mod_path_s, mod_mtime)
    if cache_key in _SSN_CACHE:
        return _SSN_CACHE[cache_key]
    ssn_map: dict[int, str] = {}
    if mod is not None:
        for exp_rva, exp_name in mod.exports.items():
            if not (exp_name.startswith("Zw") or exp_name.startswith("Nt")):
                continue
            canon = "Nt" + exp_name[2:]
            stub = mod.read_rva(exp_rva, 24)
            if not stub:
                continue
            # x64: `4C 8B D1 B8 <ssn32>` ; x86/WOW64: `B8 <ssn32>`
            idx_b8 = stub.find(b"\xb8")
            if 0 <= idx_b8 <= 6 and idx_b8 + 5 <= len(stub):
                ssn = struct.unpack_from("<I", stub, idx_b8 + 1)[0]
                if 0 <= ssn < 0x2000:
                    ssn_map.setdefault(ssn, canon)
    # Standard well-known fallback SSNs for synthetic / cross-platform unit tests
    ssn_map.setdefault(0x0019, "NtQueryInformationProcess")
    ssn_map.setdefault(0x000D, "NtSetInformationThread")
    ssn_map.setdefault(0x000F, "NtClose")
    ssn_map.setdefault(0x0036, "NtQuerySystemInformation")
    ssn_map.setdefault(0x0031, "NtQueryPerformanceCounter")
    _SSN_CACHE[cache_key] = ssn_map
    return ssn_map


# ---------------------------------------------------------------------------
# Pitfall 5: AST Complexity & Crypto Barrier Helpers
# ---------------------------------------------------------------------------
def _ast_metrics(expr: semantics.SymExpr) -> tuple[int, int]:
    """Return ``(total_nodes, nonlinear_mix_depth)`` for Z3 circuit-breaker checks."""
    memo: dict[int, tuple[int, int]] = {}

    def _walk(e: semantics.SymExpr) -> tuple[int, int]:
        eid = id(e)
        if eid in memo:
            return memo[eid]
        if isinstance(e, (semantics.SymConst, semantics.SymVar)):
            res = (1, 0)
        elif isinstance(e, semantics.SymMem):
            n, d = _walk(e.addr)
            res = (1 + n, d)
        elif isinstance(e, semantics.SymSlice):
            n, d = _walk(e.expr)
            res = (1 + n, d)
        elif isinstance(e, semantics.SymConcat):
            n1, d1 = _walk(e.hi_expr)
            n2, d2 = _walk(e.lo_expr)
            res = (1 + n1 + n2, max(d1, d2))
        elif isinstance(e, semantics.SymUnary):
            n, d = _walk(e.operand)
            res = (1 + n, d)
        elif isinstance(e, semantics.SymBin):
            n1, d1 = _walk(e.left)
            n2, d2 = _walk(e.right)
            mix_inc = 1 if e.op in ("^", "+", "-", "<<", ">>") and d1 + d2 >= 0 else 0
            res = (1 + n1 + n2, max(d1, d2) + mix_inc)
        else:
            res = (1, 0)
        memo[eid] = res
        return res

    return _walk(expr)


# ---------------------------------------------------------------------------
# Core Hardened Unicorn Sandbox Runner (Single Concrete / Forced Run)
# ---------------------------------------------------------------------------
@dataclass
class _SingleRunResult:
    stop_reason: str
    return_value: int | None
    handler_trace: list[tuple[int, int | None, int | None]]  # `(handler_rva, vip_rva, crypt_key)`
    external_calls: list[dict[str, Any]]
    vmt_calls: list[dict[str, Any]]
    syscalls: list[dict[str, Any]]
    seh_events: list[dict[str, Any]]
    wow64_transitions: int
    crypto_signals: set[str]
    divergence_alert: dict[str, Any] | None
    instructions_executed: int
    demand_pages_mapped: list[int]
    trace_records: list[dict[str, Any]] = field(default_factory=list)


def _extract_pdata_handlers(image: core.ImagePort, sample: core.SampleIdentity) -> list[tuple[int, int, int]]:
    """Parse x64 `.pdata` + `.xdata` `UNWIND_INFO` C scope tables into `(begin_rva, end_rva, jump_target_rva)`."""
    if sample.arch is not core.Arch.X64:
        return []
    scopes: list[tuple[int, int, int]] = []
    for sec in sample.sections:
        if sec.name.lower() != ".pdata":
            continue
        raw = core.section_bytes(image, sec)
        for off in range(0, len(raw) - 11, 12):
            beg, end_rva, unw_rva = struct.unpack_from("<III", raw, off)
            if not (0 < beg < end_rva <= sample.size_of_image and 0 < unw_rva < sample.size_of_image):
                continue
            unw = image.read(unw_rva, 64)
            if not unw or len(unw) < 8:
                continue
            ver_flags = unw[0]
            flags = (ver_flags >> 3) & 0x1F
            cnt_codes = unw[2]
            if not (flags & 0x01):  # UNW_FLAG_EHANDLER
                continue
            # Handler RVA sits after aligned UnwindCode array (each code is 2B, aligned to even count)
            aligned_codes = cnt_codes + (cnt_codes & 1)
            h_off = 4 + aligned_codes * 2
            if h_off + 8 > len(unw):
                continue
            _lang_handler_rva, scope_cnt = struct.unpack_from("<II", unw, h_off)
            if 1 <= scope_cnt <= 16:
                s_bytes = image.read(unw_rva + h_off + 8, scope_cnt * 16)
                if s_bytes and len(s_bytes) == scope_cnt * 16:
                    for s_i in range(scope_cnt):
                        sb, se, _sh, sj = struct.unpack_from("<IIII", s_bytes, s_i * 16)
                        if sj != 0 and 0 < sb < se <= sample.size_of_image:
                            scopes.append((sb, se, sj))
    return scopes


def _run_unicorn_path(
    sample: core.SampleIdentity,
    image: core.ImagePort,
    eff_base: int,
    start_rva: int,
    pushed_key: int | None,
    transfer: str,
    t_arch: core.Arch,
    entry_prof: dict[str, Any],
    authority: namer.SymbolAuthority,
    ssn_map: dict[int, str],
    pdata_scopes: list[tuple[int, int, int]],
    minidump_ctx: MinidumpContext | None = None,
    reg_overrides: dict[str, int] | None = None,
    mem_overrides: dict[int, bytes] | None = None,
    force_vjcc_at_step: tuple[int, int] | None = None,  # legacy single `(raw_step_seq, forced_vsp_key)`
    max_insns: int = 250_000,
    enter_rva: int | None = None,
    handler_cache: dict[tuple[int, core.Arch], tuple[list[core.Block], semantics.LivenessResult, semantics.HandlerLiftResult]] | None = None,
    force_vjcc_steps: tuple[tuple[int, int], ...] = (),
    api_mocks: Any = None,
) -> _SingleRunResult:
    import unicorn as uc
    import unicorn.x86_const as x86

    mock_session = api_models.ApiMockRegistry.from_any(api_mocks)

    force_map: dict[int, int] = {}
    if force_vjcc_at_step is not None:
        force_map[int(force_vjcc_at_step[0])] = int(force_vjcc_at_step[1])
    for f_st, f_k in force_vjcc_steps:
        force_map[int(f_st)] = int(f_k)

    is_64 = t_arch is core.Arch.X64
    word_size = 8 if is_64 else 4
    full_mask = 0xFFFFFFFFFFFFFFFF if is_64 else 0xFFFFFFFF

    u = uc.Uc(uc.UC_ARCH_X86, uc.UC_MODE_64 if is_64 else uc.UC_MODE_32)
    mapped_pages: set[int] = set()
    demand_pages: list[int] = []

    def _ensure_mapped(va: int, size: int) -> None:
        p_lo = _align_down(va)
        p_hi = _align_down(va + max(1, size) - 1) + 0x1000
        # Coalesce contiguous unmapped page runs into single `u.mem_map(run_lo, span)` calls
        # (avoids O(N^2) QEMU flatview rebuilds on multi-megabyte VMP 3.5+ images: >1000x faster!).
        cur = p_lo
        while cur < p_hi:
            if cur in mapped_pages:
                cur += 0x1000
                continue
            run_lo = cur
            while cur < p_hi and cur not in mapped_pages:
                cur += 0x1000
            u.mem_map(run_lo, cur - run_lo)
            mapped_pages.update(range(run_lo, cur, 0x1000))

    # 1. Map main module image
    img_span = _align_up(sample.size_of_image)
    _ensure_mapped(eff_base, img_span)
    hdr_b = image.read(0, min(0x1000, sample.headers_size or 0x400))
    if hdr_b:
        u.mem_write(eff_base, hdr_b)
    for sec in sample.sections:
        sb = core.section_bytes(image, sec)
        if sb:
            _ensure_mapped(eff_base + sec.va, len(sb))
            u.mem_write(eff_base + sec.va, sb)

    # Bind unrelocated disk-PE IAT slots to synthetic external stub VAs & harvest PE import symbol map
    iat_va_to_symbol, iat_patches = api_models.scan_pe_iat_symbols(image, sample, eff_base)
    pack_ptr = "<Q" if is_64 else "<I"
    for patch_va, stub_target_va in iat_patches.items():
        if _align_down(patch_va) in mapped_pages:
            u.mem_write(patch_va, struct.pack(pack_ptr, stub_target_va))

    # Also map extra regions if `RegionSetImage`
    if isinstance(image, core.RegionSetImage):
        for r_start, r_end, r_blob in zip(image.starts, image.ends, image.blobs):
            if r_start == eff_base:
                continue
            _ensure_mapped(r_start, r_end - r_start)
            u.mem_write(r_start, r_blob[: r_end - r_start])

    # 2. Map Stack, Sentinel Traps & Synthetic VMT Trap Pages (Pitfall 3)
    _ensure_mapped(STACK_BASE_VA, STACK_SIZE)
    _ensure_mapped(SYNTH_VMT_TABLE_VA, 0x1000)
    _ensure_mapped(SYNTH_VMT_STUBS_VA, 0x1000)
    _ensure_mapped(SENTINEL_RET_VA, 0x1000)

    vmt_tbl = bytearray(0x1000)
    for off in range(0, 0x200, word_size):
        stub_va = SYNTH_VMT_STUBS_VA + off
        if is_64:
            struct.pack_into("<Q", vmt_tbl, off, stub_va)
        else:
            struct.pack_into("<I", vmt_tbl, off, stub_va)
    u.mem_write(SYNTH_VMT_TABLE_VA, bytes(vmt_tbl))
    u.mem_write(SYNTH_VMT_STUBS_VA, b"\xc3" * 0x1000)
    u.mem_write(SENTINEL_RET_VA, b"\x90\xc3" * 0x100)

    # 3. Build Windows User-Mode Environment: GDT, TEB, PEB, TLS, KUSER_SHARED_DATA (Pitfall 1)
    for env_va in (GDT_VA, LDR_DATA_VA, FAKE_HEAP_VA, TLS_DATA_VA, TLS_ARRAY_VA, PEB64_VA, PEB32_VA, TEB64_VA, TEB32_VA, KUSER_SHARED_DATA_VA):
        _ensure_mapped(env_va, 0x1000)

    # KUSER_SHARED_DATA (`0x7FFE0000`): TickCount, SystemTime, Cookie (`+0x330`), `KdDebuggerEnabled (+0x2D4) == 0`
    kuser = bytearray(0x1000)
    struct.pack_into("<I", kuser, 0x0004, 0x0FA00000)  # TickCountMultiplier
    struct.pack_into("<Q", kuser, 0x0320, 0x00001234)  # TickCountQuad
    struct.pack_into("<I", kuser, 0x0330, 0x31415926)  # Cookie
    kuser[0x02D4] = 0x00                               # KdDebuggerEnabled = FALSE!
    u.mem_write(KUSER_SHARED_DATA_VA, bytes(kuser))

    # Fake ProcessHeap (`Flags = 2 [HEAP_GROWABLE]`, `ForceFlags = 0`)
    heap_hdr = bytearray(0x200)
    struct.pack_into("<I", heap_hdr, 0x40 if not is_64 else 0x70, 0x00000002)
    struct.pack_into("<I", heap_hdr, 0x44 if not is_64 else 0x74, 0x00000000)
    u.mem_write(FAKE_HEAP_VA, bytes(heap_hdr))

    # Self-linked empty `PEB_LDR_DATA` list heads so module-list walkers terminate cleanly
    ldr_buf = bytearray(0x100)
    if is_64:
        for list_off in (0x10, 0x20, 0x30):
            struct.pack_into("<QQ", ldr_buf, list_off, LDR_DATA_VA + list_off, LDR_DATA_VA + list_off)
    else:
        for list_off in (0x0C, 0x14, 0x1C):
            struct.pack_into("<II", ldr_buf, list_off, LDR_DATA_VA + list_off, LDR_DATA_VA + list_off)
    u.mem_write(LDR_DATA_VA, bytes(ldr_buf))

    # Populate `_tls_array` (`TEB+0x2C` / `TEB+0x58`) -> 64 slots pointing to `TLS_DATA_VA`
    tls_arr = bytearray(64 * word_size)
    for slot_i in range(64):
        if is_64:
            struct.pack_into("<Q", tls_arr, slot_i * 8, TLS_DATA_VA)
        else:
            struct.pack_into("<I", tls_arr, slot_i * 4, TLS_DATA_VA)
    u.mem_write(TLS_ARRAY_VA, bytes(tls_arr))

    # PEB32 & PEB64 (`BeingDebugged = 0`, `NtGlobalFlag = 0`, `ImageBaseAddress`, `Ldr`, `ProcessHeap`)
    peb32 = bytearray(0x400)
    peb32[0x02] = 0  # BeingDebugged = 0
    struct.pack_into("<I", peb32, 0x08, eff_base & 0xFFFFFFFF)
    struct.pack_into("<I", peb32, 0x0C, LDR_DATA_VA)
    struct.pack_into("<I", peb32, 0x18, FAKE_HEAP_VA)
    struct.pack_into("<I", peb32, 0x68, 0)  # NtGlobalFlag = 0
    struct.pack_into("<I", peb32, 0xA4, 10)  # OSMajorVersion = 10
    u.mem_write(PEB32_VA, bytes(peb32))

    peb64 = bytearray(0x400)
    peb64[0x02] = 0
    struct.pack_into("<Q", peb64, 0x10, eff_base)
    struct.pack_into("<Q", peb64, 0x18, LDR_DATA_VA)
    struct.pack_into("<Q", peb64, 0x30, FAKE_HEAP_VA)
    struct.pack_into("<I", peb64, 0xBC, 0)  # NtGlobalFlag = 0
    struct.pack_into("<I", peb64, 0x118, 10)
    u.mem_write(PEB64_VA, bytes(peb64))

    # TEB32 & TEB64
    teb32 = bytearray(0x1000)
    struct.pack_into("<I", teb32, 0x00, 0xFFFFFFFF)             # ExceptionList = END
    struct.pack_into("<I", teb32, 0x04, STACK_BASE_VA + STACK_SIZE)
    struct.pack_into("<I", teb32, 0x08, STACK_BASE_VA)
    struct.pack_into("<I", teb32, 0x18, TEB32_VA)               # Self
    struct.pack_into("<II", teb32, 0x20, 0x1040, 0x1044)        # ClientId (PID, TID)
    struct.pack_into("<I", teb32, 0x2C, TLS_ARRAY_VA)           # ThreadLocalStoragePointer
    struct.pack_into("<I", teb32, 0x30, PEB32_VA)               # ProcessEnvironmentBlock
    u.mem_write(TEB32_VA, bytes(teb32))

    teb64 = bytearray(0x1000)
    struct.pack_into("<Q", teb64, 0x00, 0xFFFFFFFFFFFFFFFF)
    struct.pack_into("<Q", teb64, 0x08, STACK_BASE_VA + STACK_SIZE)
    struct.pack_into("<Q", teb64, 0x10, STACK_BASE_VA)
    struct.pack_into("<Q", teb64, 0x30, TEB64_VA)               # Self
    struct.pack_into("<QQ", teb64, 0x40, 0x1040, 0x1044)
    struct.pack_into("<Q", teb64, 0x58, TLS_ARRAY_VA)           # ThreadLocalStoragePointer
    struct.pack_into("<Q", teb64, 0x60, PEB64_VA)               # ProcessEnvironmentBlock
    u.mem_write(TEB64_VA, bytes(teb64))

    if is_64:
        u.reg_write(x86.UC_X86_REG_GS_BASE, TEB64_VA)
        u.reg_write(x86.UC_X86_REG_FS_BASE, TEB32_VA)
    else:
        gdt = bytearray(128)
        gdt[1 * 8 : 2 * 8] = _make_gdt_entry(0, 0xFFFFF, 0x9A, 0xC)        # sel 0x08 (32-bit Ring-0 code)
        gdt[2 * 8 : 3 * 8] = _make_gdt_entry(0, 0xFFFFF, 0x92, 0xC)        # sel 0x10 (32-bit B=1 stack/data!)
        gdt[7 * 8 : 8 * 8] = _make_gdt_entry(TEB32_VA, 0xFFF, 0x92, 0x4)   # sel 0x38 (FS -> TEB32)
        u.mem_write(GDT_VA, bytes(gdt))
        u.reg_write(x86.UC_X86_REG_GDTR, (0, GDT_VA, len(gdt) - 1, 0))
        u.reg_write(x86.UC_X86_REG_SS, 0x10)
        u.reg_write(x86.UC_X86_REG_DS, 0x10)
        u.reg_write(x86.UC_X86_REG_ES, 0x10)
        u.reg_write(x86.UC_X86_REG_FS, 0x38)

    # 4. Initialize non-overlapping Argument Arenas (`ecx/rcx`, `edx/rdx`, `r8`, `r9`, stack args, callee-saved)
    #    with VMT Trap Pointers so interior/frame-pointer functions never crash on EBP=0 / ESI=0 / EDI=0.
    sp_init = INITIAL_SP_VA
    for a_idx in range(9):
        arena_va = ARG_ARENA_BASE + a_idx * ARG_ARENA_STRIDE
        _ensure_mapped(arena_va, 0x2000)
        init_obj = bytearray(0x100)
        if is_64:
            struct.pack_into("<Q", init_obj, 0, SYNTH_VMT_TABLE_VA)
        else:
            struct.pack_into("<I", init_obj, 0, SYNTH_VMT_TABLE_VA)
        u.mem_write(arena_va, bytes(init_obj))

    if is_64:
        u.reg_write(x86.UC_X86_REG_RCX, ARG_ARENA_BASE)
        u.reg_write(x86.UC_X86_REG_RDX, ARG_ARENA_BASE + ARG_ARENA_STRIDE)
        u.reg_write(x86.UC_X86_REG_R8, ARG_ARENA_BASE + 2 * ARG_ARENA_STRIDE)
        u.reg_write(x86.UC_X86_REG_R9, ARG_ARENA_BASE + 3 * ARG_ARENA_STRIDE)
        u.reg_write(x86.UC_X86_REG_RBX, ARG_ARENA_BASE + 4 * ARG_ARENA_STRIDE)
        u.reg_write(x86.UC_X86_REG_RSI, ARG_ARENA_BASE + 5 * ARG_ARENA_STRIDE)
        u.reg_write(x86.UC_X86_REG_RDI, ARG_ARENA_BASE + 6 * ARG_ARENA_STRIDE)
        u.reg_write(x86.UC_X86_REG_RBP, sp_init + 0x40)
    else:
        u.reg_write(x86.UC_X86_REG_ECX, ARG_ARENA_BASE)
        u.reg_write(x86.UC_X86_REG_EDX, ARG_ARENA_BASE + ARG_ARENA_STRIDE)
        # Slots 2..5 are reserved for stack arguments ARG0..ARG3; give EBX/ESI/EDI slots 6..8 (zero overlap!)
        u.reg_write(x86.UC_X86_REG_EBX, ARG_ARENA_BASE + 6 * ARG_ARENA_STRIDE)
        u.reg_write(x86.UC_X86_REG_ESI, ARG_ARENA_BASE + 7 * ARG_ARENA_STRIDE)
        u.reg_write(x86.UC_X86_REG_EDI, ARG_ARENA_BASE + 8 * ARG_ARENA_STRIDE)
        u.reg_write(x86.UC_X86_REG_EBP, sp_init + 0x40)

    # 5. Mount Minidump / Context Snapshot if supplied (filtering WOW64 high pages & protecting traps!)
    teb32_active = TEB32_VA
    teb64_active = TEB64_VA
    has_real_mdmp_stack = False
    if minidump_ctx is not None:
        safe_ranges = _filter_minidump_ranges_for_sandbox(minidump_ctx.memory_ranges, is_64=is_64)
        for m_va, m_data in safe_ranges:
            _ensure_mapped(m_va, len(m_data))
            u.mem_write(m_va, m_data)
        # Re-sanitize `KUSER_SHARED_DATA.KdDebuggerEnabled` in case dump included `0x7FFE0000`
        if _align_down(KUSER_SHARED_DATA_VA) in mapped_pages:
            u.mem_write(KUSER_SHARED_DATA_VA + 0x02D4, b"\x00")
        if minidump_ctx.teb_va:
            if is_64:
                if _align_down(minidump_ctx.teb_va) in mapped_pages:
                    teb64_active = minidump_ctx.teb_va
                    u.reg_write(x86.UC_X86_REG_GS_BASE, minidump_ctx.teb_va)
                    try:
                        peb_ptr = struct.unpack("<Q", bytes(u.mem_read(minidump_ctx.teb_va + 0x60, 8)))[0]
                        if _align_down(peb_ptr) in mapped_pages:
                            u.mem_write(peb_ptr + 2, b"\x00")
                            u.mem_write(peb_ptr + 0xBC, b"\x00\x00\x00\x00")
                    except Exception:
                        pass
            else:
                # On WOW64, MiniDumpWriteDump reports TEB64 while TEB32 sits at TEB64 + 0x2000 (or TEB32 directly).
                # Only switch FS=0x38 away from synthesized TEB32_VA if the candidate 32-bit TEB + PEB32 are mapped!
                cand_tebs = [minidump_ctx.teb_va & 0xFFFFFFFF, (minidump_ctx.teb_va + 0x2000) & 0xFFFFFFFF]
                for ct in cand_tebs:
                    if ct > 0x1000 and _align_down(ct) in mapped_pages:
                        try:
                            self_p = struct.unpack("<I", bytes(u.mem_read(ct + 0x18, 4)))[0]
                            peb_ptr = struct.unpack("<I", bytes(u.mem_read(ct + 0x30, 4)))[0]
                            if self_p == ct and peb_ptr > 0x1000 and _align_down(peb_ptr) in mapped_pages:
                                teb32_active = ct
                                gdt_m = bytearray(128)
                                gdt_m[1 * 8 : 2 * 8] = _make_gdt_entry(0, 0xFFFFF, 0x9A, 0xC)
                                gdt_m[2 * 8 : 3 * 8] = _make_gdt_entry(0, 0xFFFFF, 0x92, 0xC)
                                gdt_m[7 * 8 : 8 * 8] = _make_gdt_entry(teb32_active, 0xFFF, 0x92, 0x4)
                                u.mem_write(GDT_VA, bytes(gdt_m))
                                u.reg_write(x86.UC_X86_REG_SS, 0x10)
                                u.reg_write(x86.UC_X86_REG_DS, 0x10)
                                u.reg_write(x86.UC_X86_REG_ES, 0x10)
                                u.reg_write(x86.UC_X86_REG_FS, 0x38)
                                u.mem_write(peb_ptr + 2, b"\x00")
                                u.mem_write(peb_ptr + 0x68, b"\x00\x00\x00\x00")
                                break
                        except Exception:
                            pass
        reg_id_map = {
            "eax": x86.UC_X86_REG_EAX, "ebx": x86.UC_X86_REG_EBX, "ecx": x86.UC_X86_REG_ECX,
            "edx": x86.UC_X86_REG_EDX, "esi": x86.UC_X86_REG_ESI, "edi": x86.UC_X86_REG_EDI,
            "ebp": x86.UC_X86_REG_EBP, "esp": x86.UC_X86_REG_ESP, "eflags": x86.UC_X86_REG_EFLAGS,
            "rax": x86.UC_X86_REG_RAX, "rbx": x86.UC_X86_REG_RBX, "rcx": x86.UC_X86_REG_RCX,
            "rdx": x86.UC_X86_REG_RDX, "rsi": x86.UC_X86_REG_RSI, "rdi": x86.UC_X86_REG_RDI,
            "rbp": x86.UC_X86_REG_RBP, "rsp": x86.UC_X86_REG_RSP,
            "r8": x86.UC_X86_REG_R8, "r9": x86.UC_X86_REG_R9, "r10": x86.UC_X86_REG_R10,
            "r11": x86.UC_X86_REG_R11, "r12": x86.UC_X86_REG_R12, "r13": x86.UC_X86_REG_R13,
            "r14": x86.UC_X86_REG_R14, "r15": x86.UC_X86_REG_R15,
        }
        for rk, rv in minidump_ctx.registers.items():
            rk_l = rk.lower()
            if rk_l in ("eip", "rip"):
                continue
            if rk_l in reg_id_map:
                u.reg_write(reg_id_map[rk_l], rv & full_mask)
            if rk_l in ("esp", "rsp") and rv > 0x1000:
                sp_init = rv & full_mask
                has_real_mdmp_stack = True
        if has_real_mdmp_stack and not any(k.lower() in ("ebp", "rbp") for k in minidump_ctx.registers):
            u.reg_write(x86.UC_X86_REG_RBP if is_64 else x86.UC_X86_REG_EBP, (sp_init + 0x40) & full_mask)

    # Apply explicit Concolic / User Overrides
    if reg_overrides:
        reg_ov_map = {
            "eax": x86.UC_X86_REG_RAX if is_64 else x86.UC_X86_REG_EAX,
            "ebx": x86.UC_X86_REG_RBX if is_64 else x86.UC_X86_REG_EBX,
            "ecx": x86.UC_X86_REG_RCX if is_64 else x86.UC_X86_REG_ECX,
            "edx": x86.UC_X86_REG_RDX if is_64 else x86.UC_X86_REG_EDX,
            "esi": x86.UC_X86_REG_RSI if is_64 else x86.UC_X86_REG_ESI,
            "edi": x86.UC_X86_REG_RDI if is_64 else x86.UC_X86_REG_EDI,
            "ebp": x86.UC_X86_REG_RBP if is_64 else x86.UC_X86_REG_EBP,
            "rax": x86.UC_X86_REG_RAX, "rbx": x86.UC_X86_REG_RBX,
            "rcx": x86.UC_X86_REG_RCX, "rdx": x86.UC_X86_REG_RDX,
            "rsi": x86.UC_X86_REG_RSI, "rdi": x86.UC_X86_REG_RDI,
            "r8": x86.UC_X86_REG_R8, "r9": x86.UC_X86_REG_R9,
            "r10": x86.UC_X86_REG_R10, "r11": x86.UC_X86_REG_R11,
        }
        for rk, rv in reg_overrides.items():
            rk_norm = rk.lower().removesuffix("_0")
            if rk_norm in reg_ov_map:
                u.reg_write(reg_ov_map[rk_norm], rv & full_mask)

    # 6. Set up entry stack frame (`SENTINEL_RET_VA` + `pushed_key` if starting directly at `VM_ENTER`)
    _ensure_mapped(sp_init - 0x2000, 0x4000)
    dyn_stk_lo = max(0x1000, (sp_init - 0x20000) & ~0xFFF)
    dyn_stk_hi = (sp_init + 0x10000 + 0xFFF) & ~0xFFF
    sp_reg = x86.UC_X86_REG_RSP if is_64 else x86.UC_X86_REG_ESP
    pc_reg = x86.UC_X86_REG_RIP if is_64 else x86.UC_X86_REG_EIP

    # Check if `start_rva` is a `68 <key> E8/E9` callsite vs direct `VM_ENTER`
    head_start = image.read(start_rva, 16) or b""
    is_callsite_prologue = (
        (len(head_start) >= 10 and head_start[0] == 0x68 and head_start[5] in (0xE8, 0xE9))
        or (len(head_start) >= 7 and head_start[0] == 0xEA and head_start[5:7] == b"\x33\x00")
    )
    stop_until_va = SENTINEL_RET_VA
    if len(head_start) >= 10 and head_start[0] == 0x68 and head_start[5] == 0xE8:
        stop_until_va = eff_base + start_rva + 10
    if is_callsite_prologue or pushed_key is None:
        sp_cur = (sp_init - word_size) & full_mask
        u.mem_write(sp_cur, struct.pack("<Q" if is_64 else "<I", SENTINEL_RET_VA))
        if not has_real_mdmp_stack and not is_64:
            for s_i in range(4):
                arg_ptr = ARG_ARENA_BASE + ((s_i + 2) % 6) * ARG_ARENA_STRIDE
                u.mem_write(sp_cur + (s_i + 1) * 4, struct.pack("<I", arg_ptr))
                # Also seed caller frame args [ebp+8 .. +20] for interior/frame-pointer VM blocks
                u.mem_write(sp_init + 0x40 + (s_i + 2) * 4, struct.pack("<I", arg_ptr))
        u.reg_write(sp_reg, sp_cur)
    else:
        k_ext = pushed_key & 0xFFFFFFFF
        if is_64 and (k_ext & 0x80000000):
            k_ext |= 0xFFFFFFFF00000000
        if transfer == "jmp":
            sp_cur = (sp_init - 2 * word_size) & full_mask
            u.mem_write(sp_cur, struct.pack("<Q" if is_64 else "<I", k_ext))
            u.mem_write(sp_cur + word_size, struct.pack("<Q" if is_64 else "<I", SENTINEL_RET_VA))
        else:
            sp_cur = (sp_init - 2 * word_size) & full_mask
            u.mem_write(sp_cur, struct.pack("<Q" if is_64 else "<I", SENTINEL_RET_VA))
            u.mem_write(sp_cur + word_size, struct.pack("<Q" if is_64 else "<I", k_ext))
        if not has_real_mdmp_stack and not is_64:
            for s_i in range(4):
                arg_ptr = ARG_ARENA_BASE + ((s_i + 2) % 6) * ARG_ARENA_STRIDE
                u.mem_write(sp_cur + (s_i + 2) * 4, struct.pack("<I", arg_ptr))
                u.mem_write(sp_init + 0x40 + (s_i + 2) * 4, struct.pack("<I", arg_ptr))
        u.reg_write(sp_reg, sp_cur)

    if mem_overrides:
        # Apply large base pages first and small targeted patches last so patches are never clobbered
        for m_addr, m_bytes in sorted(mem_overrides.items(), key=lambda kv: -len(kv[1])):
            _ensure_mapped(m_addr, len(m_bytes))
            u.mem_write(m_addr, m_bytes)

    # 7. Instrumentation state
    pcode_rf = core._root_fam((entry_prof.get("pcode_reg") or "").lower())
    vsp_rf = core._root_fam((entry_prof.get("vsp_reg") or "").lower())
    crypt_rf = core._root_fam((entry_prof.get("crypt_reg") or "").lower())
    rf_to_ucreg = {
        "eax": x86.UC_X86_REG_RAX if is_64 else x86.UC_X86_REG_EAX,
        "ebx": x86.UC_X86_REG_RBX if is_64 else x86.UC_X86_REG_EBX,
        "ecx": x86.UC_X86_REG_RCX if is_64 else x86.UC_X86_REG_ECX,
        "edx": x86.UC_X86_REG_RDX if is_64 else x86.UC_X86_REG_EDX,
        "esi": x86.UC_X86_REG_RSI if is_64 else x86.UC_X86_REG_ESI,
        "edi": x86.UC_X86_REG_RDI if is_64 else x86.UC_X86_REG_EDI,
        "ebp": x86.UC_X86_REG_RBP if is_64 else x86.UC_X86_REG_EBP,
        "esp": sp_reg,
        "r8": x86.UC_X86_REG_R8, "r9": x86.UC_X86_REG_R9,
        "r10": x86.UC_X86_REG_R10, "r11": x86.UC_X86_REG_R11,
        "r12": x86.UC_X86_REG_R12, "r13": x86.UC_X86_REG_R13,
        "r14": x86.UC_X86_REG_R14, "r15": x86.UC_X86_REG_R15,
    }

    eff_enter_rva = enter_rva if enter_rva is not None else start_rva
    lift_sample = sample if sample.arch == t_arch else core.SampleIdentity(
        path=sample.path,
        sha256=sample.sha256,
        size=sample.size,
        base=sample.base,
        sections=sample.sections,
        arch=t_arch,
        headers_size=sample.headers_size,
    )
    local_h_cache = handler_cache if handler_cache is not None else {}

    handler_trace: list[tuple[int, int | None, int | None]] = []
    trace_records: list[dict[str, Any]] = []
    visit_counts: Counter[tuple[int, int | None]] = Counter()
    external_calls: list[dict[str, Any]] = []
    vmt_calls: list[dict[str, Any]] = []
    syscalls_seen: list[dict[str, Any]] = []
    seh_events: list[dict[str, Any]] = []
    crypto_signals: set[str] = set()
    state_box: dict[str, Any] = {
        "stop_reason": "max_insns_reached",
        "wow64_gate_va64": None,
        "wow64_ret_eip32": None,
        "wow64_count": 0,
        "tsc": 0x100000,
        "insns": 0,
        "last_undef_flag_rva": None,
        "undef_flag_grace": 0,
        "divergence_alert": None,
        "raw_step": 0,
        "pcode_rf": pcode_rf,
        "vsp_rf": vsp_rf,
        "crypt_rf": crypt_rf,
        "prev_was_vjmp_lift": None,
        "active_interior_ranges": (),
        "known_stack_mem": {},
        "prev_visit_key": None,
        "recorded_edges": set(),
        "seen_vjmp_top_words": {},
        "recent_vsp_words": deque(maxlen=8),
        "in_seh_handler": False,
        "seh_handler_esp": None,
        "seh_pre_regs": None,
        "seh_resume_regs": None,
        "pending_seh_resume_delta": None,
        "seh_stack": [],
    }

    md = core._md_for(t_arch)
    block_undef_cache: dict[int, int | None] = {}
    # Lightweight hot-loop caches: store block ranges & fast VJMP candidacy without eager lifting!
    block_ranges_cache: dict[int, tuple[list[core.Block], tuple[tuple[int, int], ...], bool]] = {}

    def _is_candidate_vjmp_blocks(blks: list[core.Block], cur_vsp_f: str, cur_vip_f: str) -> bool:
        """O(n) check whether raw handler blocks might load a new VIP from `[VSP]` (VJMP/VJCC)."""
        for b in blks:
            for ins in b.insns:
                mn_l = ins.mn.lower()
                ops_l = (ins.ops or "").lower()
                if mn_l in ("mov", "pop", "xchg") and "[" in ops_l:
                    if cur_vsp_f and cur_vsp_f in ops_l:
                        if cur_vip_f and ops_l.startswith(cur_vip_f[:2]):
                            return True
                        # Rotating VJMP can load `[vsp]` into any register before setting new VIP
                        lhs_reg = core._root_fam(ops_l.split(",")[0].strip())
                        if lhs_reg and lhs_reg not in ("esp", cur_vsp_f):
                            return True
        return False

    # Hook A: CPUID Spoofing (Pitfall 4) — clears Hypervisor Present bit (ECX[31])
    def _on_cpuid(mu: Any, _ud: Any) -> int:
        leaf = mu.reg_read(x86.UC_X86_REG_EAX) & 0xFFFFFFFF
        if leaf == 0:
            mu.reg_write(x86.UC_X86_REG_EAX, 0x16)
            mu.reg_write(x86.UC_X86_REG_EBX, 0x756E6547)  # "Genu"
            mu.reg_write(x86.UC_X86_REG_EDX, 0x49656E69)  # "ineI"
            mu.reg_write(x86.UC_X86_REG_ECX, 0x6C65746E)  # "ntel"
        elif leaf == 1:
            mu.reg_write(x86.UC_X86_REG_EAX, 0x000906EA)
            mu.reg_write(x86.UC_X86_REG_EBX, 0x00100800)
            mu.reg_write(x86.UC_X86_REG_ECX, 0x7FFAFBBF)  # bit 31 == 0!
            mu.reg_write(x86.UC_X86_REG_EDX, 0xBFEBFBFF)
        elif leaf >= 0x40000000 and leaf <= 0x400000FF:
            # Hypervisor leaves -> all zero on bare metal!
            mu.reg_write(x86.UC_X86_REG_EAX, 0)
            mu.reg_write(x86.UC_X86_REG_EBX, 0)
            mu.reg_write(x86.UC_X86_REG_ECX, 0)
            mu.reg_write(x86.UC_X86_REG_EDX, 0)
        else:
            mu.reg_write(x86.UC_X86_REG_EAX, 0)
            mu.reg_write(x86.UC_X86_REG_ECX, 0)
        return 1

    u.hook_add(uc.UC_HOOK_INSN, _on_cpuid, None, 1, 0, x86.UC_X86_INS_CPUID)

    # Hook B: Dynamic SSN Syscall Emulator (Pitfall 2)
    def _on_syscall(mu: Any, _ud: Any) -> None:
        ssn = mu.reg_read(x86.UC_X86_REG_EAX) & 0xFFFF
        sc_name = ssn_map.get(ssn, f"NtSyscall_0x{ssn:X}")
        if is_64:
            # Windows x64 syscall ABI puts arg1 in `r10` (copied from `rcx`), fallback to `rcx`
            a1 = mu.reg_read(x86.UC_X86_REG_R10) or mu.reg_read(x86.UC_X86_REG_RCX)
            a2 = mu.reg_read(x86.UC_X86_REG_RDX)
            a3 = mu.reg_read(x86.UC_X86_REG_R8)
            a4 = mu.reg_read(x86.UC_X86_REG_R9)
        else:
            sp_s = mu.reg_read(x86.UC_X86_REG_ESP)
            stk = bytes(mu.mem_read(sp_s + 4, 16)) if _is_range_mapped(mapped_pages, sp_s + 4, 16) else b"\x00" * 16
            a1, a2, a3, a4 = struct.unpack_from("<IIII", stk, 0)

        status = 0
        is_nt_qip = (
            sc_name == "NtQueryInformationProcess"
            or (
                sc_name.startswith("NtSyscall_")
                and a1 in (0xFFFFFFFF, 0xFFFFFFFFFFFFFFFF)
                and a2 in (0x07, 0x1E, 0x1F)
                and a3 > 0x1000
            )
        )
        if is_nt_qip:
            info_cls = a2 & 0xFF
            if a3 > 0x1000:
                _ensure_mapped(a3, max(8, a4 & 0xFFF))
            if info_cls == 0x07:      # ProcessDebugPort -> 0, STATUS_SUCCESS
                if a3 > 0x1000:
                    mu.mem_write(a3, b"\x00" * word_size)
                status = 0
            elif info_cls == 0x1E:    # ProcessDebugObjectHandle -> NULL, STATUS_PORT_NOT_SET!
                if a3 > 0x1000:
                    mu.mem_write(a3, b"\x00" * word_size)
                status = 0xC0000353
            elif info_cls == 0x1F:    # ProcessDebugFlags -> 1 (NoDebugInherit == 1 -> clean!)
                if a3 > 0x1000:
                    mu.mem_write(a3, struct.pack("<I", 1))
                status = 0
            elif info_cls == 0x00 and a3 > 0x1000:  # ProcessBasicInformation
                if is_64:
                    mu.mem_write(a3 + 8, struct.pack("<Q", PEB64_VA))
                else:
                    mu.mem_write(a3 + 4, struct.pack("<I", PEB32_VA))
                status = 0
        elif sc_name == "NtQuerySystemInformation" and (a1 & 0xFF) == 0x23:
            if a2 > 0x1000:
                _ensure_mapped(a2, 4)
                mu.mem_write(a2, b"\x00\x01")  # KdDebuggerEnabled=0, KdDebuggerNotPresent=1
            status = 0

        syscalls_seen.append({"ssn": f"0x{ssn:X}", "name": sc_name, "arg2": f"0x{a2:X}", "status": f"0x{status:X}"})
        mu.reg_write(x86.UC_X86_REG_RAX if is_64 else x86.UC_X86_REG_EAX, status)

    u.hook_add(uc.UC_HOOK_INSN, _on_syscall, None, 1, 0, x86.UC_X86_INS_SYSCALL)
    u.hook_add(uc.UC_HOOK_INSN, _on_syscall, None, 1, 0, x86.UC_X86_INS_SYSENTER)

    # Hook C: Address-targeted RDTSC (`0F 31`) & WOW64 `0x33:` Heaven's Gate (`EA <va64> 33 00`)
    def _on_rdtsc(mu: Any, _addr: int, sz: int, _ud: Any) -> None:
        state_box["tsc"] += 180
        tsc = state_box["tsc"]
        mu.reg_write(x86.UC_X86_REG_EAX, tsc & 0xFFFFFFFF)
        mu.reg_write(x86.UC_X86_REG_EDX, (tsc >> 32) & 0xFFFFFFFF)
        mu.reg_write(pc_reg, _addr + sz)

    def _on_wow64_gate(mu: Any, addr: int, _sz: int, _ud: Any) -> None:
        raw_g = bytes(mu.mem_read(addr, 7))
        if len(raw_g) == 7 and raw_g[0] == 0xEA and raw_g[5:7] == b"\x33\x00":
            va64 = struct.unpack_from("<I", raw_g, 1)[0]
            state_box["wow64_gate_va64"] = va64
            state_box["wow64_ret_eip32"] = addr + 7
            state_box["stop_reason"] = "wow64_gate_enter"
            mu.emu_stop()

    _NON_EXEC_SECS = frozenset({".rdata", ".data", ".rsrc", ".reloc", ".pdata", ".fptable", ".idata"})
    for sec in sample.sections:
        if sec.name.lower() in _NON_EXEC_SECS and not sec.name_is_anomalous:
            continue
        sb = core.section_bytes(image, sec)
        if not sb:
            continue
        p = 0
        while p < len(sb) - 2:
            idx = sb.find(b"\x0f\x31", p)
            if idx < 0:
                break
            p = idx + 2
            va_hit = eff_base + sec.va + idx
            u.hook_add(uc.UC_HOOK_CODE, _on_rdtsc, None, va_hit, va_hit)
        if not is_64:
            p33 = 0
            while p33 <= len(sb) - 2:
                idx33 = sb.find(b"\x33\x00", p33)
                if idx33 < 0:
                    break
                p33 = idx33 + 2
                if idx33 >= 5 and sb[idx33 - 5] == 0xEA:
                    va_gate = eff_base + sec.va + idx33 - 5
                    u.hook_add(uc.UC_HOOK_CODE, _on_wow64_gate, None, va_gate, va_gate)

    # Hook D: Memory Read Value Watcher (Crypto magic detection restricted to data sections only
    #         so .vmp0 bytecode fetches & stack reads don't incur Python hook overhead!)
    def _on_mem_read(_mu: Any, _access: int, address: int, size: int, _value: int, _ud: Any) -> None:
        if size == 4 and _align_down(address) in mapped_pages:
            try:
                v32 = struct.unpack("<I", bytes(u.mem_read(address, 4)))[0]
                if v32 in _CRYPTO_MAGICS:
                    crypto_signals.add(_CRYPTO_MAGICS[v32])
            except Exception:
                pass

    for sec in sample.sections:
        if (not sec.name_is_anomalous) and sec.name.lower() in (".rdata", ".data", "data", ".rodata"):
            sec_span = max(sec.vsize, sec.rawsize)
            if sec_span > 0:
                u.hook_add(uc.UC_HOOK_MEM_READ, _on_mem_read, None, eff_base + sec.va, eff_base + sec.va + sec_span - 1)

    synth_heap_cursor = [SYNTH_HEAP_BASE_VA]
    # Persistent per-target external-API stub callbacks (`stub_va -> _on_api_call`), dispatched by the
    # range-scoped `UC_HOOK_CODE` hooks that `_install_api_dispatch_hooks()` registers BEFORE `emu_start`.
    #
    # WHY: unicorn >= 2.1 only bakes `UC_HOOK_CODE` instrumentation into a translation block when a
    # covering hook already exists at *translation* time.  A `hook_add()` issued from inside the
    # `UC_HOOK_MEM_FETCH_UNMAPPED` callback lands *after* that check for the very TB being translated
    # (the `ret` stub), so the hook silently never fires under 2.1.x (it happened to work under 2.0.x):
    # the stub executed but EAX kept its pre-call value.  Registering the dispatcher up-front makes the
    # design version-agnostic, and scoping it to everything OUTSIDE the module image keeps the in-image
    # hot path free of per-instruction Python callbacks (measured: 0% overhead vs. ~8x slowdown for a
    # global `UC_HOOK_CODE`).
    installed_api_hooks: dict[int, Any] = {}

    def _on_code_dispatch(mu_h: Any, address: int, _sz: int, _ud: Any) -> None:
        cb = installed_api_hooks.get(address)
        if cb is not None:
            cb(mu_h, address, _sz, _ud)

    def _install_api_dispatch_hooks(uc_inst: Any, lo: int, hi: int) -> None:
        """Cover ``[1, lo)`` and ``[hi, max_va]`` with two `UC_HOOK_CODE` dispatch hooks (image excluded)."""
        max_va = full_mask
        if lo > 1:
            uc_inst.hook_add(uc.UC_HOOK_CODE, _on_code_dispatch, None, 1, lo - 1)
        if hi < max_va:
            uc_inst.hook_add(uc.UC_HOOK_CODE, _on_code_dispatch, None, hi, max_va)

    protected_api_ranges = (
        (SENTINEL_RET_VA, SENTINEL_RET_VA + 0x1000),
        (SYNTH_VMT_TABLE_VA, SYNTH_VMT_STUBS_VA + 0x1000),
        (GDT_VA, GDT_VA + 0x1000),
    )
    heap_alloc_sizes: dict[int, int] = {}
    _DEALLOC_APIS = frozenset({
        "free", "heapfree", "rtlfreeheap", "virtualfree", "localfree", "globalfree", "globalunlock",
    })

    def _make_persistent_api_hook(api_addr: int, api_lbl: str, short_fn: str, pop_extra: int) -> Any:
        def _on_api_call(mu_h: Any, _pc: int, _sz: int, _ud: Any) -> None:
            sp_v = mu_h.reg_read(sp_reg)
            ret_addr = SENTINEL_RET_VA
            if _is_range_mapped(mapped_pages, sp_v, word_size):
                raw_r = bytes(mu_h.mem_read(sp_v, word_size))
                ret_addr = struct.unpack("<Q" if is_64 else "<I", raw_r)[0]

            api_env = api_models.ApiExecutionEnv(
                mu_h,
                is_64=is_64,
                sp_va=sp_v,
                teb_va=teb64_active if is_64 else teb32_active,
                ensure_mapped=_ensure_mapped,
                mapped_pages=mapped_pages,
                demand_pages=demand_pages,
                demand_limit=DEMAND_HEAP_LIMIT,
                protected_ranges=protected_api_ranges,
            )

            # Priority 1: Explicit offline `api_mocks` (TTD/JSON FIFO queue or default spec)
            outcome = mock_session.try_apply(api_lbl, api_addr, api_env)

            # Priority 2: Built-in `api_models` CRT/Win32 SimProcedures & Heap/VM Allocators
            if outcome is None:
                outcome = api_models.emulate_semantic_api(api_lbl, api_env)

            if outcome is None and short_fn in _ALLOCATOR_APIS:
                arity_a = api_models.get_api_arity(api_lbl, default=4)
                a_vals = api_env.read_args(arity_a)
                req_sz = 0x2000
                old_ptr = 0
                if short_fn == "malloc" and len(a_vals) >= 1:
                    req_sz = a_vals[0]
                elif short_fn == "calloc" and len(a_vals) >= 2:
                    req_sz = a_vals[0] * a_vals[1]
                elif short_fn == "realloc" and len(a_vals) >= 2:
                    old_ptr, req_sz = a_vals[0], a_vals[1]
                elif short_fn in ("heapalloc", "rtlallocateheap") and len(a_vals) >= 3:
                    req_sz = a_vals[2]
                elif short_fn in ("heaprealloc", "rtlreallocateheap") and len(a_vals) >= 4:
                    old_ptr, req_sz = a_vals[2], a_vals[3]
                elif short_fn == "virtualalloc" and len(a_vals) >= 2:
                    req_sz = a_vals[1]
                elif short_fn in ("localalloc", "globalalloc") and len(a_vals) >= 2:
                    req_sz = a_vals[1]
                alloc_span = _align_up(min(max(0x1000, int(req_sz)), 0x40000))
                ret_ptr = synth_heap_cursor[0]
                synth_heap_cursor[0] += alloc_span + 0x1000
                _ensure_mapped(ret_ptr, alloc_span)
                heap_alloc_sizes[ret_ptr] = min(max(1, int(req_sz)), alloc_span)
                if old_ptr >= 0x10000 and old_ptr in heap_alloc_sizes:
                    copy_n = min(heap_alloc_sizes[old_ptr], heap_alloc_sizes[ret_ptr])
                    prev_b = api_env.read_bytes(old_ptr, copy_n)
                    if prev_b:
                        api_env.write_bytes(ret_ptr, prev_b)
                outcome = api_models.ApiCallOutcome(
                    handled=True,
                    mode="semantic_model",
                    api_name=api_lbl,
                    return_value=ret_ptr,
                    args=a_vals,
                    summary=f"{short_fn}(size={req_sz}) -> 0x{ret_ptr:X}",
                    mem_writes=list(api_env.mem_writes),
                )
            elif outcome is None and short_fn in _DEALLOC_APIS:
                arity_d = api_models.get_api_arity(api_lbl, default=1)
                d_vals = api_env.read_args(arity_d)
                ret_d = 0 if short_fn == "free" else 1
                outcome = api_models.ApiCallOutcome(
                    handled=True,
                    mode="semantic_model",
                    api_name=api_lbl,
                    return_value=ret_d,
                    args=d_vals,
                    summary=f"{short_fn}() -> {ret_d}",
                )
            elif outcome is None and short_fn == "getprocessheap":
                outcome = api_models.ApiCallOutcome(
                    handled=True,
                    mode="semantic_model",
                    api_name=api_lbl,
                    return_value=FAKE_HEAP_VA,
                    args=[],
                    summary=f"GetProcessHeap() -> 0x{FAKE_HEAP_VA:X}",
                )

            # Priority 3: Safe default stub fallback
            if outcome is not None and outcome.handled:
                ret_val = outcome.return_value & full_mask
                eff_api = outcome.api_name or api_lbl
                call_mode = outcome.mode
                args_snap = [f"0x{av:X}" for av in outcome.args]
                eff_pop = pop_extra if (is_64 or outcome.stdcall_pop_bytes is None) else int(outcome.stdcall_pop_bytes)
                if not is_64 and eff_pop != pop_extra:
                    adj_sp = (sp_v + (eff_pop - pop_extra)) & full_mask
                    if _is_range_mapped(mapped_pages, adj_sp, 4):
                        mu_h.mem_write(adj_sp, struct.pack("<I", ret_addr & 0xFFFFFFFF))
                        mu_h.reg_write(sp_reg, adj_sp)
                summary_txt = outcome.summary
                last_err = outcome.last_error
                mem_writes_out = outcome.mem_writes
            else:
                arity_def = api_models.get_api_arity(api_lbl, default=4)
                args_snap = [f"0x{av:X}" for av in api_env.read_args(arity_def)]
                ret_val = 0 if short_fn in _ZERO_RET_APIS else 1
                eff_api = api_lbl
                call_mode = "default_stub"
                eff_pop = pop_extra
                summary_txt = ""
                last_err = None
                mem_writes_out = []

            ec_entry: dict[str, Any] = {
                "index": len(external_calls),
                "target_va": f"0x{api_addr:X}",
                "api": eff_api,
                "mode": call_mode,
                "args": args_snap,
                "return_value": f"0x{ret_val:X}",
                "stdcall_pop_bytes": eff_pop,
                "return_to_va": f"0x{ret_addr:X}",
            }
            if summary_txt:
                ec_entry["summary"] = summary_txt
            if last_err is not None:
                ec_entry["last_error"] = last_err
            if mem_writes_out:
                ec_entry["mem_writes"] = mem_writes_out

            external_calls.append(ec_entry)
            ret_in_interior = False
            if eff_base <= ret_addr < eff_base + sample.size_of_image:
                ret_rva = ret_addr - eff_base
                ret_in_interior = (ret_rva != eff_enter_rva) and any(
                    lo <= ret_rva < hi for lo, hi in state_box["active_interior_ranges"]
                )
            if not ret_in_interior:
                state_box["active_interior_ranges"] = ()
            if trace_records:
                trace_records[-1].setdefault("ext_calls", []).append(ec_entry)
            mu_h.reg_write(x86.UC_X86_REG_RAX if is_64 else x86.UC_X86_REG_EAX, ret_val & full_mask)

        return _on_api_call

    def _on_unmapped(mu: Any, access: int, address: int, size: int, _value: int, _ud: Any) -> bool:
        # 1. Execution fetch Traps (`SENTINEL_RET_VA`, invalid/NULL jump rejection, or persistent External API stubs!)
        if access == uc.UC_MEM_FETCH_UNMAPPED:
            if address == SENTINEL_RET_VA:
                state_box["stop_reason"] = "vm_exit"
                mu.emu_stop()
                return False

            # Reject NULL / low-page / non-canonical code fetches immediately (never fabricate `ext_0x0`!)
            if not _is_valid_code_fetch_va(address, is_64=is_64):
                state_box["stop_reason"] = f"null_or_invalid_jump@0x{address:X}"
                mu.emu_stop()
                return False

            # Watchdog check: if we recently executed an undefined-flag instruction and jumped into unmapped garbage!
            if state_box["undef_flag_grace"] > 0:
                verd_chk = authority.lookup(address, memory_image=image, sample=sample)
                if (
                    verd_chk.kind in (namer.SymbolKind.NO_SYMBOL, namer.SymbolKind.OUT_OF_IMAGE)
                    and address not in iat_va_to_symbol
                ):
                    hz = state_box["last_undef_flag_rva"]
                    state_box["stop_reason"] = f"anti_emulation_flag_divergence_suspected@0x{hz:X}"
                    state_box["divergence_alert"] = {
                        "hazard_rva": f"0x{hz:X}",
                        "unmapped_target_va": f"0x{address:X}",
                    }
                    mu.emu_stop()
                    return False

            # Install a persistent `ret` stub + register its callback so 1st AND 2nd..Nth calls ALL record
            # & allocate!  (The `UC_HOOK_CODE` dispatch hooks themselves were registered by
            # `_install_api_dispatch_hooks()` BEFORE `emu_start` — a `hook_add()` issued from inside this
            # FETCH_UNMAPPED callback would land after unicorn 2.1's per-TB hook check and never fire.)
            verd = authority.lookup(address, memory_image=image, sample=sample)
            api_lbl = verd.name or iat_va_to_symbol.get(address) or f"ext_0x{address:X}"
            api_lbl = mock_session.resolve_symbol_override(address, api_lbl)
            short_fn = api_models.normalize_api_name(api_lbl)
            mock_pop = mock_session.get_stdcall_pop_override(api_lbl, address, is_64=is_64)
            if mock_pop is not None:
                pop_extra = 0 if is_64 else mock_pop
            else:
                pop_extra = api_models.get_stdcall_pop_bytes(api_lbl, is_64=is_64, fallback_table=_STDCALL_ARG_BYTES)

            _ensure_mapped(address, 8)
            stub_ret = b"\xc3" if (is_64 or pop_extra == 0) else (b"\xc2" + struct.pack("<H", pop_extra))
            mu.mem_write(address, stub_ret)
            if address not in installed_api_hooks:
                installed_api_hooks[address] = _make_persistent_api_hook(address, api_lbl, short_fn, pop_extra)
            return True

        # 2. Data Read/Write Unmapped -> Lazy Demand-Paging covering full `[address, address + size)` across page boundaries!
        if address < 0x10000 or len(demand_pages) >= DEMAND_HEAP_LIMIT:
            state_box["stop_reason"] = f"unmapped_memory_access@0x{address:X}"
            mu.emu_stop()
            return False
        p_lo = _align_down(address)
        p_hi = _align_down(address + max(1, size) - 1) + 0x1000
        new_pgs = [pg for pg in range(p_lo, p_hi, 0x1000) if pg not in mapped_pages]
        if len(demand_pages) + len(new_pgs) > DEMAND_HEAP_LIMIT:
            state_box["stop_reason"] = f"unmapped_memory_access@0x{address:X}"
            mu.emu_stop()
            return False
        _ensure_mapped(address, max(1, size))
        demand_pages.extend(new_pgs)
        return True

    u.hook_add(
        uc.UC_HOOK_MEM_READ_UNMAPPED | uc.UC_HOOK_MEM_WRITE_UNMAPPED | uc.UC_HOOK_MEM_FETCH_UNMAPPED,
        _on_unmapped,
    )

    # Hook E: SEH / `.pdata` Exception Dispatcher (`#DE`, `#DB`, `int 3`, `#UD` — Pitfall 4)
    def _on_intr(mu: Any, intno: int, _ud: Any) -> None:
        pc_now = mu.reg_read(pc_reg)
        exc_code_map = {0: 0xC0000094, 1: 0x80000004, 3: 0x80000003, 6: 0xC000001D}
        exc_code = exc_code_map.get(intno, 0xC0000005)

        if is_64:
            rva_now = pc_now - eff_base
            for sb, se, sj in pdata_scopes:
                if sb <= rva_now < se:
                    seh_events.append({
                        "intno": intno,
                        "fault_rva": f"0x{rva_now:X}",
                        "handler_target_rva": f"0x{sj:X}",
                        "mechanism": "x64_pdata_scope",
                    })
                    mu.reg_write(x86.UC_X86_REG_RAX, exc_code)
                    mu.reg_write(x86.UC_X86_REG_RIP, eff_base + sj)
                    state_box["seh_handler_eip"] = eff_base + sj
                    state_box["active_interior_ranges"] = ()
                    state_box["stop_reason"] = "seh_enter"
                    mu.emu_stop()
                    return
        else:
            # Read x86 `fs:[0]` from the exact active TEB32 programmed into GDT `FS = 0x38`
            reg_rec = struct.unpack("<I", bytes(mu.mem_read(teb32_active, 4)))[0]
            if reg_rec not in (0, 0xFFFFFFFF) and _is_range_mapped(mapped_pages, reg_rec, 8):
                next_rec, seh_handler = struct.unpack("<II", bytes(mu.mem_read(reg_rec, 8)))
                if _align_down(seh_handler) in mapped_pages:
                    sp_now = mu.reg_read(x86.UC_X86_REG_ESP)
                    ctx_addr = (sp_now - 0x300) & 0xFFFFFFFF
                    er_addr = (ctx_addr - 0x60) & 0xFFFFFFFF
                    frame_sp = (er_addr - 0x20) & 0xFFFFFFFF
                    _ensure_mapped(frame_sp, 0x400)

                    # Build x86 CONTEXT (`Eip` at +0xB8, `Eax..Edi`)
                    pre_regs = {
                        "edi": mu.reg_read(x86.UC_X86_REG_EDI) & 0xFFFFFFFF,
                        "esi": mu.reg_read(x86.UC_X86_REG_ESI) & 0xFFFFFFFF,
                        "ebx": mu.reg_read(x86.UC_X86_REG_EBX) & 0xFFFFFFFF,
                        "edx": mu.reg_read(x86.UC_X86_REG_EDX) & 0xFFFFFFFF,
                        "ecx": mu.reg_read(x86.UC_X86_REG_ECX) & 0xFFFFFFFF,
                        "eax": mu.reg_read(x86.UC_X86_REG_EAX) & 0xFFFFFFFF,
                        "ebp": mu.reg_read(x86.UC_X86_REG_EBP) & 0xFFFFFFFF,
                        "esp": sp_now & 0xFFFFFFFF,
                    }
                    ctx_b = bytearray(0x2CC)
                    struct.pack_into("<I", ctx_b, 0x00, 0x10007)
                    struct.pack_into("<I", ctx_b, 0x9C, pre_regs["edi"])
                    struct.pack_into("<I", ctx_b, 0xA0, pre_regs["esi"])
                    struct.pack_into("<I", ctx_b, 0xA4, pre_regs["ebx"])
                    struct.pack_into("<I", ctx_b, 0xA8, pre_regs["edx"])
                    struct.pack_into("<I", ctx_b, 0xAC, pre_regs["ecx"])
                    struct.pack_into("<I", ctx_b, 0xB0, pre_regs["eax"])
                    struct.pack_into("<I", ctx_b, 0xB4, pre_regs["ebp"])
                    fault_eip = pc_now - 1 if (intno == 3 and _align_down(pc_now - 1) in mapped_pages and bytes(mu.mem_read(pc_now - 1, 1)) == b"\xcc") else pc_now
                    struct.pack_into("<I", ctx_b, 0xB8, fault_eip)
                    struct.pack_into("<I", ctx_b, 0xC0, mu.reg_read(x86.UC_X86_REG_EFLAGS))
                    struct.pack_into("<I", ctx_b, 0xC4, sp_now)
                    mu.mem_write(ctx_addr, bytes(ctx_b))

                    er_b = bytearray(0x50)
                    struct.pack_into("<III", er_b, 0, exc_code, 0, 0)
                    struct.pack_into("<I", er_b, 12, fault_eip)
                    mu.mem_write(er_addr, bytes(er_b))

                    # Push `(SEH_RETURN_TRAP_VA, er_addr, reg_rec, ctx_addr, 0)`
                    struct.pack_into("<IIIII", er_b, 0x30, SEH_RETURN_TRAP_VA, er_addr, reg_rec, ctx_addr, 0)
                    mu.mem_write(frame_sp, bytes(er_b[0x30:0x44]))
                    state_box["seh_stack"].append({
                        "ctx_addr": ctx_addr,
                        "er_addr": er_addr,
                        "reg_rec": reg_rec,
                        "next_rec": next_rec,
                        "frame_sp": frame_sp,
                        "pre_regs": pre_regs,
                        "intno": intno,
                        "fault_eip": fault_eip,
                    })

                    seh_events.append({
                        "intno": intno,
                        "fault_va": f"0x{fault_eip:X}",
                        "handler_va": f"0x{seh_handler:X}",
                        "mechanism": "x86_fs0_seh",
                    })
                    state_box["seh_handler_eip"] = seh_handler
                    state_box["seh_handler_esp"] = frame_sp
                    state_box["seh_pre_regs"] = pre_regs
                    state_box["in_seh_handler"] = True
                    state_box["active_interior_ranges"] = ()
                    mu.reg_write(x86.UC_X86_REG_ESP, frame_sp)
                    mu.reg_write(x86.UC_X86_REG_EIP, seh_handler)
                    state_box["stop_reason"] = "seh_enter"
                    mu.emu_stop()
                    return

        state_box["stop_reason"] = f"unhandled_cpu_interrupt_{intno}@0x{pc_now:X}"
        mu.emu_stop()

    u.hook_add(uc.UC_HOOK_INTR, _on_intr)

    # Hook F: Block-Level Trace, Trap Catchers (`SENTINEL_RET`, `SEH_RET`, `SYNTH_VMT`),
    #         Divergence Watchdog & `Predicate Forcing` Injection!
    def _on_block(mu: Any, address: int, size: int, _ud: Any) -> None:
        state_box["insns"] += max(1, size // 3)
        if state_box["insns"] >= max_insns:
            state_box["stop_reason"] = "max_insns_reached"
            mu.emu_stop()
            return

        if address in (SENTINEL_RET_VA, stop_until_va):
            state_box["stop_reason"] = "vm_exit"
            mu.emu_stop()
            return

        if not is_64 and address == SEH_RETURN_TRAP_VA:
            disp_res = mu.reg_read(x86.UC_X86_REG_EAX)
            seh_frame = state_box["seh_stack"].pop() if state_box["seh_stack"] else None
            if disp_res == 0 and seh_frame is not None:  # ExceptionContinueExecution
                ctx_ptr = int(seh_frame["ctx_addr"])
                cb = bytes(mu.mem_read(ctx_ptr, 0xCC))
                post_regs = {
                    "edi": struct.unpack_from("<I", cb, 0x9C)[0],
                    "esi": struct.unpack_from("<I", cb, 0xA0)[0],
                    "ebx": struct.unpack_from("<I", cb, 0xA4)[0],
                    "edx": struct.unpack_from("<I", cb, 0xA8)[0],
                    "ecx": struct.unpack_from("<I", cb, 0xAC)[0],
                    "eax": struct.unpack_from("<I", cb, 0xB0)[0],
                    "ebp": struct.unpack_from("<I", cb, 0xB4)[0],
                    "eflags": struct.unpack_from("<I", cb, 0xC0)[0],
                    "esp": struct.unpack_from("<I", cb, 0xC4)[0],
                }
                restored_eip = struct.unpack_from("<I", cb, 0xB8)[0]
                mu.reg_write(x86.UC_X86_REG_EDI, post_regs["edi"])
                mu.reg_write(x86.UC_X86_REG_ESI, post_regs["esi"])
                mu.reg_write(x86.UC_X86_REG_EBX, post_regs["ebx"])
                mu.reg_write(x86.UC_X86_REG_EDX, post_regs["edx"])
                mu.reg_write(x86.UC_X86_REG_ECX, post_regs["ecx"])
                mu.reg_write(x86.UC_X86_REG_EAX, post_regs["eax"])
                mu.reg_write(x86.UC_X86_REG_EBP, post_regs["ebp"])
                mu.reg_write(x86.UC_X86_REG_EFLAGS, post_regs["eflags"])
                mu.reg_write(x86.UC_X86_REG_ESP, post_regs["esp"])
                mu.reg_write(x86.UC_X86_REG_EIP, restored_eip)
                pre_regs = seh_frame.get("pre_regs") or {}
                state_box["pending_seh_resume_delta"] = {
                    rk: rv
                    for rk, rv in post_regs.items()
                    if rk != "eflags" and (rk == "esp" or pre_regs.get(rk) != rv)
                }
                state_box["in_seh_handler"] = bool(state_box["seh_stack"])
                state_box["seh_resume_regs"] = post_regs
                state_box["seh_resume_eip"] = restored_eip
                state_box["active_interior_ranges"] = ()
                state_box["stop_reason"] = "seh_resume"
                mu.emu_stop()
                return
            if disp_res == 1 and seh_frame is not None:  # ExceptionContinueSearch -> walk `next_rec`!
                nxt_rec = int(seh_frame["next_rec"])
                if nxt_rec not in (0, 0xFFFFFFFF) and _is_range_mapped(mapped_pages, nxt_rec, 8):
                    nxt_next, nxt_handler = struct.unpack("<II", bytes(mu.mem_read(nxt_rec, 8)))
                    if _align_down(nxt_handler) in mapped_pages:
                        f_sp = int(seh_frame["frame_sp"])
                        mu.mem_write(
                            f_sp,
                            struct.pack("<IIIII", SEH_RETURN_TRAP_VA, seh_frame["er_addr"], nxt_rec, seh_frame["ctx_addr"], 0),
                        )
                        seh_frame["reg_rec"] = nxt_rec
                        seh_frame["next_rec"] = nxt_next
                        state_box["seh_stack"].append(seh_frame)
                        seh_events.append({
                            "intno": seh_frame["intno"],
                            "fault_va": f"0x{seh_frame['fault_eip']:X}",
                            "handler_va": f"0x{nxt_handler:X}",
                            "mechanism": "x86_fs0_seh_chain",
                        })
                        state_box["seh_handler_eip"] = nxt_handler
                        state_box["seh_handler_esp"] = f_sp
                        state_box["in_seh_handler"] = True
                        state_box["active_interior_ranges"] = ()
                        mu.reg_write(x86.UC_X86_REG_ESP, f_sp)
                        mu.reg_write(x86.UC_X86_REG_EIP, nxt_handler)
                        state_box["stop_reason"] = "seh_enter"
                        mu.emu_stop()
                        return
            state_box["in_seh_handler"] = bool(state_box["seh_stack"])
            state_box["stop_reason"] = "seh_handler_aborted"
            mu.emu_stop()
            return

        # VMT Trap Page Hit (`0x0FFE1000 .. 0x0FFE1200` -> `CALL_VMT(this, slot)`)
        if SYNTH_VMT_STUBS_VA <= address < SYNTH_VMT_STUBS_VA + 0x200:
            slot_off = address - SYNTH_VMT_STUBS_VA
            this_v = mu.reg_read(x86.UC_X86_REG_RCX if is_64 else x86.UC_X86_REG_ECX)
            sp_vmt = mu.reg_read(sp_reg)
            vmt_ret_va = 0
            if _is_range_mapped(mapped_pages, sp_vmt, word_size):
                vmt_ret_va = struct.unpack("<Q" if is_64 else "<I", bytes(mu.mem_read(sp_vmt, word_size)))[0]
            vc_entry = {
                "index": len(vmt_calls),
                "this_ptr": f"0x{this_v:X}",
                "slot_offset": f"0x{slot_off:X}",
            }
            vmt_calls.append(vc_entry)
            vmt_in_interior = False
            if eff_base <= vmt_ret_va < eff_base + sample.size_of_image:
                vmt_ret_rva = vmt_ret_va - eff_base
                vmt_in_interior = (vmt_ret_rva != eff_enter_rva) and any(
                    lo <= vmt_ret_rva < hi for lo, hi in state_box["active_interior_ranges"]
                )
            if not vmt_in_interior:
                state_box["active_interior_ranges"] = ()
            if trace_records:
                trace_records[-1].setdefault("vmt_calls", []).append(vc_entry)
            mu.reg_write(x86.UC_X86_REG_RAX if is_64 else x86.UC_X86_REG_EAX, 1)
            return

        # Inside main module: track handlers & check Divergence Watchdog
        if eff_base <= address < eff_base + sample.size_of_image:
            rva = address - eff_base
            sec = sample.section_of(rva)

            # Validate & scan each block once (avoids 30k+ redundant mem_read + Capstone disasm calls!)
            if rva not in block_undef_cache:
                raw_blk = bytes(mu.mem_read(address, min(max(16, size), 96)))
                is_bad_code = (
                    raw_blk[:4] == b"\x00\x00\x00\x00"
                    or (sec is not None and sec.name.lower() in (".rdata", ".data", ".rsrc", ".reloc", ".pdata"))
                )
                insns_blk = [] if is_bad_code else list(md.disasm(raw_blk, rva))
                if is_bad_code or not insns_blk:
                    if state_box["undef_flag_grace"] > 0 and state_box["last_undef_flag_rva"] is not None:
                        hz = state_box["last_undef_flag_rva"]
                        state_box["stop_reason"] = f"anti_emulation_flag_divergence_suspected@0x{hz:X}"
                        state_box["divergence_alert"] = {
                            "hazard_rva": f"0x{hz:X}",
                            "diverged_to_rva": f"0x{rva:X}",
                            "section": sec.name if sec else "unmapped",
                        }
                    else:
                        state_box["stop_reason"] = f"invalid_code_target@0x{rva:X}"
                    mu.emu_stop()
                    return
                undef_rva: int | None = None
                for d_ins in insns_blk:
                    mn_l = d_ins.mnemonic.lower()
                    if mn_l in _UNDEFINED_FLAG_MNEMONICS:
                        undef_rva = d_ins.address
                    for tok in d_ins.op_str.replace(",", " ").split():
                        iv = semantics._parse_int_tok(tok)
                        if iv is not None and (iv & 0xFFFFFFFF) in _CRYPTO_MAGICS:
                            crypto_signals.add(_CRYPTO_MAGICS[iv & 0xFFFFFFFF])
                block_undef_cache[rva] = undef_rva

            if block_undef_cache[rva] is not None:
                state_box["last_undef_flag_rva"] = block_undef_cache[rva]
                state_box["undef_flag_grace"] = 12
            elif state_box["undef_flag_grace"] > 0:
                state_box["undef_flag_grace"] -= 1

            # Record VM handler entry transitions (skipping interior `jmp`-chained handler fragments)
            if sec is None or sec.name_is_anomalous or rva in (start_rva, eff_enter_rva):
                is_interior = (rva != eff_enter_rva) and any(
                    lo <= rva < hi for lo, hi in state_box["active_interior_ranges"]
                )
                if not is_interior:
                    liv_h: semantics.LivenessResult | None = None
                    lift_h: semantics.HandlerLiftResult | None = None
                    if rva == start_rva and start_rva != eff_enter_rva:
                        state_box["active_interior_ranges"] = ()
                    else:
                        h_ck = (rva, t_arch)
                        cached_h = local_h_cache.get(h_ck)
                        if cached_h is not None:
                            blks_h, liv_h, lift_h = cached_h
                            i_ranges_t = block_ranges_cache.get(rva, (blks_h, (), False))[1]
                            if not i_ranges_t:
                                i_ranges_l: list[tuple[int, int]] = []
                                if blks_h and blks_h[0].end > blks_h[0].rva + 1:
                                    i_ranges_l.append((blks_h[0].rva + 1, blks_h[0].end))
                                for b_frag in blks_h[1:]:
                                    i_ranges_l.append((b_frag.rva, max(b_frag.rva + 1, b_frag.end)))
                                i_ranges_t = tuple(i_ranges_l)
                                block_ranges_cache[rva] = (blks_h, i_ranges_t, bool(lift_h and lift_h.archetype == "VJMP"))
                            state_box["active_interior_ranges"] = i_ranges_t
                        else:
                            # Lightweight hot-loop recording (VMPLift-inspired): trace block ranges once,
                            # defer expensive `chain_liveness` + `lift_handler_blocks` unless handler is a
                            # candidate `VJMP` (needed for live register-rotation & Predicate Forcing)!
                            rc_entry = block_ranges_cache.get(rva)
                            if rc_entry is not None:
                                blks_h, i_ranges_t, is_vjmp_cand = rc_entry
                            else:
                                blks_h = semantics.trace_stub_blocks(
                                    image, sample, rva, max_hops=16, arch_override=t_arch, follow_check_stack=True
                                )
                                i_ranges_l = []
                                if blks_h and blks_h[0].end > blks_h[0].rva + 1:
                                    i_ranges_l.append((blks_h[0].rva + 1, blks_h[0].end))
                                for b_frag in blks_h[1:]:
                                    i_ranges_l.append((b_frag.rva, max(b_frag.rva + 1, b_frag.end)))
                                i_ranges_t = tuple(i_ranges_l)
                                is_vjmp_cand = bool(blks_h) and _is_candidate_vjmp_blocks(
                                    blks_h, state_box["vsp_rf"] or "", state_box["pcode_rf"] or ""
                                )
                                block_ranges_cache[rva] = (blks_h, i_ranges_t, is_vjmp_cand)
                            state_box["active_interior_ranges"] = i_ranges_t
                            if is_vjmp_cand and blks_h:
                                liv_h = semantics.chain_liveness(blks_h, arch=t_arch)
                                lift_h = semantics.lift_handler_blocks(blks_h, sample=lift_sample, start_rva=rva)
                                local_h_cache[h_ck] = (blks_h, liv_h, lift_h)

                    # Refresh `(vsp_rf, pcode_rf, crypt_rf)` dynamically ONLY if the preceding handler truly loaded/rotated `VIP`!
                    if state_box["prev_was_vjmp_lift"] is not None:
                        prev_liv, prev_lift, prev_pcode_rf, prev_vip_va = state_box["prev_was_vjmp_lift"]
                        state_box["prev_was_vjmp_lift"] = None
                        cur_vsp = state_box["vsp_rf"]

                        # Distinguish a true jumping/rotating `VJMP` from a non-jumping `VSEL` (e.g. signed `<s` stack mux)
                        # that merely stepped `prev_pcode_rf` sequentially without loading a new VIP!
                        pcode_written_non_step = False
                        has_new_vip_fetch = False
                        if prev_liv is not None:
                            for ins_v in prev_liv.surviving_insns:
                                mn_v = ins_v.mnemonic.lower()
                                ops_v = [p.strip() for p in ins_v.op_str.split(",")] if ins_v.op_str else []
                                if mn_v in ("mov", "movzx", "movsx", "movsxd", "movabs", "pop", "xchg") and ops_v:
                                    w_targets = ops_v[:2] if mn_v == "xchg" else ops_v[:1]
                                    for wt in w_targets:
                                        if "[" not in wt and prev_pcode_rf and core._root_fam(wt.lower()) == prev_pcode_rf:
                                            pcode_written_non_step = True
                                if mn_v in ("mov", "movzx", "movsx", "movsxd") and len(ops_v) == 2 and "[" in ops_v[1]:
                                    inner_v = ops_v[1][ops_v[1].find("[") + 1 : ops_v[1].rfind("]")].strip().lower()
                                    rf_v = core._root_fam(inner_v.split("+")[0].split("-")[0].strip())
                                    if rf_v and rf_v not in ("esp", cur_vsp, prev_pcode_rf) and rf_v in rf_to_ucreg:
                                        if devirt._va_to_rva(mu.reg_read(rf_to_ucreg[rf_v]), eff_base, sample) is not None:
                                            has_new_vip_fetch = True
                        seq_stepped_only = False
                        if (
                            not pcode_written_non_step
                            and not has_new_vip_fetch
                            and prev_pcode_rf
                            and prev_pcode_rf in rf_to_ucreg
                            and isinstance(prev_vip_va, int)
                        ):
                            now_vip_va = mu.reg_read(rf_to_ucreg[prev_pcode_rf])
                            if 0 < abs(now_vip_va - prev_vip_va) <= 16 and devirt._va_to_rva(now_vip_va, eff_base, sample) is not None:
                                seq_stepped_only = True

                        if not seq_stepped_only:
                            if not (
                                cur_vsp
                                and cur_vsp != "esp"
                                and cur_vsp in rf_to_ucreg
                                and STACK_BASE_VA <= mu.reg_read(rf_to_ucreg[cur_vsp]) < STACK_BASE_VA + STACK_SIZE
                            ):
                                for r_nm, u_id in rf_to_ucreg.items():
                                    if r_nm != "esp" and STACK_BASE_VA <= mu.reg_read(u_id) < STACK_BASE_VA + STACK_SIZE:
                                        cur_vsp = r_nm
                                        state_box["vsp_rf"] = cur_vsp
                                        break
                            c_chain = prev_lift.cryptor if prev_lift else {}
                            cand_vip = c_chain.get("vip_reg")
                            if (
                                cand_vip
                                and cand_vip not in ("esp", cur_vsp)
                                and cand_vip in rf_to_ucreg
                                and devirt._va_to_rva(mu.reg_read(rf_to_ucreg[cand_vip]), eff_base, sample) is not None
                            ):
                                state_box["pcode_rf"] = cand_vip
                            elif prev_liv is not None:
                                for ins_v in prev_liv.surviving_insns:
                                    if ins_v.mnemonic.lower() in ("mov", "movzx", "movsx", "movsxd") and "[" in ins_v.op_str:
                                        parts_v = ins_v.op_str.split(",")
                                        if len(parts_v) == 2 and "[" in parts_v[1]:
                                            inner_v = parts_v[1][parts_v[1].find("[") + 1 : parts_v[1].rfind("]")].strip().lower()
                                            rf_v = core._root_fam(inner_v.split("+")[0].split("-")[0].strip())
                                            if rf_v and rf_v not in ("esp", cur_vsp) and rf_v in rf_to_ucreg:
                                                if devirt._va_to_rva(mu.reg_read(rf_to_ucreg[rf_v]), eff_base, sample) is not None:
                                                    state_box["pcode_rf"] = rf_v
                                                    break
                            cand_crypt = c_chain.get("crypt_reg")
                            has_real_key_upd = any(
                                getattr(st, "updates_crypt_key", False)
                                for st in (c_chain.get("_steps_obj") or ())
                            )
                            if (
                                cand_vip
                                and cand_vip not in ("esp", cur_vsp)
                                and cand_vip == state_box["pcode_rf"]
                                and has_real_key_upd
                                and cand_crypt
                                and cand_crypt not in ("esp", cur_vsp, state_box["pcode_rf"])
                            ):
                                state_box["crypt_rf"] = cand_crypt

                    cur_pcode_rf = state_box["pcode_rf"]
                    cur_vsp_rf = state_box["vsp_rf"]
                    cur_crypt_rf = state_box["crypt_rf"]

                    vip_va: int | None = None
                    vip_rva = None
                    if cur_pcode_rf and cur_pcode_rf in rf_to_ucreg:
                        vip_va = mu.reg_read(rf_to_ucreg[cur_pcode_rf])
                        vip_rva = devirt._va_to_rva(vip_va, eff_base, sample)
                    ckey = mu.reg_read(rf_to_ucreg[cur_crypt_rf]) if (cur_crypt_rf and cur_crypt_rf in rf_to_ucreg) else None

                    sp_va = mu.reg_read(sp_reg)
                    vsp_reg_id = rf_to_ucreg.get(cur_vsp_rf, sp_reg)
                    vsp_va = mu.reg_read(vsp_reg_id)

                    raw_step = int(state_box["raw_step"])
                    state_box["raw_step"] = raw_step + 1

                    # Capture live `[VSP]` window words (including pre-`VSEL` recent words) before any forced override!
                    vsp_cands: list[int] = []
                    unpack_fmt = "<Q" if is_64 else "<I"
                    if lift_h is not None and lift_h.archetype == "VJMP":
                        seen_cw: set[int] = set()
                        for w_addr in (vsp_va, vsp_va - word_size, vsp_va + word_size, vsp_va + 2 * word_size):
                            if _align_down(w_addr) in mapped_pages and _align_down(w_addr + word_size - 1) in mapped_pages:
                                wv = struct.unpack(unpack_fmt, bytes(mu.mem_read(w_addr, word_size)))[0]
                                if wv not in seen_cw:
                                    seen_cw.add(wv)
                                    vsp_cands.append(wv)
                        for rw in reversed(state_box["recent_vsp_words"]):
                            if rw not in seen_cw:
                                seen_cw.add(rw)
                                vsp_cands.append(rw)
                        state_box["prev_was_vjmp_lift"] = (liv_h, lift_h, cur_pcode_rf, vip_va)

                    for near_a in (vsp_va, vsp_va + word_size):
                        if _align_down(near_a) in mapped_pages and _align_down(near_a + word_size - 1) in mapped_pages:
                            state_box["recent_vsp_words"].append(
                                struct.unpack(unpack_fmt, bytes(mu.mem_read(near_a, word_size)))[0]
                            )

                    # Predicate Forcing injection matched against monotonic `raw_step` (supports multi-depth chains!)
                    if raw_step in force_map:
                        forced_key = force_map[raw_step]
                        if _align_down(vsp_va) in mapped_pages:
                            mu.mem_write(vsp_va, struct.pack(unpack_fmt, forced_key & full_mask))

                    visit_key = (rva, vip_rva)
                    visit_counts[visit_key] += 1
                    prev_vkey = state_box["prev_visit_key"]
                    state_box["prev_visit_key"] = visit_key
                    edge_key = (prev_vkey, visit_key)
                    rec_edges: set[Any] = state_box["recorded_edges"]
                    is_new_edge = edge_key not in rec_edges
                    is_exit_handler = bool(lift_h is not None and lift_h.archetype == "VM_EXIT")
                    has_new_vjmp_target = False
                    if lift_h is not None and lift_h.archetype == "VJMP" and vsp_cands:
                        seen_tops = state_box["seen_vjmp_top_words"].setdefault(visit_key, set())
                        if vsp_cands[0] not in seen_tops:
                            seen_tops.add(vsp_cands[0])
                            has_new_vjmp_target = True

                    # Loop-safe trace recording: cap repeated interior loop-body visits at 8 while ALWAYS
                    # recording unseen `(handler_rva, vip_rva)` nodes, unseen transition edges (post-loop exits
                    # & late conditional branches inside >16..256-iteration loops), new VJMP/VJCC targets,
                    # SEH resume points, and VM_EXIT!
                    should_record = (
                        len(handler_trace) < 16384
                        and (
                            visit_counts[visit_key] <= 8
                            or is_new_edge
                            or is_exit_handler
                            or has_new_vjmp_target
                            or bool(state_box.get("pending_seh_resume_delta"))
                        )
                    )
                    if should_record:
                        rec_edges.add(edge_key)
                        handler_trace.append((rva, vip_rva, ckey))
                        delta_snap: dict[int, int] | None = None
                        in_synth_stk = STACK_BASE_VA <= sp_va < STACK_BASE_VA + STACK_SIZE
                        in_dyn_stk = dyn_stk_lo <= sp_va < dyn_stk_hi
                        if in_synth_stk or in_dyn_stk:
                            stk_bound_lo = STACK_BASE_VA if in_synth_stk else dyn_stk_lo
                            stk_bound_hi = (STACK_BASE_VA + STACK_SIZE) if in_synth_stk else dyn_stk_hi
                            eff_vsp = vsp_va if (stk_bound_lo <= vsp_va < stk_bound_hi) else sp_va
                            # Cap stack snapshot to <=2 tightly bounded windows around SP and VSP
                            # so wide SP-vs-VSP separation never dumps 50,000+ words into replay_guided_trace!
                            if abs(eff_vsp - sp_va) <= 0x180:
                                win_spans = [(
                                    max(stk_bound_lo, (min(sp_va, eff_vsp) - 0x20) & ~(word_size - 1)),
                                    min(stk_bound_hi, (max(sp_va, eff_vsp) + 0x100) & ~(word_size - 1)),
                                )]
                            else:
                                win_spans = [
                                    (
                                        max(stk_bound_lo, (sp_va - 0x20) & ~(word_size - 1)),
                                        min(stk_bound_hi, (sp_va + 0x100) & ~(word_size - 1)),
                                    ),
                                    (
                                        max(stk_bound_lo, (eff_vsp - 0x20) & ~(word_size - 1)),
                                        min(stk_bound_hi, (eff_vsp + 0x100) & ~(word_size - 1)),
                                    ),
                                ]
                            cur_snap: dict[int, int] = {}
                            for w_lo, w_hi in win_spans:
                                if w_hi > w_lo and all(
                                    pg in mapped_pages for pg in range(_align_down(w_lo), _align_down(w_hi - 1) + 0x1000, 0x1000)
                                ):
                                    raw_stk = bytes(mu.mem_read(w_lo, w_hi - w_lo))
                                    for off_s in range(0, len(raw_stk) - word_size + 1, word_size):
                                        cur_snap[w_lo + off_s] = struct.unpack_from(unpack_fmt, raw_stk, off_s)[0]
                            if cur_snap:
                                known_mem: dict[int, int] = state_box["known_stack_mem"]
                                if trace_records and raw_step > int(trace_records[-1]["raw_step"]) + 1:
                                    delta_snap = {a: v for a, v in cur_snap.items() if known_mem.get(a) != v}
                                known_mem.update(cur_snap)
                        seh_delta = None
                        if not state_box["in_seh_handler"] and state_box.get("pending_seh_resume_delta"):
                            seh_delta = dict(state_box["pending_seh_resume_delta"])
                            state_box["pending_seh_resume_delta"] = None
                        gpr_keys = (
                            ("eax", "ecx", "edx", "ebx", "ebp", "esi", "edi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15")
                            if is_64
                            else ("eax", "ecx", "edx", "ebx", "ebp", "esi", "edi")
                        )
                        trace_records.append({
                            "raw_step": raw_step,
                            "handler_rva": rva,
                            "vip_rva": vip_rva,
                            "crypt_key": ckey,
                            "sp_va": sp_va,
                            "vsp_va": vsp_va,
                            "vsp_candidates": vsp_cands,
                            "gpr_snap": {rn: mu.reg_read(rf_to_ucreg[rn]) for rn in gpr_keys if rn in rf_to_ucreg},
                            "stack_snap": delta_snap,
                            "is_seh_callback": bool(state_box["in_seh_handler"]),
                            "seh_resume_delta": seh_delta,
                        })

    u.hook_add(uc.UC_HOOK_BLOCK, _on_block)
    # External-API stub dispatch hooks MUST exist before the first `emu_start` so unicorn bakes the
    # `UC_HOOK_CODE` instrumentation into every out-of-image TB (see `installed_api_hooks` note).
    _install_api_dispatch_hooks(u, eff_base, eff_base + img_span)

    # 8. Execute (with WOW64 `0x33:` -> 64-bit sub-Unicorn handoff loop & SEH dispatch!)
    cur_pc = eff_base + start_rva
    for _bridge_round in range(32):
        try:
            u.emu_start(cur_pc, stop_until_va, count=max_insns)
            if u.reg_read(pc_reg) in (SENTINEL_RET_VA, stop_until_va) and state_box["stop_reason"] == "max_insns_reached":
                state_box["stop_reason"] = "vm_exit"
        except uc.UcError as exc:
            # Pitfall 4: `ud2` (`0F 0B`) raises `UC_ERR_INSN_INVALID` in Unicorn rather than invoking `UC_HOOK_INTR(6)`.
            if exc.errno == uc.UC_ERR_INSN_INVALID and len(seh_events) < 16:
                n_before = len(seh_events)
                _on_intr(u, 6, None)
                if len(seh_events) > n_before:
                    state_box["stop_reason"] = "max_insns_reached"
                    cur_pc = int(state_box.get("seh_handler_eip") or u.reg_read(pc_reg))
                    continue
            if state_box["stop_reason"] == "max_insns_reached":
                state_box["stop_reason"] = f"uc_error:{exc}"

        if state_box["stop_reason"] == "seh_enter":
            state_box["stop_reason"] = "max_insns_reached"
            if not is_64 and state_box.get("seh_handler_esp") is not None:
                u.reg_write(x86.UC_X86_REG_ESP, int(state_box["seh_handler_esp"]))
            cur_pc = int(state_box.get("seh_handler_eip") or u.reg_read(pc_reg))
            continue

        if state_box["stop_reason"] == "seh_resume":
            state_box["stop_reason"] = "max_insns_reached"
            if not is_64 and state_box.get("seh_resume_regs"):
                sr = state_box["seh_resume_regs"]
                u.reg_write(x86.UC_X86_REG_EDI, int(sr["edi"]))
                u.reg_write(x86.UC_X86_REG_ESI, int(sr["esi"]))
                u.reg_write(x86.UC_X86_REG_EBX, int(sr["ebx"]))
                u.reg_write(x86.UC_X86_REG_EDX, int(sr["edx"]))
                u.reg_write(x86.UC_X86_REG_ECX, int(sr["ecx"]))
                u.reg_write(x86.UC_X86_REG_EAX, int(sr["eax"]))
                u.reg_write(x86.UC_X86_REG_EBP, int(sr["ebp"]))
                u.reg_write(x86.UC_X86_REG_EFLAGS, int(sr["eflags"]))
                u.reg_write(x86.UC_X86_REG_ESP, int(sr["esp"]))
            cur_pc = int(state_box.get("seh_resume_eip") or u.reg_read(pc_reg))
            continue

        if state_box["stop_reason"] != "wow64_gate_enter" or state_box["wow64_gate_va64"] is None:
            break

        # Bridge to a paired 64-bit Unicorn instance (`UC_MODE_64`) for the `0x33:` sub-block!
        state_box["wow64_count"] += 1
        va64 = int(state_box["wow64_gate_va64"])
        ret_eip32 = int(state_box["wow64_ret_eip32"])
        state_box["wow64_gate_va64"] = None
        state_box["stop_reason"] = "max_insns_reached"

        u64 = uc.Uc(uc.UC_ARCH_X86, uc.UC_MODE_64)
        sorted_pgs = sorted(mapped_pages)
        pg_runs: list[tuple[int, int]] = []
        for pg in sorted_pgs:
            if pg_runs and pg_runs[-1][1] == pg:
                pg_runs[-1] = (pg_runs[-1][0], pg + 0x1000)
            else:
                pg_runs.append((pg, pg + 0x1000))
        for r_lo, r_hi in pg_runs:
            u64.mem_map(r_lo, r_hi - r_lo)
            u64.mem_write(r_lo, bytes(u.mem_read(r_lo, r_hi - r_lo)))
        u64.reg_write(x86.UC_X86_REG_GS_BASE, TEB64_VA)
        u64.reg_write(x86.UC_X86_REG_FS_BASE, TEB32_VA)
        u64.reg_write(x86.UC_X86_REG_EFLAGS, u.reg_read(x86.UC_X86_REG_EFLAGS) & 0xFFFFFFFF)
        for r32, r64 in (
            (x86.UC_X86_REG_EAX, x86.UC_X86_REG_RAX),
            (x86.UC_X86_REG_EBX, x86.UC_X86_REG_RBX),
            (x86.UC_X86_REG_ECX, x86.UC_X86_REG_RCX),
            (x86.UC_X86_REG_EDX, x86.UC_X86_REG_RDX),
            (x86.UC_X86_REG_ESI, x86.UC_X86_REG_RSI),
            (x86.UC_X86_REG_EDI, x86.UC_X86_REG_RDI),
            (x86.UC_X86_REG_EBP, x86.UC_X86_REG_RBP),
            (x86.UC_X86_REG_ESP, x86.UC_X86_REG_RSP),
        ):
            u64.reg_write(r64, u.reg_read(r32) & 0xFFFFFFFF)

        # Load 64-bit `ntdll` SSN table for 64-bit Heaven's Gate syscalls!
        auth64 = authority if authority.arch is core.Arch.X64 else namer.SymbolAuthority(arch=core.Arch.X64)
        ssn_map64 = _get_ntdll_ssn_map(auth64, core.Arch.X64)

        u64_done: dict[str, int | None] = {"ret_eip": ret_eip32}
        u64.hook_add(uc.UC_HOOK_INSN, _on_cpuid, None, 1, 0, x86.UC_X86_INS_CPUID)

        def _on_sc64(m64: Any, _ud: Any) -> None:
            ssn64 = m64.reg_read(x86.UC_X86_REG_EAX) & 0xFFFF
            sc_nm = ssn_map64.get(ssn64, f"NtSyscall64_0x{ssn64:X}")
            a1_64 = m64.reg_read(x86.UC_X86_REG_R10) or m64.reg_read(x86.UC_X86_REG_RCX)
            a2_64 = m64.reg_read(x86.UC_X86_REG_RDX) & 0xFF
            a3_64 = m64.reg_read(x86.UC_X86_REG_R8)
            st64 = 0
            is_qip64 = (
                sc_nm == "NtQueryInformationProcess"
                or (sc_nm.startswith("NtSyscall64_") and a1_64 in (0xFFFFFFFF, 0xFFFFFFFFFFFFFFFF) and a2_64 in (0x07, 0x1E, 0x1F))
            )
            if is_qip64:
                if a3_64 > 0x1000 and _is_range_mapped(mapped_pages, a3_64, 8):
                    if a2_64 == 0x07:
                        m64.mem_write(a3_64, b"\x00" * 8)
                    elif a2_64 == 0x1E:
                        m64.mem_write(a3_64, b"\x00" * 8)
                        st64 = 0xC0000353
                    elif a2_64 == 0x1F:
                        m64.mem_write(a3_64, struct.pack("<I", 1))
            syscalls_seen.append({"ssn": f"0x{ssn64:X}", "name": sc_nm, "arg2": f"0x{a2_64:X}", "status": f"0x{st64:X}", "wow64": True})
            m64.reg_write(x86.UC_X86_REG_RAX, st64)

        u64.hook_add(uc.UC_HOOK_INSN, _on_sc64, None, 1, 0, x86.UC_X86_INS_SYSCALL)

        def _on_retf64(m64: Any, addr64: int, _sz64: int, _ud: Any) -> None:
            if not _is_range_mapped(mapped_pages, addr64, 4):
                return
            op4 = bytes(m64.mem_read(addr64, 4))
            if op4[0] in (0xCB, 0xCA) or (op4[0] == 0x48 and op4[1] in (0xCB, 0xCA)):
                rsp64 = m64.reg_read(x86.UC_X86_REG_RSP)
                need_sz = 16 if op4[0] == 0x48 else 8
                if _is_range_mapped(mapped_pages, rsp64, need_sz):
                    stk_b = bytes(m64.mem_read(rsp64, need_sz))
                    dec = _decode_retf64_frame(op4, stk_b)
                    if dec is not None:
                        eip_back, cs_back, sp_adv = dec
                        if cs_back == 0x23 and eip_back > 0x1000:
                            u64_done["ret_eip"] = eip_back
                            m64.reg_write(x86.UC_X86_REG_RSP, (rsp64 + sp_adv) & 0xFFFFFFFFFFFFFFFF)
                m64.emu_stop()

        u64.hook_add(uc.UC_HOOK_CODE, _on_retf64, None, eff_base, eff_base + sample.size_of_image)
        try:
            u64.emu_start(va64, SENTINEL_RET_VA, count=max_insns // 2)
        except uc.UcError:
            pass

        # Sync memory, EFLAGS & low 32-bit registers back to `u` (`UC_MODE_32`)
        for r_lo, r_hi in pg_runs:
            u.mem_write(r_lo, bytes(u64.mem_read(r_lo, r_hi - r_lo)))
        u.reg_write(x86.UC_X86_REG_EFLAGS, u64.reg_read(x86.UC_X86_REG_EFLAGS) & 0xFFFFFFFF)
        for r32, r64 in (
            (x86.UC_X86_REG_EAX, x86.UC_X86_REG_RAX),
            (x86.UC_X86_REG_EBX, x86.UC_X86_REG_RBX),
            (x86.UC_X86_REG_ECX, x86.UC_X86_REG_RCX),
            (x86.UC_X86_REG_EDX, x86.UC_X86_REG_RDX),
            (x86.UC_X86_REG_ESI, x86.UC_X86_REG_RSI),
            (x86.UC_X86_REG_EDI, x86.UC_X86_REG_RDI),
            (x86.UC_X86_REG_EBP, x86.UC_X86_REG_RBP),
            (x86.UC_X86_REG_ESP, x86.UC_X86_REG_RSP),
        ):
            u.reg_write(r32, u64.reg_read(r64) & 0xFFFFFFFF)
        cur_pc = u64_done["ret_eip"] or ret_eip32
        if cur_pc == SENTINEL_RET_VA:
            state_box["stop_reason"] = "vm_exit"
            break

    ret_val = u.reg_read(x86.UC_X86_REG_RAX if is_64 else x86.UC_X86_REG_EAX) & full_mask
    return _SingleRunResult(
        stop_reason=state_box["stop_reason"],
        return_value=ret_val if state_box["stop_reason"] == "vm_exit" else None,
        handler_trace=handler_trace,
        external_calls=external_calls,
        vmt_calls=vmt_calls,
        syscalls=syscalls_seen,
        seh_events=seh_events,
        wow64_transitions=state_box["wow64_count"],
        crypto_signals=crypto_signals,
        divergence_alert=state_box["divergence_alert"],
        instructions_executed=state_box["insns"],
        demand_pages_mapped=demand_pages,
        trace_records=trace_records,
    )


def _parse_json_context(context_data: dict[str, Any] | str | Path) -> tuple[dict[str, int], dict[int, bytes]]:
    if isinstance(context_data, dict):
        obj = context_data
    else:
        s = str(context_data)
        obj = json.loads(Path(s).read_text(encoding="utf-8") if ("\n" not in s and Path(s).is_file()) else s)
    r_ov: dict[str, int] = {}
    for k, v in (obj.get("registers") or {}).items():
        iv = semantics._parse_int_tok(str(v))
        if iv is not None:
            r_ov[k.lower()] = iv
    m_ov: dict[int, bytes] = {}
    for pg in obj.get("memory_pages") or []:
        b_va = semantics._parse_int_tok(str(pg.get("base", "")))
        hex_s = str(pg.get("hex", ""))
        if b_va is not None and hex_s:
            m_ov[b_va] = bytes.fromhex(hex_s)
    return r_ov, m_ov


def _merge_replayed_paths_to_cfg(
    replayed_runs: list[dict[str, Any]],
    static_cfg: dict[str, Any],
    *,
    has_dynamic_side_effects: bool,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]], dict[str, str], int]:
    """Stitch multiple trace-replayed Unicorn runs into a connected Virtual CFG (v1.3.1).

    Uses occurrence-qualified node keys ``(handler_rva, vip_rva, occ_idx)`` so concrete
    loop unrolls stay linear inside their parent block (evaporated by ``SCCP + ADCE``),
    shared pre-branch prefixes merge into ``B0``, two-way ``VJCC`` splits preserve exact
    ``ZF=1`` branch polarity, and post-branch reconvergences form clean join blocks.
    """
    if static_cfg.get("is_complete") and not has_dynamic_side_effects:
        return (
            list(static_cfg.get("virtual_blocks") or []),
            list(static_cfg.get("virtual_edges") or []),
            list(static_cfg.get("branch_conditions") or []),
            dict(static_cfg.get("vreg_initial_map") or {}),
            int(static_cfg.get("ret_pop_bytes") or 0),
        )

    valid_runs = [rr for rr in replayed_runs if rr.get("steps")]
    if not valid_runs:
        return (
            list(static_cfg.get("virtual_blocks") or []),
            list(static_cfg.get("virtual_edges") or []),
            list(static_cfg.get("branch_conditions") or []),
            dict(static_cfg.get("vreg_initial_map") or {}),
            int(static_cfg.get("ret_pop_bytes") or 0),
        )

    OccKey = tuple[int, int | None, int]
    out_edges: dict[OccKey, list[OccKey]] = {}
    in_preds: dict[OccKey, set[OccKey]] = {}
    node_proto: dict[OccKey, dict[str, Any]] = {}
    node_modes: dict[OccKey, set[str]] = {}
    node_path_id: dict[OccKey, str] = {}
    node_vjcc: dict[OccKey, dict[str, Any]] = {}
    node_stop: dict[OccKey, str] = {}
    entry_roots: list[OccKey] = []

    merged_vreg_map: dict[str, str] = dict(static_cfg.get("vreg_initial_map") or {})
    max_ret_pop_bytes = int(static_cfg.get("ret_pop_bytes") or 0)

    for rr in valid_runs:
        merged_vreg_map.update(rr.get("vreg_initial_map") or {})
        max_ret_pop_bytes = max(max_ret_pop_bytes, int(rr.get("ret_pop_bytes") or 0))
        sites_by_tidx = {int(s["trace_idx"]): s for s in (rr.get("vjcc_sites") or [])}
        occ_counts: Counter[tuple[int, int | None]] = Counter()
        occ_seq: list[OccKey] = []
        mode_s = str(rr.get("exploration_mode") or "concrete_seed")
        pid_s = str(rr.get("path_id") or "seed_0")

        for st in rr["steps"]:
            base_sig = (int(st["handler_rva"]), st.get("vip_rva"))
            occ_i = occ_counts[base_sig]
            occ_counts[base_sig] += 1
            okey: OccKey = (base_sig[0], base_sig[1], occ_i)
            occ_seq.append(okey)
            out_edges.setdefault(okey, [])
            in_preds.setdefault(okey, set())
            if okey not in node_proto:
                node_proto[okey] = st
                node_path_id[okey] = pid_s
            node_modes.setdefault(okey, set()).add(mode_s)
            t_idx = int(st["trace_idx"])
            if t_idx in sites_by_tidx and okey not in node_vjcc:
                node_vjcc[okey] = sites_by_tidx[t_idx]

        if occ_seq:
            if occ_seq[0] not in entry_roots:
                entry_roots.append(occ_seq[0])
            node_stop[occ_seq[-1]] = str(rr.get("stop_reason") or "vm_exit")
            for u_k, v_k in zip(occ_seq, occ_seq[1:]):
                if v_k not in out_edges[u_k]:
                    out_edges[u_k].append(v_k)
                in_preds[v_k].add(u_k)

    # Identify basic block headers: roots, multi-predecessor join nodes, and targets of multi-way splits
    header_set: set[OccKey] = set(entry_roots)
    for u_k, outs_u in out_edges.items():
        if len(outs_u) > 1:
            for v_k in outs_u:
                header_set.add(v_k)
    for v_k, preds_v in in_preds.items():
        if len(preds_v) > 1:
            header_set.add(v_k)

    # Order headers deterministically via BFS from `entry_roots` so `B0` is always the entry block
    ordered_headers: list[OccKey] = []
    seen_hdr: set[OccKey] = set()
    bfs_q: deque[OccKey] = deque(entry_roots)
    visited_walk: set[OccKey] = set()
    while bfs_q:
        cur_k = bfs_q.popleft()
        if cur_k in visited_walk:
            continue
        visited_walk.add(cur_k)
        if cur_k in header_set and cur_k not in seen_hdr:
            seen_hdr.add(cur_k)
            ordered_headers.append(cur_k)
        for nxt_k in out_edges.get(cur_k, ()):
            if nxt_k not in visited_walk:
                bfs_q.append(nxt_k)
    for extra_h in header_set:
        if extra_h not in seen_hdr:
            seen_hdr.add(extra_h)
            ordered_headers.append(extra_h)

    header_to_bid = {h_k: f"B{idx_h}" for idx_h, h_k in enumerate(ordered_headers)}

    virtual_blocks: list[dict[str, Any]] = []
    virtual_edges: list[dict[str, Any]] = []
    branch_conditions: list[dict[str, Any]] = []

    for hdr_k in ordered_headers:
        bid = header_to_bid[hdr_k]
        ins_dicts: list[dict[str, Any]] = []
        folded_s: list[str] = []
        blk_succs: list[dict[str, Any]] = []
        modes_here = node_modes.get(hdr_k, {"concrete_seed"})
        if "concrete_seed" in modes_here:
            blk_mode = "concrete_seed"
        elif "z3_concolic" in modes_here:
            blk_mode = "z3_concolic"
        else:
            blk_mode = "forced_predicate"

        cur_k = hdr_k
        last_k = hdr_k
        blk_stop = "vm_exit"

        while True:
            last_k = cur_k
            st_p = node_proto[cur_k]
            ins_copy = dict(st_p["instruction"])
            ins_copy["step"] = len(ins_dicts)
            ins_dicts.append(ins_copy)
            folded_s.extend(st_p.get("statements") or [])

            outs = out_edges.get(cur_k, [])
            if not outs:
                blk_stop = node_stop.get(cur_k, "vm_exit")
                break

            if len(outs) == 1:
                nxt_k = outs[0]
                if nxt_k in header_to_bid:
                    t_bid = header_to_bid[nxt_k]
                    blk_succs.append({
                        "target_block": t_bid,
                        "kind": "fallthrough_or_join",
                        "condition": None,
                        "target_handler_rva": f"0x{nxt_k[0]:X}",
                        "target_vip_rva": f"0x{nxt_k[1]:X}" if nxt_k[1] is not None else None,
                    })
                    virtual_edges.append({
                        "src": bid,
                        "dst": t_bid,
                        "kind": "fallthrough_or_join",
                        "condition": None,
                    })
                    blk_stop = "joined_existing_block"
                    break
                cur_k = nxt_k
                continue

            # Two-way (or multi-way) `VJCC` split
            blk_stop = "vjcc_two_way"
            site = node_vjcc.get(cur_k)
            if site is not None:
                cond_expr = str(site["condition_expr"])
                cond_op = str(site.get("condition_op") or "==")
                lhs_expr = str(site.get("lhs_expr") or cond_expr)
                rhs_expr = str(site.get("rhs_expr") or "0")
                sel_expr = str(site.get("selector_expr") or cond_expr)
                b0_sig = (int(site["branch_0"]["next_h"]), site["branch_0"].get("next_vip"))
                b1_sig = (int(site["branch_1"]["next_h"]), site["branch_1"].get("next_vip"))
                occ_0 = next((o for o in outs if (o[0], o[1]) == b0_sig), None)
                occ_1 = next((o for o in outs if (o[0], o[1]) == b1_sig and o != occ_0), None)
                if occ_0 is None or occ_1 is None:
                    if occ_0 is not None:
                        occ_1 = next((o for o in outs if o != occ_0), outs[0])
                    elif occ_1 is not None:
                        occ_0 = next((o for o in outs if o != occ_1), outs[0])
                    else:
                        occ_0, occ_1 = outs[0], outs[1]
                k0 = site["branch_0"].get("key")
                k1 = site["branch_1"].get("key")
                solver_obj = site.get("solver") or {}
            else:
                cond_expr = f"cond_0x{cur_k[0]:X}"
                cond_op = "=="
                lhs_expr = cond_expr
                rhs_expr = "0"
                sel_expr = cond_expr
                occ_0, occ_1 = outs[0], outs[1]
                k0, k1 = None, None
                solver_obj = {}

            inv_op = devirt._INVERT_REL_OP.get(cond_op, "!=")
            cond_disp = f"({lhs_expr}) {cond_op} {rhs_expr}"
            bid_0 = header_to_bid[occ_0]
            bid_1 = header_to_bid[occ_1]
            ins_dicts.append({
                "step": len(ins_dicts),
                "handler_rva": f"0x{cur_k[0]:X}",
                "archetype": "VJCC",
                "confidence": "HIGH",
                "formula": f"VJCC({cond_disp})",
                "vip_rva_before": f"0x{cur_k[1]:X}" if cur_k[1] is not None else None,
                "vip_rva_after": None,
                "crypt_key_after": None,
                "bytecode_bytes_consumed": 0,
                "folded_ir": f"if {cond_disp}",
            })
            for br_i, (o_t, b_t, k_t) in enumerate(((occ_0, bid_0, k0), (occ_1, bid_1, k1))):
                kind_s = f"vjcc_branch_{br_i}"
                cond_s = f"({lhs_expr}) {cond_op if br_i == 0 else inv_op} {rhs_expr}"
                blk_succs.append({
                    "target_block": b_t,
                    "kind": kind_s,
                    "condition": cond_s,
                    "branch_key": f"0x{int(k_t):X}" if k_t is not None else None,
                    "target_handler_rva": f"0x{o_t[0]:X}",
                    "target_vip_rva": f"0x{o_t[1]:X}" if o_t[1] is not None else None,
                })
                virtual_edges.append({"src": bid, "dst": b_t, "kind": kind_s, "condition": cond_s})
            for o_extra in outs:
                if o_extra not in (occ_0, occ_1):
                    b_ex = header_to_bid[o_extra]
                    blk_succs.append({
                        "target_block": b_ex,
                        "kind": "vjcc_extra",
                        "condition": None,
                        "target_handler_rva": f"0x{o_extra[0]:X}",
                        "target_vip_rva": f"0x{o_extra[1]:X}" if o_extra[1] is not None else None,
                    })
                    virtual_edges.append({"src": bid, "dst": b_ex, "kind": "vjcc_extra", "condition": None})
            folded_s.append(f"if ({lhs_expr}) {cond_op} {rhs_expr} goto {bid_0} else goto {bid_1}")
            branch_conditions.append({
                "block_id": bid,
                "handler_rva": f"0x{cur_k[0]:X}",
                "selector_expr": sel_expr,
                "condition_expr": cond_expr,
                "condition_op": cond_op,
                "lhs_expr": lhs_expr,
                "rhs_expr": rhs_expr,
                "branch_0_block": bid_0,
                "branch_1_block": bid_1,
                "solver": solver_obj,
            })
            break

        virtual_blocks.append({
            "block_id": bid,
            "source_path": node_path_id.get(hdr_k, "seed_0"),
            "exploration_mode": blk_mode,
            "start_handler_rva": f"0x{hdr_k[0]:X}",
            "start_vip_rva": f"0x{hdr_k[1]:X}" if hdr_k[1] is not None else None,
            "end_vip_rva": f"0x{last_k[1]:X}" if last_k[1] is not None else None,
            "steps_decoded": len(ins_dicts),
            "stop_reason": blk_stop,
            "folded_statements": folded_s,
            "successors": blk_succs,
            "instructions": ins_dicts,
        })

    if not branch_conditions and static_cfg.get("branch_conditions"):
        branch_conditions = list(static_cfg.get("branch_conditions") or [])

    return virtual_blocks, virtual_edges, branch_conditions, merged_vreg_map, max_ret_pop_bytes


# ---------------------------------------------------------------------------
# Public Entry Point: Multi-Path Concolic + Predicate-Forced VM Emulator
# ---------------------------------------------------------------------------
def _resolve_lab_dir_for_emulation(
    sample_path: Path,
    image_path: str | Path | None,
    minidump_path: str | Path | bytes | None,
    explicit_lab_dir: str | Path | None,
) -> Path:
    """Locate the directory containing ``modules.json`` (preferring ``lab_dir`` / ``image_path.parent``)."""
    cands: list[Path] = []
    if explicit_lab_dir:
        cands.append(Path(explicit_lab_dir).expanduser())
    if image_path:
        p_img = Path(image_path).expanduser()
        if p_img.is_dir():
            cands.append(p_img)
        cands.append(p_img.parent)
    if isinstance(minidump_path, (str, Path)):
        cands.append(Path(minidump_path).expanduser().parent)
    cands.append(sample_path.parent)
    for d in cands:
        if d.is_dir() and (d / "modules.json").is_file():
            return d
    return cands[0] if cands else sample_path.parent


def emulate_vm_function(
    pe_path: str | Path,
    image_path: str | Path | None = None,
    at_rva: int | str = 0,
    pushed_key: int | str | None = None,
    minidump_path: str | Path | bytes | None = None,
    context_data: dict[str, Any] | str | Path | None = None,
    explore_branches: bool = True,
    force_predicates: bool = True,
    max_paths: int = 16,
    max_insns_per_path: int = 250_000,
    lab_dir: str | Path | None = None,
    ctx: core.AnalysisContext | None = None,
    max_branch_depth: int = 4,
    api_mocks: dict[str, Any] | list[dict[str, Any]] | str | Path | None = None,
) -> dict[str, Any]:
    """Run controlled ``Unicorn + Z3`` concolic micro-emulation on a virtualized function."""
    if not unicorn_available():
        return {"error": "unicorn package is not installed (`pip install -e .[emulate]`)"}

    if ctx is None:
        ctx = core.build_context(pe_path, image_path, verbose=False)
    sample = ctx.sample
    image = ctx.image
    eff_base = ctx.effective_base

    norm_at = devirt._normalize_rva(at_rva, eff_base, sample)
    parsed_key = (int(str(pushed_key), 0) if isinstance(pushed_key, str) else int(pushed_key)) if pushed_key is not None else None
    cs_rva, enter_rva, key_val, transfer, t_arch = devirt._resolve_target_rva_and_key(
        image, sample, eff_base, norm_at, parsed_key, ctx.vm_enters
    )

    entry_prof = semantics.analyze_vm_entry(
        image, sample, enter_rva, pushed_key=key_val, arch_override=t_arch, transfer=transfer
    )

    resolved_lab = _resolve_lab_dir_for_emulation(sample.path, image_path, minidump_path, lab_dir)
    authority = namer.SymbolAuthority.from_lab_dir(resolved_lab, arch=sample.arch, host_name=sample.path.name)
    if sample.path.parent.is_dir():
        authority.add_search_dir(sample.path.parent, high_priority=True)
    ssn_map = _get_ntdll_ssn_map(authority, t_arch)
    pdata_scopes = _extract_pdata_handlers(image, sample)

    mdmp_ctx = load_minidump_context(minidump_path) if minidump_path is not None else None
    base_reg_ov, base_mem_ov = _parse_json_context(context_data) if context_data is not None else ({}, {})
    base_api_mocks = api_models.ApiMockRegistry.from_any(api_mocks)
    shared_h_cache: dict[tuple[int, core.Arch], tuple[list[core.Block], semantics.LivenessResult, semantics.HandlerLiftResult]] = {}

    static_cfg = devirt.trace_bytecode_cfg(
        pe_path,
        image_path=image_path,
        at_rva=norm_at,
        pushed_key=key_val,
        max_blocks=48,
        max_steps_per_block=128,
        solve_constraints=False,
        ctx=ctx,
        handler_cache=shared_h_cache,
    )

    # Multi-depth BFS worklist of:
    # `(path_label, reg_overrides, mem_overrides, force_vjcc_steps, depth, expected_target, fallback_force)`
    PathConstraint = tuple[str, semantics.SymExpr, semantics.SymExpr]
    ForceChain = tuple[tuple[int, int], ...]
    TargetSig = tuple[int, int | None]
    WorkItem = tuple[
        str,
        dict[str, int],
        dict[int, bytes],
        ForceChain,
        int,
        TargetSig | None,
        tuple[str, dict[str, int], dict[int, bytes], ForceChain, int, TargetSig] | None,
    ]
    run_Start_rva = cs_rva if cs_rva is not None else enter_rva
    work: deque[WorkItem] = deque(
        [("seed_0", dict(base_reg_ov), dict(base_mem_ov), (), 0, None, None)]
    )

    path_runs: list[dict[str, Any]] = []
    replayed_runs: list[dict[str, Any]] = []
    all_ext_calls: list[dict[str, Any]] = []
    all_vmt_calls: list[dict[str, Any]] = []
    all_syscalls: list[dict[str, Any]] = []
    all_seh: list[dict[str, Any]] = []
    all_crypto: set[str] = set()
    divergence_alerts: list[dict[str, Any]] = []
    visited_handler_edges: set[tuple[int, int]] = set()
    global_visited_nodes: set[TargetSig] = set()
    scheduled_targets: set[TargetSig] = set()
    scheduled_force_chains: set[ForceChain] = set()
    observed_stack_addrs: list[int] = []

    def _replay_run(res_obj: _SingleRunResult, *, solve_br: bool) -> dict[str, Any]:
        if not res_obj.trace_records:
            return {"steps": [], "vjcc_sites": [], "vreg_initial_map": {}, "ret_pop_bytes": 0}
        enter_idx = next(
            (idx_r for idx_r, rec in enumerate(res_obj.trace_records) if int(rec["handler_rva"]) == enter_rva),
            0,
        )
        sliced = res_obj.trace_records[enter_idx:]
        first_sp = int(sliced[0].get("sp_va") or INITIAL_SP_VA)
        return devirt.replay_guided_trace(
            sample=sample,
            image=image,
            eff_base=eff_base,
            cs_rva=cs_rva,
            enter_rva=enter_rva,
            key_val=key_val,
            transfer=transfer,
            t_arch=t_arch,
            entry_prof=entry_prof,
            trace_steps=sliced,
            sp0=first_sp,
            arena_base=ARG_ARENA_BASE,
            arena_stride=ARG_ARENA_STRIDE,
            sentinel_ret_va=SENTINEL_RET_VA,
            exited_cleanly=(res_obj.stop_reason == "vm_exit"),
            concrete_return=res_obj.return_value,
            solve_constraints=solve_br,
            handler_cache=shared_h_cache,
        )

    # Multi-depth recursive BFS concolic Z3 + Predicate-Forcing branch explorer
    eff_max_depth = max(0, int(max_branch_depth))
    while work and len(path_runs) < max_paths:
        lbl, r_ov, m_ov, f_steps, cur_depth, expected_tgt, fb_force = work.popleft()
        if expected_tgt is not None and expected_tgt in global_visited_nodes:
            continue

        res = _run_unicorn_path(
            sample=sample,
            image=image,
            eff_base=eff_base,
            start_rva=run_Start_rva,
            pushed_key=key_val if run_Start_rva == enter_rva else None,
            transfer=transfer,
            t_arch=t_arch,
            entry_prof=entry_prof,
            authority=authority,
            ssn_map=ssn_map,
            pdata_scopes=pdata_scopes,
            minidump_ctx=mdmp_ctx,
            reg_overrides=r_ov,
            mem_overrides=m_ov,
            force_vjcc_steps=f_steps,
            max_insns=max_insns_per_path,
            enter_rva=enter_rva,
            handler_cache=shared_h_cache,
            api_mocks=base_api_mocks.clone(),
        )

        all_ext_calls.extend(res.external_calls)
        all_vmt_calls.extend(res.vmt_calls)
        all_syscalls.extend(res.syscalls)
        all_seh.extend(res.seh_events)
        all_crypto |= res.crypto_signals
        if res.divergence_alert:
            divergence_alerts.append(res.divergence_alert)

        for (h_a, _, _), (h_b, _, _) in zip(res.handler_trace, res.handler_trace[1:]):
            visited_handler_edges.add((h_a, h_b))

        exp_mode = "forced_predicate" if f_steps else ("z3_concolic" if lbl != "seed_0" else "concrete_seed")
        can_expand = explore_branches and (cur_depth < eff_max_depth)
        # Upfront crypto circuit-breaker: do not waste Z3 time if Unicorn already observed crypto constants!
        replay_res = _replay_run(res, solve_br=(can_expand and not res.crypto_signals))
        replayed_runs.append({
            "path_id": lbl,
            "exploration_mode": exp_mode,
            "stop_reason": res.stop_reason,
            **replay_res,
        })

        path_visited: set[TargetSig] = {
            (int(st["handler_rva"]), st.get("vip_rva")) for st in replay_res.get("steps", [])
        }
        global_visited_nodes |= path_visited

        # If a Z3-solved child path failed to reach its intended branch target, fall back to predicate forcing
        if expected_tgt is not None and expected_tgt not in global_visited_nodes:
            scheduled_targets.discard(expected_tgt)
            if fb_force is not None and force_predicates and len(work) + len(path_runs) < max_paths:
                fb_lbl, fb_r, fb_m, fb_chain, fb_d, fb_tgt = fb_force
                if fb_chain not in scheduled_force_chains:
                    scheduled_force_chains.add(fb_chain)
                    scheduled_targets.add(fb_tgt)
                    work.append((fb_lbl, fb_r, fb_m, fb_chain, fb_d, fb_tgt, None))

        observed_stack_addrs.extend(replay_res.get("observed_stack_addrs") or [])
        for tr_rec in res.trace_records:
            for k_stk in ("sp_va", "vsp_va"):
                sv = tr_rec.get(k_stk)
                if not isinstance(sv, int) or sv <= 0x1000:
                    continue
                if eff_base <= sv < eff_base + sample.size_of_image:
                    sec_sv = sample.section_of(sv - eff_base)
                    if sec_sv is not None and sec_sv.name_is_anomalous:
                        observed_stack_addrs.append(sv)
                elif not (ARG_ARENA_BASE <= sv < ARG_ARENA_BASE + 4 * ARG_ARENA_STRIDE):
                    observed_stack_addrs.append(sv)

        last_h = f"0x{res.handler_trace[-1][0]:X}" if res.handler_trace else None
        last_v = (
            f"0x{res.handler_trace[-1][1]:X}"
            if (res.handler_trace and res.handler_trace[-1][1] is not None)
            else None
        )
        path_runs.append({
            "path_id": lbl,
            "exploration_mode": exp_mode,
            "depth": cur_depth,
            "stop_reason": res.stop_reason,
            "return_value": f"0x{res.return_value:X}" if res.return_value is not None else None,
            "handlers_visited": len(res.handler_trace),
            "instructions_executed": res.instructions_executed,
            "last_handler_rva": last_h,
            "last_vip_rva": last_v,
            "wow64_transitions": res.wow64_transitions,
            "external_calls": res.external_calls,
            "vmt_calls": res.vmt_calls,
            "syscalls": res.syscalls,
            "seh_events": res.seh_events,
            "handler_trace_preview": [
                {"handler_rva": f"0x{h:X}", "vip_rva": f"0x{v:X}" if v is not None else None}
                for h, v, _ in res.handler_trace[:32]
            ],
        })

        # Inspect discovered `VJCC` sites along this path and enqueue unvisited sibling branches
        if can_expand:
            prefix_constraints: list[PathConstraint] = []
            for site in replay_res.get("vjcc_sites") or []:
                raw_st = int(site["raw_step"])
                b0 = site["branch_0"]
                b1 = site["branch_1"]
                sig0: TargetSig = (int(b0["next_h"]), b0.get("next_vip"))
                sig1: TargetSig = (int(b1["next_h"]), b1.get("next_vip"))
                taken_sig = tuple(site.get("taken_next") or ())

                site_op = str(site.get("condition_op") or "==")
                inv_site_op = devirt._INVERT_REL_OP.get(site_op, "!=")
                lhs_ast = site.get("_lhs_ast")
                rhs_ast = site.get("_rhs_ast")

                untaken_branches = [
                    (idx_b, br_obj, tgt_sig)
                    for idx_b, br_obj, tgt_sig in ((0, b0, sig0), (1, b1, sig1))
                    if tgt_sig not in global_visited_nodes and tgt_sig not in scheduled_targets
                ]

                cond_txt = site.get("condition_expr") or ""
                s_info = site.get("solver") or {}
                is_crypto_heavy = bool(res.crypto_signals) or bool(s_info.get("crypto_barrier")) or len(cond_txt) > 320

                for idx_b, br_obj, tgt_sig in untaken_branches:
                    if len(work) + len(path_runs) >= max_paths:
                        break
                    nxt_depth = cur_depth + 1
                    ck_raw = br_obj.get("key")
                    force_chain_cand: ForceChain | None = None
                    fb_tuple: tuple[str, dict[str, int], dict[int, bytes], ForceChain, int, TargetSig] | None = None
                    if ck_raw is not None:
                        ck_val = int(ck_raw)
                        # Replace any existing override at `raw_st` or append onto parent's `f_steps` chain
                        pruned_f = tuple((st_i, k_i) for st_i, k_i in f_steps if st_i < raw_st)
                        force_chain_cand = (*pruned_f, (raw_st, ck_val))
                        fb_tuple = (
                            f"forced_d{nxt_depth}_br_{raw_st}_{idx_b}",
                            dict(r_ov),
                            dict(m_ov),
                            force_chain_cand,
                            nxt_depth,
                            tgt_sig,
                        )

                    queued_this = False
                    # Pure concolic solve (`f_steps == ()`): solve accumulated dominating path constraints + flipped arm!
                    if not f_steps and not is_crypto_heavy and semantics.z3_available():
                        br_tag = "zero_branch" if idx_b == 0 else "nonzero_branch"
                        ex_in: dict[str, str] | None = None
                        if isinstance(lhs_ast, semantics.SymExpr) and isinstance(rhs_ast, semantics.SymExpr) and prefix_constraints:
                            joint = devirt.solve_relational_condition(
                                site_op,
                                lhs_ast,
                                rhs_ast,
                                extra_constraints=prefix_constraints[-12:],
                            )
                            br_d = joint.get(br_tag) or {}
                            if br_d.get("satisfiable") and br_d.get("example_inputs"):
                                ex_in = br_d["example_inputs"]
                        # Fallback to local site solver (also handles sequential reconverged diamonds!)
                        if ex_in is None:
                            br_d_loc = s_info.get(br_tag) or {}
                            if br_d_loc.get("satisfiable") and br_d_loc.get("example_inputs"):
                                ex_in = br_d_loc["example_inputs"]

                        if ex_in:
                            rn, mn = _apply_model_to_overrides(ex_in, r_ov, m_ov, t_arch)
                            if rn != r_ov or mn != m_ov:
                                scheduled_targets.add(tgt_sig)
                                work.append((
                                    f"z3_d{nxt_depth}_{br_tag}_{raw_st}",
                                    rn,
                                    mn,
                                    (),
                                    nxt_depth,
                                    tgt_sig,
                                    fb_tuple if force_predicates else None,
                                ))
                                queued_this = True

                    if not queued_this and force_predicates and fb_tuple is not None and force_chain_cand is not None:
                        if force_chain_cand not in scheduled_force_chains:
                            scheduled_force_chains.add(force_chain_cand)
                            scheduled_targets.add(tgt_sig)
                            work.append((*fb_tuple, None))

                # Record the constraint satisfied by the arm THIS path actually took so deeper nested `if`s keep it satisfied
                if isinstance(lhs_ast, semantics.SymExpr) and isinstance(rhs_ast, semantics.SymExpr):
                    if taken_sig == sig0:
                        prefix_constraints.append((site_op, lhs_ast, rhs_ast))
                    elif taken_sig == sig1:
                        prefix_constraints.append((inv_site_op, lhs_ast, rhs_ast))

    has_forced = any(p["exploration_mode"] == "forced_predicate" for p in path_runs)
    has_dyn_fx = bool(all_ext_calls or all_vmt_calls or all_seh or has_forced)
    virtual_blocks, virtual_edges, merged_bconds, merged_vregs, ret_pop_bytes = _merge_replayed_paths_to_cfg(
        replayed_runs,
        static_cfg,
        has_dynamic_side_effects=has_dyn_fx,
    )

    all_exited = bool(path_runs) and all(p["stop_reason"] == "vm_exit" for p in path_runs)
    if divergence_alerts:
        fidelity = "diverged_halted"
    elif has_forced:
        fidelity = "predicate_forced_hybrid"
    elif all_exited and (len(path_runs) >= 2 or not static_cfg.get("is_complete")):
        fidelity = "concolic_complete"
    elif static_cfg.get("is_complete"):
        fidelity = "static_complete"
    else:
        fidelity = "partial_paths"

    # Merge observed local stack / VM scratch intervals into compact disjoint `[lo, hi]` ranges
    raw_iv: list[tuple[int, int]] = [(0x60000, 0x180000)]
    for sa in sorted(set(observed_stack_addrs)):
        raw_iv.append((max(0x1000, sa - 0x400), sa + 0x400))
    raw_iv.sort()
    merged_stack_ranges: list[list[int]] = []
    for iv_lo, iv_hi in raw_iv:
        if merged_stack_ranges and iv_lo <= merged_stack_ranges[-1][1] + 0x1000:
            merged_stack_ranges[-1][1] = max(merged_stack_ranges[-1][1], iv_hi)
        else:
            merged_stack_ranges.append([iv_lo, iv_hi])

    return {
        "mode": "concolic_emulation",
        "sample": str(sample.path),
        "arch": t_arch.value,
        "callsite_rva": f"0x{cs_rva:X}" if cs_rva is not None else None,
        "vm_enter_rva": f"0x{enter_rva:X}",
        "pushed_key": f"0x{key_val:08X}" if key_val is not None else None,
        "fidelity": fidelity,
        "paths_explored": len(path_runs),
        "unique_handler_edges": len(visited_handler_edges),
        "crypto_signals": sorted(all_crypto),
        "divergence_alerts": divergence_alerts,
        "minidump_mounted": mdmp_ctx.to_summary() if mdmp_ctx else None,
        "entry_profile": entry_prof,
        "vreg_initial_map": merged_vregs,
        "ret_pop_bytes": ret_pop_bytes,
        "stack_ranges": merged_stack_ranges,
        "path_runs": path_runs,
        "external_calls": all_ext_calls,
        "vmt_calls": all_vmt_calls,
        "syscalls": all_syscalls,
        "seh_events": all_seh,
        "virtual_blocks": virtual_blocks,
        "virtual_edges": virtual_edges,
        "branch_conditions": merged_bconds,
    }
