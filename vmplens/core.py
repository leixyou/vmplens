"""Generic VMProtect analysis framework.

Purpose: turn empirical findings into general rules that
identify *any* VMProtect-protected PE, not just a single sample.
The failure mode this framework exists to prevent is the one this project hit
three times: an analysis silently reading the wrong bytes because the addressing
convention was assumed rather than proven.

Layered (DDD):

    Domain      Section / SampleIdentity / VmpFingerprint / Entry / Chain /
                HandlerCluster / Trait / VmRegisters   -- pure values, no IO
    Ports       ImagePort, PePort                        -- what infrastructure provides
    Application detect / discover_entries / trace_chains / cluster / classify /
                infer_vm_registers                       -- use cases
    Adapters    LiefPe, BytesImage, ConventionInference   -- IO and format
    Report      AnalysisResult.to_dict / to_markdown

Every stage returns its failures as data (`Unreadable`, `Undecodable`,
`no_such_section`), never as a silent empty result.  A stage that cannot run
says so in `AnalysisResult.diagnostics` instead of emitting a cheerful zero.

Generality facts this framework relies on (all measured, see docs ledger):
  * `.text` with SizeOfRawData == 0 is impossible for a normal MSVC PE and is
    the single strongest VMProtect family fingerprint found so far (S2, S3 both).
  * a section with rawsize == 0 and vsize > 1 MiB is the VM body
    (`.vmp0` @0x142000/0x6BFBDE on S3, `.fWP` @0x146000/0xC5D4C1 on S2).
  * a section whose name is not a standard 8-char identifier is a strong
    secondary signal (`..^6`, `.zf&` on S2; `.vmp0`, `.vmp1` on S3).
  * VM entries carry the shape `nop; jmp rel32` (0x90 0xE9 rel32) often enough to
    recover 5/5 known entries on S3, but the signature alone is weak: it is only
    trusted after chains are walked and the ret-termination rate is measured.
  * the handler body area is often readable on disk (S3 `.vmp1` differs from its
    runtime image by 332 bytes out of 9.3 MiB), so clustering runs statically.

Three facts learned *after* the first driver run, all of which the framework now
treats as inputs rather than assumptions:

  * a VM body can keep its data on disk.  `sample_drv.sys` (3.1 MB, AMD64 kernel
    driver) has `.text` vsize 0x936 and two randomised sections holding 3.1 MB
    at entropy 7.07/7.36.  Nothing is zero-raw, so "no runtime dump -> detection
    only" was wrong for it: the file itself is a usable image.
  * architecture comes from the PE header.  Decoding that driver as x86-32 turns
    the REX.W prefix of `xchg qword [rsp], rsi` (`48 87 34 24`) into a phantom
    `dec eax` and reports the dispatch primitive as `xchg [esp], esi` one byte
    late.  Entry signatures (`90 e9 rel32`) survive the mistake; instruction
    semantics, register widths and dispatch addressing do not.
  * file offset is not RVA.  They coincide in every section of `sample_drv.sys`,
    which is exactly why assuming it is dangerous: the next sample that breaks
    the coincidence would be read at the wrong offsets with no error.

Usage:
    python -m vmplens census SAMPLE.exe --image <dump>
    python -m vmplens detect SAMPLE.exe
    python vmp_framework.py --pe <driver.sys>     # VM bodies on disk: the file is the image
"""
from __future__ import annotations

import argparse
import bisect
import functools
import hashlib
import json
import math
import re
import struct
import sys
import threading
from collections import Counter, deque, defaultdict
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Iterable, Protocol

import capstone
import lief

MASK32 = 0xFFFFFFFF

# Section names that identify a protector by itself.  .vmp0/.vmp1 are the
# classic VMProtect pair; .fWP is the name a later build of the same product
# used on this target; the rest are other protectors seen in the wild, listed so
# the framework at least refuses to call their images 'normal'.
_KNOWN_VM_SECTION = re.compile(r'^\.?(?:vmp\d+|fWP|themida|winlice|enigma\d*|\.?vmp)', re.IGNORECASE)

# Section names produced by ordinary linkers.  Anything outside this set is a weak
# protector signal, and it has to be a whitelist rather than a blacklist: VMProtect
# can randomise the VM section name per module, and when it does the names are often
# plain alphanumeric (`.VMM`, `.bfX`, `.I2a`, `.4jz`, `.PCl`), which no
# punctuation-based rule can see.  Measured across 330 test binaries: clean modules use
# 26 distinct names (all listed here), while protected modules used 88 names that
# appear nowhere else.
_STANDARD_SECTION = frozenset({
    ".text", ".rdata", ".data", ".bss", ".pdata", ".rsrc", ".reloc", ".tls",
    ".idata", ".edata", ".didat", ".didata", ".CRT", ".gfids", ".giats",
    ".itext", ".debug", ".sdata", ".srdata", ".xdata", ".00cfg", ".00cfg",
    ".sxdata", ".ndata", ".rodata", ".textbss", ".detourc", ".mrdata",
    # WDM driver sections: PAGE/INIT are what the driver linker emits, not oddities
    "PAGE", "INIT", "PAGEINIT", ".PAGE", ".INIT",
})

# ---------------------------------------------------------------------------
# Domain
# ---------------------------------------------------------------------------


class PeLoadError(ValueError):
    """Raised when a PE binary cannot be opened, parsed, or decoded."""


class Convention(Enum):
    IMAGE_RELATIVE = "image_relative"    # offset == rva  (dump starting at rva 0)
    REGION_RELATIVE = "region_relative"  # offset == va - region.base (per-region dumps)


class Arch(Enum):
    """Instruction set of the sample, read from the PE header -- never assumed."""

    X86 = "x86"
    X64 = "x64"


class Trait(Enum):
    ENTRY = "entry"
    TERM = "term"
    DISPATCH = "dispatch"
    VIP_INC = "vip_inc"
    PUSH_RET = "push_ret"
    PUSH_JMP = "push_jmp"
    ADDR_ARITH = "addr_arith"
    # The family behind `[esp+4]` was one trait until measurement showed two distinct jobs
    # split cleanly by position in the chain:
    #     head   (n=534): push + read   -- capture the caller's return address
    #     middle (n=440): write + imm   -- write a modified address back
    # Reading it as one thing made traces report the same symbol for both halves and hid
    # the mechanism, which is the VM using the native return address as a control pointer.
    RETADDR_READ = "retaddr_read"
    RETADDR_WRITE = "retaddr_write"
    RETADDR_PATCH = "retaddr_patch"   # legacy combined value, no longer emitted
    VSTACK = "vstack"
    VPOP = "vpop"
    VLOAD = "vload"
    VPUSH_IMM = "vpush_imm"
    ALU = "alu"
    CMP = "cmp"
    FLAGS = "flags"
    JCC = "jcc"
    JUNK = "junk"
    UNKNOWN = "unknown"


INFRA_TRAITS = {Trait.ENTRY, Trait.TERM, Trait.DISPATCH, Trait.VIP_INC,
                Trait.PUSH_RET, Trait.PUSH_JMP, Trait.ADDR_ARITH,
                Trait.FLAGS, Trait.RETADDR_PATCH}


@dataclass(frozen=True)
class Section:
    name: str
    va: int
    vsize: int
    rawptr: int
    rawsize: int
    characteristics: int = 0

    @property
    def rva(self) -> int:
        return self.va

    @property
    def virtual_size(self) -> int:
        return self.vsize

    @property
    def raw_size(self) -> int:
        return self.rawsize

    @property
    def is_zero_raw(self) -> bool:
        return self.rawsize == 0

    @property
    def raw_ratio(self) -> float:
        return self.rawsize / self.vsize if self.vsize else 0.0

    @property
    def end(self) -> int:
        return self.va + self.vsize

    def contains(self, rva: int) -> bool:
        return self.va <= rva < self.end

    @property
    def name_is_anomalous(self) -> bool:
        """Section names that a normal linker would not produce.

        Three independent reasons count as anomalous:
          * the name is a known protector section (`.vmp0`, `.vmp1`, `.fWP`, ...).
            These pass an alphanumeric test but are the strongest label we have.
          * the name carries non-alphanumeric punctuation (`.zf&`, `..^6`).
          * the name is not one of the names ordinary linkers emit.

        The third rule exists because VMProtect can randomise the VM section name per
        module, and those random names are sometimes plain alphanumeric -- `.VMM`,
        `.bfX`, `.I2a`, `.4jz`, `.PCl` all occur on this target.  Without the
        whitelist the framework loses the signal for those modules entirely (measured:
        `sample_aux.dll` scored 0.85 with no `anomalous_names`, and an image whose
        `.text` is not zero-raw would fall to 0.30 and be missed).
        A stock MSVC image only has .text/.rdata/.data/.pdata/.rsrc/.reloc/.tls
        plus eight-char DWORD names such as .gfids, none of which trip any rule.
        """
        if _KNOWN_VM_SECTION.match(self.name):
            return True
        # `/12` style names are COFF long-name references emitted by the linker for
        # section names longer than eight characters; they are ordinary, not odd.
        if re.fullmatch(r"/\d+", self.name):
            return False
        if self.name not in _STANDARD_SECTION:
            return True
        base = self.name.lstrip(".")
        if not base:
            return False
        return bool(re.search(r"[^A-Za-z0-9]", base))


@dataclass(frozen=True)
class SampleIdentity:
    path: Path
    sha256: str
    size: int
    base: int
    sections: tuple[Section, ...]
    # Architecture and header size are domain facts, not adapter details: the
    # decoder and the RVA->file-offset mapping both depend on them.
    arch: Arch = Arch.X86
    headers_size: int = 0

    def section_of(self, rva: int) -> Section | None:
        for s in self.sections:
            if s.contains(rva):
                return s
        return None

    @property
    def image_base(self) -> int:
        return self.base

    @property
    def size_of_image(self) -> int:
        return max((s.end for s in self.sections), default=self.size)

    def section_Holding_rva(self, rva: int) -> Section | None:
        return self.section_of(rva)

    def in_vmp(self, rva: int) -> bool:
        s = self.section_of(rva)
        return bool(s and s.name_is_anomalous)

    @property
    def vmp_sections(self) -> tuple[Section, ...]:
        return tuple(s for s in self.sections if s.name_is_anomalous)


@dataclass(frozen=True)
class VmpFingerprint:
    is_vmp: bool
    confidence: float
    signals: dict[str, str]
    vm_bodies: tuple[str, ...]      # zero-raw sections > 1 MiB
    handler_areas: tuple[str, ...]  # fully-materialised anomalous sections


@dataclass(frozen=True)
class Entry:
    rva: int
    signature: str
    target: int | None

    @property
    def callsite_rva(self) -> int:
        return self.rva

    @property
    def target_rva(self) -> int:
        return self.target if self.target is not None else self.rva


@dataclass
class Chain:
    entry: int
    path: list[int] = field(default_factory=list)
    end_reason: str = ""

    @property
    def blocks(self) -> list[int]:
        return self.path


@dataclass
class Insn:
    va: int
    size: int
    mn: str
    ops: str

    @property
    def rva(self) -> int:
        return self.va

    @property
    def mnemonic(self) -> str:
        return self.mn

    @property
    def op_str(self) -> str:
        return self.ops


@dataclass
class Block:
    entry: int
    insns: list[Insn] = field(default_factory=list)
    end_reason: str = ""

    @property
    def start_rva(self) -> int:
        return self.entry

    @property
    def rva(self) -> int:
        return self.entry

    @property
    def end(self) -> int:
        if not self.insns:
            return self.entry
        return self.insns[-1].va + self.insns[-1].size

    @property
    def terminator(self) -> str:
        return self.end_reason

    @property
    def target(self) -> int | None:
        if not self.insns:
            return None
        last = self.insns[-1]
        op = (last.ops or "").strip()
        if last.mn == "jmp" and op.startswith("0x"):
            try:
                return int(op, 16)
            except ValueError:
                return None
        return None

    @property
    def key(self) -> str:
        parts = []
        for i in self.insns:
            ops = "<T>" if (i.mn == "jmp" or i.mn.startswith("j")) else i.ops
            parts.append(f"{i.mn} {ops}")
        return hashlib.sha256("|".join(parts).encode()).hexdigest()[:16]

    @property
    def text(self) -> str:
        return " | ".join(f"{i.mn} {i.ops}" for i in self.insns)


@dataclass
class HandlerCluster:
    key: str
    members: list[int]
    representative: Block
    trait: Trait = Trait.UNKNOWN
    reason: str = ""

    @property
    def copies(self) -> int:
        return len(self.members)


@dataclass(frozen=True)
class VmRegisters:
    """Registers whose role was inferred from usage, not assumed."""

    vip: tuple[tuple[str, int], ...] = ()   # (reg, evidence count) for bytecode fetch
    vsp: tuple[tuple[str, int], ...] = ()   # (reg, evidence count) for virtual stack
    indirect: tuple[tuple[str, int], ...] = ()  # (reg, count) for `jmp reg` transfers


# ---------------------------------------------------------------------------
# Ports + adapters
# ---------------------------------------------------------------------------


class ImagePort(Protocol):
    def read(self, rva: int, n: int) -> bytes | None: ...
    def size(self) -> int: ...


@dataclass(frozen=True)
class BytesImage:
    """A flat image addressed by RVA."""

    blob: bytes
    convention: Convention

    def read(self, rva: int, n: int) -> bytes | None:
        if rva < 0 or rva + n > len(self.blob):
            return None
        return self.blob[rva:rva + n]

    def size(self) -> int:
        return len(self.blob)

    def u32(self, rva: int) -> int | None:
        d = self.read(rva, 4)
        return int.from_bytes(d, "little") if d and len(d) == 4 else None

    def u64(self, rva: int) -> int | None:
        d = self.read(rva, 8)
        return int.from_bytes(d, "little") if d and len(d) == 8 else None


@dataclass(frozen=True)
class PeFileImage:
    """The on-disk PE file itself, addressed by RVA.

    Needed for the protected-driver shape: when the VM body keeps its data on
    disk there is no runtime dump to read, and the file is a legitimate image.

    The mapping RVA -> file offset goes through the section table instead of
    assuming `offset == rva`.  On `sample_drv.sys` every section happens to satisfy
    `virtual_address == pointerto_raw_data`, so the assumption would look correct
    right up to the first sample where it is not -- which is precisely the
    "silently reading the wrong bytes" failure this framework exists to prevent.

    A read is refused (`None`) when it would land in a section's uninitialised
    tail (`.bss`, or a zero-raw VM body), so callers treat "not on disk" as
    unreadable instead of consuming neighbouring bytes.
    """

    blob: bytes
    sections: tuple[Section, ...]
    headers_size: int

    @classmethod
    def of(cls, sample: SampleIdentity) -> "PeFileImage":
        return cls(blob=Path(sample.path).read_bytes(),
                   sections=sample.sections,
                   headers_size=sample.headers_size)

    def _file_offset(self, rva: int, n: int) -> int | None:
        if rva < 0 or n < 0:
            return None
        if rva < self.headers_size:                       # PE headers: identity
            return rva if rva + n <= self.headers_size else None
        for s in self.sections:
            if not s.contains(rva):
                continue
            delta = rva - s.va
            if delta + n > s.rawsize:                     # not materialised on disk
                return None
            return s.rawptr + delta
        return None

    def read(self, rva: int, n: int) -> bytes | None:
        off = self._file_offset(rva, n)
        if off is None or off + n > len(self.blob):
            return None
        return self.blob[off:off + n]

    def size(self) -> int:
        return len(self.blob)

    def u32(self, rva: int) -> int | None:
        d = self.read(rva, 4)
        return int.from_bytes(d, "little") if d and len(d) == 4 else None

    def u64(self, rva: int) -> int | None:
        d = self.read(rva, 8)
        return int.from_bytes(d, "little") if d and len(d) == 8 else None


@dataclass(frozen=True)
class RegionSetImage:
    """Multi-region process dump backed by ``regions.json`` and ``private_<base>.bin``.

    Implements ``Convention.REGION_RELATIVE`` so process snapshots such as ``packnet``,
    ``rpack4`` and ``dump_vmp35_winver`` work through the standard ``ImagePort`` contract.
    Reads accept either an RVA (relative to ``image_base``) or an absolute VA across any
    captured module region.
    """

    image_base: int
    starts: tuple[int, ...]
    ends: tuple[int, ...]
    blobs: tuple[bytes, ...]
    metas: tuple[dict, ...]
    total_size: int
    convention: Convention = Convention.REGION_RELATIVE

    @classmethod
    def from_path(cls, path: Path, sample: SampleIdentity | None = None) -> "RegionSetImage":
        p = Path(path)
        reg_file = p if p.name == "regions.json" else (p / "regions.json" if p.is_dir() else p.parent / "regions.json")
        if not reg_file.is_file():
            raise FileNotFoundError(f"regions.json not found for {path}")
        pack_dir = reg_file.parent
        raw_regs = json.loads(reg_file.read_text(encoding="utf-8"))
        entries: list[tuple[int, int, bytes, dict]] = []
        exact_votes: Counter[int] = Counter()
        exe_votes: Counter[int] = Counter()
        target_name = sample.path.name.lower() if sample else ""
        for r in raw_regs:
            base = int(r["base"])
            sz = int(r["size"])
            f = pack_dir / f"private_{base:08x}.bin"
            if not f.is_file():
                f = pack_dir / f"private_{base:x}.bin"
            if not f.is_file():
                continue
            data = f.read_bytes()
            entries.append((base, base + min(sz, len(data)), data, r))
            mod_name = Path(r.get("module") or "").name.lower()
            alloc = int(r.get("alloc") or 0)
            if alloc and target_name and mod_name == target_name:
                exact_votes[alloc] += 1
            elif alloc and mod_name.endswith(".exe"):
                exe_votes[alloc] += 1
        entries.sort(key=lambda x: x[0])
        if exact_votes:
            img_base = exact_votes.most_common(1)[0][0]
        elif exe_votes:
            img_base = exe_votes.most_common(1)[0][0]
        elif sample is not None:
            img_base = sample.base
        elif entries:
            img_base = entries[0][0]
        else:
            img_base = 0
        starts = tuple(e[0] for e in entries)
        ends = tuple(e[1] for e in entries)
        blobs = tuple(e[2] for e in entries)
        metas = tuple(e[3] for e in entries)
        total = sum(len(b) for b in blobs)
        return cls(
            image_base=img_base,
            starts=starts,
            ends=ends,
            blobs=blobs,
            metas=metas,
            total_size=total,
        )

    def read_va(self, va: int, n: int) -> bytes | None:
        if n < 0 or not self.starts:
            return None
        if n == 0:
            return b""
        idx = bisect.bisect_right(self.starts, va) - 1
        if idx < 0 or va >= self.ends[idx]:
            return None
        off = va - self.starts[idx]
        avail = self.ends[idx] - va
        if avail >= n:
            return self.blobs[idx][off:off + n]
        # Stitch across contiguous adjacent protection regions belonging to the same section
        chunks = [self.blobs[idx][off:]]
        cur = self.ends[idx]
        rem = n - avail
        idx += 1
        while rem > 0 and idx < len(self.starts):
            if self.starts[idx] != cur:
                return None
            take = min(rem, self.ends[idx] - self.starts[idx])
            if take <= 0:
                return None
            chunks.append(self.blobs[idx][:take])
            cur += take
            rem -= take
            idx += 1
        return b"".join(chunks) if rem == 0 else None

    def read(self, rva: int, n: int) -> bytes | None:
        if rva < 0 or n < 0:
            return None
        # First try RVA relative to the main module's allocation base
        res = self.read_va(self.image_base + rva, n)
        if res is not None:
            return res
        # Fallback: caller passed an absolute VA directly
        return self.read_va(rva, n)

    def u32(self, va_or_rva: int) -> int | None:
        d = self.read(va_or_rva, 4)
        return int.from_bytes(d, "little") if d and len(d) == 4 else None

    def u64(self, va_or_rva: int) -> int | None:
        d = self.read(va_or_rva, 8)
        return int.from_bytes(d, "little") if d and len(d) == 8 else None

    def owner(self, va: int) -> str:
        if not self.starts:
            return "unmapped"
        idx = bisect.bisect_right(self.starts, va) - 1
        if idx < 0 or va >= self.ends[idx]:
            return "unmapped"
        r = self.metas[idx]
        mod = r.get("module")
        if not mod:
            return "(anon)"
        alloc = int(r.get("alloc") or 0)
        name = Path(mod).name
        return f"{name}+{va - alloc:#x}" if alloc else name

    def size(self) -> int:
        return self.total_size


def section_bytes(image: ImagePort, sec: Section, chunk: int = 0x100000) -> bytes:
    """Read as much of a section as the port can supply, front to back.

    Used instead of slicing `image.blob` so that a port which maps addresses
    (PeFileImage) is not bypassed.  Reading stops at the first unmaterialised
    chunk rather than skipping it: a hole in the middle of a VM body would make
    every offset after it meaningless.
    """
    out: list[bytes] = []
    eff_end = sec.va + min(sec.vsize, sec.rawsize) if isinstance(image, PeFileImage) else sec.end
    va, end = sec.va, eff_end
    while va < end:
        n = min(chunk, end - va)
        part = image.read(va, n)
        if part is None:
            break
        out.append(part)
        va += n
    return b"".join(out)


def infer_convention(path: Path) -> tuple[Convention, str]:
    """Decide how a dump is addressed.

    Evidence beats convention: an image whose first two bytes are 'MZ' is
    addressed from RVA 0 (the PE header lives at RVA 0), so offset == RVA.
    Anything else is treated as a per-region dump that needs `regions.json`.
    """
    p = Path(path)
    if p.is_dir() and (p / "regions.json").is_file():
        return Convention.REGION_RELATIVE, f"directory with regions.json at {p / 'regions.json'}"
    if p.name == "regions.json":
        return Convention.REGION_RELATIVE, f"regions.json at {p}"
    with open(p, "rb") as f:
        head = f.read(2)
    if head == b"MZ":
        return Convention.IMAGE_RELATIVE, "first bytes are MZ -> offset == rva"
    siblings = list(p.parent.glob("regions.json"))
    if siblings:
        return Convention.REGION_RELATIVE, f"regions.json present at {siblings[0]}"
    return Convention.IMAGE_RELATIVE, "no MZ and no regions.json: assuming rva-indexed (verify!)"


class LiefPe:
    """Adapter over lief for the facts the domain needs."""

    @staticmethod
    def load(path: Path) -> SampleIdentity:
        """Parse a PE, or fail with a one-line reason (never a traceback).

        Malformed inputs are a real boundary here: `VMProtect 1.1 ASIS/
        vmprotect_11.exe` makes lief raise instead of returning None, and an
        analysis framework that dies on the first bad file cannot be pointed at
        a directory.
        """
        if not Path(path).is_file():
            raise PeLoadError(f"not a file: {path}")
        try:
            pe = lief.PE.parse(str(path))
        except Exception as exc:  # lief raises on malformed/deliberately broken PEs
            raise PeLoadError(f"lief could not parse {Path(path).name}: {type(exc).__name__}: {exc}") from exc
        if pe is None:
            raise PeLoadError(f"not a parseable PE: {path}")

        def safe_name(raw) -> str:
            """Section names are raw bytes; keep them printable and bounded.

            lief returns str for well-formed PEs but bytes for some malformed
            ones (VMProtect 1.1's own binary is one such case), so both types
            have to be accepted -- iterating bytes yields ints, not characters.
            """
            if isinstance(raw, (bytes, bytearray)):
                return "".join(chr(b) if 32 <= b < 127 else f"\\x{b:02x}" for b in raw)[:16]
            return "".join(ch if 32 <= ord(ch) < 127 else f"\\x{ord(ch):02x}" for ch in raw)[:16]

        # Architecture is read, never assumed.  sample_drv.sys is an AMD64 kernel
        # driver; decoding it as x86-32 silently reinterprets every REX prefix.
        #
        # Matched by enum *name*, not by `lief.PE.MACHINE_TYPES`: LIEF 0.17 keeps
        # the enum type private (`lief._lief.PE.MACHINE_TYPES`), so attribute
        # access on the module raises AttributeError on this installation.
        machine = pe.header.machine
        machine_name = getattr(machine, "name", str(machine)).upper()
        if machine_name in ("AMD64", "X86_64"):
            arch = Arch.X64
        elif machine_name.startswith(("I386", "I486", "I586", "I686")):
            arch = Arch.X86
        else:
            raise PeLoadError(
                f"unsupported machine {machine!r} in {Path(path).name}: "
                "this framework disassembles x86/x64 only"
            )

        secs = tuple(
            Section(
                name=safe_name(s.name),
                va=s.virtual_address,
                vsize=s.virtual_size,
                rawptr=s.pointerto_raw_data,
                rawsize=s.sizeof_raw_data,
                characteristics=int(getattr(s, "characteristics", 0) or 0),
            )
            for s in pe.sections
        )
        h_sha = hashlib.sha256()
        with Path(path).open("rb") as _fh:
            while True:
                _chunk = _fh.read(1024 * 1024)
                if not _chunk:
                    break
                h_sha.update(_chunk)
        return SampleIdentity(
            path=Path(path),
            sha256=h_sha.hexdigest(),
            size=Path(path).stat().st_size,
            base=pe.optional_header.imagebase,
            sections=secs,
            arch=arch,
            headers_size=pe.optional_header.sizeof_headers,
        )


# ---------------------------------------------------------------------------
# Application: detection
# ---------------------------------------------------------------------------

_ZERO_RAW_MIN = 0x100000  # 1 MiB: below this a zero-raw section is unremarkable


def detect(sample: SampleIdentity) -> VmpFingerprint:
    """Score VMProtect presence from section-table facts alone.

    Weights are ordered by how hard each signal is to produce accidentally:
      .text rawsize == 0           0.55  (a normal linker cannot emit this)
      large non-standard raw body  0.35  (on-disk VM body, data present)
      zero-raw body > 1 MiB        0.25
      tiny .text in a big file     0.25
      anomalous section name       0.15
      > 40% of sections zero-raw   0.05

    The two middle signals exist because VMProtect can be built so that its VM
    sections keep their on-disk data instead of being zero-raw.  That is the normal
    shape for a protected *driver*: measured on `sample_drv.sys` (3.1 MB) --
    `.text` vsize only 0x980, two randomised sections holding 3.1 MB at entropy
    7.07/7.36, and 15 imports total.  Without those signals it scored 0.15 and was
    missed outright.  Measured false-positive rates across 330 test binaries:
    `large non-standard raw body` 0/272 clean files, `tiny .text` 6/272 (all of them
    data-only DLLs, which stay at 0.25 and remain below threshold).
    """
    signals: dict[str, str] = {}
    score = 0.0

    text = next((s for s in sample.sections if s.name == ".text"), None)
    if text is not None and text.is_zero_raw:
        score += 0.55
        signals[".text_rawsize_zero"] = f"vsize=0x{text.vsize:X}"

    # VM body that kept its data on disk -- the protected-driver shape
    raw_bodies = [
        s for s in sample.sections
        if s.name_is_anomalous and not s.is_zero_raw
        and s.vsize > 0x100000 and s.rawsize > 0 and s.raw_ratio > 0.9
    ]
    if raw_bodies:
        score += 0.35
        signals["large_raw_body"] = ", ".join(
            f"{s.name}@0x{s.va:X}/0x{s.vsize:X}" for s in raw_bodies
        )
    else:
        # Classic unpacked VMP 1.7–2.x binaries often keep materialised `.vmp0/.vmp1/.vmp2`
        # sections under 1 MiB (e.g. 256–512 KiB) with non-zero `.text`.
        vmp_named_raw = [
            s for s in sample.sections
            if re.match(r"^\.?vmp\d+$", s.name, re.IGNORECASE)
            and not s.is_zero_raw
            and s.rawsize >= 0x20000
        ]
        if vmp_named_raw:
            score += 0.40
            signals["vmp_named_raw_body"] = ", ".join(
                f"{s.name}@0x{s.va:X}/0x{s.vsize:X}" for s in vmp_named_raw
            )
            raw_bodies = vmp_named_raw

    bodies = [s for s in sample.sections if s.is_zero_raw and s.vsize > _ZERO_RAW_MIN]
    if bodies:
        score += 0.25
        signals["zero_raw_body"] = ", ".join(
            f"{s.name}@0x{s.va:X}/0x{s.vsize:X}" for s in bodies
        )

    # a 2 KB .text inside a multi-megabyte image is not something a linker emits
    if text is not None and text.vsize < 0x4000 and sample.size > 0x100000:
        score += 0.25
        signals["tiny_text"] = f"text_vsize=0x{text.vsize:X} file=0x{sample.size:X}"

    anom = [s for s in sample.sections if s.name_is_anomalous]
    if anom:
        score += 0.15
        signals["anomalous_names"] = ", ".join(s.name for s in anom)

    zero_ratio = sum(1 for s in sample.sections if s.is_zero_raw) / max(1, len(sample.sections))
    if zero_ratio > 0.4:
        score += 0.05
        signals["zero_raw_fraction"] = f"{zero_ratio:.2f}"

    # handler areas: anomalous sections that ARE materialised on disk
    handlers = [
        s for s in anom
        if not s.is_zero_raw and s.vsize > 0x100000 and s.raw_ratio > 0.9
    ]

    return VmpFingerprint(
        is_vmp=score >= 0.55,
        confidence=round(min(score, 1.0), 2),
        signals=signals,
        vm_bodies=tuple(s.name for s in (bodies or raw_bodies)),
        handler_areas=tuple(s.name for s in handlers),
    )


# ---------------------------------------------------------------------------
# Application: entry discovery
# ---------------------------------------------------------------------------

_JCC = {
    "jo", "jno", "jb", "jae", "je", "jne", "jbe", "ja",
    "js", "jns", "jp", "jnp", "jl", "jge", "jle", "jg",
    "jcxz", "jecxz",
}

# Pushable registers for both widths.  `push eax; ...; ret` and
# `push rax; ...; ret` are the same idiom; a 32-bit-only set silently loses
# every x64 sample.
_PUSHABLE = {
    "eax", "ebx", "ecx", "edx", "esi", "edi", "ebp",
    "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp",
    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
}

_MD_TLS = threading.local()


def _md_for(arch: Arch) -> capstone.Cs:
    """One thread-local decoder per architecture, selected from the sample's PE header.

    There is deliberately no module-level default: a global 32-bit decoder is how
    sample_drv.sys (AMD64) ended up described with `dec eax` phantoms, and a
    process-global Capstone instance is unsafe under concurrent MCP/UI threads.
    """
    cache: dict[Arch, capstone.Cs] | None = getattr(_MD_TLS, "cache", None)
    if cache is None:
        cache = {}
        _MD_TLS.cache = cache
    md = cache.get(arch)
    if md is None:
        mode = capstone.CS_MODE_64 if arch is Arch.X64 else capstone.CS_MODE_32
        md = capstone.Cs(capstone.CS_ARCH_X86, mode)
        cache[arch] = md
    return md


def _in_any(rva: int, sections: Iterable[Section]) -> bool:
    return any(s.contains(rva) for s in sections)


@dataclass(frozen=True)
class VmCallsite:
    callsite_rva: int
    pushed_key: int
    transfer: str  # "call" or "jmp"
    bridge_rva: int | None = None


@dataclass(frozen=True)
class VmInstanceEntry:
    enter_rva: int
    arch: Arch
    section: str
    callsites: tuple[VmCallsite, ...]
    preview_insns: tuple[str, ...] = ()

    @property
    def caller_count(self) -> int:
        return len(self.callsites)

    def to_dict(self) -> dict:
        return {
            "enter_rva": f"0x{self.enter_rva:X}",
            "arch": self.arch.value,
            "section": self.section,
            "caller_count": len(self.callsites),
            "sample_callsites": [
                {
                    "callsite_rva": f"0x{c.callsite_rva:X}",
                    "pushed_key": f"0x{c.pushed_key:08X}",
                    "transfer": c.transfer,
                    **({"bridge_rva": f"0x{c.bridge_rva:X}"} if c.bridge_rva is not None else {}),
                }
                for c in self.callsites[:10]
            ],
            "preview_insns": list(self.preview_insns[:8]),
        }


def discover_entries(
    image: ImagePort,
    sample: SampleIdentity,
    search_sections: tuple[str, ...] | None = None,
) -> list[Entry]:
    """Find `nop; jmp rel32` sites whose target lands inside the VM sections.

    The signature is deliberately kept narrow.  Its precision is *not* assumed:
    `trace_chains` measures how many candidates actually terminate in `ret`, and
    the caller is expected to compare that rate against fields of random bytes.
    """
    targets = search_sections or tuple(s.name for s in sample.sections if s.is_zero_raw)
    if not targets:
        targets = tuple(s.name for s in sample.sections)
    scope = [s for s in sample.sections if s.name in targets]

    mask = 0xFFFFFFFFFFFFFFFF if sample.arch is Arch.X64 else MASK32
    out: list[Entry] = []
    for sec in scope:
        # Read through the port, not `image.blob`: a port that maps RVA to file
        # offset would otherwise be silently bypassed here.
        raw = section_bytes(image, sec)
        limit = len(raw) - 6
        if limit <= 0:
            continue
        pos = 0
        while pos < limit:
            i = raw.find(b"\x90\xe9", pos)
            if i < 0 or i >= limit:
                break
            pos = i + 2
            rel = struct.unpack_from("<i", raw, i + 2)[0]
            off = sec.va + i
            tgt = (off + 6 + rel) & mask
            if _in_any(tgt, sample.sections):
                out.append(Entry(off, "nop;jmp rel32", tgt))
    return out


def discover_vm_enters(
    image: ImagePort,
    sample: SampleIdentity,
    min_callers: int = 2,
    profile: Any = None,
) -> list[VmInstanceEntry]:
    """Discover genuine ``VM_ENTER`` hubs (``push <imm32_key>; call/jmp <entry_command_>``, O1).

    Unlike ``discover_entries`` (which finds 6-byte ``nop; jmp rel32`` inline IAT thunks),
    this locates VMProtect's virtualized function prologues (``intel.cc:28688``), including:
      - Multi-VM 32-bit/64-bit instances (``vm_count > 1``),
      - ``IntelObfuscation`` ``roUseAsJmp`` pseudo-call prologues (e.g. S2 ``.fWP``),
      - VMP 3.8.x obfuscated stack-key trampolines (``mov [esp/rsp+N], key; lea esp/rsp, [esp/rsp+N]; call``), and
      - Embedded 64-bit sub-VMs reached through WOW64 ``0x33`` Heaven's Gate bridges.

    Rejects MSVC ``__SEH_prolog4`` (``fs:[0]``/``gs:[0]``), ``.text``-internal false hits
    when VM sections exist, and standard ``push ebp; mov ebp, esp`` functions.
    """
    eff_base = effective_image_base(image, sample)
    size_limit = sample.size_of_image
    mask = 0xFFFFFFFFFFFFFFFF if sample.arch is Arch.X64 else MASK32
    allow_obf_key = True if profile is None else bool(getattr(profile, "support_obfuscated_key_trampoline", True))
    allow_call_pop = True if profile is None else bool(getattr(profile, "support_call_pop_lea_jmp", True))
    filter_internal = False if profile is None else bool(getattr(profile, "filter_internal_vm_hubs", False))

    # Map (target_rva, arch) -> list[VmCallsite]
    grouped: dict[tuple[int, Arch], list[VmCallsite]] = defaultdict(list)

    for sec in sample.sections:
        raw = section_bytes(image, sec)
        if len(raw) < 10:
            continue
        n = len(raw)
        # 1. Standard `68 <imm32> E8/E9 <rel32>` (`push imm32; call/jmp rel32`)
        limit10 = n - 9
        pos68 = 0
        while pos68 < limit10:
            i = raw.find(b"\x68", pos68)
            if i < 0 or i >= limit10:
                break
            pos68 = i + 1
            if raw[i + 5] in (0xE8, 0xE9):
                imm_key = struct.unpack_from("<I", raw, i + 1)[0]
                rel = struct.unpack_from("<i", raw, i + 6)[0]
                cs_rva = sec.va + i
                tgt_rva = (cs_rva + 10 + rel) & mask
                if 0 < tgt_rva < size_limit and _in_any(tgt_rva, sample.sections):
                    kind = "call" if raw[i + 5] == 0xE8 else "jmp"
                    grouped[(tgt_rva, sample.arch)].append(
                        VmCallsite(callsite_rva=cs_rva, pushed_key=imm_key, transfer=kind)
                    )

        # 1b. VMP 3.8.x obfuscated key trampoline inside anomalous VM sections:
        #     `mov dword/qword ptr [esp/rsp + disp8], imm32; ...; lea esp/rsp, [esp/rsp + disp8]; call/jmp rel32`
        if allow_obf_key and sec.name_is_anomalous and n >= 24:
            lea_pat = b"\x48\x8d\x64\x24" if sample.arch is Arch.X64 else b"\x8d\x64\x24"
            lea_len = len(lea_pat) + 1  # includes disp8
            pos_l = 0
            while pos_l < n - lea_len - 5:
                li = raw.find(lea_pat, pos_l)
                if li < 0 or li >= n - lea_len - 5:
                    break
                pos_l = li + 1
                disp8 = raw[li + len(lea_pat)]
                op_after = raw[li + lea_len]
                if op_after not in (0xE8, 0xE9) or disp8 == 0 or disp8 > 0x40:
                    continue
                rel = struct.unpack_from("<i", raw, li + lea_len + 1)[0]
                call_rva = sec.va + li + lea_len
                tgt_rva = (call_rva + 5 + rel) & mask
                if not (0 < tgt_rva < size_limit and sample.in_vmp(tgt_rva)):
                    continue
                # Search up to 28 bytes before `lea` for `mov [esp/rsp + disp8], imm32` (`C7 44 24 <disp8> <imm32>`)
                win_lo = max(0, li - 28)
                mov_sig = bytes((0xC7, 0x44, 0x24, disp8))
                mi = raw.rfind(mov_sig, win_lo, li)
                if mi >= 0 and mi + 8 <= li:
                    imm_key = struct.unpack_from("<I", raw, mi + 4)[0]
                    cs_rva = sec.va + (mi - 1 if (sample.arch is Arch.X64 and mi > 0 and raw[mi - 1] == 0x48) else mi)
                    kind = "call" if op_after == 0xE8 else "jmp"
                    grouped[(tgt_rva, sample.arch)].append(
                        VmCallsite(callsite_rva=cs_rva, pushed_key=imm_key, transfer=kind)
                    )

        # 2. WOW64 Heaven's Gate `EA <va64> 33 00` -> 64-bit `68 <imm32> E8/E9 <rel32>`
        if sample.arch is Arch.X86 and n >= 7:
            pos = 0
            while pos <= n - 7:
                idx = raw.find(b"\x33\x00", pos)
                if idx < 0:
                    break
                pos = idx + 1
                if idx >= 5 and raw[idx - 5] == 0xEA:
                    gate_rva = sec.va + idx - 5
                    va64 = struct.unpack_from("<I", raw, idx - 4)[0]
                    if eff_base <= va64 < eff_base + size_limit:
                        rva64 = va64 - eff_base
                    elif sample.base <= va64 < sample.base + size_limit:
                        rva64 = va64 - sample.base
                    else:
                        continue
                    stub64 = image.read(rva64, 16)
                    if stub64 and len(stub64) >= 10 and stub64[0] == 0x68 and stub64[5] in (0xE8, 0xE9):
                        imm_key = struct.unpack_from("<I", stub64, 1)[0]
                        rel = struct.unpack_from("<i", stub64, 6)[0]
                        tgt64_rva = (rva64 + 10 + rel) & 0xFFFFFFFF
                        if 0 < tgt64_rva < size_limit and _in_any(tgt64_rva, sample.sections):
                            kind = "call" if stub64[5] == 0xE8 else "jmp"
                            grouped[(tgt64_rva, Arch.X64)].append(
                                VmCallsite(
                                    callsite_rva=rva64,
                                    pushed_key=imm_key,
                                    transfer=kind,
                                    bridge_rva=gate_rva,
                                )
                            )

    # If a target RVA is confirmed reachable via 64-bit Heaven's Gate (`Arch.X64`),
    # drop any spurious `Arch.X86` match caused by 64-bit `68 <imm32> E8 <rel32>` stubs.
    x64_targets = {rva for (rva, a) in grouped if a is Arch.X64}
    for rva in x64_targets:
        grouped.pop((rva, Arch.X86), None)

    results: list[VmInstanceEntry] = []
    has_vmp_secs = bool(sample.vmp_sections)
    for (tgt_rva, t_arch), callsites in grouped.items():
        in_vmp_sec = sample.in_vmp(tgt_rva)
        tgt_sec = sample.section_of(tgt_rva)
        # When genuine VM sections exist, reject accidental `.text`-internal `68 .. E8` false hubs
        if has_vmp_secs and not in_vmp_sec and tgt_sec is not None and tgt_sec.name.lower() in (".text", "code"):
            continue
        # On classic VMP 2.x (`filter_internal_vm_hubs`), require >= min_callers for internal `.vmp*` hubs
        if filter_internal and len(callsites) < max(min_callers, 2):
            continue
        if len(callsites) < min_callers and not (in_vmp_sec and len(callsites) >= 1):
            continue

        # Follow up to 6 blocks (including M4 pseudo-calls & VMP 3.8.7 `call -> pop; lea; jmp`)
        cur = tgt_rva
        seen: set[int] = set()
        insns_collected: list[Insn] = []
        for _ in range(6):
            if cur in seen:
                break
            seen.add(cur)
            blk = read_block(image, cur, max_insns=32, arch=t_arch)
            if not blk.insns:
                break
            insns_collected.extend(blk.insns)
            if blk.end_reason == "budget":
                cur = blk.insns[-1].va + blk.insns[-1].size
                continue
            last = blk.insns[-1]
            if last.mn == "jmp" and (last.ops or "").strip().startswith("0x"):
                cur = int(last.ops.strip(), 16) & (0xFFFFFFFFFFFFFFFF if t_arch is Arch.X64 else MASK32)
                continue
            ro_tgt = _fold_ro_use_as_jmp(blk, t_arch)
            if ro_tgt is not None and 0 < ro_tgt < size_limit:
                cur = ro_tgt
                continue
            # Out-of-line pseudo-call at start OR end of block (VMP 3.8.7 `call <pop-lea-jmp>`!)
            cand_calls = [blk.insns[0]]
            if len(blk.insns) > 1 and last.mn == "call":
                cand_calls.append(last)
            folded_call = False
            for c_ins in cand_calls:
                if c_ins.mn == "call" and (c_ins.ops or "").strip().startswith("0x"):
                    callee = int(c_ins.ops.strip(), 16)
                    ro2 = _fold_ro_use_as_jmp(
                        image, c_ins, callee, arch=t_arch, allow_call_pop_lea_jmp=allow_call_pop
                    )
                    if ro2 is not None and 0 < ro2 < size_limit:
                        cur = ro2
                        folded_call = True
                        break
            if folded_call:
                continue
            break

        if not insns_collected:
            continue

        # Reject MSVC __SEH_prolog4 (`fs:[0]` / `gs:[0]`)
        if any("fs:[" in (i.ops or "").lower() or "gs:[" in (i.ops or "").lower() for i in insns_collected[:8]):
            continue

        # Reject standard C/C++ function prologues (`push ebp; mov ebp, esp` or `mov edi, edi; push ebp`)
        first_pairs = [(i.mn.lower(), (i.ops or "").lower().replace(" ", "")) for i in insns_collected[:4]]
        if len(first_pairs) >= 2 and first_pairs[0] in (("push", "ebp"), ("push", "rbp")) and first_pairs[1] in (("mov", "ebp,esp"), ("mov", "rbp,rsp")):
            continue
        if len(first_pairs) >= 3 and first_pairs[0] == ("mov", "edi,edi") and first_pairs[1] == ("push", "ebp") and first_pairs[2] == ("mov", "ebp,esp"):
            continue

        pushed_regs = {
            _root_fam(i.ops)
            for i in insns_collected
            if i.mn == "push" and _is_reg_token(i.ops or "")
        }
        # Also count VMP 3.8.7 obfuscated register pushes (`push imm; mov [rsp/esp], reg`)
        for i_idx in range(len(insns_collected) - 1):
            a_i, b_i = insns_collected[i_idx], insns_collected[i_idx + 1]
            if a_i.mn == "push" and b_i.mn == "mov" and ("[rsp]," in (b_i.ops or "").lower() or "[esp]," in (b_i.ops or "").lower()):
                rhs_t = (b_i.ops or "").split(",")[-1].strip()
                if _is_reg_token(rhs_t):
                    pushed_regs.add(_root_fam(rhs_t))
        has_pushf = any(i.mn in ("pushf", "pushfd", "pushfq") for i in insns_collected)

        # Require multi-register push context or pushf+push characteristic of VMProtect `entry_command_`
        if len(pushed_regs) >= 3 or (has_pushf and len(pushed_regs) >= 1):
            sec_obj = sample.section_of(tgt_rva)
            sec_name = sec_obj.name if sec_obj else "unknown"
            preview = tuple(f"0x{i.va:X}: {i.mn} {i.ops}".strip() for i in insns_collected[:8])
            # Deduplicate callsites while preserving order
            dedup_cs: list[VmCallsite] = []
            seen_cs: set[int] = set()
            for cs in sorted(callsites, key=lambda x: x.callsite_rva):
                if cs.callsite_rva not in seen_cs:
                    seen_cs.add(cs.callsite_rva)
                    dedup_cs.append(cs)
            results.append(
                VmInstanceEntry(
                    enter_rva=tgt_rva,
                    arch=t_arch,
                    section=sec_name,
                    callsites=tuple(dedup_cs),
                    preview_insns=preview,
                )
            )

    results.sort(key=lambda r: (-r.caller_count, r.enter_rva))
    return results


def resolve_entry_trampoline(
    image: ImagePort,
    sample: SampleIdentity,
    start_rva: int,
    max_hops: int | None = None,
    profile: Any = None,
) -> tuple[int, int, int, str] | None:
    """Follow ``.text -> jmp/call .vmp* -> push <imm32>; call/jmp <vm_enter>`` trampolines
    (including VMP 3.8.x ``mov [esp/rsp+N], key; ...; lea esp/rsp, [esp/rsp+N]; call <vm_enter>``).

    Returns ``(tramp_callsite_rva, enter_rva, pushed_key, transfer)`` or ``None``.
    """
    eff_hops = max_hops if max_hops is not None else (
        int(getattr(profile, "follow_trampoline_hops", 8)) if profile is not None else 8
    )
    allow_obf_key = True if profile is None else bool(getattr(profile, "support_obfuscated_key_trampoline", True))

    md = _md_for(sample.arch)
    mask = 0xFFFFFFFFFFFFFFFF if sample.arch is Arch.X64 else MASK32
    cur = start_rva
    seen: set[int] = set()
    _TRAMP_PREFIX_MNS = frozenset({"push", "mov", "movabs", "pushf", "pushfd", "pushfq", "add", "sub", "xor", "shl", "shr", "lea", "nop", "not", "neg", "inc", "dec"})
    _MOV_STACK_IMM_RE = re.compile(
        r"^(?:dword|qword)\s+ptr\s+\[[er]sp\s*\+\s*(0x[0-9a-f]+|\d+)\]\s*,\s*(-?0x[0-9a-f]+|-?\d+)$",
        re.I,
    )
    _LEA_SP_RE = re.compile(
        r"^[er]sp\s*,\s*\[[er]sp\s*\+\s*(0x[0-9a-f]+|\d+)\]$",
        re.I,
    )
    has_anomalous_sec = any(s.name_is_anomalous for s in sample.sections)

    def _is_valid_vm_enter_target(tgt_rva: int) -> bool:
        if not (0 < tgt_rva < sample.size_of_image) or not _in_any(tgt_rva, sample.sections):
            return False
        t_sec = sample.section_of(tgt_rva)
        if has_anomalous_sec and t_sec is not None and not t_sec.name_is_anomalous:
            # Reject `.text`-internal targets (e.g. MSVC `__SEH_prolog4`) when VM sections exist
            return False
        t_raw = image.read(tgt_rva, 48)
        if not t_raw:
            return False
        for t_ins in list(md.disasm(t_raw, tgt_rva))[:8]:
            op_l = (t_ins.op_str or "").lower()
            if "fs:[" in op_l or "gs:[" in op_l:
                return False
        return True

    for _ in range(eff_hops):
        if cur in seen or cur <= 0 or cur >= sample.size_of_image:
            return None
        seen.add(cur)
        raw = image.read(cur, 64)
        if not raw or len(raw) < 5:
            return None
        insns = list(md.disasm(raw, cur))
        if not insns:
            return None
        # 1. Classic VMP 3.x: `push <imm32>; call/jmp <target>` inside first few instructions
        for idx in range(min(len(insns) - 1, 6)):
            i0, i1 = insns[idx], insns[idx + 1]
            if i0.mnemonic.lower() == "push" and i1.mnemonic.lower() in ("call", "jmp"):
                if i0.bytes and i0.bytes[0] == 0x68 and i1.bytes and i1.bytes[0] in (0xE8, 0xE9):
                    try:
                        key_v = int(i0.op_str.strip(), 0) & 0xFFFFFFFF
                        tgt_v = int(i1.op_str.strip(), 0) & mask
                    except ValueError:
                        continue
                    if _is_valid_vm_enter_target(tgt_v):
                        return (i0.address, tgt_v, key_v, "call" if i1.bytes[0] == 0xE8 else "jmp")

        # 2. VMP 3.8.x obfuscated stack-key trampoline:
        #    `mov [esp/rsp + N], <key32>; ...; lea esp/rsp, [esp/rsp + N]; call/jmp <VM_ENTER>`
        if allow_obf_key:
            key_by_disp: dict[int, tuple[int, int]] = {}
            for idx, ins in enumerate(insns[:12]):
                mn = ins.mnemonic.lower()
                if mn == "mov":
                    m_k = _MOV_STACK_IMM_RE.match(ins.op_str.strip())
                    if m_k:
                        d_off = int(m_k.group(1), 0)
                        k_val = int(m_k.group(2), 0) & 0xFFFFFFFF
                        key_by_disp[d_off] = (ins.address, k_val)
                elif mn == "lea" and idx + 1 < len(insns):
                    m_sp = _LEA_SP_RE.match(ins.op_str.strip())
                    nxt_i = insns[idx + 1]
                    if m_sp and nxt_i.mnemonic.lower() in ("call", "jmp") and "[" not in nxt_i.op_str:
                        d_off = int(m_sp.group(1), 0)
                        if d_off in key_by_disp:
                            try:
                                tgt_v = int(nxt_i.op_str.strip(), 0) & mask
                            except ValueError:
                                continue
                            if _is_valid_vm_enter_target(tgt_v):
                                cs_r, kv = key_by_disp[d_off]
                                return (cs_r, tgt_v, kv, nxt_i.mnemonic.lower())

        # 3. Follow unconditional `jmp rel32/rel8` at hop head, OR VMP 3.8.x short prefix + `call <vmp_sec>`
        first = insns[0]
        if first.mnemonic.lower() == "jmp" and "[" not in first.op_str:
            try:
                nxt = int(first.op_str.strip(), 0) & mask
            except ValueError:
                return None
            if 0 < nxt < sample.size_of_image and _in_any(nxt, sample.sections):
                cur = nxt
                continue
        if allow_obf_key:
            next_call: int | None = None
            for ins in insns[:8]:
                mn = ins.mnemonic.lower()
                if mn == "call" and "[" not in ins.op_str:
                    try:
                        cand_c = int(ins.op_str.strip(), 0) & mask
                    except ValueError:
                        break
                    if 0 < cand_c < sample.size_of_image and sample.in_vmp(cand_c):
                        next_call = cand_c
                    break
                if mn not in _TRAMP_PREFIX_MNS:
                    break
            if next_call is not None:
                cur = next_call
                continue
        break
    return None


def trace_chains(
    image: ImagePort,
    sample: SampleIdentity,
    entries: list[Entry],
    max_hops: int = 24,
    max_block_insns: int = 96,
) -> list[Chain]:
    """Follow the single unconditional successor of each entry."""
    md = _md_for(sample.arch)
    mask = 0xFFFFFFFFFFFFFFFF if sample.arch is Arch.X64 else MASK32
    chains: list[Chain] = []
    for e in entries:
        ch = Chain(entry=e.rva)
        cur = e.rva
        seen: set[int] = set()
        for _ in range(max_hops):
            if cur in seen:
                ch.end_reason = "cycle"
                break
            seen.add(cur)
            ch.path.append(cur)

            nxt = None
            end = ""
            p = cur
            for _ in range(max_block_insns):
                code = image.read(p, 16)
                if code is None:
                    end = f"unreadable@0x{p:X}"
                    break
                ins = next(iter(md.disasm(code, p, count=1)), None)
                if ins is None:
                    end = f"undecodable@0x{p:X}"
                    break
                m = ins.mnemonic
                if m == "jmp":
                    end = "jmp"
                    nxt = int(ins.op_str, 16) & mask if ins.op_str.startswith("0x") else None
                    if nxt is None:
                        end = f"indirect-jmp:{ins.op_str}"
                    break
                if m in _JCC:
                    end = f"jcc@{ins.address:X}"
                    break
                if m in ("ret", "retn", "retf"):
                    end = "ret"
                    break
                if m == "push" and ins.op_str in _PUSHABLE:
                    nxt2 = next(iter(md.disasm(image.read(p + ins.size, 16) or b"", p + ins.size, count=1)), None)
                    if nxt2 is not None and nxt2.mnemonic in ("ret", "retn"):
                        end = f"push {ins.op_str};ret"
                        break
                p += ins.size
            else:
                end = "block-budget"

            if nxt is None:
                ch.end_reason = end or "no-terminator"
                break
            cur = nxt
        else:
            ch.end_reason = "hop-budget"
        chains.append(ch)
    return chains


# ---------------------------------------------------------------------------
# Application: clustering + classification
# ---------------------------------------------------------------------------


def read_block(image: ImagePort, entry: int, max_insns: int = 40,
               arch: Arch = Arch.X86) -> Block:
    md = _md_for(arch)
    blk = Block(entry=entry)
    va = entry
    for _ in range(max_insns):
        code = image.read(va, 16)
        if code is None:
            blk.end_reason = f"unreadable@0x{va:X}"
            return blk
        ins = next(iter(md.disasm(code, va, count=1)), None)
        if ins is None:
            blk.end_reason = f"undecodable@0x{va:X}"
            return blk
        blk.insns.append(Insn(ins.address, ins.size, ins.mnemonic, ins.op_str))
        m = ins.mnemonic
        if m in ("jmp", "ret", "retn", "retf") or m in _JCC:
            blk.end_reason = "ret" if m == "retn" else m
            return blk
        if m == "push" and ins.op_str in _PUSHABLE:
            nxt = next(iter(md.disasm(image.read(va + ins.size, 16) or b"", va + ins.size, count=1)), None)
            if nxt is not None and nxt.mnemonic in ("ret", "retn"):
                blk.insns.append(Insn(nxt.address, nxt.size, nxt.mnemonic, nxt.op_str))
                blk.end_reason = f"push {ins.op_str};ret"
                return blk
        va += ins.size
    blk.end_reason = "budget"
    return blk


_REG_FETCH = re.compile(
    r"movz?x?\s+\w+,\s*(?:byte|word|dword) ptr \[(\w+)"
    r"(?:\s*[+-]\s*(?:0x[0-9a-f]+|\d+))?\]"
)
_REG_INC = re.compile(r"lea\s+(\w+),\s*\[\1 \+ 1\]")
# Broader "this register moves forward" test.  `lea X,[X+1]` alone is not a VIP
# signature: on sample_drv.sys the vip_inc-trait blocks advance eax / esi / ebp / ebx /
# edi indiscriminately, so the register only becomes interesting when combined with a
# fetch through the same register (see infer_vm_registers).
_REG_ADVANCE = re.compile(
    r"(?:lea\s+(\w+),\s*\[\1\s*[+-]\s*(?:0x[0-9a-f]+|\d+)\]"
    r"|add\s+(\w+),\s*(?:0x[0-9a-f]+|\d+)"
    r"|inc\s+(\w+))"
)

# Virtual-stack access.  Deliberately narrow:
#   * only the registers observed carrying the virtual stack pointer in
#     verified handlers (ebp in 0x0F95704/0x105F467/0x0F6CE73, edi in 0x0F2EC72);
#     their 64-bit names are included because an AMD64 handler prints `rbp`
#   * displacement bounded to < 0x1000.  A permissive `[\w+disp]` pattern made
#     `[ebp + 1183647]` count as a stack access, which inflated the `vstack`
#     trait with mutated-padding memory references and made 1,151 blocks report
#     as "vstack" while touching no stack slot at all.
_VSTACK_ANY = re.compile(
    r"\[(ebp|edi|rbp|rdi)\s*(?:[+-]\s*(?:0x[0-9a-f]{1,3}|\d{1,3}))?\]"
)

# `xchg [stack], reg` -- the VM's dispatch primitive.  These are the x86-32
# three-byte forms (`87 /r`, modrm low bits 100 = [esp]); 7 register variants.
# It is the reliable structural marker, but the encoding is width-specific:
# see `find_dispatch_sites`, which selects the right one from the PE header.
#
# Two hard lessons are baked into these constants:
#   1. byte patterns MUST go through re.escape().  b"\x87\x04\x24" contains
#      0x24 == '$', so a raw pattern silently means "87 04 then end-of-line" and
#      matches nothing.  That bug produced a false "0 dispatch primitives"
#      before it was caught, and it invalidates any earlier scan that embedded
#      raw bytes containing 0x24/0x2E/0x5B/0x5C/0x2A/0x5E.
#   2. single-byte opcodes carry no signal in mutated code: `pushfd` (0x9C)
#      occurs 27,291 times in a 7 MiB VM body, i.e. exactly the random
#      expectation 7 MiB/256 = 27,600.  Only multi-byte combinations are used
#      as evidence anywhere in this framework.
DISPATCH_PATTERNS: dict[str, bytes] = {
    reg: bytes.fromhex(code)
    for reg, code in {
        "eax": "870424", "ecx": "870c24", "edx": "871424", "ebx": "871c24",
        "ebp": "872c24", "esi": "873424", "edi": "873c24",
    }.items()
}

_X64_REG_NAME = {
    "eax": "rax", "ecx": "rcx", "edx": "rdx", "ebx": "rbx",
    "ebp": "rbp", "esi": "rsi", "edi": "rdi",
}


def find_dispatch_sites(
    image: ImagePort,
    sample: SampleIdentity,
    vm_bodies: tuple[str, ...],
) -> dict[str, list[int]]:
    """Locate dispatch primitives in *this sample's* encoding, at their real start.

    On AMD64 the same instruction carries a REX.W prefix:
    `48 87 34 24` = `xchg qword ptr [rsp], rsi`.  Scanning for the 3-byte x86
    form alone therefore matches the *tail* of every x64 instruction -- one byte
    past the start -- and would double-count a genuine 32-bit
    `dec eax; xchg [esp], esi`.  Measured on sample_drv.sys: 243 hits, all 243
    preceded by 0x48, i.e. all x64 forms, all reported one byte late.

    Returns {register: [rva, ...]} with the instruction start, so callers can
    compare addresses against decoded block spans.
    """
    secs = [s for s in sample.sections if s.name in vm_bodies] or list(sample.sections)
    x64 = sample.arch is Arch.X64
    # Report the register width the sample actually uses.  The modrm encoding is
    # the same, but calling the x64 dispatch target `eax` in a report whose
    # architecture line says x64 is exactly the kind of quiet inconsistency that
    # makes a reader distrust the rest of the table.
    out: dict[str, list[int]] = {
        (_X64_REG_NAME[reg] if x64 else reg): [] for reg in DISPATCH_PATTERNS
    }
    for sec in secs:
        blob = section_bytes(image, sec)
        if not blob:
            continue
        for reg, pat in DISPATCH_PATTERNS.items():
            key = _X64_REG_NAME[reg] if x64 else reg
            start = 0
            while True:
                i = blob.find(pat, start)
                if i < 0:
                    break
                start = i + 1
                if x64:
                    # x64: REX.W (0x48) or REX.WR (0x4C, for r8..r15) prefix is mandatory
                    if i == 0 or blob[i - 1] not in (0x48, 0x4C):
                        continue
                    out[key].append(sec.va + i - 1)
                else:
                    # x86: never subtract 1 for a preceding 0x48 (`dec eax`) byte!
                    out[key].append(sec.va + i)
    return out


def find_vt_advanced_dispatch_sites(
    image: ImagePort,
    sample: SampleIdentity,
    vm_bodies: tuple[str, ...],
) -> set[int]:
    """Locate ``vtAdvanced`` handler dispatch primitives (``push reg; ret`` and ``jmp reg``)
    across ``vm_bodies`` so handler-layer coverage is measured alongside relocation-stub
    ``xchg [esp], reg`` coverage."""
    secs = [s for s in sample.sections if s.name in vm_bodies] or list(sample.sections)
    x64 = sample.arch is Arch.X64
    sites: set[int] = set()
    for sec in secs:
        blob = section_bytes(image, sec)
        n = len(blob)
        if n < 3:
            continue
        # 1. `push reg; ret` (`50..57 C3`, excluding `push esp/rsp` 0x54)
        pos = 1
        while pos < n - 1:
            j = blob.find(b"\xc3", pos)
            if j < 0 or j >= n - 1:
                break
            pos = j + 1
            b0 = blob[j - 1]
            if 0x50 <= b0 <= 0x57 and b0 != 0x54:
                start_idx = j - 2 if (x64 and j >= 2 and blob[j - 2] == 0x41) else (j - 1)
                sites.add(sec.va + start_idx)
        # 2. `jmp reg` (`FF E0..E7`, excluding `jmp esp/rsp` FF E4)
        pos_ff = 0
        while pos_ff < n - 2:
            i = blob.find(b"\xff", pos_ff)
            if i < 0 or i >= n - 2:
                break
            pos_ff = i + 1
            b1 = blob[i + 1]
            if 0xE0 <= b1 <= 0xE7 and b1 != 0xE4:
                start_idx = i - 1 if (x64 and i > 0 and blob[i - 1] == 0x41) else i
                sites.add(sec.va + start_idx)
    return sites


def measure_coverage(
    image: ImagePort,
    sample: SampleIdentity,
    blocks_hit: set[int],
    vm_bodies: tuple[str, ...],
) -> dict:
    """How much of the VM body does the chain walk actually reach?"""
    sites = find_dispatch_sites(image, sample, vm_bodies)
    total = sum(len(v) for v in sites.values())
    per_reg = {reg: len(v) for reg, v in sites.items() if v}
    vt_sites = find_vt_advanced_dispatch_sites(image, sample, vm_bodies)
    vt_total = len(vt_sites)

    starts: set[int] = set()
    for va in sorted(blocks_hit):
        blk = read_block(image, va, max_insns=96, arch=sample.arch)
        starts.update(i.va for i in blk.insns)

    reached = sum(1 for addrs in sites.values() for a in addrs if a in starts)
    vt_reached = sum(1 for a in vt_sites if a in starts)
    comb_total = total + vt_total
    comb_reached = reached + vt_reached

    all_sites = {a for addrs in sites.values() for a in addrs}
    heads = sum(1 for va in blocks_hit if va in all_sites)

    return {
        "encoding": ("x64 rex.w xchg [rsp],reg" if sample.arch is Arch.X64
                     else "x86 xchg [esp],reg"),
        "dispatch_primitives_in_body": total,
        "dispatch_blocks_reached_by_walk": reached,
        "coverage_ratio": round(reached / total, 4) if total else None,
        "vt_advanced_dispatch_in_body": vt_total,
        "vt_advanced_dispatch_reached": vt_reached,
        "vt_advanced_coverage_ratio": round(vt_reached / vt_total, 4) if vt_total else None,
        "combined_dispatch_in_body": comb_total,
        "combined_dispatch_reached": comb_reached,
        "combined_coverage_ratio": round(comb_reached / comb_total, 4) if comb_total else None,
        "dispatch_sites_at_block_heads": heads,
        "blocks_visited": len(blocks_hit),
        "instructions_visited": len(starts),
        "per_register": per_reg,
    }


def learn_vjcc_idiom(
    image: ImagePort,
    sample: SampleIdentity,
    chains: list[Chain],
) -> dict:
    """Derive this sample's virtual-conditional-jump idiom from ground truth.

    A chain that ends at `jcc@<addr>` ends there because the successor depends on a
    virtual condition: that is a virtualised conditional jump, and it is the only
    vJCC evidence that does not depend on guessing.

    But the *encoding* around it is build-specific, measured across three samples:

        sample_drv.sys  `ja`  + `dec eax; mov reg,esp`     20 candidates, 8/8 recall
        S3 target.exe    `ja`  + `mov reg,esp`              11 candidates, 5/5 recall
        S2 target.exe    `jb`/`jp` + unrelated bytes         2 candidates, 0/9 recall

    So a single hardcoded byte signature does not transfer: S2 matches 0 of its 9
    known sites under either form.  What does transfer is the *procedure* -- read the
    idiom off the ground-truth sites, then extend.

    This learns the (condition byte, first byte after the branch) pairs observed at
    the known sites and returns them with counts, for use by `map_vjcc`.

    A dominant pair is required.  Measured: sample_drv.sys gives `(87,48)` for 6 of 8
    sites and S3 gives `(87,8b)` for 6 of 7, so the idiom is real there.  S2 gives
    eight sites with eight *different* pairs -- no dominant pair at all -- and using
    that as a signature matches 2136 positions, which is noise, not vJCC sites.  In
    that case this returns `trustworthy: False` and `map_vjcc` refuses to extend.
    """
    pairs: Counter[tuple[int, int]] = Counter()
    for c in chains:
        if not c.end_reason.startswith("jcc@"):
            continue
        addr = int(c.end_reason.split("@")[1], 16)
        code = image.read(addr, 10)
        if code is None or len(code) < 8 or code[0] != 0x0F or not (0x80 <= code[1] <= 0x8F):
            continue
        pairs[(code[1], code[6])] += 1
    total = sum(pairs.values())
    top = pairs.most_common(1)[0][1] if pairs else 0
    share = (top / total) if total else 0.0
    return {
        "pairs": [(cond, nxt, n) for (cond, nxt), n in pairs.most_common()],
        "ground_truth_sites": total,
        "dominant_share": round(share, 2),
        "trustworthy": total >= 3 and share >= 0.5,
    }


def map_vjcc(
    image: ImagePort,
    sample: SampleIdentity,
    idiom: dict,
    vm_bodies: tuple[str, ...],
) -> dict:
    """Extend vJCC coverage using an idiom learned by `learn_vjcc_idiom`.

    Reports both the confirmed sites (from chain termination) and the extra ones the
    idiom adds, and says plainly that the extras are inferred, not proven.
    """
    conds = {cond for cond, _nxt, _n in idiom.get("pairs", [])}
    nxts = {nxt for _cond, nxt, _n in idiom.get("pairs", [])}
    if not conds:
        return {"confirmed": 0, "inferred": 0, "total": 0, "note": "no ground truth"}
    if not idiom.get("trustworthy"):
        return {
            "confirmed": int(idiom.get("ground_truth_sites", 0)),
            "inferred": 0,
            "total": int(idiom.get("ground_truth_sites", 0)),
            "dominant_share": idiom.get("dominant_share"),
            "note": ("ground-truth sites disagree on the idiom "
                     f"(dominant share {idiom.get('dominant_share')}); refusing to "
                     "extrapolate -- only the confirmed sites are reported"),
        }

    bodies = [s for s in sample.sections if s.name in vm_bodies]
    found: set[int] = set()
    for sec in bodies:
        raw = section_bytes(image, sec)
        if not raw:
            continue
        limit_vjcc = len(raw) - 10
        pos = 0
        while pos < limit_vjcc:
            i = raw.find(b"\x0f", pos)
            if i < 0 or i >= limit_vjcc:
                break
            pos = i + 1
            if raw[i + 1] not in conds or raw[i + 6] not in nxts:
                continue
            rel = struct.unpack_from("<i", raw, i + 2)[0]
            tgt = (sec.va + i + 6 + rel) & MASK32
            if sec.contains(tgt):
                found.add(sec.va + i)
    return {
        "confirmed": int(idiom.get("ground_truth_sites", 0)),
        "inferred": len(found),
        "total": max(len(found), int(idiom.get("ground_truth_sites", 0))),
        "conditions": sorted(hex(c) for c in conds),
        "note": "inferred sites match the local idiom, not a proven virtual branch",
    }


def infer_vm_registers(clusters: list[HandlerCluster]) -> VmRegisters:
    """Infer VIP and VSP from usage patterns across handler blocks.

    VIP: a block that both reads through a register (`movzx r,[X]`, with or without a
    displacement) and advances that same register (`lea X,[X+disp]` / `add X,imm` /
    `inc X`).  This pairing is what makes it a bytecode pointer rather than a general
    base pointer, so the two patterns must occur in the *same* block.

    The result is a *candidate list with evidence counts*, not a verdict.  Measured on
    `sample_drv.sys` (250 clusters) the pairing also fires for eax / ebp / edx, because
    scratch registers get advanced in plenty of blocks; on S3 both edi and esi score.
    The true VIP on this family (esi) was confirmed by the address-decryption chain at
    runtime, not here -- so callers must treat these as hypotheses to be checked, which
    is why every entry carries its count.

    VSP: registers addressed as `[X]` / `[X±disp]` for loads and stores, excluding
    any register already established as VIP.  Reported with evidence counts so a
    mis-inference is visible instead of silent.

    INDIRECT: registers used as the target of `jmp reg` / `push reg; ret`, counted
    with cluster multiplicity over every trait.  This is a separate, weaker kind of
    evidence -- it says "control leaves a handler through this register", not "this
    register points at bytecode" -- but it is the only static signal that survives
    when the fetch/advance pairing finds nothing (measured on sample_drv.sys: no VIP
    candidate, `rsi` dominant in indirect transfers, and `rsi` is the runtime
    confirmed VIP).  Never promote it to a verdict; it is a hypothesis with a count.
    """
    vip_scores: Counter[str] = Counter()
    stack_scores: Counter[str] = Counter()
    indirect_scores: Counter[str] = Counter()

    for c in clusters:
        # Indirect transfers are counted over *all* clusters, infrastructure
        # included: `jmp reg` is how the VM leaves a handler, so the register it
        # uses is the strongest static hint about the VIP even when no block
        # pairs a fetch with an advance (measured: sample_drv.sys yields no vip
        # candidate but eight `jmp rsi` blocks).
        rep = c.representative
        weight = c.copies
        if rep.insns:
            last = rep.insns[-1]
            if last.mn in ("jmp", "call") and last.ops in _PUSHABLE:
                indirect_scores[last.ops] += weight
        er = rep.end_reason
        if er.startswith("push ") and er.endswith(";ret"):
            reg = er[len("push "):-len(";ret")].strip()
            if reg in _PUSHABLE:
                indirect_scores[reg] += weight

        if c.trait in INFRA_TRAITS:
            continue
        text_insns = [f"{i.mn} {i.ops}" for i in c.representative.insns]
        blob = " | ".join(text_insns)

        fetched = {m.group(1) for m in (_REG_FETCH.search(t) for t in text_insns) if m}
        fetched.discard("esp")          # esp is the real stack, never the bytecode ptr
        fetched.discard("rsp")
        advanced = set()
        for t in text_insns:
            m = _REG_ADVANCE.search(t)
            if m:
                advanced.add(m.group(1) or m.group(2) or m.group(3))
        advanced.discard("esp")
        advanced.discard("rsp")
        vip_here = fetched & advanced
        for reg in vip_here:
            vip_scores[reg] += 1

        for t in text_insns:
            for m in _VSTACK_ANY.finditer(t):
                reg = m.group(1)
                if reg in vip_here or reg in ("esp", "rsp"):
                    continue
                stack_scores[reg] += 1

    vip = tuple((r, n) for r, n in vip_scores.most_common(3) if n > 0)
    vsp = tuple((r, n) for r, n in stack_scores.most_common(3) if n > 0)
    indirect = tuple((r, n) for r, n in indirect_scores.most_common(3) if n > 0)
    return VmRegisters(vip=vip, vsp=vsp, indirect=indirect)


_REG_FAMILY = {
    "al": "eax", "ah": "eax", "ax": "eax", "eax": "eax",
    "bl": "ebx", "bh": "ebx", "bx": "ebx", "ebx": "ebx",
    "cl": "ecx", "ch": "ecx", "cx": "ecx", "ecx": "ecx",
    "dl": "edx", "dh": "edx", "dx": "edx", "edx": "edx",
    "si": "esi", "sil": "esi", "esi": "esi",
    "di": "edi", "dil": "edi", "edi": "edi",
    "bp": "ebp", "bpl": "ebp", "ebp": "ebp",
    "sp": "esp", "spl": "esp", "esp": "esp",
    "r8b": "r8", "r8w": "r8", "r8d": "r8", "r8": "r8",
    "r9b": "r9", "r9w": "r9", "r9d": "r9", "r9": "r9",
    "r10b": "r10", "r10w": "r10", "r10d": "r10", "r10": "r10",
    "r11b": "r11", "r11w": "r11", "r11d": "r11", "r11": "r11",
    "r12b": "r12", "r12w": "r12", "r12d": "r12", "r12": "r12",
    "r13b": "r13", "r13w": "r13", "r13d": "r13", "r13": "r13",
    "r14b": "r14", "r14w": "r14", "r14d": "r14", "r14": "r14",
    "r15b": "r15", "r15w": "r15", "r15d": "r15", "r15": "r15",
}

_ROOT_FAMILY = {
    **_REG_FAMILY,
    "rax": "eax", "rbx": "ebx", "rcx": "ecx", "rdx": "edx",
    "rsi": "esi", "rdi": "edi", "rbp": "ebp", "rsp": "esp",
}

_DEAD_CANDIDATE = {"not", "bswap", "neg", "inc", "dec", "add", "sub", "xor",
                   "and", "or", "rol", "ror", "shl", "shr", "sar"}


@functools.lru_cache(maxsize=256)
def _fam(name: str) -> str:
    n = name.strip().lower()
    return _REG_FAMILY.get(n, n)


@functools.lru_cache(maxsize=256)
def _root_fam(name: str) -> str | None:
    n = name.strip().lower()
    return _ROOT_FAMILY.get(n)


def canonical_reg(name: str, arch: Arch = Arch.X86) -> str:
    """Return the width-normalized register name for ``arch``."""
    base = _root_fam(name) or name.strip().lower()
    if arch is Arch.X64:
        return _X64_REG_NAME.get(base, base)
    return base


def _is_reg_token(tok: str) -> bool:
    t = tok.strip().lower()
    return t in _ROOT_FAMILY


_FULL_WRITE_REGS_DEAD = frozenset({
    "eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp",
    "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
    "r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d", "r15d",
})
_DEAD_FLAG_READERS = frozenset({
    "adc", "sbb", "rcl", "rcr", "pushf", "pushfd", "pushfq", "lahf",
})
_DEAD_IMPLICIT_BARRIERS = frozenset({
    "call", "ret", "retn", "retf", "iret", "iretd", "iretq",
    "syscall", "sysenter", "int", "int3", "into", "ud2",
    "cdq", "cqo", "cwd", "cbw", "cwde", "cdqe",
    "mul", "div", "idiv", "cpuid", "rdtsc", "rdtscp", "xlat", "xlatb",
    "loop", "loope", "loopne", "loopz", "loopnz",
    "movsb", "movsw", "movsd", "movsq", "stosb", "stosw", "stosd", "stosq",
    "lodsb", "lodsw", "lodsd", "lodsq", "scasb", "scasw", "scasd", "scasq",
    "cmpsb", "cmpsw", "cmpsd", "cmpsq", "xchg", "xadd", "cmpxchg",
})


def _regs_in_operand(op: str) -> set[str]:
    out: set[str] = set()
    for tok in re.findall(r"\b([a-z0-9]+)\b", op.lower()):
        rf = _root_fam(tok)
        if rf:
            out.add(rf)
    return out


def _dead_arith(insns: list["Insn"]) -> str | None:
    """Return the operation name when its result is provably discarded.

    Only claims deadness when the destination register family is later blindly
    overwritten at full width (``mov/movabs/movzx/movsx/movsxd/lea``, ``pop reg``,
    or self-zeroing ``xor r, r`` / ``sub r, r``) with zero intervening reads of
    that register family (including read-modify-write destinations and registers
    referenced inside ``[...]`` memory operands) and no intervening flag consumer.
    """
    for i, ins in enumerate(insns):
        if ins.mn not in _DEAD_CANDIDATE:
            continue
        parts = [p.strip() for p in (ins.ops or "").split(",")]
        if not parts or "[" in parts[0] or not _is_reg_token(parts[0]):
            continue
        fam = _root_fam(parts[0])
        if fam is None:
            continue

        for later in insns[i + 1:]:
            lmn = later.mn.lower()
            if lmn.startswith("lock "):
                lmn = lmn[5:].strip()
            if lmn.startswith("rep"):
                return None

            # Flag consumers may observe the arithmetic flags produced by `ins`.
            if (
                lmn in _DEAD_FLAG_READERS
                or lmn.startswith("cmov")
                or lmn.startswith("set")
                or (lmn.startswith("j") and lmn != "jmp")
            ):
                return None

            if lmn in _DEAD_IMPLICIT_BARRIERS:
                return None

            lparts = [p.strip() for p in (later.ops or "").split(",") if p.strip()]
            if not lparts:
                continue
            ldest = lparts[0]
            ldest_low = ldest.lower()

            # Blind full-register overwrite: `mov/movabs/movzx/movsx/movsxd/lea dst, src`
            if lmn in ("mov", "movabs", "movzx", "movsx", "movsxd", "lea") and len(lparts) == 2:
                reads = _regs_in_operand(lparts[1])
                if "[" in ldest:
                    reads |= _regs_in_operand(ldest)
                if fam in reads:
                    return None
                if "[" not in ldest and _is_reg_token(ldest_low) and _root_fam(ldest_low) == fam:
                    if ldest_low in _FULL_WRITE_REGS_DEAD:
                        return ins.mn
                    # Partial overwrite (e.g. `mov al, 1`) does NOT kill upper bits
                    return None
                continue

            # Self-zeroing overwrite: `xor reg, reg` / `sub reg, reg`
            if lmn in ("xor", "sub") and len(lparts) == 2 and "[" not in ldest and ldest_low == lparts[1].lower():
                if _is_reg_token(ldest_low) and _root_fam(ldest_low) == fam:
                    if ldest_low in _FULL_WRITE_REGS_DEAD:
                        return ins.mn
                    return None
                continue

            # `pop reg` blindly overwrites `reg` at full width; `pop [mem]` reads address regs
            if lmn == "pop" and len(lparts) == 1:
                if "[" in ldest:
                    if fam in _regs_in_operand(ldest):
                        return None
                    continue
                if _is_reg_token(ldest_low) and _root_fam(ldest_low) == fam:
                    if ldest_low in _FULL_WRITE_REGS_DEAD:
                        return ins.mn
                    return None
                continue

            # Every other instruction (add/sub/xor/or/and/cmp/test/shl/shr/inc/dec/push/jmp/...)
            # reads ALL operands (including destination in read-modify-write & `[reg+disp]`!).
            for op in lparts:
                if fam in _regs_in_operand(op):
                    return None
    return None


def classify(blk: Block) -> tuple[Trait, str]:
    """Assign a trait from the whole block, not just its first instruction."""
    insns = blk.insns
    if not insns:
        return Trait.UNKNOWN, "empty"

    mn = [i.mn for i in insns]
    text = blk.text

    if len(insns) == 2 and mn[0] == "nop" and mn[1] == "jmp":
        return Trait.ENTRY, "nop;jmp"
    if all(m in ("ret", "retf") for m in mn):
        return Trait.TERM, "bare terminator"

    # Return-address rewriting stub.  Shape:
    #     push reg ... mov reg,[esp+4] ... lea reg,[...] ... mov [esp+4],reg
    # The `[esp+4]` operand *after* the push is the caller's return address, not
    # an argument (see the 0x40E7C7 = free proof chain).  The stub rewrites it
    # so control continues past the call site instead of returning into it.
    # This is a distinct dispatch mechanism from `xchg [esp],reg; ret`:
    # measured 1,252 instances in a sample `.vmp0`, previously all landing in
    # `unknown` because only the first-instruction heuristic was consulted.
    if insns[0].mn == "push" and insns[0].ops in _PUSHABLE:
        # capstone renders the store as `dword ptr [esp + 4], reg`, i.e. the
        # operand string carries a size prefix -- matching on a leading '['
        # silently never fires.  The comma is what distinguishes the store
        # (`[esp + 4],`) from the load (`reg, dword ptr [esp + 4]`).
        #
        # Read and write are usually in DIFFERENT blocks: the stub jumps between
        # them (0x83C50E push / 0x83C516 read / jmp / 0x91FA2A write).  So the
        # discriminator is "push followed by a read of [esp+4]" -- requiring both
        # halves in one block matched only 32 of the ~1,250 instances.
        #
        # AMD64 moves the same slot to [rsp + 8] (the return address sits at
        # [rsp] after the push, and the shadow slot above it), so both widths are
        # matched; a 32-bit-only test classified every x64 stub as `unknown`.
        reads_ret = any(
            i.mn in ("mov", "movzx", "movsx")
            and ("[esp + 4]" in i.ops or "[rsp + 8]" in i.ops)
            and "[esp + 4]," not in i.ops and "[rsp + 8]," not in i.ops
            for i in insns
        )
        writes_ret = any(
            i.mn == "mov" and ("[esp + 4]," in i.ops or "[rsp + 8]," in i.ops)
            for i in insns
        )
        if reads_ret:
            strength = "read+write" if writes_ret else "read"
            return Trait.RETADDR_READ, f"push {insns[0].ops}; retaddr {strength}"

    # The read half with the push in a *previous* block.
    #
    #     mov <reg>, dword ptr [esp + 4] ; jmp         (x86)
    #     mov <reg>, qword ptr [rsp + 8] ; jmp         (x64)
    #
    # This is the same mechanism as RETADDR_READ above; only the `push` that opens the slot
    # lives in the preceding block.  The framework already accepted that split for the write
    # half, so refusing it for the read half was inconsistent.  Measured share of the
    # remaining UNKNOWN blocks: 74% on one x86 build, 87% on another.  The slot offset is
    # pinned to 4 (x86) / 8 (x64) so ordinary frame accesses are not swept in.
    if (len(insns) == 2 and insns[0].mn == "mov" and insns[-1].mn == "jmp"
            and re.match(r"^\w+,\s*(?:dword|qword) ptr \[[er]sp \+ (?:4|8)\]$",
                         insns[0].ops or "")):
        return Trait.RETADDR_READ, "retaddr read (push in a previous block)"

    # The write half on its own.  Round 2 profiling of the remaining UNKNOWN clusters
    # showed the largest group is exactly this shape, 92 clusters:
    #
    #     mov dword ptr [esp + 4], <reg> ; mov <reg>, <imm> ; jmp
    #
    # The comment above already records that read and write halves usually sit in
    # different blocks, so a block containing only the store is the write half of the same
    # stub, not an unclassifiable shape.  Requires a following reload/other work so a bare
    # store is not swallowed; classified before VLOAD because the store is the more
    # specific fact.
    if (insns[0].mn == "mov"
            and ("[esp + 4]," in (insns[0].ops or "") or "[rsp + 8]," in (insns[0].ops or ""))
            and len(insns) >= 2
            # a block that also swaps the native stack top is the xchg dispatch variant
            # (185 -> 181 without this guard, and DISPATCH is the more specific fact)
            and not any(i.mn == "xchg" and ("[esp]" in i.ops or "[rsp]" in i.ops)
                        for i in insns)):
        return Trait.RETADDR_WRITE, "retaddr write"

    # Two more infrastructure idioms, both found by inspecting what the census
    # left in `unknown` (round 8).  Neither was in the original classifier.
    #
    #   push <reg> ; jmp <target>              899 instances
    #       minimal dispatch: stage the value, leave via a direct jmp
    #
    #   lea <reg>, [<reg> + <big imm32>] ; jmp  ~1,300 instances
    #       address arithmetic.  The same constant appears across all seven
    #       register variants (0x7764391b on edi/ebp/ebx/ecx/esi/edx/eax), which
    #       is the same construct as the 0x2CC3054F + 0x3EEA1621 = 0x6BAD1B70
    #       dispatch-target derivation.  Excludes +1, which is VIP increment.
    if len(insns) <= 3 and insns[0].mn == "push" and insns[-1].mn == "jmp":
        return Trait.PUSH_JMP, f"push {insns[0].ops}; jmp"

    # -- 32-bit VM operand fetch ------------------------------------------------
    # Profiling this build's 1,876 `unknown` clusters showed they are not noise but
    # 586 recurring skeletons, and the seven largest are all one shape:
    #
    #     mov <reg>, dword ptr [<reg> + <disp>] ; jmp     787 clusters
    #     mov eax, dword ptr [eax + 0x47174c] ; jmp
    #
    # The register is used as its own base pointer, which is how this VM addresses its
    # virtual context: the load reads a virtual operand, then the block leaves through a
    # direct jmp.  A further 200 clusters are the same load followed by
    # `lea <reg>, [<reg> + <imm>]`, i.e. fetch then advance.
    #
    # Distinguishing it from RETADDR_PATCH and VSTACK matters: those touch `[esp+...]`
    # (the native stack), while these never mention esp.
    if insns[-1].mn == "jmp" and insns[0].mn == "mov":
        # A block that also swaps the native stack top is a dispatch, not a load: the
        # first version of this rule took 44 blocks away from DISPATCH (187 -> 143).
        # Dispatching is the more specific and more important fact, so it wins.
        has_dispatch_primitive = any(
            i.mn == "xchg" and ("[esp]" in i.ops or "[rsp]" in i.ops) for i in insns
        )
        m = re.match(r"^(\w+),\s*(?:byte|word|dword|qword) ptr \[\1\s*\+\s*0x[0-9a-f]+\]$", insns[0].ops or "")
        if m and not has_dispatch_primitive:
            extra = ""
            if len(insns) >= 3 and insns[1].mn == "lea":
                extra = "; +advance"
            return Trait.VLOAD, f"mov {insns[0].ops}{extra}"

        #     mov <reg>, <imm32> ; jmp   65 clusters
        # loading a plain constant into a VM register.
        m = re.match(r"^(\w+),\s*0x[0-9a-f]+$", insns[0].ops or "")
        if m:
            return Trait.VPUSH_IMM, f"mov {insns[0].ops}"

    if insns[-1].mn == "jmp" and insns[0].mn == "lea":
        m = re.match(r"^(\w+),\s*\[\1\s*([+-])\s*(?:0x)?([0-9a-f]+)\]$", insns[0].ops)
        if m and int(m.group(3), 16) != 1:
            return Trait.ADDR_ARITH, f"lea {insns[0].ops}"

    if any(i.mn == "xchg" and ("[esp]" in i.ops or "[rsp]" in i.ops) for i in insns):
        return Trait.DISPATCH, "xchg [stack],reg"
    if len(insns) <= 3 and _REG_INC.search(text):
        return Trait.VIP_INC, "lea reg,[reg+1]"
    if insns[-1].mn == "ret" and insns[-2].mn == "push":
        return Trait.PUSH_RET, f"push {insns[-2].ops};ret"
    if any(i.mn in ("pushfd", "popfd", "cmc", "clc", "stc", "sahf", "lahf") for i in insns):
        return Trait.FLAGS, "flags manipulation"
    if any(m.startswith("j") and m != "jmp" for m in mn):
        return Trait.JCC, "conditional branch"
    # Dead arithmetic: an operation whose result is overwritten before it is ever read.
    #
    # Round 5 profiling of the ALU family showed it is not where semantics live: 48% of its
    # blocks are a single `not`, 41% a single `bswap`, and only ~5 of 191 do real arithmetic
    # (add/sub/rol/...).  The examples make the purpose clear --
    #     not ax ; movsx eax, sp ; mov eax, 0x1053455
    #     bswap si ; mov esi, 0xf94a22
    # the operation targets a partial register and the full register is immediately
    # overwritten.  These are pattern-breakers, not computations, and calling them ALU
    # overstates how much semantics the census actually found.
    dead = _dead_arith(insns)
    if dead:
        return Trait.JUNK, f"dead arithmetic ({dead})"

    if any(i.mn in ("cmp", "test") for i in insns):
        return Trait.CMP, "compare"
    if _VSTACK_ANY.search(text) and any(i.mn in ("mov", "xchg", "add", "sub", "xor") for i in insns):
        return Trait.VSTACK, "virtual stack access"
    if any(m in ("add", "sub", "xor", "and", "or", "not", "neg", "rol", "ror",
                 "shl", "shr", "bswap", "inc", "dec", "imul") for m in mn):
        return Trait.ALU, "arithmetic"
    # Virtual stack pop.  Round 6: of the last 21 unclassified clusters, every one was
    # `pop <reg> ; jmp` (or its [esp+4] cousin) -- a genuine VM primitive that simply had no
    # name.  Reading a value off the virtual stack is exactly what a POP instruction does.
    if len(insns) <= 2 and insns[0].mn == "pop" and insns[0].ops in _PUSHABLE:
        return Trait.VPOP, f"pop {insns[0].ops}"

    # ---- compound fallbacks -------------------------------------------------
    # Round 6 profiling: the remaining UNKNOWN clusters are no longer chaos but a long tail
    # (336 skeletons, largest only 12 members) of *compositions* -- one block performing two
    # or three of the operations already named above:
    #
    #     push eax ; mov eax, imm ; mov eax, [eax+disp] ; jmp
    #     lea edx,[edx+1] ; mov [esp+4],edx ; mov edx,imm ; jmp
    #
    # A single-trait classifier cannot describe that, and the earlier rules all anchor on
    # the first instruction, so `push` at the front hid the rest.  These fallbacks sit at
    # the very end, after every specific rule has had its chance, and the reason string
    # keeps the word "compound" so the census does not silently present a composition as a
    # clean primitive.
    if any(i.mn == "mov" and re.match(r"^(\w+),\s*(?:byte|word|dword|qword) ptr \[\1\s*\+\s*0x[0-9a-f]+\]$",
                                     i.ops or "") for i in insns):
        return Trait.VLOAD, "vload (compound)"
    if any("[esp + 4]," in (i.ops or "") or "[rsp + 8]," in (i.ops or "") for i in insns):
        return Trait.RETADDR_WRITE, "retaddr write (compound)"
    if any(i.mn == "mov" and re.match(r"^\w+,\s*0x[0-9a-f]+$", i.ops or "") for i in insns):
        return Trait.VPUSH_IMM, "vpush imm (compound)"

    return Trait.UNKNOWN, "unclassified"


_FOLD_LEA = re.compile(r"^(\w+),\s*\[\1\s*([+-])\s*(0x[0-9a-f]+|\d+)\]$", re.I)
_FOLD_MOVI = re.compile(r"^(\w+),\s*(0x[0-9a-f]+|\d+)$", re.I)
_FOLD_ARITHI = re.compile(r"^(\w+),\s*(0x[0-9a-f]+|\d+)$", re.I)
_FULL_FOLD_REGS = frozenset({
    "eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp",
    "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
    "r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d", "r15d",
})
_STACK_DELTA_ADD = re.compile(
    r"^(?:dword|qword)\s+ptr\s+\[[er]sp(?:\s*\+\s*(?:0x[0-9a-f]+|\d+))?\],\s*(-?0x[0-9a-f]+|-?\d+)$",
    re.I,
)


def fold_block_register(blk: Block, wanted: str, arch: Arch = Arch.X86) -> tuple[int | None, str]:
    """Fold register ``wanted`` to a constant inside a single basic block (M1/indirect_resolve).

    Supports ``mov/movabs r, imm`` followed by ``lea r, [r±imm]`` and ``add/sub/xor r, imm``.
    Any unmodelled or partial-register write to ``wanted`` immediately invalidates the constant.
    """
    mask = 0xFFFFFFFFFFFFFFFF if arch is Arch.X64 else MASK32
    target_fam = _root_fam(wanted)
    val: int | None = None
    how = "not written in block"
    for ins in blk.insns:
        m, op = ins.mn, (ins.ops or "").strip()
        parts = [p.strip() for p in op.split(",")] if op else []
        first = parts[0] if parts else ""
        if m in ("mov", "movabs"):
            hit = _FOLD_MOVI.match(op)
            if hit and _root_fam(hit.group(1)) == target_fam:
                dst_tok = hit.group(1).lower()
                if dst_tok in _FULL_FOLD_REGS:
                    w_mask = MASK32 if (arch is Arch.X64 and (dst_tok.startswith("e") or dst_tok.endswith("d"))) else mask
                    val = int(hit.group(2), 0) & w_mask
                    how = f"{m} {wanted},imm"
                else:
                    val = None
                    how = f"partial write {m} {op}"
            elif _is_reg_token(first) and _root_fam(first) == target_fam:
                val = None
                how = f"clobbered by {m} {op}"
        elif m == "lea":
            hit = _FOLD_LEA.match(op)
            if hit and _root_fam(hit.group(1)) == target_fam and val is not None and hit.group(1).lower() in _FULL_FOLD_REGS:
                imm = int(hit.group(3), 0)
                val = (val + imm) & mask if hit.group(2) == "+" else (val - imm) & mask
                how += " + lea"
            elif _is_reg_token(first) and _root_fam(first) == target_fam:
                val = None
                how = f"clobbered by lea {op}"
        elif m in ("add", "sub", "xor"):
            hit = _FOLD_ARITHI.match(op)
            if hit and _root_fam(hit.group(1)) == target_fam and val is not None and hit.group(1).lower() in _FULL_FOLD_REGS:
                dst_tok = hit.group(1).lower()
                w_mask = MASK32 if (arch is Arch.X64 and (dst_tok.startswith("e") or dst_tok.endswith("d"))) else mask
                imm = int(hit.group(2), 0) & w_mask
                if m == "add":
                    val = (val + imm) & w_mask
                elif m == "sub":
                    val = (val - imm) & w_mask
                else:
                    val = (val ^ imm) & w_mask
                how += f" + {m}"
            elif _is_reg_token(first) and _root_fam(first) == target_fam:
                val = None
                how = f"clobbered by {m} {op}"
        elif m == "xchg":
            if any(_is_reg_token(p) and _root_fam(p) == target_fam for p in parts):
                val = None
                how = f"clobbered by xchg {op}"
        elif m in (
            "pop", "and", "or", "imul", "mul", "shl", "shr", "sar", "rol", "ror",
            "bswap", "not", "neg", "inc", "dec", "movzx", "movsx", "movsxd",
            "adc", "sbb", "cmove", "cmovne", "cmovz", "cmovnz", "setz", "setnz",
        ):
            if _is_reg_token(first) and _root_fam(first) == target_fam:
                val = None
                how = f"clobbered by {m} {op}"
    return val, how


def _fold_ro_use_as_jmp(
    image_or_blk: ImagePort | Block,
    call_ins_or_arch: Insn | Arch = Arch.X86,
    call_target: int | None = None,
    arch: Arch = Arch.X86,
    allow_call_pop_lea_jmp: bool = True,
) -> int | None:
    """Detect VMP IntelObfuscation's ``roUseAsJmp`` pseudo-call jump (intel.cc:17404-17445)
    and VMP 3.8.x ``call callee -> pop reg; lea reg, [reg (+ riz) ± disp]; jmp reg`` flattening.

    Accepts either:
      - ``_fold_ro_use_as_jmp(blk, arch=...)`` when ``read_block`` decoded ``call $+5``
        through ``ret`` in a single ``Block``, or
      - ``_fold_ro_use_as_jmp(image, call_ins, call_target, arch=...)`` for out-of-line calls.
    """
    if isinstance(image_or_blk, Block):
        blk = image_or_blk
        actual_arch = call_ins_or_arch if isinstance(call_ins_or_arch, Arch) else arch
        mask = 0xFFFFFFFFFFFFFFFF if actual_arch is Arch.X64 else MASK32
        if not blk.insns or blk.insns[-1].mn not in ("ret", "retn"):
            return None
        ret_va: int | None = None
        for ins in blk.insns:
            if ins.mn == "call":
                ret_va = (ins.va + ins.size) & mask
            elif ins.mn in ("add", "sub") and ret_va is not None:
                m = _STACK_DELTA_ADD.match((ins.ops or "").strip())
                if m:
                    delta = int(m.group(1), 0)
                    if ins.mn == "sub":
                        delta = -delta
                    return (ret_va + delta) & mask
        return None

    if not isinstance(call_ins_or_arch, Insn) or call_target is None:
        return None
    mask = 0xFFFFFFFFFFFFFFFF if arch is Arch.X64 else MASK32
    ret_va = (call_ins_or_arch.va + call_ins_or_arch.size) & mask
    callee_blk = read_block(image_or_blk, call_target, max_insns=64, arch=arch)
    if not callee_blk.insns:
        return None
    last = callee_blk.insns[-1]
    if last.mn in ("ret", "retn"):
        for ins in callee_blk.insns:
            if ins.mn in ("add", "sub"):
                m = _STACK_DELTA_ADD.match((ins.ops or "").strip())
                if m:
                    delta = int(m.group(1), 0)
                    if ins.mn == "sub":
                        delta = -delta
                    return (ret_va + delta) & mask

    # VMP 3.8.x: `pop <reg>; lea <reg>, [<reg> (+ riz/eiz) ± disp]; jmp <reg>`
    if (
        allow_call_pop_lea_jmp
        and len(callee_blk.insns) <= 8
        and callee_blk.insns[0].mn == "pop"
        and last.mn == "jmp"
        and _is_reg_token(callee_blk.insns[0].ops or "")
        and _root_fam(callee_blk.insns[0].ops or "") == _root_fam(last.ops or "")
    ):
        reg_fam = _root_fam(callee_blk.insns[0].ops or "")
        delta_acc = 0
        ok_chain = True
        for mid in callee_blk.insns[1:-1]:
            op_s = (mid.ops or "").strip()
            if mid.mn == "lea":
                m_l = re.match(
                    r"^(\w+),\s*\[\s*(\w+)(?:\s*\+\s*(?:riz|eiz))?\s*([+-])\s*(0x[0-9a-f]+|\d+)\s*\]$",
                    op_s,
                    re.I,
                )
                if m_l and _root_fam(m_l.group(1)) == reg_fam and _root_fam(m_l.group(2)) == reg_fam:
                    d_v = int(m_l.group(4), 0)
                    delta_acc += (-d_v if m_l.group(3) == "-" else d_v)
                else:
                    ok_chain = False
                    break
            elif mid.mn in ("add", "sub"):
                parts_m = [p.strip() for p in op_s.split(",")]
                if len(parts_m) == 2 and _root_fam(parts_m[0]) == reg_fam:
                    try:
                        d_v = int(parts_m[1], 0)
                        delta_acc += (-d_v if mid.mn == "sub" else d_v)
                    except ValueError:
                        ok_chain = False
                        break
            elif mid.mn in ("nop",):
                continue
            else:
                ok_chain = False
                break
        if ok_chain and delta_acc != 0:
            return (ret_va + delta_acc) & mask
    return None


def trace_cfg(
    image: ImagePort,
    sample: SampleIdentity,
    entries: list[Entry],
    max_blocks: int = 200_000,
    max_depth: int = 64,
    fold_indirect: bool = False,
) -> dict:
    """Worklist traversal that follows *both* sides of a conditional branch.

    ``trace_chains`` follows one successor per block and stops at the first conditional
    branch, which is right for describing a linear handler chain but wrong for measuring
    how much of the VM is reachable: a `jcc` with a static target has two known successors,
    and stopping there leaves everything behind it unvisited.  That, not any missing
    runtime data, is why entry-seeded coverage sits at 36%.

    Every successor here comes from a decoded instruction, so no seed is a guess.  Seeding
    from a byte-pattern scan instead inflates coverage spectacularly and means nothing: a
    scan of this sample produced 566,506 "targets" and pushed the ratio to 95% while every
    chain in it was built on misaligned bytes.

    Returns a dict with ``blocks`` (visited addresses), ``edges``, ``unresolved`` (blocks
    whose successor is not statically known: indirect jumps, ret into a computed address),
    ``resolved_indirect`` (indirect transfers folded statically via inbound register
    constants), ``pseudo_calls`` (IntelObfuscation ``roUseAsJmp`` ``call+add [esp]+ret``
    transfers), and ``depth_exceeded``.
    """
    mask = 0xFFFFFFFFFFFFFFFF if sample.arch is Arch.X64 else MASK32
    visited: set[int] = set()
    decoded_blocks: dict[int, Block] = {}
    edges: list[tuple[int, int]] = []
    unresolved: set[int] = set()
    resolved_indirect: dict[int, int] = {}
    pseudo_calls: dict[int, int] = {}
    work = deque((e.rva, 0) for e in entries)
    depth_exceeded = 0

    while work and len(visited) < max_blocks:
        va, depth = work.popleft()
        if va in visited:
            continue
        if depth > max_depth:
            depth_exceeded += 1
            continue

        blk = read_block(image, va, arch=sample.arch)
        if not blk.insns:
            continue
        visited.add(va)
        decoded_blocks[va] = blk

        last = blk.insns[-1]
        succs: list[int] = []

        if blk.end_reason.startswith("push ") and blk.end_reason.endswith(";ret"):
            reg = blk.end_reason[len("push "):-len(";ret")].strip()
            folded_val, _ = fold_block_register(blk, reg, arch=sample.arch)
            if folded_val is not None and _in_any(folded_val, sample.sections):
                resolved_indirect[va] = folded_val
                if fold_indirect:
                    succs.append(folded_val)
                else:
                    unresolved.add(va)
            else:
                unresolved.add(va)
        elif last.mn == "jmp":
            m = re.match(r"^(0x[0-9a-f]+)$", (last.ops or "").strip())
            if m:
                tgt = int(m.group(1), 16) & mask
                succs.append(tgt)
                # Check if target is a bare `push reg; ret` block whose register was set in `blk`
                tgt_blk = decoded_blocks.get(tgt) or read_block(image, tgt, max_insns=4, arch=sample.arch)
                if tgt_blk.end_reason.startswith("push ") and tgt_blk.end_reason.endswith(";ret"):
                    reg = tgt_blk.end_reason[len("push "):-len(";ret")].strip()
                    folded_val, _ = fold_block_register(blk, reg, arch=sample.arch)
                    if folded_val is not None and _in_any(folded_val, sample.sections):
                        resolved_indirect[tgt] = folded_val
                        if fold_indirect:
                            succs.append(folded_val)
            else:
                reg = (last.ops or "").strip()
                folded_val = None
                if _is_reg_token(reg):
                    folded_val, _ = fold_block_register(blk, reg, arch=sample.arch)
                if folded_val is not None and _in_any(folded_val, sample.sections):
                    resolved_indirect[va] = folded_val
                    if fold_indirect:
                        succs.append(folded_val)
                    else:
                        unresolved.add(va)
                else:
                    unresolved.add(va)
        elif last.mn.startswith("j") and last.mn != "jmp":
            m = re.match(r"^(0x[0-9a-f]+)$", (last.ops or "").strip())
            if m:
                succs.append(int(m.group(1), 16) & mask)      # taken
                succs.append((last.va + last.size) & mask)    # not taken
            else:
                unresolved.add(va)
        elif last.mn in ("ret", "retf", "retn"):
            pseudo_tgt = _fold_ro_use_as_jmp(blk, sample.arch)
            if pseudo_tgt is not None and _in_any(pseudo_tgt, sample.sections):
                pseudo_calls[va] = pseudo_tgt
                if fold_indirect:
                    succs.append(pseudo_tgt)
        elif last.mn == "call":
            m = re.match(r"^(0x[0-9a-f]+)$", (last.ops or "").strip())
            if m:
                callee = int(m.group(1), 16) & mask
                succs.append(callee)
                pseudo_tgt = _fold_ro_use_as_jmp(image, last, callee, arch=sample.arch)
                if pseudo_tgt is not None and _in_any(pseudo_tgt, sample.sections):
                    pseudo_calls[va] = pseudo_tgt
                    if fold_indirect:
                        succs.append(pseudo_tgt)
        elif blk.end_reason == "budget":
            succs.append((last.va + last.size) & mask)
        else:
            pass

        for s in succs:
            if s not in visited:
                edges.append((va, s))
                work.append((s, depth + 1))

    return {
        "blocks": visited,
        "edges": edges,
        "unresolved": unresolved,
        "resolved_indirect": resolved_indirect,
        "pseudo_calls": pseudo_calls,
        "depth_exceeded": depth_exceeded,
    }


def cluster(
    image: ImagePort,
    chains: list[Chain],
    arch: Arch = Arch.X86,
) -> list[HandlerCluster]:
    blocks: dict[int, Block] = {}
    for ch in chains:
        for va in ch.path:
            if va not in blocks:
                blocks[va] = read_block(image, va, arch=arch)

    groups: dict[str, list[int]] = defaultdict(list)
    for va, blk in blocks.items():
        groups[blk.key].append(va)

    out: list[HandlerCluster] = []
    for key, members in groups.items():
        rep = blocks[members[0]]
        trait, reason = classify(rep)
        out.append(HandlerCluster(key=key, members=members, representative=rep,
                                  trait=trait, reason=reason))
    out.sort(key=lambda c: (-c.copies, min(c.members)))
    return out


# (the older duplicate definition was removed; the active one lives above
#  immediately after _VSTACK_ANY)


# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------


def _entropy(b: bytes) -> float:
    if not b:
        return 0.0
    c = Counter(b)
    n = len(b)
    return -sum((v / n) * math.log2(v / n) for v in c.values())


def section_page_stats(image: ImagePort, sample: SampleIdentity,
                       page_size: int = 0x1000) -> dict[str, dict]:
    """Fine-grained 4KB page materialisation profile per section (M10 lazy decryption).

    Distinguishes:
      * ``zero_pages``        all-zero pages (unmaterialised on disk or lazy-decrypted holes)
      * ``unreadable_pages``  unmapped/guard/NOACCESS pages that ``image.read`` refuses
      * ``high_entropy_pages`` entropy >= 6.5 (mutated code, encrypted bytecode, packed tables)
      * ``plain_code_pages``  0 < entropy < 6.5 (materialised native code or structured data)
    """
    out: dict[str, dict] = {}
    max_scan_pages = 32768  # cap at 128 MiB per section against malformed PE vsize=0xFFFFFFFF
    for sec in sample.sections:
        total_pages = max(1, (sec.vsize + page_size - 1) // page_size)
        scan_pages = min(total_pages, max_scan_pages)
        zero_p = unread_p = high_p = plain_p = 0
        for p in range(scan_pages):
            rva = sec.va + p * page_size
            sz = min(page_size, sec.end - rva)
            if sz <= 0:
                break
            chunk = image.read(rva, sz)
            if chunk is None:
                unread_p += 1
                # Short-circuit if malformed huge vsize is completely unreadable from page 0
                if p >= 256 and zero_p == 0 and high_p == 0 and plain_p == 0 and total_pages > max_scan_pages:
                    unread_p += scan_pages - p - 1
                    break
            elif not any(chunk):
                zero_p += 1
            else:
                ent = _entropy(chunk)
                if ent >= 6.5:
                    high_p += 1
                else:
                    plain_p += 1
        mat = high_p + plain_p
        sec_key = sec.name if sec.name not in out else f"{sec.name}@0x{sec.va:X}"
        out[sec_key] = {
            "total_pages": total_pages,
            "materialised_pages": mat,
            "materialised_ratio": round(mat / max(1, scan_pages), 4),
            "zero_pages": zero_p,
            "unreadable_pages": unread_p,
            "high_entropy_pages": high_p,
            "plain_code_pages": plain_p,
        }
    return out


def validate_runtime_dump(image: ImagePort, sample: SampleIdentity) -> list[str]:
    """Reject a runtime dump that does not actually contain a materialised image.

    Learned the hard way this round: a VMProtect-3.5-protected binary was sampled
    twice (2.5 s and 9 s after launch) and both dumps looked plausible -- the PE
    header parsed, the section table was right, 72 regions came back.  But the
    process had never run: CPU time stayed at 0.00 s, one thread, and the image
    itself was still in its on-disk shape:

        .text   entropy 0.000   non-zero  0.0%    (should hold code)
        .vmp0   entropy 0.130   non-zero  0.8%    (should hold mutated code)
        .vmp1   entropy 7.957   non-zero 98.5%    (matches the file byte for byte)

    Analysing that dump would have produced a confident, entirely meaningless
    "0 dispatch primitives, 0 entries" report.  These three checks make that
    failure mode impossible to miss.
    """
    if getattr(image, "blob", None) is None and not isinstance(image, RegionSetImage):
        return []

    problems: list[str] = []

    def slice_section(name: str) -> bytes | None:
        for s in sample.sections:
            if s.name == name:
                # Through the port, so a file-backed image is mapped correctly
                # instead of being read at raw offsets.
                return section_bytes(image, s)
        return None

    text = slice_section(".text")
    if text is not None and text and _entropy(text) < 0.01:
        problems.append(
            f".text is all zero ({len(text):,} B): the loader never materialised code"
        )

    checked_bodies: set[str] = set()
    for s in sample.sections:
        if s.name in (".vmp0", ".fWP") or (s.name_is_anomalous and s.is_zero_raw and s.vsize >= 0x10000):
            if s.name in checked_bodies:
                continue
            checked_bodies.add(s.name)
            sec_b = section_bytes(image, s)
            if sec_b and _entropy(sec_b) < 1.0:
                problems.append(
                    f"{s.name} entropy {_entropy(sec_b):.3f} -> not materialised "
                    "(still in its raw/zero on-disk shape)"
                )
            elif sec_b and len(sec_b) >= 0x100000:
                # For large (>= 1 MiB) zero-raw VM bodies (e.g. VMP 3.8.7 7–13 MiB `.kX90`/`.vmp0`),
                # verify the tail decile is also non-zero so we don't snapshot mid-decompression!
                tail_chunk = sec_b[int(len(sec_b) * 0.90) : int(len(sec_b) * 0.95)]
                if tail_chunk and not any(tail_chunk):
                    problems.append(
                        f"{s.name} tail (90%-95%) is still zero -> loader decompression incomplete"
                    )

    if problems:
        problems.append(
            "this dump is NOT usable for mechanism analysis: confirm the target "
            "actually executed (CPU time > 0, threads > 1) before sampling"
        )
    return problems


@dataclass
class AnalysisResult:
    sample: SampleIdentity
    fingerprint: VmpFingerprint
    convention: str = ""
    entries: list[Entry] = field(default_factory=list)
    chains: list[Chain] = field(default_factory=list)
    clusters: list[HandlerCluster] = field(default_factory=list)
    registers: VmRegisters = field(default_factory=VmRegisters)
    coverage: dict = field(default_factory=dict)
    diagnostics: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        term = Counter(c.end_reason.split("@")[0].split(":")[0] for c in self.chains)
        hops = Counter(len(c.path) for c in self.chains)
        traits = Counter(c.trait.value for c in self.clusters)
        inst = sum(c.copies for c in self.clusters)
        return {
            "sample": {
                "path": str(self.sample.path),
                "sha256": self.sample.sha256,
                "size": self.sample.size,
                "base": f"0x{self.sample.base:X}",
                "arch": self.sample.arch.value,
                "sections": [
                    {"name": s.name, "va": f"0x{s.va:X}", "vsize": f"0x{s.vsize:X}",
                     "rawsize": f"0x{s.rawsize:X}", "zero_raw": s.is_zero_raw}
                    for s in self.sample.sections
                ],
            },
            "fingerprint": {
                "is_vmp": self.fingerprint.is_vmp,
                "confidence": self.fingerprint.confidence,
                "signals": self.fingerprint.signals,
                "vm_bodies": list(self.fingerprint.vm_bodies),
                "handler_areas": list(self.fingerprint.handler_areas),
            },
            "convention": self.convention,
            "entries": len(self.entries),
            "chains": {
                "count": len(self.chains),
                "end_distribution": dict(term.most_common()),
                "hop_histogram": {str(k): v for k, v in sorted(hops.items())},
                "ret_rate": round(term.get("ret", 0) / max(1, len(self.chains)), 4),
            },
            "clusters": {
                "distinct": len(self.clusters),
                "block_instances": inst,
                "trait_distribution": dict(traits.most_common()),
                "infra_instances": sum(c.copies for c in self.clusters if c.trait in INFRA_TRAITS),
                "business_instances": sum(c.copies for c in self.clusters if c.trait not in INFRA_TRAITS),
            },
            "vm_registers": {
                "vip": [{"reg": r, "evidence": n} for r, n in self.registers.vip],
                "vsp": [{"reg": r, "evidence": n} for r, n in self.registers.vsp],
                "indirect_transfers": [{"reg": r, "count": n}
                                       for r, n in self.registers.indirect],
            },
            "coverage": self.coverage,
            "diagnostics": self.diagnostics,
        }

    def to_markdown(self) -> str:
        d = self.to_dict()
        fp = d["fingerprint"]
        lines = [
            f"# VMP analysis: {Path(d['sample']['path']).name}",
            "",
            f"- sha256 `{d['sample']['sha256'][:16]}...` size {d['sample']['size']:,} B  base {d['sample']['base']}",
            f"- architecture **{d['sample']['arch']}** (decoder selected from the PE header)",
            f"- **VMP detected: {fp['is_vmp']}**  confidence {fp['confidence']}",
        ]
        for k, v in fp["signals"].items():
            lines.append(f"  - `{k}`: {v}")
        lines += [
            "",
            "| stage | result |",
            "|---|---|",
            f"| addressing convention | {d['convention']} |",
            f"| VM entries | {d['entries']} |",
            f"| chains | {d['chains']['count']} (ret-rate {d['chains']['ret_rate']:.1%}) |",
            f"| hop histogram | {d['chains']['hop_histogram']} |",
            f"| chain ends | {d['chains']['end_distribution']} |",
            f"| handler clusters | {d['clusters']['distinct']} from {d['clusters']['block_instances']} blocks |",
            f"| infra vs business | {d['clusters']['infra_instances']} / {d['clusters']['business_instances']} |",
            f"| VIP candidates | {d['vm_registers']['vip']} |",
            f"| VSP candidates | {d['vm_registers']['vsp']} |",
            f"| indirect-transfer regs | {d['vm_registers']['indirect_transfers']} |",
            f"| **body coverage** | {d['coverage'].get('dispatch_blocks_reached_by_walk')} of "
            f"{d['coverage'].get('dispatch_primitives_in_body')} dispatch sites "
            f"({d['coverage'].get('coverage_ratio')}, "
            f"{d['coverage'].get('encoding', '?')}) |",
        ]
        if d["diagnostics"]:
            lines += ["", "## diagnostics"] + [f"- {x}" for x in d["diagnostics"]]
        return "\n".join(lines)


def find_modules_json(image_path: str | Path | None) -> Path | None:
    """Locate ``modules.json`` for both directory-based ``RegionSetImage`` dumps and file dumps."""
    if not image_path:
        return None
    p = Path(image_path).expanduser()
    if p.is_dir():
        cand = p / "modules.json"
        if cand.is_file():
            return cand
    cand_parent = p.parent / "modules.json"
    if cand_parent.is_file():
        return cand_parent
    return None


def open_image(sample: SampleIdentity, path: Path) -> tuple[ImagePort, str]:
    """Open an image and record how it is addressed.

    A PE passed as its own image goes through the section table, never through
    "offset happens to equal rva": that coincidence holds for every section of
    `sample_drv.sys` and would silently misread the first sample where it does not.
    """
    p = Path(path)
    if p.is_file() and p.resolve() == Path(sample.path).resolve():
        return (PeFileImage.of(sample),
                "image_relative (the PE file itself: RVA -> file offset via section table)")
    if p.is_dir():
        if (p / "regions.json").is_file():
            return RegionSetImage.from_path(p, sample), "region_relative (regions.json directory)"
        raise PeLoadError(f"image directory does not contain regions.json: {p}")
    conv, why = infer_convention(p)
    if conv is Convention.REGION_RELATIVE:
        if p.name == "regions.json":
            return RegionSetImage.from_path(p, sample), f"{conv.value} ({why})"
        if (p.parent / "regions.json").is_file():
            return RegionSetImage.from_path(p.parent / "regions.json", sample), f"{conv.value} (promoted to sibling regions.json)"
    return BytesImage(blob=p.read_bytes(), convention=conv), f"{conv.value} ({why})"


def resolve_image(sample: SampleIdentity, image_path: str | Path | None = None) -> ImagePort:
    """Resolve an ``ImagePort`` for ``sample``, falling back to ``PeFileImage`` when possible."""
    if image_path:
        img, _ = open_image(sample, Path(image_path))
        return img
    img, _ = open_image(sample, sample.path)
    return img


def effective_image_base(image: ImagePort | None, sample: SampleIdentity) -> int:
    """Return the runtime allocation base of ``image`` when ASLR relocated the dump,
    falling back to ``sample.base`` when on-disk or unrelocated.

    Windows updates ``OptionalHeader.ImageBase`` in memory when mapping a ``DYNAMIC_BASE``
    image (e.g. ``0x00EF0000`` in a runtime dump vs ``0x00400000`` on disk).
    Using ``sample.base`` against an ASLR-relocated dump silently shifts every absolute VA
    table read and Heaven's Gate target by ``runtime_base - disk_base``.
    """
    if isinstance(image, RegionSetImage) and image.image_base:
        return image.image_base
    if image is not None and not isinstance(image, PeFileImage):
        mz = image.read(0, 0x40)
        if mz and len(mz) >= 0x40 and mz[:2] == b"MZ":
            e_lfanew = int.from_bytes(mz[0x3C:0x40], "little")
            if 0x40 <= e_lfanew < 0x1000:
                pe_hdr = image.read(e_lfanew, 0x40)
                if pe_hdr and len(pe_hdr) >= 0x40 and pe_hdr[:4] == b"PE\x00\x00":
                    magic = int.from_bytes(pe_hdr[24:26], "little")
                    if magic == 0x10B:  # PE32
                        rt_base = int.from_bytes(pe_hdr[24 + 28 : 24 + 32], "little")
                        if rt_base and (rt_base & 0xFFFF) == 0:
                            return rt_base
                    elif magic == 0x20B:  # PE32+
                        rt_base = int.from_bytes(pe_hdr[24 + 24 : 24 + 32], "little")
                        if rt_base and (rt_base & 0xFFFF) == 0:
                            return rt_base
    return sample.base


# Compatibility aliases used across vmplens modules
Sample = SampleIdentity
MemoryImage = ImagePort


def load_sample(path: str | Path) -> SampleIdentity:
    return LiefPe.load(Path(path))


find_entries = discover_entries
cluster_chains = cluster


def classify_block(blk: Block) -> Trait:
    return classify(blk)[0]


@dataclass
class AnalysisContext:
    """Shared single-pass context (O8) avoiding redundant PE parses and section scans."""

    sample: SampleIdentity
    image: ImagePort
    effective_base: int
    result: AnalysisResult
    vm_enters: list[VmInstanceEntry] = field(default_factory=list)
    profile: object | None = None
    _cache_lock: threading.RLock = field(default_factory=threading.RLock, repr=False, compare=False)


def build_context(
    pe_path: str | Path,
    image_path: str | Path | None = None,
    verbose: bool = False,
) -> AnalysisContext:
    p_pe = Path(pe_path)
    p_img = Path(image_path) if image_path else None
    res = analyze(p_pe, p_img, verbose=verbose)
    img = resolve_image(res.sample, image_path)
    eff = effective_image_base(img, res.sample)
    vm_ents = discover_vm_enters(img, res.sample)
    prof_obj = None
    try:
        from . import profiles as _profiles_mod
        prof_obj, _ = _profiles_mod.classify_vmp_version(res.sample, image=img)
    except Exception:
        prof_obj = None
    return AnalysisContext(
        sample=res.sample,
        image=img,
        effective_base=eff,
        result=res,
        vm_enters=vm_ents,
        profile=prof_obj,
    )


def analyze(pe_path: Path, image_path: Path | None = None, verbose: bool = True,
            detect_only: bool = False) -> AnalysisResult:
    sample = LiefPe.load(pe_path)
    res = AnalysisResult(sample=sample, fingerprint=detect(sample))

    if detect_only:
        res.diagnostics.append(
            "detect-only: fingerprint stage complete; runtime stages skipped by request"
        )
        return res

    if not res.fingerprint.is_vmp:
        res.diagnostics.append("fingerprint below threshold; skipping runtime stages")
        return res

    if image_path is None:
        if not res.fingerprint.handler_areas:
            res.diagnostics.append(
                "no runtime image supplied and every VM body is zero-raw on disk: "
                "entry discovery and clustering cannot run (detection only)"
            )
            return res
        # The protected-driver shape: the VM body kept its data on disk, so the
        # file is a legitimate image and no runtime dump is needed for this stage.
        image, how = open_image(sample, sample.path)
        res.convention = how
        res.diagnostics.append(
            "no runtime dump supplied: VM bodies ("
            + ", ".join(res.fingerprint.handler_areas)
            + ") are materialised on disk, so the PE file itself is the image. "
            "These are loader-unmutated bytes -- anything that exists only after the "
            "loader runs still requires a dump."
        )
    else:
        image, how = open_image(sample, image_path)
        res.convention = how

    dump_problems = validate_runtime_dump(image, sample)
    if dump_problems:
        res.diagnostics.extend(dump_problems)
        return res

    res.entries = discover_entries(image, sample)
    if not res.entries:
        res.diagnostics.append("no `nop;jmp` candidates found; check convention and search scope")
        return res

    res.chains = trace_chains(image, sample, res.entries)
    res.clusters = cluster(image, res.chains, arch=sample.arch)
    res.registers = infer_vm_registers(res.clusters)

    blocks_hit = {va for ch in res.chains for va in ch.path}
    res.coverage = measure_coverage(image, sample, blocks_hit, res.fingerprint.vm_bodies)
    if res.coverage.get("coverage_ratio") is not None and res.coverage["coverage_ratio"] < 0.5:
        res.diagnostics.append(
            f"chain walk reaches only {res.coverage['coverage_ratio']:.1%} of the VM body: "
            "handler counts below are a sample, not a census"
        )

    # Permanent capability statement.  Measured on S3: the two VM layers are
    # joined only by register-computed transfers (`push reg;ret` 2435,
    # `jmp reg` 2732, `xchg [esp],reg` 3679), so a static walk cannot build the
    # handler graph no matter how the blocks are seeded.  Users must not read the
    # cluster count as a handler count.
    res.diagnostics.append(
        "static mode cannot build the handler graph: the protected/handler layers "
        "are joined only via indirect transfers (registers resolved at runtime). "
        "Use a dynamic trace (HWBP on the indirect sites) and merge its edges back in."
    )

    ret_rate = sum(1 for c in res.chains if c.end_reason == "ret") / max(1, len(res.chains))
    if ret_rate < 0.5:
        res.diagnostics.append(
            f"ret-termination rate {ret_rate:.1%} is low: the entry signature may be "
            "matched against data, not code"
        )
    return res


def main(argv: list[str]) -> int:
    # section names in packed binaries are arbitrary bytes and will not encode to
    # a legacy console codepage; never let a report crash on its own data
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

    ap = argparse.ArgumentParser(description="generic VMProtect analysis framework")
    ap.add_argument("--pe", required=True, type=Path)
    ap.add_argument("--image", type=Path, default=None)
    ap.add_argument("--json", type=Path, default=None)
    ap.add_argument("--detect-only", action="store_true")
    args = ap.parse_args(argv[1:])

    res = analyze(args.pe, args.image, detect_only=args.detect_only)
    print(res.to_markdown())

    if args.json:
        args.json.write_text(json.dumps(res.to_dict(), indent=2), encoding="utf-8")
        print(f"\nwrote {args.json}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))




