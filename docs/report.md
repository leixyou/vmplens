# VMProtect 3.5 virtualisation: what could be measured, and where it stops

A worked analysis of one VMProtect 3.5 build, written so the negative results are as usable
as the positive ones. Every number here was measured on one sample; every rejected
hypothesis is recorded with the measurement that killed it.

Sample: a 10.4 MB x86 user-mode executable, `.text` + `.vmp0` VM bodies, VM bodies zero on
disk and materialised about 1.2 s after launch.

---

## 1. Summary

| Area | Result |
|---|---|
| Fingerprint | VMProtect 3.5, confidence 1.00, bodies `.text` + `.vmp0` |
| VM entries | 1,392 |
| Distinct handler shapes | 3,617 |
| Classified into named traits | 3,610 (99.8%) |
| Register/memory effect per handler | computed for all shapes |
| Reachable control flow | 8,225 blocks, 6,833 edges, a **forest** with zero cycles |
| Dispatch-site coverage | **36.18%** (1,477 / 4,082) |
| Global virtual instruction pointer | **does not exist in this build** |
| Operand values | **not recoverable** — keys are per location |

The short version: the *structure* is fully mapped, the *semantics* are mapped only as far
as state effects, and the *operands* are out of reach without either runtime edges or a
key-recovery attack on the per-location transforms.

---

## 2. Method

Analysis is static, on a runtime dump rather than the on-disk file, because the protected
sections are all zeros on disk. Four stages:

1. **Fingerprint** — weighted section signals, not section names. A protected driver that
   keeps its VM body on disk scores 0.75; a clean binary scores 0.00.
2. **Entry discovery** — `nop; jmp rel32` sites, with a ret-termination rate as the
   posterior test. The signature alone is weak; on one sample it found 12 entries with an
   8% ret rate, which is correctly reported as untrustworthy rather than as a result.
3. **Chain walking** — follow one successor per block. Chains stop at a return, a
   conditional branch, or an indirect transfer.
4. **Clustering and classification** — group blocks by shape, then assign a trait from the
   instruction sequence.

Two rules keep the output honest: every handler count travels with its coverage, and every
classifier rule carries the measurement that motivated it.

---

## 3. The trait vocabulary

Nineteen traits, arrived at by profiling whatever the previous round failed to classify.

| Trait | Shape | Blocks |
|---|---|---|
| `VLOAD` | `mov reg, [reg+disp]; jmp` | 1,114 |
| `ADDR_ARITH` | `lea reg, [reg+imm]` | 617 |
| `RETADDR_WRITE` | `mov [esp+4], reg` | 470 |
| `VPUSH_IMM` | `mov reg, imm; jmp` | 368 |
| `RETADDR_READ` | `push reg; … mov reg, [esp+4]` | 353 |
| `PUSH_JMP` | `push reg; jmp` | 229 |
| `DISPATCH` | `xchg [esp], reg; jmp` | 185 |
| `JUNK` | dead arithmetic | 176 |
| `VSTACK` | stack-pointer bookkeeping | 28 |
| `FLAGS` | flags materialisation | 21 |
| `VIP_INC` | `lea reg, [reg+1]` | 18 |
| `ALU` | genuine arithmetic | 18 |
| `UNKNOWN` | unclassified | 7 |
| `VPOP` | `pop reg; jmp` | 7 |
| `TERM` | `ret` / `retn` | 2 |
| `ENTRY` | `nop; jmp` | 1 |
| `CMP` | comparison | 1 |
| `PUSH_RET` | `push reg; ret` | 1 |
| `JCC` | conditional branch | 1 |

Sum: 3,617.

Progress on `UNKNOWN` across rounds: **1,876 → 742 → 415 → 21 → 14 → 7**. The last step was not
a new insight but a missing name: every one of the final 21 blocks was `pop reg; jmp`, a
virtual operand pop that simply had no trait.

Compounds — blocks performing two or three operations — are labelled by their dominant
component and marked `(compound)`; the census reports their share (**10.9%**) so the table
is not read as 3,617 clean primitives.

---

## 3A. The vocabulary had to survive a second sample

Everything in §3 was first measured on one x86 build. Two defects only appeared when the
same pipeline was pointed at structurally different targets.

### The classifier was x86-only

A VMP-packed **x64** driver reported **25.5%** unclassified against 0.4% on the x86 builds.
Every one of those blocks was a shape the vocabulary already had — the VLOAD fetch — written
in 64-bit form:

```asm
mov rax, qword ptr [rax + 0x139e9] ; jmp
```

The rules matched `dword ptr` literally. Widening the operand-size group and adding
r-registers to the effect tables took the driver to **4.8%**, with the x86 numbers unchanged
to the cluster.

### The residue was measured the wrong way

After that fix the remaining unclassified blocks *looked* like a long tail: each shape
appeared once or twice. Counting **blocks** instead of shapes said otherwise.

| build | UNKNOWN blocks | of which `mov reg,[sp+slot] ; jmp` |
|---|---|---|
| S3 (x86) | 73 | **54 (74%)** |
| 21104 (x86) | 55 | **48 (87%)** |
| driver (x64) | 22 | 4 (18%) |

That is the read half of the return-address mechanism with its `push` in the preceding block.
The classifier already accepted that split for the **write** half, so refusing it for the read
half was inconsistent rather than deliberate. Adding the rule, with the slot offset pinned to
4/8 so ordinary frame access is not swept in, left:

| build | UNKNOWN clusters | UNKNOWN block share |
|---|---|---|
| S3 | 23 → 16 | → 0.3% |
| 21104 | 14 → 7 | → 0.1% |
| driver | 12 → 9 | → 3.8% |

**Both defects share a lesson:** a classifier's residual error should be weighted by how much
code it covers, not by how many groups it falls into, and a single sample cannot validate a
vocabulary at all.

---

## 4. Four hypotheses that measurement killed

---


Each of these looked like a conventional VM structure. Each was wrong.

### 4.1 The VIP step key is not an opcode

Extracting per-handler step constants invites the reading that they encode instruction
types. Grouped by semantic head, the dominant key accounts for only **2–5%** of cases
(`RETADDR_PATCH` 234 chains → `0x05b51dab` 3%; `ALU` 65 → `0x3eea1621` 5%). The key is
per-location material, i.e. obfuscation.

### 4.2 The `[esp+4]` family is infrastructure, not semantics

One trait until split by chain position:

| position | blocks | shape | meaning |
|---|---|---|---|
| head | 534 | 100% `push` + read | capture the caller's return address |
| middle | 440 | 100% write | write a modified address back |

The VM uses the native return address as a control pointer (`lea edi,[edi+1]` on a value
read from `[esp+4]`, then stored back). Counts are preserved by the split (346 + 421 = 767).

### 4.3 The ALU family was 91% filler

| pattern | blocks |
|---|---|
| lone `not` | 91 |
| lone `bswap` | 78 |
| real arithmetic | ~5 |

Operations target a partial register and the full register is overwritten before the value
is read. Marking that case `JUNK` (only when the discard is provable) took **ALU 191 → 18**.

### 4.4 Push and pop are prologue, not a calling convention

17 of 1,392 chains contain both, and all 17 pair with exact LIFO order — but 308 pushes
against 72 pops is a 4:1 imbalance, `PUSH_JMP` is followed by `VLOAD`/`VPUSH_IMM` (operand
staging), and `VPOP` is preceded by `ENTRY` in 71 of 72 cases (a prologue). The 17 matches
are co-occurrence, not mechanism.

**The pattern across all four:** in this build, what looks like a conventional VM structure
is usually per-location obfuscation or a prologue.

---

## 5. Position within a chain

```
trait            head  middle  tail
RETADDR_READ      534       0     0     strictly prologue
RETADDR_WRITE       0     489     0     strictly mid-chain
PUSH_JMP          284      24     0     mostly prologue
VPOP               71       1     0     almost always prologue
TERM                0       0  1038     always terminates
ADDR_ARITH          1     964     0     always mid-chain
VLOAD              98    1016     0
DISPATCH           43     905   344
```

A virtual instruction therefore has a fixed tail — `VLOAD → ADDR_ARITH → DISPATCH → TERM`
— with the operation in the variable head. Transition counts agree: `DISPATCH>TERM` 842,
`ADDR_ARITH>DISPATCH` 779, `VLOAD>ADDR_ARITH` 741.

---

## 6. Semantics as state effects

Decrypting operands is out of reach, so semantics was approached from the effect on machine
state:

| trait | dominant effect | reading |
|---|---|---|
| `VLOAD` | `r[eax] w[eax] mem[R]` | fetch through its own base register |
| `ADDR_ARITH` | `r[eax] w[eax] mem[-]` | advance that register |
| `RETADDR_READ` | `r[eax,esp] w[eax] mem[R]` | read the return slot |
| `RETADDR_WRITE` | `r[eax,esp] w[eax] mem[W]` | store it back |
| `VPOP` | `r[-] w[eax]` | pure write |

### There is no global virtual instruction pointer

Register usage is flat across seven general registers (`eax` 1452 reads, `esi` 947,
`ebp` 884, `ecx` 809, `edi` 769, `edx` 752, `ebx` 716) — there is no dominant pointer.

Within a chain, the `VLOAD` base register and the `ADDR_ARITH` target are the same in
**824 of 834 chains (98.8%)**; the 10 exceptions are partial-register spellings. Between
handlers, the register changes.

**Each handler carries its own pointer register, rotated per location** — the same design as
the per-location keys. Any devirtualiser that assumes one register holds the virtual IP
will mis-track every address.

---

## 7. Why coverage stops at 36%

The obvious explanation — bad seeding — was tested and rejected. Scanning raw bytes for
branch opcodes produced **566,506 seeds** and lifted the ratio to **95%**, while every chain
in it was built on misaligned bytes. A metric that rises as the data degrades is recorded
here as rejected, not quoted as an achievement.

The plausible structural explanation — that the walk stops at conditional branches — was
tested properly with a worklist traversal following both sides of every static `jcc`:

| method | coverage | blocks |
|---|---|---|
| entry chains | 36.18% | 8,219 |
| byte-scan seeding | 93.12% | 55,486 (rejected) |
| CFG traversal | **36.18%** | **8,225** |

Six more blocks. The hypothesis was wrong.

The real reason is structural: the reachable graph is a **forest** — 8,225 blocks, 6,833
edges, 1,392 roots, `edges = blocks - roots` exactly, no node with two predecessors, no
cycles. Every static path is a unique straight line; loops and joins all live behind
`xchg [esp],reg`, which transfers to an address that exists only on the virtual stack.
**There is no static edge into the remaining 64% — an absent edge, not a missed one.**

---

## 8. What this means for building a devirtualiser

1. **Do not model a single virtual IP register.** This build rotates it per handler.
2. **Do not read semantics out of the step keys.** They are per-location.
3. **Expect filler.** Roughly 5% of blocks are dead arithmetic; treating them as operations
   builds an instruction stream out of noise.
4. **Report coverage with every count.** The reachable subgraph is a third of the body, and
   the missing part is not reachable statically at all.
5. **Profile the unclassified set before writing rules for it.** Twice, what looked like
   chaos was a handful of recurring compositions.

---

## 9. Limits of this work

**Established:** fingerprinting, entry discovery, chain walking, handler clustering, a
19-trait vocabulary at 99.6% coverage, per-handler state effects, the register-rotation
result, the forest structure, and a proof that static coverage cannot exceed ~36% here.

**Not established:** operand values, instruction semantics beyond effects, and any
control-flow structure inside the indirect dispatch. The IR produced is a set of 1,392
straight-line traces — a shape listing with a graph attached, not a program.

**Not attempted:** runtime edge recovery. Inline hooks in the protected image are
integrity-checked, and a dynamic tracer was observed to terminate the process; hardware
breakpoints under an external debugger remain an untested option.

---

## 10. Reproducing

```bash
pip install -e .

vmplens detect     SAMPLE.exe
vmplens census     SAMPLE.exe --image dump.bin
vmplens entries    SAMPLE.exe --image dump.bin
vmplens traces     SAMPLE.exe --image dump.bin --out out/traces
vmplens cfg        SAMPLE.exe --image dump.bin --out out/cfg
vmplens semantics  SAMPLE.exe --image dump.bin --out out/sem
vmplens vjcc       SAMPLE.exe --image dump.bin
vmplens resolve    SAMPLE.exe --image dump.bin --limit 50
vmplens lift       SAMPLE.exe --image dump.bin --at 0x4EB1EB
vmplens mechanisms SAMPLE.exe --image dump.bin
vmplens vmt        SAMPLE.exe --image dump.bin --slot 0x50
vmplens devirt     SAMPLE.exe --image dump.bin --at 0x146601 --steps 64
vmplens xrefs      SAMPLE.exe --image dump.bin --query "CreateFile|operator new"
```

`dump.bin` must be taken after the packer materialises the image; `vmp_validate_dump`
refuses a dump that still contains the on-disk zeros.  For protected kernel drivers whose
VM bodies are materialised on disk, `--image` may be omitted on every command.

---

## 11. Five-Stage Semantic Engine & Source-Aligned Mechanisms (M1–M11)

While single-block register read/write bags (`Effect`) proved that VIP is rotated per
handler, they could not recover the concrete target of an import stub, strip multi-block
dead mutations, or distinguish a `VNOR` gate from an `VLOAD_MEM8` dereference.  Cross-referencing
the VMProtect 3.5.1 compiler (`core/intel.cc`, `core/processors.cc`) against the empirical
reverse-engineering corpus motivated the five-stage semantic pipeline now in `vmplens`:

1. **Stage 0 (`scan_vm_mechanisms` / `vmplens mechanisms`)**:
   Detects `vtClassic` (switch-table dispatch) vs `vtAdvanced` (4B signed relative offset +
   `add jmp_reg, reg; jmp jmp_reg`, with `movsxd` on x64) (M2), bytecode `backward_direction_`
   (M3), x64 `[rsp]` half-word rolling key updates (M5), `check_stack` shared tail anchors
   (`cmp vsp, reg; ja ...; cld; rep movsb`) (M6), `VM_ENTER`/`VM_EXIT` `registr_order_`
   context frames (M7), salted `VCRC32` integrity loops (M8), inline `syscall` and WOW64
   `ljmp 0x33:...` Heaven's Gate 64-bit bridges (M9), and 4KB page materialisation profiles (M10).
2. **Stage 1 (`chain_liveness` / `clean_insns`)**:
   Cross-block backward register and `EFLAGS` liveness analysis that strips `SELF_NOP`
   (`xchg r, r`, `lea r, [r+0]`), `DEAD_WRITE` (partial and full register mutations killed
   before any read), and `DEAD_FLAG` (`cmp`/`test`/`bt` whose flags are clobbered before
   any consumer).
3. **Stage 2 (`resolve_stub_chain` / `vmplens resolve` + `vmplens/namer.py`)**:
   Abstract interpreter over registers and a symbolic stack frame supporting all four VMP
   import/relocation stub variants (`intel.cc:21135–21252`): `CALL_STUB`,
   `PREFIX_SPLIT_CALL_STUB`, `TAIL_JMP_STUB`, and `DATA_MOV_STUB` (`is_mov_command`,
   `mov reg, [IAT]` without `xchg [esp], reg`), plus M4 `IntelObfuscation` scratch-stack
   rewrites and `call+add [esp]+ret` pseudo-call jumps (`roUseAsJmp`).
4. **Stage 3 (`lift_handler` / `vmplens lift`)**:
   Symbolic execution over cleaned handler chains classifying 18 source-aligned VMP handler
   archetypes (`VNOR`, `VNAND`, `VADD`, `VLOAD_MEM8/16/32/64`, `VSTORE_MEM`, `VLOCK_MEM`,
   `VREG_LOAD`, `VREG_STORE`, `VPUSH_IMM`, `VSTACK_CHECK`, `VM_ENTER`, `VM_EXIT`,
   `VCRC32`, `VSYSCALL`, `VRDTSC`, `VCPUID`, etc.).
5. **Stage 4 (`extract_addr_chain` / `eval_addr_chain`)**:
   Extracts and inverts the 10-operator `ValueCryptor`/`OpcodeCryptor` algebra (`add`, `sub`,
   `xor`, `inc`, `dec`, `bswap`, `rol`, `ror`, `not`, `neg`) in $\mathbb{Z} / 2^w \mathbb{Z}$.
6. **C++ VMT Hybrid Analyzer (`vmplens/vmt.py` / `vmplens vmt` — M11)**:
   Validates candidate VMTs (rejecting Round 34 false VMTs where code bytes like `55 8B EC`
   are misread as pointers), classifies virtual methods into 8 archetypes, reconstructs
   `__thiscall` `[ecx/rcx + disp]` object field layouts, parses surgical `vmt_funcs.bin`
   dumps, and scans executable sections for conditional `jcc -> call [reg + slot]` decision gates.


---

## 12. Phase 2 Optimizations (O1–O8): Multi-VM Devirtualization, Bit-Slice AST & Bidirectional Xrefs

1. **Multi-VM `VM_ENTER` Discovery (`core.discover_vm_enters` & `semantics.analyze_vm_entry` — O1)**:
   Locates `push <imm32_key>; call/jmp <entry_command_>` hubs across multi-VM binaries
   (including embedded 64-bit sub-VMs reached via WOW64 `0x33` Heaven's Gate bridges),
   strictly rejecting MSVC `__SEH_prolog4` (`fs:[0]`/`gs:[0]`) and standard C++ prologues.
2. **Static Bytecode Stream Devirtualizer (`vmplens/devirt.py` / `vmplens devirt` — O2)**:
   Executes `entry_command_ -> init_command_` and steps through encrypted `vtAdvanced` /
   `vtClassic` bytecode streams statically, tracking rolling sub-register `crypt_reg`
   updates, mapping VM scratch offsets back to native entry registers (`vreg_initial_map`),
   and stopping honestly on `VM_EXIT` or data-dependent `VJCC`/`VJMP` branches.
3. **x64 `[rip ± disp32]` & Pre-Loader Stub Guard (`semantics.resolve_stub_chain` — O3)**:
   Supports RIP-relative IAT table addressing on x64 drivers and marks uninitialised
   on-disk `PeFileImage` slots as `PRE_LOADER_*` rather than emitting pre-loader ciphertext VAs.
4. **Bit-Level Symbolic AST & De Morgan Simplification (`SymExpr` / `simplify_sym` — O4)**:
   Preserves sub-register bit slices (`[7:0]`, `[15:8]`, `[15:0]`) across partial writes and
   simplifies universal `VNOR`/`VNAND` compositions via De Morgan laws (`~(~a & ~b) -> (a | b)`).
5. **KnownDLL Priority, API-Set Mapping & `dbghelp` C++ Demangling (`namer.py` — O5)**:
   Prioritizes `SysWOW64`/`System32` for Windows KnownDLLs, maps `api-ms-win-crt-*` to
   `ucrtbase.dll`, and demangles MSVC C++ symbols via `dbghelp!UnDecorateSymbolName`.
6. **Surgical Dump ASLR Base Inference (`vmt.infer_funcs_dump_base` — O6)**:
   Infers the independent 64 KB ASLR session base of `vmt_funcs.bin` dumps via code-section
   machine-code prefix matching and RVA voting.
7. **Whole-Binary Bidirectional Cross-Reference Graph (`vmplens/xrefs.py` / `vmplens xrefs` — O7)**:
   Connects unpacked `.text` functions and VMT virtual methods to decrypted VMP import stubs
   and virtualized `VM_ENTER` hubs with regex `query` filtering.
8. **Shared Single-Pass `AnalysisContext` (`core.build_context` — O8)**:
   Eliminates redundant PE/image passes (~8x speedup on `vmplens semantics`) and excludes
   confirmed IAT relocation stubs from VM handler archetype histograms.
