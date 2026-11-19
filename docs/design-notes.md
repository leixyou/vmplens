# Design notes

Why the classifier and the reports look the way they do. Each rule exists because a
measurement showed a large unexplained group; several exist because a previous rule was
wrong.

---

## 1. Coverage is part of every handler number

`coverage_ratio` = dispatch sites reached by the walk / dispatch primitives in the VM body.

On the reference sample it is **0.3618** (1477 / 4082). The unreached part is not random:
`xchg [esp], reg; jmp` transfers control to an address held on the *virtual* stack, which
does not exist until the VM runs. A static walk therefore cannot close those edges.

Consequence: any handler count is a sample of the reachable subgraph. Reporting the count
without the ratio would describe a sample as a census, so the ratio is emitted next to it
and the CLI prints a warning whenever it is below 1.0.

---

## 2. Dump validation before analysis

A dump taken before the packer's loader runs parses perfectly and contains nothing. That
failure mode is dangerous precisely because it is silent: the analysis succeeds and returns
zeros confidently.

Detection: `.text` entropy < 0.01, or VM-body entropy < 1.0 → not materialised.

---

## 3. The trait vocabulary, and where each entry came from

| Trait | Shape | Why it exists |
|---|---|---|
| `ENTRY` | `nop; jmp rel32` | VM instruction entry; a single signature cannot be trusted, so the ret-termination rate is reported alongside |
| `TERM` | `ret` / `retn` | terminates a chain |
| `DISPATCH` | `xchg [esp], reg; jmp` | the control transfer itself; successor is runtime-only |
| `VIP_INC` | `lea reg, [reg + 1]` | virtual instruction pointer step |
| `ADDR_ARITH` | `lea reg, [reg + imm]`, imm ≠ 1 | address arithmetic; the immediates are the VIP step keys |
| `PUSH_JMP` | `push reg; jmp` | stages a virtual operand, leaves through a direct jump |
| `PUSH_RET` | `push reg; ret` | returns into the VM |
| `RETADDR_PATCH` | `push reg …` plus a read of `[esp+4]` | rewrites the caller's return address; read and write halves usually sit in different blocks |
| `VSTACK` | stack-pointer manipulation | virtual stack bookkeeping |
| `VLOAD` | `mov reg, [reg + disp]; jmp` | virtual operand fetch |
| `VPUSH_IMM` | `mov reg, imm; jmp` | constant into a VM register |
| `ALU` `CMP` `FLAGS` `JCC` | — | data operations and virtual flags |
| `UNKNOWN` | — | the work queue |

`RETADDR_PATCH` deserves a note: the `[esp + 4]` operand *after* a `push` is the caller's
return address, not an argument. Treating it as an argument makes the whole family look
like ordinary stack traffic.

---

## 4. Two precedence bugs, both real

Rules are evaluated in order, and a broad rule placed too early silently steals blocks from
a more specific one. Both occurrences were caught by measuring trait counts before and
after a change, not by reading the code.

**First (44 blocks).** `VLOAD` (`mov reg,[reg+disp]; jmp`) was added before the `xchg`
check. Blocks that both load and dispatch were taken by `VLOAD`, so `DISPATCH` fell from
187 to 143. Fix: a block containing `xchg [esp]/[rsp]` is a dispatch, full stop.

**Second (4 blocks).** The retaddr-write rule (`mov [esp+4], reg; …`) has the same problem
for the rare block that writes the return slot *and* swaps the stack top. Same guard.

Both are now pinned by unit tests (`test_dispatch_beats_vload`,
`test_dispatch_beats_retaddr_write`), because the next broad rule will be added by
someone reading the code and not the history.

---

## 5. Control transfers are not operands

The first version of the IR aggregates collected every immediate in a block, including the
target of the trailing `jmp`. Jump targets then appeared among the VIP step keys
(`0x4DA614`, `0x522326`). They are addresses, not arithmetic constants, and are now
excluded and reported through the successor column instead.

---

## 6. The vJCC idiom is per-sample, and the learner refuses when unsure

A virtual conditional jump is detected reliably by one thing: a chain that terminates at a
`jcc@<addr>`. The chain stops there because the successor depends on a virtual condition.

The *encoding* around it, however, is build-specific, measured across samples:

| Sample | encoding | candidates | recall against ground truth |
|---|---|---|---|
| driver A | `ja` + `dec eax; mov reg,esp` | 23 | 8/8 |
| build B | `ja` + `mov reg,esp` | 11 | 5/5 |
| build C | `jb`/`jp` + unrelated bytes | 2 | **0/9** |

A single hardcoded signature does not transfer. What transfers is the *procedure*: read the
idiom off the ground-truth sites, then extend.

`learn_vjcc_idiom` requires a dominant pair (share ≥ 0.5). Build C produced eight sites with
eight different pairs; without the guard the learner extrapolated to **2136 candidates**,
which is noise. With the guard it refuses and returns only confirmed sites.

The note from that refusal distinguishes *too few sites* from *sites disagree* — an earlier
version reported "sites disagree (dominant share 1.0)", which is self-contradictory.

---

## 7. VM register inference is a candidate list

`infer_vm_registers` returns counts, not a verdict: `(('eax', 86), ('edx', 43), ('ecx', 38))`
means three registers are each consistent with the VIP role in many blocks. The tool
reports the evidence and lets the caller decide, because guessing wrong makes every
downstream address computation wrong while still producing plausible output.

`esp` is excluded from VIP/VSP candidates: it is the native stack pointer and always looks
like the most-used register.

---

## 8. The VIP step key is not an opcode

After extracting the per-handler step constants it is tempting to assume they encode the
virtual instruction type — that would hand over an opcode table for free. Measured on the
reference sample, that is false.

Grouping every chain by its semantic head (the first shape after `ENTRY`), the most common
step key accounts for only **2–5%** of cases within each head:

| semantic head | chains | most common key | share |
|---|---|---|---|
| `RETADDR_PATCH` | 234 | `0x05b51dab` | 3% |
| `UNKNOWN` | 179 | `0x14fc2841` | 4% |
| `PUSH_JMP` | 121 | `0x24d814da` | 2% |
| `ALU` | 65 | `0x3eea1621` | 5% |

The reverse view shows apparent correlations, but only on keys with 7–14 samples
(`0x05b51dab` → `RETADDR_PATCH` 100%, n=8) — small-sample artefacts, not structure.

Conclusion: the step key is **per-location** material, i.e. obfuscation, not encoding. Any
devirtualiser that reads semantics out of the key will produce confident nonsense.

---

## 9. A virtual instruction has a fixed tail

Per-entry traces show that 1,388 of 1,392 chains complete, and their shape is stable:

```
ENTRY > [variable semantic head] > VLOAD > ADDR_ARITH > DISPATCH > TERM
```

Transition counts confirm the tail is not coincidence:

```
DISPATCH   > TERM         842
ADDR_ARITH > DISPATCH     779
VLOAD      > ADDR_ARITH   741
```

Reading: fetch the virtual operand, advance the virtual instruction pointer, transfer
control, return — four handlers of overhead per virtual instruction, with the operation in
the variable head. This is the useful structural fact the traces produced: it says *where
semantics can live* (the head, and what `VLOAD`/`ALU` actually compute) and where it cannot
(the tail is boilerplate).

Four chains remain partial, three of which stop at a dispatch; they are marked
`[partial: ...]` in the listing rather than being reported as complete.

---

## 10. The `[esp+4]` family is two mechanisms, not one

It was a single trait (`RETADDR_PATCH`) for several rounds, on the grounds that all its
members touch the caller's return slot. Splitting it by position in the chain showed that
was conflating two jobs:

| position | blocks | sub-shape | meaning |
|---|---|---|---|
| head (index 1) | 534 | **100% `push` + read** | capture the caller's return address |
| middle | 440 | **100% write** (+`imm` 85.5%) | write a modified address back |

The disassembly makes the mechanism explicit — the VM treats the native return address as
a control pointer and does arithmetic on it:

```asm
54326F  push esi
543276  mov  esi, dword ptr [esp + 4]      ; capture
4ACE9C  push edi
4ACE9D  mov  edi, dword ptr [esp + 4]
4ACEA1  lea  edi, [edi + 1]                 ; adjust
843701  lea  edx, [edx + 1]
843704  mov  dword ptr [esp + 4], edx       ; write back; the following ret lands elsewhere
```

After the split the traces read as a mechanism instead of a stutter:

```
before:  ENTRY > RETADDR_PATCH > VIP_INC > RETADDR_PATCH > VLOAD > …
after:   ENTRY > RETADDR_READ  > VIP_INC > RETADDR_WRITE > VLOAD > …
```

Counts are preserved (`346 + 421 = 767`, the old combined total), so nothing was lost in the
split — it only stopped reporting two different things under one name.

**Interpretation:** this family is *infrastructure*. It moves control, it does not compute
the virtual instruction's operand. Devirtualisation effort should therefore go to the other
heads (`ALU`, `PUSH_JMP`, `VPUSH_IMM`, `VLOAD`) rather than into decoding this one.

---

## 11. The ALU family was 91% filler

ALU looked like the place instruction semantics would live: the only large family doing
arithmetic rather than moving control. Profiling it by operation multiset said otherwise.

| operation pattern | blocks |
|---|---|
| a lone `not` | 91 |
| a lone `bswap` | 78 |
| `not`/`bswap` combinations | ~19 |
| real arithmetic (`add`/`sub`/`rol`/`dec`/`xor`/`neg`) | ~5 |

The disassembly explains why:

```asm
1477CF  push eax
1477D0  not  ax              ; partial register
1477D3  movsx eax, sp        ; unrelated reassignment
1477D6  mov  eax, 0x1053455  ; result discarded
```

The operation targets a partial register and the full register is overwritten before the
value is ever read. These are pattern-breakers, not computations.

The classifier now marks that case `JUNK`, but only when the discard is provable: an
arithmetic instruction whose destination family is written again before being read as a
source. Two refinements were needed, both forced by measurement:

1. Requiring `mov reg, imm` directly missed cases where an unrelated reassignment sat in
   between (`movsx eax, sp`), leaving 113 blocks as ALU.
2. Single-operand consumers (`push eax`) had to be treated as reads, or a result pushed to
   the virtual stack would have been written off as dead.

After both: **ALU 191 → 18**, JUNK 176. In other words 91% of what the census called
arithmetic was filler — a correction that matters because a devirtualiser that treats junk
as operations builds an instruction stream out of noise.

The same lesson applies to `UNKNOWN` (415 blocks): before writing rules for it, profile it.
Round 2 did exactly that and found the bulk was a recurring `mov reg, [reg+disp]` fetch, not
chaos.

---

## 12. UNKNOWN is a long tail of compositions, then a missing name

After the ALU correction the unclassified set was 415 clusters across 336 skeletons, with
the largest group only 12 members. Profiling it showed the shapes were no longer chaos but
*compositions* — one block performing two or three operations that each already had a name:

```asm
push eax ; mov eax, 0xf947a4 ; mov eax, [eax + 0x1e75af] ; jmp
lea edx,[edx+1] ; mov [esp+4],edx ; mov edx,0xf22bf6 ; jmp
```

A single-trait classifier cannot describe that, and every earlier rule anchored on the
*first* instruction, so a leading `push` hid the rest.

Two changes, in this order:

1. **Compound fallbacks** at the very end of the chain, after every specific rule has had
   its chance: if the block contains a `mov reg,[reg+disp]` idiom, or writes `[esp+4]`, or
   loads a constant, it is labelled by that component and the reason keeps the word
   `compound`. Result: **415 → 21**.
2. **VPOP**. Of the last 21, every one was `pop <reg> ; jmp` — a virtual operand pop, a
   genuine primitive that simply had no name. Result: **21 → 14**.

Final: **UNKNOWN 14 of 3617 (0.4%)**, against 1,876 at the start of this work.

### The honesty cost, stated in the output

Compounds are labelled by their dominant component, which means a `VLOAD` count now mixes
clean fetches with fetch-plus-push blocks. That is why `census` prints:

```
compounds   : 394 (10.9%) -- blocks doing two or three operations, labelled by dominant component
```

and the reasons carry `(compound)`. Without that line the trait table would read as 3,617
clean primitives, which is not what the walk found.

### What this does *not* buy

Classification is not semantics. Knowing that 1,114 blocks are VLOAD tells you where
operands are fetched, not what a given instruction computes. The remaining work is the
decryption of those fetches, which the coverage ceiling (36%) already caps.

---

## 13. The coverage ceiling is real: a static shortcut was tried and rejected

Coverage sits at 36.2% of dispatch sites. The tempting explanation is "the walk is seeded
badly", so that was tested rather than assumed.

### The rejected shortcut

Scanning raw bytes for `E9`/`E8`/`0F 8x` and walking from every apparent target produced
**566,506 seeds and 55k+ blocks**, lifting the ratio to **95%**. It is meaningless: almost
every seed lands mid-instruction, so the chains are built on misaligned bytes. A metric that
rises while the underlying data degrades is worse than no metric, and this is why the number
is recorded here as rejected rather than quoted as an achievement.

### The real test

`trace_cfg` does a worklist traversal that follows **both** sides of a static conditional
branch — the thing the original walk refused to do, and the most plausible reason for the
ceiling. Result:

| method | coverage | blocks |
|---|---|---|
| entry chains (baseline) | 36.18% | 8,219 |
| byte-scan seeding | 93.12% | 55,486 (rejected) |
| **CFG traversal** | **36.18%** | **8,225** |

The CFG traversal reaches **six** more blocks. The hypothesis was wrong: conditional
branches are not the bottleneck.

### Why, structurally

The reachable graph is a **forest**: 8,225 blocks, 6,833 edges, 1,392 roots — and
`edges = blocks - roots` exactly. No node has two predecessors, no node has more than two
successors, and there are **zero cycles**.

So every statically reachable path is a unique straight line. Loops, joins and dispatch all
live behind `xchg [esp],reg`, which transfers to an address that exists only on the virtual
stack. There is no static edge into the remaining 64% of the body — not a missed edge, but
an absent one.

A test pins the property (`test_cfg_is_a_forest_on_the_sample`) so a future change that
silently introduces cycles in the static graph is caught.

### Consequence for the IR

The reachable IR is a set of 1,392 straight-line traces, which is what `traces` emits. Any
IR that needs control-flow structure beyond that requires runtime edges, and runtime
instrumentation on this target is separately blocked (inline patching of the protected image
is integrity-checked; the tracer kills the process).

---

## 14. Semantics from effects: there is no global VM instruction pointer

Decrypting operands is out of reach (the keys are per-location noise), so semantics was
approached from the other direction: **the effect of a handler on machine state** — which
registers it reads, which it writes, whether it touches memory.  The mnemonic/operand
strings the framework already stores are enough for that.

Measured over 3,617 clusters:

| trait | dominant effect | reading |
|---|---|---|
| `VLOAD` | `r[eax] w[eax] mem[R]` (x266) | fetch through its own base register |
| `ADDR_ARITH` | `r[eax] w[eax] mem[-]` (x180) | advance that register, no memory |
| `RETADDR_READ` | `r[eax,esp] w[eax] mem[R]` (x80) | read the return slot into the register |
| `RETADDR_WRITE` | `r[eax,esp] w[eax] mem[W]` (x50) | store it back through `esp` |
| `VPOP` | `r[-] w[eax]` (x18) | pure write: a genuine pop |
| `JUNK` | `r[eax] w[eax] mem[-]` (x22) | indistinguishable from ADDR_ARITH, as expected for filler |

### The register count is flat

Register usage across all handlers:

```
most_read     esp 2691 | eax 1452 | esi 947 | ebp 884 | ecx 809 | edi 769 | edx 752 | ebx 716
most_written  eax 1101 | esi 706  | ebp 646 | ecx 565 | edi 545 | edx 495 | ebx 482
```

Seven general registers with comparable weight. There is no dominant pointer register, which
is why `infer_vm_registers` keeps returning several *candidates* and refusing to pick one —
that is not a weakness in the inference, it is the VM.

### Rotation is per location, not per chain

Within a chain, the `VLOAD` base register and the `ADDR_ARITH` target register are the same
in **824 of 834 chains (98.8%)**; the 10 exceptions are partial-register spellings of the
same register (`si`/`esi`, `ah`/`eax`, `bp`/`ebp`).

So a handler's pointer register is stable *inside* the handler, and changes *between*
handlers:

```
eax/eax x204   esi/esi x137   ebp/ebp x118   ecx/ecx x99
edi/edi  x90   ebx/ebx  x90   edx/edx  x86
```

**This build has no global virtual instruction pointer.** Each handler carries its own
pointer register, rotated per location — the same design as the per-location VIP keys, and
the same reason a single-register model of the VM fails.

### What this buys

It converts the register inference from a candidate list into a measured statement, and it
tells a devirtualiser that any design that assumes one physical register holds the virtual
IP will mis-track every address. Semantics beyond this (what a given `VLOAD` actually
fetches) still needs the operand values.

---

## 15. PUSH_JMP and VPOP are prologue operations, not a calling convention

The natural guess was that the 308 `PUSH_JMP` blocks and the 72 `VPOP` blocks form a
call/return pair: stage a value on the virtual stack, later pop it back. Tested inside
chains, the pairing holds *perfectly wherever it occurs*:

```
chains containing both: 17 of 1,392
  registers intersect : 17 (100%)
  exact LIFO order    : 17 (100%)
```

Seventeen perfect matches in 1.2% of chains is not a mechanism, and two further
measurements explain why the guess was wrong.

**The counts do not balance.** 308 pushes against 72 pops is a 4:1 ratio; a calling
convention would be roughly symmetric.

**The positions are wrong.** `PUSH_JMP` is followed by `VLOAD` (156) or `VPUSH_IMM` (75) —
it is staging an operand, not building a frame. `VPOP` is preceded by `ENTRY` in 71 of 72
cases — it is a chain prologue, so its pop happens *before* anything could have pushed.

Prologue, not return:

```
trait            head  middle  tail
RETADDR_READ      534       0     0     strictly prologue
RETADDR_WRITE       0     489     0     strictly mid-chain
PUSH_JMP          284      24     0     mostly prologue
VPOP               71       1     0     almost always prologue
TERM                0       0  1038     always terminates
ADDR_ARITH          1     964     0     always mid-chain
```

That table is now part of the tool (`traces` emits `trait_positions`), because it settled
two separate questions — the RETADDR split and this one — and the next such question should
not need a bespoke script.

**Rejected:** a push/pop calling convention in the reachable subgraph. The 17 LIFO chains
are co-occurrence, not mechanism.

This is the fourth hypothesis of its kind that measurement has killed (per-location keys,
`RETADDR_PATCH` as semantics, `ALU` as semantics, push/pop pairing). The pattern is
consistent: in this build, what looks like a conventional VM structure is usually
per-location obfuscation or a prologue.

---

## 16. Generality: the classifier was x86-only, and one probe found it

Everything had been measured on one x86 build. Running the full pipeline against an x64
VMP-packed driver exposed a defect immediately:

| sample | arch | UNKNOWN share (before) |
|---|---|---|
| build 21104 | x86 | 0.4% |
| build S3 | x86 | 0.7% |
| VMP-packed driver | **x64** | **25.5%** |

Every one of those blocks was the same shape the classifier already knew — the VLOAD fetch —
just written in 64-bit form:

```asm
mov rax, qword ptr [rax + 0x139e9] ; jmp     x10
mov rbx, qword ptr [rbx + 0xba26]  ; jmp     x7
```

The trait rules matched `dword ptr` literally, so an x64 handler was invisible. Widening the
operand-size group and adding r-registers to the effect tables took the driver from **25.5%
to 4.8%** unclassified, with the x86 numbers unchanged to the cluster (983 and 1,114 VLOAD
respectively).

Three lessons, all cheap to act on:

1. **A single sample cannot validate a classifier.** The defect was invisible until a
   different architecture was tried, and no amount of extra rules on x86 would have found it.
2. **Spelling is not semantics.** `mov eax,[eax+d]` and `mov rax,[rax+d]` are the same
   handler; only the register width differs.
3. **The generality claim needs a probe, not a promise.** It is now a script
   (`test_generality.py`) that runs the pipeline on three structurally different samples and
   reports which stages raised — currently zero.

---

## 17. The UNKNOWN residue was one missing mechanism, not a tail

After the x64 fix the remaining unclassified blocks looked like a long tail: each shape
appeared once or twice. Counting **blocks** rather than shapes told a different story.

| build | UNKNOWN blocks | of which `mov reg,[sp+slot] ; jmp` |
|---|---|---|
| S3 (x86) | 73 | **54 (74%)** |
| 21104 (x86) | 55 | **48 (87%)** |
| driver (x64) | 22 | 4 (18%) |

That shape is the read half of the return-address mechanism with the `push` in the preceding
block. The classifier already accepted that split for the **write** half — a block whose only
content is `mov [esp+4], reg` was labelled `RETADDR_WRITE` — so refusing it for the read half
was simply inconsistent.

The rule pins the slot offset to 4 (x86) / 8 (x64) so ordinary frame accesses are not swept
in, and a test asserts that `[esp + 0x40]` stays unclassified.

Result:

| build | UNKNOWN clusters | UNKNOWN block share |
|---|---|---|
| S3 | 23 → **16** | → 0.3% |
| 21104 | 14 → **7** | → 0.1% |
| driver | 12 → **9** | → 3.8% |

**The lesson is about how the residue was measured.** Counting distinct shapes said "tail";
counting blocks said "one mechanism, 87% of the residue". A classifier's remaining error
should always be weighted by how much code it actually covers, not by how many groups it
falls into.

---

## 18. Why per-block effects were not enough: the Five-Stage Semantic Engine (M1–M11)

Per-block `Effect` (`r[...] w[...] mem[...]`) established a key negative theorem (§14: no
global VIP register), but it hits four hard walls in day-to-day reverse engineering:

1. **Cross-block dead code**: VMP's `IntelObfuscation` spreads a dead mutation chain across
   a `jmp` boundary (`mov edx, imm; add edx, 5; bswap dx` in block A, overwritten by
   `mov edx, [esp+4]` in block B). Single-block `_dead_arith` cannot see across the edge.
   Stage 1 (`chain_liveness`) runs backward dataflow over the concatenated block chain,
   tracking both register liveness and `EFLAGS` liveness (`DEAD_WRITE`, `SELF_NOP`,
   `DEAD_FLAG`).
2. **Four import stub variants, one without `xchg [esp], reg`**: In `core/intel.cc:21135–21252`
   (`CompileImportToVM`), `CALL_STUB`, `PREFIX_SPLIT_CALL_STUB`, and `TAIL_JMP_STUB` all place
   the decrypted API address on top of the stack before `ret` / `ret 4`. The fourth variant —
   `is_mov_command` (`DATA_MOV_STUB`, encrypting `mov reg, [IAT]`) — **never executes
   `xchg [esp], reg`**. It adjusts the caller's return address by `+(c-5)` and returns directly
   to the caller with the decrypted API pointer in `dest_reg`. Any resolver that anchors on
   `xchg [esp], reg` misses 100% of indirect IAT register loads. Stage 2 (`resolve_stub_chain`)
   tracks table-derived registers alongside the symbolic stack and resolves all four variants.
3. **18 handler archetypes and the Round 50 `0x4EB1EF` `VLOAD_MEM8` lesson**: Without symbolic
   lifting, a crashing instruction like `mov eax, [edi]; movzx dx, byte ptr [eax]` at `0x4EB1EF`
   looks like a business table loop with `edi` holding a struct pointer. Stage 3 (`lift_handler`)
   lifts the cleaned chain symbolically and recognizes it immediately as `VLOAD_MEM8` (`cmReadMem`
   8-bit), where `edi` is `VSP` and `0x74` is an address popped off the virtual stack (`NULL + 0x74`).
4. **C++ VMT hybrid analysis and the Round 34 false-VMT lesson**: In hybrid binaries (such as
   VMP Ultra where outer C++ orchestration calls virtual methods that bridge into `.vmp0`),
   reading dwords at a candidate address in `.text` can misinterpret function prologue bytes
   (`55 8B EC ...` → `0x08148BEC`) as a pointer table. `vmplens/vmt.py` (`validate_vmt_table`)
   explicitly checks for code-prologue prefixes, section executability, and target prologue
   density before classifying methods or reconstructing `__thiscall` `[ecx/rcx + disp]` field layouts.
