# Runtime tracing: what blocks it, and how to proceed manually

The analysis in this repository is static. This note records the one measurement that
determines whether runtime edges are obtainable at all, and the manual procedure that
follows from it.

## Measured: the debug registers are scrubbed

An external debugger attaches without trouble. A control run and a debugged run both exit
at ~8 s with code 0, so the protection does not kill a debugger.

Hardware breakpoints are the attractive mechanism because they leave the image
byte-identical — there is nothing for an integrity check to see. They do not work:

```
t=0.6s  armed DR0=0x0101AE5E on 5 threads     (target.exe+0x12AE5E, known to execute at ~2.4 s)
t=1.1s  DR0 readback=0x00000000  DR7=0x00000000
t=1.2s  DR0 readback=0x00000000  DR7=0x00000000
```

The registers are zeroed within about half a second of being written. That is why every
hardware breakpoint attempt reported zero hits at an address that provably executes — the
breakpoint was not in place by the time the code ran.

Consequently the remaining 64% of the VM body cannot be reached from the static side, and
runtime edges require suppressing the scrubber first.

## Manual procedure with ScyllaHide and WinDbg

The hook library is present under the analysis toolkit. Its CLI injector takes the process
id with a `pid:` prefix, and `nowait` is required or it blocks until the target exits:

```
InjectorCLIx86.exe pid:<PID> HookLibraryx86.dll nowait
```

Order matters: start the target, inject, *then* attach. Injecting while a debugger has the
process stopped leaves the injector's remote thread suspended and the call times out.

Then, in WinDbg:

```
# hardware execution breakpoint at a dispatch site
ba e 1 Mrt!0x151570
# or by absolute address once the module base is known
ba e 1 <base>+0x151570
```

Choose the address from `vmplens cfg` output: any block whose trait is `DISPATCH`. The tail
`VLOAD → ADDR_ARITH → DISPATCH → TERM` means a dispatch site is reached once per virtual
instruction, so hits accumulate quickly if the site is on an executed path.

## Why this repository does not automate it

A headless debugger harness was written (start, inject, `DebugActiveProcess`, arm DR0,
count single-step exceptions). It reproduces the scrub measurement and reaches the point of
arming, but hangs during the post-arm read-back, and the cause was not isolated. Three
defects were found and fixed along the way, each worth knowing:

1. `DEBUG_EVENT` aligns its union to 8 bytes on a 64-bit debugger — the union starts at
   offset 16, not 12. At 12, every event code is misread.
2. Debug registers are per thread: arming the set of threads existing at one instant misses
   every thread created later. New threads must be armed on `CREATE_THREAD_DEBUG_EVENT`.
3. `GetThreadContext` on a running thread blocks indefinitely; it must be suspended first.

The harness is left in `tools/scripts/mrt_e7c7/` as `test_hwbp_*.py` rather than promoted
into the package, because a tool that half-works would overstate the project's reach.

## Consuming the edges once you have them

The tool does not need to be the one that collects them. `merge-edges` takes a plain list
and reports what it buys:

```
vmplens merge-edges target.exe --image dump.bin --edges observed.txt
```

```
0x00151570 -> 0x00431234
0x00151570 -> 0x00431240   # a source can have several observed targets
```

Measured with 40 simulated edges seeded at static-unreached dispatch primitives:

```
coverage before: 0.3618 (1477/4082)
coverage after : 0.3650 (1490/4082)
gain           : +0.32 points, 115 additional blocks
```

That number is a mechanism check, not an extrapolation: the simulated edges were
`addr+3` pairs, which are not real block starts, so most walks died immediately. Real edges
from a breakpoint log will do considerably better, but how much better depends entirely on
which sites the debugger actually catches — which is why the command reports the before and
after rather than a promise.

## Update: the hang was an exception storm, and the hider did not help here

Earlier rounds reported that the headless harness "hangs after arming" and left it at that.
The cause turned out to be simple and is worth recording, because it changes what the
scrub measurement means.

### The hang

`ContinueDebugEvent` was called with `DBG_CONTINUE` for *every* event.  That marks an
exception as handled and **skips the debuggee's own SEH handler**; VMP raises exceptions as
part of its control flow, so swallowing them made it re-raise in a tight loop:

```
event counts by code: {3: 1, 6: 43, 2: 4, 1: 286122, 4: 1}
                                    ^^^^^^ exception events in ~14 s
```

Because events never stopped arriving, the loop never reached the branch that checked the
deadline — which is why it looked like a hang and why no read-back was ever printed.

Fix: pass any exception the debugger does not own through with `DBG_EXCEPTION_NOT_HANDLED`.
Event count drops to **2** and the read-back runs.

### So the scrub readings are trustworthy

With the loop fixed and `HookLibraryx86.dll` injected (the injector returned 0, and it reports
loaded VAs for the `NtUser*` hooks it installs):

```
t=1.7s  DR0=0x00000000  DR7=0x00000000   SCRUBBED
t=2.2s  DR0=0x00000000  DR7=0x00000000   SCRUBBED
t=2.4s  EXIT code=3221225794   (0xC0000142, STATUS_DLL_INIT_FAILED)
```

Two conclusions, both negative:

1. **The registers are still zeroed with the hook library loaded.** Either the library did not
   take effect on this target, or the scrubber does not go through the APIs it hooks.
2. **The injection destabilises the process** — it exits at 2.4 s with a DLL initialisation
   failure instead of its usual ~8 s clean exit.

This is a stronger result than the earlier "it hangs": the harness now demonstrably works, so
`SCRUBBED` is a measurement rather than an artefact of a stuck loop.

### What is left

Making this work needs a configration this repository cannot validate: a ScyllaHide profile
matched to the target, driven from a debugger that is itself hidden (the usual WinDbg +
plugin setup).  Injecting the hook library into a debuggee that is already attached is a
different configuration and is what failed here.

The consumer side (`merge-edges`) is unchanged and ready for whatever those sessions produce.

## Update 2: the scrubber is NtContinue, and restoring the registers is detected

The mechanism is now identified. With `NtSetContextThread`, `NtGetContextThread` and
`NtContinue` all hooked, the debug registers are never touched through the first two. They are
cleared through **`NtContinue`**:

```
continue_dr flags=0x10017 dr0=0x0      (x10, between 408 ms and 3200 ms)
```

`0x10017` includes `CONTEXT_DEBUG_REGISTERS`, so the scrubber hands the kernel a full context
whose debug-register fields are zero. The first call lands at 408 ms — well before the card
check at ~2.4 s — which is why a breakpoint installed afterwards never survives to the code it
was meant to observe.

### The obvious counter-move fails, and says why

Since the scrubber supplies the context, rewriting those fields on the way in installs a
breakpoint instead of clearing it, with no external debugger at all:

```js
Interceptor.attach(NtContinue, { onEnter(args) {
    if (ctx.readU32() & CONTEXT_DEBUG_REGISTERS) {
        ctx.add(4).writeU32(target);   // Dr0
        ctx.add(0x18).writeU32(1);     // Dr7: L0, execute
    }
}});
```

It works mechanically — `rewrite #1 -> DR0=0x101AE5E` at 409 ms — but the target changes
behaviour immediately:

| | NtContinue-with-DR calls | single-step faults |
|---|---|---|
| unmodified | **10** (408 ms … 3200 ms) | 1 |
| with rewrite | **2** (406 ms, 1916 ms) | 1 |

Ten scrubs collapse to two, and the process stops progressing past ~1.9 s. **The protection
verifies the registers it just zeroed.** Restoring a non-zero value is therefore itself the
detection signal — the crate is a check, not just a wipe.

The observed single-step (`target.exe+0x10856CE`) is the trap-flag check seen in earlier rounds,
not the breakpoint: its address never equals the armed one.

### What this rules out

In-process DR ownership cannot be reached by intercepting the scrub, because the scrub is also
the verification. Keeping a breakpoint requires the scrubbing *and its check* to be bypassed
together — which is what a dedicated anti-anti-debug layer exists to do, and why the manual
WinDbg + ScyllaHide route remains the only untested option.

It also explains the earlier 0.5 s lifetime without needing a separate theory: the first scrub
is at 408 ms.
