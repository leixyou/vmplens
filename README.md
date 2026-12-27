# VMPLens

**Static, concolic & decompilation framework for VMProtect-protected x86/x64 binaries (`v1.18.0`).**

VMPLens answers one question and refuses to overstate the answer:

> *How much of this virtual machine can be described and recovered, and where does certainty stop?*

Every result carries its own coverage and fidelity. Handler counts travel with the fraction of dispatch primitives actually reached; uninitialised on-disk import slots are flagged as `PRE_LOADER_*`; generation-specific decoding rules are physically isolated into 5 immutable `VmpVersionProfile` strategies (`vmp_1x_2x_classic`, `vmp_30_33_advanced`, `vmp_35_37_hardened`, `vmp_38_plus_table_rel`, `generic_vmp`) covering VMProtect 1.7–2.x (`vtClassic`), 3.0–3.8.x (`vtAdvanced`, `movabs`, `call-as-push-jmp`, obfuscated stack-key trampolines), and 3.9–3.11+ (`vtTableRel` shared-dispatcher tables & `E8 <rel32> C3` stubs); and decompiled virtualized functions explicitly disclose `fidelity` (`static_complete` | `concolic_complete` | `predicate_forced_hybrid` | `l4_probe_verified` | `partial_paths` | `diverged_halted`) rather than passing off a partial trace as total recovery.

---

## One-Click Quickstart (`vmplens ui`, `vmplens auto` & `vmplens dump`)

```bash
# Graphical Workbench (v1.5): Non-blocking standalone desktop window (<10ms instant PE load,
# native Win32 file picker, isolated hard-cancellable Worker subprocess, interactive SVG Virtual CFG & Pseudo-C)
vmplens ui
vmplens ui target.exe --image dump.bin

# Option 1 (Recommended CLI): Start target normally, then attach zero-invasively by name or PID
# -> Dumps image.bin + modules.json -> runs mechanisms, diff, triage & Unicorn+Z3 SSA decompile
# -> Writes ./vmplens_out_target/SUMMARY.md + decompiled_top.c + target_devirt.exe (IDA/Ghidra F5 ready)
vmplens auto target.exe --process-name target.exe
vmplens auto target.exe --pid 4320 --with-minidump

# Option 2: Explicitly launch, poll section entropy until unpacked, dump, decompile & auto-terminate
vmplens auto target.exe --spawn

# Option 3: Offline with an existing runtime dump, or directly on an unpacked / driver (.sys) PE
vmplens auto target.exe --image dump.bin
vmplens auto driver.sys

# Standalone zero-invasion Win32 process memory + modules.json (+ optional context.dmp) dumper
vmplens dump target.exe --pid 4320 --with-minidump --out dump_out/
```

---

## Five-Step Core-Logic Recovery Funnel

0. **Capture (`vmplens dump`)** — Zero-debugger, zero-injection Win32 `OpenProcess(PROCESS_VM_READ)` + `VirtualQueryEx` + `ReadProcessMemory` dumper that preserves `PAGE_GUARD` pages untouched, reconstructs anti-dump wiped PE headers while stamping ASLR `ImageBase`, isolates WOW64 `>= 4 GiB` layer modules from 32-bit `modules.json`, and optionally writes `context.dmp` via `dbghelp!MiniDumpWriteDump`.
1. **Pinpoint (`vmplens triage`, ~3 s)** — Resolves 3-hop `.text -> wrapper -> .vmp0` callers, weights rare APIs by IDF across 6 capability domains (zeroing CRT noise), and fuses `VM_SANDWICH_GATE` return-value checks, conditional C++ VMT callsites, strings, and Win32 IOCTL constants into ranked functions and `(vm_enter_rva, pushed_key)` entrypoints.
2. **Converge (`vmplens correlate` / `diff` / `snapshot-script`)** — Maps raw WinDbg / x64dbg / Frida callstacks or JSONL traces onto static cross-references to find **Lowest Common Ancestor (LCA)** gates and Pass-vs-Fail divergence; diffs runtime dumps for materialised strings, `.data` flags, and RFC-4122 `GUID`s; and generates one-line Frida/WinDbg context-capture scripts.
3. **Emulate & Unlock (`vmplens emulate`)** — Runs a hardened `Unicorn + Z3` micro-emulator with synthesized GDT + `TEB`/`PEB`/`_tls_array` + `0x7FFE0000` `KUSER_SHARED_DATA` (or native Windows `.dmp` Minidump mounting), built-in CRT/Win32 memory/string/conversion/`LastError` SimProcedures (`api_models.py`), deterministic offline JSON/TTD API mock replay (`--api-mocks`), dynamic `ntdll` SSN `syscall` emulation, WOW64 `0x33:` dual-Unicorn bridging, `fs:[0]` SEH / `.pdata` exception dispatch, full EFLAGS (`CF/ZF/SF/OF`) signed & unsigned relational condition recovery, loop-safe (>16-iteration) tracing, and multi-depth recursive Z3 concolic solving (`--max-branch-depth`) + chained `VJCC` Predicate Forcing across cryptographic barriers.
4. **Decompile, Deobfuscate, Type & Export (`vmplens decompile` / `vmplens deobfuscate` / `vmplens callgraph`)** — Lifts virtual blocks, read-only mutated native/hybrid x86/x64 functions (including static x86/x64 jump tables in `mutation.py`), or multi-trace WinDbg TTD execution slices (`merge_ttd_traces_to_vir`) into typed SSA IR (`VirFunction`), runs 6+ optimization passes (`mem2reg`, universal `VNOR`/`VNAND` & SiMBA algebraic MBA simplification, Known-Bits bitmask opaque-predicate pruning & `rol`/`ror`/`bswap`/magic-div compiler idioms, relational `SCCP`, store forwarding, `ADCE`, and dominator/`ipdom`-guided `if/else if`/`switch`/`while`/`do-while`/`break`/`continue`/`&&`/`||` structuring), infers 120+ Win32/CRT API types, C `struct`s, arrays, `.rdata` strings & `CTL_CODE` IOCTLs with PHI-free **De-SSA Pseudo-C** (`--typed`, `--de-ssa`), and exports strictly read-only **C99 `.h` headers + IDAPython / Ghidra / Binary Ninja / Markdown bundles** (`--export-dir`, plus `.devirt` PEs for virtualized functions).

---

## Capabilities

| Module / Stage | What It Produces |
|---|---|
| **Zero-Invasion Win32 Dumper & Auto Pipeline** (`dumper.py`, `pipeline.py`) | Passive `ReadProcessMemory` module dumper (`PAGE_GUARD` safe, anti-dump header repair, WOW64-aware `modules.json`, optional `MiniDumpWriteDump`) + single-command `auto` orchestrator writing `SUMMARY.md` |
| **Fingerprinting & Dump Validation** (`core.py`) | Weighted PE section & entropy detector; pre-materialisation dump rejection; `RegionSetImage` multi-region memory dump support |
| **Multi-VM Hub Discovery** (`core.py`, `semantics.py`) | Locates `push <imm32_key>; call/jmp <VM_ENTER>` prologues across 32-bit, 64-bit, and WOW64 `0x33:` Heaven's Gate sub-VMs while rejecting MSVC `__SEH_prolog4` |
| **5-Stage Semantic Engine & Z3** (`semantics.py`, `namer.py`) | Architecture-aware liveness slicing (preserving x64 `mov r32, r32` zero-ext), 4-variant import stub solver, 22 handler archetypes, merged-handler micro-op splitter (`split_merged_handler`), `SymExpr` AST, and optional Z3 bitvector solver |
| **Static Virtual CFG Devirtualizer** (`devirt.py`) | Rolling-key `vtAdvanced`/`vtClassic` stepper across `rep movs` stack relocations and `VJMP` rotations, constant `rol`/`ror`/`shld`/`shrd` & carry-tracked `adc`/`sbb` lowering, full EFLAGS (`CF/ZF/SF/OF`) signed/unsigned relational `VJCC` recovery (`==, !=, <u, <=u, >u, >=u, <s, <=s, >s, >=s`), and Z3 relational Virtual CFG builder |
| **Hardened Concolic Micro-Emulator & Semantic API Models** (`emulate.py`, `api_models.py`) | `Unicorn + Z3` sandbox with GDT/TEB/PEB/TLS/`KUSER_SHARED_DATA`, `.ecxr` Windows `.dmp` Minidump forensics, 50+ CRT/Win32 memory/string/UTF-16/`LastError` SimProcedures, deterministic offline JSON/TTD API mock replay (`ApiMockRegistry`, `extract_api_mocks_from_ttd`), dynamic `ntdll` SSN `syscall`s, WOW64 `0x33:` bridge, SEH/`.pdata` dispatch, loop-safe (>16-iteration) tracing, and multi-depth recursive BFS branch exploration (`max_branch_depth`) |
| **Read-Only Mutation-Only Function Deobfuscator** (`mutation.py`) | Worklist CFG recovery across `.text`/`.vmp*` collapsing `jmp` spaghetti, `push imm; ret` & `roUseAsJmp` trampolines, PIC thunks, VMP inline import stubs (skipping `1..4`B fake trailers), and bounded x86/x64 jump tables (`SWITCH`), cross-block `chain_liveness` junk stripping, x86/x64 SSA lifting, and structured Pseudo-C emission |
| **SiMBA MBA Engine, Known-Bits & Dominator CFG Structurer** (`mba.py`, `optimizer.py`) | Bottom-up 1..4-var linear & masked SiMBA solver over `Z_{2^bits}` (Möbius inversion + 12-vector guard & `prove_mba_equiv_z3`), Known-Bits bitmask opaque-predicate pruning, `rol`/`ror`/`bswap`/Granlund-Montgomery `udiv_const` idioms, relational `SCCP`, `ADCE`, and Cooper-Harvey-Kennedy dominator/`ipdom` structuring (`if/else if`, early-exit guards, `while`/`do-while` `break`/`continue`, `&&`/`||`, `switch/case`) |
| **Type/Struct/Array Inference & De-SSA Dual-Backend Codegen** (`typing_pass.py`, `codegen.py`) | 120+ Win32/NTDLL/CRT API prototype propagation, C `struct` layout/padding + VMT `this->vtable->slot` & strided `arr[idx]` array reconstruction, `.rdata` ASCII/UTF-16LE string & `NTSTATUS`/`CTL_CODE` IOCTL annotations, non-mutating PHI-free De-SSA Pseudo-C (`--typed`, `--de-ssa`), and `Keystone` `.devirt` PE recompiler |
| **Unified Static Call-Graph & Read-Only IDE Exporters** (`query_ops.py`, `exporters.py`) | Cross-section static call-graph analyzer (Tarjan SCC recursion detection, leaf-first bottom-up decompilation order, shortest paths to API capability domains, quoted Mermaid `flowchart LR`) + strictly read-only C99 `.h` header, IDAPython, Ghidra, Binary Ninja, and Markdown/JSON dossier exporters |
| **WinDbg TTD Multi-Trace CFG Lifter** (`ttd/trace_lifter.py`, `ttd/`) | Single- & multi-trace WinDbg TTD `.run` slicer (`merge_ttd_traces_to_vir`, `lift_multi_ttd_traces_to_pseudo_c`) reconstructing multi-block CFGs with `PHI` diamond joins, loop backedge compaction, and all 10 relational `jcc` terminators across multiple `.run` traces or `call_indices` |
| **C++ VMT, MFC Message Maps, Callsite Matrix & Correlate** (`vmt.py`, `query_ops.py`, `xrefs.py`, `triage.py`, `correlate.py`) | 256-slot C++ VMT recovery + Base-vs-Derived slot diffing, MFC `AFX_MSGMAP` (`WM_COMMAND`/`BN_CLICKED`) routing table extraction, cross-section `.text` + `.vmp*` callsite argument/command-matrix sweeper, 3-hop caller attribution, IDF 6-domain triage, callstack LCA, and runtime dump diffing |

---

## Installation

```bash
pip install -e .

# Optional extras
pip install -e ".[mcp]"        # Standalone MCP servers (requires mcp>=2.3)
pip install -e ".[solver]"     # Z3 bitvector simplification & VJCC solving (z3-solver>=4.12)
pip install -e ".[emulate]"    # Hardened Unicorn + Z3 concolic VM micro-emulator
pip install -e ".[recompile]"  # Keystone x86/x64 native recompiler for .devirt PE output
pip install -e ".[dynamic]"    # Frida helpers for capturing runtime dumps
```

Requires Python 3.10+, `lief>=0.14`, and `capstone>=5.0`. The Web Workbench and built-in AI Copilot run directly on the Python standard library with zero external AI SDK dependencies.

---

## Web Workbench & Built-In Multi-Protocol Copilot (`v1.14`)

`vmplens ui` launches a non-blocking loopback desktop workbench backed by an isolated hard-cancellable Worker subprocess (`AnalysisContext` LRU cache) and a SQLite project workspace (`~/.vmplens/workspace/`).

The built-in Copilot (`vmplens/ui/llm_transport.py` + `vmplens/ui/copilot_tools.py`) connects directly over zero-dependency Python stdlib HTTP/SSE to three native protocols:

| Protocol | Supported Endpoints | Multi-Round Reasoning Fidelity |
|---|---|---|
| `openai_compat` | DeepSeek `/v1`, OpenAI, OpenRouter, Ollama, vLLM, custom relays | Preserves intra-turn `reasoning_content` across tool loops; strips historical reasoning across turns |
| `anthropic` | Anthropic Claude (`api.anthropic.com`) & DeepSeek `/anthropic` | Preserves `thinking` + cryptographic `signature` (and `redacted_thinking`) blocks |
| `gemini_native` | Google Gemini (`generativelanguage.googleapis.com`) | Preserves `thought` parts and `thoughtSignature` across `functionResponse` rounds |

**Two-tier hard permission isolation**:
- **`read_only` (Default)**: Exposes strictly read-only binary inspection, warm-cached disassembly/decompilation, `WorkspaceStore` snapshot search, sandboxed project text reads (blocking `~/.vmplens` and binary files), and read-only TTD slicing.
- **`exec` (Opt-in per project)**: Unlocks `vmp_probe_env`, `vmp_build_native` (with `inline_sources` staged inside `.vmplens_probes/`), `vmp_run_dynamic_probe` (Win32 Job Object timeout cleanup + dialog capture), and `ttd_record`.

---

## CLI Usage (`28` Subcommands)

```bash
# 0. One-click pipeline, zero-invasion runtime dump, minidump forensics, diagnostics, triage & full decompilation
vmplens auto            target.exe --process-name target.exe --out out/
vmplens dump            target.exe --pid 4320 --with-minidump --out out/dump/
vmplens minidump        crash.dmp --pe target.exe --image dump.bin --out out/minidump.json
vmplens sweep-callsites target.exe --image dump.bin --targets 0x1213D0,0x6280 --vmt-slots 0x40 --out out/sweep.json
vmplens diagnostics     target.exe --image dump.bin --with-decompile --out out/diagnostics.json
vmplens ui              target.exe --image dump.bin
vmplens triage          target.exe --image dump.bin --top 20 --out out/triage.json
vmplens correlate       target.exe --image dump.bin --trace stack.log --compare-trace fail.log
vmplens diff            target.exe --image dump.bin --out out/diff.json
vmplens snapshot-script target.exe --image dump.bin --top-triage 3 --backend frida --out out/cap.js
vmplens emulate         target.exe --image dump.bin --at 0x146601 --minidump ctx.dmp --api-mocks mocks.json --max-branch-depth 4 --out out/emu.json
vmplens decompile       target.exe --image dump.bin --top-triage 3 --typed --export-dir out/bundle/ --out-c out/top3.c --out-pe out/target_devirt.exe
vmplens deobfuscate     target.exe --image dump.bin --at 0x1420 --typed --export-dir out/mut_bundle/ --out-c out/mut_1420.c
vmplens callgraph       target.exe --image dump.bin --domain HARDWARE_IO --out-mermaid out/cg.mmd --out out/cg.json

# 1. Fingerprint, CFG & handler survey
vmplens detect          target.exe --out out/detect.json
vmplens entries         target.exe --image dump.bin --limit 30
vmplens census          target.exe --image dump.bin
vmplens cfg             target.exe --image dump.bin --out out/cfg
vmplens ir              target.exe --image dump.bin --out out/ir
vmplens traces          target.exe --image dump.bin --out out/traces
vmplens vjcc            target.exe --image dump.bin
vmplens merge-edges     target.exe --image dump.bin --from-devirt --out-edges out/edges.txt

# 2. Semantic engine, VMTs, MFC message maps, xrefs, disasm & static Virtual CFG
vmplens disasm          target.exe --image dump.bin --at 0x1420 --out out/disasm.json
vmplens mechanisms      target.exe --image dump.bin --out out/mechanisms.json
vmplens resolve         target.exe --image dump.bin --limit 100 --out out/resolve.json
vmplens lift            target.exe --image dump.bin --at 0x33558A
vmplens semantics       target.exe --image dump.bin --out out/sem
vmplens devirt          target.exe --image dump.bin --at 0x146601 --cfg --solve --out out/devirt_cfg.json
vmplens vmt             target.exe --image dump.bin --table 0x45000 --compare-table 0x45400 --slot 0x50 --out out/vmt.json
vmplens xrefs           target.exe --image dump.bin --query "DeviceIoControl|CreateFile" --out out/xrefs.json
```

---

## Standalone MCP Servers (`37 + 7` Tools for External Agents)

Connect external coding agents (Claude Code, Cursor, Codex, DeepSeek Harness CLI, Antigravity, etc.) directly via stdio:

```bash
python -m vmplens.mcp_server                        # Core 37-tool VMProtect analysis & probe server
python -m vmplens.ttd.mcp_server                    # Optional 7-tool WinDbg TTD, multi-trace CFG & MMIO forensics server
python -m vmplens.mcp_server --selftest --synthetic # Self-check all core tools
```

Exposed tool groups:
- **One-Click Pipeline & Runtime Dump**: `vmp_auto`, `vmp_dump`
- **Triage, Correlation, Minidump & Decompilation**: `vmp_triage`, `vmp_correlate_trace`, `vmp_diff_image`, `vmp_sweep_callsites`, `vmp_inspect_minidump`, `vmp_snapshot_script`, `vmp_emulate`, `vmp_decompile`
- **Core, Inspection & Snapshots**: `vmp_detect`, `vmp_validate_dump`, `vmp_scan_entries`, `vmp_handler_census`, `vmp_handler_families`, `vmp_analyze`, `vmp_traces`, `vmp_cfg`, `vmp_merge_edges`, `vmp_disasm_function`, `vmp_inspect_functions_batch`, `vmp_read_memory`, `vmp_callgraph_neighbors`, `vmp_search_bytes_or_const`, `vmp_query_snapshot`, `vmp_inspect_driver`
- **Semantics, Static Devirt & Host Probes**: `vmp_semantics`, `vmp_resolve_stubs`, `vmp_lift_handler`, `vmp_decode_addr_chain`, `vmp_mechanisms`, `vmp_trace_bytecode`, `vmp_vmt_analyze`, `vmp_xrefs`, `vmp_probe_env`, `vmp_build_native`, `vmp_run_dynamic_probe`
- **WinDbg TTD Addon (`vmplens.ttd.mcp_server`)**: `ttd_bootstrap_env`, `ttd_audit_hardware`, `ttd_record`, `ttd_query_and_context`, `ttd_backward_slice`, `ttd_lift_to_pseudo_c` (single- & multi-trace CFG), `ttd_diff_traces`

---

## Tests

```bash
python -m pytest tests/test_v18_cfg_idioms.py tests/test_v18_typing_de_ssa.py tests/test_v18_exporters_callgraph.py -v
python -m pytest tests/test_p2_api_models.py tests/test_p2_mutation.py -v
python -m pytest tests/test_p0_mba.py tests/test_p0_concolic_flags.py tests/test_p0_ttd_multitrace.py -v
python -m pytest tests/test_v115_forensics.py tests/test_llm_config.py tests/test_llm_copilot.py -v
python -m pytest tests/test_exec_tools.py tests/test_ttd_addon.py tests/test_ui_workbench.py -v
python -m pytest tests/test_smoke.py tests/test_version_matrix.py -v
python tests/test_acceptance.py --synthetic
```

---

## Repository Layout

```text
vmplens/
├── __init__.py     Public API exports (v1.18.0)
├── dumper.py       Zero-invasion Win32 process memory, modules.json & Minidump dumper
├── pipeline.py     One-click end-to-end automated pipeline & SUMMARY.md report builder
├── core.py         Fingerprinting, entries, multi-VM discovery, chains, CFG, clustering, coverage
├── semantics.py    5-stage semantic engine: mechanisms, liveness, stub solver, SymExpr AST, lifter, Z3
├── mba.py          General SiMBA linear & masked MBA solver over Z_{2^bits} with 12-vector guard & Z3 proof
├── api_models.py   CRT & Win32 memory/string/UTF-16/LastError SimProcedures & offline TTD/JSON API mock replay
├── mutation.py     Read-only CFG/trampoline/stub/jump-table deobfuscator & SSA lifter for mutated functions
├── devirt.py       Static rolling-key bytecode devirtualizer, EFLAGS relational VJCC & Virtual CFG builder
├── emulate.py      Hardened Unicorn+Z3 concolic micro-emulator, multi-depth BFS & .ecxr Minidump forensics
├── optimizer.py    Typed SSA IR, SiMBA/Known-Bits/idiom passes & dominator/ipdom CFG structurer
├── typing_pass.py  120+ Win32/CRT API type propagation, struct/array reconstruction & .rdata/IOCTL enrichment
├── codegen.py      De-SSA & typed Structured Pseudo-C emitter + Keystone native x86/x64 .devirt PE builder
├── exporters.py    Strictly read-only C99 .h header, IDAPython, Ghidra, Binary Ninja & Markdown bundle exporters
├── triage.py       IDF capability-domain scorer, VM-Sandwich gate detector & external hook recommender
├── correlate.py    Callstack LCA correlator, Pass/Fail trace differ & runtime dump string/GUID differ
├── namer.py        x86/x64 SymbolAuthority, ASLR base inference, KnownDLLs & MSVC C++ demangling
├── vmt.py          256-slot C++ VMT validator, Base-vs-Derived diffing, MFC AFX_MSGMAP & callsite scanner
├── xrefs.py        Multi-hop bidirectional API + native IAT + VM_ENTER + VMT + string/IOCTL xrefs
├── query_ops.py    Memory, Tarjan-SCC static callgraph, callsite matrix, minidump & snapshot query ops
├── exec_tools.py   Host probing, isolated .vmplens_probes/ native builder & Job-Object dynamic prober
├── ttd/            WinDbg TTD time-travel slicing, multi-trace CFG merger & kernel MMIO forensics subpackage
├── ui/             Non-blocking Web Workbench, SQLite WorkspaceStore & zero-dep 3-protocol Copilot
├── cli.py          Command-line interface (28 subcommands)
└── mcp_server.py   Standalone MCP v2 server (37 tools + LRU context cache + --selftest)
docs/
├── report.md          Empirical measurements, rejected hypotheses, and architectural notes
├── design-notes.md    Classifier precedence rules and per-rule evidence trail
└── runtime-tracing.md Debug-register scrubbing analysis and dynamic edge collection notes
tests/
├── test_v18_cfg_idioms.py          Dominator/ipdom structuring, Known-Bits, idioms & x86/x64 jump-table tests
├── test_v18_typing_de_ssa.py       120+ API typing, struct/array/VMT recovery, .rdata/IOCTL & De-SSA C99 tests
├── test_v18_exporters_callgraph.py Tarjan-SCC callgraph, Mermaid & strictly read-only C99/IDA/Ghidra/Binja tests
├── test_p2_api_models.py           CRT/Win32 SimProcedures, stdcall/cdecl cleanup & offline API mock replay tests
├── test_p2_mutation.py             Read-only x86/x64 mutated CFG/trampoline/stub/opaque-predicate SSA tests
├── test_p0_mba.py                  SiMBA 1..4-var/masked MBA, relational SCCP, Pseudo-C & Keystone/Unicorn tests
├── test_p0_concolic_flags.py       EFLAGS relational recovery, recursive multi-depth concolic & loop-safe tests
├── test_p0_ttd_multitrace.py       Multi-trace TTD CFG merger, PHI diamond joins & loop compaction tests
├── test_smoke.py                   Deterministic unit tests across all static/concolic/SSA modules
├── test_acceptance.py              End-to-end CLI pipeline verification
├── test_v115_forensics.py          Minidump .ecxr/WOW64 TLS, callsite matrix, 256-slot VMT diff & MFC tests
├── test_llm_config.py              Multi-protocol LLM config & v1-v5 migration tests
├── test_llm_copilot.py             Real SSE 3-protocol transport, reasoning-signature replay & sandbox tests
├── test_exec_tools.py              Native inline build & bounded dynamic probe tests
├── test_ttd_addon.py               WinDbg TTD forensics & Copilot permission-tier tests
└── test_ui_workbench.py            End-to-end Web Workbench, warm cache & workspace persistence tests
```

---

## License

[MIT](LICENSE)
