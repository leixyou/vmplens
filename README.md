# VMPLens

**Static & hybrid program-analysis framework for VMProtect-protected x86/x64 binaries.**

VMPLens answers one question and refuses to overstate the answer:

> *How much of this virtual machine can be described statically, and where does the description stop?*

Every result carries its own coverage and confidence. Handler counts travel with the fraction of dispatch primitives actually reached; uninitialised on-disk import slots are flagged as `PRE_LOADER_*` rather than reported as false addresses; and bytecode stream devirtualization stops with an explicit `stop_reason` at data-dependent conditional branches (`indirect_or_vjcc_branch`) instead of guessing.

---

## Capabilities

| Module / Stage | What It Produces |
|---|---|
| **Fingerprinting & Dump Validation** (`core.py`) | Weighted PE section & entropy detector (zero-raw user-mode packers and on-disk kernel drivers); pre-materialisation dump rejection; `RegionSetImage` multi-region memory dump support |
| **Multi-VM Hub Discovery** (`core.py`, `semantics.py`) | Locates `push <imm32_key>; call/jmp <VM_ENTER>` prologues across 32-bit, 64-bit, and WOW64 `0x33:` Heaven's Gate embedded 64-bit sub-VMs while rejecting MSVC `__SEH_prolog4` |
| **Stage 0 — Mechanism Scanner** (`semantics.py`) | Profiles `vtClassic` vs `vtAdvanced` dispatch, VIP direction, rolling cryptors, `check_stack` (`rep movsb`) anchors, `VM_ENTER`/`VM_EXIT` `registr_order`, salted `VCRC32`, `syscall`/Heaven's Gate bridges, and 4 KB page materialisation |
| **Stage 1 — Cross-Block Liveness** (`semantics.py`) | Backward register + `EFLAGS` dataflow slicing that strips dead arithmetic, partial-register junk writes, self-NOPs, and dead flag mutations (~50–70% instruction reduction) |
| **Stage 2 — Import & Relocation Stub Solver** (`semantics.py`, `namer.py`) | Resolves all 4 VMProtect stub shapes (`CALL_STUB`, `PREFIX_SPLIT_CALL_STUB`, `TAIL_JMP_STUB`, `DATA_MOV_STUB`), x64 `[rip ± disp32]` slots, M4 `roUseAsJmp` pseudo-calls, ASLR module base inference, KnownDLL resolution, API-Set mapping, and MSVC C++ demangling |
| **Stage 3 & 4 — Symbolic Handler Lifter & Cryptor Solver** (`semantics.py`) | Bit-slice-preserving symbolic AST (`SymExpr` with De Morgan simplification `~(~a & ~b) -> (a \| b)`), 22 handler archetypes (`VNOR`, `VNAND`, `VADD`, `VLOAD_MEM8/16/32/64`, `VSTORE_MEM`, `VREG_LOAD/STORE`, `VPUSH_IMM`, `VJMP`, `VM_ENTER/EXIT`, …), and 10-operator `ValueCryptor`/`OpcodeCryptor` inversion |
| **Static Bytecode Stream Devirtualizer** (`devirt.py`) | Executes `entry_command_ -> init_command_` and steps through encrypted `vtAdvanced`/`vtClassic` bytecode streams statically, tracking sub-register rolling keys, `VJMP` register rotation, and `VREG` native-register mappings |
| **C++ VMT Hybrid Analyzer** (`vmt.py`) | Validates candidate VMTs (rejecting code-prologue false positives), classifies 8 virtual method archetypes, reconstructs `__thiscall` `[ecx/rcx + disp]` object layouts, infers surgical-dump ASLR bases, and finds conditional `jcc -> call [reg + slot]` gates |
| **Bidirectional Cross-Reference Graph** (`xrefs.py`) | Links native functions and C++ VMT methods to decrypted import stubs and virtualized `VM_ENTER` callsites, with regex `query` filtering |
| **Hybrid Edge Merging** (`core.py`, `devirt.py`) | Merges external debugger edges and/or statically harvested bytecode-dispatch edges into the CFG, measuring both `xchg [esp/rsp], reg` stub coverage and `vtAdvanced` (`push reg; ret` / `jmp reg`) handler coverage |

---

## Installation

```bash
pip install -e .

# Optional extras
pip install -e ".[mcp]"       # MCP server (requires mcp>=2.3)
pip install -e ".[dynamic]"   # Frida helpers for capturing runtime dumps
```

Requires Python 3.10+, `lief>=0.14`, and `capstone>=5.0`.

---

## CLI Usage (`14` Subcommands)

For user-mode binaries whose protected sections have `SizeOfRawData == 0` on disk, pass a post-materialisation runtime image via `--image`. For protected kernel drivers whose VM sections are materialised on disk, `--image` may be omitted on every command.

```bash
# 1. Fingerprint & structural survey
vmplens detect      target.exe
vmplens entries     target.exe --image dump.bin --limit 30
vmplens census      target.exe --image dump.bin
vmplens cfg         target.exe --image dump.bin --out out/cfg
vmplens ir          target.exe --image dump.bin --out out/ir
vmplens traces      target.exe --image dump.bin --out out/traces
vmplens vjcc        target.exe --image dump.bin

# 2. Five-stage semantic engine & mechanism profiling
vmplens mechanisms  target.exe --image dump.bin --out out/mechanisms.json
vmplens resolve     target.exe --image dump.bin --limit 100 --out out/resolve.json
vmplens lift        target.exe --image dump.bin --at 0x33558A
vmplens semantics   target.exe --image dump.bin --out out/sem

# 3. Static bytecode devirtualization, C++ VMTs, xrefs & hybrid edge merging
vmplens devirt      target.exe --image dump.bin --at 0x146601 --steps 80 --out out/devirt.json
vmplens vmt         target.exe --image dump.bin --slot 0x50 --out out/vmt.json
vmplens xrefs       target.exe --image dump.bin --query "CreateFile|operator new" --out out/xrefs.json
vmplens merge-edges target.exe --image dump.bin --from-devirt --max-callsites 500 --out-edges out/edges.txt
```

(`python -m vmplens ...` works identically without installing.)

---

## MCP Server (`17` Tools)

All capabilities are exposed via MCP SDK v2 (`MCPServer` + `@mcp.tool`) for AI agent workflows:

```bash
python -m vmplens.mcp_server            # stdio transport
python -m vmplens.mcp_server --selftest # run self-checks against optional env-configured samples
```

Optional environment variables for `--selftest` and `tests/test_acceptance.py` (missing samples are honestly reported as `SKIPPED`, never counted as passes):

```bash
export VMPLENS_SAMPLE_PE=/path/to/protected.exe
export VMPLENS_SAMPLE_IMAGE=/path/to/runtime_dump.bin
export VMPLENS_SAMPLE_DRIVER=/path/to/protected_driver.sys
```

Exposed tools:
- **Core & CFG**: `vmp_detect`, `vmp_validate_dump`, `vmp_scan_entries`, `vmp_handler_census`, `vmp_handler_families`, `vmp_analyze`, `vmp_traces`, `vmp_cfg`, `vmp_merge_edges`
- **Semantics & Devirtualization**: `vmp_semantics`, `vmp_resolve_stubs`, `vmp_lift_handler`, `vmp_decode_addr_chain`, `vmp_mechanisms`, `vmp_trace_bytecode`, `vmp_vmt_analyze`, `vmp_xrefs`

---

## Tests

```bash
python tests/test_smoke.py       # 46 deterministic unit tests (no external samples needed)
python tests/test_acceptance.py  # 14 end-to-end CLI subprocess checks (uses VMPLENS_SAMPLE_*)
```

---

## Repository Layout

```text
vmplens/
├── __init__.py     Public API exports
├── core.py         Fingerprinting, entries, multi-VM discovery, chains, CFG, clustering, coverage
├── semantics.py    5-stage semantic engine: mechanisms, liveness, stub solver, SymExpr AST, lifter
├── devirt.py       Static rolling-key bytecode stream devirtualizer & dispatch-edge harvester
├── namer.py        x86/x64 SymbolAuthority, ASLR base inference, KnownDLLs & MSVC C++ demangling
├── vmt.py          C++ VMT validator, 8-archetype classifier, __thiscall layout & callsite scanner
├── xrefs.py        Whole-binary bidirectional API + VM_ENTER + VMT cross-reference graph
├── ir.py           Linear IR shape listing and VIP step statistics
├── traces.py       Per-entry handler shape sequences and n-gram statistics
├── cli.py          Command-line interface (14 subcommands)
└── mcp_server.py   MCP v2 server (17 tools + --selftest)
docs/
├── report.md          Empirical measurements, rejected hypotheses, and architectural notes
├── design-notes.md    Classifier precedence rules and per-rule evidence trail
└── runtime-tracing.md Debug-register scrubbing analysis and dynamic edge collection notes
tests/
├── test_smoke.py      46 self-contained unit tests across all modules
└── test_acceptance.py End-to-end CLI pipeline verification
```

---

## License

[MIT](LICENSE)
