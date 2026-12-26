"""P0-3 Regression & Soundness Suite: Multi-Trace & Loop-Aware WinDbg TTD CFG Merger.

Covers:
  1. 2-trace diamond divergence & reconvergence (`cmp ecx, 0x2A; jb ...`) -> multi-block
     `VirFunction` (`fidelity == "ttd_multi_trace_cfg"`), canonical relational `BR_COND`,
     `PHI` join nodes, and structured `if (...) { ... } else { ... }` Pseudo-C.
  2. Cross-trace ASLR base + stack-frame offset normalization (`[ebp - 4]` stack local
     merged across distinct `module_base` and `entry_sp` runs with `PHI` promotion).
  3. All 10 canonical relational `BR_COND` operators (`==, !=, <u, <=u, >u, >=u, <s, <=s, >s, >=s`).
  4. 3+ traces with nested branches (`if / else if / else`) and multi-way indirect jump tables.
  5. Loop compaction on 12..15+ loop iterations (`while` and `do-while`) -> compact cyclic CFG
     with `PHI` induction variables instead of unrolled straight-line spaghetti, plus combined
     loop + post-loop multi-trace branch merging.
  6. End-to-end `lift_multi_ttd_traces_to_pseudo_c` across multiple `.run` files AND a single
     `.run` file with `call_indices=[0, 1, 2]`, MCP tool wiring, and 100% backward compatibility.
"""

from __future__ import annotations

from pathlib import Path
import sys
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from vmplens import codegen, core, optimizer  # noqa: E402
from vmplens.ttd import (  # noqa: E402
    TraceEvent,
    lift_multi_ttd_traces_to_pseudo_c,
    lift_ttd_steps_to_vir,
    lift_ttd_trace_to_pseudo_c,
    mcp_server as ttd_mcp_server,
    merge_ttd_traces_to_vir,
    slicer,
    trace_lifter,
)


def _optimize_and_emit(fn_raw: optimizer.VirFunction) -> tuple[optimizer.VirFunction, str]:
    optimizer._pass4_forward_memory_stores(fn_raw)
    optimizer._pass5_eliminate_dead_code(fn_raw)
    fn_opt = optimizer.optimize_vir(fn_raw)
    c_src = codegen.emit_pseudo_c(fn_opt)
    return fn_opt, c_src


class TestP0TtdMultiTraceCfgMerger(unittest.TestCase):
    def _build_diamond_trace(self, ecx_val: int, *, mod_base: int = 0x400000, sp0: int = 0x19FF00) -> list[TraceEvent]:
        """Build a concrete execution trace of:
          +0x1000: 83 F9 2A        cmp ecx, 0x2A
          +0x1003: 72 09           jb  +0x100E
          +0x1005: 89 C8           mov eax, ecx
          +0x1007: 05 00 01 00 00  add eax, 0x100
          +0x100C: EB 05           jmp +0x1013
          +0x100E: B8 00 00 00 00  mov eax, 0
          +0x1013: 83 C0 01        add eax, 1
          +0x1016: C3              ret
        """
        r0 = {"eax": 0xDEAD, "ecx": ecx_val, "edx": 0, "esp": sp0}
        evs = [
            TraceEvent(kind="insn", pos="10:1", ip=mod_base + 0x1000, raw_bytes=bytes.fromhex("83f92a"), regs=r0, regs_after=r0),
            TraceEvent(kind="insn", pos="10:2", ip=mod_base + 0x1003, raw_bytes=bytes.fromhex("7209"), regs=r0, regs_after=r0),
        ]
        if (ecx_val & 0xFFFFFFFF) < 0x2A:
            r_fail = {**r0, "eax": 0}
            evs.append(
                TraceEvent(kind="insn", pos="10:3", ip=mod_base + 0x100E, raw_bytes=bytes.fromhex("b800000000"), regs=r0, regs_after=r_fail)
            )
            r_join_in = r_fail
        else:
            r_p1 = {**r0, "eax": ecx_val & 0xFFFFFFFF}
            r_p2 = {**r0, "eax": (ecx_val + 0x100) & 0xFFFFFFFF}
            evs.extend([
                TraceEvent(kind="insn", pos="10:3", ip=mod_base + 0x1005, raw_bytes=bytes.fromhex("89c8"), regs=r0, regs_after=r_p1),
                TraceEvent(kind="insn", pos="10:4", ip=mod_base + 0x1007, raw_bytes=bytes.fromhex("0500010000"), regs=r_p1, regs_after=r_p2),
                TraceEvent(kind="insn", pos="10:5", ip=mod_base + 0x100C, raw_bytes=bytes.fromhex("eb05"), regs=r_p2, regs_after=r_p2),
            ])
            r_join_in = r_p2

        r_join_out = {**r_join_in, "eax": (r_join_in["eax"] + 1) & 0xFFFFFFFF}
        r_ret = {**r_join_out, "esp": sp0 + 4}
        evs.extend([
            TraceEvent(kind="insn", pos="10:6", ip=mod_base + 0x1013, raw_bytes=bytes.fromhex("83c001"), regs=r_join_in, regs_after=r_join_out),
            TraceEvent(kind="insn", pos="10:7", ip=mod_base + 0x1016, raw_bytes=bytes.fromhex("c3"), regs=r_join_out, regs_after=r_ret),
        ])
        return evs

    def test_two_trace_diamond_join_phi_and_structured_if_else(self) -> None:
        """Merging Pass (`ecx=0x50`) and Fail (`ecx=0x10`) traces produces a diamond CFG with PHI join and `if/else` C."""
        tr_pass = self._build_diamond_trace(0x50)
        tr_fail = self._build_diamond_trace(0x10)

        fn_raw, meta = merge_ttd_traces_to_vir(
            [tr_pass, tr_fail],
            arch=core.Arch.X86,
            module_base=0x400000,
            module_size=0x10000,
            entry_rva=0x1000,
            func_name="check_threshold",
        )
        self.assertEqual(fn_raw.fidelity, "ttd_multi_trace_cfg")
        self.assertEqual(meta["traces_merged"], 2)
        self.assertEqual(meta["multi_arm_branches"], 1)

        # Verify raw BR_COND has canonical `<u` subop comparing `ecx_0` and `0x2A`
        br_insns = [i for b in fn_raw.blocks for i in b.insns if i.op == "BR_COND"]
        self.assertEqual(len(br_insns), 1)
        self.assertEqual(br_insns[0].subop, "<u")
        self.assertEqual(br_insns[0].args[0], "ecx_0")
        self.assertEqual(br_insns[0].args[1], 0x2A)
        self.assertNotEqual(br_insns[0].args[2], br_insns[0].args[3])

        fn_opt, c_src = _optimize_and_emit(fn_raw)
        self.assertGreaterEqual(len(fn_opt.blocks), 4)

        # Verify SSA PHI node exists at the diamond join block
        phis = [i for b in fn_opt.blocks for i in b.insns if i.op == "PHI"]
        self.assertGreaterEqual(len(phis), 1)
        self.assertEqual(len(phis[0].args), 2)

        # Verify structured `if (...) { ... } else { ... }` Pseudo-C output
        self.assertIn("uint32_t ecx_0", c_src)
        self.assertIn("if (", c_src)
        self.assertIn("0x2A", c_src)
        self.assertIn("<", c_src)
        self.assertIn("} else {", c_src)
        self.assertIn("0x100", c_src)
        self.assertIn("phi(", c_src)
        self.assertIn("return ", c_src)

    def test_aslr_and_stack_frame_slot_normalization_across_two_runs(self) -> None:
        """Stack local `[ebp - 4]` written in two ASLR-relocated traces with different `entry_sp` merges into an SSA PHI."""
        # Function using frame pointer & stack local `[ebp - 4]`:
        #   +0x1000: 55                    push ebp
        #   +0x1001: 89 E5                 mov ebp, esp
        #   +0x1003: 83 EC 08              sub esp, 8
        #   +0x1006: 83 F9 00              cmp ecx, 0
        #   +0x1009: 74 09                 je  +0x1014
        #   +0x100B: C7 45 FC 11 00 00 00  mov dword ptr [ebp - 4], 0x11
        #   +0x1012: EB 07                 jmp +0x101B
        #   +0x1014: C7 45 FC 22 00 00 00  mov dword ptr [ebp - 4], 0x22
        #   +0x101B: 8B 45 FC              mov eax, dword ptr [ebp - 4]
        #   +0x101E: 89 EC                 mov esp, ebp
        #   +0x1020: 5D                    pop ebp
        #   +0x1021: C3                    ret
        def _mk_stack_trace(ecx_v: int, base: int, sp_init: int) -> list[TraceEvent]:
            bp_old = sp_init + 0x40
            bp_new = sp_init - 4
            sp_frame = bp_new - 8
            slot_va = bp_new - 4
            r0 = {"eax": 0, "ecx": ecx_v, "ebp": bp_old, "esp": sp_init}
            r1 = {**r0, "esp": bp_new}
            r2 = {**r1, "ebp": bp_new}
            r3 = {**r2, "esp": sp_frame}
            evs = [
                TraceEvent(kind="insn", pos="1:1", ip=base + 0x1000, raw_bytes=bytes.fromhex("55"), regs=r0, regs_after=r1),
                TraceEvent(kind="insn", pos="1:2", ip=base + 0x1001, raw_bytes=bytes.fromhex("89e5"), regs=r1, regs_after=r2),
                TraceEvent(kind="insn", pos="1:3", ip=base + 0x1003, raw_bytes=bytes.fromhex("83ec08"), regs=r2, regs_after=r3),
                TraceEvent(kind="insn", pos="1:4", ip=base + 0x1006, raw_bytes=bytes.fromhex("83f900"), regs=r3, regs_after=r3),
                TraceEvent(kind="insn", pos="1:5", ip=base + 0x1009, raw_bytes=bytes.fromhex("7409"), regs=r3, regs_after=r3),
            ]
            if ecx_v == 0:
                val = 0x22
                evs.append(
                    TraceEvent(kind="insn", pos="1:6", ip=base + 0x1014, raw_bytes=bytes.fromhex("c745fc22000000"), regs=r3, regs_after=r3, mem_ea=slot_va, mem_val=val)
                )
            else:
                val = 0x11
                evs.extend([
                    TraceEvent(kind="insn", pos="1:6", ip=base + 0x100B, raw_bytes=bytes.fromhex("c745fc11000000"), regs=r3, regs_after=r3, mem_ea=slot_va, mem_val=val),
                    TraceEvent(kind="insn", pos="1:7", ip=base + 0x1012, raw_bytes=bytes.fromhex("eb07"), regs=r3, regs_after=r3),
                ])
            r4 = {**r3, "eax": val}
            r5 = {**r4, "esp": bp_new}
            r6 = {**r5, "ebp": bp_old, "esp": sp_init}
            r7 = {**r6, "esp": sp_init + 4}
            evs.extend([
                TraceEvent(kind="insn", pos="1:8", ip=base + 0x101B, raw_bytes=bytes.fromhex("8b45fc"), regs=r3, regs_after=r4, mem_ea=slot_va, mem_val=val),
                TraceEvent(kind="insn", pos="1:9", ip=base + 0x101E, raw_bytes=bytes.fromhex("89ec"), regs=r4, regs_after=r5),
                TraceEvent(kind="insn", pos="1:10", ip=base + 0x1020, raw_bytes=bytes.fromhex("5d"), regs=r5, regs_after=r6),
                TraceEvent(kind="insn", pos="1:11", ip=base + 0x1021, raw_bytes=bytes.fromhex("c3"), regs=r6, regs_after=r7),
            ])
            return evs

        t_nonzero = _mk_stack_trace(7, base=0x00400000, sp_init=0x0019FF00)
        t_zero = _mk_stack_trace(0, base=0x01300000, sp_init=0x0028FE00)

        fn_raw, _meta = merge_ttd_traces_to_vir(
            [t_nonzero, t_zero],
            arch=core.Arch.X86,
            module_base=0x00400000,
            module_size=0x20000,
            entry_rva=0x1000,
            module_bases=[0x00400000, 0x01300000],
        )
        fn_opt, c_src = _optimize_and_emit(fn_raw)
        phis = [i for b in fn_opt.blocks for i in b.insns if i.op == "PHI"]
        self.assertEqual(len(phis), 1)
        phi_vals = {v for _p, v in phis[0].args}
        self.assertEqual(phi_vals, {0x11, 0x22})
        self.assertNotIn("stack_0x", c_src)
        self.assertNotIn("ebp_0", c_src)  # prologue/epilogue ebp save/restore completely eliminated!
        self.assertIn("0x11", c_src)
        self.assertIn("0x22", c_src)

    def test_all_ten_relational_jcc_subops_recovered(self) -> None:
        """Verify all 10 canonical relational `BR_COND` `subop` values are recovered from x86 `jcc` mnemonics."""
        cases = [
            ("74", "=="),   # je
            ("75", "!="),   # jne
            ("72", "<u"),   # jb
            ("76", "<=u"),  # jbe
            ("77", ">u"),   # ja
            ("73", ">=u"),  # jae
            ("7c", "<s"),   # jl
            ("7e", "<=s"),  # jle
            ("7f", ">s"),   # jg
            ("7d", ">=s"),  # jge
        ]
        for jcc_hex, expected_subop in cases:
            with self.subTest(jcc=jcc_hex, expected=expected_subop):
                r_a = {"ecx": 1, "edx": 2, "esp": 0x19FF00}
                r_b = {"ecx": 2, "edx": 1, "esp": 0x19FF00}
                # 0x1000: 39 D1 (`cmp ecx, edx`, 2B)
                # 0x1002: <jcc> 06 (jumps to 0x100A, fallthrough 0x1004)
                # 0x1004: B8 0A 00 00 00 (`mov eax, 10`, 5B); C3 (`ret`, 1B)
                # 0x100A: B8 14 00 00 00 (`mov eax, 20`, 5B); C3 (`ret`, 1B)
                tr_untaken = [
                    TraceEvent(kind="insn", pos="1:1", ip=0x1000, raw_bytes=bytes.fromhex("39d1"), regs=r_a, regs_after=r_a),
                    TraceEvent(kind="insn", pos="1:2", ip=0x1002, raw_bytes=bytes.fromhex(f"{jcc_hex}06"), regs=r_a, regs_after=r_a),
                    TraceEvent(kind="insn", pos="1:3", ip=0x1004, raw_bytes=bytes.fromhex("b80a000000"), regs=r_a, regs_after={**r_a, "eax": 10}),
                    TraceEvent(kind="insn", pos="1:4", ip=0x1009, raw_bytes=bytes.fromhex("c3"), regs={**r_a, "eax": 10}, regs_after={**r_a, "eax": 10, "esp": 0x19FF04}),
                ]
                tr_taken = [
                    TraceEvent(kind="insn", pos="2:1", ip=0x1000, raw_bytes=bytes.fromhex("39d1"), regs=r_b, regs_after=r_b),
                    TraceEvent(kind="insn", pos="2:2", ip=0x1002, raw_bytes=bytes.fromhex(f"{jcc_hex}06"), regs=r_b, regs_after=r_b),
                    TraceEvent(kind="insn", pos="2:3", ip=0x100A, raw_bytes=bytes.fromhex("b814000000"), regs=r_b, regs_after={**r_b, "eax": 20}),
                    TraceEvent(kind="insn", pos="2:4", ip=0x100F, raw_bytes=bytes.fromhex("c3"), regs={**r_b, "eax": 20}, regs_after={**r_b, "eax": 20, "esp": 0x19FF04}),
                ]
                fn_raw, _ = merge_ttd_traces_to_vir([tr_untaken, tr_taken], arch=core.Arch.X86, entry_rva=0x1000)
                brs = [i for b in fn_raw.blocks for i in b.insns if i.op == "BR_COND"]
                self.assertEqual(len(brs), 1)
                self.assertEqual(brs[0].subop, expected_subop)
                self.assertEqual(brs[0].args[:2], ["ecx_0", "edx_0"])

    def test_three_traces_nested_if_else_if_else(self) -> None:
        """Merging 3 traces through a 3-way `if / else if / else` cascade reconstructs nested structured branches."""
        base = 0x400000
        sp0 = 0x19FF00

        def _mk_3way_trace(ecx_val: int) -> list[TraceEvent]:
            r0 = {"eax": 0, "ecx": ecx_val, "esp": sp0}
            evs = [
                TraceEvent(kind="insn", pos="1:1", ip=base + 0x2000, raw_bytes=bytes.fromhex("83f901"), regs=r0, regs_after=r0),
                TraceEvent(kind="insn", pos="1:2", ip=base + 0x2003, raw_bytes=bytes.fromhex("740b"), regs=r0, regs_after=r0),
            ]
            if ecx_val == 1:
                r1 = {**r0, "eax": 0x10}
                evs.extend([
                    TraceEvent(kind="insn", pos="1:3", ip=base + 0x2010, raw_bytes=bytes.fromhex("b810000000"), regs=r0, regs_after=r1),
                    TraceEvent(kind="insn", pos="1:4", ip=base + 0x2015, raw_bytes=bytes.fromhex("c3"), regs=r1, regs_after={**r1, "esp": sp0 + 4}),
                ])
                return evs

            evs.extend([
                TraceEvent(kind="insn", pos="1:3", ip=base + 0x2005, raw_bytes=bytes.fromhex("83f902"), regs=r0, regs_after=r0),
                TraceEvent(kind="insn", pos="1:4", ip=base + 0x2008, raw_bytes=bytes.fromhex("740c"), regs=r0, regs_after=r0),
            ])
            if ecx_val == 2:
                r2 = {**r0, "eax": 0x20}
                evs.extend([
                    TraceEvent(kind="insn", pos="1:5", ip=base + 0x2016, raw_bytes=bytes.fromhex("b820000000"), regs=r0, regs_after=r2),
                    TraceEvent(kind="insn", pos="1:6", ip=base + 0x201B, raw_bytes=bytes.fromhex("c3"), regs=r2, regs_after={**r2, "esp": sp0 + 4}),
                ])
            else:
                r3 = {**r0, "eax": 0x30}
                evs.extend([
                    TraceEvent(kind="insn", pos="1:5", ip=base + 0x200A, raw_bytes=bytes.fromhex("b830000000"), regs=r0, regs_after=r3),
                    TraceEvent(kind="insn", pos="1:6", ip=base + 0x200F, raw_bytes=bytes.fromhex("c3"), regs=r3, regs_after={**r3, "esp": sp0 + 4}),
                ])
            return evs

        traces = [_mk_3way_trace(1), _mk_3way_trace(2), _mk_3way_trace(99)]
        fn_raw, meta = merge_ttd_traces_to_vir(
            traces,
            arch=core.Arch.X86,
            module_base=base,
            module_size=0x10000,
            entry_rva=0x2000,
            func_name="dispatch_cmd",
        )
        self.assertEqual(fn_raw.fidelity, "ttd_multi_trace_cfg")
        self.assertEqual(meta["traces_merged"], 3)
        self.assertEqual(meta["multi_arm_branches"], 2)

        fn_opt, c_src = _optimize_and_emit(fn_raw)
        self.assertGreaterEqual(c_src.count("if ("), 2)
        self.assertGreaterEqual(c_src.count("} else {"), 2)
        self.assertIn("return 0x10;", c_src)
        self.assertIn("return 0x20;", c_src)
        self.assertIn("return 0x30;", c_src)
        self.assertNotIn("goto ", c_src)

    def test_loop_compaction_15_iterations_top_tested_while_loop(self) -> None:
        """A single trace executing 15 iterations of a byte-sum loop compacts into one `while` loop with PHI counter."""
        base = 0x400000
        sp0 = 0x19FF00
        buf_va = 0x02200000
        n_iters = 15

        r_init = {"eax": 0x999, "ebx": 0, "ecx": n_iters, "edx": 0x777, "esi": buf_va, "esp": sp0}
        r_z1 = {**r_init, "eax": 0}
        r_z2 = {**r_z1, "edx": 0}
        events: list[TraceEvent] = [
            TraceEvent(kind="insn", pos="50:1", ip=base + 0x3000, raw_bytes=bytes.fromhex("31c0"), regs=r_init, regs_after=r_z1),
            TraceEvent(kind="insn", pos="50:2", ip=base + 0x3002, raw_bytes=bytes.fromhex("31d2"), regs=r_z1, regs_after=r_z2),
        ]

        cur_r = dict(r_z2)
        step_no = 3
        for i in range(n_iters):
            b_val = (i + 1) * 3
            events.append(TraceEvent(kind="insn", pos=f"50:{step_no}", ip=base + 0x3004, raw_bytes=bytes.fromhex("39ca"), regs=cur_r, regs_after=cur_r))
            events.append(TraceEvent(kind="insn", pos=f"50:{step_no+1}", ip=base + 0x3006, raw_bytes=bytes.fromhex("7d09"), regs=cur_r, regs_after=cur_r))
            r_ld = {**cur_r, "ebx": b_val}
            events.append(TraceEvent(kind="insn", pos=f"50:{step_no+2}", ip=base + 0x3008, raw_bytes=bytes.fromhex("0fb61c16"), regs=cur_r, regs_after=r_ld, mem_ea=buf_va + i, mem_val=b_val))
            r_add = {**r_ld, "eax": cur_r["eax"] + b_val}
            events.append(TraceEvent(kind="insn", pos=f"50:{step_no+3}", ip=base + 0x300C, raw_bytes=bytes.fromhex("01d8"), regs=r_ld, regs_after=r_add))
            r_inc = {**r_add, "edx": i + 1}
            events.append(TraceEvent(kind="insn", pos=f"50:{step_no+4}", ip=base + 0x300E, raw_bytes=bytes.fromhex("42"), regs=r_add, regs_after=r_inc))
            events.append(TraceEvent(kind="insn", pos=f"50:{step_no+5}", ip=base + 0x300F, raw_bytes=bytes.fromhex("ebf3"), regs=r_inc, regs_after=r_inc))
            cur_r = r_inc
            step_no += 6

        # Final header check (`i == 15 >= ecx`) exits loop to `0x3011: ret`
        events.append(TraceEvent(kind="insn", pos=f"50:{step_no}", ip=base + 0x3004, raw_bytes=bytes.fromhex("39ca"), regs=cur_r, regs_after=cur_r))
        events.append(TraceEvent(kind="insn", pos=f"50:{step_no+1}", ip=base + 0x3006, raw_bytes=bytes.fromhex("7d09"), regs=cur_r, regs_after=cur_r))
        events.append(TraceEvent(kind="insn", pos=f"50:{step_no+2}", ip=base + 0x3011, raw_bytes=bytes.fromhex("c3"), regs=cur_r, regs_after={**cur_r, "esp": sp0 + 4}))

        self.assertGreater(len(events), 90)
        fn_raw, meta = merge_ttd_traces_to_vir(
            [events],
            arch=core.Arch.X86,
            module_base=base,
            module_size=0x10000,
            entry_rva=0x3000,
            func_name="sum_buffer",
        )
        self.assertEqual(fn_raw.fidelity, "ttd_cfg_trace")
        self.assertEqual(meta["loop_backedges"], 1)

        fn_opt, c_src = _optimize_and_emit(fn_raw)
        # 95+ raw instructions compacted into 4 basic blocks (preheader, header, body, exit)!
        self.assertLessEqual(len(fn_opt.blocks), 5)
        self.assertLessEqual(fn_opt.optimized_ir_insns, 16)

        # Must contain PHI nodes for `sum` and `i` at the loop header
        phis = [i for b in fn_opt.blocks for i in b.insns if i.op == "PHI"]
        self.assertGreaterEqual(len(phis), 2)

        # Structured AST has a genuine `while` node (not unrolled copies!)
        ast_kinds = [nd["kind"] for nd in fn_opt.structured_ast]
        self.assertIn("while", ast_kinds)
        self.assertIn("while (", c_src)
        self.assertEqual(c_src.count("*(uint8_t*)"), 1)  # Body load emitted ONCE, not 15 times!
        self.assertIn("esi_0", c_src)
        self.assertIn("ecx_0", c_src)

    def test_bottom_tested_do_while_loop_compaction_12_iterations(self) -> None:
        """A 12-iteration bottom-tested `dec edx; jnz loop_top` hash loop compacts into a single `do { ... } while (...)`."""
        base = 0x400000
        sp0 = 0x19FF00
        n_iters = 12
        seed = 0x41

        r0 = {"eax": 0, "ecx": seed, "edx": n_iters, "esp": sp0}
        r1 = {**r0, "eax": 0x1505}
        events = [
            TraceEvent(kind="insn", pos="60:1", ip=base + 0x4000, raw_bytes=bytes.fromhex("b805150000"), regs=r0, regs_after=r1),
        ]
        cur = dict(r1)
        st_n = 2
        for _ in range(n_iters):
            h_mul = (cur["eax"] * 0x21) & 0xFFFFFFFF
            h_xor = h_mul ^ seed
            rem = cur["edx"] - 1
            rm = {**cur, "eax": h_mul}
            rx = {**rm, "eax": h_xor}
            rd = {**rx, "edx": rem}
            events.extend([
                TraceEvent(kind="insn", pos=f"60:{st_n}", ip=base + 0x4005, raw_bytes=bytes.fromhex("6bc021"), regs=cur, regs_after=rm),
                TraceEvent(kind="insn", pos=f"60:{st_n+1}", ip=base + 0x4008, raw_bytes=bytes.fromhex("31c8"), regs=rm, regs_after=rx),
                TraceEvent(kind="insn", pos=f"60:{st_n+2}", ip=base + 0x400A, raw_bytes=bytes.fromhex("4a"), regs=rx, regs_after=rd),
                TraceEvent(kind="insn", pos=f"60:{st_n+3}", ip=base + 0x400B, raw_bytes=bytes.fromhex("75f8"), regs=rd, regs_after=rd),
            ])
            cur = rd
            st_n += 4
        events.append(TraceEvent(kind="insn", pos=f"60:{st_n}", ip=base + 0x400D, raw_bytes=bytes.fromhex("c3"), regs=cur, regs_after={**cur, "esp": sp0 + 4}))

        fn_raw, meta = merge_ttd_traces_to_vir([events], arch=core.Arch.X86, module_base=base, module_size=0x10000, entry_rva=0x4000)
        self.assertEqual(meta["loop_backedges"], 1)
        fn_opt, c_src = _optimize_and_emit(fn_raw)
        self.assertLessEqual(len(fn_opt.blocks), 4)
        phis = [i for b in fn_opt.blocks for i in b.insns if i.op == "PHI"]
        self.assertGreaterEqual(len(phis), 2)
        self.assertTrue("do {" in c_src or "while (" in c_src, c_src)
        self.assertEqual(c_src.count("0x21"), 1)  # Multiply by 33 appears ONCE!

    def test_single_arm_unobserved_branch_coalesces_without_dangling_blocks(self) -> None:
        """When only 1 trace is supplied and a conditional branch's alternate target was never visited, no dangling block IDs exist."""
        tr_only_pass = self._build_diamond_trace(0x50)
        fn_raw, _ = merge_ttd_traces_to_vir([tr_only_pass], arch=core.Arch.X86, module_base=0x400000, module_size=0x10000, entry_rva=0x1000)
        valid_bids = {b.block_id for b in fn_raw.blocks}
        for b in fn_raw.blocks:
            for ins in b.insns:
                if ins.op == "JMP":
                    self.assertIn(str(ins.args[0]), valid_bids)
                elif ins.op == "BR_COND":
                    self.assertIn(str(ins.args[2]), valid_bids)
                    self.assertIn(str(ins.args[3]), valid_bids)
        fn_opt, c_src = _optimize_and_emit(fn_raw)
        self.assertEqual(len(fn_opt.blocks), 1)
        self.assertIn("ecx_0", c_src)
        self.assertTrue("0x101" in c_src or ("0x100" in c_src and "+ 1" in c_src), c_src)

    def test_lift_multi_ttd_traces_to_pseudo_c_multi_run_and_multi_call_indices(self) -> None:
        """Verify `lift_multi_ttd_traces_to_pseudo_c` in BOTH multi-.run mode and single-.run `call_indices` mode."""
        tr_pass = self._build_diamond_trace(0x60, mod_base=0x400000)
        tr_fail = self._build_diamond_trace(0x05, mod_base=0x500000)

        # Mode (a): Two separate .run files (`pass.run` and `fail.run`) at `function_rva="0x1000"`
        def _fake_query_multi_run(rp, **_kw):
            pos = "100:1" if "pass" in str(rp) else "200:1"
            return {"ok": True, "function_executions": {"0x1000": [{"position": pos}]}}

        def _fake_collect_multi_run(rp, *, start_position, **_kw):
            is_pass = "pass" in str(rp)
            return {
                "ok": True,
                "meta": {"arch": "x86", "module_name": "app.exe", "module_base": "400000" if is_pass else "500000", "module_size": "10000"},
                "summary": {"stop_reason": "returned_above_entry_sp"},
                "events": tr_pass if is_pass else tr_fail,
            }

        with mock.patch.object(slicer, "ensure_trace_indexed", return_value={"ok": True}), \
             mock.patch.object(slicer, "query_ttd_trace", side_effect=_fake_query_multi_run), \
             mock.patch.object(trace_lifter, "_collect_ttd_execution_steps", side_effect=_fake_collect_multi_run):
            res_a = lift_multi_ttd_traces_to_pseudo_c(
                ["pass.run", "fail.run"],
                function_rva="0x1000",
            )
            self.assertTrue(res_a["ok"], res_a)
            self.assertEqual(res_a["fidelity"], "ttd_multi_trace_cfg")
            self.assertEqual(res_a["traces_merged"], 2)
            self.assertEqual(res_a["cfg_stats"]["multi_arm_branches"], 1)
            self.assertIn("if (", res_a["pseudo_c"])
            self.assertIn("} else {", res_a["pseudo_c"])

            # Also verify MCP server `ttd_query_and_context(lift_multi_trace=True)` & `ttd_lift_to_pseudo_c(extra_run_paths=...)`
            mcp_obj = ttd_mcp_server.MCPServer("test-ttd")
            from vmplens.ttd import register_mcp_tools
            captured_fns: dict[str, object] = {}
            orig_tool = mcp_obj.tool

            def _capturing_tool(*a, **kw):
                dec = orig_tool(*a, **kw)
                def _wrap(fn):
                    captured_fns[fn.__name__] = fn
                    return dec(fn)
                return _wrap

            mcp_obj.tool = _capturing_tool  # type: ignore[method-assign]
            reg_names = register_mcp_tools(mcp_obj)
            self.assertEqual(len(reg_names), 7)
            mcp_lift_res = captured_fns["ttd_lift_to_pseudo_c"](  # type: ignore[operator]
                "pass.run",
                extra_run_paths=["fail.run"],
                function_rva="0x1000",
            )
            self.assertTrue(mcp_lift_res["ok"])
            self.assertEqual(mcp_lift_res["traces_merged"], 2)

            mcp_qc_res = captured_fns["ttd_query_and_context"](  # type: ignore[operator]
                "pass.run",
                compare_run_path="fail.run",
                function_rvas=["0x1000"],
                lift_multi_trace=True,
            )
            self.assertTrue(mcp_qc_res["ok"])
            self.assertEqual(mcp_qc_res["traces_merged"], 2)

        # Mode (b): Single `.run` file across multiple `call_indices=[0, 1]`
        def _fake_query_single_run(_rp, **_kw):
            return {
                "ok": True,
                "function_executions": {
                    "0x1000": [{"position": "110:1"}, {"position": "150:1"}, {"position": "190:1"}]
                },
            }

        def _fake_collect_single_run(_rp, *, start_position, **_kw):
            evs = tr_pass if start_position == "110:1" else tr_fail
            return {
                "ok": True,
                "meta": {"arch": "x86", "module_name": "app.exe", "module_base": "400000", "module_size": "10000"},
                "summary": {"stop_reason": "returned_above_entry_sp"},
                "events": evs,
            }

        with mock.patch.object(slicer, "ensure_trace_indexed", return_value={"ok": True}), \
             mock.patch.object(slicer, "query_ttd_trace", side_effect=_fake_query_single_run), \
             mock.patch.object(trace_lifter, "_collect_ttd_execution_steps", side_effect=_fake_collect_single_run):
            res_b = lift_multi_ttd_traces_to_pseudo_c(
                ["combined.run"],
                function_rva=0x1000,
                call_indices=[0, 1],
            )
            self.assertTrue(res_b["ok"], res_b)
            self.assertEqual(res_b["fidelity"], "ttd_multi_trace_cfg")
            self.assertEqual(res_b["traces_merged"], 2)
            self.assertIn("if (", res_b["pseudo_c"])
            self.assertIn("} else {", res_b["pseudo_c"])

    def test_x64_multitrace_test_jz_heap_load_and_ext_call(self) -> None:
        """Verify x64 (`Arch.X64`) 2-trace merge with `test rcx, rcx; jz`, 64-bit heap load `[rcx+0x18]`, and `CALL_EXT`."""
        base = 0x00007FF700000000
        sp0 = 0x000000A0012FF800
        obj_va = 0x0000022099887000

        # +0x5000: 48 85 C9        test rcx, rcx        (3B -> +0x5003)
        # +0x5003: 74 0B           jz   +0x5010         (2B -> +0x5005; +0x5005 + 0x0B = +0x5010)
        # +0x5005: 48 8B 49 18     mov  rcx, [rcx+0x18] (4B -> +0x5009) + ext_call kernel32!SetLastError
        # +0x5009: B8 01 00 00 00  mov  eax, 1          (5B -> +0x500E)
        # +0x500E: EB 05           jmp  +0x5015         (2B -> +0x5010; +0x5010 + 0x05 = +0x5015)
        # +0x5010: B8 00 00 00 00  mov  eax, 0          (5B -> +0x5015)
        # +0x5015: C3              ret                  (1B)
        r_ok0 = {"rax": 0, "rcx": obj_va, "rdx": 0, "r8": 0, "r9": 0, "rsp": sp0}
        r_ok1 = {**r_ok0, "rcx": 0x27}
        r_ok2 = {**r_ok1, "rax": 1}
        tr_nonnull = [
            TraceEvent(kind="insn", pos="10:1", ip=base + 0x5000, raw_bytes=bytes.fromhex("4885c9"), regs=r_ok0, regs_after=r_ok0),
            TraceEvent(kind="insn", pos="10:2", ip=base + 0x5003, raw_bytes=bytes.fromhex("740b"), regs=r_ok0, regs_after=r_ok0),
            TraceEvent(kind="insn", pos="10:3", ip=base + 0x5005, raw_bytes=bytes.fromhex("488b4918"), regs=r_ok0, regs_after=r_ok1, mem_ea=obj_va + 0x18, mem_val=0x27),
            TraceEvent(kind="ext_call", pos="10:4", ret_pos="10:5", ip=0x00007FF811112222, api_symbol="KERNEL32!SetLastError", regs=r_ok1, ret_val=0, regs_after=r_ok1),
            TraceEvent(kind="insn", pos="10:6", ip=base + 0x5009, raw_bytes=bytes.fromhex("b801000000"), regs=r_ok1, regs_after=r_ok2),
            TraceEvent(kind="insn", pos="10:7", ip=base + 0x500E, raw_bytes=bytes.fromhex("eb05"), regs=r_ok2, regs_after=r_ok2),
            TraceEvent(kind="insn", pos="10:8", ip=base + 0x5015, raw_bytes=bytes.fromhex("c3"), regs=r_ok2, regs_after={**r_ok2, "rsp": sp0 + 8}),
        ]

        r_nil0 = {"rax": 99, "rcx": 0, "rdx": 0, "r8": 0, "r9": 0, "rsp": sp0}
        r_nil1 = {**r_nil0, "rax": 0}
        tr_null = [
            TraceEvent(kind="insn", pos="20:1", ip=base + 0x5000, raw_bytes=bytes.fromhex("4885c9"), regs=r_nil0, regs_after=r_nil0),
            TraceEvent(kind="insn", pos="20:2", ip=base + 0x5003, raw_bytes=bytes.fromhex("740b"), regs=r_nil0, regs_after=r_nil0),
            TraceEvent(kind="insn", pos="20:3", ip=base + 0x5010, raw_bytes=bytes.fromhex("b800000000"), regs=r_nil0, regs_after=r_nil1),
            TraceEvent(kind="insn", pos="20:4", ip=base + 0x5015, raw_bytes=bytes.fromhex("c3"), regs=r_nil1, regs_after={**r_nil1, "rsp": sp0 + 8}),
        ]

        fn_raw, meta = merge_ttd_traces_to_vir(
            [tr_nonnull, tr_null],
            arch=core.Arch.X64,
            module_base=base,
            module_size=0x20000,
            entry_rva=0x5000,
            func_name="validate_ctx_x64",
        )
        self.assertEqual(fn_raw.fidelity, "ttd_multi_trace_cfg")
        self.assertEqual(len(meta["external_calls"]), 1)
        fn_opt, c_src = _optimize_and_emit(fn_raw)
        self.assertIn("uint64_t rcx_0", c_src)
        self.assertIn("if (", c_src)
        self.assertIn("} else {", c_src)
        self.assertIn("0x18", c_src)
        self.assertIn("KERNEL32__SetLastError", c_src)

        if codegen.keystone_available():
            nat = codegen.compile_vir_to_native(fn_opt)
            self.assertIsNone(nat.get("assembler_error"), nat)
            self.assertGreater(nat.get("machine_code_size", 0), 0)
            self.assertGreater(len(nat.get("_raw_bytes") or b""), 0)

    def test_combined_loop_and_post_loop_multitrace_branch(self) -> None:
        """Merging 2 traces that both run a 10+ iteration loop and then diverge on the computed checksum."""
        base = 0x400000
        sp0 = 0x19FF00

        # +0x6000: 31 C0           xor eax, eax       (2B -> +0x6002)
        # +0x6002: 01 C8           add eax, ecx       (2B -> +0x6004)  <- loop header
        # +0x6004: 4A              dec edx            (1B -> +0x6005)
        # +0x6005: 75 FB           jnz +0x6002        (2B -> +0x6007; +0x6007 - 5 = +0x6002)
        # +0x6007: 3D 64 00 00 00  cmp eax, 0x64      (5B -> +0x600C)
        # +0x600C: 75 06           jne +0x6014        (2B -> +0x600E; +0x600E + 6 = +0x6014)
        # +0x600E: B8 01 00 00 00  mov eax, 1         (5B -> +0x6013)
        # +0x6013: C3              ret                (1B -> +0x6014)
        # +0x6014: B8 00 00 00 00  mov eax, 0         (5B -> +0x6019)
        # +0x6019: C3              ret                (1B)
        def _mk_loop_branch_trace(step_val: int, iters: int) -> list[TraceEvent]:
            r0 = {"eax": 9, "ecx": step_val, "edx": iters, "esp": sp0}
            cur = {**r0, "eax": 0}
            evs = [TraceEvent(kind="insn", pos="1:1", ip=base + 0x6000, raw_bytes=bytes.fromhex("31c0"), regs=r0, regs_after=cur)]
            k = 2
            for _ in range(iters):
                r_add = {**cur, "eax": (cur["eax"] + step_val) & 0xFFFFFFFF}
                r_dec = {**r_add, "edx": cur["edx"] - 1}
                evs.extend([
                    TraceEvent(kind="insn", pos=f"1:{k}", ip=base + 0x6002, raw_bytes=bytes.fromhex("01c8"), regs=cur, regs_after=r_add),
                    TraceEvent(kind="insn", pos=f"1:{k+1}", ip=base + 0x6004, raw_bytes=bytes.fromhex("4a"), regs=r_add, regs_after=r_dec),
                    TraceEvent(kind="insn", pos=f"1:{k+2}", ip=base + 0x6005, raw_bytes=bytes.fromhex("75fb"), regs=r_dec, regs_after=r_dec),
                ])
                cur = r_dec
                k += 3
            evs.extend([
                TraceEvent(kind="insn", pos=f"1:{k}", ip=base + 0x6007, raw_bytes=bytes.fromhex("3d64000000"), regs=cur, regs_after=cur),
                TraceEvent(kind="insn", pos=f"1:{k+1}", ip=base + 0x600C, raw_bytes=bytes.fromhex("7506"), regs=cur, regs_after=cur),
            ])
            if cur["eax"] == 0x64:
                r_ok = {**cur, "eax": 1}
                evs.extend([
                    TraceEvent(kind="insn", pos=f"1:{k+2}", ip=base + 0x600E, raw_bytes=bytes.fromhex("b801000000"), regs=cur, regs_after=r_ok),
                    TraceEvent(kind="insn", pos=f"1:{k+3}", ip=base + 0x6013, raw_bytes=bytes.fromhex("c3"), regs=r_ok, regs_after={**r_ok, "esp": sp0 + 4}),
                ])
            else:
                r_bad = {**cur, "eax": 0}
                evs.extend([
                    TraceEvent(kind="insn", pos=f"1:{k+2}", ip=base + 0x6014, raw_bytes=bytes.fromhex("b800000000"), regs=cur, regs_after=r_bad),
                    TraceEvent(kind="insn", pos=f"1:{k+3}", ip=base + 0x6019, raw_bytes=bytes.fromhex("c3"), regs=r_bad, regs_after={**r_bad, "esp": sp0 + 4}),
                ])
            return evs

        tr_hit = _mk_loop_branch_trace(step_val=10, iters=10)   # 10 * 10 == 100 (0x64) -> Pass!
        tr_miss = _mk_loop_branch_trace(step_val=7, iters=12)   # 7 * 12 == 84 != 0x64  -> Fail!

        fn_raw, meta = merge_ttd_traces_to_vir([tr_hit, tr_miss], arch=core.Arch.X86, module_base=base, module_size=0x10000, entry_rva=0x6000)
        self.assertEqual(fn_raw.fidelity, "ttd_multi_trace_cfg")
        self.assertEqual(meta["loop_backedges"], 1)
        self.assertEqual(meta["multi_arm_branches"], 2)

        fn_opt, c_src = _optimize_and_emit(fn_raw)
        self.assertTrue("do {" in c_src or "while (" in c_src, c_src)
        self.assertIn("if (", c_src)
        self.assertIn("0x64", c_src)
        self.assertIn("return 1;", c_src)
        self.assertIn("return 0;", c_src)

    def test_indirect_jump_table_switch_across_three_traces(self) -> None:
        """3 traces diverging at an indirect jump table `jmp dword ptr [ecx*4 + 0x408000]` synthesize a multi-arm cascade."""
        base = 0x400000
        sp0 = 0x19FF00

        def _mk_sw_trace(case_idx: int, target_rva: int, ret_v: int) -> list[TraceEvent]:
            r0 = {"eax": 0, "ecx": case_idx, "esp": sp0}
            r1 = {**r0, "eax": ret_v}
            # FF 24 8D 00 80 40 00 -> `jmp dword ptr [ecx*4 + 0x408000]` (7B)
            return [
                TraceEvent(kind="insn", pos="1:1", ip=base + 0x7000, raw_bytes=bytes.fromhex("ff248d00804000"), regs=r0, regs_after=r0),
                TraceEvent(kind="insn", pos="1:2", ip=base + target_rva, raw_bytes=bytes.fromhex(f"b8{ret_v:02x}000000"), regs=r0, regs_after=r1),
                TraceEvent(kind="insn", pos="1:3", ip=base + target_rva + 5, raw_bytes=bytes.fromhex("c3"), regs=r1, regs_after={**r1, "esp": sp0 + 4}),
            ]

        traces = [
            _mk_sw_trace(0, 0x7020, 0xA1),
            _mk_sw_trace(1, 0x7030, 0xB2),
            _mk_sw_trace(2, 0x7040, 0xC3),
        ]
        fn_raw, meta = merge_ttd_traces_to_vir(traces, arch=core.Arch.X86, module_base=base, module_size=0x10000, entry_rva=0x7000)
        self.assertEqual(meta["multi_arm_branches"], 2)
        fn_opt, c_src = _optimize_and_emit(fn_raw)
        self.assertGreaterEqual(c_src.count("if ("), 2)
        self.assertIn("0xA1", c_src)
        self.assertIn("0xB2", c_src)
        self.assertIn("0xC3", c_src)

    def test_backward_compatibility_with_single_trace_api(self) -> None:
        """Existing single-trace `lift_ttd_steps_to_vir` keeps `fidelity == 'ttd_concrete_trace'` and single block `B0`."""
        tr = self._build_diamond_trace(0x50)
        fn_single, _ = lift_ttd_steps_to_vir(tr, arch=core.Arch.X86, module_base=0x400000, module_size=0x10000, entry_rva=0x1000)
        self.assertEqual(fn_single.fidelity, "ttd_concrete_trace")
        self.assertEqual([b.block_id for b in fn_single.blocks], ["B0"])
        self.assertTrue(callable(lift_ttd_trace_to_pseudo_c))
        self.assertEqual(ttd_mcp_server._selftest(), 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
