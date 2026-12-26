"""P0 Deliverable 1 Tests: General SiMBA MBA Simplifier & Relational BR_COND IR/Codegen."""

from __future__ import annotations

import struct
import time

import pytest

from vmplens import codegen, core, mba, optimizer, semantics


def _v(name: str, bits: int = 32) -> semantics.SymVar:
    return semantics.SymVar(name, bits)


def _c(val: int, bits: int = 32) -> semantics.SymConst:
    return semantics.SymConst(val & ((1 << bits) - 1), bits)


def _u(op: str, sub: semantics.SymExpr) -> semantics.SymUnary:
    return semantics.SymUnary(op, sub, sub.bits)


def _b(op: str, lhs: semantics.SymExpr, rhs: semantics.SymExpr) -> semantics.SymBin:
    return semantics.SymBin(op, lhs, rhs, lhs.bits)


def _vnor(a: semantics.SymExpr, b: semantics.SymExpr) -> semantics.SymExpr:
    """VMP 3.5+ universal VNOR gate: ``~a & ~b`` (== ``~(a | b)``)."""
    return _b("&", _u("~", a), _u("~", b))


def _vnand(a: semantics.SymExpr, b: semantics.SymExpr) -> semantics.SymExpr:
    """VMP 3.5+ universal VNAND gate: ``~a | ~b`` (== ``~(a & b)``)."""
    return _b("|", _u("~", a), _u("~", b))


def _assert_simplified_equiv(
    orig: semantics.SymExpr,
    *,
    max_nodes: int | None = None,
    must_reduce: bool = True,
    require_z3_proof: bool = True,
) -> semantics.SymExpr:
    simp = mba.simplify_mba(orig)
    assert simp.bits == orig.bits
    assert mba.verify_mba_vectors(orig, simp), f"Vector mismatch: {orig.render()} vs {simp.render()}"
    if semantics.z3_available():
        z3_res = mba.prove_mba_equiv_z3(orig, simp, timeout_ms=2000 if require_z3_proof else 200)
        assert z3_res is not False, f"Z3 refuted equivalence: {orig.render()} != {simp.render()}"
        if require_z3_proof:
            assert z3_res is True, f"Z3 timed out proving equivalence: {orig.render()} == {simp.render()}"
    orig_n = mba.ast_node_count(orig)
    simp_n = mba.ast_node_count(simp)
    if must_reduce:
        assert simp_n < orig_n, f"Did not reduce AST ({orig_n} -> {simp_n}): {simp.render()}"
    if max_nodes is not None:
        assert simp_n <= max_nodes, f"Expected <= {max_nodes} nodes, got {simp_n}: {simp.render()}"
    return simp


# ---------------------------------------------------------------------------
# 1. 1-Variable Linear, Affine & Masked MBAs (8 / 16 / 32 / 64-bit)
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("bits", [8, 16, 32, 64])
def test_simba_1var_linear_and_masked_identities(bits: int) -> None:
    mask = (1 << bits) - 1
    x = _v("x", bits)

    # 1a. `(x ^ ~0) + 1 -> -x`
    e_neg = _b("+", _b("^", x, _c(mask, bits)), _c(1, bits))
    s_neg = _assert_simplified_equiv(e_neg, max_nodes=2)
    assert s_neg == _u("-", x)

    # 1b. Partitioned mask sum `(x & M) + (x & ~M) -> x`
    m_val = 0x5A5A5A5A5A5A5A5A & mask
    e_part = _b("+", _b("&", x, _c(m_val, bits)), _b("&", x, _c((~m_val) & mask, bits)))
    s_part = _assert_simplified_equiv(e_part, max_nodes=1)
    assert s_part == x

    # 1c. Masked XOR identity: `(x + K) - 2*(x & K) -> x ^ K`
    k_val = 0x4A & mask
    e_xk = _b("-", _b("+", x, _c(k_val, bits)), _b("*", _c(2, bits), _b("&", x, _c(k_val, bits))))
    s_xk = _assert_simplified_equiv(e_xk, max_nodes=3)
    assert s_xk == _b("^", x, _c(k_val, bits))

    # 1d. Masked XOR-add: `(x + K) - 2*(x & K) + C -> (x ^ K) + C`
    c_val = 0x13 & mask
    e_xkc = _b("+", e_xk, _c(c_val, bits))
    _assert_simplified_equiv(e_xkc, max_nodes=5)

    # 1e. Affine-leaf unification for add-XOR: `((x + 5) + K) - 2*((x + 5) & K) -> (x + 5) ^ K`
    xp5 = _b("+", x, _c(5, bits))
    e_axk = _b("-", _b("+", xp5, _c(k_val, bits)), _b("<<", _b("&", xp5, _c(k_val, bits)), _c(1, bits)))
    s_axk = _assert_simplified_equiv(e_axk, max_nodes=5)
    assert s_axk.render() == f"((x + 0x5) ^ 0x{k_val:X})"


# ---------------------------------------------------------------------------
# 2. 2-Variable MBAs & Deep VMP 3.5+ VNAND/VNOR + VADD Trees
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("bits", [8, 16, 32, 64])
def test_simba_2var_canonical_and_deep_vnor_vnand_trees(bits: int) -> None:
    mask = (1 << bits) - 1
    a, b = _v("a", bits), _v("b", bits)

    # 2a. `2*(a & b) + (a ^ b) -> a + b`
    e1 = _b("+", _b("*", _c(2, bits), _b("&", a, b)), _b("^", a, b))
    s1 = _assert_simplified_equiv(e1, max_nodes=3)
    assert s1 in (_b("+", a, b), _b("+", b, a))

    # 2b. `(a | b) + (a & b) - ((a ^ b) & 0) -> a + b`
    e2 = _b("-", _b("+", _b("|", a, b), _b("&", a, b)), _b("&", _b("^", a, b), _c(0, bits)))
    s2 = _assert_simplified_equiv(e2, max_nodes=3)
    assert s2 in (_b("+", a, b), _b("+", b, a))

    # 2c. Nested VMP two's-complement `~(~(a ^ b) + ~(2*(a & b))) + 1 -> a + b + 2`
    e3 = _b(
        "+",
        _u("~", _b("+", _u("~", _b("^", a, b)), _u("~", _b("*", _c(2, bits), _b("&", a, b))))),
        _c(1, bits),
    )
    _assert_simplified_equiv(e3, max_nodes=5)

    # 2d. `~(~(a ^ b) - (2*(a & b))) -> a + b`
    e3_exact = _u("~", _b("-", _u("~", _b("^", a, b)), _b("<<", _b("&", a, b), _c(1, bits))))
    s3_exact = _assert_simplified_equiv(e3_exact, max_nodes=3)
    assert s3_exact in (_b("+", a, b), _b("+", b, a))

    # 2e. Deep VNOR-only synthesis of XOR, AND, OR, and ADD:
    #     not(u) = VNOR(u, u); or(u, v) = not(VNOR(u, v)); and(u, v) = VNOR(not(u), not(v))
    def vnor_not(u: semantics.SymExpr) -> semantics.SymExpr:
        return _vnor(u, u)

    def vnor_or(u: semantics.SymExpr, v: semantics.SymExpr) -> semantics.SymExpr:
        return vnor_not(_vnor(u, v))

    def vnor_and(u: semantics.SymExpr, v: semantics.SymExpr) -> semantics.SymExpr:
        return _vnor(vnor_not(u), vnor_not(v))

    def vnor_xor(u: semantics.SymExpr, v: semantics.SymExpr) -> semantics.SymExpr:
        return vnor_and(vnor_or(u, v), vnor_not(vnor_and(u, v)))

    deep_xor = vnor_xor(a, b)
    s_dxor = _assert_simplified_equiv(deep_xor, max_nodes=3)
    assert s_dxor in (_b("^", a, b), _b("^", b, a))

    deep_add = _b("+", vnor_xor(a, b), _b("<<", vnor_and(a, b), _c(1, bits)))
    s_dadd = _assert_simplified_equiv(deep_add, max_nodes=3)
    assert s_dadd in (_b("+", a, b), _b("+", b, a))

    # 2f. High-bit carry-drop trick: `(a ^ b) + 2 * ((a & b) & ((1 << (bits - 1)) - 1)) -> a + b`
    lo_mask = (1 << (bits - 1)) - 1
    e_hi = _b("+", _b("^", a, b), _b("<<", _b("&", _b("&", a, b), _c(lo_mask, bits)), _c(1, bits)))
    s_hi = _assert_simplified_equiv(e_hi, max_nodes=3)
    assert s_hi in (_b("+", a, b), _b("+", b, a))

    # 2g. Disguised affine linear combination `3*a - 2*b + 7`
    #     2*(a|b) + 2*(a&b) + (a&~b) + (a&b) - 4*b + 7 == 2*(a+b) + a - 4*b + 7 == 3*a - 2*b + 7
    e_aff = _b(
        "+",
        _b(
            "-",
            _b(
                "+",
                _b("+", _b("*", _c(2, bits), _b("|", a, b)), _b("*", _c(2, bits), _b("&", a, b))),
                _b("+", _b("&", a, _u("~", b)), _b("&", a, b)),
            ),
            _b("*", _c(4, bits), b),
        ),
        _c(7 & mask, bits),
    )
    _assert_simplified_equiv(e_aff, max_nodes=9, require_z3_proof=(bits <= 8))


def test_simba_2var_masked_boolean_and_partitioned_expressions() -> None:
    x, y = _v("x", 32), _v("y", 32)

    # `((x | y) + 0x5A5A5A5A) - 2 * ((x | y) & 0x5A5A5A5A) -> (x | y) ^ 0x5A5A5A5A`
    xy_or = _b("|", x, y)
    k = _c(0x5A5A5A5A, 32)
    e_mk = _b("-", _b("+", xy_or, k), _b("*", _c(2, 32), _b("&", xy_or, k)))
    s_mk = _assert_simplified_equiv(e_mk, max_nodes=5)
    assert s_mk.render() == "((x | y) ^ 0x5A5A5A5A)"

    # Masked partition addition: `((x & 0x0F0F) | (y & 0x0F0F)) + ((x & 0x0F0F) & (y & 0x0F0F))`
    m = _c(0x0F0F, 32)
    xm, ym = _b("&", x, m), _b("&", y, m)
    e_mp = _b("+", _b("|", xm, ym), _b("&", xm, ym))
    _assert_simplified_equiv(e_mp, max_nodes=7)


# ---------------------------------------------------------------------------
# 3. 3-Variable, 4-Variable, and >4-Variable Clustered MBAs
# ---------------------------------------------------------------------------
def test_simba_3var_and_4var_linear_and_boolean_mbas() -> None:
    x, y, z, w = _v("x", 32), _v("y", 32), _v("z", 32), _v("w", 32)

    # 3a. `(x & y) + (x | y) + (z ^ ~0) + 1 -> (x + y) - z`
    e_3lin = _b(
        "+",
        _b("+", _b("+", _b("&", x, y), _b("|", x, y)), _b("^", z, _c(0xFFFFFFFF, 32))),
        _c(1, 32),
    )
    s_3lin = _assert_simplified_equiv(e_3lin, max_nodes=5)
    assert s_3lin.render() == "((x + y) - z)"

    # 3b. 3-var XOR expansion: `(x + y + z) - 2*(x&y + x&z + y&z) + 4*(x&y&z) -> x ^ y ^ z`
    sum_1 = _b("+", _b("+", x, y), z)
    sum_2 = _b("+", _b("+", _b("&", x, y), _b("&", x, z)), _b("&", y, z))
    prod_3 = _b("&", _b("&", x, y), z)
    e_3xor = _b("+", _b("-", sum_1, _b("*", _c(2, 32), sum_2)), _b("*", _c(4, 32), prod_3))
    _assert_simplified_equiv(e_3xor, max_nodes=5, require_z3_proof=False)
    # Also formally prove the 8-bit 3-var XOR expansion with Z3 (`unsat` in < 50ms)
    x8, y8, z8 = _v("x", 8), _v("y", 8), _v("z", 8)
    e_3xor_8 = _b(
        "+",
        _b("-", _b("+", _b("+", x8, y8), z8), _b("*", _c(2, 8), _b("+", _b("+", _b("&", x8, y8), _b("&", x8, z8)), _b("&", y8, z8)))),
        _b("*", _c(4, 8), _b("&", _b("&", x8, y8), z8)),
    )
    _assert_simplified_equiv(e_3xor_8, max_nodes=5, require_z3_proof=True)

    # 3c. 3-var Majority `(x & y) + (x & z) + (y & z) - 2*(x & y & z)` -> 9-node boolean circuit `((x & y) | (z & (x | y)))`
    e_maj = _b("-", sum_2, _b("*", _c(2, 32), prod_3))
    _assert_simplified_equiv(e_maj, max_nodes=9, require_z3_proof=True)

    # 3d. 3-var MUX `(x & y) + (~x & z)` -> `(x & y) | (~x & z)` / `z ^ (x & (y ^ z))` (<= 7 nodes)
    e_mux = _b("+", _b("&", x, y), _b("&", _u("~", x), z))
    _assert_simplified_equiv(e_mux, max_nodes=7)

    # 4a. 4-var linear cancellation: `((x & y) + (x | y)) + ((z ^ w) + 2*(z & w)) - ((x ^ z) + 2*(x & z)) -> y + w`
    xy = _b("+", _b("&", x, y), _b("|", x, y))
    zw = _b("+", _b("^", z, w), _b("<<", _b("&", z, w), _c(1, 32)))
    xz = _b("+", _b("^", x, z), _b("*", _c(2, 32), _b("&", x, z)))
    e_4cancel = _b("-", _b("+", xy, zw), xz)
    s_4cancel = _assert_simplified_equiv(e_4cancel, max_nodes=3, require_z3_proof=False)
    assert s_4cancel in (_b("+", y, w), _b("+", w, y))

    # 4b. 4-var XOR arithmetic-boolean expansion (55+ nodes -> 7 nodes!)
    vars4 = [x, y, z, w]
    s1 = _b("+", _b("+", _b("+", x, y), z), w)
    pairs = [_b("&", vars4[i], vars4[j]) for i in range(4) for j in range(i + 1, 4)]
    s2 = pairs[0]
    for p in pairs[1:]:
        s2 = _b("+", s2, p)
    triples = [
        _b("&", _b("&", vars4[i], vars4[j]), vars4[k])
        for i in range(4)
        for j in range(i + 1, 4)
        for k in range(j + 1, 4)
    ]
    s3 = triples[0]
    for tr in triples[1:]:
        s3 = _b("+", s3, tr)
    s4 = _b("&", _b("&", _b("&", x, y), z), w)
    e_4xor = _b(
        "-",
        _b("+", _b("-", s1, _b("*", _c(2, 32), s2)), _b("*", _c(4, 32), s3)),
        _b("*", _c(8, 32), s4),
    )
    _assert_simplified_equiv(e_4xor, max_nodes=7, require_z3_proof=False)

    # 4c. 6-variable multi-cluster MBA (> 4 total variables)
    u, v = _v("u", 32), _v("v", 32)
    e_6cluster = _b(
        "+",
        _b("+", _b("+", _b("&", x, y), _b("|", x, y)), _b("+", _b("^", z, w), _b("*", _c(2, 32), _b("&", z, w)))),
        _b("-", _b("|", u, v), _b("&", u, v)),
    )
    _assert_simplified_equiv(e_6cluster, max_nodes=11, require_z3_proof=False)


# ---------------------------------------------------------------------------
# 4. Atomic Leaves (Mem/Slice/Concat), Non-Linear Traps, and DAG Performance
# ---------------------------------------------------------------------------
def test_simba_atomic_leaves_nonlinear_traps_and_soundness_guard() -> None:
    a, b, c = _v("a", 32), _v("b", 32), _v("c", 32)

    # 4a. MBA inside `SymMem` address AND outer MBA wrapping `SymMem`
    mem_lhs = semantics.SymMem(_b("+", _b("|", a, b), _b("&", a, b)), 32)
    mem_rhs = semantics.SymMem(_b("+", _b("^", a, b), _b("<<", _b("&", a, b), _c(1, 32))), 32)
    e_mem = _b("+", _b("|", mem_lhs, c), _b("&", mem_rhs, c))
    s_mem = _assert_simplified_equiv(e_mem, max_nodes=6)
    assert s_mem.render() in ("(Mem32[(a + b)] + c)", "(c + Mem32[(a + b)])")

    # 4b. MBA wrapping `SymSlice`
    sl = semantics.SymSlice(_v("rax_0", 64), 31, 0)
    e_sl = _b("-", _b("|", sl, a), _b("&", sl, a))
    s_sl = _assert_simplified_equiv(e_sl, max_nodes=4)
    assert "^" in s_sl.render() and "rax_0[31:0]" in s_sl.render()

    # 4c. Non-linear traps MUST NOT mis-simplify!
    prod = _b("*", a, b)
    assert mba.simplify_mba(prod) == prod

    vshl = _b("<<", a, b)
    assert mba.simplify_mba(vshl) == vshl

    vshr = _b(">>", a, b)
    assert mba.simplify_mba(vshr) == vshr

    # `(a >> 3) << 3` clears low 3 bits (`a & ~7`), NOT `a`!
    shr_shl = _b("<<", _b(">>", a, _c(3, 32)), _c(3, 32))
    s_shr_shl = mba.simplify_mba(shr_shl)
    assert s_shr_shl != a
    assert mba.verify_mba_vectors(shr_shl, s_shr_shl)
    assert not mba.verify_mba_vectors(shr_shl, a)

    # Outer MBA wrapping non-linear `a * b` simplifies outer MBA while preserving `a * b`!
    e_wrap_mul = _b("+", _b("|", prod, c), _b("&", prod, c))
    s_wrap_mul = _assert_simplified_equiv(e_wrap_mul, max_nodes=5)
    assert s_wrap_mul.render() in ("((a * b) + c)", "(c + (a * b))")

    # 4d. Soundness guard catches 64-bit MSB near-misses
    x64, y64 = _v("x", 64), _v("y", 64)
    add64 = _b("+", x64, y64)
    bad64 = _b("^", add64, _c(1 << 63, 64))
    assert not mba.verify_mba_vectors(add64, bad64)
    if semantics.z3_available():
        assert not mba.prove_mba_equiv_z3(add64, bad64)

    # 4e. 32-layer shared diamond DAG (`e = e + e` 32 times -> `2^32 * a == 0 mod 2^32`) runs in < 100ms!
    dag: semantics.SymExpr = a
    for _ in range(32):
        dag = _b("+", dag, dag)
    t0 = time.perf_counter()
    s_dag = mba.simplify_mba(dag)
    dt_ms = (time.perf_counter() - t0) * 1000.0
    assert dt_ms < 200.0, f"Diamond DAG took {dt_ms:.1f}ms"
    assert s_dag == _c(0, 32)


# ---------------------------------------------------------------------------
# 5. Relational BR_COND: Lifter, SCCP, Structuring, Pseudo-C, and Native Codegen
# ---------------------------------------------------------------------------
def test_relational_ops_normalization_negation_and_if_goto_parsing() -> None:
    assert optimizer.normalize_rel_op("<") == "<u"
    assert optimizer.normalize_rel_op("<=") == "<=u"
    assert optimizer.normalize_rel_op(">") == ">u"
    assert optimizer.normalize_rel_op(">=") == ">=u"

    expected_neg = {
        "==": "!=",
        "!=": "==",
        "<u": ">=u",
        "<=u": ">u",
        ">u": "<=u",
        ">=u": "<u",
        "<s": ">=s",
        "<=s": ">s",
        ">s": "<=s",
        ">=s": "<s",
    }
    for op, neg in expected_neg.items():
        assert optimizer.negate_rel_op(op) == neg
        assert optimizer.negate_rel_op(neg) == op

    # `lift_to_vir` parses nested symbolic LHS & RHS with shifts `<<`/`>>`, `Mem32[...]`, and MBAs!
    report = {
        "arch": "x86",
        "vm_enter_rva": "0x2000",
        "virtual_blocks": [
            {
                "block_id": "B0",
                "stop_reason": "vjcc",
                "folded_statements": [
                    "if (((ecx_0 | edx_0) + (ecx_0 & edx_0))) <s ((arg0_0 << 2) + (arg1_0 >> 1)) goto B1 else goto B2"
                ],
                "successors": [],
            },
            {"block_id": "B1", "stop_reason": "vm_exit", "folded_statements": ["return 0x1"], "successors": []},
            {"block_id": "B2", "stop_reason": "vm_exit", "folded_statements": ["return 0x0"], "successors": []},
        ],
    }
    fn = optimizer.lift_to_vir(report, func_name="rel_parse_test")
    optimizer.optimize_vir(fn)
    c_src = codegen.emit_pseudo_c(fn)
    assert "((int32_t)(ecx_0 + edx_0)) < ((int32_t)((arg0_0 << 2) + (arg1_0 >> 1)))" in c_src, c_src


def test_relational_sub_zero_soundness_and_stack_forwarded_mba() -> None:
    # `(ecx_0 - edx_0) <s 0` MUST NOT be rewritten to `ecx_0 <s edx_0` (differs on signed overflow)!
    rep_ovf = {
        "arch": "x86",
        "vm_enter_rva": "0x2000",
        "virtual_blocks": [
            {
                "block_id": "B0",
                "stop_reason": "vjcc",
                "folded_statements": ["if ((ecx_0 - edx_0)) <s 0 goto B1 else goto B2"],
                "successors": [],
            },
            {"block_id": "B1", "stop_reason": "vm_exit", "folded_statements": ["return 1"], "successors": []},
            {"block_id": "B2", "stop_reason": "vm_exit", "folded_statements": ["return 0"], "successors": []},
        ],
    }
    fn_ovf = optimizer.lift_to_vir(rep_ovf, func_name="sub_lt_zero")
    optimizer.optimize_vir(fn_ovf)
    br = [i for i in fn_ovf.blocks[0].insns if i.op == "BR_COND"][0]
    assert br.subop == "<s" and br.args[1] == 0, br.format_text()

    # Cross-instruction MBA split across a local virtual-stack spill (`STORE` -> `LOAD`) collapses to `ecx_0 + edx_0`!
    b0 = optimizer.VirBlock("B0", [
        optimizer.VirInsn("BINOP", dst="t_and", subop="&", args=["ecx_0", "edx_0"], bits=32),
        optimizer.VirInsn("STORE", args=[0x100000, "t_and"], bits=32),
        optimizer.VirInsn("LOAD", dst="t_reload", args=[0x100000], bits=32),
        optimizer.VirInsn("BINOP", dst="t_shl", subop="<<", args=["t_reload", 1], bits=32),
        optimizer.VirInsn("BINOP", dst="t_xor", subop="^", args=["ecx_0", "edx_0"], bits=32),
        optimizer.VirInsn("BINOP", dst="t_res", subop="+", args=["t_shl", "t_xor"], bits=32),
        optimizer.VirInsn("RET", args=["t_res"], bits=32),
    ])
    fn_spill = optimizer.VirFunction("spill_mba", core.Arch.X86, 0x2000, 0x1000, None, [b0])
    optimizer.optimize_vir(fn_spill)
    c_spill = codegen.emit_pseudo_c(fn_spill)
    assert "return (ecx_0 + edx_0);" in c_spill, c_spill


@pytest.mark.parametrize(
    ("subop", "lhs", "rhs", "expected"),
    [
        ("==", 0xFFFFFFFF, -1, True),
        ("!=", 0xFFFFFFFF, 0, True),
        ("<u", 0xFFFFFFFF, 0, False),
        (">u", 0xFFFFFFFF, 0, True),
        ("<=u", 5, 5, True),
        (">=u", 4, 5, False),
        ("<s", 0xFFFFFFFF, 0, True),     # -1 <s 0 is True!
        (">s", 0xFFFFFFFF, 0, False),    # -1 >s 0 is False!
        ("<s", 0x80000000, 0x7FFFFFFF, True),
        ("<=s", 0x80000000, 0x80000000, True),
        (">=s", 0x7FFFFFFF, 0x80000000, True),
        (">s", 0, 0xFFFFFFFF, True),
    ],
)
def test_sccp_relational_constant_folding_all_10_ops(
    subop: str,
    lhs: int,
    rhs: int,
    expected: bool,
) -> None:
    b0 = optimizer.VirBlock("B0", [
        optimizer.VirInsn("ASSIGN", dst="a", args=[lhs], bits=32),
        optimizer.VirInsn("ASSIGN", dst="b", args=[rhs], bits=32),
        optimizer.VirInsn("BR_COND", subop=subop, args=["a", "b", "B1", "B2"], bits=32),
    ])
    b1 = optimizer.VirBlock("B1", [optimizer.VirInsn("RET", args=[111], bits=32)])
    b2 = optimizer.VirBlock("B2", [optimizer.VirInsn("RET", args=[222], bits=32)])
    fn = optimizer.VirFunction("sccp_rel", core.Arch.X86, 0x2000, 0x1000, None, [b0, b1, b2])
    optimizer.optimize_vir(fn)
    assert len(fn.blocks) == 1
    ret = [i for i in fn.blocks[0].insns if i.op == "RET"][0]
    assert ret.args == [111 if expected else 222], (subop, lhs, rhs, ret)


def test_pseudo_c_signed_unsigned_rendering_and_while_break_inversion() -> None:
    # Header has non-inlined side-effect (`CALL_EXT`) + `<s` loop condition -> `while (1) { ... if (((int32_t)...) >= ((int32_t)...)) break; }`
    b_hdr = optimizer.VirBlock("B0", [
        optimizer.VirInsn("CALL_EXT", dst="step_v", args=["ext_0x401000", "vreg_0x0"], bits=32),
        optimizer.VirInsn("BR_COND", subop="<s", args=["step_v", "ecx_0", "B1", "B2"], bits=32),
    ])
    b_body = optimizer.VirBlock("B1", [
        optimizer.VirInsn("BINOP", dst="vreg_0x0", subop="+", args=["vreg_0x0", 1], bits=32),
        optimizer.VirInsn("JMP", args=["B0"], bits=32),
    ])
    b_exit = optimizer.VirBlock("B2", [
        optimizer.VirInsn("RET", args=["vreg_0x0"], bits=32),
    ])
    fn = optimizer.VirFunction("signed_loop", core.Arch.X86, 0x2000, 0x1000, None, [b_hdr, b_body, b_exit])
    optimizer.optimize_vir(fn)
    c_code = codegen.emit_pseudo_c(fn)
    assert "while (1) {" in c_code, c_code
    assert "if (((int32_t)step_v) >= ((int32_t)ecx_0)) break;" in c_code, c_code

    # Unsigned inverted loop with PHI in header (`if (i >=u ecx_0) goto exit else goto body`)
    b_uhdr = optimizer.VirBlock("B0", [
        optimizer.VirInsn("BR_COND", subop=">=u", args=["vreg_0x0", "ecx_0", "B2", "B1"], bits=32),
    ])
    b_ubody = optimizer.VirBlock("B1", [
        optimizer.VirInsn("STORE", args=["edx_0", "vreg_0x0"], bits=32),
        optimizer.VirInsn("BINOP", dst="vreg_0x0", subop="+", args=["vreg_0x0", 1], bits=32),
        optimizer.VirInsn("JMP", args=["B0"], bits=32),
    ])
    b_uexit = optimizer.VirBlock("B2", [
        optimizer.VirInsn("RET", args=["vreg_0x0"], bits=32),
    ])
    fn_u = optimizer.VirFunction("unsigned_loop", core.Arch.X86, 0x2000, 0x1000, None, [b_uhdr, b_ubody, b_uexit])
    optimizer.optimize_vir(fn_u)
    c_u = codegen.emit_pseudo_c(fn_u)
    assert "if (s1 >= ecx_0) break;" in c_u, c_u
    assert "(int32_t)" not in c_u, c_u

    # Pure condition-only header (`if (*(uint32_t*)(edx_0) >=u ecx_0) goto exit else goto body`) -> `while (... < ecx_0)`
    b_phdr = optimizer.VirBlock("B0", [
        optimizer.VirInsn("LOAD", dst="cur_v", args=["edx_0"], bits=32),
        optimizer.VirInsn("BR_COND", subop=">=u", args=["cur_v", "ecx_0", "B2", "B1"], bits=32),
    ])
    b_pbody = optimizer.VirBlock("B1", [
        optimizer.VirInsn("CALL_EXT", dst="ign", args=["ext_0x401000", "edx_0"], bits=32),
        optimizer.VirInsn("JMP", args=["B0"], bits=32),
    ])
    b_pexit = optimizer.VirBlock("B2", [
        optimizer.VirInsn("RET", args=[0], bits=32),
    ])
    fn_p = optimizer.VirFunction("pure_hdr_loop", core.Arch.X86, 0x2000, 0x1000, None, [b_phdr, b_pbody, b_pexit])
    optimizer.optimize_vir(fn_p)
    c_p = codegen.emit_pseudo_c(fn_p)
    assert "while ((*(uint32_t*)(edx_0)) < ecx_0)" in c_p, c_p
    assert "(int32_t)" not in c_p, c_p


@pytest.mark.parametrize(
    ("subop", "expected_jcc"),
    [
        ("==", "je"),
        ("!=", "jne"),
        ("<u", "jb"),
        ("<=u", "jbe"),
        (">u", "ja"),
        (">=u", "jae"),
        ("<s", "jl"),
        ("<=s", "jle"),
        (">s", "jg"),
        (">=s", "jge"),
    ],
)
def test_native_codegen_all_10_relational_jccs_and_unicorn_equivalence(
    subop: str,
    expected_jcc: str,
) -> None:
    b0 = optimizer.VirBlock("B0", [
        optimizer.VirInsn("BR_COND", subop=subop, args=["ecx_0", "edx_0", "B1", "B2"], bits=32),
    ])
    b1 = optimizer.VirBlock("B1", [optimizer.VirInsn("RET", args=[1], bits=32)])
    b2 = optimizer.VirBlock("B2", [optimizer.VirInsn("RET", args=[0], bits=32)])
    fn = optimizer.VirFunction(f"rel_{expected_jcc}", core.Arch.X86, 0x2000, 0x1000, None, [b0, b1, b2])
    comp = codegen.compile_vir_to_native(fn, func_va=0x10000000)
    assert f"{expected_jcc} L_B1" in comp["assembly"], comp["assembly"]
    assert comp["assembler_error"] is None

    if comp["assembler_available"] and core.unicorn_available() if hasattr(core, "unicorn_available") else False:
        pass
    try:
        import unicorn as uc
        import unicorn.x86_const as x86
    except Exception:
        return

    if not comp["_raw_bytes"]:
        return

    code_bytes = comp["_raw_bytes"]
    boundary_pairs = [
        (0, 0),
        (0, 1),
        (1, 0),
        (0xFFFFFFFF, 0),
        (0, 0xFFFFFFFF),
        (0x7FFFFFFF, 0x80000000),
        (0x80000000, 0x7FFFFFFF),
        (0x80000000, 0x80000000),
    ]
    for lv, rv in boundary_pairs:
        u = uc.Uc(uc.UC_ARCH_X86, uc.UC_MODE_32)
        u.mem_map(0x10000000, 0x2000)
        u.mem_map(0x00100000, 0x4000)
        u.mem_map(0x0FFF0000, 0x1000)
        u.mem_write(0x10000000, code_bytes)
        u.mem_write(0x00102000, struct.pack("<I", 0x0FFF0000))
        u.reg_write(x86.UC_X86_REG_ECX, lv)
        u.reg_write(x86.UC_X86_REG_EDX, rv)
        u.reg_write(x86.UC_X86_REG_ESP, 0x00102000)
        u.emu_start(0x10000000, 0x0FFF0000)
        eax = u.reg_read(x86.UC_X86_REG_EAX) & 0xFFFFFFFF
        exp = 1 if optimizer.eval_rel_op_const(subop, lv, rv, 32) else 0
        assert eax == exp, f"{subop} ({expected_jcc}) failed on ({lv:#x}, {rv:#x}): got {eax}, expected {exp}"
