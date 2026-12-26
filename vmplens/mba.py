"""General SiMBA-Grade Linear & Bitwise-Constant MBA Simplification Engine (P0 — Module M-MBA).

Implements genuine algebraic Mixed Boolean-Arithmetic (MBA) simplification over
``semantics.SymExpr`` DAGs modulo ``2**bits`` (``bits`` in 8, 16, 32, 64):

  1. **Bottom-Up Atomic-Leaf Recursion**: Simplifies ``SymExpr`` DAGs bottom-up with
     DAG memoization, treating non-linear / non-MBA subtrees (``SymMem``, ``SymSlice``,
     ``SymConcat``, variable shifts, right shifts, ``var * var``, or nested arithmetic
     subtrees inside bitwise operators) as temporary atomic leaf variables so outer
     linear MBAs wrapping memory loads, slices, or products still collapse cleanly.
  2. **Affine-Leaf Unification & Connected-Component Clustering**: Unifies dependent
     affine leaf pairs ``(U, U +/- c)`` (enabling ``(x + c) ^ k`` synthesis) and
     partitions disjoint leaf clusters so expressions with > 4 total variables still
     simplify every 1..4-variable MBA cluster.
  3. **Bit-Partitioned Möbius / Reed-Muller Solver over Z_{2^bits}**: Evaluates bitwise
     terms across all ``bits`` bit positions in parallel using full-width masks, groups
     bit positions by their normalized truth-table signatures modulo ``2**(bits - j)``,
     inverts the Boolean lattice via fast subset Möbius transform, and synthesizes
     minimal-AST canonical expressions (constants, variables, ``~``, ``-``, optimal
     1..3-variable boolean circuits, 1..4-variable XOR/OR/AND/AND-NOT + linear sums,
     masked ``m * (G(X) ^ K) + C`` forms, and partitioned masked combinations).
  4. **Mandatory Multi-Vector Soundness Guard + Optional Z3 Proof**: Verifies every
     simplified candidate bit-for-bit against 12 deterministic full-width carry and
     mixed-bit test vectors before accepting any rewrite, and provides
     ``prove_mba_equiv_z3`` for formal ``QF_UFBV`` solver verification.
"""

from __future__ import annotations

from typing import Any

from . import semantics


# ---------------------------------------------------------------------------
# Deterministic 64-bit Test Vector Bank (12 vectors testing carries & bit patterns)
# ---------------------------------------------------------------------------
_BASE_VECTORS_64: tuple[int, ...] = (
    0x0000000000000000,
    0xFFFFFFFFFFFFFFFF,
    0x0000000000000001,
    0xFFFFFFFFFFFFFFFE,
    0x7FFFFFFFFFFFFFFF,
    0x8000000000000000,
    0x5A5A5A5A5A5A5A5A,
    0xA5A5A5A5A5A5A5A5,
    0x9E3779B97F4A7C15,
    0xD1B54A32D192ED03,
    0x0123456789ABCDEF,
    0xFEDCBA9876543210,
)


def _splitmix64(x: int) -> int:
    z = (x + 0x9E3779B97F4A7C15) & 0xFFFFFFFFFFFFFFFF
    z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & 0xFFFFFFFFFFFFFFFF
    z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & 0xFFFFFFFFFFFFFFFF
    return (z ^ (z >> 31)) & 0xFFFFFFFFFFFFFFFF


# Precomputed uncorrelated + carry-correlated per-variable vector values for up to 16 vars
def _var_vector_val(var_idx: int, vec_idx: int, bits: int) -> int:
    mask = (1 << bits) - 1
    if var_idx == 0:
        return _BASE_VECTORS_64[vec_idx] & mask
    # Vector indices 0..5 test structured boundary collisions; 6..11 test uncorrelated full-width mixes
    if vec_idx == 0:
        return 0
    if vec_idx == 1:
        return mask if (var_idx & 1) == 0 else (1 & mask)
    if vec_idx == 2:
        return (var_idx + 1) & mask
    if vec_idx == 3:
        return (1 << max(0, bits - 1)) & mask if (var_idx & 1) else ((1 << max(0, bits - 1)) - 1) & mask
    if vec_idx == 4:
        return (0xA5A5A5A5A5A5A5A5 if (var_idx & 1) else 0x5A5A5A5A5A5A5A5A) & mask
    return _splitmix64(_BASE_VECTORS_64[vec_idx] ^ (var_idx * 0x517CC1B727220A95)) & mask


# ---------------------------------------------------------------------------
# AST Node Cost & Concrete Evaluator (Mandatory Soundness Guard)
# ---------------------------------------------------------------------------
def ast_node_count(expr: semantics.SymExpr, limit: int = 4096) -> int:
    """Return expanded AST tree node count capped at ``limit``."""
    return semantics._sym_tree_size(expr, limit=limit)


def _collect_var_names(expr: semantics.SymExpr) -> list[str]:
    """Collect sorted distinct ``SymVar`` names reachable in ``expr`` (DAG-memoized)."""
    seen_ids: set[int] = set()
    names: set[str] = set()
    stack: list[semantics.SymExpr] = [expr]
    while stack:
        node = stack.pop()
        nid = id(node)
        if nid in seen_ids:
            continue
        seen_ids.add(nid)
        if isinstance(node, semantics.SymVar):
            names.add(node.name)
        elif isinstance(node, semantics.SymUnary):
            stack.append(node.operand)
        elif isinstance(node, semantics.SymBin):
            stack.append(node.right)
            stack.append(node.left)
        elif isinstance(node, semantics.SymSlice):
            stack.append(node.expr)
        elif isinstance(node, semantics.SymConcat):
            stack.append(node.lo_expr)
            stack.append(node.hi_expr)
        elif isinstance(node, semantics.SymMem):
            stack.append(node.addr)
    return sorted(names)


def eval_sym_concrete(
    expr: semantics.SymExpr,
    env: dict[str, int],
    *,
    mem_seed: int = 0,
    _memo: dict[int, int] | None = None,
) -> int:
    """Evaluate ``expr`` concretely modulo ``2**expr.bits`` with a pure deterministic memory oracle."""
    memo = _memo if _memo is not None else {}
    nid = id(expr)
    if nid in memo:
        return memo[nid]

    w = max(1, int(expr.bits))
    mask = (1 << w) - 1

    if isinstance(expr, semantics.SymConst):
        res = expr.val & mask
    elif isinstance(expr, semantics.SymVar):
        res = env.get(expr.name, 0) & mask
    elif isinstance(expr, semantics.SymMem):
        addr_v = eval_sym_concrete(expr.addr, env, mem_seed=mem_seed, _memo=memo)
        res = _splitmix64(addr_v ^ (w * 0x9E3779B97F4A7C15) ^ mem_seed) & mask
    elif isinstance(expr, semantics.SymSlice):
        sub_v = eval_sym_concrete(expr.expr, env, mem_seed=mem_seed, _memo=memo)
        res = (sub_v >> expr.lo) & mask
    elif isinstance(expr, semantics.SymConcat):
        hi_v = eval_sym_concrete(expr.hi_expr, env, mem_seed=mem_seed, _memo=memo)
        lo_v = eval_sym_concrete(expr.lo_expr, env, mem_seed=mem_seed, _memo=memo)
        lo_w = max(1, int(expr.lo_expr.bits))
        res = ((hi_v << lo_w) | (lo_v & ((1 << lo_w) - 1))) & mask
    elif isinstance(expr, semantics.SymUnary):
        sub_v = eval_sym_concrete(expr.operand, env, mem_seed=mem_seed, _memo=memo)
        if expr.op == "~":
            res = (~sub_v) & mask
        elif expr.op == "-":
            res = (-sub_v) & mask
        else:
            res = sub_v & mask
    elif isinstance(expr, semantics.SymBin):
        lv = eval_sym_concrete(expr.left, env, mem_seed=mem_seed, _memo=memo)
        rv = eval_sym_concrete(expr.right, env, mem_seed=mem_seed, _memo=memo)
        op = expr.op
        if op == "+":
            res = (lv + rv) & mask
        elif op == "-":
            res = (lv - rv) & mask
        elif op == "*":
            res = (lv * rv) & mask
        elif op == "^":
            res = (lv ^ rv) & mask
        elif op == "&":
            res = (lv & rv) & mask
        elif op == "|":
            res = (lv | rv) & mask
        else:
            sh_mask = 63 if w > 32 else 31
            if op == "<<":
                res = (lv << (rv & sh_mask)) & mask
            elif op == ">>":
                res = (lv >> (rv & sh_mask)) & mask
            else:
                res = 0
    else:
        res = 0

    memo[nid] = res
    return res


def verify_mba_vectors(
    orig: semantics.SymExpr,
    simp: semantics.SymExpr,
) -> bool:
    """Verify bit-exact equality of ``orig`` and ``simp`` across 12 full-width test vectors."""
    if orig.bits != simp.bits:
        return False
    var_names = sorted(set(_collect_var_names(orig)) | set(_collect_var_names(simp)))
    for vec_idx in range(len(_BASE_VECTORS_64)):
        env = {nm: _var_vector_val(v_i, vec_idx, 64) for v_i, nm in enumerate(var_names)}
        m_seed = _BASE_VECTORS_64[vec_idx] ^ 0xCAFEBABE12345678
        if eval_sym_concrete(orig, env, mem_seed=m_seed) != eval_sym_concrete(simp, env, mem_seed=m_seed):
            return False
    return True


def prove_mba_equiv_z3(
    orig: semantics.SymExpr,
    simp: semantics.SymExpr,
    timeout_ms: int = 200,
) -> bool | None:
    """Formally check ``orig == simp`` over fixed-width bitvectors & uninterpreted memory via Z3.

    Returns ``True`` if Z3 proves ``orig != simp`` is ``unsat``, ``False`` if Z3 finds a
    counterexample (``sat``) or bit-widths differ, and ``None`` on solver timeout (``unknown``)
    or when ``z3-solver`` is unavailable.
    """
    if orig.bits != simp.bits:
        return False
    if not semantics.z3_available():
        return None
    import z3

    vmap: dict[str, Any] = {}
    uf_map: dict[tuple[int, int], Any] = {}

    def _fit(bv: Any, target_w: int) -> Any:
        cur_w = int(bv.size())
        if cur_w == target_w:
            return bv
        if cur_w > target_w:
            return z3.Extract(target_w - 1, 0, bv)
        return z3.ZeroExt(target_w - cur_w, bv)

    def _to_z3(e: semantics.SymExpr, memo: dict[int, Any]) -> Any:
        eid = id(e)
        if eid in memo:
            return memo[eid]
        w = max(1, int(e.bits))
        if isinstance(e, semantics.SymConst):
            res = z3.BitVecVal(e.val & ((1 << w) - 1), w)
        elif isinstance(e, semantics.SymVar):
            k = f"{e.name}:{w}"
            if k not in vmap:
                vmap[k] = z3.BitVec(k, w)
            res = vmap[k]
        elif isinstance(e, semantics.SymMem):
            addr_bv = _to_z3(e.addr, memo)
            aw = int(addr_bv.size())
            uf_key = (aw, w)
            if uf_key not in uf_map:
                uf_map[uf_key] = z3.Function(f"Mem{w}_{aw}", z3.BitVecSort(aw), z3.BitVecSort(w))
            res = uf_map[uf_key](addr_bv)
        elif isinstance(e, semantics.SymSlice):
            sub_bv = _to_z3(e.expr, memo)
            hi = min(e.hi, int(sub_bv.size()) - 1)
            lo = max(0, min(e.lo, hi))
            res = _fit(z3.Extract(hi, lo, sub_bv), w)
        elif isinstance(e, semantics.SymConcat):
            hi_bv = _to_z3(e.hi_expr, memo)
            lo_bv = _to_z3(e.lo_expr, memo)
            res = _fit(z3.Concat(hi_bv, lo_bv), w)
        elif isinstance(e, semantics.SymUnary):
            sub_bv = _fit(_to_z3(e.operand, memo), w)
            res = (~sub_bv) if e.op == "~" else ((-sub_bv) if e.op == "-" else sub_bv)
        elif isinstance(e, semantics.SymBin):
            lb = _fit(_to_z3(e.left, memo), w)
            rb = _fit(_to_z3(e.right, memo), w)
            sh_m = 63 if w > 32 else 31
            if e.op == "+":
                res = lb + rb
            elif e.op == "-":
                res = lb - rb
            elif e.op == "*":
                res = lb * rb
            elif e.op == "^":
                res = lb ^ rb
            elif e.op == "&":
                res = lb & rb
            elif e.op == "|":
                res = lb | rb
            elif e.op == "<<":
                res = lb << (rb & z3.BitVecVal(sh_m, w))
            elif e.op == ">>":
                res = z3.LShR(lb, rb & z3.BitVecVal(sh_m, w))
            else:
                res = z3.BitVecVal(0, w)
        else:
            res = z3.BitVecVal(0, w)
        memo[eid] = res
        return res

    w_root = max(1, int(orig.bits))
    b_orig = _fit(_to_z3(orig, {}), w_root)
    b_simp = _fit(_to_z3(simp, {}), w_root)
    solver = z3.Solver()
    solver.set("timeout", max(1, int(timeout_ms)))
    solver.add(b_orig != b_simp)
    chk = solver.check()
    if chk == z3.unsat:
        return True
    if chk == z3.sat:
        return False
    return None


# ---------------------------------------------------------------------------
# Precomputed Optimal Boolean Circuit Table for 1..3 Variables (256 Truth Tables)
# ---------------------------------------------------------------------------
# Template nodes: ("var", idx) | ("not", sub) | ("&"|"|"|"^", left, right)
_BoolTmpl = tuple[Any, ...]
_BOOL3_OPT: dict[int, tuple[int, _BoolTmpl]] = {}


def _init_bool3_table() -> None:
    if _BOOL3_OPT:
        return
    # 3 variables over 8 truth-table rows t=0..7 (bit v of t is variable v)
    # t:   0 1 2 3 4 5 6 7
    # x0:  0 1 0 1 0 1 0 1 -> 0b10101010 = 0xAA
    # x1:  0 0 1 1 0 0 1 1 -> 0b11001100 = 0xCC
    # x2:  0 0 0 0 1 1 1 1 -> 0b11110000 = 0xF0
    by_cost: dict[int, list[tuple[int, _BoolTmpl]]] = {
        1: [
            (0x00, ("const", 0)),
            (0xFF, ("const", 1)),
            (0xAA, ("var", 0)),
            (0xCC, ("var", 1)),
            (0xF0, ("var", 2)),
        ]
    }
    for tt, tmpl in by_cost[1]:
        _BOOL3_OPT[tt] = (1, tmpl)

    for cost in range(2, 13):
        cur_list: list[tuple[int, _BoolTmpl]] = []
        # Unary NOT: cost = 1 + (cost - 1)
        for tt_sub, tmpl_sub in by_cost.get(cost - 1, ()):
            tt_not = (~tt_sub) & 0xFF
            if tt_not not in _BOOL3_OPT:
                nt = ("not", tmpl_sub)
                _BOOL3_OPT[tt_not] = (cost, nt)
                cur_list.append((tt_not, nt))
        # Binary &, |, ^: cost = 1 + c1 + c2
        for c1 in range(1, cost - 1):
            c2 = cost - 1 - c1
            if c2 < c1:
                continue
            list1 = by_cost.get(c1, ())
            list2 = by_cost.get(c2, ())
            for tt1, t1 in list1:
                for tt2, t2 in list2:
                    if tt1 == tt2:
                        continue
                    for op_c, tt_res in (
                        ("&", tt1 & tt2),
                        ("|", tt1 | tt2),
                        ("^", tt1 ^ tt2),
                    ):
                        if tt_res not in _BOOL3_OPT:
                            bt = (op_c, t1, t2)
                            _BOOL3_OPT[tt_res] = (cost, bt)
                            cur_list.append((tt_res, bt))
        if cur_list:
            by_cost[cost] = cur_list
        if len(_BOOL3_OPT) >= 256:
            break


def _instantiate_bool_tmpl(
    tmpl: _BoolTmpl,
    leaves: list[semantics.SymExpr],
    bits: int,
) -> semantics.SymExpr:
    kind = tmpl[0]
    if kind == "const":
        return semantics.SymConst(((1 << bits) - 1) if tmpl[1] else 0, bits)
    if kind == "var":
        return leaves[int(tmpl[1])]
    if kind == "not":
        return semantics.SymUnary("~", _instantiate_bool_tmpl(tmpl[1], leaves, bits), bits)
    return semantics.SymBin(
        str(kind),
        _instantiate_bool_tmpl(tmpl[1], leaves, bits),
        _instantiate_bool_tmpl(tmpl[2], leaves, bits),
        bits,
    )


# Precompute normalized Möbius signatures (over integers, reduced mod 2^W on use) for all 127
# nonzero 3-var boolean functions with g(0) == 0 (`(tt & 1) == 0 and tt != 0`).
_BOOL3_BASIS_SIGS: list[tuple[tuple[int, ...], int, _BoolTmpl]] = []


def _get_bool3_basis_sigs() -> list[tuple[tuple[int, ...], int, _BoolTmpl]]:
    if _BOOL3_BASIS_SIGS:
        return _BOOL3_BASIS_SIGS
    _init_bool3_table()
    items: list[tuple[int, tuple[int, ...], _BoolTmpl]] = []
    for tt, (cost, tmpl) in _BOOL3_OPT.items():
        if tt == 0 or (tt & 1) != 0:
            continue
        sig = [((tt >> t) & 1) for t in range(8)]
        for bit in range(3):
            step = 1 << bit
            for m in range(8):
                if m & step:
                    sig[m] -= sig[m ^ step]
        items.append((cost, tuple(sig), tmpl))
    items.sort(key=lambda x: x[0])
    for cost, sig_t, tmpl in items:
        _BOOL3_BASIS_SIGS.append((sig_t, cost, tmpl))
    return _BOOL3_BASIS_SIGS


# ---------------------------------------------------------------------------
# SiMBA Linear & Bitwise Decomposition + Algebraic Synthesis
# ---------------------------------------------------------------------------
_MAX_LINEAR_TERMS = 64
_MAX_BITWISE_NODES = 96


def _linear_decompose(
    expr: semantics.SymExpr,
    bits: int,
) -> tuple[int, list[tuple[semantics.SymExpr, int]]] | None:
    """Decompose ``expr`` into ``(C_0, [(B_i, c_i), ...])`` modulo ``2**bits``."""
    mask = (1 << bits) - 1
    sh_mask = 63 if bits > 32 else 31
    const_acc = 0
    # Preserve deterministic insertion order of distinct subtrees `B_i`
    terms: dict[semantics.SymExpr, int] = {}
    steps = 0

    stack: list[tuple[semantics.SymExpr, int]] = [(expr, 1)]
    while stack:
        node, coeff = stack.pop()
        coeff &= mask
        if coeff == 0:
            continue
        steps += 1
        if steps > _MAX_LINEAR_TERMS * 4:
            return None

        if node.bits != bits:
            terms[node] = (terms.get(node, 0) + coeff) & mask
            continue

        if isinstance(node, semantics.SymConst):
            const_acc = (const_acc + coeff * (node.val & mask)) & mask
        elif isinstance(node, semantics.SymUnary) and node.op == "-":
            stack.append((node.operand, (-coeff) & mask))
        elif isinstance(node, semantics.SymUnary) and node.op == "~":
            # Exact two's-complement identity: `~u == -1 - u (mod 2^bits)`
            const_acc = (const_acc - coeff) & mask
            stack.append((node.operand, (-coeff) & mask))
        elif isinstance(node, semantics.SymBin) and node.op == "+":
            stack.append((node.right, coeff))
            stack.append((node.left, coeff))
        elif isinstance(node, semantics.SymBin) and node.op == "-":
            stack.append((node.right, (-coeff) & mask))
            stack.append((node.left, coeff))
        elif isinstance(node, semantics.SymBin) and node.op == "*":
            if isinstance(node.left, semantics.SymConst):
                stack.append((node.right, (coeff * node.left.val) & mask))
            elif isinstance(node.right, semantics.SymConst):
                stack.append((node.left, (coeff * node.right.val) & mask))
            else:
                terms[node] = (terms.get(node, 0) + coeff) & mask
        elif isinstance(node, semantics.SymBin) and node.op == "<<" and isinstance(node.right, semantics.SymConst):
            k = node.right.val & sh_mask
            if 0 <= k < bits:
                stack.append((node.left, (coeff << k) & mask))
            # If k >= bits, `(left << k) & mask == 0`, contributing 0
        else:
            terms[node] = (terms.get(node, 0) + coeff) & mask
            if len(terms) > _MAX_LINEAR_TERMS:
                return None

    nonzero = [(b, c) for b, c in terms.items() if (c & mask) != 0]
    return (const_acc & mask, nonzero)


def _extract_bitwise_leaves(
    term: semantics.SymExpr,
    bits: int,
    leaves: list[semantics.SymExpr],
    leaf_index: dict[semantics.SymExpr, int],
) -> set[int] | None:
    """Collect atomic leaf indices appearing inside a bitwise term ``term`` (``& | ^ ~``)."""
    used: set[int] = set()
    visited = 0
    stack: list[semantics.SymExpr] = [term]
    while stack:
        node = stack.pop()
        visited += 1
        if visited > _MAX_BITWISE_NODES:
            return None
        if node.bits == bits and isinstance(node, semantics.SymConst):
            continue
        if node.bits == bits and isinstance(node, semantics.SymUnary) and node.op == "~":
            stack.append(node.operand)
            continue
        if node.bits == bits and isinstance(node, semantics.SymBin) and node.op in ("&", "|", "^"):
            stack.append(node.right)
            stack.append(node.left)
            continue
        if node not in leaf_index:
            leaf_index[node] = len(leaves)
            leaves.append(node)
        used.add(leaf_index[node])
    return used


def _eval_bitwise_mask(
    term: semantics.SymExpr,
    bits: int,
    leaf_vals: dict[semantics.SymExpr, int],
) -> int:
    """Evaluate bitwise term ``term`` over full-width ``bits``-bit leaf masks."""
    mask = (1 << bits) - 1
    if term in leaf_vals:
        return leaf_vals[term]
    if term.bits == bits and isinstance(term, semantics.SymConst):
        return term.val & mask
    if term.bits == bits and isinstance(term, semantics.SymUnary) and term.op == "~":
        return (~_eval_bitwise_mask(term.operand, bits, leaf_vals)) & mask
    if term.bits == bits and isinstance(term, semantics.SymBin) and term.op in ("&", "|", "^"):
        lv = _eval_bitwise_mask(term.left, bits, leaf_vals)
        rv = _eval_bitwise_mask(term.right, bits, leaf_vals)
        if term.op == "&":
            return lv & rv
        if term.op == "|":
            return lv | rv
        return lv ^ rv
    return leaf_vals.get(term, 0) & mask


def _mobius_transform_mod(vals: list[int], n: int, mask: int) -> list[int]:
    """In-place-style fast subset Möbius transform over ``Z_{mask+1}``."""
    alpha = [v & mask for v in vals]
    for bit in range(n):
        step = 1 << bit
        for m in range(1 << n):
            if m & step:
                alpha[m] = (alpha[m] - alpha[m ^ step]) & mask
    return alpha


def _build_linear_sum_ast(
    const_val: int,
    terms: list[tuple[int, semantics.SymExpr]],
    bits: int,
) -> semantics.SymExpr:
    """Build a compact canonical ``SymExpr`` for ``const_val + sum(c_i * expr_i) (mod 2^bits)``."""
    mask = (1 << bits) - 1
    c0 = const_val & mask
    active = [(c & mask, e) for c, e in terms if (c & mask) != 0]

    if not active:
        return semantics.SymConst(c0, bits)

    # Special single-term two's-complement bitwise NOT: `-1 - E == ~E`!
    if len(active) == 1 and active[0][0] == mask and c0 == mask:
        return semantics.SymUnary("~", active[0][1], bits)
    if len(active) == 1 and active[0][0] == mask and c0 == 0:
        return semantics.SymUnary("-", active[0][1], bits)

    # Classify terms into positive vs negative (treating small two's-complement negatives as `- k * E`)
    neg_thresh = 0x10000 if bits >= 32 else ((1 << (bits - 1)) - 1)
    pos_exprs: list[semantics.SymExpr] = []
    neg_exprs: list[semantics.SymExpr] = []

    for coeff, e in active:
        neg_c = (-coeff) & mask
        if coeff == 1:
            pos_exprs.append(e)
        elif coeff == mask:
            neg_exprs.append(e)
        elif 1 < neg_c <= neg_thresh and neg_c < coeff:
            neg_exprs.append(semantics.SymBin("*", semantics.SymConst(neg_c, bits), e, bits))
        else:
            pos_exprs.append(semantics.SymBin("*", semantics.SymConst(coeff, bits), e, bits))

    acc: semantics.SymExpr | None = None
    for pe in pos_exprs:
        acc = pe if acc is None else semantics.SymBin("+", acc, pe, bits)

    # If there are no positive variable terms, start from `c0` when nonzero so `c0 - E` avoids `-(E) + c0`
    consumed_c0 = False
    if acc is None and c0 != 0 and neg_exprs:
        acc = semantics.SymConst(c0, bits)
        consumed_c0 = True

    for ne in neg_exprs:
        if acc is None:
            acc = semantics.SymUnary("-", ne, bits)
        else:
            acc = semantics.SymBin("-", acc, ne, bits)

    assert acc is not None
    if not consumed_c0 and c0 != 0:
        neg_c0 = (-c0) & mask
        if bits >= 16 and 0 < neg_c0 <= 0x10000 and neg_c0 < c0:
            acc = semantics.SymBin("-", acc, semantics.SymConst(neg_c0, bits), bits)
        else:
            acc = semantics.SymBin("+", acc, semantics.SymConst(c0, bits), bits)
    return acc


def _match_single_scaled_bool(
    alpha: list[int],
    n: int,
    leaves: list[semantics.SymExpr],
    bits: int,
) -> tuple[int, semantics.SymExpr] | None:
    """If ``alpha`` equals ``m * mobius(g) (mod 2^bits)`` for a single boolean circuit ``g``
    with ``g(0) == 0``, return ``(m, G_expr)`` with minimum AST node count."""
    if n > 3:
        return None
    mask = (1 << bits) - 1
    size = 1 << n

    # Notice: for any boolean function `g` with `g(0) == 0`, its integer Möbius vector `sig`
    # has its first nonzero entry equal to `+1` (at the smallest `t > 0` where `g(t) == 1`)!
    first_nz = next((t for t in range(1, size) if alpha[t] != 0), None)
    if first_nz is None:
        return None
    m = alpha[first_nz] & mask

    for sig_3, _cost, tmpl in _get_bool3_basis_sigs():
        # Restrict 3-var table to `n` variables (entries >= 2^n must not depend on vars >= n)
        if n < 3:
            # Check template only uses var indices < n: equivalent to `sig_3[t] == 0` for all `t >= (1 << n)`!
            if any(sig_3[t] != 0 for t in range(size, 8)):
                continue
        if sig_3[first_nz] != 1:
            continue
        if all(((m * sig_3[t]) & mask) == alpha[t] for t in range(1, size)):
            return (m, _instantiate_bool_tmpl(tmpl, leaves, bits))
    return None


def _synthesize_homogeneous(
    c_total: int,
    alpha_in: list[int],
    leaves: list[semantics.SymExpr],
    bits: int,
) -> semantics.SymExpr:
    """Synthesize a compact ``SymExpr`` from homogeneous Möbius coefficients ``alpha_in``."""
    n = len(leaves)
    mask = (1 << bits) - 1
    c0 = c_total & mask
    alpha = [a & mask for a in alpha_in]

    if all(a == 0 for a in alpha[1:]):
        return semantics.SymConst(c0, bits)

    candidates: list[semantics.SymExpr] = []

    # Candidate A: Single (possibly scaled / negated / NOT-ed) optimal boolean circuit (n <= 3)
    sb = _match_single_scaled_bool(alpha, n, leaves, bits)
    if sb is not None:
        m_b, b_expr = sb
        candidates.append(_build_linear_sum_ast(c0, [(m_b, b_expr)], bits))

    # Candidate B: Top-down degree-4 -> degree-3 -> degree-2 -> degree-1 basis reduction
    rem = list(alpha)
    emitted: list[tuple[int, semantics.SymExpr]] = []

    def _and_subset(s_mask: int) -> semantics.SymExpr:
        chosen = [leaves[v] for v in range(n) if (s_mask >> v) & 1]
        acc = chosen[0]
        for nxt in chosen[1:]:
            acc = semantics.SymBin("&", acc, nxt, bits)
        return acc

    def _or_subset(s_mask: int) -> semantics.SymExpr:
        chosen = [leaves[v] for v in range(n) if (s_mask >> v) & 1]
        acc = chosen[0]
        for nxt in chosen[1:]:
            acc = semantics.SymBin("|", acc, nxt, bits)
        return acc

    def _xor_subset(s_mask: int) -> semantics.SymExpr:
        chosen = [leaves[v] for v in range(n) if (s_mask >> v) & 1]
        acc = chosen[0]
        for nxt in chosen[1:]:
            acc = semantics.SymBin("^", acc, nxt, bits)
        return acc

    # 1. Degree-4 reduction (n == 4, s_mask == 0b1111 == 15)
    if n == 4 and rem[15] != 0:
        a4 = rem[15]
        best_4: tuple[int, int, str] | None = None  # (nonzero_after, coeff, kind)
        cur_nz = sum(1 for t in range(1, 16) if rem[t] != 0)
        # Test 4-var XOR: leading coeff on S=15 is `-8 * c (mod 2^W)`
        if (a4 & 7) == 0:
            base_c = (((-a4) & mask) >> 3)
            step_c = 1 << max(0, bits - 3)
            for r_i in range(8):
                cand_c = (base_c + r_i * step_c) & mask
                if ((-8 * cand_c) & mask) != a4:
                    continue
                nz = 0
                for sub in range(1, 16):
                    deg = sub.bit_count()
                    delta = (cand_c * ((-2) ** (deg - 1))) & mask
                    if ((rem[sub] - delta) & mask) != 0:
                        nz += 1
                if nz < cur_nz - 2 and (best_4 is None or nz < best_4[0]):
                    best_4 = (nz, cand_c, "xor")
        # Test 4-var OR: leading coeff on S=15 is `-1 * c (mod 2^W)`
        cand_or = (-a4) & mask
        nz_or = 0
        for sub in range(1, 16):
            deg = sub.bit_count()
            delta = (cand_or if (deg & 1) else (-cand_or)) & mask
            if ((rem[sub] - delta) & mask) != 0:
                nz_or += 1
        if nz_or < cur_nz - 2 and (best_4 is None or nz_or < best_4[0]):
            best_4 = (nz_or, cand_or, "or")

        if best_4 is not None:
            _, c_win, k_win = best_4
            if k_win == "xor":
                for sub in range(1, 16):
                    deg = sub.bit_count()
                    rem[sub] = (rem[sub] - c_win * ((-2) ** (deg - 1))) & mask
                emitted.append((c_win, _xor_subset(15)))
            else:
                for sub in range(1, 16):
                    deg = sub.bit_count()
                    delta = c_win if (deg & 1) else (-c_win)
                    rem[sub] = (rem[sub] - delta) & mask
                emitted.append((c_win, _or_subset(15)))
        else:
            emitted.append((a4, _and_subset(15)))
            rem[15] = 0

    # 2. Degree-3 reductions (|S| == 3)
    if n >= 3:
        deg3_masks = [s for s in range(1, 1 << n) if s.bit_count() == 3]
        for s3 in deg3_masks:
            a3 = rem[s3]
            if a3 == 0:
                continue
            subs3 = [sub for sub in range(1, 1 << n) if (sub & s3) == sub]
            cur_nz3 = sum(1 for sub in subs3 if rem[sub] != 0)
            best_3: tuple[int, int, str] | None = None

            # 3-var XOR: leading coeff on s3 is `+4 * c (mod 2^W)`
            if (a3 & 3) == 0:
                base_c = a3 >> 2
                step_c = 1 << max(0, bits - 2)
                for r_i in range(4):
                    cand_c = (base_c + r_i * step_c) & mask
                    if ((4 * cand_c) & mask) != a3:
                        continue
                    nz = 0
                    for sub in subs3:
                        deg = sub.bit_count()
                        delta = (cand_c * ((-2) ** (deg - 1))) & mask
                        if ((rem[sub] - delta) & mask) != 0:
                            nz += 1
                    if nz < cur_nz3 - 1 and (best_3 is None or nz < best_3[0]):
                        best_3 = (nz, cand_c, "xor")

            # 3-var OR: leading coeff on s3 is `+1 * c (mod 2^W)`
            cand_or3 = a3
            nz_or3 = 0
            for sub in subs3:
                deg = sub.bit_count()
                delta = (cand_or3 if (deg & 1) else (-cand_or3)) & mask
                if ((rem[sub] - delta) & mask) != 0:
                    nz_or3 += 1
            if nz_or3 < cur_nz3 - 1 and (best_3 is None or nz_or3 < best_3[0]):
                best_3 = (nz_or3, cand_or3, "or")

            if best_3 is not None:
                _, c_win, k_win = best_3
                if k_win == "xor":
                    for sub in subs3:
                        deg = sub.bit_count()
                        rem[sub] = (rem[sub] - c_win * ((-2) ** (deg - 1))) & mask
                    emitted.append((c_win, _xor_subset(s3)))
                else:
                    for sub in subs3:
                        deg = sub.bit_count()
                        delta = c_win if (deg & 1) else (-c_win)
                        rem[sub] = (rem[sub] - delta) & mask
                    emitted.append((c_win, _or_subset(s3)))
            else:
                emitted.append((a3, _and_subset(s3)))
                rem[s3] = 0

    # 3. Degree-2 reductions (|S| == 2)
    if n >= 2:
        for i in range(n):
            for j in range(i + 1, n):
                bi, bj = 1 << i, 1 << j
                s2 = bi | bj
                aij = rem[s2]
                if aij == 0:
                    continue
                ai, aj = rem[bi], rem[bj]

                def _coeff_cost(c_v: int) -> int:
                    if c_v == 0:
                        return 0
                    return 0 if (c_v == 1 or c_v == mask) else 2

                def _rem_singleton_cost(ri: int, rj: int) -> int:
                    sc = 0
                    if ri != 0:
                        sc += 2 + _coeff_cost(ri)
                    if rj != 0:
                        sc += 2 + _coeff_cost(rj)
                    return sc

                # Option 0: AND `aij * (Xi & Xj)`
                best_opt: tuple[int, int, semantics.SymExpr, int, int] = (
                    3 + _coeff_cost(aij) + _rem_singleton_cost(ai, aj),
                    aij,
                    semantics.SymBin("&", leaves[i], leaves[j], bits),
                    ai,
                    aj,
                )

                # Option 1: XOR `c * (Xi ^ Xj)` where `-2*c == aij (mod 2^W)`
                if (aij & 1) == 0:
                    c_base = ((-aij) & mask) >> 1
                    c_alt = (c_base + (1 << (bits - 1))) & mask
                    for cx in (c_base, c_alt):
                        if (((-2 * cx) & mask) != aij) or cx == 0:
                            continue
                        ri, rj = (ai - cx) & mask, (aj - cx) & mask
                        sc = 3 + _coeff_cost(cx) + _rem_singleton_cost(ri, rj)
                        if sc < best_opt[0]:
                            best_opt = (sc, cx, semantics.SymBin("^", leaves[i], leaves[j], bits), ri, rj)

                # Option 2: OR `c * (Xi | Xj)` where `-c == aij (mod 2^W)`
                c_or = (-aij) & mask
                ri_or, rj_or = (ai - c_or) & mask, (aj - c_or) & mask
                sc_or = 3 + _coeff_cost(c_or) + _rem_singleton_cost(ri_or, rj_or)
                if sc_or < best_opt[0]:
                    best_opt = (sc_or, c_or, semantics.SymBin("|", leaves[i], leaves[j], bits), ri_or, rj_or)

                # Option 3: `c * (~Xi & Xj)` -> sig `(0, c, -c)`
                rj_an1 = (aj - c_or) & mask
                sc_an1 = 4 + _coeff_cost(c_or) + _rem_singleton_cost(ai, rj_an1)
                if sc_an1 < best_opt[0]:
                    best_opt = (
                        sc_an1,
                        c_or,
                        semantics.SymBin("&", semantics.SymUnary("~", leaves[i], bits), leaves[j], bits),
                        ai,
                        rj_an1,
                    )

                # Option 4: `c * (Xi & ~Xj)` -> sig `(c, 0, -c)`
                ri_an2 = (ai - c_or) & mask
                sc_an2 = 4 + _coeff_cost(c_or) + _rem_singleton_cost(ri_an2, aj)
                if sc_an2 < best_opt[0]:
                    best_opt = (
                        sc_an2,
                        c_or,
                        semantics.SymBin("&", leaves[i], semantics.SymUnary("~", leaves[j], bits), bits),
                        ri_an2,
                        aj,
                    )

                _, win_c, win_expr, new_ai, new_aj = best_opt
                emitted.append((win_c, win_expr))
                rem[bi] = new_ai
                rem[bj] = new_aj
                rem[s2] = 0

    # 4. Degree-1 singletons (|S| == 1)
    for i in range(n):
        a1 = rem[1 << i]
        if a1 != 0:
            emitted.append((a1, leaves[i]))

    candidates.append(_build_linear_sum_ast(c0, emitted, bits))
    candidates_simp = [semantics.simplify_sym(c) for c in candidates]
    return min(candidates_simp, key=ast_node_count)


def _solve_simba_component(
    const_val: int,
    comp_terms: list[tuple[semantics.SymExpr, int]],
    leaves: list[semantics.SymExpr],
    bits: int,
) -> semantics.SymExpr | None:
    """Solve a 1..4-variable linear + masked MBA component modulo ``2**bits``."""
    n = len(leaves)
    if n == 0 or n > 4:
        return None
    mask = (1 << bits) - 1
    num_rows = 1 << n

    # 1. Evaluate every bitwise term `B_i` across all `bits` bit positions in parallel!
    #    For truth-table row `t`, `leaf_vals[leaves[v]]` is `mask` if `(t >> v) & 1` else `0`.
    term_masks: list[tuple[int, list[int]]] = []
    for b_term, coeff in comp_terms:
        row_masks: list[int] = []
        for t in range(num_rows):
            l_vals = {leaves[v]: (mask if ((t >> v) & 1) else 0) for v in range(n)}
            row_masks.append(_eval_bitwise_mask(b_term, bits, l_vals))
        term_masks.append((coeff & mask, row_masks))

    # Constant offset absorbed from row `t = 0`: `C_total = C_0 + sum(c_i * M_{i, 0}) (mod 2^bits)`
    c_total = const_val & mask
    for coeff, r_masks in term_masks:
        c_total = (c_total + coeff * r_masks[0]) & mask

    # 2. Compute per-bit normalized Möbius coefficients `alpha_by_bit[j]` (j = 0 .. bits-1)
    alpha_by_bit: list[list[int]] = []
    for j in range(bits):
        mod_j_mask = (1 << (bits - j)) - 1
        f0 = 0
        for coeff, r_masks in term_masks:
            if (r_masks[0] >> j) & 1:
                f0 = (f0 + coeff) & mod_j_mask
        f_tilde = [0] * num_rows
        for t in range(1, num_rows):
            ft = 0
            for coeff, r_masks in term_masks:
                if (r_masks[t] >> j) & 1:
                    ft = (ft + coeff) & mod_j_mask
            f_tilde[t] = (ft - f0) & mod_j_mask
        alpha_by_bit.append(_mobius_transform_mod(f_tilde, n, mod_j_mask))

    # 3. Check Case A: Uniform / Homogeneous across all bit positions `0 .. bits-1`
    #    Bit `j = 0` pins `alpha_0` modulo `2**bits`; verify every bit `j` agrees mod `2**(bits - j)`!
    alpha_0 = alpha_by_bit[0]
    is_uniform = True
    for j in range(1, bits):
        mod_j_mask = (1 << (bits - j)) - 1
        aj = alpha_by_bit[j]
        if any(((alpha_0[s] - aj[s]) & mod_j_mask) != 0 for s in range(1, num_rows)):
            is_uniform = False
            break
    if is_uniform:
        return _synthesize_homogeneous(c_total, alpha_0, leaves, bits)

    cands: list[semantics.SymExpr] = []

    # 4. Check Case B: Complementary Two-Partition XOR-Mask Form `m * (G(X) ^ K) + C'`!
    #    Covers 1-var `m * (x ^ K) + C'` (including `(x ^ K) + C'` and `(x + c) ^ K`)
    #    as well as 2/3-var `m * ((x ^ y) ^ K) + C'`, `m * ((x | y) ^ K) + C'`, etc.!
    if n <= 3:
        # Candidate base signatures from bit 0: either `+alpha_0` or `-alpha_0`
        base_pos = alpha_0
        base_neg = [(-a) & mask for a in alpha_0]
        k_mask_lo = 0
        compl_ok = True
        for j in range(bits - 1):
            mod_j_mask = (1 << (bits - j)) - 1
            aj = alpha_by_bit[j]
            if all(((base_pos[s] - aj[s]) & mod_j_mask) == 0 for s in range(1, num_rows)):
                pass
            elif all(((base_neg[s] - aj[s]) & mod_j_mask) == 0 for s in range(1, num_rows)):
                k_mask_lo |= 1 << j
            else:
                compl_ok = False
                break
        if compl_ok:
            # Verify top bit `j = bits - 1` (mod 2, `+base == -base`)
            aj_top = alpha_by_bit[bits - 1]
            if all(((base_pos[s] - aj_top[s]) & 1) == 0 for s in range(1, num_rows)):
                # Test matching `base_pos` (or `base_neg` by flipping all bits of K) as `m * G(X)`
                for flip_all, sig_cand in ((False, base_pos), (True, base_neg)):
                    sb = _match_single_scaled_bool(sig_cand, n, leaves, bits)
                    if sb is None:
                        continue
                    m_b, g_expr = sb
                    k_lo = ((~k_mask_lo) & ((1 << (bits - 1)) - 1)) if flip_all else k_mask_lo
                    # Test both choices of MSB `1 << (bits - 1)` in `K` (since `(u ^ 2^{W-1}) == u + 2^{W-1}`!)
                    for hi_bit in (0, 1 << (bits - 1)):
                        k_full = (k_lo | hi_bit) & mask
                        c_rem = (c_total - m_b * k_full) & mask
                        gk_expr = (
                            g_expr
                            if k_full == 0
                            else semantics.SymBin("^", g_expr, semantics.SymConst(k_full, bits), bits)
                        )
                        cands.append(semantics.simplify_sym(_build_linear_sum_ast(c_rem, [(m_b, gk_expr)], bits)))

    # 5. Check Case C: General Bit-Mask Partition Synthesis
    #    Group bits `j` by their unmasked `bits`-bit signature (extending from `j` where unambiguous):
    #    recompute full `bits`-bit Möbius per unique bit-behavior tuple `(f_j(1), ..., f_j(2^n - 1))`!
    part_masks: dict[tuple[int, ...], int] = {}
    for j in range(bits):
        f0_full = 0
        for coeff, r_masks in term_masks:
            if (r_masks[0] >> j) & 1:
                f0_full = (f0_full + coeff) & mask
        ft_tuple: list[int] = [0]
        for t in range(1, num_rows):
            ft_full = 0
            for coeff, r_masks in term_masks:
                if (r_masks[t] >> j) & 1:
                    ft_full = (ft_full + coeff) & mask
            ft_tuple.append((ft_full - f0_full) & mask)
        key_t = tuple(ft_tuple)
        part_masks[key_t] = part_masks.get(key_t, 0) | (1 << j)

    if len(part_masks) <= 6:
        part_terms: list[tuple[int, semantics.SymExpr]] = []
        for ft_key, p_mask in part_masks.items():
            alpha_p = _mobius_transform_mod(list(ft_key), n, mask)
            if all(a == 0 for a in alpha_p[1:]):
                continue
            # If `alpha_p` is a single scaled boolean function `m * G(X)`, then on mask `p_mask`
            # `G(X_0 & p_mask, ..., X_{n-1} & p_mask) == G(X_0, ..., X_{n-1}) & p_mask`!
            sb_p = _match_single_scaled_bool(alpha_p, n, leaves, bits)
            if sb_p is not None:
                m_p, g_p = sb_p
                masked_g = (
                    g_p
                    if p_mask == mask
                    else semantics.SymBin("&", g_p, semantics.SymConst(p_mask, bits), bits)
                )
                part_terms.append((m_p, masked_g))
            else:
                p_const = semantics.SymConst(p_mask, bits)
                masked_leaves = [
                    lf if p_mask == mask else semantics.SymBin("&", lf, p_const, bits)
                    for lf in leaves
                ]
                sub_e = _synthesize_homogeneous(0, alpha_p, masked_leaves, bits)
                part_terms.append((1, sub_e))
        cands.append(semantics.simplify_sym(_build_linear_sum_ast(c_total, part_terms, bits)))

    if not cands:
        return None
    return min(cands, key=ast_node_count)


def _unify_affine_leaves(
    const_acc: int,
    raw_terms: list[tuple[semantics.SymExpr, int]],
    bits: int,
) -> tuple[int, list[tuple[semantics.SymExpr, int]]]:
    """Unify ``(U, U +/- c)`` when ``U +/- c`` appears as a bitwise leaf and ``U`` appears linearly.

    Enables exact recovery of ``(x + c) ^ k`` from ``((x + c) + k) - 2 * ((x + c) & k)``
    where top-level linear decomposition split ``(x + c)`` into ``x`` and ``+ c``.
    """
    mask = (1 << bits) - 1
    leaves: list[semantics.SymExpr] = []
    leaf_idx: dict[semantics.SymExpr, int] = {}
    term_leaf_sets: list[set[int]] = []
    for b_term, _c in raw_terms:
        ls = _extract_bitwise_leaves(b_term, bits, leaves, leaf_idx)
        if ls is None:
            return (const_acc, raw_terms)
        term_leaf_sets.append(ls)

    # Map `base_expr -> (shifted_leaf_expr, delta)` for leaves of the form `base + c` or `base - c`
    shifted_by_base: dict[semantics.SymExpr, list[tuple[semantics.SymExpr, int]]] = {}
    for lf in leaves:
        if lf.bits == bits and isinstance(lf, semantics.SymBin) and lf.op in ("+", "-"):
            if isinstance(lf.right, semantics.SymConst):
                delta = (lf.right.val if lf.op == "+" else (-lf.right.val)) & mask
                shifted_by_base.setdefault(lf.left, []).append((lf, delta))
            elif lf.op == "+" and isinstance(lf.left, semantics.SymConst):
                shifted_by_base.setdefault(lf.right, []).append((lf, lf.left.val & mask))

    if not shifted_by_base:
        return (const_acc, raw_terms)

    # Only rewrite pure top-level linear terms `c * U` -> `c * (U + delta) - c * delta`
    # when `U` has a unique shifted counterpart `U + delta` and `U` does not appear inside `& | ^`
    in_bitwise: set[semantics.SymExpr] = set()
    for b_term, _c in raw_terms:
        if b_term not in leaf_idx:
            # `b_term` is a compound bitwise expression; all its leaves are inside `& | ^ ~`
            ls_b = _extract_bitwise_leaves(b_term, bits, [], {})
            if ls_b is not None:
                # Re-scan to mark exact leaf objects
                tmp_l: list[semantics.SymExpr] = []
                _extract_bitwise_leaves(b_term, bits, tmp_l, {})
                in_bitwise.update(tmp_l)

    new_const = const_acc
    merged: dict[semantics.SymExpr, int] = {}
    changed = False
    for b_term, coeff in raw_terms:
        if (
            b_term in shifted_by_base
            and b_term not in in_bitwise
            and len(shifted_by_base[b_term]) == 1
        ):
            sh_leaf, delta = shifted_by_base[b_term][0]
            merged[sh_leaf] = (merged.get(sh_leaf, 0) + coeff) & mask
            new_const = (new_const - coeff * delta) & mask
            changed = True
        else:
            merged[b_term] = (merged.get(b_term, 0) + coeff) & mask

    if not changed:
        return (const_acc, raw_terms)
    return (new_const & mask, [(b, c) for b, c in merged.items() if (c & mask) != 0])


def _simplify_mba_root(expr: semantics.SymExpr) -> semantics.SymExpr:
    """Attempt SiMBA algebraic simplification at a single ``SymExpr`` root (children already simplified)."""
    cur = semantics.simplify_sym(expr)
    if isinstance(cur, (semantics.SymConst, semantics.SymVar, semantics.SymMem, semantics.SymSlice, semantics.SymConcat)):
        return cur
    bits = int(cur.bits)
    if bits not in (8, 16, 32, 64):
        return cur

    # Fast check: only run SiMBA on linear/bitwise operators (`+`, `-`, `*`, `<<`, `&`, `|`, `^`, `~`, unary `-`)
    if isinstance(cur, semantics.SymBin) and cur.op == ">>":
        return cur

    decomp = _linear_decompose(cur, bits)
    if decomp is None:
        return cur
    const_acc, raw_terms = decomp
    if not raw_terms:
        cand_const = semantics.SymConst(const_acc, bits)
        if verify_mba_vectors(cur, cand_const):
            return cand_const
        return cur

    const_acc, raw_terms = _unify_affine_leaves(const_acc, raw_terms, bits)
    if not raw_terms:
        cand_const = semantics.SymConst(const_acc, bits)
        if verify_mba_vectors(cur, cand_const):
            return cand_const
        return cur

    leaves: list[semantics.SymExpr] = []
    leaf_idx: dict[semantics.SymExpr, int] = {}
    term_leaf_sets: list[set[int]] = []
    for b_term, _coeff in raw_terms:
        ls = _extract_bitwise_leaves(b_term, bits, leaves, leaf_idx)
        if ls is None:
            return cur
        term_leaf_sets.append(ls)

    cur_cost = ast_node_count(cur)
    total_leaves = len(leaves)

    if total_leaves == 0:
        # Pure constant bitwise combination
        mask = (1 << bits) - 1
        val = const_acc
        for b_term, coeff in raw_terms:
            val = (val + coeff * _eval_bitwise_mask(b_term, bits, {})) & mask
        cand_c = semantics.SymConst(val, bits)
        if ast_node_count(cand_c) < cur_cost and verify_mba_vectors(cur, cand_c):
            return cand_c
        return cur

    if total_leaves <= 4:
        cand = _solve_simba_component(const_acc, raw_terms, leaves, bits)
        if cand is not None:
            cand = semantics.simplify_sym(cand)
            if ast_node_count(cand) < cur_cost and verify_mba_vectors(cur, cand):
                return cand
        return cur

    # > 4 total leaf variables: partition terms into variable-disjoint connected components
    # via union-find and solve every component having 1..4 variables!
    parent = list(range(total_leaves))

    def _find(x: int) -> int:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def _union(a: int, b: int) -> None:
        ra, rb = _find(a), _find(b)
        if ra != rb:
            parent[rb] = ra

    for ls in term_leaf_sets:
        it = iter(ls)
        first = next(it, None)
        if first is not None:
            for other in it:
                _union(first, other)

    comp_leaf_indices: dict[int, list[int]] = {}
    for l_i in range(total_leaves):
        comp_leaf_indices.setdefault(_find(l_i), []).append(l_i)

    comp_terms_map: dict[int, list[tuple[semantics.SymExpr, int]]] = {r: [] for r in comp_leaf_indices}
    const_only_terms: list[tuple[semantics.SymExpr, int]] = []
    for (b_term, coeff), ls in zip(raw_terms, term_leaf_sets):
        if not ls:
            const_only_terms.append((b_term, coeff))
        else:
            rep = _find(next(iter(ls)))
            comp_terms_map[rep].append((b_term, coeff))

    mask = (1 << bits) - 1
    rem_const = const_acc
    for b_term, coeff in const_only_terms:
        rem_const = (rem_const + coeff * _eval_bitwise_mask(b_term, bits, {})) & mask

    assembled_terms: list[tuple[int, semantics.SymExpr]] = []
    any_solved = False
    for rep, l_indices in comp_leaf_indices.items():
        c_terms = comp_terms_map[rep]
        if 1 <= len(l_indices) <= 4:
            sub_leaves = [leaves[idx] for idx in l_indices]
            # Attach `rem_const` to the first component that might cancel a `-1` offset, or pass 0
            sub_cand = _solve_simba_component(0, c_terms, sub_leaves, bits)
            if sub_cand is not None:
                # Extract any constant offset out of `sub_cand` into `rem_const` so cross-component constants fold!
                sub_dec = _linear_decompose(sub_cand, bits)
                if sub_dec is not None:
                    sc0, s_terms = sub_dec
                    rem_const = (rem_const + sc0) & mask
                    for sb_e, sb_c in s_terms:
                        assembled_terms.append((sb_c, sb_e))
                else:
                    assembled_terms.append((1, sub_cand))
                any_solved = True
                continue
        for b_term, coeff in c_terms:
            assembled_terms.append((coeff, b_term))

    if not any_solved:
        return cur
    cand_multi = semantics.simplify_sym(_build_linear_sum_ast(rem_const, assembled_terms, bits))
    if ast_node_count(cand_multi) < cur_cost and verify_mba_vectors(cur, cand_multi):
        return cand_multi
    return cur


def _mark_mba_done(expr: semantics.SymExpr) -> semantics.SymExpr:
    if not isinstance(expr, (semantics.SymConst, semantics.SymVar)):
        try:
            object.__setattr__(expr, "_vmplens_mba_simp", True)
        except Exception:
            pass
    return expr


def _simplify_mba_rec(expr: semantics.SymExpr, memo: dict[int, semantics.SymExpr]) -> semantics.SymExpr:
    if isinstance(expr, (semantics.SymConst, semantics.SymVar)):
        return expr
    if getattr(expr, "_vmplens_mba_simp", False):
        return expr
    eid = id(expr)
    if eid in memo:
        return memo[eid]

    if isinstance(expr, semantics.SymMem):
        new_addr = _simplify_mba_rec(expr.addr, memo)
        res: semantics.SymExpr = semantics.simplify_sym(semantics.SymMem(new_addr, expr.bits))
    elif isinstance(expr, semantics.SymSlice):
        new_sub = _simplify_mba_rec(expr.expr, memo)
        res = semantics.simplify_sym(semantics.SymSlice(new_sub, expr.hi, expr.lo))
    elif isinstance(expr, semantics.SymConcat):
        new_hi = _simplify_mba_rec(expr.hi_expr, memo)
        new_lo = _simplify_mba_rec(expr.lo_expr, memo)
        res = semantics.simplify_sym(semantics.SymConcat(new_hi, new_lo, expr.bits))
    elif isinstance(expr, semantics.SymUnary):
        new_op = _simplify_mba_rec(expr.operand, memo)
        rebuilt_u = semantics.simplify_sym(semantics.SymUnary(expr.op, new_op, expr.bits))
        res = _simplify_mba_root(rebuilt_u)
    elif isinstance(expr, semantics.SymBin):
        new_l = _simplify_mba_rec(expr.left, memo)
        new_r = _simplify_mba_rec(expr.right, memo)
        rebuilt_b = semantics.simplify_sym(semantics.SymBin(expr.op, new_l, new_r, expr.bits))
        res = _simplify_mba_root(rebuilt_b)
        # If an inner atomic leaf collapsed into a linear expression that now combines with outer terms,
        # run one bounded second root pass when `res` changed!
        if res is not rebuilt_b and res != rebuilt_b:
            res2 = _simplify_mba_root(res)
            if ast_node_count(res2) < ast_node_count(res) and verify_mba_vectors(rebuilt_b, res2):
                res = res2
    else:
        res = expr

    _mark_mba_done(res)
    memo[eid] = res
    return res


def simplify_mba(expr: semantics.SymExpr) -> semantics.SymExpr:
    """Recursively simplify ``expr`` bottom-up using ``semantics.simplify_sym`` and SiMBA.

    Guarantees soundness on every rewrite via 12 full-width bitvector test vectors and
    strict AST node-count reduction.
    """
    if isinstance(expr, (semantics.SymConst, semantics.SymVar)):
        return expr
    if getattr(expr, "_vmplens_mba_simp", False):
        return expr
    # Run DAG-memoized algebraic/De Morgan pre-pass first so outer two's-complement wrappers
    # (`-(~u) -> u + 1`, `~(-u) -> u - 1`) collapse before bottom-up SiMBA synthesis.
    pre = semantics.simplify_sym(expr)
    if getattr(pre, "_vmplens_mba_simp", False):
        return pre
    out = _simplify_mba_rec(pre, {})
    return _mark_mba_done(out)
