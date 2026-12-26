"""P0 Deliverable 2 deterministic unit & synthetic tests:
Full EFLAGS (`CF/ZF/SF/OF`) Relational Condition Recovery + Carry/Shift Completeness +
Multi-Depth Recursive Concolic Branch Exploration & Loop-Safe Tracing.
"""

from __future__ import annotations

from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import keystone as ks  # noqa: E402
import pytest  # noqa: E402

from vmplens import codegen, core, devirt, emulate, optimizer, semantics  # noqa: E402


# ---------------------------------------------------------------------------
# Helpers: Bitvector Relational Oracle & Synthetic VMP Bytecode Builder
# ---------------------------------------------------------------------------
_DISP_TAIL = bytes.fromhex("8D35 00214000 83ED04 8B4500 31D8 31C3 01C6 FFE6")

_EFLAGS_EXTRACT_ASM: dict[str, str] = {
    "==":  "shr eax, 6; and eax, 1;",
    "!=":  "shr eax, 6; and eax, 1; xor eax, 1;",
    "<u":  "and eax, 1;",
    ">=u": "and eax, 1; xor eax, 1;",
    "<=u": "mov edx, eax; shr edx, 6; or eax, edx; and eax, 1;",
    ">u":  "mov edx, eax; shr edx, 6; or eax, edx; and eax, 1; xor eax, 1;",
    "<s":  "mov edx, eax; shr eax, 7; shr edx, 11; xor eax, edx; and eax, 1;",
    ">=s": "mov edx, eax; shr eax, 7; shr edx, 11; xor eax, edx; and eax, 1; xor eax, 1;",
    "<=s": "mov edx, eax; shr edx, 4; xor edx, eax; shr edx, 7; shr eax, 6; or eax, edx; and eax, 1;",
    ">s":  "mov edx, eax; shr edx, 4; xor edx, eax; shr edx, 7; shr eax, 6; or eax, edx; and eax, 1; xor eax, 1;",
}


def _eval_rel_oracle(op: str, a: int, b: int, bits: int = 32) -> bool:
    mask = (1 << bits) - 1
    sign_bit = 1 << (bits - 1)
    au = a & mask
    bu = b & mask
    as_ = (au - (1 << bits)) if (au & sign_bit) else au
    bs_ = (bu - (1 << bits)) if (bu & sign_bit) else bu
    if op == "==":
        return au == bu
    if op == "!=":
        return au != bu
    if op == "<u":
        return au < bu
    if op == "<=u":
        return au <= bu
    if op == ">u":
        return au > bu
    if op == ">=u":
        return au >= bu
    if op == "<s":
        return as_ < bs_
    if op == "<=s":
        return as_ <= bs_
    if op == ">s":
        return as_ > bs_
    if op == ">=s":
        return as_ >= bs_
    raise ValueError(f"Unknown relational op: {op}")


def _write_vmp_stream(blob: bytearray, start_off: int, key_init: int, items: list[tuple[str, int]]) -> None:
    """Encode backward-stepping (`ebp -= 4`) rolling-XOR VMP words at `start_off` (dispatch base `0x402100`)."""
    k = key_init & 0xFFFFFFFF
    pos = start_off
    for kind, val in items:
        pos -= 4
        uval = val & 0xFFFFFFFF
        if kind == "op":
            enc = uval ^ k
            k = (k ^ uval) & 0xFFFFFFFF
        elif kind == "imm":
            enc = (uval ^ 0x11111111) ^ k
            k = (k ^ uval) & 0xFFFFFFFF
        else:
            raise ValueError(kind)
        struct.pack_into("<I", blob, pos, enc & 0xFFFFFFFF)


def _make_synth_vmp_ctx(blob: bytearray, name: str = "p0_synth.exe") -> core.AnalysisContext:
    sample = core.SampleIdentity(
        path=Path(name),
        sha256="0" * 64,
        size=len(blob),
        base=0x400000,
        sections=(
            core.Section(".text", 0x1000, 0x1000, 0x1000, 0x1000),
            core.Section(".vmp0", 0x2000, len(blob) - 0x2000, 0x2000, len(blob) - 0x2000),
        ),
        arch=core.Arch.X86,
        headers_size=0x400,
    )
    img = core.BytesImage(bytes(blob), core.Convention.IMAGE_RELATIVE)
    vm_ents = core.discover_vm_enters(img, sample, min_callers=1)
    return core.AnalysisContext(
        sample=sample,
        image=img,
        effective_base=0x400000,
        result=core.AnalysisResult(sample=sample, fingerprint=core.detect(sample)),
        vm_enters=vm_ents,
    )


def _build_base_vmp_image(size: int = 0x8000, entry_vip_rva: int = 0x4200) -> tuple[bytearray, ks.Ks]:
    """Create a synthetic x86 VMP image with core stack/register/jump/relational-compare handlers."""
    eng = ks.Ks(ks.KS_ARCH_X86, ks.KS_MODE_32)
    blob = bytearray(size)

    # Callsite at 0x1000: `push (0x400000 + entry_vip_rva); call 0x2000`
    blob[0x1000] = 0x68
    struct.pack_into("<I", blob, 0x1001, 0x400000 + entry_vip_rva)
    blob[0x1005] = 0xE8
    struct.pack_into("<i", blob, 0x1006, 0x2000 - (0x1000 + 10))

    # 0x2000: VM_ENTER (`ebp=VIP`, `edi=VSP`, `ebx=crypt_key`, `[esp+0xDC]=ECX_0`, `[esp+0xD8]=EDX_0`, `[esp+0xE0]=EAX_0`)
    vm_enter = bytes.fromhex("50 51 52 53 55 56 57 9C B9 00000000 51 8B6C2428 89E7 81ECC0000000 89EB") + _DISP_TAIL
    blob[0x2000 : 0x2000 + len(vm_enter)] = vm_enter

    # 0x2200 (op = 0x100): VPUSH_IMM32
    h_push = bytes.fromhex("83ED04 8B4500 31D8 35 11111111 31C3 83EF04 8907") + _DISP_TAIL
    blob[0x2200 : 0x2200 + len(h_push)] = h_push

    # 0x2300 (op = 0x200): VM_EXIT (pops `[edi]` into saved `eax` `[esp+0xE0]`, `ret 4`)
    h_exit = bytes.fromhex("8B07 83C704 898424 E0000000 89FC 59 9D 5F 5E 5D 5B 5A 59 58 C20400")
    blob[0x2300 : 0x2300 + len(h_exit)] = h_exit

    # 0x2500 (op = 0x400): VJMP (`ebp = [edi]; edi += 4; ebx = ebp`)
    h_vjmp = bytes.fromhex("8B2F 83C704 89EB") + _DISP_TAIL
    blob[0x2500 : 0x2500 + len(h_vjmp)] = h_vjmp

    # 0x2580 (op = 0x480): VPUSH_ECX (`[esp + 0xDC]`)
    c_ecx, _ = eng.asm("mov eax, dword ptr [esp + 0xDC]; sub edi, 4; mov dword ptr [edi], eax;")
    blob[0x2580 : 0x2580 + len(c_ecx) + len(_DISP_TAIL)] = bytes(c_ecx) + _DISP_TAIL

    # 0x25C0 (op = 0x4C0): VPUSH_EDX (`[esp + 0xD8]`)
    c_edx, _ = eng.asm("mov eax, dword ptr [esp + 0xD8]; sub edi, 4; mov dword ptr [edi], eax;")
    blob[0x25C0 : 0x25C0 + len(c_edx) + len(_DISP_TAIL)] = bytes(c_edx) + _DISP_TAIL

    # 0x2680 (op = 0x580): VPOP_DISCARD (`add edi, 4`)
    blob[0x2680 : 0x2680 + 3 + len(_DISP_TAIL)] = bytes.fromhex("83C704") + _DISP_TAIL

    return blob, eng


def _install_vcmp_sel_handler(blob: bytearray, eng: ks.Ks, handler_rva: int, rel_op: str, *, with_tea_magic: bool = False) -> int:
    """Install a VMP-style `pushfd` EFLAGS relational selector at `handler_rva`, returning its opcode `handler_rva - 0x2100`.

    Stack contract before executing handler:
      `[edi + 0]`  = `lhs`
      `[edi + 4]`  = `rhs`
      `[edi + 8]`  = `false_vip` (selected when `lhs <rel_op> rhs` is FALSE)
      `[edi + 12]` = `true_vip`  (selected when `lhs <rel_op> rhs` is TRUE)
    Leaves selected VIP at `[edi]` ready for `VJMP` (`op = 0x400`).
    """
    tea_mix = "xor eax, 0x9E3779B9; " if with_tea_magic else ""
    asm = (
        "mov eax, dword ptr [edi]; "
        "mov edx, dword ptr [edi + 4]; "
        "add edi, 8; "
        f"{tea_mix}"
        "cmp eax, edx; "
        "pushfd; "
        "pop eax; "
        f"{_EFLAGS_EXTRACT_ASM[rel_op]} "
        "shl eax, 2; "
        "mov eax, dword ptr [edi + eax]; "
        "add edi, 4; "
        "mov dword ptr [edi], eax;"
    )
    code, _ = eng.asm(asm, addr=0x400000 + handler_rva)
    full = bytes(code) + _DISP_TAIL
    blob[handler_rva : handler_rva + len(full)] = full
    return (handler_rva - 0x2100) & 0xFFFFFFFF


# ---------------------------------------------------------------------------
# 1. Unit Tests: All 10 EFLAGS (`CF/ZF/SF/OF`) Relational Ops & Z3 Models
# ---------------------------------------------------------------------------
def _make_selector_mux_ast(rel_op: str, flag_var: str = "FLAGS_1", val_true: int = 0x405000, val_false: int = 0x406000) -> semantics.SymExpr:
    fl = semantics.SymVar(flag_var, 32)
    c1 = semantics.SymConst(1, 32)
    cf = semantics.SymBin("&", fl, c1, 32)
    zf = semantics.SymBin("&", semantics.SymBin(">>", fl, semantics.SymConst(6, 32), 32), c1, 32)
    sf = semantics.SymBin("&", semantics.SymBin(">>", fl, semantics.SymConst(7, 32), 32), c1, 32)
    of = semantics.SymBin("&", semantics.SymBin(">>", fl, semantics.SymConst(11, 32), 32), c1, 32)
    sf_xor_of = semantics.SymBin("^", sf, of, 32)

    bit_map: dict[str, semantics.SymExpr] = {
        "==":  zf,
        "!=":  semantics.SymBin("^", zf, c1, 32),
        "<u":  cf,
        ">=u": semantics.SymBin("^", cf, c1, 32),
        "<=u": semantics.SymBin("|", cf, zf, 32),
        ">u":  semantics.SymBin("^", semantics.SymBin("|", cf, zf, 32), c1, 32),
        "<s":  sf_xor_of,
        ">=s": semantics.SymBin("^", sf_xor_of, c1, 32),
        "<=s": semantics.SymBin("|", zf, sf_xor_of, 32),
        ">s":  semantics.SymBin("^", semantics.SymBin("|", zf, sf_xor_of, 32), c1, 32),
    }
    cond_bit = bit_map[rel_op]
    mask = semantics.SymBin("-", semantics.SymConst(0, 32), cond_bit, 32)
    return semantics.simplify_sym(
        semantics.SymBin(
            "|",
            semantics.SymBin("&", mask, semantics.SymConst(val_true, 32), 32),
            semantics.SymBin("&", semantics.SymUnary("~", mask, 32), semantics.SymConst(val_false, 32), 32),
            32,
        )
    )


@pytest.mark.parametrize("rel_op", devirt.CANONICAL_REL_OPS)
def test_all_10_eflags_relational_operators_from_bitmasks_and_z3_models(rel_op: str) -> None:
    lhs = semantics.SymVar("ECX_0", 32)
    rhs = semantics.SymConst(0x80000010 if "s" in rel_op else 0x100, 32)
    val_t, val_f = 0x405100, 0x406200

    # 1. Direct CMP EFLAGS bitmask recovery
    mux = _make_selector_mux_ast(rel_op, "FLAGS_1", val_true=val_t, val_false=val_f)
    res = devirt.classify_eflags_relation(mux, val_t, val_f, default_lhs=lhs, default_rhs=rhs)
    assert res is not None, f"Failed to classify EFLAGS selector for {rel_op}"
    got_op, got_lhs, got_rhs = res
    assert got_op == rel_op
    assert got_lhs == lhs and got_rhs == rhs

    # 2. VMP two's-complement `VADD(lhs, ~rhs + 1)` flag provenance recovery
    neg_rhs = semantics.simplify_sym(semantics.SymBin("+", semantics.SymUnary("~", rhs, 32), semantics.SymConst(1, 32), 32))
    vadd_twos_info = devirt._make_flag_info("add", lhs, neg_rhs, semantics.SymBin("-", lhs, rhs, 32), 32)
    # Note: `ADD(A, -B)` inverts CF relative to `CMP(A, B)` for `B != 0`; build the matching VMP CF-adjusted selector
    fl_v = semantics.SymVar("FLAGS_VADD", 32)
    c1 = semantics.SymConst(1, 32)
    cf_sub = semantics.SymBin("^", semantics.SymBin("&", fl_v, c1, 32), c1, 32)
    zf_v = semantics.SymBin("&", semantics.SymBin(">>", fl_v, semantics.SymConst(6, 32), 32), c1, 32)
    sf_v = semantics.SymBin("&", semantics.SymBin(">>", fl_v, semantics.SymConst(7, 32), 32), c1, 32)
    of_v = semantics.SymBin("&", semantics.SymBin(">>", fl_v, semantics.SymConst(11, 32), 32), c1, 32)
    sxo_v = semantics.SymBin("^", sf_v, of_v, 32)
    vadd_bits: dict[str, semantics.SymExpr] = {
        "==": zf_v, "!=": semantics.SymBin("^", zf_v, c1, 32),
        "<u": cf_sub, ">=u": semantics.SymBin("^", cf_sub, c1, 32),
        "<=u": semantics.SymBin("|", cf_sub, zf_v, 32), ">u": semantics.SymBin("^", semantics.SymBin("|", cf_sub, zf_v, 32), c1, 32),
        "<s": sxo_v, ">=s": semantics.SymBin("^", sxo_v, c1, 32),
        "<=s": semantics.SymBin("|", zf_v, sxo_v, 32), ">s": semantics.SymBin("^", semantics.SymBin("|", zf_v, sxo_v, 32), c1, 32),
    }
    m_v = semantics.SymBin("-", semantics.SymConst(0, 32), vadd_bits[rel_op], 32)
    mux_vadd = semantics.simplify_sym(
        semantics.SymBin(
            "|",
            semantics.SymBin("&", m_v, semantics.SymConst(val_t, 32), 32),
            semantics.SymBin("&", semantics.SymUnary("~", m_v, 32), semantics.SymConst(val_f, 32), 32),
            32,
        )
    )
    res_vadd = devirt.classify_eflags_relation(mux_vadd, val_t, val_f, {"FLAGS_VADD": vadd_twos_info})
    assert res_vadd == (rel_op, lhs, rhs), f"VADD two's-complement recovery failed for {rel_op}: {res_vadd}"

    # 3. Exact Z3 relational solver verification on both true (`zero_branch`) and false (`nonzero_branch`) arms
    if semantics.z3_available():
        rhs_var = semantics.SymVar("EDX_0", 32)
        solved = devirt.solve_relational_condition(rel_op, lhs, rhs_var)
        assert solved["solver_available"] is True
        assert solved["condition_op"] == rel_op

        b_true = solved["zero_branch"]
        assert b_true["satisfiable"] is True
        xt = int(b_true["example_inputs"]["ECX_0"], 16)
        yt = int(b_true["example_inputs"]["EDX_0"], 16)
        assert _eval_rel_oracle(rel_op, xt, yt, 32) is True, (rel_op, hex(xt), hex(yt))

        b_false = solved["nonzero_branch"]
        assert b_false["satisfiable"] is True
        xf = int(b_false["example_inputs"]["ECX_0"], 16)
        yf = int(b_false["example_inputs"]["EDX_0"], 16)
        assert _eval_rel_oracle(rel_op, xf, yf, 32) is False, (rel_op, hex(xf), hex(yf))


def test_vnor_vadd_two_flag_provenance_and_test_sign_flags() -> None:
    """Verify VMP 2-step `VADD(~A, B)` (`FLAGS_1`) + `VNOR(A - B)` (`FLAGS_2`) and `TEST X, X` (`JS`/`JG`/`JLE`)."""
    a = semantics.SymVar("ECX_0", 32)
    b = semantics.SymVar("EDX_0", 32)
    not_a = semantics.SymUnary("~", a, 32)
    info_f1 = devirt._make_flag_info("add", not_a, b, semantics.SymBin("+", not_a, b, 32), 32)
    diff_ab = semantics.SymBin("-", a, b, 32)
    info_f2 = devirt._make_flag_info("and", diff_ab, diff_ab, diff_ab, 32)
    details = {"FLAGS_1": info_f1, "FLAGS_2": info_f2}

    f1 = semantics.SymVar("FLAGS_1", 32)  # holds exact CF & OF of `CMP(A, B)`
    f2 = semantics.SymVar("FLAGS_2", 32)  # holds exact ZF & SF of `CMP(A, B)`
    c1 = semantics.SymConst(1, 32)
    cf = semantics.SymBin("&", f1, c1, 32)
    of = semantics.SymBin("&", semantics.SymBin(">>", f1, semantics.SymConst(11, 32), 32), c1, 32)
    zf = semantics.SymBin("&", semantics.SymBin(">>", f2, semantics.SymConst(6, 32), 32), c1, 32)
    sf = semantics.SymBin("&", semantics.SymBin(">>", f2, semantics.SymConst(7, 32), 32), c1, 32)
    sxo = semantics.SymBin("^", sf, of, 32)

    for op_expect, bit_ast in (
        ("<u", cf),
        ("<=u", semantics.SymBin("|", cf, zf, 32)),
        ("<s", sxo),
        ("<=s", semantics.SymBin("|", zf, sxo, 32)),
        (">s", semantics.SymBin("^", semantics.SymBin("|", zf, sxo, 32), c1, 32)),
        ("==", zf),
    ):
        m = semantics.SymBin("-", semantics.SymConst(0, 32), bit_ast, 32)
        mux = semantics.SymBin("|", semantics.SymBin("&", m, semantics.SymConst(0x11, 32), 32), semantics.SymBin("&", semantics.SymUnary("~", m, 32), semantics.SymConst(0x22, 32), 32), 32)
        got = devirt.classify_eflags_relation(mux, 0x11, 0x22, details)
        assert got == (op_expect, a, b), f"2-flag VADD+VNOR failed for {op_expect}: {got}"

    # `TEST ECX_0, ECX_0` followed by `JS` (`SF == 1` -> `ECX_0 <s 0`) and `JG` (`ZF==0 & SF==0` -> `ECX_0 >s 0`)
    t_info = devirt._make_flag_info("test", a, a, a, 32)
    ft = semantics.SymVar("FLAGS_T", 32)
    sf_t = semantics.SymBin("&", semantics.SymBin(">>", ft, semantics.SymConst(7, 32), 32), c1, 32)
    m_js = semantics.SymBin("-", semantics.SymConst(0, 32), sf_t, 32)
    mux_js = semantics.SymBin("|", semantics.SymBin("&", m_js, semantics.SymConst(1, 32), 32), semantics.SymConst(0, 32), 32)
    assert devirt.classify_eflags_relation(mux_js, 1, 0, {"FLAGS_T": t_info}) == ("<s", a, semantics.SymConst(0, 32))


# ---------------------------------------------------------------------------
# 2. Unit & Handler Tests: De-truncation, `rol`/`ror`/`shld`/`shrd`, and `adc`/`sbb`
# ---------------------------------------------------------------------------
def test_rol_ror_shld_shrd_adc_sbb_and_deep_ast_detruncation() -> None:
    # 1. Deep 20-layer De Morgan / double-negation VNOR tree must NOT truncate into `opaque_xxx`!
    x = semantics.SymVar("ECX_0", 32)
    y = semantics.SymVar("EDX_0", 32)
    deep: semantics.SymExpr = semantics.SymBin("^", x, y, 32)
    for idx in range(12):
        # Build deep unsimplified `~(~(deep + c) - 0)` + VNOR layers exceeding old `max_depth=10`
        c_val = semantics.SymConst(idx + 1, 32)
        deep = semantics.SymUnary("~", semantics.SymUnary("~", semantics.SymBin("+", deep, c_val, 32), 32), 32)
    capped = devirt._cap_sym_expr(deep)
    rendered = capped.render()
    assert "opaque_" not in rendered, f"Premature opaque truncation on deep AST: {rendered}"
    assert "ECX_0" in rendered and "EDX_0" in rendered

    # 2. Symbolic `rol`, `ror`, `shld`, `shrd`, `clc; adc`, `cmp; sbb` inside a live handler trace!
    blob, eng = _build_base_vmp_image(size=0x6000)
    # Handler 0x2700 (`op = 0x600`):
    #   eax = rol(ECX_0, 7)
    #   edx = ror(EDX_0, 5)
    #   shld eax, edx, 4
    #   clc; adc eax, 0x10
    #   cmp ECX_0, 0x50; sbb ecx, ecx   -> ecx = -(ECX_0 <u 0x50)
    #   add eax, ecx; push eax on VSP
    h_asm = (
        "mov eax, dword ptr [esp + 0xDC]; "
        "rol eax, 7; "
        "mov edx, dword ptr [esp + 0xD8]; "
        "ror edx, 5; "
        "shld eax, edx, 4; "
        "clc; "
        "adc eax, 0x10; "
        "mov ecx, dword ptr [esp + 0xDC]; "
        "cmp ecx, 0x50; "
        "sbb ecx, ecx; "
        "add eax, ecx; "
        "sub edi, 4; "
        "mov dword ptr [edi], eax;"
    )
    h_bytes, _ = eng.asm(h_asm, addr=0x402700)
    blob[0x2700 : 0x2700 + len(h_bytes) + len(_DISP_TAIL)] = bytes(h_bytes) + _DISP_TAIL

    _write_vmp_stream(blob, 0x4200, 0x404200, [
        ("op", 0x600),
        ("op", 0x200),
    ])
    ctx = _make_synth_vmp_ctx(blob, "shift_carry.exe")
    tr = devirt.trace_bytecode("shift_carry.exe", at_rva=0x1000, ctx=ctx)
    assert tr["stop_reason"] == "vm_exit", tr
    assert tr["folded_statements"], tr
    ret_stmt = tr["folded_statements"][-1]
    assert "CARRY_" not in ret_stmt and "SHLD_" not in ret_stmt and "opaque_" not in ret_stmt, ret_stmt
    assert "<<" in ret_stmt and ">>" in ret_stmt, ret_stmt

    # Verify exact bit-for-bit algebraic equivalence of the recovered return expression against x86 semantics!
    rhs_txt = ret_stmt.split("=", 1)[1].strip()
    parsed_ast = optimizer.parse_expr_to_sym(rhs_txt, bits=32, arch=core.Arch.X86)
    for ecx_v, edx_v in (
        (0x12345678, 0x9ABCDEF0),
        (0x00000010, 0xCAFEBABE),
        (0x00000050, 0x80000001),
        (0xFFFFFFFF, 0x00000001),
    ):
        rol_x = ((ecx_v << 7) | (ecx_v >> 25)) & 0xFFFFFFFF
        ror_y = ((edx_v >> 5) | (edx_v << 27)) & 0xFFFFFFFF
        shld_xy = ((rol_x << 4) | (ror_y >> 28)) & 0xFFFFFFFF
        adc_v = (shld_xy + 0x10) & 0xFFFFFFFF
        sbb_v = 0xFFFFFFFF if ecx_v < 0x50 else 0
        expected = (adc_v + sbb_v) & 0xFFFFFFFF
        got = devirt._eval_sym_with_env(parsed_ast, {"ecx_0": ecx_v, "edx_0": edx_v})
        assert got == expected, f"Mismatch for ({hex(ecx_v)}, {hex(edx_v)}): got {got} != {expected}"


# ---------------------------------------------------------------------------
# 3. Static `trace_bytecode_cfg` + `optimizer.lift_to_vir` Relational Integration
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("rel_op,imm_rhs", [
    ("<u", 0x100),
    ("<=u", 0x100),
    (">u", 0x100),
    (">=u", 0x100),
    ("<s", 0xFFFFFFF0),   # -16 signed
    ("<=s", 0xFFFFFFF0),
    (">s", 0x10),
    (">=s", 0x10),
])
def test_static_trace_bytecode_cfg_relational_vjcc_and_vir_lift(rel_op: str, imm_rhs: int) -> None:
    blob, eng = _build_base_vmp_image(size=0x6000)
    op_cmp = _install_vcmp_sel_handler(blob, eng, 0x2800, rel_op)

    # Entry 0x4200: push true_vip (0x404400), push false_vip (0x404300), push imm_rhs, push ECX_0, VCMP_SEL, VJMP
    _write_vmp_stream(blob, 0x4200, 0x404200, [
        ("op", 0x100), ("imm", 0x404400),
        ("op", 0x100), ("imm", 0x404300),
        ("op", 0x100), ("imm", imm_rhs),
        ("op", 0x480),
        ("op", op_cmp),
        ("op", 0x400),
    ])
    # False branch (0x4300): return 0x222
    _write_vmp_stream(blob, 0x4300, 0x404300, [("op", 0x100), ("imm", 0x222), ("op", 0x200)])
    # True branch (0x4400): return 0x111
    _write_vmp_stream(blob, 0x4400, 0x404400, [("op", 0x100), ("imm", 0x111), ("op", 0x200)])

    ctx = _make_synth_vmp_ctx(blob, f"cfg_{rel_op}.exe")
    cfg = devirt.trace_bytecode_cfg(f"cfg_{rel_op}.exe", at_rva=0x1000, solve_constraints=True, ctx=ctx)
    assert cfg["is_complete"] is True and cfg["block_count"] == 3, cfg
    bc = cfg["branch_conditions"][0]

    # Note: `_extract_exact_two_values` may order either arm as `branch_0`; verify `condition_op` + target block polarity!
    b0_id = bc["branch_0_block"]
    b0_blk = next(b for b in cfg["virtual_blocks"] if b["block_id"] == b0_id)
    b0_ret_111 = any("0x111" in s for s in b0_blk["folded_statements"])
    expected_op = rel_op if b0_ret_111 else devirt._INVERT_REL_OP[rel_op]

    assert bc["condition_op"] == expected_op, bc
    assert bc["lhs_expr"] == "ECX_0", bc
    assert int(bc["rhs_expr"], 16) == (imm_rhs & 0xFFFFFFFF), bc
    b0_folded = cfg["virtual_blocks"][0]["folded_statements"][-1]
    assert f"if (ECX_0) {expected_op} 0x{imm_rhs & 0xFFFFFFFF:X} goto " in b0_folded, b0_folded

    # Verify Z3 concrete inputs satisfy exact relational semantics
    if semantics.z3_available():
        x_b0 = int(bc["solver"]["zero_branch"]["example_inputs"]["ECX_0"], 16)
        x_b1 = int(bc["solver"]["nonzero_branch"]["example_inputs"]["ECX_0"], 16)
        assert _eval_rel_oracle(expected_op, x_b0, imm_rhs, 32) is True
        assert _eval_rel_oracle(expected_op, x_b1, imm_rhs, 32) is False

    # Verify `optimizer.lift_to_vir` parses `folded_statements` into `VirInsn("BR_COND", subop=expected_op)`
    vir = optimizer.lift_to_vir(cfg)
    br_insns = [i for b in vir.blocks for i in b.insns if i.op == "BR_COND"]
    assert len(br_insns) == 1 and br_insns[0].subop == expected_op, br_insns


# ---------------------------------------------------------------------------
# 4. Multi-Depth Recursive BFS Concolic Exploration (Depth 3 Nested `if`)
# ---------------------------------------------------------------------------
def test_emulate_multi_depth_recursive_nested_if_depth_3_concolic() -> None:
    """Prove `emulate_vm_function` recursively explores a depth-3 nested `if`-inside-`if`-inside-`if`
    whose inner branches are completely unreachable from `seed_0` + 1 flip:
      if (ECX_0 <u 0x400) {             // seed_0 has ECX_0 = 0x20010000 -> FAILS level 1 (returns 0xF0)!
          if (ECX_0 >u 0x100) {         // depth-1 Z3 solution ECX_0 = 0x0 -> FAILS level 2 (returns 0xF1)!
              if (EDX_0 <s -0x10) {     // depth-2 has EDX_0 = 0x20020000 -> FAILS level 3 (returns 0xF2)!
                  return 0xDEAD1337;    // ONLY reachable at depth >= 3 with joint Z3 constraints!
              }
              return 0xF2;
          }
          return 0xF1;
      }
      return 0xF0;
    """
    if not emulate.unicorn_available():
        pytest.skip("unicorn not installed")

    blob, eng = _build_base_vmp_image(size=0x8000, entry_vip_rva=0x4200)
    op_ult = _install_vcmp_sel_handler(blob, eng, 0x2800, "<u")
    op_ugt = _install_vcmp_sel_handler(blob, eng, 0x2880, ">u")
    op_slt = _install_vcmp_sel_handler(blob, eng, 0x2900, "<s")

    # Add a short 6-iteration warmup loop at 0x4200 -> 0x4300 -> 0x4400 so `static_cfg["is_complete"]` is False
    # and `emulate_vm_function` must build the entire nested CFG from concolic multi-depth paths!
    h_loop = bytes.fromhex("83470804 836F0401 19C0 234708 05 00434000 8907") + _DISP_TAIL  # 64 rounds -> +0x100 -> 0x4400? Use 8 rounds * 0x20 = 0x100!
    h_loop8, _ = eng.asm(
        "add dword ptr [edi + 8], 0x20; "
        "sub dword ptr [edi + 4], 1; "
        "sbb eax, eax; "
        "and eax, dword ptr [edi + 8]; "
        "add eax, 0x404300; "
        "mov dword ptr [edi], eax;",
        addr=0x402600,
    )
    blob[0x2600 : 0x2600 + len(h_loop8) + len(_DISP_TAIL)] = bytes(h_loop8) + _DISP_TAIL

    _write_vmp_stream(blob, 0x4200, 0x404200, [
        ("op", 0x100), ("imm", 0),
        ("op", 0x100), ("imm", 7),  # 8 iterations: 7..0 -> acc = 8 * 0x20 = 0x100 -> exits to 0x4400
        ("op", 0x100), ("imm", 0x404300),
        ("op", 0x400),
    ])
    _write_vmp_stream(blob, 0x4300, 0x404300, [
        ("op", 0x100), ("imm", 0),
        ("op", 0x500),  # 0x2600
        ("op", 0x400),
    ])

    # Level 1 (0x4400): discard loop scratch, then `if (ECX_0 <u 0x400) goto 0x4600 else goto 0x4500`
    _write_vmp_stream(blob, 0x4400, 0x404400, [
        ("op", 0x580),
        ("op", 0x580),
        ("op", 0x100), ("imm", 0x404600),  # true_vip
        ("op", 0x100), ("imm", 0x404500),  # false_vip
        ("op", 0x100), ("imm", 0x400),
        ("op", 0x480),                     # ECX_0
        ("op", op_ult),
        ("op", 0x400),
    ])
    _write_vmp_stream(blob, 0x4500, 0x404500, [("op", 0x100), ("imm", 0xF0), ("op", 0x200)])

    # Level 2 (0x4600): `if (ECX_0 >u 0x100) goto 0x4800 else goto 0x4700`
    _write_vmp_stream(blob, 0x4600, 0x404600, [
        ("op", 0x100), ("imm", 0x404800),  # true_vip
        ("op", 0x100), ("imm", 0x404700),  # false_vip
        ("op", 0x100), ("imm", 0x100),
        ("op", 0x480),                     # ECX_0
        ("op", op_ugt),
        ("op", 0x400),
    ])
    _write_vmp_stream(blob, 0x4700, 0x404700, [("op", 0x100), ("imm", 0xF1), ("op", 0x200)])

    # Level 3 (0x4800): `if (EDX_0 <s -0x10) goto 0x4A00 else goto 0x4900`
    _write_vmp_stream(blob, 0x4800, 0x404800, [
        ("op", 0x100), ("imm", 0x404A00),  # true_vip
        ("op", 0x100), ("imm", 0x404900),  # false_vip
        ("op", 0x100), ("imm", 0xFFFFFFF0),
        ("op", 0x4C0),                     # EDX_0
        ("op", op_slt),
        ("op", 0x400),
    ])
    _write_vmp_stream(blob, 0x4900, 0x404900, [("op", 0x100), ("imm", 0xF2), ("op", 0x200)])
    _write_vmp_stream(blob, 0x4A00, 0x404A00, [("op", 0x100), ("imm", 0xDEAD1337), ("op", 0x200)])

    ctx = _make_synth_vmp_ctx(blob, "nested_d3.exe")

    # Depth 1 cap: only `seed_0` (`0xF0`) + 1 flip (`0xF1` or `0xF2`), CANNOT reach `0xDEAD1337`!
    rep_d1 = emulate.emulate_vm_function(
        "nested_d3.exe", at_rva=0x1000, explore_branches=True, force_predicates=False, max_branch_depth=1, ctx=ctx
    )
    rets_d1 = {p["return_value"] for p in rep_d1["path_runs"]}
    assert "0xF0" in rets_d1 and len(rets_d1) == 2 and "0xDEAD1337" not in rets_d1, rep_d1["path_runs"]

    # Default multi-depth (`max_branch_depth=4`): reaches ALL 4 nested arms via pure Z3 concolic solving!
    rep_full = emulate.emulate_vm_function(
        "nested_d3.exe", at_rva=0x1000, explore_branches=True, force_predicates=False, ctx=ctx
    )
    rets_full = {p["return_value"] for p in rep_full["path_runs"]}
    assert rets_full == {"0xF0", "0xF1", "0xF2", "0xDEAD1337"}, rep_full["path_runs"]
    assert rep_full["fidelity"] == "concolic_complete", rep_full["fidelity"]
    assert len(rep_full["path_runs"]) == 4, "Global branch target deduplication must prevent redundant paths"

    # Verify merged Virtual CFG emits relational `folded_statements` and lifts cleanly through `optimizer` + `codegen`
    ops_recovered = {bc["condition_op"] for bc in rep_full["branch_conditions"]}
    assert len(rep_full["branch_conditions"]) == 3, rep_full["branch_conditions"]
    assert any(op in ops_recovered for op in ("<s", ">=s")), ops_recovered

    vir = optimizer.lift_to_vir(rep_full)
    optimizer.optimize_vir(vir)
    c_out = codegen.emit_pseudo_c(vir)
    for marker in ("0xF0", "0xF1", "0xF2", "0xDEAD1337"):
        assert marker in c_out, f"Missing {marker} in decompiled Pseudo-C:\n{c_out}"


# ---------------------------------------------------------------------------
# 5. Multi-Step Forced-Predicate Chaining Under Crypto Barrier (Depth >= 2)
# ---------------------------------------------------------------------------
def test_emulate_multi_depth_forced_predicate_chain_under_crypto_barrier() -> None:
    """When TEA crypto constants (`0x9E3779B9`) trip the Z3 circuit-breaker, `force_vjcc_steps`
    chains parent + child forced steps `((step1, key1), (step2, key2))` to unlock depth-2 branches."""
    if not emulate.unicorn_available():
        pytest.skip("unicorn not installed")

    blob, eng = _build_base_vmp_image(size=0x7000, entry_vip_rva=0x4200)
    op_tea_eq = _install_vcmp_sel_handler(blob, eng, 0x2800, "==", with_tea_magic=True)

    # Depth 1 (0x4200): `if ((ECX_0 ^ TEA) == 0x11112222) goto 0x4400 else goto 0x4300`
    _write_vmp_stream(blob, 0x4200, 0x404200, [
        ("op", 0x100), ("imm", 0x404400),
        ("op", 0x100), ("imm", 0x404300),
        ("op", 0x100), ("imm", 0x11112222),
        ("op", 0x480),
        ("op", op_tea_eq),
        ("op", 0x400),
    ])
    _write_vmp_stream(blob, 0x4300, 0x404300, [("op", 0x100), ("imm", 0xAA), ("op", 0x200)])

    # Depth 2 inside 0x4400: `if ((EDX_0 ^ TEA) == 0x33334444) goto 0x4600 else goto 0x4500`
    _write_vmp_stream(blob, 0x4400, 0x404400, [
        ("op", 0x100), ("imm", 0x404600),
        ("op", 0x100), ("imm", 0x404500),
        ("op", 0x100), ("imm", 0x33334444),
        ("op", 0x4C0),
        ("op", op_tea_eq),
        ("op", 0x400),
    ])
    _write_vmp_stream(blob, 0x4500, 0x404500, [("op", 0x100), ("imm", 0xBB), ("op", 0x200)])
    _write_vmp_stream(blob, 0x4600, 0x404600, [("op", 0x100), ("imm", 0xCC), ("op", 0x200)])

    ctx = _make_synth_vmp_ctx(blob, "forced_chain_d2.exe")
    rep = emulate.emulate_vm_function(
        "forced_chain_d2.exe", at_rva=0x1000, explore_branches=True, force_predicates=True, max_branch_depth=3, ctx=ctx
    )
    assert "TEA/XTEA" in rep["crypto_signals"]
    assert rep["fidelity"] == "predicate_forced_hybrid"
    rets = {p["return_value"] for p in rep["path_runs"]}
    assert rets == {"0xAA", "0xBB", "0xCC"}, rep["path_runs"]


# ---------------------------------------------------------------------------
# 6. Loop-Safe Tracing (> 16..64 Iterations) + Post-Loop Nested Relational Branches
# ---------------------------------------------------------------------------
def test_emulate_64_iteration_loop_preserves_post_loop_nested_branches_and_exit() -> None:
    """Prove a 64-iteration loop (>16 iterations, throttled interior snapshots) preserves symbolic
    entry registers across loop gaps so post-loop nested depth-2 signed/unsigned branches and exit
    semantics are 100% recovered."""
    if not emulate.unicorn_available():
        pytest.skip("unicorn not installed")

    blob, eng = _build_base_vmp_image(size=0x8000, entry_vip_rva=0x4200)
    op_uge = _install_vcmp_sel_handler(blob, eng, 0x2800, ">=u")
    op_sle = _install_vcmp_sel_handler(blob, eng, 0x2880, "<=s")

    # 0x2600 (`op = 0x500`): 64-iteration accumulator (`64 * 4 = 0x100` -> decrypts exit VIP `0x404500 = 0x404400 + 0x100`)
    c_loop64, _ = eng.asm(
        "add dword ptr [edi + 8], 4; "
        "sub dword ptr [edi + 4], 1; "
        "sbb eax, eax; "
        "and eax, dword ptr [edi + 8]; "
        "add eax, 0x404400; "
        "mov dword ptr [edi], eax;",
        addr=0x402600,
    )
    blob[0x2600 : 0x2600 + len(c_loop64) + len(_DISP_TAIL)] = bytes(c_loop64) + _DISP_TAIL

    # Entry 0x4200 -> 64-iteration loop at 0x4400 (`63 .. 0`) -> exits to 0x4500
    _write_vmp_stream(blob, 0x4200, 0x404200, [
        ("op", 0x100), ("imm", 0),
        ("op", 0x100), ("imm", 63),  # 64 iterations!
        ("op", 0x100), ("imm", 0x404400),
        ("op", 0x400),
    ])
    _write_vmp_stream(blob, 0x4400, 0x404400, [
        ("op", 0x100), ("imm", 0),
        ("op", 0x500),
        ("op", 0x400),
    ])

    # Post-loop 0x4500: discard (`cnt`, `acc`), then nested relational diamond:
    #   if (ECX_0 >=u 0x80) {
    #       if (EDX_0 <=s -5) return 0x7777;
    #       else              return 0x8888;
    #   } else {
    #       return 0x9999;
    #   }
    _write_vmp_stream(blob, 0x4500, 0x404500, [
        ("op", 0x580),
        ("op", 0x580),
        ("op", 0x100), ("imm", 0x404700),  # true (`ECX_0 >=u 0x80`)
        ("op", 0x100), ("imm", 0x404600),  # false (`ECX_0 <u 0x80`)
        ("op", 0x100), ("imm", 0x80),
        ("op", 0x480),
        ("op", op_uge),
        ("op", 0x400),
    ])
    _write_vmp_stream(blob, 0x4600, 0x404600, [("op", 0x100), ("imm", 0x9999), ("op", 0x200)])

    _write_vmp_stream(blob, 0x4700, 0x404700, [
        ("op", 0x100), ("imm", 0x404900),  # true (`EDX_0 <=s -5`)
        ("op", 0x100), ("imm", 0x404800),  # false (`EDX_0 >s -5`)
        ("op", 0x100), ("imm", 0xFFFFFFFB),
        ("op", 0x4C0),
        ("op", op_sle),
        ("op", 0x400),
    ])
    _write_vmp_stream(blob, 0x4800, 0x404800, [("op", 0x100), ("imm", 0x8888), ("op", 0x200)])
    _write_vmp_stream(blob, 0x4900, 0x404900, [("op", 0x100), ("imm", 0x7777), ("op", 0x200)])

    ctx = _make_synth_vmp_ctx(blob, "loop64_post_nested.exe")
    rep = emulate.emulate_vm_function(
        "loop64_post_nested.exe", at_rva=0x1000, explore_branches=True, force_predicates=False, ctx=ctx
    )
    assert all(p["stop_reason"] == "vm_exit" for p in rep["path_runs"]), rep["path_runs"]
    rets = {p["return_value"] for p in rep["path_runs"]}
    assert rets == {"0x7777", "0x8888", "0x9999"}, rep["path_runs"]

    # Verify full pipeline compilation and bit-exact native execution equivalence in Unicorn!
    dec = codegen.decompile_vm_function("loop64_post_nested.exe", at_rva=0x1000, mode="emulate", ctx=ctx)
    c_txt = dec["pseudo_c"]
    assert "0x7777" in c_txt and "0x8888" in c_txt and "0x9999" in c_txt, c_txt
    native_bytes = dec["_machine_bytes"]
    assert len(native_bytes) > 16, dec["native_recompilation"]

    import unicorn as uc
    import unicorn.x86_const as x86

    def _run_recompiled(ecx_val: int, edx_val: int) -> int:
        u = uc.Uc(uc.UC_ARCH_X86, uc.UC_MODE_32)
        u.mem_map(0x10000000, 0x2000)
        u.mem_map(0x00100000, 0x4000)
        u.mem_map(0x0FFF0000, 0x1000)
        u.mem_write(0x10000000, native_bytes)
        u.mem_write(0x00102000, struct.pack("<I", 0x0FFF0000))
        u.reg_write(x86.UC_X86_REG_ECX, ecx_val & 0xFFFFFFFF)
        u.reg_write(x86.UC_X86_REG_EDX, edx_val & 0xFFFFFFFF)
        u.reg_write(x86.UC_X86_REG_ESP, 0x00102000)
        u.emu_start(0x10000000, 0x0FFF0000)
        return u.reg_read(x86.UC_X86_REG_EAX) & 0xFFFFFFFF

    for ecx_in, edx_in, expected_ret in (
        (0x00, 0x00, 0x9999),
        (0x7F, -100, 0x9999),
        (0x80, -5, 0x7777),           # boundary: ECX_0 == 0x80 (>=u), EDX_0 == -5 (<=s)
        (0x80, -6, 0x7777),
        (0xFFFFFFFF, -0x80000000, 0x7777),  # unsigned max ECX_0 >=u 0x80, INT_MIN <=s -5
        (0x80, -4, 0x8888),           # boundary: EDX_0 == -4 (>s -5)
        (0x200, 0x7FFFFFFF, 0x8888),  # INT_MAX >s -5
    ):
        got_ret = _run_recompiled(ecx_in, edx_in)
        assert got_ret == expected_ret, (
            f"Native recompilation mismatch for (ecx={hex(ecx_in & 0xFFFFFFFF)}, edx={hex(edx_in & 0xFFFFFFFF)}): "
            f"got {hex(got_ret)} != {hex(expected_ret)}\nC:\n{c_txt}"
        )


def test_vsp_stack_twos_complement_vadd_shrd_legacy_force_step_and_200_iter_loop() -> None:
    """Verify:
    1. On-VSP (`add dword ptr [edi], eax; pushfd`) two's-complement compare + `shrd` symbolic folding.
    2. Legacy `force_vjcc_at_step` backward compatibility on `_run_unicorn_path`.
    3. 200-iteration loop preserving post-loop relational `VJCC` and `VM_EXIT`.
    """
    # Part A: On-VSP `VADD` subtraction (`[edi] += (-0x200); pushfd`) + `shrd`
    blob, eng = _build_base_vmp_image(size=0x8000, entry_vip_rva=0x4200)
    # Handler 0x2700 (`op = 0x600`): `shrd(ECX_0, EDX_0, 8)` pushed onto VSP, then on-VSP `add [edi], -0x200; pushfd` -> `<u` (`CF==0` on ADD(x, -0x200)!)
    h_vsp_vadd, _ = eng.asm(
        "mov eax, dword ptr [esp + 0xDC]; "
        "mov edx, dword ptr [esp + 0xD8]; "
        "shrd eax, edx, 8; "
        "sub edi, 4; "
        "mov dword ptr [edi], eax; "
        "add dword ptr [edi], -0x200; "
        "pushfd; "
        "pop eax; "
        "add edi, 4; "          # pop scratch `[edi]` sum, leaving `[edi]=false_vip, [edi+4]=true_vip`
        "and eax, 1; "
        "xor eax, 1; "          # ADD(X, -0x200) sets CF=0 iff X <u 0x200!
        "shl eax, 2; "
        "mov eax, dword ptr [edi + eax]; "
        "add edi, 4; "
        "mov dword ptr [edi], eax;",
        addr=0x402700,
    )
    blob[0x2700 : 0x2700 + len(h_vsp_vadd) + len(_DISP_TAIL)] = bytes(h_vsp_vadd) + _DISP_TAIL

    _write_vmp_stream(blob, 0x4200, 0x404200, [
        ("op", 0x100), ("imm", 0x404400),  # true (`shrd(ECX_0, EDX_0, 8) <u 0x200`)
        ("op", 0x100), ("imm", 0x404300),  # false
        ("op", 0x600),
        ("op", 0x400),
    ])
    _write_vmp_stream(blob, 0x4300, 0x404300, [("op", 0x100), ("imm", 0x20), ("op", 0x200)])
    _write_vmp_stream(blob, 0x4400, 0x404400, [("op", 0x100), ("imm", 0x10), ("op", 0x200)])

    ctx_a = _make_synth_vmp_ctx(blob, "vsp_vadd_shrd.exe")
    cfg_a = devirt.trace_bytecode_cfg("vsp_vadd_shrd.exe", at_rva=0x1000, solve_constraints=True, ctx=ctx_a)
    assert cfg_a["is_complete"] is True and cfg_a["block_count"] == 3, cfg_a
    bc_a = cfg_a["branch_conditions"][0]
    assert bc_a["condition_op"] in ("<u", ">=u"), bc_a
    assert ">>" in bc_a["lhs_expr"] and "<<" in bc_a["lhs_expr"], bc_a

    if not emulate.unicorn_available():
        return

    # Part B: Verify legacy single `force_vjcc_at_step` parameter on `_run_unicorn_path`
    from vmplens import namer
    entry_prof = semantics.analyze_vm_entry(ctx_a.image, ctx_a.sample, 0x2000, pushed_key=0x404200)
    auth = namer.SymbolAuthority(arch=core.Arch.X86)
    ssn = emulate._get_ntdll_ssn_map(auth, core.Arch.X86)
    r_base = emulate._run_unicorn_path(
        ctx_a.sample, ctx_a.image, 0x400000, 0x1000, None, "call", core.Arch.X86, entry_prof, auth, ssn, []
    )
    vjmp_rec = next(r for r in r_base.trace_records if int(r["handler_rva"]) == 0x2500)
    r_forced_legacy = emulate._run_unicorn_path(
        ctx_a.sample,
        ctx_a.image,
        0x400000,
        0x1000,
        None,
        "call",
        core.Arch.X86,
        entry_prof,
        auth,
        ssn,
        [],
        force_vjcc_at_step=(int(vjmp_rec["raw_step"]), 0x404400 if r_base.return_value == 0x20 else 0x404300),
    )
    assert {r_base.return_value, r_forced_legacy.return_value} == {0x10, 0x20}

    # Part C: 200-iteration loop (`200 * 2 = 0x190`? `128 * 2 = 0x100`, use 200 iterations accumulating `200 * 4 = 0x320` -> `0x404400 + 0x320 = 0x404720`!)
    blob2, eng2 = _build_base_vmp_image(size=0x8000, entry_vip_rva=0x4200)
    op_sgt = _install_vcmp_sel_handler(blob2, eng2, 0x2800, ">s")
    c_loop200, _ = eng2.asm(
        "add dword ptr [edi + 8], 4; "
        "sub dword ptr [edi + 4], 1; "
        "sbb eax, eax; "
        "and eax, dword ptr [edi + 8]; "
        "add eax, 0x404400; "
        "mov dword ptr [edi], eax;",
        addr=0x402600,
    )
    blob2[0x2600 : 0x2600 + len(c_loop200) + len(_DISP_TAIL)] = bytes(c_loop200) + _DISP_TAIL

    _write_vmp_stream(blob2, 0x4200, 0x404200, [
        ("op", 0x100), ("imm", 0),
        ("op", 0x100), ("imm", 199),  # 200 iterations!
        ("op", 0x100), ("imm", 0x404400),
        ("op", 0x400),
    ])
    _write_vmp_stream(blob2, 0x4400, 0x404400, [
        ("op", 0x100), ("imm", 0),
        ("op", 0x500),
        ("op", 0x400),
    ])
    # Post-loop at `0x4400 + 200*4 = 0x4720`: `if (ECX_0 >s 0x20) return 0xABCD else return 0x1234`
    _write_vmp_stream(blob2, 0x4720, 0x404720, [
        ("op", 0x580),
        ("op", 0x580),
        ("op", 0x100), ("imm", 0x404900),
        ("op", 0x100), ("imm", 0x404800),
        ("op", 0x100), ("imm", 0x20),
        ("op", 0x480),
        ("op", op_sgt),
        ("op", 0x400),
    ])
    _write_vmp_stream(blob2, 0x4800, 0x404800, [("op", 0x100), ("imm", 0x1234), ("op", 0x200)])
    _write_vmp_stream(blob2, 0x4900, 0x404900, [("op", 0x100), ("imm", 0xABCD), ("op", 0x200)])

    ctx2 = _make_synth_vmp_ctx(blob2, "loop200.exe")
    rep2 = emulate.emulate_vm_function("loop200.exe", at_rva=0x1000, explore_branches=True, ctx=ctx2)
    assert {p["return_value"] for p in rep2["path_runs"]} == {"0x1234", "0xABCD"}, rep2["path_runs"]
    assert len(rep2["branch_conditions"]) == 1 and rep2["branch_conditions"][0]["condition_op"] in (">s", "<=s")


def test_post_loop_signed_outer_branch_dominating_nested_inner_branch_and_rolling_key() -> None:
    """Regression test: a post-loop (>16-iter) SIGNED relational branch (`<s`, computing `SF ^ OF`
    via `xor eax, edx` + `[edi + eax]`) at depth 1 dominating an inner depth-2 branch (`>=u`)
    must NOT corrupt `crypt_rf` with the VSP-matched `edx` scratch register. All 3 arms must be
    explored, `VREG[0xE0]` immediate decryption must stay synchronized, and Pseudo-C + native
    recompilation must match bit-for-bit."""
    if not emulate.unicorn_available():
        pytest.skip("unicorn not installed")

    blob, eng = _build_base_vmp_image(size=0x8000, entry_vip_rva=0x4200)
    op_slt = _install_vcmp_sel_handler(blob, eng, 0x2800, "<s")
    op_uge = _install_vcmp_sel_handler(blob, eng, 0x2880, ">=u")

    # 32-iteration loop (`32 * 8 = 0x100` -> decrypts exit VIP `0x404500 = 0x404400 + 0x100`)
    c_loop32, _ = eng.asm(
        "add dword ptr [edi + 8], 8; "
        "sub dword ptr [edi + 4], 1; "
        "sbb eax, eax; "
        "and eax, dword ptr [edi + 8]; "
        "add eax, 0x404400; "
        "mov dword ptr [edi], eax;",
        addr=0x402600,
    )
    blob[0x2600 : 0x2600 + len(c_loop32) + len(_DISP_TAIL)] = bytes(c_loop32) + _DISP_TAIL

    _write_vmp_stream(blob, 0x4200, 0x404200, [
        ("op", 0x100), ("imm", 0),
        ("op", 0x100), ("imm", 31),  # 32 iterations (>16)
        ("op", 0x100), ("imm", 0x404400),
        ("op", 0x400),
    ])
    _write_vmp_stream(blob, 0x4400, 0x404400, [
        ("op", 0x100), ("imm", 0),
        ("op", 0x500),
        ("op", 0x400),
    ])

    # Post-loop 0x4500: outer SIGNED `<s` branch (`ECX_0 <s -10`) dominating inner `EDX_0 >=u 0x100`:
    #   if (ECX_0 <s -10) {
    #       if (EDX_0 >=u 0x100) return 0xCAFE;
    #       else                 return 0xBEEF;
    #   } else {
    #       return 0xDEAD;
    #   }
    _write_vmp_stream(blob, 0x4500, 0x404500, [
        ("op", 0x580),
        ("op", 0x580),
        ("op", 0x100), ("imm", 0x404700),  # true (`ECX_0 <s -10`)
        ("op", 0x100), ("imm", 0x404600),  # false (`ECX_0 >=s -10`)
        ("op", 0x100), ("imm", 0xFFFFFFF6),  # -10
        ("op", 0x480),
        ("op", op_slt),
        ("op", 0x400),
    ])
    _write_vmp_stream(blob, 0x4600, 0x404600, [("op", 0x100), ("imm", 0xDEAD), ("op", 0x200)])

    _write_vmp_stream(blob, 0x4700, 0x404700, [
        ("op", 0x100), ("imm", 0x404900),  # true (`EDX_0 >=u 0x100`)
        ("op", 0x100), ("imm", 0x404800),  # false (`EDX_0 <u 0x100`)
        ("op", 0x100), ("imm", 0x100),
        ("op", 0x4C0),
        ("op", op_uge),
        ("op", 0x400),
    ])
    _write_vmp_stream(blob, 0x4800, 0x404800, [("op", 0x100), ("imm", 0xBEEF), ("op", 0x200)])
    _write_vmp_stream(blob, 0x4900, 0x404900, [("op", 0x100), ("imm", 0xCAFE), ("op", 0x200)])

    ctx = _make_synth_vmp_ctx(blob, "loop32_signed_outer_nested.exe")
    rep = emulate.emulate_vm_function(
        "loop32_signed_outer_nested.exe", at_rva=0x1000, explore_branches=True, force_predicates=False, ctx=ctx
    )
    assert all(p["stop_reason"] == "vm_exit" for p in rep["path_runs"]), rep["path_runs"]
    rets = {p["return_value"] for p in rep["path_runs"]}
    assert rets == {"0xCAFE", "0xBEEF", "0xDEAD"}, rep["path_runs"]
    assert len(rep["branch_conditions"]) == 2, rep["branch_conditions"]

    # Verify `VREG[0xE0]` folded statements in `virtual_blocks` contain exact decrypted `0xCAFE`/`0xBEEF`/`0xDEAD`!
    all_folded = "\n".join(st for b in rep["virtual_blocks"] for st in b.get("folded_statements", []))
    assert "0xCAFE" in all_folded and "0xBEEF" in all_folded and "0xDEAD" in all_folded, all_folded

    dec = codegen.decompile_vm_function("loop32_signed_outer_nested.exe", at_rva=0x1000, mode="emulate", ctx=ctx)
    c_txt = dec["pseudo_c"]
    assert "0xCAFE" in c_txt and "0xBEEF" in c_txt and "0xDEAD" in c_txt, c_txt
    assert "int32_t" in c_txt, c_txt
    native_bytes = dec["_machine_bytes"]
    assert len(native_bytes) > 16, dec["native_recompilation"]

    import unicorn as uc
    import unicorn.x86_const as x86

    def _run_recompiled(ecx_val: int, edx_val: int) -> int:
        u = uc.Uc(uc.UC_ARCH_X86, uc.UC_MODE_32)
        u.mem_map(0x10000000, 0x2000)
        u.mem_map(0x00100000, 0x4000)
        u.mem_map(0x0FFF0000, 0x1000)
        u.mem_write(0x10000000, native_bytes)
        u.mem_write(0x00102000, struct.pack("<I", 0x0FFF0000))
        u.reg_write(x86.UC_X86_REG_ECX, ecx_val & 0xFFFFFFFF)
        u.reg_write(x86.UC_X86_REG_EDX, edx_val & 0xFFFFFFFF)
        u.reg_write(x86.UC_X86_REG_ESP, 0x00102000)
        u.emu_start(0x10000000, 0x0FFF0000)
        return u.reg_read(x86.UC_X86_REG_EAX) & 0xFFFFFFFF

    for ecx_in, edx_in, expected_ret in (
        (0, 0, 0xDEAD),
        (-10, 0x200, 0xDEAD),          # boundary: -10 is NOT <s -10
        (0x7FFFFFFF, 0x200, 0xDEAD),   # INT_MAX >=s -10
        (-11, 0xFF, 0xBEEF),           # boundary: -11 <s -10, 0xFF <u 0x100
        (-11, 0x100, 0xCAFE),          # boundary: -11 <s -10, 0x100 >=u 0x100
        (-0x80000000, 0xFFFFFFFF, 0xCAFE),  # INT_MIN <s -10, UINT_MAX >=u 0x100
    ):
        got_ret = _run_recompiled(ecx_in, edx_in)
        assert got_ret == expected_ret, (
            f"Native recompilation mismatch for (ecx={hex(ecx_in & 0xFFFFFFFF)}, edx={hex(edx_in & 0xFFFFFFFF)}): "
            f"got {hex(got_ret)} != {hex(expected_ret)}\nC:\n{c_txt}"
        )


