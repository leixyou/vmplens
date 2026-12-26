"""Version-aware VMProtect architecture profiles & strategy registry (v1.4).

Isolates generation-specific heuristics and decoding strategies across VMProtect
lineages so optimizing newer releases (e.g., VMP 3.8–3.11+ ``vtTableRel`` and
``E8 <rel32> <junk>`` anti-disassembly import stubs) physically cannot regress
older versions (VMP 1.7–2.x ``vtClassic``, VMP 3.0–3.3, VMP 3.5–3.7 ``vtAdvanced``)
or synthetic test fixtures.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import math
from typing import Any

from . import core


class VmpGeneration(Enum):
    """Distinct VMProtect bytecode & stub architectural generations."""

    VMP_1X_2X_CLASSIC = "vmp_1x_2x_classic"
    VMP_30_33_ADVANCED = "vmp_30_33_advanced"
    VMP_35_37_HARDENED = "vmp_35_37_hardened"
    VMP_38_PLUS_TABLE_REL = "vmp_38_plus_table_rel"
    GENERIC_OR_SYNTHETIC = "generic_vmp"


@dataclass(frozen=True)
class VmpVersionProfile:
    """Immutable strategy configuration for a single VMProtect generation."""

    generation: VmpGeneration
    display_name: str
    dispatch_mode: str                   # vtClassic | vtAdvanced | vtTableRel | auto
    uses_rolling_cryptor: bool
    follow_trampoline_hops: int          # max .text -> .vmp* mutated entry trampoline hops
    allow_non_nop_callsite_trailer: bool # VMP 3.8+ `call rel32; <junk_byte>` (e.g. 0xC3)
    allow_registerless_lea_slot: bool    # VMP 3.8+ x86 `lea reg, [abs_va]`
    support_movabs_delta: bool           # VMP 3.5+ x64 `movabs rax, <aslr_delta>`
    support_lea_vsp_frame: bool          # VMP 3.9+ `lea vsp, [esp - k]; lea r, [vsp - 0xc0]`
    support_table_rel_dispatch: bool     # VMP 3.9+ `lea base; add/movsxd [base + idx*4]`
    support_vnor_masked_vjcc: bool       # VMP 3.5+ `(~mask & a) | (mask & b)` / VNOR VJCC
    filter_internal_vm_hubs: bool        # suppress internal `.vmp* -> .vmp*` noise on VMP 2.x
    support_obfuscated_key_trampoline: bool = True  # VMP 3.8+ `mov [esp/rsp+N], key; lea esp/rsp, [esp/rsp+N]; call`
    support_call_pop_lea_jmp: bool = True           # VMP 3.8+ `call t -> pop r; lea r, [r+disp]; jmp r`
    vmt_min_slots: int = 4

    def to_dict(self) -> dict[str, Any]:
        return {
            "generation": self.generation.value,
            "display_name": self.display_name,
            "dispatch_mode": self.dispatch_mode,
            "uses_rolling_cryptor": self.uses_rolling_cryptor,
            "follow_trampoline_hops": self.follow_trampoline_hops,
            "allow_non_nop_callsite_trailer": self.allow_non_nop_callsite_trailer,
            "allow_registerless_lea_slot": self.allow_registerless_lea_slot,
            "support_movabs_delta": self.support_movabs_delta,
            "support_lea_vsp_frame": self.support_lea_vsp_frame,
            "support_table_rel_dispatch": self.support_table_rel_dispatch,
            "support_vnor_masked_vjcc": self.support_vnor_masked_vjcc,
            "support_obfuscated_key_trampoline": self.support_obfuscated_key_trampoline,
            "support_call_pop_lea_jmp": self.support_call_pop_lea_jmp,
        }


PROFILES: dict[VmpGeneration, VmpVersionProfile] = {
    VmpGeneration.VMP_1X_2X_CLASSIC: VmpVersionProfile(
        generation=VmpGeneration.VMP_1X_2X_CLASSIC,
        display_name="VMProtect 1.7–2.x (vtClassic)",
        dispatch_mode="vtClassic",
        uses_rolling_cryptor=False,
        follow_trampoline_hops=4,
        allow_non_nop_callsite_trailer=False,
        allow_registerless_lea_slot=False,
        support_movabs_delta=False,
        support_lea_vsp_frame=False,
        support_table_rel_dispatch=False,
        support_vnor_masked_vjcc=False,
        filter_internal_vm_hubs=True,
        support_obfuscated_key_trampoline=False,
        support_call_pop_lea_jmp=False,
    ),
    VmpGeneration.VMP_30_33_ADVANCED: VmpVersionProfile(
        generation=VmpGeneration.VMP_30_33_ADVANCED,
        display_name="VMProtect 3.0–3.3 (vtAdvanced)",
        dispatch_mode="vtAdvanced",
        uses_rolling_cryptor=True,
        follow_trampoline_hops=6,
        allow_non_nop_callsite_trailer=False,
        allow_registerless_lea_slot=True,
        support_movabs_delta=True,
        support_lea_vsp_frame=False,
        support_table_rel_dispatch=False,
        support_vnor_masked_vjcc=True,
        filter_internal_vm_hubs=False,
        support_obfuscated_key_trampoline=False,
        support_call_pop_lea_jmp=False,
    ),
    VmpGeneration.VMP_35_37_HARDENED: VmpVersionProfile(
        generation=VmpGeneration.VMP_35_37_HARDENED,
        display_name="VMProtect 3.5–3.8 (vtAdvanced Hardened)",
        dispatch_mode="vtAdvanced",
        uses_rolling_cryptor=True,
        follow_trampoline_hops=8,
        allow_non_nop_callsite_trailer=False,
        allow_registerless_lea_slot=True,
        support_movabs_delta=True,
        support_lea_vsp_frame=False,
        support_table_rel_dispatch=False,
        support_vnor_masked_vjcc=True,
        filter_internal_vm_hubs=False,
        support_obfuscated_key_trampoline=True,
        support_call_pop_lea_jmp=True,
    ),
    VmpGeneration.VMP_38_PLUS_TABLE_REL: VmpVersionProfile(
        generation=VmpGeneration.VMP_38_PLUS_TABLE_REL,
        display_name="VMProtect 3.9–3.11+ (vtTableRel)",
        dispatch_mode="vtTableRel",
        uses_rolling_cryptor=False,
        follow_trampoline_hops=8,
        allow_non_nop_callsite_trailer=True,
        allow_registerless_lea_slot=True,
        support_movabs_delta=True,
        support_lea_vsp_frame=True,
        support_table_rel_dispatch=True,
        support_vnor_masked_vjcc=True,
        filter_internal_vm_hubs=False,
        support_obfuscated_key_trampoline=True,
        support_call_pop_lea_jmp=True,
    ),
    VmpGeneration.GENERIC_OR_SYNTHETIC: VmpVersionProfile(
        generation=VmpGeneration.GENERIC_OR_SYNTHETIC,
        display_name="VMProtect Generic / Synthetic",
        dispatch_mode="auto",
        uses_rolling_cryptor=True,
        follow_trampoline_hops=6,
        allow_non_nop_callsite_trailer=True,
        allow_registerless_lea_slot=True,
        support_movabs_delta=True,
        support_lea_vsp_frame=True,
        support_table_rel_dispatch=True,
        support_vnor_masked_vjcc=True,
        filter_internal_vm_hubs=False,
        support_obfuscated_key_trampoline=True,
        support_call_pop_lea_jmp=True,
    ),
}


def get_profile(gen: VmpGeneration) -> VmpVersionProfile:
    return PROFILES[gen]


def _shannon_entropy(data: bytes) -> float:
    if len(data) < 64:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = float(len(data))
    ent = 0.0
    for c in counts:
        if c:
            p = c / n
            ent -= p * math.log2(p)
    return ent


def _has_38_plus_triple_section_layout(sample: core.SampleIdentity) -> bool:
    """Detect VMP 3.8–3.11+ packed 3-section signature:
    - Large zero-raw VM body (e.g. `.vmp0`, vsize >= 0x80000, rawsize == 0)
    - Tiny metadata section right after it (e.g. `.vmp1`, 0 < vsize <= 0x400, rawsize > 0)
    - Large packed loader section (e.g. `.vmp2`, rawsize >= 0x40000)
    """
    anom = [s for s in sample.sections if s.name_is_anomalous]
    if len(anom) < 3:
        return False
    for i in range(len(anom) - 2):
        s0, s1, s2 = anom[i], anom[i + 1], anom[i + 2]
        if (
            s0.is_zero_raw
            and s0.vsize >= 0x40000
            and not s1.is_zero_raw
            and 0 < s1.vsize <= 0x400
            and not s2.is_zero_raw
            and s2.rawsize >= 0x40000
        ):
            return True
    return False


def classify_vmp_version(
    sample: core.SampleIdentity,
    image: core.ImagePort | None = None,
    mechanisms: dict[str, Any] | None = None,
) -> tuple[VmpVersionProfile, dict[str, Any]]:
    """Classify a sample into one of the 5 version-isolated ``VmpVersionProfile``s.

    Returns ``(profile, evidence_dict)``.
    """
    evidence: dict[str, Any] = {}
    m2 = (mechanisms or {}).get("M2_vm_architecture") or {}
    m3 = (mechanisms or {}).get("M3_bytecode_direction") or {}
    m9 = (mechanisms or {}).get("M9_syscall_and_heavens_gate") or {}

    dom = str(m2.get("dominant_type") or "")
    vt_cls = int(m2.get("vtClassic_count") or 0)
    vt_adv = int(m2.get("vtAdvanced_count") or 0)
    vt_trel = int(m2.get("vtTableRel_count") or 0)
    bwd_cnt = int(m3.get("backward_pre_decrement_count") or 0)
    fwd_cnt = int(m3.get("forward_post_increment_count") or 0)
    sc_cnt = int(m9.get("syscall_count") or 0)
    g33_cnt = int(m9.get("heavens_gate_0x33_count") or 0)

    triple_38 = _has_38_plus_triple_section_layout(sample)
    if triple_38:
        evidence["triple_vmp_section_layout"] = True

    # Check loader entropy when image is present
    if image is not None:
        anom_raw = [s for s in sample.sections if s.name_is_anomalous and not s.is_zero_raw and s.rawsize >= 0x10000]
        if anom_raw:
            chunk = image.read(anom_raw[-1].va, min(0x8000, anom_raw[-1].rawsize)) or b""
            ent = _shannon_entropy(chunk)
            if ent > 0:
                evidence["loader_entropy"] = round(ent, 2)

    # 1. Observed `vtTableRel` dispatch ALWAYS wins (VMP 3.9–3.11+)
    if vt_trel > 0 or dom == "vtTableRel":
        evidence["matched_rule"] = "vtTableRel_dispatch"
        evidence["vtTableRel_count"] = vt_trel
        return get_profile(VmpGeneration.VMP_38_PLUS_TABLE_REL), evidence

    # 2. Classic VMP 1.7–2.x (`vtClassic` without `vtAdvanced`)
    if (vt_cls > 0 and vt_adv == 0) or dom == "vtClassic":
        evidence["matched_rule"] = "vtClassic_dispatch"
        evidence["vtClassic_count"] = vt_cls
        return get_profile(VmpGeneration.VMP_1X_2X_CLASSIC), evidence

    # 3. Synthetic / tiny test fixtures (< 128 KiB and <= 2 anomalous sections): keep generic profile
    if sample.size < 0x20000 and len(sample.vmp_sections) <= 2 and not triple_38:
        evidence["matched_rule"] = "compact_or_synthetic_image"
        return get_profile(VmpGeneration.GENERIC_OR_SYNTHETIC), evidence

    # 4. Observed `vtAdvanced` takes priority over section-layout guesswork
    #    (empirically critical for VMP 3.8.7 Ultimate which uses 3-section layout + `vtAdvanced`!)
    if vt_adv > 0 or dom == "vtAdvanced":
        hardened_signals: list[str] = []
        if sc_cnt > 0 or g33_cnt > 0:
            hardened_signals.append(f"M9(sc={sc_cnt},g33={g33_cnt})")
        if bwd_cnt > fwd_cnt and sample.arch is core.Arch.X64:
            hardened_signals.append(f"M3_x64_backward({bwd_cnt}>{fwd_cnt})")
        if triple_38:
            hardened_signals.append("triple_vmp_38_layout")
        evidence["vtAdvanced_count"] = vt_adv
        if hardened_signals:
            evidence["matched_rule"] = "vtAdvanced_hardened_35_38"
            evidence["hardened_signals"] = hardened_signals
            return get_profile(VmpGeneration.VMP_35_37_HARDENED), evidence
        evidence["matched_rule"] = "vtAdvanced_30_33"
        evidence["m3_forward"] = fwd_cnt
        return get_profile(VmpGeneration.VMP_30_33_ADVANCED), evidence

    # 5. Pre-mechanism fallback (e.g. `detect`-only stage before M2 scan)
    if triple_38:
        evidence["matched_rule"] = "triple_38plus_layout_hint"
        return get_profile(VmpGeneration.VMP_38_PLUS_TABLE_REL), evidence

    # 6. Unpacked `.vmp*` classic fallback
    vmp_named = [s for s in sample.sections if s.name.lower().startswith(".vmp")]
    text_sec = next((s for s in sample.sections if s.name == ".text"), None)
    if vmp_named and text_sec is not None and not text_sec.is_zero_raw and all(not s.is_zero_raw for s in vmp_named):
        evidence["matched_rule"] = "unpacked_vmp_sections_classic_hint"
        return get_profile(VmpGeneration.VMP_1X_2X_CLASSIC), evidence

    evidence["matched_rule"] = "generic_fallback"
    return get_profile(VmpGeneration.GENERIC_OR_SYNTHETIC), evidence
