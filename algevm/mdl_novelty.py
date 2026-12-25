"""
algevm.mdl_novelty — Upgrades #6 / #27 (+ New #29 Anti-Goodhart Structural MDL):
MDL-in-Auditor-Grammar Novelty Gate & Compositional Mechanism Compressor.

Core Principle (Spec Invariant #1):
  Nothing is `MOAT_UNIQUE` on an inward signal (`k_irred`) alone.
  Novelty = Minimum Description Length (MDL) of the shortest faithful explanation
  of a finding expressed as a composition over the generative grammar of named
  auditor mechanisms — validated against the empirical Calibration Ledger (#26).

Anti-Goodhart Two-Channel Design (#29):
  Channel A (Grammar-Compression MDL):
    1. Matches BOTH explicit mechanism descriptions AND structural AST/trace signals
       (so `try/catch + OOG + empty revert data` ALWAYS compresses to `gas-grief o hook-skip`
       = 2 grammar tokens = ~6.6 bits, regardless of how complex the prose or k_irred is!).
    2. Computes residual unexplained quantitative/geometric terms (exact modular residue
       classes, nonlinear Groebner ideals, non-trivial holonomy curvature, spectral modes,
       multi-contract algebraic non-commutativity) that CANNOT be compressed into the
       named auditor grammar -> each irreducible mathematical constraint adds genuine bits!
  Channel B (Patch-Locality MDL Cap):
    If a single local 1-line defensive guard (`patch_locality_guards == 1`, e.g.,
    `require(gasleft()*4 >= gasBefore)` or `require(msg.sender == ...)`) completely
    eliminates the finding with zero collateral invariant breaks, the finding is
    structurally shallow-concept and CANNOT pass `MOAT_UNIQUE`!
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from algevm.calibration_ledger import CalibrationLedger


@dataclass(frozen=True)
class GrammarPrimitive:
    token: str
    bits: float  # -log2(P(auditor checks this)) — common primitives cost fewer bits!
    patterns: Tuple[str, ...]
    structural_tags: Tuple[str, ...]
    description: str


# Generative grammar of named auditor mechanisms (each primitive costs 2.8 - 4.2 bits).
# A short composition of 1-2 primitives (<= 8.0 bits) is CROWD-COMPRESSIBLE!
AUDITOR_MECHANISM_GRAMMAR: Tuple[GrammarPrimitive, ...] = (
    GrammarPrimitive(
        token="gas-grief",
        bits=3.2,
        patterns=(r"63/64", r"eip-?150", r"out[- ]of[- ]gas", r"\boog\b", r"gas[- ]?(starv|grief|limit|bounded)", r"gasleft"),
        structural_tags=("try_catch_oog", "eip150_63_64", "empty_revert_data", "gas_starvation"),
        description="EIP-150 63/64 or caller-chosen gas-limit OOG griefing",
    ),
    GrammarPrimitive(
        token="hook-skip",
        bits=3.1,
        patterns=(r"try\s*/?\s*catch", r"swallow(s|ed|ing)?\s+(revert|fail|error)", r"fee[- ]?(skip|bypass)", r"hook[- ]?(fail|skip|bypass)"),
        structural_tags=("unguarded_try_catch", "hook_bypass", "fee_skip"),
        description="Unguarded try/catch or skipped settlement hook",
    ),
    GrammarPrimitive(
        token="reentrancy",
        bits=2.8,
        patterns=(r"reentran", r"read[- ]only\s+reentran", r"cei\s+violat", r"cross[- ]function\s+reentran", r"callback\s+before\s+state"),
        structural_tags=("cei_dirty_window", "reentrancy", "read_only_reentrancy"),
        description="Classic, cross-function, or read-only reentrancy",
    ),
    GrammarPrimitive(
        token="access-gap",
        bits=2.6,
        patterns=(r"missing\s+(only|auth|role|owner|check|whitelist|filter)", r"unprotected\s+(init|admin|func)", r"unread\s+(storage|map|flag|guard)", r"tx\.origin"),
        structural_tags=("missing_access_control", "unread_storage_guard", "missing_whitelist_filter"),
        description="Missing access-control, whitelist filter, or unread guard",
    ),
    GrammarPrimitive(
        token="oracle-stale",
        bits=3.0,
        patterns=(r"stale\s+(price|oracle|feed)", r"spot\s+price", r"twap\s+manip", r"unchecked\s+roundId", r"oracle\s+lag"),
        structural_tags=("oracle_staleness_or_spot_price", "spot_oracle", "stale_price"),
        description="Stale or spot-manipulable price oracle",
    ),
    GrammarPrimitive(
        token="first-depositor",
        bits=2.9,
        patterns=(r"first[- ]depositor", r"share\s+inflat", r"erc-?4626\s+inflat", r"1[- ]wei\s+inflat", r"donation\s+inflat"),
        structural_tags=("first_depositor_inflation", "erc4626_inflation"),
        description="ERC-4626 first-depositor / direct-donation share inflation",
    ),
    GrammarPrimitive(
        token="arith-typo",
        bits=2.7,
        patterns=(r"single[- ]line\s+(typo|bug)", r"wrong\s+(operator|sign|decimal)", r"decimal\s+mismatch", r"missing\s+scaling", r"overflow|underflow"),
        structural_tags=("single_line_arith_typo", "decimal_mismatch", "unchecked_underflow"),
        description="Local arithmetic typo, decimal scaling error, or unchecked underflow",
    ),
    GrammarPrimitive(
        token="rounding-1step",
        bits=3.3,
        patterns=(r"round(s|ing)?\s+(down|up|wrong|to\s+zero)", r"truncat(e|ed|ion)\s+to\s+zero", r"floor\s+instead\s+of\s+ceil", r"1[- ]wei\s+round"),
        structural_tags=("rounding_single_step", "zero_shares_mint", "dust_rounding"),
        description="Single-step floor/ceil rounding direction error",
    ),
    GrammarPrimitive(
        token="stale-global",
        bits=3.0,
        patterns=(r"un[- ]?cleared\s+(global|transient|state)", r"stale\s+(cache|snapshot|accumulator)", r"dirty\s+transient"),
        structural_tags=("uncleared_global_state", "stale_transient_storage"),
        description="Uncleared global or transient state across calls",
    ),
    GrammarPrimitive(
        token="dos-grief",
        bits=3.1,
        patterns=(r"unbounded\s+loop", r"dust\s+grief", r"queue\s+spam", r"unclamped\s+input\s+dos", r"block\s+gas\s+limit"),
        structural_tags=("unclamped_dos_input", "unbounded_loop_dos", "dust_griefing"),
        description="Unbounded loop, dust griefing, or unclamped DoS input",
    ),
    GrammarPrimitive(
        token="slippage-sandwich",
        bits=2.9,
        patterns=(r"missing\s+slippage", r"amountOutMin\s*==\s*0", r"front[- ]?run", r"sandwich\s+attack", r"mev\s+extract"),
        structural_tags=("missing_slippage", "naive_frontrun", "sandwich"),
        description="Missing slippage guard or naive front-run/sandwich",
    ),
    GrammarPrimitive(
        token="erc20-quirk",
        bits=3.0,
        patterns=(r"fee[- ]on[- ]transfer", r"rebasing\s+token", r"return\s+bool\s+unchecked", r"usdt\s+approve"),
        structural_tags=("fee_on_transfer", "rebasing_token", "unchecked_transfer_return"),
        description="Non-standard ERC-20 quirk (FoT, rebasing, missing bool)",
    ),
)


# Irreducible quantitative / geometric mathematical structures that have NO short primitive
# in the human auditor grammar — each genuinely verified mathematical component contributes
# real residual MDL bits!
IRREDUCIBLE_MATH_COMPONENTS: Dict[str, Tuple[float, str]] = {
    "nonzero_holonomy_curvature": (6.5, "Nonzero connection 1-form curvature / closed-loop value holonomy"),
    "composite_cross_protocol_holonomy": (7.5, "Cross-protocol scope-seam composite manifold holonomy"),
    "spectral_unstable_eigenmode": (7.0, "Spectral instability |lambda|>1 with N-step compounding orbit"),
    "groebner_nonlinear_ideal_escape": (7.5, "Nonlinear polynomial ideal non-membership (Groebner certificate)"),
    "padic_modular_residue_lift": (6.0, "Exact 2-adic / modular residue class x == r (mod 2^k) defect"),
    "noncommutative_piecewise_algebra": (5.5, "Algebraic non-commutativity of individually safe piecewise operators"),
    "no_recovery_negative_space": (6.0, "Proved negative-space trap with zero recovery morphism"),
    "analytic_kkt_interior_extremum": (5.5, "Interior KKT rational-function extremum invisible at boundary probes"),
    "keccak_slot_alias_collision": (7.0, "Injective Keccak / ERC-7201 / diamond storage slot aliasing"),
    "cross_seam_egraph_emergent": (6.0, "Emergent contradiction from multi-seam e-graph congruence closure"),
    "unbounded_n_step_semigroup_blowup": (6.5, "Multi-step (n>=10) semigroup/lattice amplification where k=1..2 is 0-profit"),
    "patch_survival_self_play_bypass": (6.5, "Z3/EVM self-play proved naive local patch bypassed or regresses secondary invariant"),
}


# Positive solver statuses/verdicts that validly substantiate an irreducible math claim.
# Purely negative/absence verdicts (checked via `algevm.coverage.negative_verdicts`) can NEVER
# back a positive mathematical-moat claim.
POSITIVE_MATH_EVIDENCE_STATUSES: Set[str] = {
    "AMPLIFIED_MATERIAL",
    "ANOMALY_FOUND",
    "ANOMALY_VERIFIED",
    "ARMED_NATURAL_REACHABLE",
    "ARMED_NOW",
    "ARMED_NOW_LIVE",
    "BASE_CASE_VIOLATED_LIVE",
    "CHAIN_SYNTHESIZED",
    "COMPOSITIONAL_LEAK_MAXIMIZED",
    "COUNTEREXAMPLE_VERIFIED",
    "CTI_FOUND",
    "DIVERGENCES_HARVESTED",
    "DIVERGENCE_FOUND",
    "ESCALATED_PROFITABLE",
    "IRREVERSIBLE_TRAP_PROVED",
    "LIVE_ARMED",
    "LIVE_ARMED_UNPRIVILEGED",
    "PERIODICALLY_ARMED_CADENCE",
    "POSITIVE_CYCLE_FOUND",
    "PROVEN_MINIMAL_CORE",
    "REACHABLE_EXPLOIT_CONFIRMED",
    "REAL_ECONOMIC_BREACH",
    "SELF_PLAY_CONVERGED",
    "SELF_PLAY_PATCH_BROKEN",
    "SELF_VERIFIED_PAYABLE",
    "UNBOUNDED_LEAK_FOUND",
    "UNIVERSAL_DEADLOCK_CERTIFIED",
    "WAVE2_ESCALATED",
    "WITNESS_VERIFIED",
}


# Maps each irreducible math component to the receipt kinds that can genuinely substantiate it.
MATH_PROOF_RECEIPT_RULES: Dict[str, Tuple[str, ...]] = {
    "nonzero_holonomy_curvature": (
        "compositional_leak", "desync_chain", "composition", "diff_calculus", "wave2_composition", "shock_probe",
    ),
    "composite_cross_protocol_holonomy": (
        "compositional_leak", "desync_chain", "composition", "wave2_composition", "shock_probe",
    ),
    "spectral_unstable_eigenmode": ("tropical_accel", "nstep", "chc_spacer", "wave2_composition"),
    "groebner_nonlinear_ideal_escape": ("stoichiometry", "egraph", "cegar", "compositional_leak"),
    "padic_modular_residue_lift": ("cegar", "spec_diff_oracle", "diff_calculus", "composition"),
    "noncommutative_piecewise_algebra": (
        "diff_calculus", "compositional_leak", "composition", "desync_chain", "wave2_composition",
    ),
    "no_recovery_negative_space": ("induction", "chc_spacer", "farkas_cliff"),
    "analytic_kkt_interior_extremum": ("farkas_cliff", "compositional_leak", "parametric_arming"),
    "keccak_slot_alias_collision": ("desync", "desync_chain", "induction", "cegar"),
    "cross_seam_egraph_emergent": ("egraph", "wave2_composition", "compositional_leak"),
    "unbounded_n_step_semigroup_blowup": ("nstep", "chc_spacer", "tropical_accel", "wave2_composition"),
    "patch_survival_self_play_bypass": ("patch_self_play", "wave2_composition"),
}


def _receipt_has_positive_math_evidence(component: str, rec: Dict[str, Any]) -> bool:
    """Return True iff a verified receipt carries real positive solver evidence for `component`."""
    from algevm.coverage import negative_verdicts

    kind = str(rec.get("kind", ""))
    allowed = MATH_PROOF_RECEIPT_RULES.get(component, ())
    if kind not in allowed:
        return False

    payload = rec.get("payload")
    if not isinstance(payload, dict):
        return False

    # Special strict checks for patch-bypass self-play: must actually prove a naive patch failed/regressed
    # or that >= 2 guards are minimally required!
    if component == "patch_survival_self_play_bypass":
        if kind == "patch_self_play":
            st = str(payload.get("status", "")).upper()
            if st not in ("SELF_PLAY_CONVERGED", "SELF_PLAY_PATCH_BROKEN"):
                return False
            return bool(
                payload.get("naive_patch_broken", False)
                or payload.get("minimal_patch_opens_collateral", False)
                or int(payload.get("min_clean_guard_count", 1)) >= 2
                or bool(payload.get("surviving_bypasses_on_minimal"))
            )
        if kind == "wave2_composition":
            return str(payload.get("status", "")).upper() == "WAVE2_ESCALATED" and bool(
                payload.get("patch_bypass_proved", False) or payload.get("naive_patch_broken", False)
            )
        return False

    # Reject purely negative/absence receipts
    if negative_verdicts(payload):
        return False

    status = str(payload.get("status", "")).upper()
    verdict = str(payload.get("verdict", "")).upper()
    if status in POSITIVE_MATH_EVIDENCE_STATUSES or verdict in POSITIVE_MATH_EVIDENCE_STATUSES:
        return True

    # Component-specific structural positive indicators
    if kind == "stoichiometry" and int(payload.get("broken_symmetries_count", 0)) > 0:
        return True
    if kind == "egraph" and str(payload.get("proven_sign", "")).upper() in ("POSITIVE", "NEGATIVE"):
        return True
    if kind == "desync" and (
        int(payload.get("alerts_count", 0)) > 0 or bool(payload.get("alerts")) or bool(payload.get("slot_alias_found"))
    ):
        return True
    return False


def derive_irreducible_math_from_receipts(
    claimed_components: Sequence[str],
    receipt_ids: Sequence[str],
    receipts_by_id: Dict[str, Dict[str, Any]],
) -> Tuple[List[str], List[str], Dict[str, str], List[str]]:
    """
    Verify every claimed `IRREDUCIBLE_MATH_COMPONENTS` key against SHA-256-verified solver receipts.

    Returns:
      (verified_components, unbacked_components, component_to_receipt_id, missing_receipt_ids)

    Any component without a real positive matching receipt in `receipts_by_id` is stripped into
    `unbacked_components` and earns ZERO residual math bits.
    """
    missing_ids = sorted({rid for rid in receipt_ids if rid not in receipts_by_id})
    present_recs = [receipts_by_id[rid] for rid in receipt_ids if rid in receipts_by_id]

    verified: List[str] = []
    unbacked: List[str] = []
    comp_map: Dict[str, str] = {}
    seen: Set[str] = set()

    for raw_key in claimed_components:
        mkey = str(raw_key).strip()
        if not mkey or mkey in seen:
            continue
        seen.add(mkey)
        if mkey not in IRREDUCIBLE_MATH_COMPONENTS:
            unbacked.append(mkey)
            continue
        matched_rid: Optional[str] = None
        for rec in present_recs:
            if _receipt_has_positive_math_evidence(mkey, rec):
                matched_rid = str(rec.get("receipt_id", ""))
                break
        if matched_rid:
            verified.append(mkey)
            comp_map[mkey] = matched_rid
        else:
            unbacked.append(mkey)

    return verified, unbacked, comp_map, missing_ids


@dataclass(frozen=True)
class TopologyEvidence:
    """
    Orthogonal discovery-surface evidence (V14.2 Dual-Axis Moat):
    captures off-repo / live-deployment / cross-protocol topology work that a source-only
    LLM audit misses, kept strictly separate from `math_moat_bits` so readable cross-contract
    chains never impersonate deep mathematical breakthroughs.
    """
    external_unscoped_contracts: int = 0
    live_clones_enumerated: int = 0
    live_storage_or_cadence_required: bool = False
    cross_protocol_hops: int = 0
    evidence_receipt_ids: Tuple[str, ...] = ()


def score_topology_moat(topology: Optional[TopologyEvidence]) -> Tuple[float, str]:
    """Deterministically score orthogonal Topology/Live-State Moat in [0.0, 12.0] bits."""
    if topology is None:
        return 0.0, "REPO_ONLY_VISIBLE"
    bits = 0.0
    if topology.external_unscoped_contracts > 0:
        bits += min(3.5, 1.75 * float(topology.external_unscoped_contracts))
    if topology.live_clones_enumerated > 1:
        bits += min(4.0, 2.0 * (math.log2(float(topology.live_clones_enumerated)) / 2.0))
    if topology.live_storage_or_cadence_required:
        bits += 2.5
    if topology.cross_protocol_hops > 0:
        bits += min(3.0, 1.5 * float(topology.cross_protocol_hops))
    bits = round(min(12.0, bits), 2)
    if bits >= 6.0:
        tier = "HIGH_TOPOLOGY_MOAT"
    elif bits >= 2.5:
        tier = "MODERATE_TOPOLOGY_MOAT"
    else:
        tier = "REPO_ONLY_VISIBLE"
    return bits, tier


@dataclass
class MDLNoveltyVerdict:
    finding_id: str
    tier: str  # "MOAT_UNIQUE" | "MODERATE_NOVELTY" | "CROWD_COMPRESSIBLE_HIGH_DUP_RISK"
    compressed_sentence: str
    matched_grammar_tokens: List[str]
    grammar_compression_bits: float
    residual_math_bits: float
    total_mdl_bits: float
    patch_locality_guards: int
    patch_opens_collateral_break: bool
    calibrated_p_paid: float
    calibrated_p_unique: float
    calibration_bucket: str
    mdl_floor_bits: float
    is_moat_unique: bool
    rejection_reasons: List[str] = field(default_factory=list)
    diagnostics: str = ""
    # V14.2 Receipt-Backed Dual-Axis Moat fields (orthogonal MathMoat vs TopologyMoat)
    receipt_backed: bool = False
    verified_math_receipts: Dict[str, str] = field(default_factory=dict)
    unbacked_math_claims: List[str] = field(default_factory=list)
    math_moat_bits: float = 0.0
    math_moat_tier: str = "READABLE_COMPOSITION"  # "TRUE_MATH_MOAT" | "MODERATE_MATH_MOAT" | "READABLE_COMPOSITION"
    topology_moat_bits: float = 0.0
    topology_moat_tier: str = "REPO_ONLY_VISIBLE"  # "HIGH_TOPOLOGY_MOAT" | "MODERATE_TOPOLOGY_MOAT" | "REPO_ONLY_VISIBLE"
    moat_profile: str = "CROWD_COMPRESSIBLE_HIGH_DUP_RISK"  # "DUAL_MOAT" | "TRUE_MATH_MOAT" | "TOPOLOGY_MOAT_ONLY" | "CROWD_COMPRESSIBLE_HIGH_DUP_RISK"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "mdl_schema": "algevm.mdl_novelty.v14_2",
            "finding_id": self.finding_id,
            "tier": self.tier,
            "compressed_sentence": self.compressed_sentence,
            "matched_grammar_tokens": list(self.matched_grammar_tokens),
            "grammar_compression_bits": self.grammar_compression_bits,
            "residual_math_bits": self.residual_math_bits,
            "total_mdl_bits": self.total_mdl_bits,
            "patch_locality_guards": self.patch_locality_guards,
            "patch_opens_collateral_break": self.patch_opens_collateral_break,
            "calibrated_p_paid": self.calibrated_p_paid,
            "calibrated_p_unique": self.calibrated_p_unique,
            "calibration_bucket": self.calibration_bucket,
            "mdl_floor_bits": self.mdl_floor_bits,
            "is_moat_unique": self.is_moat_unique,
            "rejection_reasons": list(self.rejection_reasons),
            "diagnostics": self.diagnostics,
            "receipt_backed": self.receipt_backed,
            "verified_math_receipts": dict(self.verified_math_receipts),
            "unbacked_math_claims": list(self.unbacked_math_claims),
            "math_moat_bits": self.math_moat_bits,
            "math_moat_tier": self.math_moat_tier,
            "topology_moat_bits": self.topology_moat_bits,
            "topology_moat_tier": self.topology_moat_tier,
            "moat_profile": self.moat_profile,
        }


class MDLNoveltyGate:
    """
    Replaces inward `k_irred` / static `AttractorDistance` scoring as the engine's
    native North-Star objective (Upgrades #6, #27, #26, #29).

    A finding passes `MOAT_UNIQUE` ONLY IF:
      1. Its explanation CANNOT be faithfully compressed into <= 2 named auditor grammar
         primitives (i.e. `residual_math_bits > 0` AND `total_mdl_bits >= calibrated_floor`),
      2. It is NOT trivially eliminated by a 1-line local guard (`patch_locality_guards >= 2`
         OR the minimal patch opens a collateral invariant break!),
      3. Its empirically calibrated uniqueness probability from `CalibrationLedger` clears
         the threshold (`calibrated_p_unique >= min_p_unique`).
    """

    def __init__(
        self,
        ledger: Optional[CalibrationLedger] = None,
        base_mdl_threshold_bits: float = 10.5,
        min_calibrated_p_unique: float = 0.35,
    ):
        self.ledger = ledger or CalibrationLedger()
        self.base_mdl_threshold_bits = float(base_mdl_threshold_bits)
        self.min_calibrated_p_unique = float(min_calibrated_p_unique)

    def compress_to_auditor_grammar(
        self,
        description: str,
        structural_tags: Sequence[str] = (),
        irreducible_math_proofs: Sequence[str] = (),
    ) -> Tuple[List[str], float, float, str]:
        """
        Attempts to compress a finding into the shortest faithful composition over
        `AUDITOR_MECHANISM_GRAMMAR`.
        Returns: (matched_tokens, grammar_bits, residual_math_bits, compressed_sentence).
        """
        text = description.lower()
        tag_set = {t.lower().strip() for t in structural_tags}

        matched_tokens: List[str] = []
        grammar_bits = 0.0
        for prim in AUDITOR_MECHANISM_GRAMMAR:
            hit = False
            if any(st in tag_set for st in prim.structural_tags):
                hit = True
            else:
                for pat in prim.patterns:
                    if re.search(pat, text):
                        hit = True
                        break
            if hit:
                matched_tokens.append(prim.token)
                grammar_bits += prim.bits

        # If matched_tokens already faithfully explain the finding's root cause AND no
        # irreducible math proof components were independently certified, residual = 0!
        # Even if math components are claimed, if ALL structural tags are purely covered
        # by <= 2 grammar tokens AND patch_locality == 1, residual is discounted later.
        residual_bits = 0.0
        verified_math: List[str] = []
        for mkey in irreducible_math_proofs:
            if mkey in IRREDUCIBLE_MATH_COMPONENTS:
                bits, _ = IRREDUCIBLE_MATH_COMPONENTS[mkey]
                residual_bits += bits
                verified_math.append(mkey)

        # Composition overhead: joining k primitives costs ~0.5*(k-1) bits
        if len(matched_tokens) > 1:
            grammar_bits += 0.5 * (len(matched_tokens) - 1)

        if matched_tokens and not verified_math:
            sentence = " o ".join(matched_tokens)
        elif matched_tokens and verified_math:
            sentence = " o ".join(matched_tokens) + " + IRRED[" + ", ".join(verified_math) + "]"
        elif verified_math:
            sentence = "IRRED[" + ", ".join(verified_math) + "]"
        else:
            sentence = "UNCOMPRESSED_NOVEL"
            residual_bits = 5.0  # minimal unexplained baseline (still below 10.5 floor unless backed by math proofs)

        return matched_tokens, round(grammar_bits, 2), round(residual_bits, 2), sentence

    def evaluate(
        self,
        finding_id: str,
        description: str,
        *,
        structural_tags: Sequence[str] = (),
        irreducible_math_proofs: Sequence[str] = (),
        k_irred: int = 1,
        patch_locality_guards: int = 1,
        patch_opens_collateral_break: bool = False,
        live_armed_instances: int = 0,
        setup_unprivileged: bool = False,
        require_faithful_residual: bool = True,
        topology: Optional[TopologyEvidence] = None,
        receipt_backed: bool = False,
        verified_math_receipts: Optional[Dict[str, str]] = None,
        unbacked_math_claims: Sequence[str] = (),
    ) -> MDLNoveltyVerdict:
        """
        Evaluates whether a finding is genuinely incompressible (`MOAT_UNIQUE`) or
        compresses to a short crowd-named auditor mechanism (`CROWD_COMPRESSIBLE_HIGH_DUP_RISK`).
        Separates orthogonal `MathMoat` (`math_moat_bits` / `math_moat_tier`) from
        `TopologyMoat` (`topology_moat_bits` / `topology_moat_tier`).
        """
        tokens, g_bits, r_bits, sentence = self.compress_to_auditor_grammar(
            description=description,
            structural_tags=structural_tags,
            irreducible_math_proofs=irreducible_math_proofs,
        )

        # Anti-Goodhart rule (#29): If a finding matches >=1 named crowd grammar token AND
        # is killed completely by a single 1-line local guard with NO collateral break,
        # its effective faithful MDL IS just the short grammar sentence (discount any
        # post-hoc mathematical dressing like modeling EIP-150 gas as a recurrence!).
        shallow_by_patch = (
            len(tokens) >= 1
            and len(tokens) <= 2
            and patch_locality_guards <= 1
            and not patch_opens_collateral_break
        )
        effective_residual = 0.0 if shallow_by_patch else r_bits
        total_mdl = round(g_bits + effective_residual, 2)

        # Effective grammar token count for calibration bucketing:
        # When genuine irreducible math dominates (effective_residual >= 6.0), it cannot be
        # compressed into <=2 auditor tokens -> maps to long-MDL bucket!
        eff_token_len = len(tokens) if effective_residual < 5.5 else max(3, len(tokens) + len(irreducible_math_proofs))
        if not tokens and effective_residual >= 5.5:
            eff_token_len = 4

        cal_p_paid, cal_p_unique, bstat = self.ledger.calibrate_candidate(
            mdl_bits=total_mdl,
            grammar_tokens=eff_token_len,
            k_irred=k_irred,
            live_armed_instances=live_armed_instances,
            setup_unprivileged=setup_unprivileged,
            patch_locality_guards=patch_locality_guards,
        )

        mdl_floor = max(self.base_mdl_threshold_bits, bstat.recommended_mdl_floor_bits)
        reasons: List[str] = []

        if shallow_by_patch:
            reasons.append(
                f"SHALLOW_CONCEPT_BY_PATCH: compresses to `{ ' o '.join(tokens) }` ({g_bits} bits) and is killed by {patch_locality_guards} local guard(s) with 0 collateral breaks."
            )
        if total_mdl < mdl_floor:
            reasons.append(f"MDL_BELOW_CALIBRATED_FLOOR: total_mdl={total_mdl:.2f} < floor={mdl_floor:.2f} bits.")
        if require_faithful_residual and effective_residual < 5.5:
            reasons.append(f"NO_IRREDUCIBLE_MATH_RESIDUAL: residual={effective_residual:.2f} < 5.5 bits.")
        if cal_p_unique < self.min_calibrated_p_unique:
            reasons.append(
                f"CALIBRATION_LEDGER_DEMOTION: bucket={bstat.bucket} has calibrated_p_unique={cal_p_unique:.3f} < {self.min_calibrated_p_unique:.3f} (past dups={bstat.dup_count})."
            )

        is_moat = len(reasons) == 0
        if is_moat:
            tier = "MOAT_UNIQUE"
        elif effective_residual < 5.5:
            # Matching more named primitives adds grammar bits but no novelty, so without a
            # certified irreducible component the finding cannot rank above compressible.
            tier = "CROWD_COMPRESSIBLE_HIGH_DUP_RISK"
        elif total_mdl >= 7.5 and not shallow_by_patch:
            tier = "MODERATE_NOVELTY"
        else:
            tier = "CROWD_COMPRESSIBLE_HIGH_DUP_RISK"

        # Orthogonal Dual-Axis classification (MathMoat vs TopologyMoat)
        topo_bits, topo_tier = score_topology_moat(topology)
        math_bits = round(effective_residual, 2)
        if is_moat and math_bits >= 5.5:
            math_tier = "TRUE_MATH_MOAT"
        elif math_bits >= 5.5 and not shallow_by_patch:
            math_tier = "MODERATE_MATH_MOAT"
        else:
            math_tier = "READABLE_COMPOSITION"

        if math_tier == "TRUE_MATH_MOAT" and topo_tier == "HIGH_TOPOLOGY_MOAT":
            moat_profile = "DUAL_MOAT"
        elif math_tier == "TRUE_MATH_MOAT":
            moat_profile = "TRUE_MATH_MOAT"
        elif topo_tier == "HIGH_TOPOLOGY_MOAT":
            moat_profile = "TOPOLOGY_MOAT_ONLY"
        else:
            moat_profile = "CROWD_COMPRESSIBLE_HIGH_DUP_RISK"

        diag = (
            f"[{tier} | {moat_profile}] MDL={total_mdl:.2f}b (grammar={g_bits:.2f}b [{', '.join(tokens) or 'none'}] + "
            f"math_moat={math_bits:.2f}b [{math_tier}] | topo_moat={topo_bits:.2f}b [{topo_tier}] | floor={mdl_floor:.2f}b) | "
            f"receipt_backed={receipt_backed} | patch_guards={patch_locality_guards} (collat_break={patch_opens_collateral_break}) | "
            f"cal_p_unique={cal_p_unique:.3f}, cal_p_paid={cal_p_paid:.3f} (bucket={bstat.bucket})"
        )
        return MDLNoveltyVerdict(
            finding_id=finding_id,
            tier=tier,
            compressed_sentence=sentence,
            matched_grammar_tokens=tokens,
            grammar_compression_bits=g_bits,
            residual_math_bits=effective_residual,
            total_mdl_bits=total_mdl,
            patch_locality_guards=patch_locality_guards,
            patch_opens_collateral_break=patch_opens_collateral_break,
            calibrated_p_paid=cal_p_paid,
            calibrated_p_unique=cal_p_unique,
            calibration_bucket=bstat.bucket,
            mdl_floor_bits=mdl_floor,
            is_moat_unique=is_moat,
            rejection_reasons=reasons,
            diagnostics=diag,
            receipt_backed=bool(receipt_backed),
            verified_math_receipts=dict(verified_math_receipts or {}),
            unbacked_math_claims=list(unbacked_math_claims),
            math_moat_bits=math_bits,
            math_moat_tier=math_tier,
            topology_moat_bits=topo_bits,
            topology_moat_tier=topo_tier,
            moat_profile=moat_profile,
        )

    def evaluate_from_receipts(
        self,
        *,
        finding_id: str,
        description: str,
        claimed_math_proofs: Sequence[str] = (),
        evidence_receipt_ids: Sequence[str] = (),
        receipts_by_id: Optional[Dict[str, Dict[str, Any]]] = None,
        manifold_dir: Optional[Any] = None,
        structural_evidence: Optional["StructuralEvidence"] = None,
        structural_tags: Sequence[str] = (),
        topology: Optional[TopologyEvidence] = None,
        k_irred: int = 1,
        patch_locality_guards: Optional[int] = None,
        patch_opens_collateral_break: Optional[bool] = None,
        live_armed_instances: int = 0,
        setup_unprivileged: bool = False,
        require_faithful_residual: bool = True,
    ) -> MDLNoveltyVerdict:
        """
        V14.2 Strict Receipt-Backed Dual-Axis MDL Evaluation:
        Every claimed `IRREDUCIBLE_MATH_COMPONENTS` key MUST be backed by a real, SHA-256-verified
        positive solver receipt in `receipts_by_id` (or loaded from `manifold_dir`). Unbacked
        string claims are stripped (earning 0.0 math bits) and recorded in `unbacked_math_claims`.

        If a cited `patch_self_play` receipt exists, its verified `min_clean_guard_count` and
        `minimal_patch_opens_collateral` automatically ground Channel-B patch locality.
        """
        rmap: Dict[str, Dict[str, Any]] = dict(receipts_by_id or {})
        if not rmap and manifold_dir is not None:
            from algevm.receipts import load_and_verify_receipts

            valid, _ = load_and_verify_receipts(manifold_dir)
            rmap = {str(r["receipt_id"]): r for r in valid}

        verified_math, unbacked_math, comp_to_rid, missing_rids = derive_irreducible_math_from_receipts(
            claimed_components=claimed_math_proofs,
            receipt_ids=evidence_receipt_ids,
            receipts_by_id=rmap,
        )

        # Derive structural tags & patch locality when StructuralEvidence is supplied
        eff_tags = list(structural_tags)
        derived_guards: Optional[int] = None
        derived_collat: Optional[bool] = None
        if structural_evidence is not None:
            for t in StructuralTagDeriver.derive(structural_evidence):
                if t not in eff_tags:
                    eff_tags.append(t)
            derived_guards, derived_collat = StructuralTagDeriver.derive_patch_locality(structural_evidence)

        # Ground patch locality from any cited verified `patch_self_play` receipt
        sp_guards: Optional[int] = None
        sp_collat: Optional[bool] = None
        for rid in evidence_receipt_ids:
            rec = rmap.get(rid)
            if rec and rec.get("kind") == "patch_self_play":
                p = rec.get("payload") or {}
                if str(p.get("status", "")).upper() in ("SELF_PLAY_CONVERGED", "SELF_PLAY_PATCH_BROKEN"):
                    sp_guards = int(p.get("min_clean_guard_count", 1))
                    sp_collat = bool(p.get("minimal_patch_opens_collateral", False))
                    break

        eff_guards = (
            int(patch_locality_guards)
            if patch_locality_guards is not None
            else (sp_guards if sp_guards is not None else (derived_guards if derived_guards is not None else 1))
        )
        eff_collat = (
            bool(patch_opens_collateral_break)
            if patch_opens_collateral_break is not None
            else (sp_collat if sp_collat is not None else (derived_collat if derived_collat is not None else False))
        )

        verdict = self.evaluate(
            finding_id=finding_id,
            description=description,
            structural_tags=eff_tags,
            irreducible_math_proofs=verified_math,
            k_irred=k_irred,
            patch_locality_guards=eff_guards,
            patch_opens_collateral_break=eff_collat,
            live_armed_instances=live_armed_instances,
            setup_unprivileged=setup_unprivileged,
            require_faithful_residual=require_faithful_residual,
            topology=topology,
            receipt_backed=True,
            verified_math_receipts=comp_to_rid,
            unbacked_math_claims=unbacked_math,
        )
        extra_blocks: List[str] = []
        if unbacked_math:
            extra_blocks.append(f"UNBACKED_MATH_CLAIMS_STRIPPED: {unbacked_math} (0.0 bits; missing verified positive receipts).")
        if missing_rids:
            extra_blocks.append(f"MISSING_EVIDENCE_RECEIPTS: {missing_rids} not found in verified receipt ledger.")
        if extra_blocks:
            verdict.rejection_reasons.extend(extra_blocks)
            if verdict.is_moat_unique:
                verdict.is_moat_unique = False
                verdict.tier = "MODERATE_NOVELTY" if verdict.math_moat_bits >= 5.5 else "CROWD_COMPRESSIBLE_HIGH_DUP_RISK"
                verdict.math_moat_tier = "MODERATE_MATH_MOAT" if verdict.math_moat_bits >= 5.5 else "READABLE_COMPOSITION"
                verdict.moat_profile = (
                    "TOPOLOGY_MOAT_ONLY"
                    if verdict.topology_moat_tier == "HIGH_TOPOLOGY_MOAT"
                    else "CROWD_COMPRESSIBLE_HIGH_DUP_RISK"
                )
        return verdict

    def reward_signal(self, verdict: MDLNoveltyVerdict) -> float:
        """
        Unified North-Star scalar reward shared by:
          - #11 Patch-Survival Co-Evolution,
          - #18 Learned Seam-Ordering Policy,
          - L6 Novelty Gate.
        """
        if verdict.tier == "CROWD_COMPRESSIBLE_HIGH_DUP_RISK":
            return round(0.05 * verdict.calibrated_p_unique, 4)
        return round((verdict.total_mdl_bits / 10.0) * verdict.calibrated_p_unique * (0.3 + 0.7 * verdict.calibrated_p_paid), 4)


# ----------------------------------------------------------------------------
# Structural-Tag Deriver (#29 anti-Goodhart): derive grammar tags from the
# finding's ACTUAL bytecode/trace structure instead of trusting hand-passed tags.
# ----------------------------------------------------------------------------

@dataclass(frozen=True)
class StructuralEvidence:
    """Bytecode/trace-extracted structural features of a candidate finding.

    Every field is something a tracer/lifter already produces, not a human label:
      - opcodes present on the vulnerable path (e.g. a CALL whose failure is caught),
      - whether the catch/returndata path swallows empty revert data,
      - whether an out-of-gas occurred in a sub-call frame,
      - whether a gas-left guard protects the caught call,
      - state slots written before the revert that then roll back,
      - the minimal set of guard insertions that closes the finding.
    """
    has_caught_call: bool = False          # try/catch style: CALL + success-branch with no revert bubble
    swallows_empty_revert: bool = False    # catch path keys on returndatasize()==0
    oog_in_subcall: bool = False           # sub-frame hit the 63/64 gas ceiling
    checks_gasleft_guard: bool = False     # a gasleft() lower-bound require protects the call
    fee_or_settlement_rolled_back: bool = False
    caught_call_result_feeds_state: bool = False  # a written slot's value depends on the call's ok/returndata
    external_call_before_state_write: bool = False  # CEI violation
    missing_sender_guard: bool = False     # entrypoint reaches sensitive state with no msg.sender check
    uses_spot_reserves_as_price: bool = False
    rounding_divmul_on_path: bool = False
    unbounded_loop_on_path: bool = False
    # Minimal repair footprint (derived by the patch synthesizer, #11):
    min_guard_insertions: int = 0
    patch_opens_collateral_break: bool = False


class StructuralTagDeriver:
    """Maps StructuralEvidence -> AUDITOR_MECHANISM_GRAMMAR structural tags.

    This is the honest replacement for hand-passing `structural_tags` into the gate:
    tags are entailed by observed opcode/trace structure, so an agent cannot dodge the
    crowd-compression check by simply omitting the tag, and cannot earn `MOAT_UNIQUE`
    by dressing a try/catch+OOG finding in mathematical prose.
    """

    @staticmethod
    def derive(ev: StructuralEvidence) -> List[str]:
        tags: List[str] = []
        # gas-grief: an OOG in a sub-call that is NOT protected by a gasleft guard.
        if ev.oog_in_subcall and not ev.checks_gasleft_guard:
            tags.append("eip150_63_64")
            tags.append("gas_starvation")
        if ev.has_caught_call and ev.swallows_empty_revert:
            tags.append("unguarded_try_catch")
            tags.append("empty_revert_data")
        if ev.has_caught_call:
            # Only a swallowed call whose result actually feeds settled state is a fee/hook
            # skip. A swallowed notification call changes no accounting, so tagging it
            # `fee_skip` would compress an unrelated finding onto the hook-skip primitive.
            if ev.fee_or_settlement_rolled_back or ev.caught_call_result_feeds_state:
                tags.append("fee_skip")
                tags.append("hook_bypass")
            else:
                tags.append("swallowed_external_call")
        if ev.external_call_before_state_write:
            tags.append("cei_dirty_window")
        if ev.missing_sender_guard:
            tags.append("missing_access_control")
        if ev.uses_spot_reserves_as_price:
            tags.append("spot_oracle")
        if ev.rounding_divmul_on_path:
            tags.append("rounding_single_step")
        if ev.unbounded_loop_on_path:
            tags.append("unbounded_loop_dos")
        # De-dup while preserving order.
        seen: Set[str] = set()
        out: List[str] = []
        for t in tags:
            if t not in seen:
                seen.add(t)
                out.append(t)
        return out

    @staticmethod
    def derive_patch_locality(ev: StructuralEvidence) -> Tuple[int, bool]:
        """Return (patch_locality_guards, patch_opens_collateral_break) derived from the
        minimal repair footprint, so Channel-B shallowness is not a caller-supplied number."""
        guards = int(ev.min_guard_insertions)
        if guards <= 0:
            # If structure shows a single caught-call/OOG shape, the canonical fix is one
            # gasleft lower-bound guard; if it shows a missing sender check, one require.
            if (ev.oog_in_subcall and ev.has_caught_call) or ev.missing_sender_guard:
                guards = 1
            else:
                guards = 2
        return guards, bool(ev.patch_opens_collateral_break)


def evaluate_finding_from_structure(
    gate: "MDLNoveltyGate",
    *,
    finding_id: str,
    description: str,
    evidence: StructuralEvidence,
    irreducible_math_proofs: Sequence[str] = (),
    k_irred: int = 1,
    live_armed_instances: int = 0,
    setup_unprivileged: bool = False,
) -> "MDLNoveltyVerdict":
    """Convenience path that DERIVES structural_tags and patch-locality from bytecode/trace
    evidence, then runs the MDL gate. Nothing about the crowd-compression decision is
    hand-fed except the verified irreducible-math certificates (which come from the solvers)."""
    tags = StructuralTagDeriver.derive(evidence)
    guards, collateral = StructuralTagDeriver.derive_patch_locality(evidence)
    return gate.evaluate(
        finding_id=finding_id,
        description=description,
        structural_tags=tags,
        irreducible_math_proofs=irreducible_math_proofs,
        k_irred=k_irred,
        patch_locality_guards=guards,
        patch_opens_collateral_break=collateral,
        live_armed_instances=live_armed_instances,
        setup_unprivileged=setup_unprivileged,
    )
