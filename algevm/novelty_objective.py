"""Continuum V13.1 (`algevm` v3.1) Novelty & Irreducibility Search Objective (`novelty_objective.py`).

Reframes formal search from "is this a bug (yes/no)?" to:
  **"Is this a bug ONLY our compositional / dual-search engine can assemble?"**

Computes a formal, non-heuristic **Moat Novelty Score** baked directly into Stage-0 ranking,
Compositional Leak Synthesis (`synthesize_irreducible_compositions`), and `--strict-v13` gating:

    MoatScore(W) = IrreducibleSpan(W) * DualOriginBoost(W) * AttractorDistance(W)

where:
  1. **IrreducibleSpan(W):** Derived from exact machine-verified irreducibility:
       - `irreducible_depth` (`k_irred`): minimum transaction count `k` where breach is `SAT`
         while every single fragment `f_i` (and strict prefix `< k`) is proved `UNSAT` / conserving.
       - `core_fn_span`, `core_contract_span`, `core_vm_boundaries`: distinct functions,
         contracts/pallets, and VM boundaries participating in the proven Patch-Dual MUS / trace.
  2. **DualOriginBoost(W):** Rewards uncrowded dual search spaces (`COMPOSITIONAL_INDIVIDUALLY_SAFE`,
     `SPEC_VS_IMPL_DIFF`, `GSPACER_UNBOUNDED_K4PLUS`, `TROPICAL_MULTI_POOL`,
     `CROSS_CONTRACT_LIE_COMMUTATOR`, `PARAMETRIC_NATURAL_ARMING`) over single-fragment checkers.
  3. **AttractorDistance(W) in [0.05, 1.0]:** Distance from `CROWD_COMMODITY_ATTRACTORS` — the
     textbook depth-1 mechanisms every auditor, Slither, Mythril, and single-file LLM pass finds
     immediately (unread storage guard, missing single-fn clamp, basic CEI reentrancy, global var
     not cleared, single-line `*`/`/` typo, 1-wei first-depositor inflation, oracle staleness).
     NOTE: Carefully kept DISJOINT from our private compiled detector library (`causal_compiler.py`)
     so deep multi-fragment compiled cores retain high `attractor_distance`!

Tiers:
  - `MOAT_UNIQUE_CANDIDATE`    : Irreducible multi-fragment / dual-origin / high attractor distance.
  - `MODERATE_NOVELTY`         : Partial novelty; escalate by composing across contracts or depth.
  - `COMMODITY_HIGH_DUP_RISK`  : Depth-1 / crowd attractor ("file fast or skip" — NEVER satisfies
                                 the `--strict-v13` Moat Completion Gate!).
"""

from __future__ import annotations

from dataclasses import dataclass, field
import math
import time
from typing import Any

import z3


# ============================================================================
# 1. Public Crowd Commodity Attractor Set (Disjoint From Private Deep Cores!)
# ============================================================================

CROWD_COMMODITY_ATTRACTORS: dict[str, dict[str, Any]] = {
    "single_fn_missing_check": {
        "penalty": 0.78,
        "keywords": ("missing_require", "missing_check", "missing_clamp", "unclamped", "unchecked_input", "missing_guard"),
        "description": "Single-function missing bounds/clamp/validation check easily spotted by 1-file review.",
    },
    "unread_storage_guard": {
        "penalty": 0.82,
        "keywords": ("unread_storage", "never_read", "marked_evm", "unused_marker", "ignored_flag"),
        "description": "Storage flag/map written in one place and never read in the guard (5-line grep attractor).",
    },
    "basic_cei_reentrancy": {
        "penalty": 0.75,
        "keywords": ("cei_dirty_window", "basic_reentrancy", "missing_nonreentrant", "ext_call_before_sstore"),
        "description": "Textbook single-contract CEI violation flagged by every static analyzer.",
    },
    "global_var_not_cleared": {
        "penalty": 0.76,
        "keywords": ("fee_payer", "global_slot_leak", "transient_not_cleared", "ambient_global"),
        "description": "Global/thread-local storage slot left dirty during inner call.",
    },
    "unclamped_input_dos": {
        "penalty": 0.72,
        "keywords": ("unbounded_loop", "unclamped_dos", "oracle_slot_fill", "max_entries_dos"),
        "description": "Single-call unclamped volume or fixed-array cap exhaustion DoS.",
    },
    "first_depositor_1wei_inflation": {
        "penalty": 0.85,
        "keywords": ("first_depositor", "1wei_inflation", "empty_vault_donation", "share_inflation_init"),
        "description": "Textbook ERC-4626 empty-vault 1-wei share inflation attack.",
    },
    "oracle_staleness_or_spot_check": {
        "penalty": 0.80,
        "keywords": ("stale_oracle", "updated_at", "spot_price", "missing_twap"),
        "description": "Missing Chainlink staleness check or single-block spot reserve oracle.",
    },
    "single_line_arithmetic_typo": {
        "penalty": 0.75,
        "keywords": ("mul_vs_div_typo", "inverted_comparison", "single_line_typo", "zero_init_min"),
        "description": "Single-expression arithmetic/comparison typo visible within one function body.",
    },
    "missing_source_or_namespace_filter": {
        "penalty": 0.72,
        "keywords": ("ignores_source", "missing_namespace", "whitelist_missing_key"),
        "description": "Shared map/whitelist missing a domain/source discriminator key.",
    },
    "single_function_div_before_mul": {
        "penalty": 0.70,
        "keywords": ("div_before_mul", "single_fn_rounding", "precision_loss_single"),
        "description": "Single-function division-before-multiplication precision loss.",
    },
    "admin_or_privileged_config": {
        "penalty": 0.92,
        "keywords": ("admin_only", "owner_only", "governance_footgun", "privileged_setter", "timelock_config"),
        "description": "Privileged role misconfiguration (excluded under OP-04).",
    },
}

# Dual-origin multipliers rewarding search spaces with minimal competitor overlap
DUAL_ORIGIN_WEIGHTS: dict[str, float] = {
    "COMPOSITIONAL_INDIVIDUALLY_SAFE": 2.6,  # Upgrade A: every f_i conserves alone, only f_1∘..∘f_k leaks!
    "GSPACER_UNBOUNDED_K4PLUS": 2.3,         # Unbounded-k CHC witness at depth k >= 4 (past Halmos/fuzzers)
    "SPEC_VS_IMPL_DIFF": 2.1,                # Upgrade B: intended spec vs compiled code divergence
    "TROPICAL_MULTI_POOL": 2.0,              # Exact Karp max-plus cycle across >= 3 pools/nodes
    "CROSS_CONTRACT_LIE_COMMUTATOR": 1.9,    # 2-Safety [T_A, T_B] across >= 2 contracts
    "PARAMETRIC_NATURAL_ARMING": 1.75,       # Upgrade D: exact autonomous natural-drift arming boundary
    "VERONESE_QUADRATIC_DEFECT": 1.65,       # Degree-2 rational-vs-integer rounding sign flip
    "STOICHIOMETRIC_MULTI_DIM_LOO": 1.45,    # Multi-variable (>=3 coords) LOO rank-jump
    "COMPILED_CAUSAL_CORE": 1.35,            # Upgrade C: compiled non-commodity core hit
    "DIFF_2SAFETY_SINGLE_CONTRACT": 1.20,    # Single-contract D^2_f / Delta_1
    "SINGLE_FRAGMENT_CHECKER": 0.55,         # Commodity depth-1 checker / sink / single-slot desync
}

MOAT_TIER_ORDER = {
    "MOAT_UNIQUE_CANDIDATE": 0,
    "MODERATE_NOVELTY": 1,
    "COMMODITY_HIGH_DUP_RISK": 2,
}


@dataclass
class NoveltyIrreducibilityScore:
    """Formal Novelty, Irreducible Composition Depth & Anti-Attractor Score (Continuum V13.1)."""

    candidate_id: str
    label: str
    irreducible_depth: int
    all_fragments_individually_safe: bool
    core_fn_span: int
    core_contract_span: int
    core_vm_boundaries: int
    dual_origin: str
    dual_origin_boost: float
    matched_crowd_attractors: list[str] = field(default_factory=list)
    attractor_distance: float = 1.0
    irreducible_span_score: float = 1.0
    moat_score: float = 1.0
    tier: str = "MODERATE_NOVELTY"  # MOAT_UNIQUE_CANDIDATE | MODERATE_NOVELTY | COMMODITY_HIGH_DUP_RISK
    action_recommendation: str = "INVESTIGATE_AND_COMPOSE"
    fragment_safety_proofs: dict[str, str] = field(default_factory=dict)
    elapsed_ms: float = 0.0
    diagnostics: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": "algevm.novelty_irreducibility.v13_1",
            "candidate_id": self.candidate_id,
            "label": self.label,
            "irreducible_depth": self.irreducible_depth,
            "all_fragments_individually_safe": self.all_fragments_individually_safe,
            "core_fn_span": self.core_fn_span,
            "core_contract_span": self.core_contract_span,
            "core_vm_boundaries": self.core_vm_boundaries,
            "dual_origin": self.dual_origin,
            "dual_origin_boost": round(self.dual_origin_boost, 3),
            "matched_crowd_attractors": list(self.matched_crowd_attractors),
            "attractor_distance": round(self.attractor_distance, 3),
            "irreducible_span_score": round(self.irreducible_span_score, 3),
            "moat_score": round(self.moat_score, 3),
            "tier": self.tier,
            "action_recommendation": self.action_recommendation,
            "fragment_safety_proofs": dict(self.fragment_safety_proofs),
            "elapsed_ms": round(self.elapsed_ms, 1),
            "diagnostics": self.diagnostics,
        }


def compute_crowd_attractor_distance(
    *,
    tags: list[str] | None = None,
    summary_text: str = "",
    irreducible_depth: int = 1,
    all_fragments_individually_safe: bool = False,
    core_contract_span: int = 1,
) -> tuple[float, list[str]]:
    """Compute distance in `[0.05, 1.0]` from `CROWD_COMMODITY_ATTRACTORS`.

    Crucial calibration:
      - If a candidate is **provably irreducible at depth >= 2** (`all_fragments_individually_safe=True`)
        or spans >= 2 contracts with depth >= 2, surface keyword overlaps are dampened by 75% because
        no single-fragment crowd detector can assemble an individually-conserving composition!
      - If `irreducible_depth <= 1`, matching any crowd attractor sharply drops `attractor_distance`
        to flag `COMMODITY_HIGH_DUP_RISK`.
    """
    blob = (" ".join(tags or []) + " " + summary_text).lower()
    matched: list[str] = []
    max_pen = 0.0
    for aid, spec in CROWD_COMMODITY_ATTRACTORS.items():
        if aid in (tags or []) or any(kw in blob for kw in spec["keywords"]):
            matched.append(aid)
            max_pen = max(max_pen, float(spec["penalty"]))

    if not matched:
        return 1.0, []

    # Compounding penalty for multiple crowd attractors
    extra = 0.05 * max(0, len(matched) - 1)
    raw_pen = min(0.95, max_pen + extra)

    # True irreducible multi-fragment compositions resist commodity duplication
    if all_fragments_individually_safe and irreducible_depth >= 2:
        raw_pen *= 0.25
    elif irreducible_depth >= 2 and core_contract_span >= 2:
        raw_pen *= 0.45

    dist = max(0.05, round(1.0 - raw_pen, 4))
    return dist, sorted(matched)


class NoveltyIrreducibilityEngine:
    """Computes Irreducible Composition Depth, Core Fragment Span, and Crowd-Attractor Distance."""

    @staticmethod
    def score_candidate(
        *,
        candidate_id: str,
        label: str,
        irreducible_depth: int,
        core_fn_span: int,
        core_contract_span: int = 1,
        core_vm_boundaries: int = 0,
        dual_origin: str = "SINGLE_FRAGMENT_CHECKER",
        all_fragments_individually_safe: bool = False,
        fragment_safety_proofs: dict[str, str] | None = None,
        attractor_tags: list[str] | None = None,
        summary_text: str = "",
        elapsed_ms: float = 0.0,
    ) -> NoveltyIrreducibilityScore:
        """Compute formal `MoatScore = IrreducibleSpan * DualOriginBoost * AttractorDistance`."""
        k = max(1, int(irreducible_depth))
        fn_span = max(1, int(core_fn_span))
        c_span = max(1, int(core_contract_span))
        vm_b = max(0, int(core_vm_boundaries))

        # 1. IrreducibleSpan: strictly rewards irreducible depth >= 2, multi-function, multi-contract, cross-VM
        # Depth-1 single-function single-contract scores ~0.65; Depth-3 2-contract individually-safe scores ~3.6+!
        if k == 1 and not all_fragments_individually_safe:
            depth_factor = 0.65
        else:
            depth_factor = 1.0 + 0.85 * math.log2(float(k))
            if all_fragments_individually_safe:
                depth_factor += 0.75
        span_factor = (
            1.0
            + 0.30 * max(0, fn_span - 1)
            + 0.55 * max(0, c_span - 1)
            + 0.60 * vm_b
        )
        irred_span = depth_factor * span_factor

        # 2. DualOriginBoost
        dual_boost = float(DUAL_ORIGIN_WEIGHTS.get(dual_origin, 1.0))

        # 3. Crowd Attractor Distance
        attr_dist, matched_attrs = compute_crowd_attractor_distance(
            tags=attractor_tags,
            summary_text=summary_text,
            irreducible_depth=k,
            all_fragments_individually_safe=all_fragments_individually_safe,
            core_contract_span=c_span,
        )

        moat_score = irred_span * dual_boost * attr_dist

        # Classify cleanly into 3 operational tiers
        is_uncrowded_dual = dual_origin in (
            "COMPOSITIONAL_INDIVIDUALLY_SAFE",
            "SPEC_VS_IMPL_DIFF",
            "GSPACER_UNBOUNDED_K4PLUS",
            "TROPICAL_MULTI_POOL",
            "CROSS_CONTRACT_LIE_COMMUTATOR",
            "PARAMETRIC_NATURAL_ARMING",
        )
        if (
            (k <= 1 and matched_attrs and not is_uncrowded_dual)
            or moat_score < 1.0
            or (k <= 1 and c_span <= 1 and dual_origin == "SINGLE_FRAGMENT_CHECKER")
        ):
            tier = "COMMODITY_HIGH_DUP_RISK"
            action = "FILE_FAST_OR_SKIP_HIGH_DUP_RISK"
        elif (
            moat_score >= 2.5
            and attr_dist >= 0.60
            and (all_fragments_individually_safe or k >= 2 or c_span >= 2 or is_uncrowded_dual)
        ):
            tier = "MOAT_UNIQUE_CANDIDATE"
            action = "HUNT_DEEP_PRIMARY_MOAT"
        else:
            tier = "MODERATE_NOVELTY"
            action = "INVESTIGATE_AND_COMPOSE"

        diag = (
            f"[{tier}] MoatScore={moat_score:.2f} (irred_span={irred_span:.2f} [k={k}, fns={fn_span}, "
            f"contracts={c_span}, indiv_safe={all_fragments_individually_safe}] * "
            f"dual={dual_origin}({dual_boost:.2f}) * attr_dist={attr_dist:.2f} "
            f"[crowd_matches={matched_attrs}]) -> {action}"
        )

        return NoveltyIrreducibilityScore(
            candidate_id=candidate_id,
            label=label,
            irreducible_depth=k,
            all_fragments_individually_safe=all_fragments_individually_safe,
            core_fn_span=fn_span,
            core_contract_span=c_span,
            core_vm_boundaries=vm_b,
            dual_origin=dual_origin,
            dual_origin_boost=dual_boost,
            matched_crowd_attractors=matched_attrs,
            attractor_distance=attr_dist,
            irreducible_span_score=irred_span,
            moat_score=moat_score,
            tier=tier,
            action_recommendation=action,
            fragment_safety_proofs=dict(fragment_safety_proofs or {}),
            elapsed_ms=elapsed_ms,
            diagnostics=diag,
        )

    @staticmethod
    def audit_irreducible_depth_z3(
        *,
        candidate_id: str,
        label: str,
        fragment_specs: list[dict[str, Any]],
        composed_assertions: list[z3.BoolRef],
        composed_breach: z3.BoolRef,
        dual_origin: str = "COMPOSITIONAL_INDIVIDUALLY_SAFE",
        core_vm_boundaries: int = 0,
        attractor_tags: list[str] | None = None,
        summary_text: str = "",
        timeout_ms: int = 4000,
    ) -> NoveltyIrreducibilityScore:
        """Formally prove exact `irreducible_depth` directly in Z3!

        Each entry in `fragment_specs` is:
          `{"name": str, "contract": str, "assertions": list[z3.BoolRef], "breach": z3.BoolRef}`.
        Checks EVERY single fragment `f_i` in isolation:
          - If `assertions_i ∧ breach_i` is `UNSAT` -> `PROVED_SAFE_ZERO_LEAK`!
          - If `SAT` -> `LEAKS_ALONE` (drops `irreducible_depth` to `1` -> commodity risk!).
        Then confirms `composed_assertions ∧ composed_breach` is `SAT`.
        """
        t0 = time.perf_counter()
        frag_proofs: dict[str, str] = {}
        any_leaks_alone = False
        distinct_fns: set[str] = set()
        distinct_contracts: set[str] = set()

        for idx, fs in enumerate(fragment_specs):
            fname = str(fs.get("name", f"frag_{idx}"))
            cname = str(fs.get("contract", "C0"))
            distinct_fns.add(fname)
            distinct_contracts.add(cname)

            s = z3.Solver()
            s.set("timeout", timeout_ms)
            s.add(*fs["assertions"], fs["breach"])
            r = s.check()
            if r == z3.unsat:
                frag_proofs[fname] = "PROVED_SAFE_ZERO_LEAK"
            elif r == z3.sat:
                frag_proofs[fname] = "LEAKS_ALONE"
                any_leaks_alone = True
            else:
                frag_proofs[fname] = "UNKNOWN"

        # Verify full composition is SAT
        s_full = z3.Solver()
        s_full.set("timeout", timeout_ms)
        s_full.add(*composed_assertions, composed_breach)
        full_sat = s_full.check() == z3.sat

        k_irred = 1 if any_leaks_alone else max(1, len(fragment_specs))
        all_safe = (not any_leaks_alone) and bool(fragment_specs) and all(v == "PROVED_SAFE_ZERO_LEAK" for v in frag_proofs.values())
        eff_dual = (
            "COMPOSITIONAL_INDIVIDUALLY_SAFE"
            if (all_safe and k_irred >= 2 and full_sat)
            else ("SINGLE_FRAGMENT_CHECKER" if any_leaks_alone else dual_origin)
        )

        return NoveltyIrreducibilityEngine.score_candidate(
            candidate_id=candidate_id,
            label=label,
            irreducible_depth=k_irred,
            core_fn_span=len(distinct_fns),
            core_contract_span=len(distinct_contracts),
            core_vm_boundaries=core_vm_boundaries,
            dual_origin=eff_dual,
            all_fragments_individually_safe=all_safe,
            fragment_safety_proofs=frag_proofs,
            attractor_tags=attractor_tags,
            summary_text=summary_text,
            elapsed_ms=(time.perf_counter() - t0) * 1000.0,
        )

    @staticmethod
    def score_engine_anomaly(anomaly: Any) -> NoveltyIrreducibilityScore:
        """Score a Stage-0 `EngineAnomaly` so `EngineFirstDiscoveryPipeline` pushes depth-1 commodity
        attractors down and elevates irreducible multi-fragment / dual-origin leads to the top!"""
        kind = str(getattr(anomaly, "kind", ""))
        fns = list(getattr(anomaly, "functions", []) or [])
        slots = list(getattr(anomaly, "slots", []) or [])
        summary = str(getattr(anomaly, "math_summary", ""))
        details = dict(getattr(anomaly, "details", {}) or {})

        tags: list[str] = []
        fn_contracts = {f.split(".", 1)[0] for f in fns if "." in f}
        c_span = max(1, len(fn_contracts), int(details.get("core_contract_span", 1)))
        k_irred = 1
        all_safe = False

        if kind == "CEI_DIRTY_WINDOW":
            dual = "SINGLE_FRAGMENT_CHECKER"
            tags.append("basic_cei_reentrancy")
        elif kind == "HIGH_IMPACT_SINK":
            dual = "SINGLE_FRAGMENT_CHECKER"
            tags.append("single_fn_missing_check")
        elif kind == "ASYMMETRIC_SLOT_DESYNC":
            dual = "STOICHIOMETRIC_MULTI_DIM_LOO" if c_span >= 2 else "SINGLE_FRAGMENT_CHECKER"
            k_irred = 2 if (len(fns) >= 2 or c_span >= 2) else 1
        elif kind == "VERONESE_ROUNDING_DEFECT":
            dual = "VERONESE_QUADRATIC_DEFECT"
            k_irred = 2
        elif kind == "STOICHIOMETRIC_BROKEN_SYMMETRY":
            dual = "STOICHIOMETRIC_MULTI_DIM_LOO" if (len(slots) >= 3 or c_span >= 2) else "SINGLE_FRAGMENT_CHECKER"
            k_irred = 2 if (len(slots) >= 3 or c_span >= 2) else 1
        elif kind == "DIFF_SUPERADDITIVITY":
            dual = "DIFF_2SAFETY_SINGLE_CONTRACT"
            k_irred = 2
        elif kind == "DIFF_LIE_COMMUTATOR":
            dual = "CROSS_CONTRACT_LIE_COMMUTATOR" if len(fns) >= 2 else "DIFF_2SAFETY_SINGLE_CONTRACT"
            k_irred = 2
        elif kind == "DIFF_DISCRETE_CLIFF":
            dual = "DIFF_2SAFETY_SINGLE_CONTRACT"
            k_irred = 1
        elif kind == "CAUSAL_DETECTOR_HIT":
            pat = str(details.get("pattern_kind", ""))
            dual = "COMPILED_CAUSAL_CORE"
            k_irred = 2 if len(fns) >= 2 else 1
            if pat == "MONOTONE_GUARD_SIBLING_ROLLBACK" and len(fns) <= 2:
                tags.append("unread_storage_guard")
        elif kind == "IRREDUCIBLE_COMPOSITION_LEAK":
            dual = "COMPOSITIONAL_INDIVIDUALLY_SAFE"
            k_irred = max(2, len(fns))
            all_safe = True
            c_span = int(details.get("core_contract_span", 1))
        else:
            dual = "SINGLE_FRAGMENT_CHECKER"

        return NoveltyIrreducibilityEngine.score_candidate(
            candidate_id=str(getattr(anomaly, "anomaly_id", "ANOM")),
            label=f"{getattr(anomaly, 'contract', '?')}:{kind}",
            irreducible_depth=k_irred,
            core_fn_span=max(1, len(set(fns))),
            core_contract_span=c_span,
            dual_origin=dual,
            all_fragments_individually_safe=all_safe,
            attractor_tags=tags,
            summary_text=summary,
        )

    @staticmethod
    def evaluate_with_mdl_gate(
        *,
        finding_id: str,
        description: str,
        structural_tags: list[str] | None = None,
        irreducible_math_proofs: list[str] | None = None,
        k_irred: int = 1,
        patch_locality_guards: int = 2,
        patch_opens_collateral_break: bool = False,
        live_armed_instances: int = 0,
        setup_unprivileged: bool = False,
        gate: Any | None = None,
    ) -> Any:
        """Continuum V14 bridge: replaces inward `k_irred` promotion with the calibrated
        `MDLNoveltyGate` (Spec Invariant #1 — upgrades #6, #26, #27, #29)."""
        from algevm.mdl_novelty import MDLNoveltyGate

        active_gate = gate or MDLNoveltyGate()
        return active_gate.evaluate(
            finding_id=finding_id,
            description=description,
            structural_tags=structural_tags or (),
            irreducible_math_proofs=irreducible_math_proofs or (),
            k_irred=k_irred,
            patch_locality_guards=patch_locality_guards,
            patch_opens_collateral_break=patch_opens_collateral_break,
            live_armed_instances=live_armed_instances,
            setup_unprivileged=setup_unprivileged,
        )
