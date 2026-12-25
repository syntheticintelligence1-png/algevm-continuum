"""
algevm.wave2_selfplay — Continuum V14.2 Wave-2 Compositional Socratic Self-Play Engine.

Operationalizes the two lessons proved across live audits (Percolator R17 Wave-2 & Yearn V14):
  1. **Prover-vs-Patcher Multi-Round Self-Play (`run_patch_bypass_self_play`):**
     Instead of accepting the first 1-line local guard as a complete fix, systematically attacks
     each candidate patch `P` in Z3 against:
       (a) Vacuity / protocol-bricking sanity (`dom ∧ base ∧ P` must stay SAT!),
       (b) The original breach predicate (`original_breach ∧ P` -> direct bypass witness if SAT),
       (c) Sibling / alternative-path `BypassProbe` predicates (`B_j ∧ P` -> e.g. zero-fee bilateral
           close, sibling entrypoint, split-step bypass, callback reentry), AND
       (d) Secondary protocol invariant breaches (`S_i ∧ P` -> e.g. `mulDivCeil` breaking
           `OthersKeepTheirs` or naive `P1` spiking price monotonicity `2.0x`).
     Seals a SHA-256 `patch_self_play` receipt that directly feeds Channel-B patch locality and
     `patch_survival_self_play_bypass` into `MDLNoveltyGate.evaluate_from_receipts(...)`!

  2. **Deterministic Wave-1 -> Wave-2 Target Miner (`mine_wave2_targets`):**
     Reads verified Wave-1 disk receipts, `SharedLemmaBlackboard` congruence-closure collisions,
     and `algevm.coverage.undersampled_receipts` to mine 3 non-duplicate Wave-2 escalation targets:
       - `PATCH_BYPASS_SELF_PLAY`: confirmed Wave-1 breaches lacking a `patch_self_play` proof,
       - `CROSS_PRIMITIVE_ESCALATION`: blackboard collisions & cross-seam/cross-contract pairs of
         Wave-1 primitives to compose (`P_A o P_B`),
       - `UNSAMPLED_AXIS_ESCALATION`: open axes from `coverage.undersampled_receipts` (`time`,
         `instance`, `item`, `caller`, `market`, `ordering`, `chain`, or custom axes).

Strictly defensive: produces Z3 counterexample witnesses, minimal sound guard counts, and
defensive Wave-2 escalation briefs. Zero cleanliness claims (`V14_CLEANLINESS_CLAIM_FORBIDDEN`).
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple

import z3

from algevm.blackboard import SharedLemmaBlackboard
from algevm.compounding import CandidatePatch
from algevm.coverage import AxisCoverage, negative_verdicts, undersampled_receipts
from algevm.receipts import ReceiptLedger, load_and_verify_receipts


# ============================================================================
# 1. Prover-vs-Patcher Multi-Round Self-Play Data Structures
# ============================================================================

@dataclass
class BypassProbe:
    """One sibling / alternative-path breach predicate tested against every candidate patch."""

    bypass_id: str
    description: str
    breach_fn: Callable[[Dict[str, z3.ArithRef]], z3.BoolRef]
    path_kind: str = "sibling_entrypoint"


@dataclass
class SelfPlayRoundOutcome:
    """Result of testing one candidate defensive patch `P` against all bypasses & invariants."""

    round_index: int
    patch_id: str
    description: str
    guard_count: int
    patch_satisfiable: bool
    original_breach_eliminated: bool
    direct_bypass_witness: Dict[str, int] = field(default_factory=dict)
    sibling_bypasses: Dict[str, Dict[str, int]] = field(default_factory=dict)
    collateral_regressions: Dict[str, Dict[str, int]] = field(default_factory=dict)
    undecided_checks: List[str] = field(default_factory=list)
    clean_convergence: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class SelfPlayPatchReport:
    """Complete multi-round Z3 self-play report; serializes directly into `patch_self_play` receipts."""

    finding_id: str
    status: str  # "SELF_PLAY_CONVERGED" | "SELF_PLAY_PATCH_BROKEN" | "SELF_PLAY_UNRESOLVED" | "UNPATCHED_NOT_SAT"
    vacuity_checked: bool
    baseline_witness: Dict[str, int] = field(default_factory=dict)
    naive_patch_broken: bool = False
    minimal_patch_opens_collateral: bool = False
    surviving_bypasses_on_minimal: List[str] = field(default_factory=list)
    min_clean_guard_count: int = 1
    converged_patch_id: Optional[str] = None
    prior_receipt_ids: List[str] = field(default_factory=list)
    rounds: List[SelfPlayRoundOutcome] = field(default_factory=list)
    diagnostics: str = ""
    receipt_id: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema": "algevm.patch_self_play.v14_2",
            "finding_id": self.finding_id,
            "status": self.status,
            "vacuity_checked": self.vacuity_checked,
            "baseline_witness": dict(self.baseline_witness),
            "naive_patch_broken": self.naive_patch_broken,
            "minimal_patch_opens_collateral": self.minimal_patch_opens_collateral,
            "surviving_bypasses_on_minimal": list(self.surviving_bypasses_on_minimal),
            "min_clean_guard_count": self.min_clean_guard_count,
            "converged_patch_id": self.converged_patch_id,
            "prior_receipt_ids": list(self.prior_receipt_ids),
            "rounds": [r.to_dict() for r in self.rounds],
            "diagnostics": self.diagnostics,
        }


# ============================================================================
# 2. Wave-1 -> Wave-2 Target Mining Data Structures
# ============================================================================

@dataclass
class Wave2CompositionTarget:
    """One deterministically mined Wave-2 compositional escalation or patch-self-play lead."""

    target_id: str
    category: str  # "PATCH_BYPASS_SELF_PLAY" | "CROSS_PRIMITIVE_ESCALATION" | "UNSAMPLED_AXIS_ESCALATION"
    priority: int  # 1 = highest
    title: str
    source_receipt_ids: List[str] = field(default_factory=list)
    source_lemma_ids: List[str] = field(default_factory=list)
    seams_or_contracts: List[str] = field(default_factory=list)
    open_axes: List[str] = field(default_factory=list)
    objective: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _extract_model(model: z3.ModelRef, env: Dict[str, z3.ArithRef]) -> Dict[str, int]:
    out: Dict[str, int] = {}
    for k, var in env.items():
        val = model.eval(var, model_completion=True)
        try:
            out[k] = int(val.as_long())
        except Exception:
            out[k] = 0
    return out


# ============================================================================
# 3. CompositionalSelfPlayEngine
# ============================================================================

class CompositionalSelfPlayEngine:
    """
    Continuum V14.2 Wave-2 Compositional Socratic Self-Play Engine.

    Provides:
      - `run_patch_bypass_self_play(...)`: Z3 multi-round Prover-vs-Patcher co-evolution with
        3-check vacuity guard, sibling `BypassProbe` synthesis, secondary-invariant regression
        detection, and automatic SHA-256 `patch_self_play` receipt sealing.
      - `mine_wave2_targets(...)`: deterministic Wave-1 receipt + blackboard + `undersampled_absences`
        target miner for Wave-2 fan-out.
      - `render_wave2_briefs(...)`: generates defensive Wave-2 worker prompts forbidding Wave-1
        duplication and cleanliness claims.
    """

    @staticmethod
    def run_patch_bypass_self_play(
        *,
        finding_id: str,
        var_domains: Dict[str, Tuple[int, int]],
        base_constraints_fn: Callable[[Dict[str, z3.ArithRef]], List[z3.BoolRef]],
        original_breach_fn: Callable[[Dict[str, z3.ArithRef]], z3.BoolRef],
        candidate_patches: Sequence[CandidatePatch],
        bypass_probes: Sequence[BypassProbe] = (),
        secondary_invariant_breaches: Optional[Dict[str, Callable[[Dict[str, z3.ArithRef]], z3.BoolRef]]] = None,
        prior_receipt_ids: Sequence[str] = (),
        ledger: Optional[ReceiptLedger] = None,
        coverage: Optional[Sequence[AxisCoverage | Dict[str, Any]]] = None,
        timeout_ms: int = 3000,
    ) -> SelfPlayPatchReport:
        env = {k: z3.Int(k) for k in var_domains}
        dom_c = [z3.And(env[k] >= lo, env[k] <= hi) for k, (lo, hi) in var_domains.items()]
        base_c = list(base_constraints_fn(env))
        orig_breach = original_breach_fn(env)
        sec_map = dict(secondary_invariant_breaches or {})

        # Vacuity Check 1: base domain + protocol state constraints must be satisfiable alone!
        s_base = z3.Solver()
        s_base.set("timeout", timeout_ms)
        s_base.add(*dom_c, *base_c)
        if s_base.check() != z3.sat:
            rep = SelfPlayPatchReport(
                finding_id=finding_id,
                status="UNPATCHED_NOT_SAT",
                vacuity_checked=False,
                prior_receipt_ids=list(prior_receipt_ids),
                diagnostics=f"VACUOUS BASE MODEL: base constraints for {finding_id} are unsatisfiable.",
            )
            return CompositionalSelfPlayEngine._seal_if_ledger(rep, ledger, coverage)

        # Vacuity Check 2: unpatched original breach MUST be SAT (produces concrete baseline witness)
        s_orig = z3.Solver()
        s_orig.set("timeout", timeout_ms)
        s_orig.add(*dom_c, *base_c, orig_breach)
        orig_res = s_orig.check()
        if orig_res != z3.sat:
            rep = SelfPlayPatchReport(
                finding_id=finding_id,
                status="UNPATCHED_NOT_SAT",
                vacuity_checked=True,
                prior_receipt_ids=list(prior_receipt_ids),
                diagnostics=f"Baseline breach for {finding_id} returned {orig_res}; cannot run patch self-play.",
            )
            return CompositionalSelfPlayEngine._seal_if_ledger(rep, ledger, coverage)

        baseline_witness = _extract_model(s_orig.model(), env)

        ordered_patches = sorted(candidate_patches, key=lambda p: (int(p.guard_count), p.patch_id))
        rounds: List[SelfPlayRoundOutcome] = []
        min_clean = 99
        converged_patch_id: Optional[str] = None
        naive_broken = False
        minimal_collat = False
        minimal_bypasses: List[str] = []
        any_undecided = False

        min_guard_tier = int(ordered_patches[0].guard_count) if ordered_patches else 1

        for idx, patch in enumerate(ordered_patches, start=1):
            p_c = list(patch.patch_constraints_fn(env))
            undecided: List[str] = []
            direct_wit: Dict[str, int] = {}
            sib_bypasses: Dict[str, Dict[str, int]] = {}
            col_regs: Dict[str, Dict[str, int]] = {}

            # Vacuity Check 3: candidate patch must not brick the protocol (`dom ∧ base ∧ P` must be SAT)
            s_live = z3.Solver()
            s_live.set("timeout", timeout_ms)
            s_live.add(*dom_c, *base_c, *p_c)
            live_res = s_live.check()
            patch_sat = live_res == z3.sat
            if live_res == z3.unsat:
                col_regs["PATCH_VACUOUS_BRICKS_PROTOCOL"] = {}
            elif live_res == z3.unknown:
                undecided.append("patch_satisfiability")

            # Test A: Does patch eliminate the original breach?
            s_direct = z3.Solver()
            s_direct.set("timeout", timeout_ms)
            s_direct.add(*dom_c, *base_c, *p_c, orig_breach)
            d_res = s_direct.check()
            if d_res == z3.sat:
                direct_wit = _extract_model(s_direct.model(), env)
                orig_killed = False
            elif d_res == z3.unsat:
                orig_killed = True
            else:
                orig_killed = False
                undecided.append("original_breach")

            # Test B: Attack patch with every sibling BypassProbe (e.g. zero-fee path, alt entrypoint)
            for probe in bypass_probes:
                s_bp = z3.Solver()
                s_bp.set("timeout", timeout_ms)
                s_bp.add(*dom_c, *base_c, *p_c, probe.breach_fn(env))
                bp_res = s_bp.check()
                if bp_res == z3.sat:
                    sib_bypasses[probe.bypass_id] = _extract_model(s_bp.model(), env)
                elif bp_res == z3.unknown:
                    undecided.append(f"bypass:{probe.bypass_id}")

            # Test C: Attack patch for secondary-invariant collateral regressions
            for sname, sfn in sec_map.items():
                s_sec = z3.Solver()
                s_sec.set("timeout", timeout_ms)
                s_sec.add(*dom_c, *base_c, *p_c, sfn(env))
                sec_res = s_sec.check()
                if sec_res == z3.sat:
                    col_regs[sname] = _extract_model(s_sec.model(), env)
                elif sec_res == z3.unknown:
                    undecided.append(f"secondary:{sname}")

            clean = patch_sat and orig_killed and not sib_bypasses and not col_regs and not undecided
            if undecided:
                any_undecided = True

            if clean and int(patch.guard_count) < min_clean:
                min_clean = int(patch.guard_count)
                converged_patch_id = patch.patch_id

            # Record whether minimal/naive (1-guard or smallest-tier) patches were broken or regressed
            if int(patch.guard_count) <= max(1, min_guard_tier) and not clean:
                if not orig_killed or sib_bypasses or col_regs:
                    naive_broken = True
                if col_regs:
                    minimal_collat = True
                for b_id in sib_bypasses:
                    if b_id not in minimal_bypasses:
                        minimal_bypasses.append(b_id)
                if not orig_killed and "DIRECT_ORIGINAL_BYPASS" not in minimal_bypasses:
                    minimal_bypasses.append("DIRECT_ORIGINAL_BYPASS")

            rounds.append(
                SelfPlayRoundOutcome(
                    round_index=idx,
                    patch_id=patch.patch_id,
                    description=patch.description,
                    guard_count=int(patch.guard_count),
                    patch_satisfiable=patch_sat,
                    original_breach_eliminated=orig_killed,
                    direct_bypass_witness=direct_wit,
                    sibling_bypasses=sib_bypasses,
                    collateral_regressions=col_regs,
                    undecided_checks=undecided,
                    clean_convergence=clean,
                )
            )

        if converged_patch_id is not None:
            status = "SELF_PLAY_CONVERGED"
        elif any_undecided and not any(
            (not r.original_breach_eliminated or r.sibling_bypasses or r.collateral_regressions) for r in rounds
        ):
            status = "SELF_PLAY_UNRESOLVED"
            min_clean = max((int(p.guard_count) for p in ordered_patches), default=1) + 1
        else:
            status = "SELF_PLAY_PATCH_BROKEN"
            min_clean = max((int(p.guard_count) for p in ordered_patches), default=1) + 1

        diag = (
            f"SelfPlay[{finding_id}] -> {status}: rounds={len(rounds)}, "
            f"naive_patch_broken={naive_broken}, minimal_collat={minimal_collat}, "
            f"minimal_bypasses={minimal_bypasses}, min_clean_guards={min_clean}, "
            f"converged_patch={converged_patch_id}"
        )
        rep = SelfPlayPatchReport(
            finding_id=finding_id,
            status=status,
            vacuity_checked=True,
            baseline_witness=baseline_witness,
            naive_patch_broken=naive_broken,
            minimal_patch_opens_collateral=minimal_collat,
            surviving_bypasses_on_minimal=minimal_bypasses,
            min_clean_guard_count=min_clean,
            converged_patch_id=converged_patch_id,
            prior_receipt_ids=list(prior_receipt_ids),
            rounds=rounds,
            diagnostics=diag,
        )
        return CompositionalSelfPlayEngine._seal_if_ledger(rep, ledger, coverage)

    @staticmethod
    def _seal_if_ledger(
        rep: SelfPlayPatchReport,
        ledger: Optional[ReceiptLedger],
        coverage: Optional[Sequence[AxisCoverage | Dict[str, Any]]],
    ) -> SelfPlayPatchReport:
        if ledger is not None:
            payload = rep.to_dict()
            if coverage is not None:
                payload["coverage"] = [
                    c.to_dict() if isinstance(c, AxisCoverage) else dict(c) for c in coverage
                ]
            rec = ledger.emit("patch_self_play", payload)
            rep.receipt_id = str(rec["receipt_id"])
        return rep

    @staticmethod
    def mine_wave2_targets(
        manifold_dir: str | Path,
        *,
        max_cross_pairs: int = 8,
    ) -> List[Wave2CompositionTarget]:
        """
        Deterministically mine Wave-2 Compositional Socratic Escalation & Patch-Bypass Self-Play
        targets from Wave-1 artifacts on disk (`algevm_receipts/`, `blackboard.jsonl`, and
        `coverage.undersampled_receipts`). Zero LLM tokens spent.
        """
        base = Path(manifold_dir)
        valid, _ = load_and_verify_receipts(base)
        targets: List[Wave2CompositionTarget] = []
        seq = 0

        # Track which Wave-1 receipt IDs already underwent patch_self_play
        selfplayed_priors: Set[str] = set()
        for r in valid:
            if r.get("kind") == "patch_self_play":
                for pid in r.get("payload", {}).get("prior_receipt_ids") or []:
                    selfplayed_priors.add(str(pid))

        # Collect confirmed Wave-1 positive breach / anomaly receipts
        positive_kinds = {
            "composition", "desync_chain", "self_verify", "compositional_leak",
            "spec_diff_oracle", "shock_probe", "chc_spacer", "induction", "diff_calculus",
        }
        breach_recs: List[Dict[str, Any]] = []
        for r in valid:
            k = str(r.get("kind", ""))
            p = r.get("payload") or {}
            if k == "socratic" and p.get("kind") == "conjecture" and p.get("status") in ("REFUTED_EXPLOIT", "REFUTED_LATENT"):
                breach_recs.append(r)
            elif k in positive_kinds and not negative_verdicts(p):
                breach_recs.append(r)

        # Category 1: PATCH_BYPASS_SELF_PLAY on every Wave-1 breach lacking self-play verification
        for r in breach_recs:
            rid = str(r["receipt_id"])
            if rid in selfplayed_priors:
                continue
            p = r.get("payload") or {}
            label = (
                p.get("finding_id")
                or p.get("conjecture_id")
                or p.get("label")
                or p.get("title")
                or p.get("contract")
                or rid
            )
            contracts = []
            for key in ("contract", "target_contract", "seam", "seam_id"):
                if p.get(key):
                    contracts.append(str(p[key]))
            for t in p.get("targets") or []:
                contracts.append(str(t))
            seq += 1
            targets.append(
                Wave2CompositionTarget(
                    target_id=f"W2-SP-{seq:03d}",
                    category="PATCH_BYPASS_SELF_PLAY",
                    priority=1,
                    title=f"Attack minimal defensive patch for `{label}` ({r['kind']})",
                    source_receipt_ids=[rid],
                    seams_or_contracts=sorted(set(contracts))[:8],
                    objective=(
                        f"Draft the minimal 1-guard patch for Wave-1 hit `{rid}` and run "
                        f"`CompositionalSelfPlayEngine.run_patch_bypass_self_play(...)` against sibling "
                        f"entrypoints, zero-fee/alt paths, and secondary conservation/liveness invariants. "
                        f"Seal `patch_self_play` + receipt-backed `evaluate_mdl_from_receipts(...)`."
                    ),
                )
            )

        # Category 2A: CROSS_PRIMITIVE_ESCALATION from SharedLemmaBlackboard congruence collisions
        bb_path = base / "artifacts" / "blackboard.jsonl"
        if bb_path.exists():
            bb = SharedLemmaBlackboard(bb_path)
            for col in bb.congruence_close_and_detect_collisions():
                seq += 1
                targets.append(
                    Wave2CompositionTarget(
                        target_id=f"W2-COL-{seq:03d}",
                        category="CROSS_PRIMITIVE_ESCALATION",
                        priority=1,
                        title=f"Blackboard collision {col.collision_id} ({col.kind})",
                        source_lemma_ids=list(col.contributing_lemmas),
                        seams_or_contracts=sorted(set(col.seams_spanned + col.contracts_spanned)),
                        objective=(
                            f"Compose the emergent cross-seam collision `{col.summary}` into a unified "
                            f"multi-step Z3/EVM witness (`wave2_composition` receipt) and check whether "
                            f"combining seams {col.seams_spanned} breaks a global conservation law."
                        ),
                    )
                )

        # Category 2B: CROSS_PRIMITIVE_ESCALATION pairing distinct Wave-1 breaches across agents/seams
        paired = 0
        for i in range(len(breach_recs)):
            if paired >= max_cross_pairs:
                break
            ra = breach_recs[i]
            for j in range(i + 1, len(breach_recs)):
                if paired >= max_cross_pairs:
                    break
                rb = breach_recs[j]
                if ra.get("agent_id") == rb.get("agent_id") and ra.get("kind") == rb.get("kind"):
                    continue
                seq += 1
                paired += 1
                targets.append(
                    Wave2CompositionTarget(
                        target_id=f"W2-COMP-{seq:03d}",
                        category="CROSS_PRIMITIVE_ESCALATION",
                        priority=2,
                        title=f"Compose Wave-1 primitives `{ra['receipt_id']}` o `{rb['receipt_id']}`",
                        source_receipt_ids=[str(ra["receipt_id"]), str(rb["receipt_id"])],
                        seams_or_contracts=sorted(
                            {str(ra.get("agent_id", "")), str(rb.get("agent_id", ""))}
                        ),
                        objective=(
                            f"Test whether composing Wave-1 primitive `{ra['receipt_id']}` ({ra['kind']}) "
                            f"with `{rb['receipt_id']}` ({rb['kind']}) amplifies severity, bypasses a guard "
                            f"that held against each alone, or opens a cross-contract conservation break."
                        ),
                    )
                )

        # Category 3: UNSAMPLED_AXIS_ESCALATION directly from PR #6 `coverage.undersampled_receipts`
        unsampled = undersampled_receipts(valid)
        for axis, rids in sorted(unsampled.items(), key=lambda kv: (-len(kv[1]), kv[0])):
            if not rids:
                continue
            seq += 1
            targets.append(
                Wave2CompositionTarget(
                    target_id=f"W2-AXIS-{seq:03d}",
                    category="UNSAMPLED_AXIS_ESCALATION",
                    priority=2 if axis in ("time", "instance", "ordering", "market") else 3,
                    title=f"Close unsampled `{axis}` axis across {len(rids)} Wave-1 negative verdict(s)",
                    source_receipt_ids=list(rids[:12]),
                    open_axes=[axis],
                    objective=(
                        f"Wave-1 closed {len(rids)} absence receipt(s) without varying axis `{axis}` "
                        f"(sample: {rids[:5]}). Re-probe along `{axis}` (e.g. historical cadence logs for `time`, "
                        f"all factory clones for `instance`, callback/same-block sequences for `ordering`, "
                        f"extreme price/liquidity for `market`) and emit explicit `AxisCoverage` rows."
                    ),
                )
            )

        targets.sort(key=lambda t: (t.priority, t.target_id))
        return targets

    @staticmethod
    def render_wave2_briefs(
        targets: Sequence[Wave2CompositionTarget],
        *,
        target_name: str,
        manifold_dir: str,
        snapshot_path: str = "",
        max_workers: int = 4,
    ) -> List[Dict[str, Any]]:
        """Partition mined Wave-2 targets into parallel defensive Wave-2 worker briefs."""
        if not targets:
            return []
        n_workers = max(1, min(int(max_workers), len(targets)))
        buckets: List[List[Wave2CompositionTarget]] = [[] for _ in range(n_workers)]
        for idx, t in enumerate(targets):
            buckets[idx % n_workers].append(t)

        briefs: List[Dict[str, Any]] = []
        for idx, bucket in enumerate(buckets, start=1):
            agent_id = f"wave2-selfplay-{idx:02d}"
            lines = [
                f"You are Continuum V14.2 Wave-2 Compositional Self-Play Specialist (role='cross_seam_collider', agent_id='{agent_id}') for {target_name}.",
                f"Manifold: `{manifold_dir}` | Snapshot: `{snapshot_path or '<offline snapshot>'}`.",
                "STRICT WAVE-2 LAWS:",
                "1. DO NOT re-report standalone Wave-1 findings. Every Wave-2 claim MUST either (a) break/regress a minimal patch via `run_patch_bypass_self_play`, (b) compose >=2 Wave-1 primitives into a higher-severity or multi-seam break (`wave2_composition`), or (c) break an unsampled Wave-1 axis.",
                "2. Seal every mathematical-moat claim through `session.evaluate_mdl_from_receipts(...)` (unbacked string claims are rejected by `V14_UNBACKED_MDL_MATH_CLAIM`).",
                "3. Cleanliness claims (`PROVED_SOUND`, `CLEAN`, `SAFE`, `fast_kill`) remain FORBIDDEN (`V14_CLEANLINESS_CLAIM_FORBIDDEN`). Record bounded negative outcomes with explicit `AxisCoverage` rows.",
                "",
                "ASSIGNED WAVE-2 TARGETS:",
            ]
            for t in bucket:
                lines.append(
                    f"- [{t.target_id} | {t.category} | P{t.priority}] {t.title}\n"
                    f"  Sources: receipts={t.source_receipt_ids[:6]}, lemmas={t.source_lemma_ids[:6]}, open_axes={t.open_axes}\n"
                    f"  Objective: {t.objective}"
                )
            briefs.append(
                {
                    "agent_id": agent_id,
                    "role": "cross_seam_collider",
                    "target_ids": [t.target_id for t in bucket],
                    "prompt": "\n".join(lines),
                }
            )
        return briefs
