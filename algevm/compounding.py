"""
algevm.compounding — Phase IV & V Continuity, Self-Play, and Multi-Resolution Abstraction:
  - Upgrade #11: PatchSurvivalAnalyzer (Reshaped deterministic Z3 Prover-vs-Patcher co-evolution)
  - Upgrade #12: InvariantRedTeamer (Adversarial falsification of auto-mined invariants)
  - Upgrade #16: StandingInvariantMonitor (Persistent live-state armed-region drift monitor)
  - Upgrade #18: UCB1SeamPolicy (Reshaped contextual UCB1 bandit over op compositions)
  - Upgrade #19: AbstractionLadder (4-level coarsen/refine witness transport across abstractions)
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import json
import math
from pathlib import Path
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

import z3


# ============================================================================
# 1. Upgrade #11 — Deterministic Z3 Patch Survival Analyzer (Reshaped Co-Evolution)
# ============================================================================

@dataclass
class CandidatePatch:
    """One minimal defensive repair candidate tested in Z3 against breach + secondary invariants."""
    patch_id: str
    description: str
    guard_count: int  # 1 = single local require/clamp; 2+ = multi-contract / architectural redesign
    patch_constraints_fn: Callable[[Dict[str, z3.ArithRef]], List[z3.BoolRef]]


@dataclass
class PatchTestOutcome:
    patch_id: str
    description: str
    guard_count: int
    eliminates_original_breach: bool
    collateral_breaks: List[str]
    clean_fix: bool  # eliminates original breach AND causes zero collateral breaks!


@dataclass
class PatchSurvivalReport:
    finding_id: str
    min_clean_guard_count: int          # Feeds directly into MDLNoveltyGate.patch_locality_guards!
    minimal_patch_opens_collateral: bool
    structurally_architectural: bool    # True if NO 1-guard clean patch exists!
    outcomes: List[PatchTestOutcome] = field(default_factory=list)
    diagnostics: str = ""


class PatchSurvivalAnalyzer:
    """
    Upgrade #11 (Reshaped): Instead of fragile LLM Solidity patching loops, deterministically
    evaluates candidate minimal patches directly in Z3 against:
      1. The original breach predicate (must flip SAT -> UNSAT), AND
      2. Secondary protocol invariants (e.g., emergency withdrawal liveness, conservation,
         fair fee accounting — checking whether a naive 1-line fix opens a collateral break!).

    Directly supplies verified `(patch_locality_guards, patch_opens_collateral_break)` to
    `MDLNoveltyGate` (#6/#27/#29) so deep-proof / 1-line-fix dupes are caught mathematically!
    """

    @staticmethod
    def analyze(
        *,
        finding_id: str,
        var_domains: Dict[str, Tuple[int, int]],
        base_constraints_fn: Callable[[Dict[str, z3.ArithRef]], List[z3.BoolRef]],
        breach_fn: Callable[[Dict[str, z3.ArithRef]], z3.BoolRef],
        candidate_patches: Sequence[CandidatePatch],
        secondary_invariant_breaches: Optional[Dict[str, Callable[[Dict[str, z3.ArithRef]], z3.BoolRef]]] = None,
        timeout_ms: int = 3000,
    ) -> PatchSurvivalReport:
        env = {k: z3.Int(k) for k in var_domains}
        dom_c = [z3.And(env[k] >= lo, env[k] <= hi) for k, (lo, hi) in var_domains.items()]
        base_c = base_constraints_fn(env)
        orig_breach = breach_fn(env)
        sec_map = dict(secondary_invariant_breaches or {})

        outcomes: List[PatchTestOutcome] = []
        min_clean = 99
        min_patch_collateral = False

        for patch in sorted(candidate_patches, key=lambda p: p.guard_count):
            p_c = patch.patch_constraints_fn(env)

            # Check 1: Does patch kill original breach?
            s1 = z3.Solver()
            s1.set("timeout", timeout_ms)
            s1.add(*dom_c, *base_c, *p_c, orig_breach)
            killed = s1.check() == z3.unsat

            # Check 2: Does patch introduce any collateral break in secondary invariants?
            col_breaks: List[str] = []
            for sname, sbreach_fn in sec_map.items():
                s2 = z3.Solver()
                s2.set("timeout", timeout_ms)
                s2.add(*dom_c, *base_c, *p_c, sbreach_fn(env))
                if s2.check() == z3.sat:
                    col_breaks.append(sname)

            clean = killed and (len(col_breaks) == 0)
            if clean:
                min_clean = min(min_clean, patch.guard_count)
            elif killed and col_breaks and patch.guard_count == 1:
                min_patch_collateral = True

            outcomes.append(
                PatchTestOutcome(
                    patch_id=patch.patch_id,
                    description=patch.description,
                    guard_count=patch.guard_count,
                    eliminates_original_breach=killed,
                    collateral_breaks=col_breaks,
                    clean_fix=clean,
                )
            )

        if min_clean == 99:
            min_clean = max((p.guard_count for p in candidate_patches), default=2) + 1

        arch = (min_clean >= 2) or min_patch_collateral
        return PatchSurvivalReport(
            finding_id=finding_id,
            min_clean_guard_count=min_clean,
            minimal_patch_opens_collateral=min_patch_collateral,
            structurally_architectural=arch,
            outcomes=outcomes,
            diagnostics=(
                f"PatchSurvival[{finding_id}]: min_clean_guards={min_clean}, "
                f"1-guard_collateral={min_patch_collateral}, architectural={arch}"
            ),
        )


# ============================================================================
# 2. Upgrade #12 — Adversarial Invariant Red-Teamer
# ============================================================================

@dataclass
class InvariantRedTeamVerdict:
    invariant_name: str
    status: str  # "BATTLE_TESTED_INDUCTIVE" | "SPURIOUS_BENIGN_VIOLATION" | "REAL_ECONOMIC_BREACH" | "UNKNOWN"
    failing_transition: str = ""
    witness: Dict[str, Any] = field(default_factory=dict)
    diagnostics: str = ""


class InvariantRedTeamer:
    """
    Upgrade #12: Adversarially attacks auto-mined candidate invariants BEFORE they enter the
    protocol spec. Separates:
      - `SPURIOUS_BENIGN_VIOLATION`: a benign transition breaks the candidate invariant with
        ZERO economic harm (so the invariant was an over-fitted hallucination — discard it!).
      - `REAL_ECONOMIC_BREACH`: a transition breaks the invariant AND causes positive harm!
      - `BATTLE_TESTED_INDUCTIVE`: consecution holds (`I(S) ^ T(S,S') -> I(S')` is UNSAT on negation).
    """

    @staticmethod
    def red_team_invariant(
        *,
        invariant_name: str,
        state_domains: Dict[str, Tuple[int, int]],
        invariant_fn: Callable[[Dict[str, z3.ArithRef]], z3.BoolRef],
        transitions: Sequence[Tuple[str, Callable[[Dict[str, z3.ArithRef]], Tuple[Dict[str, z3.ArithRef], z3.ArithRef, List[z3.BoolRef]]]]],
        timeout_ms: int = 3000,
    ) -> InvariantRedTeamVerdict:
        """
        Each transition `(name, fn)` maps `s0 -> (s1, economic_harm_expr, guards)`.
        """
        s0 = {k: z3.Int(f"rt0_{k}") for k in state_domains}
        dom = [z3.And(s0[k] >= lo, s0[k] <= hi) for k, (lo, hi) in state_domains.items()]

        for tname, tfn in transitions:
            s1, harm, guards = tfn(dict(s0))

            # First check: can this transition break I(S1) with ZERO economic harm (harm <= 0)?
            # If YES -> the candidate invariant is SPURIOUS (fires on benign activity)!
            s_benign = z3.Solver()
            s_benign.set("timeout", timeout_ms)
            s_benign.add(*dom, invariant_fn(s0), *guards, z3.Not(invariant_fn(s1)), harm <= 0)
            if s_benign.check() == z3.sat:
                m = s_benign.model()
                wit = {k: m.eval(s0[k], model_completion=True).as_long() for k in state_domains}
                return InvariantRedTeamVerdict(
                    invariant_name=invariant_name,
                    status="SPURIOUS_BENIGN_VIOLATION",
                    failing_transition=tname,
                    witness=wit,
                    diagnostics=f"SPURIOUS: benign tx `{tname}` breaks `{invariant_name}` with harm <= 0 at {wit}",
                )

            # Second check: can this transition break I(S1) WITH positive economic harm (harm > 0)?
            s_harm = z3.Solver()
            s_harm.set("timeout", timeout_ms)
            s_harm.add(*dom, invariant_fn(s0), *guards, z3.Not(invariant_fn(s1)), harm > 0)
            if s_harm.check() == z3.sat:
                m = s_harm.model()
                wit = {k: m.eval(s0[k], model_completion=True).as_long() for k in state_domains}
                return InvariantRedTeamVerdict(
                    invariant_name=invariant_name,
                    status="REAL_ECONOMIC_BREACH",
                    failing_transition=tname,
                    witness=wit,
                    diagnostics=f"REAL_BREACH: `{tname}` breaks `{invariant_name}` with harm={m.eval(harm, model_completion=True)} at {wit}",
                )

        return InvariantRedTeamVerdict(
            invariant_name=invariant_name,
            status="BATTLE_TESTED_INDUCTIVE",
            diagnostics=f"IND_PROVED: `{invariant_name}` survived all {len(transitions)} transitions.",
        )


# ============================================================================
# 3. Upgrade #16 — Standing Protocol Invariant & Armed-Region Drift Monitor
# ============================================================================

@dataclass
class MonitorSnapshotAlert:
    protocol: str
    block_number: int
    rule_id: str
    status: str  # "ARMED_NOW" | "DRIFT_CLOSING_IN" | "STABLE"
    prev_distance: Optional[float]
    curr_distance: float
    delta_distance: float
    message: str
    timestamp: float = field(default_factory=time.time)


class StandingInvariantMonitor:
    """
    Upgrade #16: Persists standing protocol invariant / armed-region distance metrics across
    blocks and emits alerts ONLY when live state drifts toward (or enters) an armed region!
    """

    def __init__(self, state_path: Optional[Path] = None):
        self.state_path = Path(state_path) if state_path else None
        self._history: Dict[str, List[Dict[str, Any]]] = {}  # key = f"{protocol}:{rule_id}"
        if self.state_path and self.state_path.exists():
            self._history = json.loads(self.state_path.read_text(encoding="utf-8"))

    def _save(self) -> None:
        if not self.state_path:
            return
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        self.state_path.write_text(json.dumps(self._history, indent=2), encoding="utf-8")

    def evaluate_block_snapshot(
        self,
        *,
        protocol: str,
        rule_id: str,
        block_number: int,
        snapshot: Dict[str, Any],
        distance_to_armed_fn: Callable[[Dict[str, Any]], float],
        drift_alert_threshold: float = 0.25,
    ) -> MonitorSnapshotAlert:
        key = f"{protocol}:{rule_id}"
        hist = self._history.setdefault(key, [])
        curr_dist = max(0.0, float(distance_to_armed_fn(snapshot)))
        prev_dist = float(hist[-1]["distance"]) if hist else None
        delta = (curr_dist - prev_dist) if prev_dist is not None else 0.0

        if curr_dist <= 1e-12:
            status = "ARMED_NOW"
            msg = f"CRITICAL DRIFT: {key} entered ARMED REGION at block {block_number} (distance=0.0)!"
        elif prev_dist is not None and delta < 0.0 and curr_dist <= drift_alert_threshold:
            status = "DRIFT_CLOSING_IN"
            msg = f"WARNING: {key} drifting toward armed region ({prev_dist:.4f} -> {curr_dist:.4f}) at block {block_number}."
        else:
            status = "STABLE"
            msg = f"STABLE: {key} distance={curr_dist:.4f} at block {block_number}."

        hist.append({"block": block_number, "distance": curr_dist, "status": status})
        self._save()
        return MonitorSnapshotAlert(
            protocol=protocol,
            block_number=block_number,
            rule_id=rule_id,
            status=status,
            prev_distance=prev_dist,
            curr_distance=curr_dist,
            delta_distance=delta,
            message=msg,
        )


# ============================================================================
# 4. Upgrade #18 — Contextual UCB1 Seam Exploration Policy (Reshaped)
# ============================================================================

@dataclass
class SeamArmStats:
    arm_id: str
    pulls: int = 0
    total_reward: float = 0.0
    coupling_prior: float = 0.0  # cross-contract / multi-seam structural coupling prior in [0, 1]


class UCB1SeamPolicy:
    """
    Upgrade #18 (Reshaped from speculative neural policy to zero-overfit contextual UCB1):
    Learns across runs which op-composition / seam signatures yield high MDL-grounded reward
    (`MDLNoveltyGate.reward_signal(...)`), balancing exploitation of proven deep-moat families
    against exploration of untried cross-contract couplings.
    """

    def __init__(self, policy_path: Optional[Path] = None, exploration_c: float = 1.414, coupling_weight: float = 0.6):
        self.policy_path = Path(policy_path) if policy_path else None
        self.exploration_c = float(exploration_c)
        self.coupling_weight = float(coupling_weight)
        self.arms: Dict[str, SeamArmStats] = {}
        self.total_pulls: int = 0
        if self.policy_path and self.policy_path.exists():
            self._load()

    def _load(self) -> None:
        raw = json.loads(self.policy_path.read_text(encoding="utf-8"))
        self.total_pulls = int(raw.get("total_pulls", 0))
        for aid, st in raw.get("arms", {}).items():
            self.arms[aid] = SeamArmStats(**st)

    def save(self) -> None:
        if not self.policy_path:
            return
        self.policy_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "total_pulls": self.total_pulls,
            "arms": {k: asdict(v) for k, v in self.arms.items()},
        }
        self.policy_path.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")

    def register_arm(self, arm_id: str, coupling_prior: float = 0.0) -> None:
        if arm_id not in self.arms:
            self.arms[arm_id] = SeamArmStats(arm_id=arm_id, coupling_prior=max(0.0, min(1.0, coupling_prior)))
        else:
            self.arms[arm_id].coupling_prior = max(0.0, min(1.0, coupling_prior))

    def record_outcome(self, arm_id: str, mdl_reward: float, coupling_prior: float = 0.0) -> None:
        self.register_arm(arm_id, coupling_prior=coupling_prior)
        arm = self.arms[arm_id]
        arm.pulls += 1
        arm.total_reward += float(mdl_reward)
        self.total_pulls += 1
        self.save()

    def score_arm(self, arm_id: str) -> float:
        arm = self.arms[arm_id]
        mean = (arm.total_reward / arm.pulls) if arm.pulls > 0 else 0.5
        bonus = self.exploration_c * math.sqrt(math.log(self.total_pulls + 2.0) / (arm.pulls + 1.0))
        return mean + bonus + self.coupling_weight * arm.coupling_prior

    def rank_candidates(self, arm_ids: Optional[Sequence[str]] = None) -> List[Tuple[str, float]]:
        ids = list(arm_ids) if arm_ids is not None else list(self.arms.keys())
        scored = [(aid, round(self.score_arm(aid), 4)) for aid in ids if aid in self.arms]
        scored.sort(key=lambda kv: -kv[1])
        return scored


# ============================================================================
# 5. Upgrade #19 — Multi-Resolution Abstraction Ladder
# ============================================================================

@dataclass
class LadderLevelResult:
    level_name: str  # "L0_ECONOMIC_OBSERVABLE" | "L1_ALGEBRAIC_SUMMARY" | "L2_IR_SSA" | "L3_CONCRETE_BYTECODE"
    breach_found: bool
    witness: Dict[str, Any] = field(default_factory=dict)
    elapsed_ms: float = 0.0
    note: str = ""


@dataclass
class AbstractionLadderReport:
    predicate_name: str
    classification: str  # "CONFIRMED_ACROSS_ALL_LEVELS" | "BYTECODE_ONLY_SUBTLE_BUG" | "SPURIOUS_COARSE_OVERAPPROX" | "SOUND_ALL_LEVELS"
    level_results: List[LadderLevelResult] = field(default_factory=list)
    confirmed_witness: Dict[str, Any] = field(default_factory=dict)
    diagnostics: str = ""


class AbstractionLadder:
    """
    Upgrade #19: Runs the SAME breach predicate across escalating abstraction resolutions:
      L0 (Economic Observable) -> L1 (Algebraic Summary) -> L2 (IR/SSA) -> L3 (Concrete Bytecode)
    and moves witnesses DOWN to reject coarse over-approximations (`SPURIOUS_COARSE_OVERAPPROX`)
    or UP when a concrete/bytecode bug was invisible to coarse summaries (`BYTECODE_ONLY_SUBTLE_BUG`)!
    """

    @staticmethod
    def run_ladder(
        *,
        predicate_name: str,
        level_checkers: Sequence[Tuple[str, Callable[[Optional[Dict[str, Any]]], Tuple[bool, Dict[str, Any], str]]]],
    ) -> AbstractionLadderReport:
        """
        Each entry in `level_checkers` is `(level_name, checker_fn)` ordered COARSEST -> FINEST.
        `checker_fn(seeded_witness_or_None) -> (breach_found, witness_dict, note)`.
        """
        results: List[LadderLevelResult] = []
        carried_witness: Optional[Dict[str, Any]] = None

        for lname, fn in level_checkers:
            t0 = time.perf_counter()
            ok, wit, note = fn(carried_witness)
            ms = (time.perf_counter() - t0) * 1000.0
            results.append(LadderLevelResult(level_name=lname, breach_found=ok, witness=wit, elapsed_ms=ms, note=note))
            if ok and wit:
                carried_witness = wit

        if not results:
            return AbstractionLadderReport(predicate_name=predicate_name, classification="SOUND_ALL_LEVELS")

        coarse_hit = results[0].breach_found
        finest_hit = results[-1].breach_found

        if finest_hit and coarse_hit:
            cls = "CONFIRMED_ACROSS_ALL_LEVELS"
            diag = f"Witness confirmed from coarsest `{results[0].level_name}` down to finest `{results[-1].level_name}`."
        elif finest_hit and not coarse_hit:
            cls = "BYTECODE_ONLY_SUBTLE_BUG"
            diag = (
                f"HIGH-MOAT ABSTRACTION GAP: invisible at coarse `{results[0].level_name}` "
                f"but proved real at finest `{results[-1].level_name}`!"
            )
        elif coarse_hit and not finest_hit:
            cls = "SPURIOUS_COARSE_OVERAPPROX"
            diag = (
                f"Coarse `{results[0].level_name}` hallucinated breach that disappeared at "
                f"finest `{results[-1].level_name}` — refine coarse summary!"
            )
        else:
            cls = "SOUND_ALL_LEVELS"
            diag = "No breach detected at any abstraction level."

        return AbstractionLadderReport(
            predicate_name=predicate_name,
            classification=cls,
            level_results=results,
            confirmed_witness=results[-1].witness if finest_hit else {},
            diagnostics=diag,
        )
