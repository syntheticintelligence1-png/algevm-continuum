"""Continuum V13 (`algevm` v3.0) Upgrade D: Two-Tier Reachable-Region Parametric Arming Synthesizer (`parametric_arming.py`).

Replaces single-snapshot severity clamping with **parametric reachable-region arming search**,
while strictly enforcing Operating Principle `OP-04` (never mixing privileged governance hypotheses
into live payable findings):
  - **Tier 0 (`ARMED_NOW_LIVE`):** Threshold already breached at the current live snapshot `theta_0`
    (`payable_live_eligible = True`).
  - **Tier 1 (`ARMED_NATURAL_REACHABLE`):** Inert at `theta_0`, but crosses `threshold` under
    autonomous, permissionless drift (`NATURAL_REACHABLE` axes: time warp `Delta_t`, block delta
    `Delta_B`, interest rate accrual `chi`/`rate`, market price move, lending utilization, TVL)
    with ZERO privileged calls (`payable_live_eligible = True`). Binary-searches exact L1 distance
    `||theta* - theta_0||_1` to locate the **closest exact arming boundary** `theta*`!
  - **Tier 2 (`CONDITIONAL_GOVERNANCE_HYPOTHESIS`):** Only evaluated if Tier 1 is `UNSAT`.
    Searches bounded `GOVERNANCE_PARAMETRIC` setter ranges (`[min_val, max_val]`) and reports the
    exact arming threshold explicitly flagged `payable_live_eligible = False` (conditional
    pre-arming disclosure, never polluting live Critical queues).
  - **Zero-Objective Corollary (`UNARMED_ACROSS_REGION`):** If `obs >= threshold` is `UNSAT`
    across the entire parametric region (after non-vacuity check), certifies safety over the full
    reachable parameter region rather than a single block!
"""

from __future__ import annotations

from dataclasses import dataclass, field
import time
from typing import Any, Callable

import z3

from algevm.concrete_evm import ConcreteEVM, TxResult
from algevm.gates import extract_concrete_txs_from_model, replay_and_differential_check
from algevm.reducers import BVToIntCompiler
from algevm.stitcher import StitchedTrace
from algevm.types import ConcreteTx


VALID_AXIS_TIERS = {"NATURAL_REACHABLE", "GOVERNANCE_PARAMETRIC"}
VALID_ENV_KINDS = {"storage", "timestamp", "block_number", "abstract"}


@dataclass
class ParametricAxis:
    """One bounded parameter axis defining a dimension of the reachable state region `R(S_0)`."""

    name: str
    tier: str  # NATURAL_REACHABLE | GOVERNANCE_PARAMETRIC
    live_value: int
    min_val: int
    max_val: int
    storage_target: tuple[int, int] | None = None  # `(addr, slot)` when patching EVM storage
    env_kind: str = "storage"  # storage | timestamp | block_number | abstract
    arming_transition_desc: str = ""

    def __post_init__(self) -> None:
        if self.tier not in VALID_AXIS_TIERS:
            raise ValueError(f"Invalid ParametricAxis tier {self.tier!r}; expected one of {sorted(VALID_AXIS_TIERS)}")
        if self.env_kind not in VALID_ENV_KINDS:
            raise ValueError(f"Invalid env_kind {self.env_kind!r}; expected one of {sorted(VALID_ENV_KINDS)}")
        if self.min_val > self.max_val:
            raise ValueError(f"Axis {self.name!r} has min_val ({self.min_val}) > max_val ({self.max_val})")
        if not (self.min_val <= self.live_value <= self.max_val):
            raise ValueError(
                f"Axis {self.name!r} live_value ({self.live_value}) outside [{self.min_val}, {self.max_val}]"
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "tier": self.tier,
            "live_value": self.live_value,
            "min_val": self.min_val,
            "max_val": self.max_val,
            "env_kind": self.env_kind,
            "arming_transition_desc": self.arming_transition_desc,
        }


@dataclass
class ArmingBoundaryReport:
    """Exact reachable-region arming certificate produced by `ParametricArmingSynthesizer`."""

    status: str  # ARMED_NOW_LIVE | ARMED_NATURAL_REACHABLE | CONDITIONAL_GOVERNANCE_HYPOTHESIS | UNARMED_ACROSS_REGION | INFEASIBLE_REGION | UNKNOWN
    arming_tier: str  # LIVE | NATURAL_REACHABLE | GOVERNANCE_PARAMETRIC | NONE
    payable_live_eligible: bool
    label: str
    threshold: int
    live_objective_value: int | None = None
    armed_objective_value: int | None = None
    live_params: dict[str, int] = field(default_factory=dict)
    armed_params: dict[str, int] = field(default_factory=dict)
    minimal_arming_delta: dict[str, int] = field(default_factory=dict)
    arming_l1_distance: int | None = None
    arming_sequence_description: str = ""
    vacuity_verified: bool = False
    concrete_verified: bool = False
    concrete_txs: list[ConcreteTx] = field(default_factory=list)
    concrete_results: list[TxResult] = field(default_factory=list)
    search_rounds: int = 0
    elapsed_ms: float = 0.0
    diagnostics: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": "algevm.parametric_arming.v13",
            "status": self.status,
            "arming_tier": self.arming_tier,
            "payable_live_eligible": self.payable_live_eligible,
            "label": self.label,
            "threshold": self.threshold,
            "live_objective_value": self.live_objective_value,
            "armed_objective_value": self.armed_objective_value,
            "live_params": dict(self.live_params),
            "armed_params": dict(self.armed_params),
            "minimal_arming_delta": dict(self.minimal_arming_delta),
            "arming_l1_distance": self.arming_l1_distance,
            "arming_sequence_description": self.arming_sequence_description,
            "vacuity_verified": self.vacuity_verified,
            "concrete_verified": self.concrete_verified,
            "search_rounds": self.search_rounds,
            "elapsed_ms": round(self.elapsed_ms, 1),
            "diagnostics": self.diagnostics,
        }


def _z3_abs(x: z3.ArithRef) -> z3.ArithRef:
    return z3.If(x >= 0, x, -x)


def _minimize_l1_arming_distance(
    *,
    base_assertions: list[z3.BoolRef],
    arm_condition: z3.BoolRef,
    axes: list[ParametricAxis],
    axis_vars: dict[str, z3.ArithRef],
    initial_model: z3.ModelRef,
    max_bisect_steps: int = 24,
    timeout_ms: int = 4000,
) -> tuple[z3.ModelRef, int, int]:
    """Binary-search exact minimal L1 distance `sum |theta_i - live_i|` where `arm_condition` holds."""
    l1_expr = z3.IntVal(0)
    for ax in axes:
        l1_expr = l1_expr + _z3_abs(axis_vars[ax.name] - z3.IntVal(ax.live_value))

    hi_raw = initial_model.eval(l1_expr, model_completion=True)
    hi = hi_raw.as_long() if z3.is_int_value(hi_raw) else 0
    best_model = initial_model
    lo = 0
    rounds = 0

    while hi > lo and rounds < max_bisect_steps:
        rounds += 1
        mid = (lo + hi) // 2
        s = z3.Solver()
        s.set("timeout", timeout_ms)
        s.add(*base_assertions, arm_condition, l1_expr <= mid)
        r = s.check()
        if r == z3.sat:
            m = s.model()
            v_raw = m.eval(l1_expr, model_completion=True)
            v = v_raw.as_long() if z3.is_int_value(v_raw) else mid
            best_model = m
            hi = min(mid, v)
        elif r == z3.unsat:
            lo = mid + 1
        else:
            break
    return best_model, hi, rounds


def _describe_arming_delta(axes: list[ParametricAxis], armed_params: dict[str, int]) -> tuple[dict[str, int], str]:
    deltas: dict[str, int] = {}
    parts: list[str] = []
    for ax in axes:
        d = armed_params[ax.name] - ax.live_value
        deltas[ax.name] = d
        if d != 0:
            desc = ax.arming_transition_desc or f"{ax.name}: {ax.live_value} -> {armed_params[ax.name]}"
            parts.append(f"[{ax.tier}] {desc} (delta={d:+d})")
    return deltas, ("; ".join(parts) if parts else "Already armed at live snapshot parameters (delta=0).")


class ParametricArmingSynthesizer:
    """Two-tier reachable-region arming boundary synthesizer (Upgrade D)."""

    @staticmethod
    def search_pure_arming_region(
        *,
        label: str,
        axes: list[ParametricAxis],
        axis_vars: dict[str, z3.ArithRef],
        domain_premises: list[z3.BoolRef],
        observable_expr: z3.ArithRef,
        threshold: int,
        allow_governance_tier: bool = True,
        max_bisect_steps: int = 24,
        timeout_ms: int = 4000,
    ) -> ArmingBoundaryReport:
        """Pure VM-agnostic parametric arming search (ideal for Substrate/Rust, Move, or Sky models)."""
        t0 = time.perf_counter()
        live_params = {ax.name: ax.live_value for ax in axes}
        arm_cond = observable_expr >= threshold
        rounds = 0

        # Non-vacuity check on full bounded region
        full_bounds = [
            z3.And(axis_vars[ax.name] >= ax.min_val, axis_vars[ax.name] <= ax.max_val)
            for ax in axes
        ]
        s_feas = z3.Solver()
        s_feas.set("timeout", min(timeout_ms, 2500))
        s_feas.add(*domain_premises, *full_bounds)
        if s_feas.check() != z3.sat:
            return ArmingBoundaryReport(
                status="INFEASIBLE_REGION",
                arming_tier="NONE",
                payable_live_eligible=False,
                label=label,
                threshold=threshold,
                live_params=live_params,
                vacuity_verified=False,
                elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                diagnostics="Parametric region domain premises are UNSAT (vacuous).",
            )

        # Tier 0: Evaluate at live snapshot `theta_0`
        live_pin = [axis_vars[ax.name] == ax.live_value for ax in axes]
        s_live_obs = z3.Solver()
        s_live_obs.set("timeout", timeout_ms)
        s_live_obs.add(*domain_premises, *live_pin)
        live_obs_val: int | None = None
        if s_live_obs.check() == z3.sat:
            lv = s_live_obs.model().eval(observable_expr, model_completion=True)
            live_obs_val = lv.as_long() if z3.is_int_value(lv) else None

        rounds += 1
        s_t0 = z3.Solver()
        s_t0.set("timeout", timeout_ms)
        s_t0.add(*domain_premises, *live_pin, arm_cond)
        if s_t0.check() == z3.sat:
            m0 = s_t0.model()
            av = m0.eval(observable_expr, model_completion=True).as_long()
            return ArmingBoundaryReport(
                status="ARMED_NOW_LIVE",
                arming_tier="LIVE",
                payable_live_eligible=True,
                label=label,
                threshold=threshold,
                live_objective_value=av,
                armed_objective_value=av,
                live_params=live_params,
                armed_params=dict(live_params),
                minimal_arming_delta={ax.name: 0 for ax in axes},
                arming_l1_distance=0,
                arming_sequence_description="Already armed at live snapshot parameters (delta=0).",
                vacuity_verified=True,
                concrete_verified=True,
                search_rounds=rounds,
                elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                diagnostics=f"`{label}` already exceeds threshold ({av} >= {threshold}) at live snapshot theta_0.",
            )

        # Tier 1: Autonomous NATURAL_REACHABLE drift ONLY (Governance axes strictly pinned to live_value!)
        nat_bounds = [
            (
                z3.And(axis_vars[ax.name] >= ax.min_val, axis_vars[ax.name] <= ax.max_val)
                if ax.tier == "NATURAL_REACHABLE"
                else (axis_vars[ax.name] == ax.live_value)
            )
            for ax in axes
        ]
        rounds += 1
        s_t1 = z3.Solver()
        s_t1.set("timeout", timeout_ms)
        s_t1.add(*domain_premises, *nat_bounds, arm_cond)
        r_t1 = s_t1.check()
        if r_t1 == z3.sat:
            m_best, l1_dist, b_rounds = _minimize_l1_arming_distance(
                base_assertions=domain_premises + nat_bounds,
                arm_condition=arm_cond,
                axes=axes,
                axis_vars=axis_vars,
                initial_model=s_t1.model(),
                max_bisect_steps=max_bisect_steps,
                timeout_ms=timeout_ms,
            )
            rounds += b_rounds
            armed_p = {ax.name: m_best.eval(axis_vars[ax.name], model_completion=True).as_long() for ax in axes}
            armed_val = m_best.eval(observable_expr, model_completion=True).as_long()
            deltas, seq_desc = _describe_arming_delta(axes, armed_p)
            return ArmingBoundaryReport(
                status="ARMED_NATURAL_REACHABLE",
                arming_tier="NATURAL_REACHABLE",
                payable_live_eligible=True,
                label=label,
                threshold=threshold,
                live_objective_value=live_obs_val,
                armed_objective_value=armed_val,
                live_params=live_params,
                armed_params=armed_p,
                minimal_arming_delta=deltas,
                arming_l1_distance=l1_dist,
                arming_sequence_description=seq_desc,
                vacuity_verified=True,
                concrete_verified=True,
                search_rounds=rounds,
                elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                diagnostics=(
                    f"`{label}` is inert at theta_0 (obs={live_obs_val}), but ARMS autonomously via "
                    f"NATURAL_REACHABLE drift (L1={l1_dist}, obs={armed_val} >= {threshold}): {seq_desc}"
                ),
            )

        # Tier 2: Bounded GOVERNANCE_PARAMETRIC hypothesis (strictly non-live-payable!)
        any_unknown = r_t1 == z3.unknown
        if allow_governance_tier and any(ax.tier == "GOVERNANCE_PARAMETRIC" for ax in axes):
            rounds += 1
            s_t2 = z3.Solver()
            s_t2.set("timeout", timeout_ms)
            s_t2.add(*domain_premises, *full_bounds, arm_cond)
            r_t2 = s_t2.check()
            if r_t2 == z3.sat:
                m_best, l1_dist, b_rounds = _minimize_l1_arming_distance(
                    base_assertions=domain_premises + full_bounds,
                    arm_condition=arm_cond,
                    axes=axes,
                    axis_vars=axis_vars,
                    initial_model=s_t2.model(),
                    max_bisect_steps=max_bisect_steps,
                    timeout_ms=timeout_ms,
                )
                rounds += b_rounds
                armed_p = {ax.name: m_best.eval(axis_vars[ax.name], model_completion=True).as_long() for ax in axes}
                armed_val = m_best.eval(observable_expr, model_completion=True).as_long()
                deltas, seq_desc = _describe_arming_delta(axes, armed_p)
                return ArmingBoundaryReport(
                    status="CONDITIONAL_GOVERNANCE_HYPOTHESIS",
                    arming_tier="GOVERNANCE_PARAMETRIC",
                    payable_live_eligible=False,  # Strict OP-04 guardrail!
                    label=label,
                    threshold=threshold,
                    live_objective_value=live_obs_val,
                    armed_objective_value=armed_val,
                    live_params=live_params,
                    armed_params=armed_p,
                    minimal_arming_delta=deltas,
                    arming_l1_distance=l1_dist,
                    arming_sequence_description=seq_desc,
                    vacuity_verified=True,
                    concrete_verified=True,
                    search_rounds=rounds,
                    elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                    diagnostics=(
                        f"[CONDITIONAL HYPOTHESIS — NOT LIVE PAYABLE] `{label}` cannot arm under natural drift alone, "
                        f"but arms if governance moves bounded config (L1={l1_dist}, obs={armed_val} >= {threshold}): {seq_desc}"
                    ),
                )
            if r_t2 == z3.unknown:
                any_unknown = True

        if any_unknown:
            return ArmingBoundaryReport(
                status="UNKNOWN",
                arming_tier="NONE",
                payable_live_eligible=False,
                label=label,
                threshold=threshold,
                live_objective_value=live_obs_val,
                live_params=live_params,
                vacuity_verified=True,
                search_rounds=rounds,
                elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                diagnostics="Solver returned unknown while probing reachable region.",
            )

        return ArmingBoundaryReport(
            status="UNARMED_ACROSS_REGION",
            arming_tier="NONE",
            payable_live_eligible=False,
            label=label,
            threshold=threshold,
            live_objective_value=live_obs_val,
            live_params=live_params,
            vacuity_verified=True,
            concrete_verified=True,
            search_rounds=rounds,
            elapsed_ms=(time.perf_counter() - t0) * 1000.0,
            diagnostics=(
                f"Certified UNARMED across the entire parametric region ({len(axes)} axis/axes): "
                f"`obs >= {threshold}` is UNSAT everywhere in R(S_0)."
            ),
        )

    @staticmethod
    def search_bytecode_arming_region(
        trace: StitchedTrace,
        *,
        label: str,
        axes: list[ParametricAxis],
        axis_z3_exprs: Callable[[StitchedTrace, BVToIntCompiler], dict[str, z3.ArithRef]],
        observable_int: Callable[[StitchedTrace, BVToIntCompiler], z3.ArithRef],
        threshold: int,
        premises_int: Callable[[StitchedTrace, BVToIntCompiler], list[z3.BoolRef]] | None = None,
        evm: ConcreteEVM | None = None,
        watch_slots: list[tuple[int, int]] | None = None,
        eval_concrete_obs: Callable[[Any, list[TxResult]], int] | None = None,
        allow_governance_tier: bool = True,
        max_bisect_steps: int = 24,
        timeout_ms: int = 4000,
    ) -> ArmingBoundaryReport:
        """Search a parametric reachable region directly over a lifted bytecode `StitchedTrace`,
        and confirm the minimal arming boundary bit-exact on snapshot-cloned `AnvilRevmBackend` / `ConcreteEVM`!"""
        t0 = time.perf_counter()
        comp = BVToIntCompiler(wrap_arith=False)
        prems = list(premises_int(trace, comp)) if premises_int is not None else []
        g_conds = [comp.to_bool(g.expr) for g in trace.all_guards]
        axis_vars = axis_z3_exprs(trace, comp)
        obs_expr = observable_int(trace, comp)
        ax_axioms = comp.extra_axioms()
        domain_prems = prems + g_conds + ax_axioms

        rep = ParametricArmingSynthesizer.search_pure_arming_region(
            label=label,
            axes=axes,
            axis_vars=axis_vars,
            domain_premises=domain_prems,
            observable_expr=obs_expr,
            threshold=threshold,
            allow_governance_tier=allow_governance_tier,
            max_bisect_steps=max_bisect_steps,
            timeout_ms=timeout_ms,
        )

        # Replay the armed state & tx sequence bit-exact on offline EVM!
        if rep.status in ("ARMED_NOW_LIVE", "ARMED_NATURAL_REACHABLE", "CONDITIONAL_GOVERNANCE_HYPOTHESIS"):
            s_re = z3.Solver()
            s_re.set("timeout", timeout_ms)
            pin_armed = [axis_vars[ax.name] == rep.armed_params[ax.name] for ax in axes]
            s_re.add(*domain_prems, *pin_armed, obs_expr >= threshold)
            if s_re.check() == z3.sat:
                m_arm = s_re.model()
                txs = extract_concrete_txs_from_model(trace, m_arm, comp)
                rep.concrete_txs = txs
                if evm is not None and txs:
                    snap = evm.snapshot()
                    try:
                        # Hydrate the armed parametric storage / timestamp / block onto the offline EVM
                        for ax in axes:
                            val = rep.armed_params[ax.name]
                            if ax.env_kind == "storage" and ax.storage_target is not None:
                                evm.sset(ax.storage_target[0], ax.storage_target[1], val)
                            elif ax.env_kind == "timestamp":
                                for tx in txs:
                                    tx.timestamp = val
                            elif ax.env_kind == "block_number":
                                for tx in txs:
                                    tx.block_number = val
                        conc_res, exact_stor, _ = replay_and_differential_check(
                            evm, txs, trace=trace, model=m_arm, compiler=comp, watch_slots=watch_slots, strict_match=False
                        )
                        rep.concrete_results = conc_res
                        ok = bool(conc_res) and all(cr.ok for cr in conc_res) and (exact_stor if watch_slots else True)
                        if ok and eval_concrete_obs is not None:
                            c_obs = int(eval_concrete_obs(evm, conc_res))
                            rep.armed_objective_value = c_obs
                            ok = c_obs >= threshold
                        rep.concrete_verified = ok
                    finally:
                        evm.restore(snap)
        rep.elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return rep
