"""
pfield.field_tensors — The 4 Global Micro-Perturbation Field Operators over the Entire Coupled Protocol:
  1. Multi-Scale Jacobian & Economic Elasticity Matrix E_ij(S; delta)
  2. Full-State Hysteresis & Gauge-Ratchet Tensor H_a(S; delta) + n-Step Compounding Blowup
  3. Exhaustive M x M Cross-Contract / Cross-Actor / Temporal Lie-Bracket Tensor [T_a, T_b](S)
  4. Piecewise Chamber-Boundary Phase-Cliff & Deferred-Check Holonomy Solver
"""

from __future__ import annotations

from dataclasses import dataclass, field
from fractions import Fraction
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

import z3

from .dual_field import DualField


@dataclass
class JacobianAnomaly:
    regime: str
    action: str
    observable: str
    delta: int
    cost: int
    obs_delta: int
    elasticity: float
    kind: str  # "SUPER_UNIT_LEVERAGE" | "MICRO_CLIFF_SINGULARITY" | "ZERO_COST_MUTATION"
    details: str = ""


@dataclass
class HysteresisRatchet:
    regime: str
    pair_name: str
    delta: int
    wealth_delta_1step: int
    drifted_coords: Dict[str, int]
    n_step_projection: Dict[int, Dict[str, int]] = field(default_factory=dict)
    n_step_wealth: Dict[int, int] = field(default_factory=dict)
    kind: str = "HIDDEN_STATE_RATCHET"  # "DIRECT_PUMP_LOOP" | "HIDDEN_STATE_RATCHET"
    details: str = ""


@dataclass
class CommutatorBreak:
    op_a: str
    op_b: str
    mode: str  # "CONCRETE_REGIME" | "SYMBOLIC_Z3"
    regime: str
    wealth_commutator: int
    state_commutator: Dict[str, int]
    witness_state: Dict[str, int] = field(default_factory=dict)
    witness_inputs: Dict[str, Any] = field(default_factory=dict)
    details: str = ""


@dataclass
class PhaseCliffResult:
    name: str
    status: str  # "CLIFF_FOUND" | "UNSAT_SAFE" | "UNKNOWN"
    witness_state: Dict[str, int] = field(default_factory=dict)
    witness_inputs: Dict[str, int] = field(default_factory=dict)
    jump_magnitude: Optional[int] = None
    details: str = ""


@dataclass
class HolonomyCycle:
    name: str
    sequence: List[str]
    status: str  # "POSITIVE_HOLONOMY" | "CONSERVATIVE_UNSAT" | "UNKNOWN"
    net_wealth_gain: int = 0
    solvency_delta: int = 0
    witness_state: Dict[str, int] = field(default_factory=dict)
    witness_inputs: Dict[str, Any] = field(default_factory=dict)
    details: str = ""


ActionFn = Callable[[DualField, Dict[str, Any], Dict[str, Any]], Tuple[Dict[str, Any], Any]]
# ActionFn(f, state, inp) -> (post_state, attacker_net_cost_in_value_units)
#   Note: attacker_net_cost > 0 means attacker paid tokens; < 0 means attacker RECEIVED tokens (profit = -cost).

ObsFn = Callable[[DualField, Dict[str, Any]], Any]


class FieldTensorEngine:
    """
    Computes all 4 global micro-perturbation tensors across an entire coupled protocol model
    (both concretely across live + deformed regimes AND symbolically across the entire Z^N space in Z3).
    """

    def __init__(
        self,
        protocol_name: str,
        state_vars: Sequence[str],
        actions: Dict[str, ActionFn],
        observables: Dict[str, ObsFn],
        domain_fn: Optional[Callable[[z3.Solver, Dict[str, z3.ArithRef]], None]] = None,
    ):
        self.protocol_name = protocol_name
        self.state_vars = list(state_vars)
        self.actions = dict(actions)
        self.observables = dict(observables)
        self.domain_fn = domain_fn

    def _eval_obs_Z(self, state: Dict[str, int]) -> Dict[str, int]:
        f = DualField("Z")
        out: Dict[str, int] = {}
        for name, fn in self.observables.items():
            try:
                out[name] = int(fn(f, state))
            except Exception:
                out[name] = 0
        return out

    # ------------------------------------------------------------------
    # TENSOR 1: Multi-Scale Jacobian & Economic Elasticity Field E_ij
    # ------------------------------------------------------------------
    def scan_jacobian_field(
        self,
        regimes: Dict[str, Dict[str, int]],
        action_input_builders: Dict[str, Callable[[int], Dict[str, int]]],
        scales: Sequence[int] = (1, 2, 3, 10, 1000, 10**6, 10**12, 10**15, 10**18),
        leverage_threshold: float = 1.0001,
        cliff_ratio_threshold: float = 50.0,
    ) -> List[JacobianAnomaly]:
        anomalies: List[JacobianAnomaly] = []

        for reg_name, base_st in regimes.items():
            base_obs = self._eval_obs_Z(base_st)
            for act_name, build_inp in action_input_builders.items():
                act_fn = self.actions[act_name]
                # Track elasticity across scales per observable to detect phase cliffs
                scale_elasts: Dict[str, List[Tuple[int, float, int, int]]] = {k: [] for k in self.observables}

                for d in scales:
                    inp = build_inp(int(d))
                    f = DualField("Z")
                    try:
                        post_st, cost_val = act_fn(f, dict(base_st), inp)
                        cost_i = int(cost_val)
                    except Exception:
                        continue
                    post_obs = self._eval_obs_Z(post_st)
                    for obs_name in self.observables:
                        dy = post_obs[obs_name] - base_obs[obs_name]
                        if dy == 0:
                            continue
                        if cost_i <= 0 and dy > 0:
                            anomalies.append(JacobianAnomaly(
                                regime=reg_name,
                                action=act_name,
                                observable=obs_name,
                                delta=d,
                                cost=cost_i,
                                obs_delta=dy,
                                elasticity=float("inf"),
                                kind="ZERO_COST_MUTATION",
                                details=f"cost={cost_i} <= 0 yet d({obs_name})=+{dy} at delta={d}",
                            ))
                        elif cost_i > 0:
                            e = dy / cost_i
                            scale_elasts[obs_name].append((d, e, cost_i, dy))
                            if e > leverage_threshold:
                                anomalies.append(JacobianAnomaly(
                                    regime=reg_name,
                                    action=act_name,
                                    observable=obs_name,
                                    delta=d,
                                    cost=cost_i,
                                    obs_delta=dy,
                                    elasticity=e,
                                    kind="SUPER_UNIT_LEVERAGE",
                                    details=f"E={e:.6f} > 1: spend {cost_i} -> d({obs_name})=+{dy} at delta={d}",
                                ))

                # Detect 1-wei / micro discontinuity cliffs where small-scale elasticity explodes vs macro
                for obs_name, pts in scale_elasts.items():
                    if len(pts) >= 2:
                        min_d, e_small, c_small, dy_small = pts[0]
                        _, e_large, _, _ = pts[-1]
                        if abs(e_large) > 1e-12 and abs(e_small) / abs(e_large) > cliff_ratio_threshold and abs(dy_small) > 10:
                            anomalies.append(JacobianAnomaly(
                                regime=reg_name,
                                action=act_name,
                                observable=obs_name,
                                delta=min_d,
                                cost=c_small,
                                obs_delta=dy_small,
                                elasticity=e_small,
                                kind="MICRO_CLIFF_SINGULARITY",
                                details=f"Discontinuous spike at delta={min_d}: E_small={e_small:.4f} vs E_macro={e_large:.4f} (ratio={abs(e_small/e_large):.1f}x)",
                            ))
        return anomalies

    # ------------------------------------------------------------------
    # TENSOR 2: Full-State Hysteresis & n-Step Ratchet Tensor H_a(S; d)
    # ------------------------------------------------------------------
    def scan_hysteresis_tensor(
        self,
        regimes: Dict[str, Dict[str, int]],
        reversible_pairs: Sequence[Tuple[str, str, str, Callable[[int, Dict[str, int]], Dict[str, int]], Callable[[int, Dict[str, int], Dict[str, int]], Dict[str, int]]]],
        # Each tuple: (pair_name, fwd_action, rev_action, fwd_inp_builder(delta, st), rev_inp_builder(delta, pre_st, mid_st))
        scales: Sequence[int] = (1, 2, 3, 7, 17, 100, 10**6, 10**12, 10**18),
        watch_coords: Optional[Sequence[str]] = None,
        n_steps_horizons: Sequence[int] = (10, 100, 500),
    ) -> List[HysteresisRatchet]:
        findings: List[HysteresisRatchet] = []
        coords = list(watch_coords) if watch_coords is not None else self.state_vars

        for reg_name, base_st in regimes.items():
            for pair_name, fwd_name, rev_name, fwd_builder, rev_builder in reversible_pairs:
                fwd_fn = self.actions[fwd_name]
                rev_fn = self.actions[rev_name]

                for d in scales:
                    st0 = dict(base_st)
                    try:
                        f1 = DualField("Z")
                        mid_st, cost1 = fwd_fn(f1, st0, fwd_builder(int(d), st0))
                        f2 = DualField("Z")
                        end_st, cost2 = rev_fn(f2, dict(mid_st), rev_builder(int(d), st0, mid_st))
                    except Exception:
                        continue

                    net_wealth = -(int(cost1) + int(cost2))
                    drifted = {k: int(end_st[k]) - int(st0[k]) for k in coords if int(end_st[k]) != int(st0[k])}
                    obs0 = self._eval_obs_Z(st0)
                    obs1 = self._eval_obs_Z(end_st)
                    for ok in obs0:
                        if obs1[ok] != obs0[ok]:
                            drifted[f"obs:{ok}"] = obs1[ok] - obs0[ok]

                    if net_wealth > 0 or drifted:
                        # Compound over n_steps_horizons to measure linear vs exponential blowup!
                        proj_coords: Dict[int, Dict[str, int]] = {}
                        proj_wealth: Dict[int, int] = {}
                        max_n = max(n_steps_horizons)
                        cur_st = dict(st0)
                        cum_w = 0
                        for step in range(1, max_n + 1):
                            try:
                                m_st, c1 = fwd_fn(DualField("Z"), dict(cur_st), fwd_builder(int(d), cur_st))
                                n_st, c2 = rev_fn(DualField("Z"), dict(m_st), rev_builder(int(d), cur_st, m_st))
                            except Exception:
                                break
                            cur_st = n_st
                            cum_w += -(int(c1) + int(c2))
                            if step in n_steps_horizons:
                                o_cur = self._eval_obs_Z(cur_st)
                                dc = {k: int(cur_st[k]) - int(st0[k]) for k in coords if int(cur_st[k]) != int(st0[k])}
                                for ok in obs0:
                                    if o_cur[ok] != obs0[ok]:
                                        dc[f"obs:{ok}"] = o_cur[ok] - obs0[ok]
                                proj_coords[step] = dc
                                proj_wealth[step] = cum_w

                        findings.append(HysteresisRatchet(
                            regime=reg_name,
                            pair_name=pair_name,
                            delta=int(d),
                            wealth_delta_1step=net_wealth,
                            drifted_coords=drifted,
                            n_step_projection=proj_coords,
                            n_step_wealth=proj_wealth,
                            kind="DIRECT_PUMP_LOOP" if net_wealth > 0 else "HIDDEN_STATE_RATCHET",
                            details=f"1-step dW={net_wealth}, drifted={drifted}, n-step dW={proj_wealth}",
                        ))
        return findings

    # ------------------------------------------------------------------
    # TENSOR 3: Exhaustive M x M Lie-Bracket Commutator Tensor [T_a, T_b]
    # ------------------------------------------------------------------
    def scan_commutators_concrete(
        self,
        regimes: Dict[str, Dict[str, int]],
        op_inputs: Dict[str, Dict[str, int]],
        watch_coords: Optional[Sequence[str]] = None,
    ) -> List[CommutatorBreak]:
        """Computes [T_a, T_b](S) = T_b(T_a(S)) - T_a(T_b(S)) for all ordered pairs a < b."""
        breaks: List[CommutatorBreak] = []
        op_names = list(op_inputs.keys())
        coords = list(watch_coords) if watch_coords is not None else self.state_vars

        for reg_name, base_st in regimes.items():
            for i in range(len(op_names)):
                for j in range(i + 1, len(op_names)):
                    na, nb = op_names[i], op_names[j]
                    fa, fb = self.actions[na], self.actions[nb]
                    ua, ub = op_inputs[na], op_inputs[nb]

                    # Path AB: T_b(T_a(S))
                    ok_ab = True
                    try:
                        s_a, c_a1 = fa(DualField("Z"), dict(base_st), ua)
                        s_ab, c_b1 = fb(DualField("Z"), dict(s_a), ub)
                        w_ab = -(int(c_a1) + int(c_b1))
                    except Exception:
                        ok_ab = False
                        s_ab, w_ab = {}, 0

                    # Path BA: T_a(T_b(S))
                    ok_ba = True
                    try:
                        s_b, c_b2 = fb(DualField("Z"), dict(base_st), ub)
                        s_ba, c_a2 = fa(DualField("Z"), dict(s_b), ua)
                        w_ba = -(int(c_b2) + int(c_a2))
                    except Exception:
                        ok_ba = False
                        s_ba, w_ba = {}, 0

                    if ok_ab != ok_ba:
                        breaks.append(CommutatorBreak(
                            op_a=na,
                            op_b=nb,
                            mode="CONCRETE_REGIME",
                            regime=reg_name,
                            wealth_commutator=w_ab - w_ba,
                            state_commutator={"revert_asymmetry": 1 if ok_ab else -1},
                            witness_state=dict(base_st),
                            witness_inputs={na: ua, nb: ub},
                            details=f"Revert asymmetry: {na}->{nb} ok={ok_ab} vs {nb}->{na} ok={ok_ba}",
                        ))
                    elif ok_ab and ok_ba:
                        dw = w_ab - w_ba
                        ds = {k: int(s_ab[k]) - int(s_ba[k]) for k in coords if int(s_ab[k]) != int(s_ba[k])}
                        obs_ab = self._eval_obs_Z(s_ab)
                        obs_ba = self._eval_obs_Z(s_ba)
                        for ok in obs_ab:
                            if obs_ab[ok] != obs_ba[ok]:
                                ds[f"obs:{ok}"] = obs_ab[ok] - obs_ba[ok]
                        if dw != 0 or ds:
                            breaks.append(CommutatorBreak(
                                op_a=na,
                                op_b=nb,
                                mode="CONCRETE_REGIME",
                                regime=reg_name,
                                wealth_commutator=dw,
                                state_commutator=ds,
                                witness_state=dict(base_st),
                                witness_inputs={na: ua, nb: ub},
                                details=f"[{na}, {nb}] dW={dw}, dS={ds}",
                            ))
        return breaks

    def solve_commutator_symbolic(
        self,
        op_a: str,
        op_b: str,
        inp_a_vars: Sequence[str],
        inp_b_vars: Sequence[str],
        objective_obs: Optional[str] = None,
        extra_domain_fn: Optional[Callable[[z3.Solver, Dict[str, z3.ArithRef], Dict[str, z3.ArithRef], Dict[str, z3.ArithRef]], None]] = None,
        timeout_ms: int = 8000,
    ) -> Optional[CommutatorBreak]:
        """
        Symbolically solves in native Z3 across the ENTIRE state space Z^N for ANY state S*
        where [T_a, T_b](S*) breaks wealth or observable conservation!
        """
        solver = z3.Solver()
        solver.set("timeout", timeout_ms)

        s0 = {k: z3.Int(f"s0_{k}") for k in self.state_vars}
        ua = {k: z3.Int(f"ua_{k}") for k in inp_a_vars}
        ub = {k: z3.Int(f"ub_{k}") for k in inp_b_vars}
        for v in list(s0.values()) + list(ua.values()) + list(ub.values()):
            solver.add(v >= 0)

        if self.domain_fn is not None:
            self.domain_fn(solver, s0)
        if extra_domain_fn is not None:
            extra_domain_fn(solver, s0, ua, ub)

        fa, fb = self.actions[op_a], self.actions[op_b]
        f_ab1 = DualField("Z3", solver=solver, prefix="ab1")
        s_a, ca1 = fa(f_ab1, dict(s0), ua)
        f_ab2 = DualField("Z3", solver=solver, prefix="ab2")
        s_ab, cb1 = fb(f_ab2, dict(s_a), ub)

        f_ba1 = DualField("Z3", solver=solver, prefix="ba1")
        s_b, cb2 = fb(f_ba1, dict(s0), ub)
        f_ba2 = DualField("Z3", solver=solver, prefix="ba2")
        s_ba, ca2 = fa(f_ba2, dict(s_b), ua)

        w_ab = -(ca1 + cb1)
        w_ba = -(cb2 + ca2)

        if objective_obs is not None:
            obs_fn = self.observables[objective_obs]
            o_ab = obs_fn(DualField("Z3", solver=solver, prefix="oab"), s_ab)
            o_ba = obs_fn(DualField("Z3", solver=solver, prefix="oba"), s_ba)
            solver.add(o_ab != o_ba)
        else:
            solver.add(w_ab != w_ba)

        if solver.check() != z3.sat:
            return None

        m = solver.model()
        ws = {k: m.eval(s0[k], model_completion=True).as_long() for k in self.state_vars}
        wua = {k: m.eval(ua[k], model_completion=True).as_long() for k in inp_a_vars}
        wub = {k: m.eval(ub[k], model_completion=True).as_long() for k in inp_b_vars}
        dw = m.eval(w_ab - w_ba, model_completion=True).as_long()
        ds = {
            k: m.eval(s_ab[k] - s_ba[k], model_completion=True).as_long()
            for k in self.state_vars
            if m.eval(s_ab[k] - s_ba[k], model_completion=True).as_long() != 0
        }
        return CommutatorBreak(
            op_a=op_a,
            op_b=op_b,
            mode="SYMBOLIC_Z3",
            regime="GLOBAL_Z3_SPACE",
            wealth_commutator=dw,
            state_commutator=ds,
            witness_state=ws,
            witness_inputs={op_a: wua, op_b: wub},
            details=f"Global Z3 commutator witness [{op_a}, {op_b}]: dW={dw}, dS={ds}",
        )

    # ------------------------------------------------------------------
    # TENSOR 4: Multi-Step Closed-Loop Holonomy & Deferred-Check Solver
    # ------------------------------------------------------------------
    def solve_holonomy_cycle(
        self,
        name: str,
        sequence: Sequence[Tuple[str, Sequence[str]]],
        solvency_obs: Optional[str] = None,
        extra_constraints_fn: Optional[Callable[[z3.Solver, List[Dict[str, z3.ArithRef]], List[Dict[str, z3.ArithRef]], z3.ArithRef], None]] = None,
        timeout_ms: int = 10000,
    ) -> HolonomyCycle:
        """
        Solves symbolically over the ENTIRE state space Z^N for a multi-step sequence
        gamma = T_{a_k} o ... o T_{a_1} that yields positive net attacker wealth (holonomy > 0)
        or breaks protocol solvency (solvency_post < solvency_pre)!
        Supports deferred invariant checks (EVC/flash-loan mid-batch states) naturally via
        extra_constraints_fn enforcing invariants ONLY at s[0] and s[-1] while letting s[1..k-1] float!
        """
        solver = z3.Solver()
        solver.set("timeout", timeout_ms)

        s0 = {k: z3.Int(f"h_s0_{k}") for k in self.state_vars}
        for v in s0.values():
            solver.add(v >= 0)
        if self.domain_fn is not None:
            self.domain_fn(solver, s0)

        states: List[Dict[str, z3.ArithRef]] = [s0]
        inputs: List[Dict[str, z3.ArithRef]] = []
        total_cost: Any = z3.IntVal(0)

        for idx, (op_name, inp_vars) in enumerate(sequence):
            u_i = {k: z3.Int(f"h_u{idx}_{k}") for k in inp_vars}
            for v in u_i.values():
                solver.add(v >= 0)
            inputs.append(u_i)
            f_i = DualField("Z3", solver=solver, prefix=f"hc{idx}")
            next_st, cost_i = self.actions[op_name](f_i, dict(states[-1]), u_i)
            states.append(next_st)
            total_cost = total_cost + cost_i

        net_gain = -total_cost

        solv_delta_expr: Any = z3.IntVal(0)
        if solvency_obs is not None:
            obs_fn = self.observables[solvency_obs]
            solv0 = obs_fn(DualField("Z3", solver=solver, prefix="hsolv0"), states[0])
            solvN = obs_fn(DualField("Z3", solver=solver, prefix="hsolvN"), states[-1])
            solv_delta_expr = solvN - solv0

        if extra_constraints_fn is not None:
            extra_constraints_fn(solver, states, inputs, net_gain)
        else:
            solver.add(net_gain > 0)

        res = solver.check()
        seq_names = [op for op, _ in sequence]
        if res == z3.unsat:
            return HolonomyCycle(name=name, sequence=seq_names, status="CONSERVATIVE_UNSAT", details="Z3 proved UNSAT.")
        if res != z3.sat:
            return HolonomyCycle(name=name, sequence=seq_names, status="UNKNOWN", details=f"Z3 returned {res}.")

        m = solver.model()
        ws = {k: m.eval(s0[k], model_completion=True).as_long() for k in self.state_vars}
        w_inps = {
            f"{idx}:{sequence[idx][0]}": {k: m.eval(v, model_completion=True).as_long() for k, v in inputs[idx].items()}
            for idx in range(len(inputs))
        }
        ng = m.eval(net_gain, model_completion=True).as_long()
        sd = m.eval(solv_delta_expr, model_completion=True).as_long()
        return HolonomyCycle(
            name=name,
            sequence=seq_names,
            status="POSITIVE_HOLONOMY",
            net_wealth_gain=ng,
            solvency_delta=sd,
            witness_state=ws,
            witness_inputs=w_inps,
            details=f"Holonomy witness: net_wealth_gain={ng}, solvency_delta={sd}",
        )
