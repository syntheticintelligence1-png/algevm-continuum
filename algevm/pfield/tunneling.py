"""
pfield.tunneling — Backward Reachability Tunneling (S_live -> S*) &
Anti-Dupe Zero-Smell Classification Gate.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

import z3

from .dual_field import DualField
from .field_tensors import ActionFn


@dataclass
class TunnelResult:
    target_name: str
    status: str  # "TUNNELED_FROM_LIVE" | "BLOCKED_BY_BARRIER" | "UNKNOWN"
    steps: List[Tuple[str, Dict[str, int]]] = field(default_factory=list)
    start_state: Dict[str, int] = field(default_factory=dict)
    end_state: Dict[str, int] = field(default_factory=dict)
    net_wealth_gain: int = 0
    blocking_core: List[str] = field(default_factory=list)
    notes: str = ""


class ReachabilityTunneler:
    """
    Given a live mainnet opening state S_live and a singular target predicate
    `is_singularity(state_post) -> BoolRef` discovered by `DualProgram` or `FieldTensorEngine`,
    solves symbolically in native Z3 for a concrete permissionless steering trajectory:
        S_live --(u_1)--> S_1 --(u_2)--> ... --(u_k)--> S* in Singularity
    If UNSAT, extracts the exact minimal `unsat_core` barrier predicates so the analyst
    immediately knows which invariant blocks reachability (and whether another contract bypasses it).
    """

    def __init__(
        self,
        state_vars: Sequence[str],
        actions: Dict[str, ActionFn],
    ):
        self.state_vars = list(state_vars)
        self.actions = dict(actions)

    def tunnel_sequence(
        self,
        target_name: str,
        live_state: Dict[str, int],
        sequence: Sequence[Tuple[str, Sequence[str]]],
        singularity_predicate: Callable[[Dict[str, z3.ArithRef], z3.ArithRef], z3.BoolRef],
        input_bounds_fn: Optional[Callable[[z3.Solver, int, str, Dict[str, z3.ArithRef]], None]] = None,
        timeout_ms: int = 10_000,
    ) -> TunnelResult:
        solver = z3.Solver()
        solver.set("timeout", timeout_ms)
        solver.set("unsat_core", True)

        cur_st: Dict[str, z3.ArithRef] = {k: z3.IntVal(int(live_state[k])) for k in self.state_vars}
        inputs: List[Dict[str, z3.ArithRef]] = []
        total_cost: Any = z3.IntVal(0)

        for idx, (op_name, inp_vars) in enumerate(sequence):
            u_i = {k: z3.Int(f"tun_u{idx}_{k}") for k in inp_vars}
            for k, v in u_i.items():
                solver.assert_and_track(v >= 0, f"nonneg_{idx}_{op_name}_{k}")
            if input_bounds_fn is not None:
                input_bounds_fn(solver, idx, op_name, u_i)
            inputs.append(u_i)

            f_i = DualField("Z3", solver=None, prefix=f"tun{idx}")
            next_st, cost_i = self.actions[op_name](f_i, dict(cur_st), u_i)
            for ci_idx, c in enumerate(f_i.constraints):
                solver.assert_and_track(c, f"step{idx}_{op_name}_c{ci_idx}")
            cur_st = next_st
            total_cost = total_cost + cost_i

        net_gain = -total_cost
        solver.assert_and_track(singularity_predicate(cur_st, net_gain), "singularity_target")

        res = solver.check()
        if res == z3.unsat:
            core = [str(c) for c in solver.unsat_core()]
            return TunnelResult(
                target_name=target_name,
                status="BLOCKED_BY_BARRIER",
                start_state=dict(live_state),
                blocking_core=core,
                notes=f"UNSAT from live state; minimal barrier core ({len(core)} constraints): {core[:8]}",
            )
        if res != z3.sat:
            return TunnelResult(
                target_name=target_name,
                status="UNKNOWN",
                start_state=dict(live_state),
                notes=f"Z3 returned {res}.",
            )

        m = solver.model()
        concrete_steps: List[Tuple[str, Dict[str, int]]] = []
        for idx, (op_name, _) in enumerate(sequence):
            concrete_steps.append((
                op_name,
                {k: m.eval(v, model_completion=True).as_long() for k, v in inputs[idx].items()},
            ))
        end_st = {k: m.eval(cur_st[k], model_completion=True).as_long() for k in self.state_vars}
        ng = m.eval(net_gain, model_completion=True).as_long()
        return TunnelResult(
            target_name=target_name,
            status="TUNNELED_FROM_LIVE",
            steps=concrete_steps,
            start_state=dict(live_state),
            end_state=end_st,
            net_wealth_gain=ng,
            notes=f"Tunneled in {len(sequence)} steps from live state: net_gain={ng}",
        )
