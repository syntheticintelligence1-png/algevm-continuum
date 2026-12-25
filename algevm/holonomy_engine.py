"""
algevm.holonomy_engine — Phase I Flagship Incompressible Bug Classes:
  - Upgrade #1:  Value Holonomy Engine (connection 1-form curvature & closed-loop Z3 synthesis)
  - Upgrade #2:  Cross-Protocol Composite Holonomy (in-scope x out-of-scope product manifold)
  - Upgrade #4:  No-Recovery-Path Negative-Space Prover (permanent trap / forgiveness proofs)
  - Upgrade #21: Redundant-Computation & Upgrade-Commutation Equivalence Prover
                 (also absorbs the concrete operational value of #28 upgrade commutation!)
  - Upgrade #22: Cross-User Temporal / Ordering Commutativity Prover (multi-actor [A, B])

Integrates directly with:
  - `algevm.blackboard.SharedLemmaBlackboard` (#7): posts discovered holonomy edges & divergences.
  - `algevm.observables.ObservableRegistry` (L2): auto-pairs redundant economic observables.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import itertools
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

import z3

from algevm.blackboard import SharedLemmaBlackboard


# ============================================================================
# Shared Symbolic State-Morphism Representation
# ============================================================================

StateDict = Dict[str, z3.ArithRef]
TransitionFn = Callable[
    [StateDict, Dict[str, z3.ArithRef]],
    Tuple[StateDict, z3.ArithRef, List[z3.BoolRef]],
]
"""
A symbolic transition morphism:
  `fn(state, params) -> (next_state, delta_attacker_value, path_guards)`
where:
  - `state` maps coordinate name -> Z3 Int/Real expression
  - `params` maps action argument name -> Z3 Int/Real variable
  - `next_state` maps coordinate name -> updated Z3 expression (unchanged coords copied automatically)
  - `delta_attacker_value` is the connection 1-form increment omega(op) for this step
  - `path_guards` are Z3 boolean preconditions (require(...) checks)
"""


@dataclass
class SymbolicMorphism:
    name: str
    protocol: str
    param_names: List[str]
    transition: TransitionFn
    param_domains: Dict[str, Tuple[int, int]] = field(default_factory=dict)
    is_privileged: bool = False
    is_in_scope: bool = True


@dataclass
class ProtocolManifold:
    """Symbolic state manifold (coordinates + domain bounds + morphisms) for one protocol."""
    name: str
    coord_names: List[str]
    position_coords: List[str]  # User's protocol-position coords (must close back to start for holonomy loop!)
    coord_domains: Dict[str, Tuple[int, int]] = field(default_factory=dict)
    morphisms: List[SymbolicMorphism] = field(default_factory=list)
    use_reals: bool = False


def _mk_var(name: str, use_reals: bool) -> z3.ArithRef:
    return z3.Real(name) if use_reals else z3.Int(name)


def _eval_num(model: z3.ModelRef, expr: z3.ArithRef) -> Any:
    val = model.eval(expr, model_completion=True)
    if z3.is_int_value(val):
        return val.as_long()
    if z3.is_rational_value(val):
        return float(val.numerator_as_long()) / float(val.denominator_as_long())
    return str(val)


def _apply_morphism(
    morph: SymbolicMorphism,
    state: StateDict,
    step_tag: str,
    use_reals: bool = False,
) -> Tuple[StateDict, z3.ArithRef, List[z3.BoolRef], Dict[str, z3.ArithRef]]:
    params: Dict[str, z3.ArithRef] = {}
    guards: List[z3.BoolRef] = []
    for p in morph.param_names:
        v = _mk_var(f"{step_tag}_{morph.name}_{p}", use_reals)
        params[p] = v
        if p in morph.param_domains:
            lo, hi = morph.param_domains[p]
            guards.append(v >= lo)
            guards.append(v <= hi)
    upd, dv, op_guards = morph.transition(dict(state), params)
    nxt = dict(state)
    nxt.update(upd)
    guards.extend(op_guards)
    return nxt, dv, guards, params


# ============================================================================
# 1. Upgrade #1 — Value Holonomy Engine (Curvature & Closed-Loop Synthesis)
# ============================================================================

@dataclass
class CurvatureWitness:
    op_a: str
    op_b: str
    nonzero_curvature: bool
    omega_ab: Any
    omega_ba: Any
    curvature_delta: Any
    initial_state: Dict[str, Any] = field(default_factory=dict)
    params_a: Dict[str, Any] = field(default_factory=dict)
    params_b: Dict[str, Any] = field(default_factory=dict)
    elapsed_ms: float = 0.0
    diagnostics: str = ""


@dataclass
class HolonomyLoopWitness:
    manifold_name: str
    loop_ops: List[str]
    protocols_crossed: List[str]
    crosses_scope_seam: bool
    holonomy_value: Any
    initial_state: Dict[str, Any] = field(default_factory=dict)
    final_state: Dict[str, Any] = field(default_factory=dict)
    step_params: List[Dict[str, Any]] = field(default_factory=list)
    elapsed_ms: float = 0.0
    diagnostics: str = ""


class ValueHolonomyEngine:
    """
    Upgrade #1 (Flagship): Treats protocol value as a connection 1-form omega over the
    reachable-state manifold M:
      - Computes discrete curvature Omega_ab(S) = omega(T_b o T_a) - omega(T_a o T_b).
      - Synthesizes closed loops gamma = T_{a_k} o ... o T_{a_1} returning user position
        coordinates to their starting fiber with strictly positive integrated holonomy
        integral_gamma omega > 0!
      - Posts discovered holonomy edges onto `SharedLemmaBlackboard` (#7).
    """

    @staticmethod
    def compute_discrete_curvature(
        manifold: ProtocolManifold,
        op_a: SymbolicMorphism,
        op_b: SymbolicMorphism,
        *,
        initial_constraints_fn: Optional[Callable[[StateDict], List[z3.BoolRef]]] = None,
        min_curvature_abs: int = 1,
        timeout_ms: int = 4000,
    ) -> CurvatureWitness:
        t0 = time.perf_counter()
        s0: StateDict = {c: _mk_var(f"s0_{c}", manifold.use_reals) for c in manifold.coord_names}
        s = z3.Solver()
        s.set("timeout", timeout_ms)
        for c, (lo, hi) in manifold.coord_domains.items():
            if c in s0:
                s.add(s0[c] >= lo, s0[c] <= hi)
        if initial_constraints_fn:
            s.add(*initial_constraints_fn(s0))

        # Shared action parameters across both orderings (A then B vs B then A)
        pa = {p: _mk_var(f"pa_{p}", manifold.use_reals) for p in op_a.param_names}
        pb = {p: _mk_var(f"pb_{p}", manifold.use_reals) for p in op_b.param_names}
        for p, (lo, hi) in op_a.param_domains.items():
            s.add(pa[p] >= lo, pa[p] <= hi)
        for p, (lo, hi) in op_b.param_domains.items():
            s.add(pb[p] >= lo, pb[p] <= hi)

        # Path 1: A then B
        u1a, dv1a, g1a = op_a.transition(dict(s0), pa)
        s1a = {**s0, **u1a}
        u1b, dv1b, g1b = op_b.transition(dict(s1a), pb)
        omega_ab = dv1a + dv1b

        # Path 2: B then A
        u2b, dv2b, g2b = op_b.transition(dict(s0), pb)
        s2b = {**s0, **u2b}
        u2a, dv2a, g2a = op_a.transition(dict(s2b), pa)
        omega_ba = dv2b + dv2a

        curv = omega_ab - omega_ba
        s.add(*g1a, *g1b, *g2b, *g2a)
        s.add(z3.Or(curv >= min_curvature_abs, curv <= -min_curvature_abs))

        res = s.check()
        ms = (time.perf_counter() - t0) * 1000.0
        if res == z3.sat:
            m = s.model()
            return CurvatureWitness(
                op_a=op_a.name,
                op_b=op_b.name,
                nonzero_curvature=True,
                omega_ab=_eval_num(m, omega_ab),
                omega_ba=_eval_num(m, omega_ba),
                curvature_delta=_eval_num(m, curv),
                initial_state={c: _eval_num(m, s0[c]) for c in manifold.coord_names},
                params_a={p: _eval_num(m, pa[p]) for p in op_a.param_names},
                params_b={p: _eval_num(m, pb[p]) for p in op_b.param_names},
                elapsed_ms=ms,
                diagnostics=f"NONZERO_CURVATURE Omega({op_a.name},{op_b.name}) = {_eval_num(m, curv)}",
            )
        return CurvatureWitness(
            op_a=op_a.name,
            op_b=op_b.name,
            nonzero_curvature=False,
            omega_ab=0,
            omega_ba=0,
            curvature_delta=0,
            elapsed_ms=ms,
            diagnostics=f"FLAT_CONNECTION ({res}): Omega({op_a.name},{op_b.name}) == 0",
        )

    @staticmethod
    def find_closed_holonomy_loops(
        manifold: ProtocolManifold,
        *,
        candidate_sequences: Optional[Sequence[Sequence[str]]] = None,
        max_loop_len: int = 3,
        initial_constraints_fn: Optional[Callable[[StateDict], List[z3.BoolRef]]] = None,
        min_holonomy_gain: int = 1,
        unprivileged_only: bool = True,
        blackboard: Optional[SharedLemmaBlackboard] = None,
        author_agent: str = "holonomy_engine",
        timeout_ms: int = 4000,
    ) -> List[HolonomyLoopWitness]:
        """
        Synthesize closed loops gamma = op_1 -> ... -> op_k over `manifold` where all user
        `position_coords` return to their opening value (`s_k[c] == s_0[c]`) while integrated
        value holonomy `sum_i omega(op_i) >= min_holonomy_gain`!
        """
        op_map = {
            m.name: m
            for m in manifold.morphisms
            if (not unprivileged_only or not m.is_privileged)
        }
        if candidate_sequences is None:
            names = list(op_map.keys())
            seqs: List[Tuple[str, ...]] = []
            for L in range(2, max_loop_len + 1):
                for tup in itertools.product(names, repeat=L):
                    seqs.append(tup)
        else:
            seqs = [tuple(sq) for sq in candidate_sequences]

        hits: List[HolonomyLoopWitness] = []
        for seq in seqs:
            if any(opn not in op_map for opn in seq):
                continue
            t0 = time.perf_counter()
            s0: StateDict = {c: _mk_var(f"s0_{c}", manifold.use_reals) for c in manifold.coord_names}
            solver = z3.Solver()
            solver.set("timeout", timeout_ms)
            for c, (lo, hi) in manifold.coord_domains.items():
                if c in s0:
                    solver.add(s0[c] >= lo, s0[c] <= hi)
            if initial_constraints_fn:
                solver.add(*initial_constraints_fn(s0))

            cur = dict(s0)
            total_dv: z3.ArithRef = z3.RealVal(0) if manifold.use_reals else z3.IntVal(0)
            all_params: List[Tuple[str, Dict[str, z3.ArithRef]]] = []
            protocols_seen: List[str] = []
            in_scope_flags: List[bool] = []

            for idx, opn in enumerate(seq):
                morph = op_map[opn]
                protocols_seen.append(morph.protocol)
                in_scope_flags.append(morph.is_in_scope)
                cur, dv, gds, prms = _apply_morphism(morph, cur, f"st{idx}", manifold.use_reals)
                solver.add(*gds)
                total_dv = total_dv + dv
                all_params.append((opn, prms))

            # Closure condition: all user protocol-position coordinates return to opening fiber!
            for pc in manifold.position_coords:
                if pc in s0 and pc in cur:
                    solver.add(cur[pc] == s0[pc])

            # Non-trivial positive value holonomy around the closed loop!
            solver.add(total_dv >= min_holonomy_gain)

            if solver.check() == z3.sat:
                m = solver.model()
                gain = _eval_num(m, total_dv)
                prots = sorted(set(protocols_seen))
                crosses_seam = (any(in_scope_flags) and any(not fl for fl in in_scope_flags)) or len(prots) >= 2
                w = HolonomyLoopWitness(
                    manifold_name=manifold.name,
                    loop_ops=list(seq),
                    protocols_crossed=prots,
                    crosses_scope_seam=crosses_seam,
                    holonomy_value=gain,
                    initial_state={c: _eval_num(m, s0[c]) for c in manifold.coord_names},
                    final_state={c: _eval_num(m, cur[c]) for c in manifold.coord_names},
                    step_params=[
                        {"op": opn, **{k: _eval_num(m, v) for k, v in prms.items()}}
                        for opn, prms in all_params
                    ],
                    elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                    diagnostics=(
                        f"CLOSED_HOLONOMY_LOOP({' -> '.join(seq)}): "
                        f"oint_omega={gain}, protocols={prots}, crosses_scope_seam={crosses_seam}"
                    ),
                )
                hits.append(w)

                if blackboard is not None:
                    blackboard.post_lemma(
                        author_agent=author_agent,
                        seam=manifold.name,
                        kind="HOLONOMY_EDGE",
                        lhs=f"fiber:{manifold.name}:start",
                        rhs=f"fiber:{manifold.name}:start",
                        relation="=>",
                        contracts=prots,
                        witness={"loop_ops": list(seq), "delta_value": float(gain), "crosses_scope_seam": crosses_seam},
                        confidence="PROVED",
                    )

        return hits


# ============================================================================
# 2. Upgrade #2 — Cross-Protocol Composite Holonomy Manifold Builder
# ============================================================================

class CompositeManifoldBuilder:
    """
    Upgrade #2: Lifts an in-scope protocol manifold + one or more out-of-scope integration
    manifolds (vault -> underlying lending pool -> oracle/DEX) into ONE unified product
    manifold so `ValueHolonomyEngine` discovers loops threading the scope seam!
    """

    @staticmethod
    def compose(
        name: str,
        manifolds: Sequence[ProtocolManifold],
        *,
        bridge_morphisms: Sequence[SymbolicMorphism] = (),
        shared_coords: Optional[Sequence[str]] = None,
    ) -> ProtocolManifold:
        all_coords: List[str] = []
        pos_coords: List[str] = []
        domains: Dict[str, Tuple[int, int]] = {}
        morphs: List[SymbolicMorphism] = []
        use_reals = any(m.use_reals for m in manifolds)

        for m in manifolds:
            for c in m.coord_names:
                if c not in all_coords:
                    all_coords.append(c)
            for pc in m.position_coords:
                if pc not in pos_coords:
                    pos_coords.append(pc)
            for c, dom in m.coord_domains.items():
                if c in domains:
                    domains[c] = (max(domains[c][0], dom[0]), min(domains[c][1], dom[1]))
                else:
                    domains[c] = dom
            morphs.extend(m.morphisms)

        for c in (shared_coords or ()):
            if c not in all_coords:
                all_coords.append(c)
        morphs.extend(bridge_morphisms)

        return ProtocolManifold(
            name=name,
            coord_names=all_coords,
            position_coords=pos_coords,
            coord_domains=domains,
            morphisms=morphs,
            use_reals=use_reals,
        )


# ============================================================================
# 3. Upgrade #21 — Redundant-Computation & Upgrade-Commutation Prover
#    (Also absorbs the concrete operational core of #28 upgrade commutation!)
# ============================================================================

@dataclass
class EquivalenceProofReport:
    quantity_name: str
    path_a: str
    path_b: str
    status: str  # "EQUIVALENT_PROVED" | "DIVERGENCE_FOUND" | "UNKNOWN"
    tolerance: int
    witness_inputs: Dict[str, Any] = field(default_factory=dict)
    val_a: Any = None
    val_b: Any = None
    divergence_delta: Any = None
    elapsed_ms: float = 0.0
    diagnostics: str = ""


class RedundantComputationProver:
    """
    Upgrade #21: Automatically proves whether two independent computation paths for the
    same economic quantity (e.g., GAV in valuation vs redemption; debt in borrow vs liquidation;
    fee in settlement vs catch-path; OR v1->v2 upgrade commutation) agree across all inputs.
    """

    @staticmethod
    def prove_equivalence(
        *,
        quantity_name: str,
        path_a_name: str,
        path_b_name: str,
        var_domains: Dict[str, Tuple[int, int]],
        expr_a_fn: Callable[[Dict[str, z3.ArithRef]], Tuple[z3.ArithRef, List[z3.BoolRef]]],
        expr_b_fn: Callable[[Dict[str, z3.ArithRef]], Tuple[z3.ArithRef, List[z3.BoolRef]]],
        tolerance: int = 0,
        use_reals: bool = False,
        blackboard: Optional[SharedLemmaBlackboard] = None,
        timeout_ms: int = 4000,
    ) -> EquivalenceProofReport:
        t0 = time.perf_counter()
        env = {k: _mk_var(k, use_reals) for k in var_domains}
        s = z3.Solver()
        s.set("timeout", timeout_ms)
        for k, (lo, hi) in var_domains.items():
            s.add(env[k] >= lo, env[k] <= hi)

        va, ga = expr_a_fn(env)
        vb, gb = expr_b_fn(env)
        s.add(*ga, *gb)
        diff = va - vb
        s.add(z3.Or(diff > tolerance, diff < -tolerance))

        res = s.check()
        ms = (time.perf_counter() - t0) * 1000.0
        if res == z3.unsat:
            if blackboard is not None:
                blackboard.post_lemma(
                    author_agent="redundant_equiv_prover",
                    seam=quantity_name,
                    kind="EQUALITY",
                    lhs=f"{quantity_name}:{path_a_name}",
                    rhs=f"{quantity_name}:{path_b_name}",
                    relation="==",
                    confidence="PROVED",
                )
            return EquivalenceProofReport(
                quantity_name=quantity_name,
                path_a=path_a_name,
                path_b=path_b_name,
                status="EQUIVALENT_PROVED",
                tolerance=tolerance,
                elapsed_ms=ms,
                diagnostics=f"UNSAT: {path_a_name} == {path_b_name} within tol={tolerance}",
            )
        if res == z3.sat:
            m = s.model()
            a_val = _eval_num(m, va)
            b_val = _eval_num(m, vb)
            d_val = _eval_num(m, diff)
            wit = {k: _eval_num(m, env[k]) for k in var_domains}
            if blackboard is not None:
                blackboard.post_lemma(
                    author_agent="redundant_equiv_prover",
                    seam=quantity_name,
                    kind="DESYNC",
                    lhs=f"{quantity_name}:{path_a_name}",
                    rhs=f"{quantity_name}:{path_b_name}",
                    relation="!=",
                    witness={"val_a": a_val, "val_b": b_val, "delta": d_val, "inputs": wit},
                    confidence="WITNESS",
                )
            return EquivalenceProofReport(
                quantity_name=quantity_name,
                path_a=path_a_name,
                path_b=path_b_name,
                status="DIVERGENCE_FOUND",
                tolerance=tolerance,
                witness_inputs=wit,
                val_a=a_val,
                val_b=b_val,
                divergence_delta=d_val,
                elapsed_ms=ms,
                diagnostics=f"DIVERGENCE: {path_a_name}={a_val} != {path_b_name}={b_val} (delta={d_val})",
            )
        return EquivalenceProofReport(
            quantity_name=quantity_name,
            path_a=path_a_name,
            path_b=path_b_name,
            status="UNKNOWN",
            tolerance=tolerance,
            elapsed_ms=ms,
            diagnostics="Solver returned UNKNOWN",
        )

    @staticmethod
    def prove_upgrade_commutation(
        *,
        upgrade_name: str,
        state_domains: Dict[str, Tuple[int, int]],
        action_domains: Dict[str, Tuple[int, int]],
        v1_step: Callable[[StateDict, StateDict], Tuple[StateDict, List[z3.BoolRef]]],
        v2_step: Callable[[StateDict, StateDict], Tuple[StateDict, List[z3.BoolRef]]],
        migrate_state: Callable[[StateDict], StateDict],
        observable_fn: Callable[[StateDict], z3.ArithRef],
        tolerance: int = 0,
        timeout_ms: int = 4000,
    ) -> EquivalenceProofReport:
        """
        Operational replacement for speculative #28: checks whether storage migration /
        protocol upgrade commutes with user operations:
            obs(migrate(T_v1(S, u))) == obs(T_v2(migrate(S), u))
        Any counterexample is an exact cross-version upgrade divergence bug!
        """
        merged_domains = {**state_domains, **action_domains}
        s_keys = list(state_domains.keys())
        u_keys = list(action_domains.keys())

        def lhs_fn(env: Dict[str, z3.ArithRef]) -> Tuple[z3.ArithRef, List[z3.BoolRef]]:
            st = {k: env[k] for k in s_keys}
            act = {k: env[k] for k in u_keys}
            st_v1, g1 = v1_step(st, act)
            return observable_fn(migrate_state(st_v1)), g1

        def rhs_fn(env: Dict[str, z3.ArithRef]) -> Tuple[z3.ArithRef, List[z3.BoolRef]]:
            st = {k: env[k] for k in s_keys}
            act = {k: env[k] for k in u_keys}
            st_v2, g2 = v2_step(migrate_state(st), act)
            return observable_fn(st_v2), g2

        return RedundantComputationProver.prove_equivalence(
            quantity_name=f"upgrade_commutation:{upgrade_name}",
            path_a_name="migrate(T_v1(S,u))",
            path_b_name="T_v2(migrate(S),u)",
            var_domains=merged_domains,
            expr_a_fn=lhs_fn,
            expr_b_fn=rhs_fn,
            tolerance=tolerance,
            timeout_ms=timeout_ms,
        )


# ============================================================================
# 4. Upgrade #4 — No-Recovery-Path Negative-Space Prover
# ============================================================================

@dataclass
class NoRecoveryReport:
    invariant_name: str
    status: str  # "IRREVERSIBLE_TRAP_PROVED" | "RECOVERY_EXISTS" | "INVARIANT_UNBREAKABLE" | "UNKNOWN"
    trapped_state: Dict[str, Any] = field(default_factory=dict)
    recovery_ops_checked: List[str] = field(default_factory=list)
    elapsed_ms: float = 0.0
    diagnostics: str = ""


class NoRecoveryPathProver:
    """
    Upgrade #4 (Negative-Space Prover):
    Given a protocol invariant `I(S)` and ALL available recovery morphisms `R_1, ..., R_m`,
    uses exact Z3 universal quantification (`ForAll` over recovery parameters) to prove
    whether there exists a broken state `S*` (`~I(S*)`) from which NO recovery morphism can
    restore `I(S')` (or all recovery morphisms revert!).
    """

    @staticmethod
    def prove_no_recovery(
        *,
        invariant_name: str,
        manifold: ProtocolManifold,
        invariant_fn: Callable[[StateDict], z3.BoolRef],
        recovery_morphisms: Sequence[SymbolicMorphism],
        reachable_broken_constraints_fn: Optional[Callable[[StateDict], List[z3.BoolRef]]] = None,
        timeout_ms: int = 5000,
    ) -> NoRecoveryReport:
        t0 = time.perf_counter()
        s_star: StateDict = {c: _mk_var(f"trap_{c}", manifold.use_reals) for c in manifold.coord_names}
        solver = z3.Solver()
        solver.set("timeout", timeout_ms)

        for c, (lo, hi) in manifold.coord_domains.items():
            if c in s_star:
                solver.add(s_star[c] >= lo, s_star[c] <= hi)
        if reachable_broken_constraints_fn:
            solver.add(*reachable_broken_constraints_fn(s_star))

        # S* must break the invariant
        solver.add(z3.Not(invariant_fn(s_star)))

        # First check if a broken state even exists
        if solver.check() == z3.unsat:
            return NoRecoveryReport(
                invariant_name=invariant_name,
                status="INVARIANT_UNBREAKABLE",
                recovery_ops_checked=[r.name for r in recovery_morphisms],
                elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                diagnostics="No broken state S* exists inside the declared manifold domain.",
            )

        # Now add the negative-space condition: for EVERY recovery op r and EVERY parameter u,
        # either r's guards fail (reverts) OR the post-state STILL violates I!
        for r_idx, rm in enumerate(recovery_morphisms):
            q_vars = [_mk_var(f"q_{r_idx}_{p}", manifold.use_reals) for p in rm.param_names]
            p_map = dict(zip(rm.param_names, q_vars))
            dom_conds: List[z3.BoolRef] = []
            for p, v in p_map.items():
                if p in rm.param_domains:
                    lo, hi = rm.param_domains[p]
                    dom_conds.append(z3.And(v >= lo, v <= hi))
            upd, _dv, op_guards = rm.transition(dict(s_star), p_map)
            post = {**s_star, **upd}
            # Cannot succeed AND restore invariant
            cannot_restore = z3.Implies(
                z3.And(*(dom_conds + op_guards)) if (dom_conds or op_guards) else z3.BoolVal(True),
                z3.Not(invariant_fn(post)),
            )
            if q_vars:
                solver.add(z3.ForAll(q_vars, cannot_restore))
            else:
                solver.add(cannot_restore)

        res = solver.check()
        ms = (time.perf_counter() - t0) * 1000.0
        if res == z3.sat:
            m = solver.model()
            trapped = {c: _eval_num(m, s_star[c]) for c in manifold.coord_names}
            return NoRecoveryReport(
                invariant_name=invariant_name,
                status="IRREVERSIBLE_TRAP_PROVED",
                trapped_state=trapped,
                recovery_ops_checked=[r.name for r in recovery_morphisms],
                elapsed_ms=ms,
                diagnostics=f"IRREVERSIBLE_TRAP: found S*={trapped} where ALL {len(recovery_morphisms)} recovery ops fail to restore `{invariant_name}`.",
            )
        if res == z3.unsat:
            return NoRecoveryReport(
                invariant_name=invariant_name,
                status="RECOVERY_EXISTS",
                recovery_ops_checked=[r.name for r in recovery_morphisms],
                elapsed_ms=ms,
                diagnostics=f"RECOVERY_EXISTS: every broken state admits a restoring recovery transition.",
            )
        return NoRecoveryReport(
            invariant_name=invariant_name,
            status="UNKNOWN",
            recovery_ops_checked=[r.name for r in recovery_morphisms],
            elapsed_ms=ms,
            diagnostics="Quantified negative-space solver returned UNKNOWN.",
        )


# ============================================================================
# 5. Upgrade #22 — Cross-User Temporal / Ordering Commutativity Prover
# ============================================================================

@dataclass
class CrossUserOrderReport:
    op_actor_a: str
    op_actor_b: str
    commutative_and_fair: bool
    actor_a_gain_ab_minus_ba: Any
    actor_b_loss_ab_minus_ba: Any
    initial_state: Dict[str, Any] = field(default_factory=dict)
    params_a: Dict[str, Any] = field(default_factory=dict)
    params_b: Dict[str, Any] = field(default_factory=dict)
    elapsed_ms: float = 0.0
    diagnostics: str = ""


class CrossUserCommutativityProver:
    """
    Upgrade #22: Multi-actor generalization of floor-before-add / ordering unfairness.
    Tests whether `(ActorA: opA -> ActorB: opB)` vs `(ActorB: opB -> ActorA: opA)` yields
    a strictly order-dependent transfer where ActorA gains OR ActorB loses beyond `fair_tol`.
    """

    @staticmethod
    def prove_order_fairness(
        *,
        manifold: ProtocolManifold,
        op_actor_a: SymbolicMorphism,
        op_actor_b: SymbolicMorphism,
        actor_a_value_fn: Callable[[StateDict, z3.ArithRef], z3.ArithRef],
        actor_b_value_fn: Callable[[StateDict, z3.ArithRef], z3.ArithRef],
        initial_constraints_fn: Optional[Callable[[StateDict], List[z3.BoolRef]]] = None,
        fair_tolerance: int = 0,
        timeout_ms: int = 4000,
    ) -> CrossUserOrderReport:
        t0 = time.perf_counter()
        s0: StateDict = {c: _mk_var(f"s0_{c}", manifold.use_reals) for c in manifold.coord_names}
        s = z3.Solver()
        s.set("timeout", timeout_ms)
        for c, (lo, hi) in manifold.coord_domains.items():
            if c in s0:
                s.add(s0[c] >= lo, s0[c] <= hi)
        if initial_constraints_fn:
            s.add(*initial_constraints_fn(s0))

        pa = {p: _mk_var(f"pa_{p}", manifold.use_reals) for p in op_actor_a.param_names}
        pb = {p: _mk_var(f"pb_{p}", manifold.use_reals) for p in op_actor_b.param_names}
        for p, (lo, hi) in op_actor_a.param_domains.items():
            s.add(pa[p] >= lo, pa[p] <= hi)
        for p, (lo, hi) in op_actor_b.param_domains.items():
            s.add(pb[p] >= lo, pb[p] <= hi)

        # Ordering 1: A then B
        u1a, dva1, g1a = op_actor_a.transition(dict(s0), pa)
        s1a = {**s0, **u1a}
        u1b, dvb1, g1b = op_actor_b.transition(dict(s1a), pb)
        s1_end = {**s1a, **u1b}

        # Ordering 2: B then A
        u2b, dvb2, g2b = op_actor_b.transition(dict(s0), pb)
        s2b = {**s0, **u2b}
        u2a, dva2, g2a = op_actor_a.transition(dict(s2b), pa)
        s2_end = {**s2b, **u2a}

        va1 = actor_a_value_fn(s1_end, dva1)
        va2 = actor_a_value_fn(s2_end, dva2)
        vb1 = actor_b_value_fn(s1_end, dvb1)
        vb2 = actor_b_value_fn(s2_end, dvb2)

        gain_a = va1 - va2
        loss_b = vb2 - vb1  # positive when B is worse off under A->B than B->A

        s.add(*g1a, *g1b, *g2b, *g2a)
        s.add(z3.Or(gain_a > fair_tolerance, loss_b > fair_tolerance))

        res = s.check()
        ms = (time.perf_counter() - t0) * 1000.0
        if res == z3.sat:
            m = s.model()
            ga_v = _eval_num(m, gain_a)
            lb_v = _eval_num(m, loss_b)
            return CrossUserOrderReport(
                op_actor_a=op_actor_a.name,
                op_actor_b=op_actor_b.name,
                commutative_and_fair=False,
                actor_a_gain_ab_minus_ba=ga_v,
                actor_b_loss_ab_minus_ba=lb_v,
                initial_state={c: _eval_num(m, s0[c]) for c in manifold.coord_names},
                params_a={p: _eval_num(m, pa[p]) for p in op_actor_a.param_names},
                params_b={p: _eval_num(m, pb[p]) for p in op_actor_b.param_names},
                elapsed_ms=ms,
                diagnostics=f"ORDER_NONCOMMUTATIVE: A->B gives ActorA +{ga_v}, costs ActorB -{lb_v} vs B->A",
            )
        return CrossUserOrderReport(
            op_actor_a=op_actor_a.name,
            op_actor_b=op_actor_b.name,
            commutative_and_fair=True,
            actor_a_gain_ab_minus_ba=0,
            actor_b_loss_ab_minus_ba=0,
            elapsed_ms=ms,
            diagnostics=f"COMMUTATIVE_FAIR ({res}): order-independent within tol={fair_tolerance}",
        )
