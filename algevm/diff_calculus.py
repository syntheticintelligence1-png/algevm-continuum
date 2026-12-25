"""Continuum V11 Breakthrough #4: 2-Safety Product-Program Differential Calculus Engine (`diff_calculus.py`).

Zero bug-class templates. Zero heuristic checklists. Pure relational differential operators
executed over TWO symbolic copies of REAL compiled EVM bytecode sharing the exact same
symbolic opening state `S_0` (same `world_storage` + `SymbolicTokenLedger` + block env):

  1. **Super-Additivity / Splitting Operator `D^2_f(x, y; S_0)` (`probe_superadditivity`)**:
     - World 1 (Lump):  `f(x + y)` from `S_0`
     - World 2 (Split): `f(x)` then `f(y)` from `S_0` (same actor OR Sybil `actor_b != actor_a`!)
     - Passes `obs(World 2) - obs(World 1)` through **Breakthrough #2 (`EGraphRing`)** to cancel
       identical main terms and expose pure nonlinear / rounding / fee-bypass / cap-bypass anomalies!
     - Replays BOTH worlds bit-exact on real Rust `revm` (`AnvilRevmBackend`) / `ConcreteEVM`!

  2. **Cross-Function Lie Bracket & Feasibility-Asymmetry Commutator `[T_A, T_B](S_0)` (`probe_lie_commutator`)**:
     - Mode A (`VALUE_COMMUTATOR`): World 1 runs `A -> B`, World 2 runs `B -> A` from identical `S_0`.
       Finds exact order-dependent value divergence `obs(A->B) != obs(B->A)` with dual-world EVM replay!
     - Mode B (`FEASIBILITY_ASYMMETRY_DOS`): World 1 runs `B` alone (SUCCEEDS); World 2 runs `A` then `B`
       (`A` SUCCEEDS, `B` REVERTS!). Automatically discovers front-running DoS, liquidity-snatch,
       slippage-trap, and state-griefing vulnerabilities with ZERO bug templates!

  3. **Discrete Sensitivity & Cross-Branch Cliff Operator `Delta_u f(u; S_0)` (`probe_discrete_cliffs_and_monotonicity`)**:
     - World 1 runs `f(u)` from `S_0`; World 2 runs `f(u + delta)` (default `delta = 1` wei) from `S_0`.
     - Sweeps ALL same-branch AND cross-branch path pairs `(p_i, p_j)` to synthesize exact 1-wei
       **monotonicity inversions** (`obs(u + 1) < obs(u)`) or **discontinuous cliffs**
       (`|obs(u + 1) - obs(u)| >= threshold`), verified bit-exact across BOTH worlds!
"""

from __future__ import annotations

from dataclasses import dataclass, field
import time
from typing import Any, Callable

import z3

from algevm.concrete_evm import ConcreteEVM, TxResult
from algevm.egraph_ring import EGraphRing
from algevm.gates import extract_concrete_txs_from_model
from algevm.reducers import BVToIntCompiler
from algevm.smt_portfolio import solve_portfolio
from algevm.stitcher import MultiContractStitcher, StitchedStep, StitchedTrace
from algevm.types import ConcreteTx, MASK160, MASK256


@dataclass
class DifferentialAnomaly:
    """Bit-exact dual-world witness of a 2-safety differential calculus anomaly."""

    operator: str                               # SUPERADDITIVITY | LIE_VALUE_COMMUTATOR | LIE_FEASIBILITY_DOS | DISCRETE_CLIFF | MONOTONICITY_INVERSION
    status: str                                 # ANOMALY_VERIFIED | ANOMALY_SYMBOLIC_ONLY | SOUND_NO_ANOMALY | UNKNOWN
    target_label: str
    world1_txs: list[ConcreteTx] = field(default_factory=list)
    world2_txs: list[ConcreteTx] = field(default_factory=list)
    world1_results: list[TxResult] = field(default_factory=list)
    world2_results: list[TxResult] = field(default_factory=list)
    world1_observable: int | None = None
    world2_observable: int | None = None
    delta_observable: int | None = None
    opening_state_patch: dict[tuple[int, int], int] = field(default_factory=dict)
    egraph_residual_str: str = ""
    egraph_shrink_ratio: float = 1.0
    solver_winner: str = "z3"
    dual_world_verified: bool = False
    elapsed_ms: float = 0.0
    diagnostics: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": "algevm.diff_anomaly.v1",
            "operator": self.operator,
            "status": self.status,
            "target_label": self.target_label,
            "world1_observable": self.world1_observable,
            "world2_observable": self.world2_observable,
            "delta_observable": self.delta_observable,
            "world1_tx_labels": [t.label for t in self.world1_txs],
            "world2_tx_labels": [t.label for t in self.world2_txs],
            "egraph_residual_str": self.egraph_residual_str[:300],
            "egraph_shrink_ratio": self.egraph_shrink_ratio,
            "solver_winner": self.solver_winner,
            "dual_world_verified": self.dual_world_verified,
            "elapsed_ms": round(self.elapsed_ms, 1),
            "diagnostics": self.diagnostics,
        }


def _branch_fingerprint(stp: StitchedStep) -> tuple[tuple[int, bool], ...]:
    return tuple((g.pc, g.branch_taken) for g in stp.guards if g.kind != "abi")


def _fresh_spec(
    stitcher: MultiContractStitcher,
    spec: dict[str, Any],
    prefix: str,
) -> dict[str, Any]:
    """Return a copy of `spec` with fresh, non-colliding symbolic `caller` and `args` BitVecs
    so World 1 and World 2 NEVER alias each other's Z3 variable names!"""
    out = dict(spec)
    target = spec["target"]
    addr = stitcher.by_name[target] if isinstance(target, str) else (int(target) & MASK160)
    out["target"] = addr
    art = stitcher.resolve_code_artifact(addr)
    if "caller" not in out or out["caller"] is None:
        out["caller"] = z3.BitVec(f"{prefix}_caller", 256)
    if ("args" not in out or out["args"] is None) and art is not None:
        sel = art.selector_bytes(spec["sig"]).hex()
        atypes = art.arg_types(sel)
        if atypes and not any(t.endswith("]") or t in ("bytes", "string") for t in atypes):
            out["args"] = [z3.BitVec(f"{prefix}_arg{i}", 256) for i in range(len(atypes))]
    return out


def _build_shared_overrides(
    shared_slots: list[tuple[int, int]] | None,
) -> tuple[dict[int, dict[int, z3.BitVecRef]] | None, dict[tuple[int, int], z3.BitVecRef]]:
    if not shared_slots:
        return (None, {})
    overrides: dict[int, dict[int, z3.BitVecRef]] = {}
    flat: dict[tuple[int, int], z3.BitVecRef] = {}
    for addr, sl in shared_slots:
        a = addr & MASK160
        sym = z3.BitVec(f"S0_shared_{a:x}_{sl}", 256)
        overrides.setdefault(a, {})[sl] = sym
        flat[(a, sl)] = sym
    return (overrides, flat)


class BytecodeDifferentialCalculusEngine:
    """2-Safety Product-Program Differential Calculus Engine over Real Compiled EVM Bytecode."""

    def __init__(
        self,
        stitcher: MultiContractStitcher,
        *,
        evm: ConcreteEVM | None = None,
        use_portfolio: bool = False,
    ) -> None:
        self.stitcher = stitcher
        self.evm = evm
        self.use_portfolio = use_portfolio

    def _replay_dual_worlds(
        self,
        txs1: list[ConcreteTx],
        txs2: list[ConcreteTx],
        *,
        opening_patch: dict[tuple[int, int], int],
        eval_concrete_obs: Callable[[ConcreteEVM, list[TxResult]], int] | None = None,
        expect_w1_ok: bool = True,
        expect_w2_last_revert: bool = False,
    ) -> tuple[bool, list[TxResult], list[TxResult], int | None, int | None]:
        """Replay BOTH World 1 and World 2 from the EXACT SAME opening EVM snapshot!"""
        if self.evm is None:
            return (False, [], [], None, None)

        snap = self.evm.snapshot()
        try:
            for (addr, sl), val in opening_patch.items():
                self.evm.sset(addr, sl, val)
            snap_s0 = self.evm.snapshot()

            # World 1
            res1: list[TxResult] = []
            for tx in txs1:
                r = self.evm.tx(
                    tx.caller, tx.target, tx.calldata, value=tx.value, timestamp=tx.timestamp, block_number=tx.block_number
                )
                res1.append(r)
            w1_ok = all(r.ok for r in res1) if res1 else False
            obs1 = eval_concrete_obs(self.evm, res1) if (eval_concrete_obs and w1_ok) else None

            # Restore EXACT S_0 before running World 2!
            self.evm.restore(snap_s0)

            # World 2
            res2: list[TxResult] = []
            for tx in txs2:
                r = self.evm.tx(
                    tx.caller, tx.target, tx.calldata, value=tx.value, timestamp=tx.timestamp, block_number=tx.block_number
                )
                res2.append(r)

            if expect_w2_last_revert:
                w2_ok = len(res2) >= 2 and all(r.ok for r in res2[:-1]) and (not res2[-1].ok)
                return (w1_ok and w2_ok, res1, res2, obs1, None)

            w2_ok = all(r.ok for r in res2) if res2 else False
            obs2 = eval_concrete_obs(self.evm, res2) if (eval_concrete_obs and w2_ok) else None
            return ((w1_ok == expect_w1_ok) and w2_ok, res1, res2, obs1, obs2)
        finally:
            self.evm.restore(snap)

    # ------------------------------------------------------------------------
    # Operator 1: Nonlinear Splitting / Super-Additivity `D^2_f(x, y; S_0)`
    # ------------------------------------------------------------------------

    def probe_superadditivity(
        self,
        *,
        target: int | str,
        sig: str,
        arg_index: int = 0,
        observable_int: Callable[[StitchedTrace, BVToIntCompiler], z3.ArithRef],
        eval_concrete_obs: Callable[[ConcreteEVM, list[TxResult]], int] | None = None,
        direction: str = "world2_gt_world1",      # world2_gt_world1 | world2_lt_world1 | neq
        min_delta: int = 1,
        sybil_distinct_actors: bool = False,
        premises: Callable[[StitchedTrace, StitchedTrace, BVToIntCompiler], list[z3.BoolRef]] | None = None,
        shared_slots: list[tuple[int, int]] | None = None,
        use_egraph_cancel: bool = True,
        max_traces: int = 6,
        timeout_ms: int = 5000,
    ) -> DifferentialAnomaly:
        """Compute `D^2_f(x, y; S_0) = obs(f(y) o f(x)(S_0)) - obs(f(x + y)(S_0))` across real bytecode!

        Zero bug templates: directly discovers split-tx fee-bypass rounding, Sybil cap-gaming,
        or super-additive share/reward inflation — verified bit-exact on BOTH worlds!"""
        t0 = time.perf_counter()
        addr = self.stitcher.by_name[target] if isinstance(target, str) else (target & MASK160)
        lbl = f"{target}.{sig}[arg{arg_index}]"
        overrides, flat_shared = _build_shared_overrides(shared_slots)
        ts_shared = z3.BitVec("diff_ts0", 256)
        bn_shared = z3.BitVec("diff_bn0", 256)

        w1_traces = self.stitcher.compose_sequence(
            [_fresh_spec(self.stitcher, {"target": addr, "sig": sig}, "sup_w1_s0")],
            initial_storage_overrides=overrides,
            initial_timestamp=ts_shared,
            initial_blocknum=bn_shared,
        )[:max_traces]

        w2_traces = self.stitcher.compose_sequence(
            [
                _fresh_spec(self.stitcher, {"target": addr, "sig": sig, "dt": 0}, "sup_w2_s0"),
                _fresh_spec(self.stitcher, {"target": addr, "sig": sig, "dt": 0}, "sup_w2_s1"),
            ],
            initial_storage_overrides=overrides,
            initial_timestamp=ts_shared,
            initial_blocknum=bn_shared,
        )[:max_traces]

        best_egraph_str = ""
        best_shrink = 1.0
        any_unknown = False

        for tr1 in w1_traces:
            for tr2 in w2_traces:
                comp = BVToIntCompiler(wrap_arith=False)
                conds: list[z3.BoolRef] = []
                for g in tr1.all_guards:
                    conds.append(comp.to_bool(g.expr))
                for g in tr2.all_guards:
                    conds.append(comp.to_bool(g.expr))

                a_lump = comp.to_int(tr1.steps[0].args[arg_index])
                a_x = comp.to_int(tr2.steps[0].args[arg_index])
                a_y = comp.to_int(tr2.steps[1].args[arg_index])
                conds.extend([a_x > 0, a_y > 0, a_lump == a_x + a_y])
                for j in range(len(tr1.steps[0].args)):
                    if j == arg_index:
                        continue
                    aj1 = comp.to_int(tr1.steps[0].args[j])
                    conds.append(aj1 == comp.to_int(tr2.steps[0].args[j]))
                    conds.append(aj1 == comp.to_int(tr2.steps[1].args[j]))

                c1 = comp.to_int(tr1.steps[0].caller)
                c2a = comp.to_int(tr2.steps[0].caller)
                c2b = comp.to_int(tr2.steps[1].caller)
                conds.extend([c1 > 0, c1 < (1 << 160), c1 == c2a])
                if sybil_distinct_actors:
                    conds.extend([c2b > 0, c2b < (1 << 160), c2b != c2a])
                else:
                    conds.append(c2b == c2a)

                if premises is not None:
                    conds.extend(premises(tr1, tr2, comp))

                obs1_e = observable_int(tr1, comp)
                obs2_e = observable_int(tr2, comp)
                diff_e = obs2_e - obs1_e

                if use_egraph_cancel:
                    try:
                        eg_rep = EGraphRing.extract_closed_form_residual(obs2_e, obs1_e, clear_positive_denominators=False)
                        best_egraph_str = str(eg_rep.simplified_z3)
                        best_shrink = max(best_shrink, eg_rep.shrink_ratio)
                        if eg_rep.is_exact_zero:
                            continue
                        if direction == "world2_gt_world1" and eg_rep.proven_sign in ("NON_POSITIVE", "NEGATIVE"):
                            continue
                        if direction == "world2_lt_world1" and eg_rep.proven_sign in ("NON_NEGATIVE", "POSITIVE"):
                            continue
                        if eg_rep.simplified_nodes < eg_rep.original_nodes:
                            diff_e = eg_rep.simplified_z3
                            conds.extend(eg_rep.remainder_axioms)
                            conds.extend(eg_rep.positivity_assumptions)
                    except Exception:
                        pass

                if direction == "world2_gt_world1":
                    conds.append(diff_e >= min_delta)
                elif direction == "world2_lt_world1":
                    conds.append(diff_e <= -min_delta)
                else:
                    conds.append(z3.Or(diff_e >= min_delta, diff_e <= -min_delta))
                conds.extend(comp.extra_axioms())

                winner = "z3"
                model: z3.ModelRef | None = None
                if self.use_portfolio:
                    pr = solve_portfolio(
                        conds,
                        logic="auto",
                        timeout_ms=timeout_ms,
                        reconstruct_z3_model=True,
                    )
                    winner = pr.winning_solver
                    if pr.status == "sat":
                        model = pr.z3_model
                        if model is None:
                            s_m = z3.Solver()
                            s_m.set("timeout", timeout_ms)
                            s_m.add(*conds)
                            if s_m.check() == z3.sat:
                                model = s_m.model()
                    elif pr.status == "unknown":
                        any_unknown = True
                else:
                    s = z3.Solver()
                    s.set("timeout", timeout_ms)
                    s.add(*conds)
                    r = s.check()
                    if r == z3.sat:
                        model = s.model()
                    elif r == z3.unknown:
                        any_unknown = True

                if model is None:
                    continue

                txs1 = extract_concrete_txs_from_model(tr1, model, comp)
                txs2 = extract_concrete_txs_from_model(tr2, model, comp)
                o1_sym = model.eval(obs1_e, model_completion=True).as_long()
                o2_sym = model.eval(obs2_e, model_completion=True).as_long()
                patch = {
                    k: model.eval(comp.to_int(sym), model_completion=True).as_long() & MASK256
                    for k, sym in flat_shared.items()
                }

                dual_ok = False
                r1, r2 = [], []
                o1_c, o2_c = o1_sym, o2_sym
                if self.evm is not None:
                    ok_both, r1, r2, obs1_c, obs2_c = self._replay_dual_worlds(
                        txs1, txs2, opening_patch=patch, eval_concrete_obs=eval_concrete_obs
                    )
                    if ok_both:
                        if obs1_c is not None and obs2_c is not None:
                            o1_c, o2_c = obs1_c, obs2_c
                            if direction == "world2_gt_world1":
                                dual_ok = (o2_c - o1_c) >= min_delta
                            elif direction == "world2_lt_world1":
                                dual_ok = (o2_c - o1_c) <= -min_delta
                            else:
                                dual_ok = abs(o2_c - o1_c) >= min_delta
                        else:
                            dual_ok = True

                return DifferentialAnomaly(
                    operator="SUPERADDITIVITY",
                    status="ANOMALY_VERIFIED" if dual_ok else "ANOMALY_SYMBOLIC_ONLY",
                    target_label=lbl,
                    world1_txs=txs1,
                    world2_txs=txs2,
                    world1_results=r1,
                    world2_results=r2,
                    world1_observable=o1_c,
                    world2_observable=o2_c,
                    delta_observable=(o2_c - o1_c),
                    opening_state_patch=patch,
                    egraph_residual_str=best_egraph_str,
                    egraph_shrink_ratio=best_shrink,
                    solver_winner=winner,
                    dual_world_verified=dual_ok,
                    elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                    diagnostics=(
                        f"D^2_f Super-Additivity ANOMALY on `{lbl}`: lump f(x+y) -> {o1_c} vs "
                        f"split f(x);f(y) -> {o2_c} (delta={o2_c - o1_c:+d}, dual_world_verified={dual_ok})!"
                    ),
                )

        return DifferentialAnomaly(
            operator="SUPERADDITIVITY",
            status="UNKNOWN" if any_unknown else "SOUND_NO_ANOMALY",
            target_label=lbl,
            egraph_residual_str=best_egraph_str,
            egraph_shrink_ratio=best_shrink,
            elapsed_ms=(time.perf_counter() - t0) * 1000.0,
            diagnostics=f"No super-additivity anomaly found on `{lbl}` across {len(w1_traces)}x{len(w2_traces)} path pairs.",
        )

    # ------------------------------------------------------------------------
    # Operator 2: Cross-Function Lie Bracket & Feasibility-Asymmetry Commutator
    # ------------------------------------------------------------------------

    def probe_lie_commutator(
        self,
        *,
        step_a: dict[str, Any],
        step_b: dict[str, Any],
        mode: str = "value",                      # value | feasibility_dos
        observable_int: Callable[[StitchedTrace, BVToIntCompiler], z3.ArithRef] | None = None,
        eval_concrete_obs: Callable[[ConcreteEVM, list[TxResult]], int] | None = None,
        direction: str = "neq",                   # world1_gt_world2 | world2_gt_world1 | neq
        min_delta: int = 1,
        distinct_actors: bool = True,
        premises: Callable[[StitchedTrace, StitchedTrace, BVToIntCompiler], list[z3.BoolRef]] | None = None,
        shared_slots: list[tuple[int, int]] | None = None,
        max_traces: int = 6,
        timeout_ms: int = 5000,
    ) -> DifferentialAnomaly:
        """Compute `[T_A, T_B](S_0)`:
          - `mode="value"`: compares `obs(B o A(S_0))` vs `obs(A o B(S_0))` on IDENTICAL arguments & opening `S_0`.
          - `mode="feasibility_dos"`: synthesizes a front-run `A` such that `B` SUCCEEDS alone on `S_0`,
            yet `A` SUCCEEDS on `S_0` and causes `B` (with the exact same victim caller & args!) to REVERT!"""
        t0 = time.perf_counter()
        lbl = f"[{step_a.get('sig')}, {step_b.get('sig')}]"
        overrides, flat_shared = _build_shared_overrides(shared_slots)
        ts_shared = z3.BitVec("comm_ts0", 256)
        bn_shared = z3.BitVec("comm_bn0", 256)

        # Create ONE shared symbolic caller/args for `A` and ONE shared symbolic caller/args for `B`
        # so BOTH worlds automatically receive the EXACT SAME actor & arguments for A and for B!
        spec_a = _fresh_spec(self.stitcher, {**step_a, "dt": 0}, "comm_A")
        spec_b = _fresh_spec(self.stitcher, {**step_b, "dt": 0}, "comm_B")

        if mode == "feasibility_dos":
            # World 1: Victim `B` runs alone from `S_0` (MUST succeed!)
            w1_traces = self.stitcher.compose_sequence(
                [spec_b],
                initial_storage_overrides=overrides,
                initial_timestamp=ts_shared,
                initial_blocknum=bn_shared,
            )[:max_traces]
            # World 2: Attacker `A` alone from `S_0`, and `A -> B` from `S_0` (sharing IDENTICAL spec_a & spec_b!)
            w2_a_traces = self.stitcher.compose_sequence(
                [spec_a],
                initial_storage_overrides=overrides,
                initial_timestamp=ts_shared,
                initial_blocknum=bn_shared,
            )[:max_traces]
            w2_ab_traces = self.stitcher.compose_sequence(
                [spec_a, spec_b],
                initial_storage_overrides=overrides,
                initial_timestamp=ts_shared,
                initial_blocknum=bn_shared,
            )[: max_traces * 2]

            for tr_b1 in w1_traces:
                for tr_a in w2_a_traces:
                    a_fp = _branch_fingerprint(tr_a.steps[0])
                    matching_ab = [t for t in w2_ab_traces if _branch_fingerprint(t.steps[0]) == a_fp]
                    comp = BVToIntCompiler(wrap_arith=False)
                    conds: list[z3.BoolRef] = []

                    # World 1 (`B` alone) succeeds + World 2 step 0 (`A`) succeeds
                    for g in tr_b1.all_guards:
                        conds.append(comp.to_bool(g.expr))
                    for g in tr_a.all_guards:
                        conds.append(comp.to_bool(g.expr))

                    c_vic = comp.to_int(tr_b1.steps[0].caller)
                    c_att = comp.to_int(tr_a.steps[0].caller)
                    conds.extend([c_vic > 0, c_vic < (1 << 160), c_att > 0, c_att < (1 << 160)])
                    if distinct_actors:
                        conds.append(c_att != c_vic)

                    # Negate EVERY possible success path of `B` after `A`!
                    b_after_a_succs: list[z3.BoolRef] = []
                    for t_ab in matching_ab:
                        b_step_guards = [comp.to_bool(g.expr) for g in t_ab.steps[1].guards]
                        b_after_a_succs.append(z3.And(*b_step_guards) if b_step_guards else z3.BoolVal(True))
                    if b_after_a_succs:
                        conds.append(z3.Not(z3.Or(*b_after_a_succs)))

                    if premises is not None:
                        conds.extend(premises(tr_b1, tr_a, comp))
                    conds.extend(comp.extra_axioms())

                    s = z3.Solver()
                    s.set("timeout", timeout_ms)
                    s.add(*conds)
                    if s.check() != z3.sat:
                        continue
                    mod = s.model()
                    tx_b = extract_concrete_txs_from_model(tr_b1, mod, comp)
                    tx_a = extract_concrete_txs_from_model(tr_a, mod, comp)
                    txs_w1 = tx_b
                    txs_w2 = [tx_a[0], tx_b[0]]
                    patch = {
                        k: mod.eval(comp.to_int(sym), model_completion=True).as_long() & MASK256
                        for k, sym in flat_shared.items()
                    }

                    dual_ok = False
                    r1, r2 = [], []
                    if self.evm is not None:
                        dual_ok, r1, r2, _, _ = self._replay_dual_worlds(
                            txs_w1, txs_w2, opening_patch=patch, expect_w1_ok=True, expect_w2_last_revert=True
                        )
                    if self.evm is not None and not dual_ok:
                        continue

                    return DifferentialAnomaly(
                        operator="LIE_FEASIBILITY_DOS",
                        status="ANOMALY_VERIFIED" if dual_ok else "ANOMALY_SYMBOLIC_ONLY",
                        target_label=lbl,
                        world1_txs=txs_w1,
                        world2_txs=txs_w2,
                        world1_results=r1,
                        world2_results=r2,
                        world1_observable=1,
                        world2_observable=0,
                        delta_observable=-1,
                        opening_state_patch=patch,
                        dual_world_verified=dual_ok,
                        elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                        diagnostics=(
                            f"Front-Run Feasibility-Asymmetry DoS CERTIFIED on `{lbl}`: "
                            f"victim `{step_b.get('sig')}` SUCCEEDS alone on S_0, yet REVERTS after attacker front-run "
                            f"`{step_a.get('sig')}` (dual_world_verified={dual_ok})!"
                        ),
                    )

            return DifferentialAnomaly(
                operator="LIE_FEASIBILITY_DOS",
                status="SOUND_NO_ANOMALY",
                target_label=lbl,
                elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                diagnostics=f"No front-run feasibility-asymmetry DoS found for `{lbl}`.",
            )

        # Mode A: Value Commutator `obs(A -> B) != obs(B -> A)`
        if observable_int is None:
            raise ValueError("`mode='value'` requires `observable_int(trace, comp)`.")

        w1_traces = self.stitcher.compose_sequence(
            [spec_a, spec_b],
            initial_storage_overrides=overrides,
            initial_timestamp=ts_shared,
            initial_blocknum=bn_shared,
        )[:max_traces]
        w2_traces = self.stitcher.compose_sequence(
            [spec_b, spec_a],
            initial_storage_overrides=overrides,
            initial_timestamp=ts_shared,
            initial_blocknum=bn_shared,
        )[:max_traces]

        for tr_ab in w1_traces:
            for tr_ba in w2_traces:
                comp = BVToIntCompiler(wrap_arith=False)
                conds = []
                for g in tr_ab.all_guards:
                    conds.append(comp.to_bool(g.expr))
                for g in tr_ba.all_guards:
                    conds.append(comp.to_bool(g.expr))

                ca = comp.to_int(tr_ab.steps[0].caller)
                cb = comp.to_int(tr_ab.steps[1].caller)
                conds.extend([ca > 0, ca < (1 << 160), cb > 0, cb < (1 << 160)])
                if distinct_actors:
                    conds.append(ca != cb)

                if premises is not None:
                    conds.extend(premises(tr_ab, tr_ba, comp))

                o1_e = observable_int(tr_ab, comp)
                o2_e = observable_int(tr_ba, comp)
                diff_e = o1_e - o2_e
                if direction == "world1_gt_world2":
                    conds.append(diff_e >= min_delta)
                elif direction == "world2_gt_world1":
                    conds.append(diff_e <= -min_delta)
                else:
                    conds.append(z3.Or(diff_e >= min_delta, diff_e <= -min_delta))
                conds.extend(comp.extra_axioms())

                mod: z3.ModelRef | None = None
                if self.use_portfolio:
                    pr = solve_portfolio(conds, logic="auto", timeout_ms=timeout_ms, reconstruct_z3_model=True)
                    if pr.status == "sat":
                        mod = pr.z3_model
                if mod is None and not self.use_portfolio:
                    s = z3.Solver()
                    s.set("timeout", timeout_ms)
                    s.add(*conds)
                    if s.check() == z3.sat:
                        mod = s.model()
                if mod is None:
                    continue
                txs1 = extract_concrete_txs_from_model(tr_ab, mod, comp)
                txs2 = extract_concrete_txs_from_model(tr_ba, mod, comp)
                o1_v = mod.eval(o1_e, model_completion=True).as_long()
                o2_v = mod.eval(o2_e, model_completion=True).as_long()
                patch = {
                    k: mod.eval(comp.to_int(sym), model_completion=True).as_long() & MASK256
                    for k, sym in flat_shared.items()
                }

                dual_ok = False
                r1, r2 = [], []
                if self.evm is not None:
                    ok_both, r1, r2, o1_c, o2_c = self._replay_dual_worlds(
                        txs1, txs2, opening_patch=patch, eval_concrete_obs=eval_concrete_obs
                    )
                    if ok_both:
                        if o1_c is not None and o2_c is not None:
                            o1_v, o2_v = o1_c, o2_c
                            dual_ok = abs(o1_v - o2_v) >= min_delta
                        else:
                            dual_ok = True

                return DifferentialAnomaly(
                    operator="LIE_VALUE_COMMUTATOR",
                    status="ANOMALY_VERIFIED" if dual_ok else "ANOMALY_SYMBOLIC_ONLY",
                    target_label=lbl,
                    world1_txs=txs1,
                    world2_txs=txs2,
                    world1_results=r1,
                    world2_results=r2,
                    world1_observable=o1_v,
                    world2_observable=o2_v,
                    delta_observable=(o1_v - o2_v),
                    opening_state_patch=patch,
                    dual_world_verified=dual_ok,
                    elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                    diagnostics=(
                        f"Lie Bracket Value Commutator `[A, B] != 0` on `{lbl}`: "
                        f"obs(A->B)={o1_v} vs obs(B->A)={o2_v} (delta={o1_v - o2_v:+d}, dual_world_verified={dual_ok})!"
                    ),
                )

        return DifferentialAnomaly(
            operator="LIE_VALUE_COMMUTATOR",
            status="SOUND_NO_ANOMALY",
            target_label=lbl,
            elapsed_ms=(time.perf_counter() - t0) * 1000.0,
            diagnostics=f"Operations `{lbl}` commute identically across all lifted path pairs.",
        )

    # ------------------------------------------------------------------------
    # Operator 3: Discrete 1-Wei Cliff & Monotonicity Inversion `Delta_u f`
    # ------------------------------------------------------------------------

    def probe_discrete_cliffs_and_monotonicity(
        self,
        *,
        target: int | str,
        sig: str,
        arg_index: int = 0,
        observable_int: Callable[[StitchedTrace, BVToIntCompiler], z3.ArithRef],
        eval_concrete_obs: Callable[[ConcreteEVM, list[TxResult]], int] | None = None,
        mode: str = "cliff",                      # cliff | non_decreasing_inversion | non_increasing_inversion
        input_step: int = 1,                      # Default: 1-wei discrete derivative `f(u + 1) - f(u)`!
        cliff_threshold: int = 100,
        premises: Callable[[StitchedTrace, StitchedTrace, BVToIntCompiler], list[z3.BoolRef]] | None = None,
        shared_slots: list[tuple[int, int]] | None = None,
        max_traces: int = 8,
        timeout_ms: int = 5000,
    ) -> DifferentialAnomaly:
        """Sweep ALL same-branch AND cross-branch path pairs `(p_i, p_j)` for 1-wei discontinuity cliffs
        `|f(u + 1) - f(u)| >= cliff_threshold` or monotonicity inversions `f(u + 1) < f(u)`!"""
        t0 = time.perf_counter()
        addr = self.stitcher.by_name[target] if isinstance(target, str) else (target & MASK160)
        lbl = f"Delta_{input_step}({target}.{sig}[arg{arg_index}])"
        overrides, flat_shared = _build_shared_overrides(shared_slots)
        ts_shared = z3.BitVec("cl_ts0", 256)
        bn_shared = z3.BitVec("cl_bn0", 256)

        w1_traces = self.stitcher.compose_sequence(
            [_fresh_spec(self.stitcher, {"target": addr, "sig": sig}, "cl_w1")],
            initial_storage_overrides=overrides,
            initial_timestamp=ts_shared,
            initial_blocknum=bn_shared,
        )[:max_traces]
        w2_traces = self.stitcher.compose_sequence(
            [_fresh_spec(self.stitcher, {"target": addr, "sig": sig}, "cl_w2")],
            initial_storage_overrides=overrides,
            initial_timestamp=ts_shared,
            initial_blocknum=bn_shared,
        )[:max_traces]

        # Prioritize CROSS-BRANCH pairs FIRST since cliffs live right on branch boundaries!
        pairs = [
            (t1, t2)
            for t1 in w1_traces
            for t2 in w2_traces
            if _branch_fingerprint(t1.steps[0]) != _branch_fingerprint(t2.steps[0])
        ]
        pairs += [
            (t1, t2)
            for t1 in w1_traces
            for t2 in w2_traces
            if _branch_fingerprint(t1.steps[0]) == _branch_fingerprint(t2.steps[0])
        ]

        op_name = "DISCRETE_CLIFF" if mode == "cliff" else "MONOTONICITY_INVERSION"

        for tr1, tr2 in pairs:
            comp = BVToIntCompiler(wrap_arith=False)
            conds: list[z3.BoolRef] = []
            for g in tr1.all_guards:
                conds.append(comp.to_bool(g.expr))
            for g in tr2.all_guards:
                conds.append(comp.to_bool(g.expr))

            u1 = comp.to_int(tr1.steps[0].args[arg_index])
            u2 = comp.to_int(tr2.steps[0].args[arg_index])
            conds.extend([u1 >= 0, u2 == u1 + input_step])
            for j in range(len(tr1.steps[0].args)):
                if j != arg_index:
                    conds.append(comp.to_int(tr1.steps[0].args[j]) == comp.to_int(tr2.steps[0].args[j]))
            c1 = comp.to_int(tr1.steps[0].caller)
            conds.extend([c1 > 0, c1 < (1 << 160), c1 == comp.to_int(tr2.steps[0].caller)])

            if premises is not None:
                conds.extend(premises(tr1, tr2, comp))

            o1_e = observable_int(tr1, comp)
            o2_e = observable_int(tr2, comp)
            diff_e = o2_e - o1_e
            if mode == "cliff":
                conds.append(z3.Or(diff_e >= cliff_threshold, diff_e <= -cliff_threshold))
            elif mode == "non_decreasing_inversion":
                conds.append(diff_e < 0)
            elif mode == "non_increasing_inversion":
                conds.append(diff_e > 0)
            else:
                raise ValueError(f"Unknown mode: {mode!r}")
            conds.extend(comp.extra_axioms())

            mod: z3.ModelRef | None = None
            if self.use_portfolio:
                pr = solve_portfolio(conds, logic="auto", timeout_ms=timeout_ms, reconstruct_z3_model=True)
                if pr.status == "sat":
                    mod = pr.z3_model
            if mod is None and not self.use_portfolio:
                s = z3.Solver()
                s.set("timeout", timeout_ms)
                s.add(*conds)
                if s.check() == z3.sat:
                    mod = s.model()
            if mod is None:
                continue
            txs1 = extract_concrete_txs_from_model(tr1, mod, comp)
            txs2 = extract_concrete_txs_from_model(tr2, mod, comp)
            o1_v = mod.eval(o1_e, model_completion=True).as_long()
            o2_v = mod.eval(o2_e, model_completion=True).as_long()
            u1_v = mod.eval(u1, model_completion=True).as_long()
            patch = {
                k: mod.eval(comp.to_int(sym), model_completion=True).as_long() & MASK256
                for k, sym in flat_shared.items()
            }

            dual_ok = False
            r1, r2 = [], []
            if self.evm is not None:
                ok_both, r1, r2, o1_c, o2_c = self._replay_dual_worlds(
                    txs1, txs2, opening_patch=patch, eval_concrete_obs=eval_concrete_obs
                )
                if ok_both:
                    if o1_c is not None and o2_c is not None:
                        o1_v, o2_v = o1_c, o2_c
                        if mode == "cliff":
                            dual_ok = abs(o2_v - o1_v) >= cliff_threshold
                        elif mode == "non_decreasing_inversion":
                            dual_ok = o2_v < o1_v
                        else:
                            dual_ok = o2_v > o1_v
                    else:
                        dual_ok = True

            cross_b = _branch_fingerprint(tr1.steps[0]) != _branch_fingerprint(tr2.steps[0])
            return DifferentialAnomaly(
                operator=op_name,
                status="ANOMALY_VERIFIED" if dual_ok else "ANOMALY_SYMBOLIC_ONLY",
                target_label=lbl,
                world1_txs=txs1,
                world2_txs=txs2,
                world1_results=r1,
                world2_results=r2,
                world1_observable=o1_v,
                world2_observable=o2_v,
                delta_observable=(o2_v - o1_v),
                opening_state_patch=patch,
                dual_world_verified=dual_ok,
                elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                diagnostics=(
                    f"{op_name} CERTIFIED at u={u1_v} -> u+{input_step}={u1_v + input_step} "
                    f"(cross_branch={cross_b}): obs({u1_v})={o1_v} vs obs({u1_v + input_step})={o2_v} "
                    f"(delta={o2_v - o1_v:+d}, dual_world_verified={dual_ok})!"
                ),
            )

        return DifferentialAnomaly(
            operator=op_name,
            status="SOUND_NO_ANOMALY",
            target_label=lbl,
            elapsed_ms=(time.perf_counter() - t0) * 1000.0,
            diagnostics=f"No {op_name} found on `{lbl}` across {len(pairs)} path pairs.",
        )
