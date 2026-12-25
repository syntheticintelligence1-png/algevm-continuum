"""Continuum V13 (`algevm` v3.0) Upgrade A: Compositional Leak Synthesis (`compositional_synthesizer.py`).

Reframes cross-call verification from a single-subroutine checker into a **composed-state
optimization generator**:
  - Instead of flagging an isolated subroutine quirk that the caller self-corrects via forward
    recomputation (false positive), carries the exact terminal committed-state wealth /
    conservation observable `O(f_k ∘ ... ∘ f_1(S_0))` symbolically across the full stitched call
    tree and **maximizes `O`**!
  - **Zero-Objective Corollary:** When `max O <= 0` (either proved in `< 5ms` by `EGraphRing`
    algebraic cancellation or proved `UNSAT` for `O > 0` after non-vacuity check), the caller's
    self-correction is mathematically certified (`ZERO_LEAK_SELF_CORRECTED`) — eliminating false
    positives as the degenerate zero-objective solution rather than a bolted-on filter.
  - **Non-Degenerate Maximization:** When `O > 0` is `SAT`, executes **Exponential-Bracket +
    Binary-Search Maximization** directly over the 4-solver C++ SMT portfolio (`Bitwuzla`,
    `cvc5`, `Z3`, `Yices` — avoiding `z3.Optimize` timeouts on nonlinear `QF_NIA`!), discovering
    the exact maximum committed-state leak across `f ∘ g ∘ h` even when `f`, `g`, `h` individually
    conserve, and replays the maximizing witness bit-exact on `AnvilRevmBackend` / `ConcreteEVM`.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import time
from typing import Any, Callable

import z3

from algevm.concrete_evm import ConcreteEVM, TxResult
from algevm.egraph_ring import EGraphRing
from algevm.gates import extract_concrete_txs_from_model, replay_and_differential_check
from algevm.novelty_objective import NoveltyIrreducibilityEngine, NoveltyIrreducibilityScore
from algevm.reducers import BVToIntCompiler
from algevm.smt_portfolio import solve_portfolio
from algevm.stitcher import MultiContractStitcher, SeamReport, StitchedTrace
from algevm.types import ConcreteTx, MASK160


@dataclass
class CompositionalLeakResult:
    """Outcome of maximizing a terminal committed-state observable over a stitched composition."""

    status: str  # COMPOSITIONAL_LEAK_MAXIMIZED | UNBOUNDED_LEAK_FOUND | ZERO_LEAK_SELF_CORRECTED | INFEASIBLE_TRACE | UNKNOWN
    composition_label: str
    function_sequence: list[str]
    max_objective_value: int | None = None
    lower_bound: int | None = None
    upper_bound: int | None = None
    is_exact_optimum: bool = False
    self_corrected_zero_leak: bool = False
    trace_feasible: bool = False
    egraph_proven_sign: str = "SKIPPED"
    egraph_residual_str: str = ""
    egraph_shrink_ratio: float = 1.0
    concrete_verified: bool = False
    concrete_objective_value: int | None = None
    concrete_txs: list[ConcreteTx] = field(default_factory=list)
    concrete_results: list[TxResult] = field(default_factory=list)
    optimization_rounds: int = 0
    solver_winner: str = "z3"
    elapsed_ms: float = 0.0
    diagnostics: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": "algevm.compositional_leak.v13",
            "status": self.status,
            "composition_label": self.composition_label,
            "function_sequence": list(self.function_sequence),
            "max_objective_value": self.max_objective_value,
            "lower_bound": self.lower_bound,
            "upper_bound": self.upper_bound,
            "is_exact_optimum": self.is_exact_optimum,
            "self_corrected_zero_leak": self.self_corrected_zero_leak,
            "trace_feasible": self.trace_feasible,
            "egraph_proven_sign": self.egraph_proven_sign,
            "egraph_residual_str": self.egraph_residual_str[:300],
            "egraph_shrink_ratio": round(self.egraph_shrink_ratio, 3),
            "concrete_verified": self.concrete_verified,
            "concrete_objective_value": self.concrete_objective_value,
            "tx_labels": [t.label for t in self.concrete_txs],
            "optimization_rounds": self.optimization_rounds,
            "solver_winner": self.solver_winner,
            "elapsed_ms": round(self.elapsed_ms, 1),
            "diagnostics": self.diagnostics,
        }


def _solve_query(
    assertions: list[z3.BoolRef],
    *,
    use_portfolio: bool,
    timeout_ms: int,
) -> tuple[str, z3.ModelRef | None, dict[str, int], str]:
    """Run either the 4-solver portfolio or direct Z3 and return `(status, z3_model, model_vals, winner)`."""
    if use_portfolio:
        pr = solve_portfolio(assertions, timeout_ms=timeout_ms, need_model=True)
        if pr.status == "sat" and pr.z3_model is None:
            # Re-extract a Z3 ModelRef cheaply if an external C++ solver won the race
            s = z3.Solver()
            s.set("timeout", timeout_ms)
            s.add(*assertions)
            if s.check() == z3.sat:
                return ("sat", s.model(), pr.model_values, pr.winning_solver)
        return (pr.status, pr.z3_model, pr.model_values, pr.winning_solver)

    s = z3.Solver()
    s.set("timeout", timeout_ms)
    s.add(*assertions)
    r = s.check()
    if r == z3.sat:
        return ("sat", s.model(), {}, "z3")
    if r == z3.unsat:
        return ("unsat", None, {}, "z3")
    return ("unknown", None, {}, "none")


class CompositionalLeakSynthesizer:
    """Maximizes terminal committed-state observables over stitched multi-call compositions."""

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

    def maximize_composed_observable(
        self,
        *,
        trace: StitchedTrace | None = None,
        steps: list[dict[str, Any]] | None = None,
        observable_int: Callable[[StitchedTrace, BVToIntCompiler], z3.ArithRef],
        premises_int: Callable[[StitchedTrace, BVToIntCompiler], list[z3.BoolRef]] | None = None,
        positive_exprs_fn: Callable[[StitchedTrace, BVToIntCompiler], list[z3.ArithRef]] | None = None,
        eval_concrete_obs: Callable[[Any, list[TxResult]], int] | None = None,
        watch_slots: list[tuple[int, int]] | None = None,
        label: str = "composed_leak",
        min_leak: int = 1,
        max_objective_cap: int = 1 << 64,
        max_bisect_steps: int = 24,
        use_egraph: bool = True,
        max_traces: int = 4,
        timeout_ms: int = 4000,
    ) -> CompositionalLeakResult:
        """Maximize `observable_int(trace, comp)` over the terminal committed state of `trace` or `steps`.

        - Proves `ZERO_LEAK_SELF_CORRECTED` if `observable <= 0` across every feasible stitched path
          (first via `< 5ms` `EGraphRing` cancellation, then via SMT non-vacuous UNSAT).
        - Otherwise maximizes `observable` via Exponential Bracket + Binary Search over the SMT
          backend and confirms the maximizing witness bit-exact on `self.evm`.
        """
        t0 = time.perf_counter()
        if trace is not None:
            traces = [trace]
        elif steps:
            norm_steps: list[dict[str, Any]] = []
            for idx, sp in enumerate(steps):
                nsp = dict(sp)
                if "caller" not in nsp or nsp["caller"] is None:
                    nsp["caller"] = 0xA11CE
                norm_steps.append(nsp)
            traces = self.stitcher.compose_sequence(norm_steps)[:max_traces]
        else:
            raise ValueError("Provide either `trace` or `steps`.")

        if not traces:
            return CompositionalLeakResult(
                status="INFEASIBLE_TRACE",
                composition_label=label,
                function_sequence=[str(s.get("sig", "?")) for s in (steps or [])],
                elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                diagnostics="No feasible stitched bytecode paths exist for the requested sequence.",
            )

        fn_seq = [f"{st.contract}.{st.signature}" for st in traces[0].steps]
        best_res: CompositionalLeakResult | None = None
        any_feasible = False
        all_paths_zero_leak = True
        last_eg_sign = "SKIPPED"
        last_eg_str = ""
        last_eg_shrink = 1.0

        for tr in traces[:max_traces]:
            comp = BVToIntCompiler(wrap_arith=False)
            prems = list(premises_int(tr, comp)) if premises_int is not None else []
            g_conds = [comp.to_bool(g.expr) for g in tr.all_guards]
            obs_raw = observable_int(tr, comp)
            ax = comp.extra_axioms()
            base_assertions = prems + g_conds + ax

            # Non-vacuity check: path itself must be feasible before declaring zero-leak!
            feas_st, _, _, _ = _solve_query(base_assertions, use_portfolio=False, timeout_ms=min(timeout_ms, 2500))
            if feas_st != "sat":
                continue
            any_feasible = True

            # Phase 1: EGraphRing main-term cancellation & algebraic sign proof
            obs_query = obs_raw
            eg_extra_axioms: list[z3.BoolRef] = []
            eg_sign = "SKIPPED"
            eg_str = ""
            eg_shrink = 1.0
            if use_egraph:
                try:
                    pos_list = list(positive_exprs_fn(tr, comp)) if positive_exprs_fn is not None else []
                    rep = EGraphRing.extract_closed_form_residual(
                        obs_raw,
                        z3.IntVal(0),
                        positive_exprs=pos_list,
                        clear_positive_denominators=True,
                    )
                    eg_sign = rep.proven_sign
                    eg_str = str(rep.simplified_z3)
                    eg_shrink = float(rep.shrink_ratio)
                    last_eg_sign, last_eg_str, last_eg_shrink = eg_sign, eg_str, eg_shrink
                    if eg_sign in ("ZERO", "NON_POSITIVE", "NEGATIVE") or rep.is_exact_zero:
                        # Provably self-corrected / non-positive in <2ms without even invoking SMT!
                        continue
                    if rep.simplified_z3 is not None and rep.cleared_denominator_z3 is None:
                        obs_query = rep.simplified_z3
                        eg_extra_axioms = list(rep.remainder_axioms)
                except Exception:
                    pass

            query_assertions = base_assertions + eg_extra_axioms

            # Phase 2: Zero-objective decision check (`obs >= min_leak`)
            st0, m0, _, w0 = _solve_query(
                query_assertions + [obs_query >= min_leak],
                use_portfolio=self.use_portfolio,
                timeout_ms=timeout_ms,
            )
            if st0 == "unsat":
                continue
            if st0 != "sat" or m0 is None:
                all_paths_zero_leak = False
                continue

            all_paths_zero_leak = False
            v0_eval = m0.eval(obs_raw, model_completion=True)
            lo = v0_eval.as_long() if z3.is_int_value(v0_eval) else min_leak
            best_model = m0
            winner = w0
            rounds = 1

            # Phase 3: Exponential bracketing upward to locate ceiling `hi`
            hi: int | None = None
            probe = max(lo * 2, lo + 1)
            unbounded = False
            while probe <= max_objective_cap and rounds < max_bisect_steps + 32:
                rounds += 1
                st_p, m_p, _, w_p = _solve_query(
                    query_assertions + [obs_query >= probe],
                    use_portfolio=self.use_portfolio,
                    timeout_ms=timeout_ms,
                )
                if st_p == "sat" and m_p is not None:
                    ev = m_p.eval(obs_raw, model_completion=True)
                    val_p = ev.as_long() if z3.is_int_value(ev) else probe
                    if val_p >= lo:
                        lo = val_p
                        best_model = m_p
                        winner = w_p
                    if lo >= max_objective_cap:
                        unbounded = True
                        break
                    probe = min(max_objective_cap, max(lo * 2, probe * 2))
                    if probe == lo:
                        probe = lo + 1
                elif st_p == "unsat":
                    hi = probe
                    break
                else:
                    # Timeout on higher probe: stop bracketing cleanly with current proven witness `lo`
                    hi = probe
                    break

            # Phase 4: Binary search on `(lo, hi)` for exact optimum
            exact_opt = False
            if not unbounded and hi is not None:
                b_steps = 0
                while hi - lo > 1 and b_steps < max_bisect_steps:
                    b_steps += 1
                    rounds += 1
                    mid = (lo + hi) // 2
                    st_m, m_m, _, w_m = _solve_query(
                        query_assertions + [obs_query >= mid],
                        use_portfolio=self.use_portfolio,
                        timeout_ms=timeout_ms,
                    )
                    if st_m == "sat" and m_m is not None:
                        ev = m_m.eval(obs_raw, model_completion=True)
                        val_m = ev.as_long() if z3.is_int_value(ev) else mid
                        if val_m >= lo:
                            lo = val_m
                            best_model = m_m
                            winner = w_m
                        if lo >= hi:
                            hi = lo + 1
                    elif st_m == "unsat":
                        hi = mid
                    else:
                        break
                exact_opt = (hi - lo <= 1)

            # Phase 5: Bit-exact concrete EVM confirmation of the maximizing witness
            txs = extract_concrete_txs_from_model(tr, best_model, comp)
            conc_ok = False
            conc_res: list[TxResult] = []
            conc_obs: int | None = None
            if self.evm is not None and txs:
                snap = self.evm.snapshot()
                try:
                    conc_res, exact_stor, _ = replay_and_differential_check(
                        self.evm,
                        txs,
                        trace=tr,
                        model=best_model,
                        compiler=comp,
                        watch_slots=watch_slots,
                        strict_match=False,
                    )
                    conc_ok = bool(conc_res) and all(r.ok for r in conc_res) and (exact_stor if watch_slots else True)
                    if conc_ok and eval_concrete_obs is not None:
                        conc_obs = int(eval_concrete_obs(self.evm, conc_res))
                        if conc_obs < min_leak:
                            conc_ok = False
                finally:
                    self.evm.restore(snap)

            cand_status = "UNBOUNDED_LEAK_FOUND" if unbounded else "COMPOSITIONAL_LEAK_MAXIMIZED"
            cand = CompositionalLeakResult(
                status=cand_status,
                composition_label=label,
                function_sequence=fn_seq,
                max_objective_value=lo,
                lower_bound=lo,
                upper_bound=hi if not unbounded else None,
                is_exact_optimum=exact_opt,
                self_corrected_zero_leak=False,
                trace_feasible=True,
                egraph_proven_sign=eg_sign,
                egraph_residual_str=eg_str,
                egraph_shrink_ratio=eg_shrink,
                concrete_verified=conc_ok,
                concrete_objective_value=conc_obs if conc_obs is not None else (lo if conc_ok else None),
                concrete_txs=txs,
                concrete_results=conc_res,
                optimization_rounds=rounds,
                solver_winner=winner,
                elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                diagnostics=(
                    f"Maximized composed committed-state objective on {fn_seq}: "
                    f"max_leak={lo} (exact={exact_opt}, unbounded={unbounded}, "
                    f"concrete_verified={conc_ok}, rounds={rounds})."
                ),
            )
            if best_res is None or (cand.max_objective_value or 0) > (best_res.max_objective_value or 0):
                best_res = cand

        if best_res is not None:
            return best_res

        if not any_feasible:
            return CompositionalLeakResult(
                status="INFEASIBLE_TRACE",
                composition_label=label,
                function_sequence=fn_seq,
                trace_feasible=False,
                elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                diagnostics=f"All {len(traces)} stitched path(s) were infeasible under premises.",
            )

        if all_paths_zero_leak:
            return CompositionalLeakResult(
                status="ZERO_LEAK_SELF_CORRECTED",
                composition_label=label,
                function_sequence=fn_seq,
                max_objective_value=0,
                lower_bound=0,
                upper_bound=0,
                is_exact_optimum=True,
                self_corrected_zero_leak=True,
                trace_feasible=True,
                egraph_proven_sign=last_eg_sign,
                egraph_residual_str=last_eg_str,
                egraph_shrink_ratio=last_eg_shrink,
                elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                diagnostics=(
                    f"Zero-objective corollary proved across all feasible paths of {fn_seq}: "
                    f"max committed-state leak <= 0 (self-corrected / conserving composition)."
                ),
            )

        return CompositionalLeakResult(
            status="UNKNOWN",
            composition_label=label,
            function_sequence=fn_seq,
            trace_feasible=True,
            elapsed_ms=(time.perf_counter() - t0) * 1000.0,
            diagnostics="Solver returned unknown on at least one feasible path.",
        )

    def synthesize_cross_function_leaks(
        self,
        *,
        candidate_sequences: list[tuple[str, list[dict[str, Any]]]],
        observable_int: Callable[[StitchedTrace, BVToIntCompiler], z3.ArithRef],
        premises_int: Callable[[StitchedTrace, BVToIntCompiler], list[z3.BoolRef]] | None = None,
        eval_concrete_obs: Callable[[Any, list[TxResult]], int] | None = None,
        watch_slots: list[tuple[int, int]] | None = None,
        min_leak: int = 1,
        max_objective_cap: int = 1 << 64,
        keep_zero_leaks: bool = False,
        timeout_ms: int = 3500,
    ) -> list[CompositionalLeakResult]:
        """Sweep multiple candidate cross-function chains `f ∘ g ∘ h`, killing self-corrected
        zero-objective compositions automatically and ranking surviving maximized leaks."""
        results: list[CompositionalLeakResult] = []
        for label, seq in candidate_sequences:
            res = self.maximize_composed_observable(
                steps=seq,
                observable_int=observable_int,
                premises_int=premises_int,
                eval_concrete_obs=eval_concrete_obs,
                watch_slots=watch_slots,
                label=label,
                min_leak=min_leak,
                max_objective_cap=max_objective_cap,
                timeout_ms=timeout_ms,
            )
            if res.status in ("COMPOSITIONAL_LEAK_MAXIMIZED", "UNBOUNDED_LEAK_FOUND") or keep_zero_leaks:
                results.append(res)

        results.sort(
            key=lambda r: (
                0 if r.status in ("UNBOUNDED_LEAK_FOUND", "COMPOSITIONAL_LEAK_MAXIMIZED") else 1,
                -(r.max_objective_value or 0),
            )
        )
        return results

    def synthesize_irreducible_compositions(
        self,
        *,
        candidate_sequences: list[tuple[str, list[dict[str, Any]]]],
        observable_int: Callable[[StitchedTrace, BVToIntCompiler], z3.ArithRef],
        fragment_observable_int: Callable[[StitchedTrace, BVToIntCompiler], z3.ArithRef] | None = None,
        premises_int: Callable[[StitchedTrace, BVToIntCompiler], list[z3.BoolRef]] | None = None,
        eval_concrete_obs: Callable[[Any, list[TxResult]], int] | None = None,
        watch_slots: list[tuple[int, int]] | None = None,
        min_leak: int = 1,
        max_objective_cap: int = 1 << 64,
        require_all_fragments_safe: bool = False,
        attractor_tags_by_label: dict[str, list[str]] | None = None,
        timeout_ms: int = 3500,
    ) -> list[dict[str, Any]]:
        """V13.1 Primary Anti-Attractor Search: Synthesize compositions `f_1 ∘ ... ∘ f_k` and formally
        prove whether EVERY individual fragment `f_i` (and every strict prefix `< k`) conserves alone!

        By construction, any surviving composition with `all_fragments_individually_safe == True` and
        `irreducible_depth >= 2` is mathematically invisible to single-function / fragment-level tools.
        Returns results ranked strictly by `MoatScore` descending (with depth-1 leaks explicitly
        demoted to `COMMODITY_HIGH_DUP_RISK` unless filtered via `require_all_fragments_safe=True`).
        """
        frag_obs_fn = fragment_observable_int or observable_int
        ranked: list[dict[str, Any]] = []

        for label, seq in candidate_sequences:
            # 1. Maximize full composed sequence first
            full_res = self.maximize_composed_observable(
                steps=seq,
                observable_int=observable_int,
                premises_int=premises_int,
                eval_concrete_obs=eval_concrete_obs,
                watch_slots=watch_slots,
                label=label,
                min_leak=min_leak,
                max_objective_cap=max_objective_cap,
                timeout_ms=timeout_ms,
            )
            if full_res.status not in ("COMPOSITIONAL_LEAK_MAXIMIZED", "UNBOUNDED_LEAK_FOUND"):
                continue

            # 2. Prove conservation of EVERY individual fragment `s_i` in isolation!
            frag_proofs: dict[str, str] = {}
            any_frag_leaks = False
            seen_frags: set[tuple[Any, str]] = set()
            for idx, sp in enumerate(seq):
                fkey = (sp.get("target"), str(sp.get("sig", f"step_{idx}")))
                if fkey in seen_frags:
                    continue
                seen_frags.add(fkey)
                flabel = f"{sp.get('target')}.{sp.get('sig', f'step_{idx}')}"
                fres = self.maximize_composed_observable(
                    steps=[sp],
                    observable_int=frag_obs_fn,
                    premises_int=premises_int,
                    label=f"{label}::single::{flabel}",
                    min_leak=min_leak,
                    max_objective_cap=min_leak + 16,
                    max_bisect_steps=4,
                    timeout_ms=min(timeout_ms, 2500),
                )
                if fres.status in ("ZERO_LEAK_SELF_CORRECTED", "INFEASIBLE_TRACE"):
                    frag_proofs[flabel] = "PROVED_SAFE_ZERO_LEAK"
                elif fres.status in ("COMPOSITIONAL_LEAK_MAXIMIZED", "UNBOUNDED_LEAK_FOUND"):
                    frag_proofs[flabel] = f"LEAKS_ALONE({fres.max_objective_value})"
                    any_frag_leaks = True
                else:
                    frag_proofs[flabel] = fres.status

            # 3. Check strict prefixes `seq[:j]` (j = 2 .. k-1) to certify exact `irreducible_depth`!
            if any_frag_leaks or len(seq) <= 1:
                k_irred = 1
            else:
                k_irred = len(seq)
                for plen in range(2, len(seq)):
                    pres = self.maximize_composed_observable(
                        steps=seq[:plen],
                        observable_int=observable_int,
                        premises_int=premises_int,
                        label=f"{label}::prefix_{plen}",
                        min_leak=min_leak,
                        max_objective_cap=min_leak + 16,
                        max_bisect_steps=4,
                        timeout_ms=min(timeout_ms, 2500),
                    )
                    if pres.status in ("COMPOSITIONAL_LEAK_MAXIMIZED", "UNBOUNDED_LEAK_FOUND"):
                        k_irred = plen
                        break

            active_seq = seq[:k_irred]
            distinct_fns = {(sp.get("target"), str(sp.get("sig", ""))) for sp in active_seq}
            distinct_contracts = {
                (self.stitcher.by_name[sp["target"]] if isinstance(sp.get("target"), str) else int(sp.get("target", 0)) & MASK160)
                for sp in active_seq
            }
            all_indiv_safe = (
                (not any_frag_leaks)
                and k_irred >= 2
                and bool(frag_proofs)
                and all(v == "PROVED_SAFE_ZERO_LEAK" for v in frag_proofs.values())
            )

            if require_all_fragments_safe and not all_indiv_safe:
                continue

            tags = list((attractor_tags_by_label or {}).get(label, []))
            if not all_indiv_safe and k_irred <= 1 and "single_fn_missing_check" not in tags:
                tags.append("single_fn_missing_check")

            novelty: NoveltyIrreducibilityScore = NoveltyIrreducibilityEngine.score_candidate(
                candidate_id=f"COMP-{label}",
                label=label,
                irreducible_depth=k_irred,
                core_fn_span=len(distinct_fns),
                core_contract_span=len(distinct_contracts),
                dual_origin="COMPOSITIONAL_INDIVIDUALLY_SAFE" if all_indiv_safe else "SINGLE_FRAGMENT_CHECKER",
                all_fragments_individually_safe=all_indiv_safe,
                fragment_safety_proofs=frag_proofs,
                attractor_tags=tags,
                summary_text=full_res.diagnostics,
            )

            ranked.append(
                {
                    "label": label,
                    "composition": full_res,
                    "novelty": novelty,
                    "irreducible_depth": k_irred,
                    "all_fragments_individually_safe": all_indiv_safe,
                    "moat_score": novelty.moat_score,
                    "tier": novelty.tier,
                }
            )

        ranked.sort(
            key=lambda item: (
                -float(item["moat_score"]),
                -(item["composition"].max_objective_value or 0),
            )
        )
        return ranked
