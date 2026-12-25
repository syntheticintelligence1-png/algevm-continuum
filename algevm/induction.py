"""Layer 2B: Bytecode-Faithful Inductive Invariants, Cross-Function Asymmetric Slot Desync Mining,
N-Step Semigroup Acceleration, and Multi-Step Proof-Judo Synthesis (`induction.py`).

Implements the core AlphaProof / Sky-Treatise mathematical moat DIRECTLY over real
bytecode-lifted Z3 ASTs (NEVER hand-transcribed Solidity!):
  1. `BytecodeInductionEngine` — Base Case on live Wall-1 snapshot + 3-Check Vacuity-Guarded
     Inductive Step across EVERY lifted bytecode function/path -> proves `INDUCTIVELY_PROVED`
     or emits concrete, ConcreteEVM-verifiable Counterexamples-To-Induction (`CTI`) for
     IC3/PDR lemma strengthening or reachability attack synthesis.
  2. `CrossFunctionDesyncMiner` — Builds the exact bytecode slot co-mutation matrix across
     all lifted functions (including 256-bit ERC-7201 / Diamond / AppStorage constant-keccak
     slots via `CONCRETE_K64_PREIMAGES`!), finds asymmetric sibling paths that update `slot_A`
     without updating its coupled `slot_B`, and verifies non-triviality in Z3.
  3. `NSemiGroupAccelerator` — CEGAR-verifies a 1-step affine/rounding recurrence against
     real lifted bytecode (`verify_reduction`) and accelerates it analytically over
     `n in [1, 1_000_000]` steps (A9-A10 semigroup + A11-A16 3-part rounding spectrum).
  4. `MultiStepCompositionEngine` — Composes k-step cross-contract bytecode traces, solves
     for invariant/payoff breaks, replays bit-exact on ConcreteEVM + 5 Payability Gates,
     and automatically triggers `UnsatCoreProofJudo` on UNSAT to return exact blocking
     guards + counterfactual bypass pivots.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import time
from typing import Any, Callable

import z3

from algevm.cegar_reducer import CEGARResult, verify_reduction
from algevm.compiler import abi_encode
from algevm.concrete_evm import ConcreteEVM, TxResult
from algevm.gates import (
    evaluate_payability_gates,
    extract_concrete_txs_from_model,
    replay_and_differential_check,
)
from algevm.reducers import (
    AmplificationResult,
    BVToIntCompiler,
    ProofJudoReport,
    RoundingAmplificationReducer,
    UnsatCoreProofJudo,
    VacuousUnsatError,
)
from algevm.stitcher import MultiContractStitcher, SeamReport, StitchedTrace
from algevm.sym_evm import BV0, BV256, CONCRETE_K64_PREIMAGES, as_int, bv, fold_concrete_keccak
from algevm.types import (
    ConcreteTx,
    ContractArtifact,
    FunctionSummary,
    MASK160,
    MASK256,
    PathSummary,
    PayabilityVerdict,
)


# ============================================================================
# 1. Bytecode-Faithful Inductive Invariant Engine (Base Case + Inductive Step)
# ============================================================================

@dataclass
class InductionCTI:
    """Concrete Counterexample-To-Induction (CTI) breaking an invariant on one bytecode path."""

    contract: str
    function: str
    selector: str
    path_id: int
    backend: str                          # int | bv256
    caller: int
    args: list[int]
    timestamp: int | None
    pre_slots: dict[int, int]             # slot -> concrete pre-value
    post_slots: dict[int, int]            # slot -> concrete post-value
    concrete_verified: bool
    concrete_tx: ConcreteTx | None = None
    concrete_result: TxResult | None = None
    strengthening_hint: str = ""


@dataclass
class InductionReport:
    """Full Base-Case + Inductive-Step verification certificate across lifted bytecode functions."""

    invariant_name: str
    status: str                           # INDUCTIVELY_PROVED | PARTIAL_PATH_PROVED | CTI_FOUND | BASE_CASE_VIOLATED_LIVE | VACUOUS_UNSAT | UNKNOWN
    base_case_checked: bool
    base_case_holds: bool | None
    vacuity_verified: bool
    paths_checked: int
    paths_proved: int
    elapsed_ms: float
    ctis: list[InductionCTI] = field(default_factory=list)
    proved_functions: list[str] = field(default_factory=list)
    vacuous_functions: list[str] = field(default_factory=list)
    partial_coverage: bool = False
    diagnostics: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": "algevm.induction_report.v1",
            "invariant_name": self.invariant_name,
            "status": self.status,
            "base_case_checked": self.base_case_checked,
            "base_case_holds": self.base_case_holds,
            "vacuity_verified": self.vacuity_verified,
            "partial_coverage": self.partial_coverage,
            "paths_checked": self.paths_checked,
            "paths_proved": self.paths_proved,
            "elapsed_ms": round(self.elapsed_ms, 1),
            "proved_functions": list(self.proved_functions),
            "vacuous_functions": list(self.vacuous_functions),
            "ctis": [
                {
                    "contract": c.contract,
                    "function": c.function,
                    "selector": "0x" + c.selector,
                    "path_id": c.path_id,
                    "backend": c.backend,
                    "caller": hex(c.caller),
                    "args": c.args,
                    "pre_slots": {hex(k) if k >= (1 << 32) else str(k): v for k, v in c.pre_slots.items()},
                    "post_slots": {hex(k) if k >= (1 << 32) else str(k): v for k, v in c.post_slots.items()},
                    "concrete_verified": c.concrete_verified,
                    "strengthening_hint": c.strengthening_hint,
                }
                for c in self.ctis
            ],
            "diagnostics": self.diagnostics,
        }


class BytecodeInductionEngine:
    """Proves or refutes inductive invariants directly over real lifted EVM bytecode transitions."""

    def __init__(
        self,
        contracts: dict[int, ContractArtifact],
        *,
        evm: ConcreteEVM | None = None,
    ) -> None:
        self.contracts = {a & MASK160: art for a, art in contracts.items()}
        self.by_name = {art.name: a for a, art in self.contracts.items()}
        self.evm = evm

    def check_inductive_invariant(
        self,
        *,
        invariant_name: str,
        target_addr: int,
        summaries: list[FunctionSummary],
        invariant_int: Callable[[Callable[[int | z3.BitVecRef], z3.ArithRef], BVToIntCompiler], z3.BoolRef],
        watch_slots: list[int],
        background_axioms_int: Callable[[Callable[[int | z3.BitVecRef], z3.ArithRef], BVToIntCompiler], list[z3.BoolRef]] | None = None,
        opening_storage: dict[int, int] | None = None,
        timeout_ms: int = 5000,
        stop_on_first_cti: bool = False,
        raise_on_vacuous: bool = False,
    ) -> InductionReport:
        """Verify Base Case `I(s0)` + Inductive Step `I(S) ∧ T_bytecode(S, u, S') => I(S')`
        across every lifted bytecode function in `summaries`, with Mandatory 3-Check Vacuity Guard.

        `invariant_int(slot_reader, comp)` takes a function `slot_reader(slot) -> z3.ArithRef`
        which reads either pre-state `S_in` or post-state `S_out` from the real lifted bytecode!
        """
        t0 = time.perf_counter()
        target_addr &= MASK160
        art = self.contracts[target_addr]

        # --- Step 1: Base Case Check against live Wall-1 opening snapshot (if provided) ---
        base_checked = False
        base_holds: bool | None = None
        if opening_storage is not None:
            base_checked = True
            comp_b = BVToIntCompiler(wrap_arith=False)
            def _read_s0(sl: int | z3.BitVecRef) -> z3.ArithRef:
                if isinstance(sl, int):
                    return z3.IntVal(opening_storage.get(sl, 0))
                ci = as_int(sl)
                if ci is not None:
                    return z3.IntVal(opening_storage.get(ci, 0))
                return comp_b.to_int(sl)
            inv_s0 = invariant_int(_read_s0, comp_b)
            sb = z3.Solver()
            sb.set("timeout", timeout_ms)
            sb.add(z3.Not(inv_s0))
            rb = sb.check()
            base_holds = rb == z3.unsat
            if not base_holds:
                return InductionReport(
                    invariant_name=invariant_name,
                    status="BASE_CASE_VIOLATED_LIVE",
                    base_case_checked=True,
                    base_case_holds=False,
                    vacuity_verified=True,
                    paths_checked=0,
                    paths_proved=0,
                    elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                    diagnostics=(
                        f"Base case I(s0) is ALREADY VIOLATED on the live Wall-1 opening snapshot for {art.name}! "
                        f"Watched live slots: { {hex(k) if k >= (1<<32) else str(k): opening_storage.get(k, 0) for k in watch_slots} }"
                    ),
                )

        # --- Step 2: Inductive Step across EVERY lifted bytecode function & path ---
        paths_checked = 0
        paths_proved = 0
        ctis: list[InductionCTI] = []
        proved_fns: list[str] = []
        vacuous_fns: list[str] = []
        saw_unknown = False

        for fs in summaries:
            fn_label = f"{fs.contract}.{fs.signature}"
            fn_all_proved = True
            fn_any_checked = False

            for ps in fs.success_paths:
                paths_checked += 1
                fn_any_checked = True

                comp = BVToIntCompiler(wrap_arith=False)

                def _make_reader(arr: z3.ArrayRef) -> Callable[[int | z3.BitVecRef], z3.ArithRef]:
                    def _rd(sl: int | z3.BitVecRef) -> z3.ArithRef:
                        sl_bv = bv(sl) if isinstance(sl, int) else fold_concrete_keccak(sl)
                        return comp.to_int(z3.Select(arr, sl_bv))
                    return _rd

                pre_rd = _make_reader(ps.storage_in)
                post_rd = _make_reader(ps.storage_out)

                inv_pre = invariant_int(pre_rd, comp)
                inv_post = invariant_int(post_rd, comp)
                bg = list(background_axioms_int(pre_rd, comp)) if background_axioms_int is not None else []
                g_conds = [comp.to_bool(g.expr) for g in ps.guards]

                # Bind watched slots explicitly into compiler so model extraction reads every slot cleanly
                pre_watch_i = {sl: pre_rd(sl) for sl in watch_slots}
                post_watch_i = {sl: post_rd(sl) for sl in watch_slots}
                caller_i = comp.to_int(ps.caller_sym)
                args_i = [comp.to_int(a) for a in ps.arg_syms]
                ts_i = comp.to_int(ps.timestamp_sym)
                ax = comp.extra_axioms()

                # Vacuity Check: `bg ∧ I(S_in) ∧ PathGuards` MUST be SAT!
                sv = z3.Solver()
                sv.set("timeout", timeout_ms)
                sv.add(*bg, inv_pre, *g_conds, *ax)
                rv = sv.check()
                if rv == z3.unsat:
                    vacuous_fns.append(f"{fn_label}#p{ps.path_id}")
                    fn_all_proved = False
                    if raise_on_vacuous:
                        raise VacuousUnsatError(
                            f"VACUOUS_UNSAT_ERROR in induction `{invariant_name}` on {fn_label}#p{ps.path_id}"
                        )
                    continue

                # Inductive Step Violation Query: `bg ∧ I(S_in) ∧ PathGuards ∧ ¬I(S_out)`
                si = z3.Solver()
                si.set("timeout", timeout_ms)
                si.add(*bg, inv_pre, *g_conds, *ax, z3.Not(inv_post))
                ri = si.check()
                if ri == z3.unsat:
                    paths_proved += 1
                    continue
                if ri == z3.unknown:
                    saw_unknown = True
                    fn_all_proved = False
                    continue

                # SAT -> Concrete Counterexample-To-Induction (CTI)!
                fn_all_proved = False
                m = si.model()

                def _ev(e: z3.ArithRef) -> int:
                    v = m.eval(e, model_completion=True)
                    return v.as_long() if z3.is_int_value(v) else 0

                c_caller = _ev(caller_i) & MASK160
                if c_caller == 0:
                    c_caller = 0xA11CE
                c_args = [_ev(a) & MASK256 for a in args_i]
                c_ts = _ev(ts_i)
                pre_vals = {sl: _ev(v) & MASK256 for sl, v in pre_watch_i.items()}
                post_vals = {sl: _ev(v) & MASK256 for sl, v in post_watch_i.items()}

                # Optional bit-exact 1-step ConcreteEVM verification from CTI pre-state!
                conc_ok = False
                conc_tx: ConcreteTx | None = None
                conc_res: TxResult | None = None
                if self.evm is not None:
                    snap = self.evm.snapshot()
                    try:
                        # Hydrate CTI pre-state slots on a clean snapshot clone
                        for sl, val in pre_vals.items():
                            self.evm.sset(target_addr, sl, val)
                        if c_ts > 0:
                            self.evm.timestamp = c_ts
                        cd = abi_encode(bytes.fromhex(ps.selector), c_args)
                        conc_tx = ConcreteTx(
                            caller=c_caller,
                            target=target_addr,
                            calldata=cd,
                            timestamp=c_ts if c_ts > 0 else None,
                            label=f"CTI:{fn_label}#p{ps.path_id}",
                        )
                        conc_res = self.evm.tx(c_caller, target_addr, cd)
                        if conc_res.ok:
                            actual_post = {sl: self.evm.sget(target_addr, sl) for sl in watch_slots}
                            # Verify post-state matches symbolic prediction and violates I(S_post)
                            comp_chk = BVToIntCompiler(wrap_arith=False)
                            inv_actual = invariant_int(
                                lambda s: z3.IntVal(actual_post.get(s, self.evm.sget(target_addr, s)) if isinstance(s, int) else 0),
                                comp_chk,
                            )
                            schk = z3.Solver()
                            schk.add(z3.Not(inv_actual))
                            conc_ok = (schk.check() == z3.sat)
                            post_vals = actual_post
                    finally:
                        self.evm.restore(snap)

                hint = (
                    f"Inductive step FAILED on {fn_label} (path {ps.path_id})! "
                    f"Pre-state {pre_vals} satisfied `{invariant_name}`, yet real bytecode moved to {post_vals} violating it "
                    f"(concrete_verified={conc_ok}). Either: (A) prove pre-state is REACHABLE from live s0 => REAL BUG, "
                    f"or (B) strengthen I(S) with an auxiliary lemma excluding this unreachable pre-state (IC3/PDR)."
                )
                ctis.append(
                    InductionCTI(
                        contract=ps.contract,
                        function=ps.signature,
                        selector=ps.selector,
                        path_id=ps.path_id,
                        backend="int",
                        caller=c_caller,
                        args=c_args,
                        timestamp=c_ts,
                        pre_slots=pre_vals,
                        post_slots=post_vals,
                        concrete_verified=conc_ok,
                        concrete_tx=conc_tx,
                        concrete_result=conc_res,
                        strengthening_hint=hint,
                    )
                )
                if stop_on_first_cti:
                    break

            if fn_any_checked and fn_all_proved:
                proved_fns.append(fn_label)
            if stop_on_first_cti and ctis:
                break

        elapsed = (time.perf_counter() - t0) * 1000.0
        partial_cov = False
        if ctis:
            status = "CTI_FOUND"
            vac_ok = True
        elif paths_proved == 0 and vacuous_fns:
            status = "VACUOUS_UNSAT"
            vac_ok = False
        elif saw_unknown:
            status = "UNKNOWN"
            vac_ok = paths_proved > 0 and len(vacuous_fns) == 0
        elif paths_proved > 0 and vacuous_fns:
            # V9.1: Distinguish honest partial-path proofs (all feasible paths proved non-vacuously,
            # some sibling paths infeasible under I(S_in) / loop bounds) from full-coverage
            # `INDUCTIVELY_PROVED` so valid partial proofs never falsely trip `V9_VACUOUS_PROOF_BLOCKED`!
            status = "PARTIAL_PATH_PROVED"
            partial_cov = True
            vac_ok = True
        elif paths_proved > 0:
            status = "INDUCTIVELY_PROVED"
            vac_ok = True
        else:
            status = "VACUOUS_UNSAT"
            vac_ok = False

        return InductionReport(
            invariant_name=invariant_name,
            status=status,
            base_case_checked=base_checked,
            base_case_holds=base_holds,
            vacuity_verified=vac_ok,
            partial_coverage=partial_cov,
            paths_checked=paths_checked,
            paths_proved=paths_proved,
            elapsed_ms=elapsed,
            ctis=ctis,
            proved_functions=proved_fns,
            vacuous_functions=vacuous_fns,
            diagnostics=(
                f"Checked {paths_checked} bytecode path(s) across {len(summaries)} function(s); "
                f"proved={paths_proved}, ctis={len(ctis)}, vacuous_skipped={len(vacuous_fns)} ({status})."
            ),
        )

    def reach_or_strengthen_cti(
        self,
        *,
        cti: InductionCTI,
        stitcher: MultiContractStitcher,
        seam_report: SeamReport,
        target_addr: int,
        invariant_int: Callable[[Callable[[int | z3.BitVecRef], z3.ArithRef], BVToIntCompiler], z3.BoolRef],
        watch_slots: list[int],
        opening_storage: dict[int, int] | None = None,
        max_k: int = 3,
        attacker_addr: int = 0xA11CE,
        allow_time_advance: bool = False,
        max_candidates: int = 24,
        timeout_ms: int = 3000,
    ) -> CTIReachabilityReport:
        """V10 Closed IC3/PDR Reachability Loop:
        Given an `InductionCTI` breaking `I(S)` on `cti.function`, automatically attempts to
        synthesize a `1..max_k`-tx sequence from clean/live `opening_storage` ending in `cti.function`
        that breaks `I(S_final)` bit-exact on `ConcreteEVM`:
          - If reachable -> returns `REACHABLE_EXPLOIT_CONFIRMED` with concrete multi-tx witness!
          - If unreachable across all `k <= max_k` -> returns `UNREACHABLE_AT_K_STRENGTHEN_LEMMA`
            with exact blocking guards (`UnsatCoreProofJudo`) + IC3 lemma strengthening hint!"""
        t0 = time.perf_counter()
        target_addr &= MASK160
        evm = self.evm if self.evm is not None else stitcher.concrete_evm
        if opening_storage is not None:
            init_s = dict(opening_storage)
        elif evm is not None and target_addr in evm.storage:
            init_s = dict(evm.storage[target_addr])
        else:
            init_s = dict(stitcher.initial_concrete_storage.get(target_addr, {}))

        cti_fkey = f"{cti.contract}.{cti.function}"
        if cti_fkey not in seam_report.functions:
            # Fallback match by selector
            for fk, fs in seam_report.functions.items():
                if fs.contract == cti.contract and fs.selector == cti.selector:
                    cti_fkey = fk
                    break
        if cti_fkey not in seam_report.functions:
            return CTIReachabilityReport(
                cti_function=cti_fkey,
                status="UNREACHABLE_AT_K_STRENGTHEN_LEMMA",
                max_k_checked=max_k,
                elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                ic3_strengthening_lemma_hint=f"CTI function {cti_fkey} not present in seam_report.",
                diagnostics=f"Could not locate {cti_fkey} in seam_report.",
            )

        # Gather non-admin mutator functions on the target domain that can modify state toward CTI
        mutators: list[str] = []
        watch_set = set(watch_slots) | set(cti.pre_slots.keys())
        for fk, fs in sorted(seam_report.functions.items()):
            if seam_report.caller_classes.get(fk) == "PRIVILEGED_ADMIN":
                continue
            if not fs.success_paths:
                continue
            if fs.contract == cti.contract and (fs.write_base_slots or fs.write_mapping_roots):
                mutators.append(fk)
        # Prioritize mutators that write watched slots
        mutators.sort(
            key=lambda fk: (
                0 if (seam_report.functions[fk].write_base_slots & watch_set) else 1,
                0 if fk != cti_fkey else 1,
                fk,
            )
        )

        # Build candidate sequences of length 1..max_k ending in cti_fkey
        candidates: list[list[str]] = []
        seen_seqs: set[tuple[str, ...]] = set()

        def _push(seq: list[str]) -> None:
            t = tuple(seq)
            if t not in seen_seqs and len(candidates) < max_candidates:
                seen_seqs.add(t)
                candidates.append(seq)

        _push([cti_fkey])
        if max_k >= 2:
            for m1 in mutators[:8]:
                _push([m1, cti_fkey])
        if max_k >= 3:
            for m1 in mutators[:4]:
                for m2 in mutators[:4]:
                    _push([m1, m2, cti_fkey])
        if max_k >= 4:
            for m1 in mutators[:2]:
                for m2 in mutators[:2]:
                    for m3 in mutators[:2]:
                        _push([m1, m2, m3, cti_fkey])

        tried = 0
        fallback_trace: StitchedTrace | None = None

        for seq in candidates:
            tried += 1
            tx_specs: list[dict[str, Any]] = []
            for idx, fk in enumerate(seq):
                fs = seam_report.functions[fk]
                c_addr = stitcher.by_name.get(fs.contract, target_addr)
                sp: dict[str, Any] = {
                    "target": c_addr,
                    "sig": fs.signature,
                    "caller": attacker_addr,
                    "args": None,
                }
                if allow_time_advance and idx > 0:
                    sp["dt"] = z3.BitVec(f"ic3_dt_{idx}", 256)
                tx_specs.append(sp)

            try:
                traces = stitcher.compose_sequence(
                    tx_specs,
                    initial_storage_overrides={target_addr: init_s} if init_s else None,
                )
            except Exception:
                continue

            for tr in traces[:6]:
                if fallback_trace is None:
                    fallback_trace = tr
                comp = BVToIntCompiler(wrap_arith=False)

                def _final_rd(sl: int | z3.BitVecRef) -> z3.ArithRef:
                    sl_bv = bv(sl) if isinstance(sl, int) else fold_concrete_keccak(sl)
                    return comp.to_int(z3.Select(tr.final_storage[target_addr], sl_bv))

                inv_final = invariant_int(_final_rd, comp)
                g_conds = [comp.to_bool(g.expr) for g in tr.all_guards]
                ax = comp.extra_axioms()

                s = z3.Solver()
                s.set("timeout", timeout_ms)
                s.add(*g_conds, *ax, z3.Not(inv_final))
                if s.check() != z3.sat:
                    continue

                m = s.model()
                txs = extract_concrete_txs_from_model(tr, m, comp)
                post_vals: dict[int, int] = {
                    sl: m.eval(_final_rd(sl), model_completion=True).as_long() & MASK256
                    for sl in watch_slots
                }
                conc_ok = False
                conc_res: list[TxResult] = []
                if evm is not None:
                    snap = evm.snapshot()
                    try:
                        for sl, val in init_s.items():
                            evm.sset(target_addr, sl, val)
                        conc_res, exact, _ = replay_and_differential_check(
                            evm,
                            txs,
                            trace=tr,
                            model=m,
                            compiler=comp,
                            watch_slots=[(target_addr, sl) for sl in watch_slots],
                            strict_match=False,
                        )
                        if conc_res and all(cr.ok for cr in conc_res):
                            actual_post = {sl: evm.sget(target_addr, sl) for sl in watch_slots}
                            comp_chk = BVToIntCompiler(wrap_arith=False)
                            inv_actual = invariant_int(
                                lambda s_k: z3.IntVal(actual_post.get(s_k, evm.sget(target_addr, s_k)) if isinstance(s_k, int) else 0),
                                comp_chk,
                            )
                            schk = z3.Solver()
                            schk.add(z3.Not(inv_actual))
                            if schk.check() == z3.sat:
                                conc_ok = True
                                post_vals = actual_post
                    finally:
                        evm.restore(snap)

                if evm is not None and not conc_ok:
                    continue

                return CTIReachabilityReport(
                    cti_function=cti_fkey,
                    status="REACHABLE_EXPLOIT_CONFIRMED",
                    max_k_checked=max_k,
                    k_steps=len(seq),
                    function_sequence=list(seq),
                    txs=txs,
                    concrete_results=conc_res,
                    post_slots=post_vals,
                    concrete_verified=conc_ok,
                    candidates_tried=tried,
                    elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                    diagnostics=(
                        f"REAL REACHABLE EXPLOIT CONFIRMED in {len(seq)} tx(s) [{' -> '.join(seq)}] from opening state "
                        f"(concrete_verified={conc_ok}, post_slots={post_vals})!"
                    ),
                )

        # Unreachable within k <= max_k -> run Proof-Judo on fallback trace & synthesize IC3 lemma hint!
        blocking: list[dict[str, Any]] = []
        if fallback_trace is not None:
            def _judo_obj(tr_: StitchedTrace, c_: BVToIntCompiler) -> z3.BoolRef:
                def _fr(sl: int | z3.BitVecRef) -> z3.ArithRef:
                    sl_bv = bv(sl) if isinstance(sl, int) else fold_concrete_keccak(sl)
                    return c_.to_int(z3.Select(tr_.final_storage[target_addr], sl_bv))
                return z3.Not(invariant_int(_fr, c_))

            jrep = UnsatCoreProofJudo.diagnose(
                fallback_trace,
                objective=_judo_obj,
                timeout_ms=min(timeout_ms, 2000),
                raise_on_vacuous=False,
            )
            blocking = list(jrep.blocking_guards)

        diffs_from_s0 = {
            sl: {"s0": init_s.get(sl, 0), "cti_pre": val}
            for sl, val in cti.pre_slots.items()
            if init_s.get(sl, 0) != val
        }
        hint = (
            f"CTI on {cti_fkey} is UNREACHABLE within k<={max_k} ({tried} sequence(s) checked from s0). "
            f"Strengthen I(S) with an auxiliary IC3/PDR lemma ruling out unreachable CTI pre-state coordinates "
            f"{diffs_from_s0} (blocking guards={len(blocking)})."
        )
        return CTIReachabilityReport(
            cti_function=cti_fkey,
            status="UNREACHABLE_AT_K_STRENGTHEN_LEMMA",
            max_k_checked=max_k,
            candidates_tried=tried,
            blocking_guards=blocking,
            ic3_strengthening_lemma_hint=hint,
            elapsed_ms=(time.perf_counter() - t0) * 1000.0,
            diagnostics=hint,
        )


@dataclass
class CTIReachabilityReport:
    """Result of V10 closed IC3/PDR reachability check on an `InductionCTI`."""

    cti_function: str
    status: str                           # REACHABLE_EXPLOIT_CONFIRMED | UNREACHABLE_AT_K_STRENGTHEN_LEMMA
    max_k_checked: int
    k_steps: int = 0
    function_sequence: list[str] = field(default_factory=list)
    txs: list[ConcreteTx] = field(default_factory=list)
    concrete_results: list[TxResult] = field(default_factory=list)
    post_slots: dict[int, int] = field(default_factory=dict)
    concrete_verified: bool = False
    candidates_tried: int = 0
    blocking_guards: list[dict[str, Any]] = field(default_factory=list)
    ic3_strengthening_lemma_hint: str = ""
    elapsed_ms: float = 0.0
    diagnostics: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": "algevm.cti_reachability.v1",
            "cti_function": self.cti_function,
            "status": self.status,
            "max_k_checked": self.max_k_checked,
            "k_steps": self.k_steps,
            "function_sequence": list(self.function_sequence),
            "tx_count": len(self.txs),
            "post_slots": {hex(k) if k >= (1 << 32) else str(k): v for k, v in self.post_slots.items()},
            "concrete_verified": self.concrete_verified,
            "candidates_tried": self.candidates_tried,
            "blocking_guards_count": len(self.blocking_guards),
            "ic3_strengthening_lemma_hint": self.ic3_strengthening_lemma_hint,
            "elapsed_ms": round(self.elapsed_ms, 1),
            "diagnostics": self.diagnostics,
        }


# ============================================================================
# 2. Cross-Function Asymmetric Slot Desync Miner (100% Bytecode-Derived!)
# ============================================================================

@dataclass
class SlotDesyncAlert:
    """Detected cross-function accounting asymmetry directly from lifted EVM bytecode."""

    alert_id: str
    contract: str
    slot_a: int
    slot_a_label: str
    slot_b: int
    slot_b_label: str
    co_mutating_functions: list[str]
    asymmetric_function: str
    asymmetric_selector: str
    asymmetric_path_id: int
    z3_non_trivial_sat: bool
    suggested_invariant: str
    severity_hint: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "alert_id": self.alert_id,
            "contract": self.contract,
            "slot_a": hex(self.slot_a) if self.slot_a >= (1 << 32) else str(self.slot_a),
            "slot_a_label": self.slot_a_label,
            "slot_b": hex(self.slot_b) if self.slot_b >= (1 << 32) else str(self.slot_b),
            "slot_b_label": self.slot_b_label,
            "co_mutating_functions": list(self.co_mutating_functions),
            "asymmetric_function": self.asymmetric_function,
            "asymmetric_selector": "0x" + self.asymmetric_selector,
            "asymmetric_path_id": self.asymmetric_path_id,
            "z3_non_trivial_sat": self.z3_non_trivial_sat,
            "suggested_invariant": self.suggested_invariant,
            "severity_hint": self.severity_hint,
        }


def _extract_concrete_slot_val(storage_expr: Any, target_slot: int) -> Any:
    """Walk a Z3 Store(Store(S0, k, v), ...) chain in O(depth) to fetch the value written to `target_slot`
    without invoking Z3 Array theory bit-blasting on unrelated Store writes."""
    cur = storage_expr
    for _ in range(128):
        if not z3.is_app(cur):
            break
        kind = cur.decl().kind()
        if kind == z3.Z3_OP_STORE:
            base, k, v = cur.arg(0), cur.arg(1), cur.arg(2)
            ki = as_int(fold_concrete_keccak(k))
            if ki == target_slot:
                return v
            cur = base
        else:
            break
    return z3.Select(storage_expr, bv(target_slot))


def _describe_slot(artifact: ContractArtifact | None, slot: int) -> str:
    if artifact is not None:
        names = [sf.label for sf in artifact.storage_fields if sf.slot == slot]
        if names:
            return f"slot[{slot}]({'|'.join(names)})"
    pre = CONCRETE_K64_PREIMAGES.get(slot & MASK256)
    if pre is not None:
        return f"K64(key=0x{pre[0]:x}, root={pre[1]})"
    if slot >= (1 << 32):
        return f"custom_slot(0x{slot:064x})"
    return f"slot[{slot}]"


def _is_reentrancy_lock_noop(ps: PathSummary, slot: int) -> bool:
    """Return True if every write to `slot` on `ps` restores its pre-call value (typical
    OpenZeppelin `ReentrancyGuard._status`: writes `2` on entry and resets to `1` on exit!)."""
    cur = ps.storage_out
    vals_written: list[int] = []
    for _ in range(128):
        if not z3.is_app(cur) or cur.decl().kind() != z3.Z3_OP_STORE:
            break
        ki = as_int(fold_concrete_keccak(cur.arg(1)))
        if ki == slot:
            vi = as_int(cur.arg(2))
            if vi is None:
                return False
            vals_written.append(vi)
        cur = cur.arg(0)
    # Lock-unlock cycle writing {2, 1} (stored newest-first -> [1, 2]) restoring unlocked state 1!
    return len(vals_written) >= 2 and vals_written[0] == 1 and set(vals_written).issubset({1, 2})


class CrossFunctionDesyncMiner:
    """Mines coupled-slot accounting desyncs purely from lifted EVM bytecode summaries.

    Catches an entire family of mature-DeFi accounting bugs (like bad-debt write-downs
    updating `BORROWED_INVARIANT` while forgetting `RESERVED_BORROWED_INVARIANT`, or
    special burn/rebalance/liquidation paths mutating supply/reserves without updating
    a paired accumulator/index) with ZERO Solidity source inspection!
    """

    @staticmethod
    def mine_asymmetric_slot_updates(
        seam_report: SeamReport,
        *,
        contracts: dict[int, ContractArtifact] | None = None,
        ignore_slots: set[int] | None = None,
        verify_z3: bool = True,
        timeout_ms: int = 800,
    ) -> list[SlotDesyncAlert]:
        """Analyze every contract (and shared-storage strategy group) in `seam_report` for
        paired slots `(s_A, s_B)` co-mutated by some functions yet asymmetrically mutated by others."""
        by_name = {art.name: art for art in (contracts or {}).values()}
        ignored = set(ignore_slots or set())

        # Group functions by storage-domain (each contract; strategies targeting same AppStorage
        # can also be merged by passing a unified `seam_report` or grouping via `group_by_storage_domain`).
        # Collect per-function written concrete slots AND V13.2 external KV-store keys (`DataStore`)!
        # V13.2 Fix: Namespace local contract slots by contract name so ContractA.slot[0] NEVER aliases
        # ContractB.slot[0], AND filter net-zero `ReentrancyGuard` lock-unlock cycles ({2 -> 1})!
        fn_slots: dict[str, set[int]] = {}
        fn_contract: dict[str, str] = {}
        kv_key_labels: dict[int, str] = {}
        kv_key_meta: dict[int, tuple[int, str, str]] = {}  # synthetic_id -> (world_key, key_label, store_name)
        local_slot_meta: dict[int, tuple[str, int]] = {}   # namespaced_id -> (contract_name, raw_slot)
        multi_contract = len({fs.contract for fs in seam_report.functions.values()}) > 1
        for fkey, fs in seam_report.functions.items():
            if seam_report.caller_classes.get(fkey) == "PRIVILEGED_ADMIN":
                continue
            if not fs.success_paths:
                continue
            slots: set[int] = set()
            for sl in fs.write_base_slots:
                if sl in ignored:
                    continue
                if all(_is_reentrancy_lock_noop(ps, sl) for ps in fs.success_paths):
                    continue
                if multi_contract:
                    from algevm.compiler import keccak256
                    ns_id = int.from_bytes(keccak256(f"local:{fs.contract}:{sl}".encode("utf-8")), "big")
                    slots.add(ns_id)
                    local_slot_meta[ns_id] = (fs.contract, sl)
                else:
                    slots.add(sl)
            for ps in fs.success_paths:
                for kw in (getattr(ps, "kv_writes", None) or []):
                    ns = str(kw.get("namespace", "uint"))
                    if ns not in ("uint", "int"):
                        continue
                    wkey = int(kw["world_key"])
                    klbl = str(kw.get("key_label", "key"))
                    sname = str(kw.get("store_name", "DataStore"))
                    k_int = as_int(fold_concrete_keccak(kw["key_expr"]))
                    if k_int is not None:
                        sid = k_int
                    else:
                        from algevm.compiler import keccak256
                        sid = int.from_bytes(keccak256(f"kv:{wkey}:{ns}:{klbl}".encode("utf-8")), "big")
                    slots.add(sid)
                    kv_key_labels[sid] = f"{sname}.{ns}[{klbl}]"
                    kv_key_meta[sid] = (wkey, klbl, sname)
            if slots:
                fn_slots[fkey] = slots
                fn_contract[fkey] = fs.contract

        # Build slot -> list of functions writing that slot
        slot_writers: dict[int, list[str]] = {}
        for fkey, slots in fn_slots.items():
            for sl in slots:
                slot_writers.setdefault(sl, []).append(fkey)

        # Find coupled pairs (s_A, s_B): co-written in >= 1 function, where ANOTHER function writes s_A without s_B!
        # Prioritize pairs involving a 256-bit namespaced/custom slot or non-trivial accumulator slots.
        alerts: list[SlotDesyncAlert] = []
        seen_triples: set[tuple[int, int, str]] = set()
        all_slots = sorted(slot_writers.keys())
        alert_counter = 0

        for i in range(len(all_slots)):
            sa = all_slots[i]
            wa = set(slot_writers[sa])
            if len(wa) < 2:
                continue
            for j in range(len(all_slots)):
                if i == j:
                    continue
                sb = all_slots[j]
                wb = set(slot_writers[sb])
                co = sorted(wa & wb)
                if not co:
                    continue
                only_a = sorted(wa - wb)
                if not only_a:
                    continue

                # Focus on strong coupling: s_B is written ONLY alongside s_A (wb <= wa) or >=50% co-written!
                if len(co) * 2 < len(wb):
                    continue

                for asym_fn in only_a:
                    triple = (sa, sb, asym_fn)
                    if triple in seen_triples:
                        continue
                    seen_triples.add(triple)

                    fs_a = seam_report.functions[asym_fn]
                    art = by_name.get(fs_a.contract)
                    raw_sa = local_slot_meta[sa][1] if sa in local_slot_meta else sa
                    raw_sb = local_slot_meta[sb][1] if sb in local_slot_meta else sb
                    sa_lbl = (
                        kv_key_labels.get(sa)
                        or (f"{local_slot_meta[sa][0]}.{_describe_slot(by_name.get(local_slot_meta[sa][0]), raw_sa)}" if sa in local_slot_meta else _describe_slot(art, sa))
                    )
                    sb_lbl = (
                        kv_key_labels.get(sb)
                        or (f"{local_slot_meta[sb][0]}.{_describe_slot(by_name.get(local_slot_meta[sb][0]), raw_sb)}" if sb in local_slot_meta else _describe_slot(art, sb))
                    )

                    # Fast non-triviality check: confirm there is a feasible path where `sa` is written
                    # with `post(sa) != pre(sa)` while `sb` is NOT written (`post(sb) == pre(sb)`).
                    # Walk the Store chain in O(depth) first to avoid Z3 Array+BV bit-blast stalls on 24KB bytecode!
                    best_pid = fs_a.success_paths[0].path_id
                    z3_sat = False
                    provably_dead = True
                    if verify_z3 and sa in kv_key_meta:
                        # KV-store virtual key non-triviality check (`new_val != old_val`)
                        wkey_a, klbl_a, _ = kv_key_meta[sa]
                        for ps in fs_a.success_paths:
                            matched_kw = [
                                kw for kw in (getattr(ps, "kv_writes", None) or [])
                                if int(kw["world_key"]) == wkey_a and str(kw.get("key_label", "")) == klbl_a
                            ]
                            if not matched_kw:
                                continue
                            kw0 = matched_kw[-1]
                            if kw0["new_val"].eq(kw0["old_val"]):
                                continue
                            try:
                                comp = BVToIntCompiler(wrap_arith=False)
                                s = z3.Solver()
                                s.set("timeout", min(timeout_ms, 250))
                                s.add(*[comp.to_bool(g.expr) for g in ps.guards[:12]], *comp.extra_axioms(), comp.to_int(kw0["new_val"]) != comp.to_int(kw0["old_val"]))
                                if s.check() == z3.sat:
                                    z3_sat = True
                                    provably_dead = False
                                    best_pid = ps.path_id
                                    break
                            except Exception:
                                z3_sat = True
                                provably_dead = False
                                break
                    elif verify_z3:
                        from algevm.sym_evm import _contains_heavy_nl
                        for ps in fs_a.success_paths:
                            concrete_written = {
                                w for ws in ps.written_slots if (w := as_int(fold_concrete_keccak(ws))) is not None
                            }
                            if raw_sa not in concrete_written or raw_sb in concrete_written:
                                continue
                            pre_a_bv = z3.Select(ps.storage_in, bv(raw_sa))
                            post_a_bv = _extract_concrete_slot_val(ps.storage_out, raw_sa)
                            if post_a_bv.eq(pre_a_bv):
                                continue  # Literally wrote back the untouched pre-value!

                            # For giant 24KB functions (>25 div_ops), check `post_a != pre_a` on the
                            # lightweight linear guard subset (avoids 500-div nonlinear solver stalls!).
                            is_huge = len(ps.div_ops) > 25
                            try:
                                comp = BVToIntCompiler(wrap_arith=False)
                                pre_a = comp.to_int(pre_a_bv)
                                post_a = comp.to_int(post_a_bv)
                                if is_huge:
                                    g_conds = [
                                        comp.to_bool(g.expr)
                                        for g in ps.guards
                                        if not _contains_heavy_nl(g.expr, max_stores=0, max_nodes=48)
                                    ][:10]
                                else:
                                    g_conds = [comp.to_bool(g.expr) for g in ps.guards]
                                s = z3.Solver()
                                s.set("timeout", min(timeout_ms, 150) if is_huge else timeout_ms)
                                s.add(*g_conds, *comp.extra_axioms(), post_a != pre_a)
                                r = s.check()
                                if r == z3.sat:
                                    z3_sat = True
                                    provably_dead = False
                                    best_pid = ps.path_id
                                    break
                                if r == z3.unknown:
                                    provably_dead = False
                                    best_pid = ps.path_id
                                    break
                                if r == z3.unsat:
                                    # Vacuity check on Int translation (packed bitfields / BV idioms in 24KB bytecode)
                                    svac = z3.Solver()
                                    svac.set("timeout", 100)
                                    svac.add(*g_conds, *comp.extra_axioms())
                                    if svac.check() != z3.sat:
                                        # Guards went vacuous in Int; confirm `post_a_bv != pre_a_bv` directly in BV256!
                                        sbv = z3.Solver()
                                        sbv.set("timeout", 100)
                                        sbv.add(post_a_bv != pre_a_bv)
                                        if sbv.check() != z3.unsat:
                                            z3_sat = True
                                            provably_dead = False
                                            best_pid = ps.path_id
                                            break
                            except Exception:
                                provably_dead = False
                                best_pid = ps.path_id
                                break
                    else:
                        z3_sat = True
                        provably_dead = False

                    if verify_z3 and provably_dead:
                        continue

                    alert_counter += 1
                    is_namespaced = (sa >= (1 << 32)) or (sb >= (1 << 32))
                    sev = "HIGH_PRIORITY_COUPLED_DESYNC" if (is_namespaced or len(co) >= 2) else "MEDIUM_COUPLED_DESYNC"
                    alerts.append(
                        SlotDesyncAlert(
                            alert_id=f"DESYNC-{alert_counter:03d}",
                            contract=fs_a.contract,
                            slot_a=sa,
                            slot_a_label=sa_lbl,
                            slot_b=sb,
                            slot_b_label=sb_lbl,
                            co_mutating_functions=co,
                            asymmetric_function=asym_fn,
                            asymmetric_selector=fs_a.selector,
                            asymmetric_path_id=best_pid,
                            z3_non_trivial_sat=z3_sat,
                            suggested_invariant=f"Coupled relation between {sa_lbl} and {sb_lbl} (e.g. {sb_lbl} <= {sa_lbl} or Δ{sa_lbl} == Δ{sb_lbl})",
                            severity_hint=sev,
                        )
                    )

        # Rank HIGH_PRIORITY_COUPLED_DESYNC and namespaced/custom slots first
        alerts.sort(
            key=lambda a: (
                0 if a.severity_hint == "HIGH_PRIORITY_COUPLED_DESYNC" else 1,
                -len(a.co_mutating_functions),
                a.alert_id,
            )
        )
        return alerts


# ============================================================================
# 3. N-Step Semigroup & Rounding Accelerator (CEGAR-Verified Against Bytecode!)
# ============================================================================

@dataclass
class NStepAccelerationCertificate:
    """CEGAR-verified n-step recurrence escalation over real EVM bytecode."""

    name: str
    cegar_result: CEGARResult
    amplification: AmplificationResult | None
    status: str                           # ESCALATED_PROFITABLE | DUST_CEILING_PROVED | CEGAR_DRIFT_REJECTED
    max_n_checked: int
    summary: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": "algevm.n_step_certificate.v1",
            "name": self.name,
            "status": self.status,
            "cegar_status": self.cegar_result.status,
            "cegar_vacuity_verified": self.cegar_result.vacuity_verified,
            "max_n_checked": self.max_n_checked,
            "amplification": (
                {
                    "status": self.amplification.status,
                    "n_steps_required": self.amplification.n_steps_required,
                    "projected_gain": self.amplification.projected_gain,
                    "projected_gas_cost": self.amplification.projected_gas_cost,
                    "net_gain": self.amplification.net_gain,
                    "formal_upper_bound": self.amplification.formal_upper_bound,
                    "diagnostics": self.amplification.diagnostics,
                }
                if self.amplification is not None
                else None
            ),
            "summary": self.summary,
        }


class NSemiGroupAccelerator:
    """Combines CEGAR bytecode-faithfulness verification with analytical n-step acceleration (n up to 10^6)."""

    @staticmethod
    def verify_and_accelerate_rounding_cycle(
        *,
        name: str,
        trace: StitchedTrace,
        premises_int: Callable[[StitchedTrace, BVToIntCompiler], list[z3.BoolRef]],
        proposed_step_gain_int: Callable[[StitchedTrace, BVToIntCompiler], z3.ArithRef],
        actual_step_gain_bv: Callable[[StitchedTrace], z3.BitVecRef],
        per_step_leak: int,
        initial_pool_tvl: int,
        gas_cost_per_step: int = 120_000 * 10**9,
        target_profit: int = 10**16,
        geometric_ratio: tuple[int, int] | None = None,
        initial_attacker_capital: int = 0,
        max_n: int = 1_000_000,
        evm: ConcreteEVM | None = None,
        artifacts: dict[int, ContractArtifact] | None = None,
    ) -> NStepAccelerationCertificate:
        """1. Verify the 1-step gain formula against real lifted bytecode via CEGAR (`verify_reduction`).
        2. Only if `BYTECODE_FAITHFUL`, accelerate analytically across `n in [1, max_n]`!"""
        cegar = verify_reduction(
            trace,
            reduction_name=f"{name}_1step_recurrence",
            premises_int=premises_int,
            proposed_post_int=proposed_step_gain_int,
            actual_bv_expr=actual_step_gain_bv,
            backend="int",
            evm=evm,
            artifacts=artifacts,
            raise_on_vacuous=False,
        )
        if cegar.status != "BYTECODE_FAITHFUL":
            return NStepAccelerationCertificate(
                name=name,
                cegar_result=cegar,
                amplification=None,
                status="CEGAR_DRIFT_REJECTED",
                max_n_checked=max_n,
                summary=f"Refused to extrapolate unverified recurrence: CEGAR returned {cegar.status} ({cegar.summary})",
            )

        amp = RoundingAmplificationReducer.analyze_n_step_amplification(
            per_step_leak=per_step_leak,
            initial_pool_tvl=initial_pool_tvl,
            gas_cost_per_step=gas_cost_per_step,
            target_profit=target_profit,
            max_n=max_n,
            geometric_ratio=geometric_ratio,
            initial_attacker_capital=initial_attacker_capital,
        )
        status = "ESCALATED_PROFITABLE" if amp.status == "AMPLIFIED_MATERIAL" else "DUST_CEILING_PROVED"
        return NStepAccelerationCertificate(
            name=name,
            cegar_result=cegar,
            amplification=amp,
            status=status,
            max_n_checked=max_n,
            summary=f"CEGAR BYTECODE_FAITHFUL -> {status}: n={amp.n_steps_required}, net={amp.net_gain}, ceiling={amp.formal_upper_bound}",
        )


# ============================================================================
# 4. Multi-Step Composition + Automatic Proof-Judo + 5-Gate Concrete Replay
# ============================================================================

@dataclass
class CompositionProbeResult:
    """Result of probing a k-step cross-contract bytecode sequence with automatic Proof-Judo."""

    probe_name: str
    status: str                           # WITNESS_VERIFIED | UNSAT_PROOF_JUDO | VACUOUS_UNSAT | UNKNOWN
    txs: list[ConcreteTx] = field(default_factory=list)
    concrete_results: list[TxResult] = field(default_factory=list)
    payability: PayabilityVerdict | None = None
    proof_judo: ProofJudoReport | None = None
    elapsed_ms: float = 0.0
    summary: str = ""


class MultiStepCompositionEngine:
    """Composes k real bytecode steps across contracts, solves for an adversarial objective,
    verifies bit-exact on ConcreteEVM + 5 Payability Gates, or emits `UnsatCoreProofJudo` pivots."""

    def __init__(self, stitcher: MultiContractStitcher, evm: ConcreteEVM) -> None:
        self.stitcher = stitcher
        self.evm = evm

    def prove_or_break_k_step(
        self,
        *,
        probe_name: str,
        trace: StitchedTrace,
        premises_int: Callable[[StitchedTrace, BVToIntCompiler], list[z3.BoolRef]],
        objective_int: Callable[[StitchedTrace, BVToIntCompiler], z3.BoolRef],
        attacker_delta_fn: Callable[[ConcreteEVM, dict[int, dict[int, int]]], int] | None = None,
        victim_delta_fn: Callable[[ConcreteEVM, dict[int, dict[int, int]]], int] | None = None,
        watch_slots: list[tuple[int, int]] | None = None,
        privileged_addrs: set[int] | None = None,
        dust_threshold: int = 10**12,
        timeout_ms: int = 5000,
    ) -> CompositionProbeResult:
        t0 = time.perf_counter()
        comp = BVToIntCompiler(wrap_arith=False)
        prems = list(premises_int(trace, comp))
        obj = objective_int(trace, comp)
        g_conds = [comp.to_bool(g.expr) for g in trace.all_guards]
        ax = comp.extra_axioms()

        s = z3.Solver()
        s.set("timeout", timeout_ms)
        s.add(*prems, *g_conds, *ax, obj)
        r = s.check()

        if r == z3.sat:
            m = s.model()
            txs = extract_concrete_txs_from_model(trace, m, comp)
            snap = self.evm.snapshot()
            pre_storage = {a: dict(self.evm.storage.get(a, {})) for a in self.stitcher.contracts}
            try:
                results, exact, diffs = replay_and_differential_check(
                    self.evm,
                    txs,
                    trace=trace,
                    model=m,
                    compiler=comp,
                    watch_slots=watch_slots or [],
                    strict_match=False,
                )
                att_d = attacker_delta_fn(self.evm, pre_storage) if attacker_delta_fn else 0
                vic_d = victim_delta_fn(self.evm, pre_storage) if victim_delta_fn else 0
                verdict = evaluate_payability_gates(
                    txs=txs,
                    tx_results=results,
                    attacker_net_delta=att_d,
                    victim_net_delta=vic_d,
                    privileged_addresses=privileged_addrs or set(),
                    contract_addresses=set(self.stitcher.contracts.keys()),
                    symbolic_concrete_exact=exact,
                    min_material_gain=dust_threshold,
                    min_victim_loss=dust_threshold,
                )
            finally:
                self.evm.restore(snap)

            return CompositionProbeResult(
                probe_name=probe_name,
                status="WITNESS_VERIFIED",
                txs=txs,
                concrete_results=results,
                payability=verdict,
                elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                summary=f"SAT witness replayed on ConcreteEVM: {verdict.classification} (passed_5_gates={verdict.passed}, kill={verdict.kill_reason})",
            )

        if r == z3.unsat:
            judo = UnsatCoreProofJudo.diagnose(
                trace,
                objective=objective_int,
                premises=premises_int,
                timeout_ms=timeout_ms,
                raise_on_vacuous=False,
            )
            st = "VACUOUS_UNSAT" if judo.status == "VACUOUS_UNSAT" else "UNSAT_PROOF_JUDO"
            return CompositionProbeResult(
                probe_name=probe_name,
                status=st,
                proof_judo=judo,
                elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                summary=f"{st}: blocking_guards={len(judo.blocking_guards)}, counterfactual_pivots={len(judo.counterfactual_pivots)}",
            )

        return CompositionProbeResult(
            probe_name=probe_name,
            status="UNKNOWN",
            elapsed_ms=(time.perf_counter() - t0) * 1000.0,
            summary="Z3 returned UNKNOWN within timeout.",
        )


# ============================================================================
# 5. True k=2..4 Desync-Seeded Symbolic Cross-Function Chain Synthesizer (V9.1)
# ============================================================================

@dataclass
class DesyncChainResult:
    """Result of automatically synthesizing a k=2..4 cross-function exploit/desync chain
    directly seeded from a `CrossFunctionDesyncMiner` asymmetric slot alert."""

    alert_id: str
    contract: str
    slot_a: int
    slot_b: int
    status: str                           # CHAIN_SYNTHESIZED | UNSAT_PROOF_JUDO | NO_CANDIDATE_CHAIN | UNKNOWN
    k_steps: int
    function_sequence: list[str] = field(default_factory=list)
    objective_matched: str = ""           # ghost_erasure | order_inversion | delta_asymmetry | custom
    backend: str = "int"                  # int | bv256
    pre_slots: dict[int, int] = field(default_factory=dict)
    post_slots: dict[int, int] = field(default_factory=dict)
    txs: list[ConcreteTx] = field(default_factory=list)
    concrete_results: list[TxResult] = field(default_factory=list)
    concrete_verified: bool = False
    payability: PayabilityVerdict | None = None
    proof_judo: ProofJudoReport | None = None
    candidates_tried: int = 0
    elapsed_ms: float = 0.0
    summary: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": "algevm.desync_chain_result.v1",
            "alert_id": self.alert_id,
            "contract": self.contract,
            "slot_a": hex(self.slot_a) if self.slot_a >= (1 << 32) else str(self.slot_a),
            "slot_b": hex(self.slot_b) if self.slot_b >= (1 << 32) else str(self.slot_b),
            "status": self.status,
            "k_steps": self.k_steps,
            "function_sequence": list(self.function_sequence),
            "objective_matched": self.objective_matched,
            "backend": self.backend,
            "pre_slots": {hex(k) if k >= (1 << 32) else str(k): v for k, v in self.pre_slots.items()},
            "post_slots": {hex(k) if k >= (1 << 32) else str(k): v for k, v in self.post_slots.items()},
            "tx_count": len(self.txs),
            "concrete_verified": self.concrete_verified,
            "payability_passed": bool(self.payability.passed) if self.payability else False,
            "classification": self.payability.classification if self.payability else None,
            "candidates_tried": self.candidates_tried,
            "elapsed_ms": round(self.elapsed_ms, 1),
            "summary": self.summary,
        }


class DesyncChainSynthesizer:
    """Automatically chains `k = 2..4` bytecode-lifted mutators directly from
    `CrossFunctionDesyncMiner` slot-asymmetry alerts, solves across the stitched
    Z3 storage pipeline (`post_storage_j -> pre_storage_{j+1}`), and replays all `k`
    transactions bit-exact on local `ConcreteEVM` — zero manual chain bridging!"""

    @staticmethod
    def build_candidate_sequences(
        seam_report: SeamReport,
        alert: SlotDesyncAlert,
        *,
        min_k: int = 2,
        max_k: int = 4,
        max_candidates: int = 16,
    ) -> list[list[str]]:
        """Derive prioritized `k=2..4` candidate function sequences purely from bytecode
        slot read/write dependency edges around `(alert.slot_a, alert.slot_b, alert.asymmetric_function)`."""
        asym_fn = alert.asymmetric_function
        asym_fs = seam_report.functions.get(asym_fn)
        if asym_fs is None:
            return []

        sa, sb = alert.slot_a, alert.slot_b
        # Non-admin candidate functions on the same contract (or coupled storage domain)
        domain_fns: dict[str, FunctionSummary] = {}
        for fkey, fs in seam_report.functions.items():
            if seam_report.caller_classes.get(fkey) == "PRIVILEGED_ADMIN":
                continue
            if not fs.success_paths:
                continue
            if fs.contract == alert.contract or (sa in fs.read_base_slots or sb in fs.read_base_slots or sa in fs.write_base_slots or sb in fs.write_base_slots):
                domain_fns[fkey] = fs

        co_fns = [f for f in alert.co_mutating_functions if f in domain_fns and f != asym_fn]

        # Setup / opener functions: write any base slot or mapping root read by `asym_fn` (e.g. createLoan -> rebalanceExternally)
        asym_reads = set(asym_fs.read_base_slots)
        asym_map_reads = set(asym_fs.read_mapping_roots)
        # An empty read set means "unknown", not "reads nothing". Under some stitcher
        # configurations a function's read sets come back empty even though it demonstrably
        # reads storage (`rebalanceExternal`, which does `require(loanActive[id] == 1)`,
        # reports `read_mapping_roots == set()` via `NeuroSymbolicSession` while a plain
        # `MultiContractStitcher` on the same artifact reports `{4}`; which option causes the
        # difference is not yet identified). Treating that as "no dependencies" erased every
        # opener edge, so an opener like `createLoan` -- which sets the precondition the whole
        # chain needs -- was never proposed and the synthesis returned UNKNOWN. Widen the
        # search instead of narrowing it to nothing: candidates here are only hypotheses, and
        # each still has to pass the solver and bit-exact concrete replay below.
        deps_unknown = not (asym_reads or asym_map_reads)
        setup_fns: list[str] = []
        for fkey, fs in sorted(domain_fns.items()):
            if fkey == asym_fn:
                continue
            writes_prereq = bool((fs.write_base_slots & asym_reads) or (fs.write_mapping_roots & asym_map_reads))
            if deps_unknown:
                writes_prereq = bool(fs.write_base_slots or fs.write_mapping_roots)
            if writes_prereq and fkey not in setup_fns:
                setup_fns.append(fkey)
        # Put dedicated openers (non-co-mutators that satisfy asym preconditions) ahead, followed by co_fns
        pure_openers = [f for f in setup_fns if f not in co_fns]
        ordered_setups = pure_openers + [f for f in co_fns if f not in pure_openers]

        # Consumer / exploiter functions: read or write `slot_a` or `slot_b` after `asym_fn`
        consumer_fns: list[str] = []
        for fkey, fs in sorted(domain_fns.items()):
            if fkey == asym_fn:
                continue
            touches_pair = (sa in fs.read_base_slots or sb in fs.read_base_slots or sa in fs.write_base_slots or sb in fs.write_base_slots)
            if touches_pair:
                consumer_fns.append(fkey)
        # Prioritize consumers that are NOT pure openers (e.g. repay / withdraw / redeem / sync)
        consumer_fns.sort(key=lambda f: (0 if f in co_fns else 1, f))

        candidates: list[list[str]] = []
        seen: set[tuple[str, ...]] = set()

        def _add(seq: list[str]) -> None:
            if len(seq) < min_k or len(seq) > max_k:
                return
            t = tuple(seq)
            if t not in seen and len(candidates) < max_candidates:
                seen.add(t)
                candidates.append(seq)

        # Priority 1 (k=3): [opener -> asym -> consumer] & [co -> asym -> consumer]
        # Directly captures `createLoan -> rebalanceExternally -> repayLiquidityWithLP` AND `borrow -> writeDown -> repay`!
        if min_k <= 3 <= max_k:
            for st in ordered_setups[:4]:
                for cons in consumer_fns[:4]:
                    _add([st, asym_fn, cons])
            for cons in consumer_fns[:3]:
                _add([asym_fn, asym_fn, cons])

        # Priority 2 (k=2): [co -> asym], [opener -> asym], [asym -> consumer]
        if min_k <= 2 <= max_k:
            for st in ordered_setups[:4]:
                _add([st, asym_fn])
            for cons in consumer_fns[:4]:
                _add([asym_fn, cons])

        # Priority 3 (k=4): [opener -> co -> asym -> consumer]
        if min_k <= 4 <= max_k:
            for op in (pure_openers[:2] or ordered_setups[:2]):
                for co in co_fns[:2]:
                    for cons in consumer_fns[:2]:
                        _add([op, co, asym_fn, cons])

        return candidates[:max_candidates]

    @staticmethod
    def synthesize_for_alert(
        stitcher: MultiContractStitcher,
        seam_report: SeamReport,
        alert: SlotDesyncAlert,
        *,
        evm: ConcreteEVM | None = None,
        min_k: int = 2,
        max_k: int = 4,
        attacker_addr: int = 0xA11CE,
        symbolic_caller: bool = False,
        allow_time_advance: bool = False,
        objective_int: Callable[[StitchedTrace, BVToIntCompiler, SlotDesyncAlert], z3.BoolRef] | None = None,
        premises_int: Callable[[StitchedTrace, BVToIntCompiler, SlotDesyncAlert], list[z3.BoolRef]] | None = None,
        max_candidates: int = 12,
        max_traces_per_candidate: int = 8,
        timeout_ms: int = 3000,
        run_judo_on_unsat: bool = True,
    ) -> DesyncChainResult:
        """Symbolically compose `k=2..4` bytecode sequences seeded by `alert`, solve in Z3
        (Int with BV256 fallback), and replay bit-exact on `ConcreteEVM`!"""
        t0 = time.perf_counter()
        target_addr = stitcher.by_name.get(alert.contract)
        if target_addr is None:
            return DesyncChainResult(
                alert_id=alert.alert_id,
                contract=alert.contract,
                slot_a=alert.slot_a,
                slot_b=alert.slot_b,
                status="NO_CANDIDATE_CHAIN",
                k_steps=0,
                elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                summary=f"Contract {alert.contract!r} not registered in stitcher.",
            )

        candidates = DesyncChainSynthesizer.build_candidate_sequences(
            seam_report,
            alert,
            min_k=min_k,
            max_k=max_k,
            max_candidates=max_candidates,
        )
        if not candidates:
            return DesyncChainResult(
                alert_id=alert.alert_id,
                contract=alert.contract,
                slot_a=alert.slot_a,
                slot_b=alert.slot_b,
                status="NO_CANDIDATE_CHAIN",
                k_steps=0,
                elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                summary="No non-admin candidate k-step chain around desync slot pair.",
            )

        sa, sb = alert.slot_a, alert.slot_b
        sa_bv, sb_bv = bv(sa), bv(sb)
        tried = 0
        fallback_trace: tuple[list[str], StitchedTrace] | None = None
        best_non_ghost: DesyncChainResult | None = None
        obj_rank = {"custom": 4, "ghost_erasure": 3, "order_inversion": 2, "delta_asymmetry": 1}

        for seq in candidates:
            tried += 1
            tx_specs: list[dict[str, Any]] = []
            for idx, fkey in enumerate(seq):
                fs = seam_report.functions[fkey]
                c_addr = stitcher.by_name.get(fs.contract, target_addr)
                caller_spec: Any = z3.BitVec(f"att_caller_{idx}", 256) if symbolic_caller else attacker_addr
                spec: dict[str, Any] = {
                    "target": c_addr,
                    "sig": fs.signature,
                    "caller": caller_spec,
                    "args": None,
                }
                if allow_time_advance and idx > 0:
                    spec["dt"] = z3.BitVec(f"dt_{idx}", 256)
                tx_specs.append(spec)

            try:
                traces = stitcher.compose_sequence(tx_specs)
            except Exception:
                continue
            if not traces:
                continue

            for tr in traces[:max_traces_per_candidate]:
                if fallback_trace is None:
                    fallback_trace = (seq, tr)
                init_arr = tr.initial_storage[target_addr]
                final_arr = tr.final_storage[target_addr]
                init_a_bv = _extract_concrete_slot_val(init_arr, sa)
                init_b_bv = _extract_concrete_slot_val(init_arr, sb)
                final_a_bv = _extract_concrete_slot_val(final_arr, sa)
                final_b_bv = _extract_concrete_slot_val(final_arr, sb)

                # Skip trivially untouched chains
                if final_a_bv.eq(init_a_bv) and final_b_bv.eq(init_b_bv):
                    continue

                comp = BVToIntCompiler(wrap_arith=False)
                ia = comp.to_int(init_a_bv)
                ib = comp.to_int(init_b_bv)
                fa = comp.to_int(final_a_bv)
                fb = comp.to_int(final_b_bv)
                g_conds = [comp.to_bool(g.expr) for g in tr.all_guards]
                prems = list(premises_int(tr, comp, alert)) if premises_int is not None else []
                ax = comp.extra_axioms()

                if objective_int is not None:
                    obj_list: list[tuple[str, z3.BoolRef, z3.BoolRef | None]] = [
                        ("custom", objective_int(tr, comp, alert), None)
                    ]
                else:
                    # Ranked adversarial desync objectives (strongest first!):
                    # 1. Ghost-state erasure: one coupled slot wiped to 0 while paired slot stays > 0!
                    # 2. Coupled ordering flip: starts consistent (b <= a or a <= b) and flips across the k-tx chain!
                    # 3. Non-trivial coupled divergence: both slots diverge asymmetrically from opening state!
                    obj_list = [
                        (
                            "ghost_erasure",
                            z3.Or(z3.And(fa == 0, fb > 0), z3.And(fb == 0, fa > 0)),
                            z3.Or(
                                z3.And(final_a_bv == BV0, z3.UGT(final_b_bv, BV0)),
                                z3.And(final_b_bv == BV0, z3.UGT(final_a_bv, BV0)),
                            ),
                        ),
                        (
                            "order_inversion",
                            z3.Or(z3.And(ib <= ia, fb > fa), z3.And(ia <= ib, fa > fb)),
                            z3.Or(
                                z3.And(z3.ULE(init_b_bv, init_a_bv), z3.UGT(final_b_bv, final_a_bv)),
                                z3.And(z3.ULE(init_a_bv, init_b_bv), z3.UGT(final_a_bv, final_b_bv)),
                            ),
                        ),
                        (
                            "delta_asymmetry",
                            z3.And(fa != ia, (fa - ia) != (fb - ib), fa != fb),
                            z3.And(final_a_bv != init_a_bv, (final_a_bv - init_a_bv) != (final_b_bv - init_b_bv), final_a_bv != final_b_bv),
                        ),
                    ]

                for obj_name, obj_i, obj_bv in obj_list:
                    used_backend = "int"
                    model: z3.ModelRef | None = None
                    used_comp: BVToIntCompiler | None = comp

                    s = z3.Solver()
                    s.set("timeout", timeout_ms)
                    s.add(*prems, *g_conds, *ax, obj_i)
                    r = s.check()
                    if r == z3.sat:
                        model = s.model()
                    elif r == z3.unsat and obj_bv is not None:
                        # Check if Int went vacuous on packed bitfields and rescue in exact BV256!
                        sbv_s = z3.Solver()
                        sbv_s.set("timeout", timeout_ms)
                        sbv_s.add(tr.full_cond, obj_bv)
                        if sbv_s.check() == z3.sat:
                            model = sbv_s.model()
                            used_backend = "bv256"
                            used_comp = None

                    if model is None:
                        continue

                    txs = extract_concrete_txs_from_model(tr, model, used_comp)
                    if used_comp is not None:
                        pre_a_v = model.eval(ia, model_completion=True).as_long() & MASK256
                        pre_b_v = model.eval(ib, model_completion=True).as_long() & MASK256
                        post_a_v = model.eval(fa, model_completion=True).as_long() & MASK256
                        post_b_v = model.eval(fb, model_completion=True).as_long() & MASK256
                    else:
                        pre_a_v = model.eval(init_a_bv, model_completion=True).as_long() & MASK256
                        pre_b_v = model.eval(init_b_bv, model_completion=True).as_long() & MASK256
                        post_a_v = model.eval(final_a_bv, model_completion=True).as_long() & MASK256
                        post_b_v = model.eval(final_b_bv, model_completion=True).as_long() & MASK256

                    conc_ok = False
                    conc_results: list[TxResult] = []
                    if evm is not None:
                        snap = evm.snapshot()
                        try:
                            # Hydrate symbolic opening slots only if EVM didn't already have concrete values
                            if target_addr not in stitcher.initial_concrete_storage:
                                evm.sset(target_addr, sa, pre_a_v)
                                evm.sset(target_addr, sb, pre_b_v)
                            conc_results, exact, _ = replay_and_differential_check(
                                evm,
                                txs,
                                trace=tr,
                                model=model,
                                compiler=used_comp,
                                watch_slots=[(target_addr, sa), (target_addr, sb)],
                                strict_match=False,
                            )
                            if conc_results and all(cr.ok for cr in conc_results):
                                actual_a = evm.sget(target_addr, sa)
                                actual_b = evm.sget(target_addr, sb)
                                post_a_v, post_b_v = actual_a, actual_b
                                if obj_name == "ghost_erasure":
                                    conc_ok = (actual_a == 0 and actual_b > 0) or (actual_b == 0 and actual_a > 0)
                                elif obj_name == "order_inversion":
                                    conc_ok = (pre_b_v <= pre_a_v and actual_b > actual_a) or (pre_a_v <= pre_b_v and actual_a > actual_b)
                                elif obj_name == "delta_asymmetry":
                                    conc_ok = (actual_a != pre_a_v) and ((actual_a - pre_a_v) != (actual_b - pre_b_v)) and (actual_a != actual_b)
                                else:
                                    conc_ok = exact or all(cr.ok for cr in conc_results)
                        finally:
                            evm.restore(snap)

                    if evm is not None and not conc_ok:
                        continue  # Require real bit-exact ConcreteEVM confirmation when EVM is present!

                    cand_res = DesyncChainResult(
                        alert_id=alert.alert_id,
                        contract=alert.contract,
                        slot_a=sa,
                        slot_b=sb,
                        status="CHAIN_SYNTHESIZED",
                        k_steps=len(seq),
                        function_sequence=list(seq),
                        objective_matched=obj_name,
                        backend=used_backend,
                        pre_slots={sa: pre_a_v, sb: pre_b_v},
                        post_slots={sa: post_a_v, sb: post_b_v},
                        txs=txs,
                        concrete_results=conc_results,
                        concrete_verified=conc_ok,
                        candidates_tried=tried,
                        elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                        summary=(
                            f"Synthesized {len(seq)}-tx chain [{' -> '.join(seq)}] matching `{obj_name}` ({used_backend}, "
                            f"concrete_verified={conc_ok}): ({pre_a_v}, {pre_b_v}) -> ({post_a_v}, {post_b_v})"
                        ),
                    )
                    # Return immediately on highest-impact objectives (`ghost_erasure` / `custom`);
                    # otherwise remember the strongest hit and keep checking remaining candidates for `ghost_erasure`!
                    if obj_rank.get(obj_name, 0) >= 3:
                        return cand_res
                    if best_non_ghost is None or obj_rank.get(obj_name, 0) > obj_rank.get(best_non_ghost.objective_matched, 0):
                        best_non_ghost = cand_res
                    break

        if best_non_ghost is not None:
            best_non_ghost.candidates_tried = tried
            best_non_ghost.elapsed_ms = (time.perf_counter() - t0) * 1000.0
            return best_non_ghost

        # All candidates UNSAT -> run Proof-Judo on the best composed trace so agent gets exact blocking guard PCs!
        judo_rep: ProofJudoReport | None = None
        best_seq = candidates[0]
        if run_judo_on_unsat and fallback_trace is not None:
            best_seq, ftr = fallback_trace
            final_arr = ftr.final_storage[target_addr]
            fa_bv = _extract_concrete_slot_val(final_arr, sa)
            fb_bv = _extract_concrete_slot_val(final_arr, sb)
            judo_rep = UnsatCoreProofJudo.diagnose(
                ftr,
                objective=lambda _tr, c: z3.Or(z3.And(c.to_int(fa_bv) == 0, c.to_int(fb_bv) > 0), c.to_int(fa_bv) != c.to_int(fb_bv)),
                premises=(lambda tr_, c: premises_int(tr_, c, alert)) if premises_int is not None else None,
                timeout_ms=timeout_ms,
                raise_on_vacuous=False,
            )

        return DesyncChainResult(
            alert_id=alert.alert_id,
            contract=alert.contract,
            slot_a=sa,
            slot_b=sb,
            status="UNSAT_PROOF_JUDO" if judo_rep is not None else "UNKNOWN",
            k_steps=len(best_seq),
            function_sequence=list(best_seq),
            proof_judo=judo_rep,
            candidates_tried=tried,
            elapsed_ms=(time.perf_counter() - t0) * 1000.0,
            summary=f"Tried {tried} k={min_k}..{max_k} candidate chain(s); no concrete desync chain synthesized.",
        )

    @staticmethod
    def synthesize_all(
        stitcher: MultiContractStitcher,
        seam_report: SeamReport,
        alerts: list[SlotDesyncAlert],
        *,
        evm: ConcreteEVM | None = None,
        min_k: int = 2,
        max_k: int = 4,
        max_alerts: int = 8,
        **kwargs: Any,
    ) -> list[DesyncChainResult]:
        """Run automatic `k=2..4` desync-seeded symbolic synthesis across the top ranked alerts."""
        results: list[DesyncChainResult] = []
        for al in alerts[:max_alerts]:
            results.append(
                DesyncChainSynthesizer.synthesize_for_alert(
                    stitcher,
                    seam_report,
                    al,
                    evm=evm,
                    min_k=min_k,
                    max_k=max_k,
                    **kwargs,
                )
            )
        return results
