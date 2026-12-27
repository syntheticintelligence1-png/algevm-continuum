"""Layer 2: AlphaProof-Style CEGAR Bytecode-Faithfulness Co-Processor (`cegar_reducer.py`).

Implements the core neuro-symbolic loop defined in `ARCHITECTURE.md`:
  1. `inspect_transition_algebra`: Renders exact bytecode-lifted Z3 transitions into a
     compact 1-page algebraic view with Solidity field names, guards, `DIV`/`MOD` sites,
     external calls, and loop bodies — eliminating manual Solidity transcription.
  2. `verify_reduction`: Takes an AI-proposed 1-page algebraic reduction, post-state formula,
     or inequality/envelope lemma `R` and checks in Z3 (Int, BV256, or Dual) whether the
     ACTUAL lifted EVM bytecode satisfies `R` (with Mandatory 3-Check Vacuity Guard).
     - UNSAT => `BYTECODE_FAITHFUL` (zero model-vs-bytecode drift!)
     - SAT   => `DIVERGENCE_FOUND` with a concrete, ConcreteEVM-verified counterexample
                (`ALIASING_CORNER`, `NARROW_CAST_TRUNCATION`, `ROUNDING_DIRECTION_FLIP`,
                `STATE_UPDATE_MISMATCH`) + refinement prompt telling the AI exactly how
                to patch its reduction!
  3. `NeuroSymbolicSession`: Interactive session manager combining CEGAR verification,
     Z3 needle synthesis, 1-wei escalation, `UnsatCoreProofJudo` guard-routing pivots,
     and 5-Gate bit-exact concrete EVM replay.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import time
from pathlib import Path
from typing import Any, Callable

import z3

from algevm.compiler import abi_encode, mapping_slot
from algevm.concrete_evm import ConcreteEVM, TxResult
from algevm.gates import (
    evaluate_payability_gates,
    extract_concrete_txs_from_model,
    replay_and_differential_check,
)
from algevm.receipts import ReceiptLedger
from algevm.socratic import AssumptionChallenge, ConservationSpec, SocraticConjecture, SocraticDialecticLedger
from algevm.spec_summaries import SpecSummaryCertification, SpecSummaryRegistry, SymbolicSpecSummary, certify_spec_summary
from algevm.token_ledger import SymbolicTokenLedger
from algevm.reducers import (
    AliasingAndStaleViewProber,
    AmplificationResult,
    BVToIntCompiler,
    ProofJudoReport,
    RoundingAmplificationReducer,
    UnsatCoreProofJudo,
    VacuousUnsatError,
    diagnose_vacuous_guards,
)
from algevm.stitcher import MultiContractStitcher, StitchedTrace
from algevm.sym_evm import K64, SymbolicEVM, as_int, bv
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
# 1. Compact 1-Page Algebraic View of Lifted Bytecode (Zero Hand-Transcription)
# ============================================================================

def _slot_label_map(artifact: ContractArtifact) -> dict[int, str]:
    by_slot: dict[int, list[str]] = {}
    for sf in artifact.storage_fields:
        pack = f"[bits {sf.bit_offset}..{sf.bit_offset + sf.bit_width - 1}]" if sf.byte_size < 32 else ""
        by_slot.setdefault(sf.slot, []).append(f"{sf.label}{pack}:{sf.type_label}")
    return {sl: " | ".join(items) for sl, items in by_slot.items()}


def inspect_transition_algebra(
    artifact: ContractArtifact,
    fs: FunctionSummary,
    *,
    max_paths: int = 6,
) -> str:
    """Render a compact, 1-page algebraic view of a bytecode-lifted FunctionSummary
    for an AI mathematician or human auditor (named slots, exact guards, DIV/MOD sites, calls)."""
    smap = _slot_label_map(artifact)
    def _fmt_slots(slots: set[int]) -> list[str]:
        return [f"{s}({smap.get(s, '?')})" for s in sorted(slots)]

    lines = [
        f"=== Transition Algebra: {artifact.name}.{fs.signature} (0x{fs.selector}) ===",
        f"Caller class: {fs.caller_class} | Success paths: {len(fs.success_paths)} | Lift time: {fs.elapsed_ms:.1f}ms",
        f"Read base slots : {_fmt_slots(fs.read_base_slots)}",
        f"Write base slots: {_fmt_slots(fs.write_base_slots)}",
        f"Read map roots  : {_fmt_slots(fs.read_mapping_roots)}",
        f"Write map roots : {_fmt_slots(fs.write_mapping_roots)}",
    ]
    if fs.packed_bitfields:
        pf_strs = [
            f"slot[{pf['slot']}] bits[{pf['bits']}] ({pf['bit_width']}b,{pf['access']})"
            for pf in fs.packed_bitfields[:12]
        ]
        lines.append(f"Auto-inferred packed bitfields: {pf_strs}")
    if fs.missing_staticcalls:
        sc_strs = [f"{m['target']}.{m['selector']}@{m['pc']}" for m in fs.missing_staticcalls[:8]]
        lines.append(f"Unhydrated STATICCALLs (add to staticcall_cache if needed): {sc_strs}")
    for ps in fs.success_paths[:max_paths]:
        lines.append(f"\n  [Path {ps.path_id}] end_pc=0x{ps.pc_end:x} loop_truncated={ps.loop_truncated}")
        non_abi = [g for g in ps.guards if g.kind != "abi"]
        if non_abi:
            lines.append("    Guards:")
            for g in non_abi:
                hint = f"  // {g.revert_hint}" if g.revert_hint else ""
                loc = f" @ {g.source_loc}" if g.source_loc else ""
                expr_s = " ".join(str(g.expr).split())
                if len(expr_s) > 160:
                    expr_s = expr_s[:157] + "..."
                lines.append(f"      - [{g.tag_id}] {expr_s}{hint}{loc}")
        if ps.div_ops:
            lines.append("    Rounding (DIV/SDIV/MOD/EXP) sites:")
            for d in ps.div_ops:
                num_s = " ".join(str(d["num"]).split())[:80]
                den_s = " ".join(str(d["den"]).split())[:60]
                lines.append(f"      - {d['op']}({num_s} / {den_s}) @ {d.get('source', hex(d['pc']))}")
        if ps.ext_calls:
            lines.append("    External calls:")
            for ec in ps.ext_calls:
                mut_b = not ec.storage_before.eq(ps.storage_in)
                mut_a = not ps.storage_out.eq(ec.storage_before)
                lines.append(
                    f"      - #{ec.ordinal} {ec.opcode} target={ec.target} sel={ec.selector} "
                    f"(mut_before={mut_b}, mut_after={mut_a}) @ pc=0x{ec.pc:x}"
                )
        if ps.loop_bodies:
            lines.append(f"    Captured 1-iter loop bodies: {[hex(lb['pc']) for lb in ps.loop_bodies]}")
    return "\n".join(lines)


# ============================================================================
# 2. CEGAR Bytecode-Faithfulness Oracle (`verify_reduction`)
# ============================================================================

@dataclass
class CEGARDivergence:
    """Concrete bytecode counterexample proving an AI-proposed reduction drifted from real EVM."""

    backend: str                    # int | bv256
    divergence_class: str           # ALIASING_CORNER | NARROW_CAST_TRUNCATION | ROUNDING_DIRECTION_FLIP | STATE_UPDATE_MISMATCH | LEMMA_VIOLATION
    proposed_value: int | None
    actual_bytecode_value: int | None
    concrete_verified: bool
    caller: int
    args: list[int]
    timestamp: int | None
    concrete_txs: list[ConcreteTx] = field(default_factory=list)
    concrete_results: list[TxResult] = field(default_factory=list)
    diagnostics: str = ""
    refinement_hint: str = ""


@dataclass
class CEGARResult:
    """Result of checking an AI-proposed algebraic reduction against real lifted EVM bytecode."""

    round_index: int
    reduction_name: str
    status: str                     # BYTECODE_FAITHFUL | DIVERGENCE_FOUND | VACUOUS_UNSAT | UNKNOWN
    backend_checked: str            # int | bv256 | dual | bv256_rescued
    vacuity_verified: bool
    premises_sat: bool
    transition_sat: bool
    elapsed_ms: float
    divergence: CEGARDivergence | None = None
    summary: str = ""
    vacuity_diagnostics: dict[str, Any] = field(default_factory=dict)


def _classify_divergence(
    *,
    backend: str,
    caller_val: int,
    target_val: int,
    args_vals: list[int],
    arg_types: list[str],
    proposed_val: int | None,
    actual_val: int | None,
    has_div_ops: bool,
) -> tuple[str, str]:
    """Classify WHY the AI's algebraic reduction diverged from actual EVM bytecode."""
    # Check 1: Silent narrow-cast truncation (e.g., uint96/uint128/uint160/uint192 in BV256!)
    if backend == "bv256":
        for idx, (av, at) in enumerate(zip(args_vals, arg_types)):
            if at.startswith("uint") and av >= (1 << 64):
                # Check if high bits above a common Solidity narrow width (64/96/128/160/192) were set
                for bits in (64, 96, 128, 160, 192):
                    if av >= (1 << bits) and (av & ((1 << bits) - 1)) < (1 << 32):
                        return (
                            "NARROW_CAST_TRUNCATION",
                            f"arg[{idx}]={av} exceeds 2^{bits}; bytecode silently truncates high bits to {av & ((1 << bits) - 1)}! "
                            f"Replace unbounded `{at}` arithmetic in your reduction with `(arg[{idx}] mod 2^{bits})` or add a truncation branch.",
                        )
        if proposed_val is not None and actual_val is not None and abs(actual_val - proposed_val) >= (1 << 64):
            return (
                "NARROW_CAST_TRUNCATION",
                f"Exact BV256 post-state ({actual_val}) diverges from proposed ({proposed_val}) by >= 2^64 "
                f"(narrow cast truncation or unchecked wraparound). Model modular bit-width explicitly!",
            )

    # Check 2: Address aliasing corner (`caller == arg_i`, `arg_i == arg_j`, `arg_i == self`)
    addr_vals: list[tuple[str, int]] = [("caller", caller_val & MASK160), ("self", target_val & MASK160)]
    for idx, (av, at) in enumerate(zip(args_vals, arg_types)):
        if at.strip() == "address":
            addr_vals.append((f"arg[{idx}]", av & MASK160))
    for i in range(len(addr_vals)):
        for j in range(i + 1, len(addr_vals)):
            n1, v1 = addr_vals[i]
            n2, v2 = addr_vals[j]
            if v1 == v2 and (n1.startswith("arg") or n2.startswith("arg")):
                return (
                    "ALIASING_CORNER",
                    f"Bytecode diverged specifically under address aliasing `{n1} == {n2}` (0x{v1:x})! "
                    f"Split your reduction into `aliased ({n1} == {n2})` vs `distinct ({n1} != {n2})` cases — "
                    f"check for stale cached SLOADs overwritten in sequence!",
                )

    # Check 3: Rounding direction / off-by-1 floor-vs-ceil flip
    if has_div_ops and proposed_val is not None and actual_val is not None and abs(actual_val - proposed_val) <= 2:
        direction = "higher (ceil / favor-user)" if actual_val > proposed_val else "lower (floor)"
        return (
            "ROUNDING_DIRECTION_FLIP",
            f"Bytecode post-state ({actual_val}) differs from proposed ({proposed_val}) by {actual_val - proposed_val:+d} "
            f"({direction} rounding). Preserve exact integer floor/ceil remainder instead of continuous/wrong-direction rounding!",
        )

    if proposed_val is not None and actual_val is not None:
        return (
            "STATE_UPDATE_MISMATCH",
            f"Proposed reduction predicted {proposed_val}, but real bytecode produced {actual_val} "
            f"(delta={actual_val - proposed_val:+d}) at caller=0x{caller_val:x}, args={args_vals}. "
            f"Inspect lifted bytecode guards/writes and refine the reduction formula.",
        )

    return (
        "LEMMA_VIOLATION",
        f"Real bytecode violated the proposed reduction lemma at caller=0x{caller_val:x}, args={args_vals}. "
        f"Strengthen premises or add the missing edge-case branch to your reduction.",
    )


def verify_reduction(
    trace: StitchedTrace,
    *,
    reduction_name: str = "custom_reduction",
    premises_int: Callable[[StitchedTrace, BVToIntCompiler], list[z3.BoolRef]] | None = None,
    proposed_post_int: Callable[[StitchedTrace, BVToIntCompiler], z3.ArithRef] | None = None,
    actual_bv_expr: Callable[[StitchedTrace], z3.BitVecRef] | None = None,
    proposed_lemma_int: Callable[[StitchedTrace, BVToIntCompiler], z3.BoolRef] | None = None,
    premises_bv: Callable[[StitchedTrace], list[z3.BoolRef]] | None = None,
    proposed_post_bv: Callable[[StitchedTrace], z3.BitVecRef] | None = None,
    proposed_lemma_bv: Callable[[StitchedTrace], z3.BoolRef] | None = None,
    backend: str = "dual",
    evm: ConcreteEVM | None = None,
    artifacts: dict[int, ContractArtifact] | None = None,
    watch_slot: tuple[int, int] | None = None,
    round_index: int = 1,
    timeout_ms: int = 5000,
    raise_on_vacuous: bool = True,
) -> CEGARResult:
    """Check whether an AI-proposed algebraic reduction is 100% BYTECODE-FAITHFUL.

    Supports three verification modes:
      - `backend="int"`: Exact unbounded-Int (`QF_NIA`) check via `BVToIntCompiler`.
      - `backend="bv256"`: Exact 256-bit BitVector check (catches bit-truncations & wraparounds).
      - `backend="dual"`: Runs `int` check (if Int callbacks given) AND `bv256` check (if BV callbacks
        given, or auto-checks exact `BV256` equivalence if `proposed_post_bv` / `proposed_lemma_bv` given).

    Always enforces the Mandatory 3-Check Vacuity Guard before certifying `BYTECODE_FAITHFUL`.
    On any divergence (`SAT`), optionally replays the exact counterexample on a snapshot-cloned
    `ConcreteEVM` and classifies the drift cause (`ALIASING_CORNER`, `NARROW_CAST_TRUNCATION`,
    `ROUNDING_DIRECTION_FLIP`, `STATE_UPDATE_MISMATCH`, `LEMMA_VIOLATION`).
    """
    t0 = time.perf_counter()
    has_div = any(bool(stp.div_ops) for stp in trace.steps)
    first_stp = trace.steps[0]
    arg_types: list[str] = []
    if artifacts and first_stp.address in artifacts:
        arg_types = artifacts[first_stp.address].arg_types(first_stp.selector)

    def _run_int_check() -> tuple[str, bool, bool, CEGARDivergence | None, dict[str, Any]]:
        comp = BVToIntCompiler(wrap_arith=False)
        prems = list(premises_int(trace, comp)) if premises_int is not None else []
        guard_pairs = [(g, comp.to_bool(g.expr)) for g in trace.all_guards]
        g_conds = [ge for _, ge in guard_pairs]

        prop_i: z3.ArithRef | None = None
        act_i: z3.ArithRef | None = None
        if proposed_lemma_int is not None:
            claim = proposed_lemma_int(trace, comp)
        elif proposed_post_int is not None and actual_bv_expr is not None:
            prop_i = proposed_post_int(trace, comp)
            act_i = comp.to_int(actual_bv_expr(trace))
            claim = prop_i == act_i
        else:
            raise ValueError("Int CEGAR check requires `proposed_lemma_int` or (`proposed_post_int` + `actual_bv_expr`).")
        ax = comp.extra_axioms()

        # Mandatory 3-Check Vacuity Guard
        s1 = z3.Solver()
        s1.set("timeout", timeout_ms)
        s1.add(*prems, *ax)
        c1 = s1.check() == z3.sat

        s2 = z3.Solver()
        s2.set("timeout", timeout_ms)
        s2.add(*prems, *ax, *g_conds)
        c2 = s2.check() == z3.sat

        if not c1 or not c2:
            vdiag = diagnose_vacuous_guards(
                trace,
                premises_int=prems,
                guard_pairs=guard_pairs,
                axioms=ax,
                premises_bv=list(premises_bv(trace)) if premises_bv is not None else None,
                timeout_ms=min(timeout_ms, 2000),
            )
            return ("VACUOUS_UNSAT", c1, c2, None, vdiag)

        s3 = z3.Solver()
        s3.set("timeout", timeout_ms)
        s3.add(*prems, *ax, *g_conds, z3.Not(claim))
        r3 = s3.check()
        if r3 == z3.unsat:
            return ("BYTECODE_FAITHFUL", True, True, None, {})
        if r3 != z3.sat:
            return ("UNKNOWN", True, True, None, {})

        m = s3.model()
        txs = extract_concrete_txs_from_model(trace, m, comp)
        pv = m.eval(prop_i, model_completion=True).as_long() if prop_i is not None else None
        av = m.eval(act_i, model_completion=True).as_long() if act_i is not None else None
        args_v = [m.eval(comp.to_int(a), model_completion=True).as_long() for a in first_stp.args]
        caller_v = txs[0].caller if txs else 0
        ts_v = txs[0].timestamp if txs else None

        conc_ok = False
        conc_res: list[TxResult] = []
        if evm is not None:
            snap = evm.snapshot()
            try:
                w_list = [watch_slot] if watch_slot is not None else None
                conc_res, exact, _ = replay_and_differential_check(
                    evm, txs, trace=trace, model=m, compiler=comp, watch_slots=w_list, strict_match=False
                )
                conc_ok = exact
                if watch_slot is not None and conc_res and all(r.ok for r in conc_res):
                    av = evm.sget(watch_slot[0], watch_slot[1])
            finally:
                evm.restore(snap)

        dcls, hint = _classify_divergence(
            backend="int",
            caller_val=caller_v,
            target_val=first_stp.address,
            args_vals=args_v,
            arg_types=arg_types,
            proposed_val=pv,
            actual_val=av,
            has_div_ops=has_div,
        )
        return (
            "DIVERGENCE_FOUND",
            True,
            True,
            CEGARDivergence(
                backend="int",
                divergence_class=dcls,
                proposed_value=pv,
                actual_bytecode_value=av,
                concrete_verified=conc_ok,
                caller=caller_v,
                args=args_v,
                timestamp=ts_v,
                concrete_txs=txs,
                concrete_results=conc_res,
                diagnostics=f"Int CEGAR found divergence ({dcls}): proposed={pv} vs actual_bytecode={av}",
                refinement_hint=hint,
            ),
            {},
        )

    def _run_bv_check() -> tuple[str, bool, bool, CEGARDivergence | None]:
        prems = list(premises_bv(trace)) if premises_bv is not None else []
        prop_b: z3.BitVecRef | None = None
        act_b: z3.BitVecRef | None = None
        if proposed_lemma_bv is not None:
            claim = proposed_lemma_bv(trace)
        elif proposed_post_bv is not None and actual_bv_expr is not None:
            prop_b = proposed_post_bv(trace)
            act_b = actual_bv_expr(trace)
            claim = prop_b == act_b
        else:
            raise ValueError("BV256 CEGAR check requires `proposed_lemma_bv` or (`proposed_post_bv` + `actual_bv_expr`).")

        # Mandatory 3-Check Vacuity Guard in exact BV256
        s1 = z3.Solver()
        s1.set("timeout", timeout_ms)
        s1.add(*prems)
        c1 = s1.check() == z3.sat

        s2 = z3.Solver()
        s2.set("timeout", timeout_ms)
        s2.add(*prems, trace.full_cond)
        c2 = s2.check() == z3.sat

        if not c1 or not c2:
            if raise_on_vacuous:
                raise VacuousUnsatError(f"VACUOUS_UNSAT_ERROR in CEGAR `{reduction_name}` (bv256): premises_sat={c1}, transition_sat={c2}")
            return ("VACUOUS_UNSAT", c1, c2, None)

        s3 = z3.Solver()
        s3.set("timeout", timeout_ms)
        s3.add(*prems, trace.full_cond, z3.Not(claim))
        r3 = s3.check()
        if r3 == z3.unsat:
            return ("BYTECODE_FAITHFUL", True, True, None)
        if r3 != z3.sat:
            return ("UNKNOWN", True, True, None)

        m = s3.model()
        txs = extract_concrete_txs_from_model(trace, m, None)
        pv = m.eval(prop_b, model_completion=True).as_long() if prop_b is not None else None
        av = m.eval(act_b, model_completion=True).as_long() if act_b is not None else None
        args_v = [m.eval(a, model_completion=True).as_long() for a in first_stp.args]
        caller_v = txs[0].caller if txs else 0
        ts_v = txs[0].timestamp if txs else None

        conc_ok = False
        conc_res: list[TxResult] = []
        if evm is not None:
            snap = evm.snapshot()
            try:
                w_list = [watch_slot] if watch_slot is not None else None
                conc_res, exact, _ = replay_and_differential_check(
                    evm, txs, trace=trace, model=m, compiler=None, watch_slots=w_list, strict_match=False
                )
                conc_ok = exact
                if watch_slot is not None and conc_res and all(r.ok for r in conc_res):
                    av = evm.sget(watch_slot[0], watch_slot[1])
            finally:
                evm.restore(snap)

        dcls, hint = _classify_divergence(
            backend="bv256",
            caller_val=caller_v,
            target_val=first_stp.address,
            args_vals=args_v,
            arg_types=arg_types,
            proposed_val=pv,
            actual_val=av,
            has_div_ops=has_div,
        )
        return (
            "DIVERGENCE_FOUND",
            True,
            True,
            CEGARDivergence(
                backend="bv256",
                divergence_class=dcls,
                proposed_value=pv,
                actual_bytecode_value=av,
                concrete_verified=conc_ok,
                caller=caller_v,
                args=args_v,
                timestamp=ts_v,
                concrete_txs=txs,
                concrete_results=conc_res,
                diagnostics=f"BV256 CEGAR found divergence ({dcls}): proposed={pv} vs actual_bytecode={av}",
                refinement_hint=hint,
            ),
        )

    want_int = backend in ("int", "dual") and (proposed_lemma_int is not None or proposed_post_int is not None)
    want_bv = backend in ("bv256", "dual") and (proposed_lemma_bv is not None or proposed_post_bv is not None)
    if not want_int and not want_bv:
        raise ValueError("Must supply at least one Int or BV256 reduction specification.")

    checked_parts: list[str] = []
    if want_int:
        st, c1, c2, div, vdiag = _run_int_check()
        checked_parts.append("int")
        if st == "VACUOUS_UNSAT" and want_bv and vdiag.get("bv256_feasible", False):
            # V9.1 Automatic BV256 Rescue: Int translation went vacuous (e.g. packed bitfield / wrap)
            # while exact BV256 trace IS feasible -> seamlessly rescue in exact BV256!
            checked_parts[-1] = "int(vacuous)->bv256_rescued"
            st_b, bc1, bc2, bdiv = _run_bv_check()
            return CEGARResult(
                round_index=round_index,
                reduction_name=reduction_name,
                status=st_b,
                backend_checked="+".join(checked_parts),
                vacuity_verified=(bc1 and bc2),
                premises_sat=bc1,
                transition_sat=bc2,
                elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                divergence=bdiv,
                summary=(
                    bdiv.diagnostics
                    if bdiv
                    else (
                        "CERTIFIED BYTECODE_FAITHFUL via exact BV256 rescue (Int vacuity bypassed, 3-check vacuity verified)."
                        if st_b == "BYTECODE_FAITHFUL"
                        else f"CEGAR status={st_b}"
                    )
                ),
                vacuity_diagnostics=vdiag,
            )
        if st != "BYTECODE_FAITHFUL":
            if st == "VACUOUS_UNSAT" and raise_on_vacuous:
                raise VacuousUnsatError(
                    f"VACUOUS_UNSAT_ERROR in CEGAR `{reduction_name}` (int): premises_sat={c1}, transition_sat={c2} | {vdiag.get('advice', '')}"
                )
            return CEGARResult(
                round_index=round_index,
                reduction_name=reduction_name,
                status=st,
                backend_checked="+".join(checked_parts),
                vacuity_verified=(c1 and c2),
                premises_sat=c1,
                transition_sat=c2,
                elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                divergence=div,
                summary=div.diagnostics if div else f"CEGAR status={st}" + (f" ({vdiag.get('advice', '')})" if vdiag else ""),
                vacuity_diagnostics=vdiag,
            )

    if want_bv:
        st, c1, c2, div = _run_bv_check()
        checked_parts.append("bv256")
        if st != "BYTECODE_FAITHFUL":
            return CEGARResult(
                round_index=round_index,
                reduction_name=reduction_name,
                status=st,
                backend_checked="+".join(checked_parts),
                vacuity_verified=(c1 and c2),
                premises_sat=c1,
                transition_sat=c2,
                elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                divergence=div,
                summary=div.diagnostics if div else f"CEGAR status={st}",
            )

    return CEGARResult(
        round_index=round_index,
        reduction_name=reduction_name,
        status="BYTECODE_FAITHFUL",
        backend_checked="+".join(checked_parts),
        vacuity_verified=True,
        premises_sat=True,
        transition_sat=True,
        elapsed_ms=(time.perf_counter() - t0) * 1000.0,
        divergence=None,
        summary=f"CERTIFIED BYTECODE_FAITHFUL across {'+'.join(checked_parts)} (3-check vacuity verified, zero drift).",
    )


# ============================================================================
# 3. Interactive Neuro-Symbolic Session (AI Mathematician x algevm Workbench)
# ============================================================================

class NeuroSymbolicSession:
    """Stateful interactive workbench driven by an AI Mathematician / Swarm.

    Combines:
      - Zero-transcription 1-page algebraic views (`inspect_function`)
      - Iterative CEGAR reduction verification (`check_reduction`)
      - Needle synthesis + automatic Proof-Judo pivot on UNSAT (`probe_hypothesis`)
      - Automated 1-wei escalation (`escalate_micro_crack`)
      - Bit-exact ConcreteEVM replay + 5 Payability Gates (`verify_and_gate`)
    """

    def __init__(
        self,
        contracts: dict[int, ContractArtifact],
        *,
        evm: ConcreteEVM | None = None,
        proxies: dict[int, int] | None = None,
        default_zero_concrete: bool = True,
        sym_kwargs: dict[str, Any] | None = None,
        staticcall_cache: dict[tuple[int, str], bytes] | None = None,
        auto_hydrate_staticcalls: bool = True,
        token_ledger: SymbolicTokenLedger | None = None,
        spec_registry: SpecSummaryRegistry | None = None,
        manifold_dir: str | Path | None = None,
        role: str = "seam_mathematician",
        agent_id: str = "worker-default",
        allow_empty_contracts: bool = False,
    ) -> None:
        if not contracts and not allow_empty_contracts:
            raise ValueError(
                "Continuum V12.2 anti-toy-Z3 guard: `NeuroSymbolicSession` requires non-empty real "
                "compiled/deployed `contracts` (passing `contracts={}` for hand-transcribed source Z3 is disallowed). "
                "Load real contracts via `load_contracts_from_snapshot(...)` or `compile_solidity(...)`."
            )
        import hashlib
        self.contracts = {a & MASK160: art for a, art in contracts.items()}
        self._contract_sha256s: list[str] = sorted(
            {
                hashlib.sha256(art.runtime_bytecode).hexdigest()
                for art in self.contracts.values()
                if getattr(art, "runtime_bytecode", None)
            }
        )
        self._evm_backend: str = (
            str(getattr(evm, "runtime_backend", "concrete_evm")) if evm is not None else "none"
        )
        self.evm = evm
        self.token_ledger = token_ledger
        self.spec_registry = spec_registry if spec_registry is not None else SpecSummaryRegistry()
        init_storage = {a: dict(evm.storage.get(a, {})) for a in self.contracts} if evm is not None else None
        self.stitcher = MultiContractStitcher(
            self.contracts,
            proxies=proxies,
            initial_concrete_storage=init_storage,
            default_zero_concrete=default_zero_concrete,
            sym_kwargs=sym_kwargs,
            staticcall_cache=staticcall_cache,
            concrete_evm=evm,
            token_ledger=token_ledger,
            spec_registry=self.spec_registry,
        )
        if evm is not None and auto_hydrate_staticcalls:
            self.stitcher.auto_hydrate_staticcalls(evm)
        self.ledger: ReceiptLedger | None = (
            ReceiptLedger(manifold_dir, role=role, agent_id=agent_id) if manifold_dir is not None else None
        )
        self.socratic = SocraticDialecticLedger(self.ledger)
        self.cegar_history: list[CEGARResult] = []
        self.judo_history: list[ProofJudoReport] = []
        self.induction_history: list[Any] = []
        self.nstep_history: list[Any] = []
        self.desync_history: list[Any] = []
        self.desync_chain_history: list[Any] = []
        self.spec_cert_history: list[SpecSummaryCertification] = []
        self.receipts_emitted: list[str] = []

    def _emit_receipt(self, kind: str, payload: dict[str, Any], *, role: str | None = None, agent_id: str | None = None) -> str | None:
        if self.ledger is None:
            return None
        stamped = dict(payload)
        # V12.2 Cryptographic Bytecode & EVM Grounding Provenance:
        # Permanently binds every session receipt to real loaded contract bytecode hashes & EVM backend.
        stamped.setdefault("grounded_contract_count", len(self._contract_sha256s))
        if self._contract_sha256s:
            stamped.setdefault("grounded_bytecode_sha256s", list(self._contract_sha256s[:8]))
        stamped.setdefault("evm_backend", self._evm_backend)
        rec = self.ledger.emit(kind, stamped, role=role, agent_id=agent_id)
        self.receipts_emitted.append(rec["receipt_id"])
        return rec["receipt_id"]

    def lift_function(self, target: int | str, sig: str) -> FunctionSummary:
        addr = self.stitcher.by_name[target] if isinstance(target, str) else (target & MASK160)
        art = self.stitcher.resolve_code_artifact(addr)
        if art is None:
            raise KeyError(f"Unknown target {target!r}")
        sym = SymbolicEVM(**self.stitcher.sym_kwargs)
        fs = sym.lift_function(
            art,
            sig,
            fixed_address=addr,
            staticcall_cache=self.stitcher.staticcall_cache,
            concrete_evm=self.evm,
            spec_registry=self.spec_registry,
        )
        fs.caller_class = self.stitcher.classify_caller_access(
            art, fs, snapshot_storage=self.stitcher.initial_concrete_storage.get(addr)
        )
        import hashlib
        self._emit_receipt(
            "lift",
            {
                "contract": art.name,
                "address": hex(addr),
                "signature": fs.signature,
                "selector": "0x" + fs.selector,
                "caller_class": fs.caller_class,
                "bytecode_sha256": hashlib.sha256(art.runtime_bytecode).hexdigest(),
                "success_paths": len(fs.success_paths),
                "truncated_paths": fs.truncated_paths,
                "div_ops": sum(len(p.div_ops) for p in fs.success_paths),
                "write_base_slots": [hex(x) if x >= (1 << 32) else x for x in sorted(fs.write_base_slots)],
                "write_mapping_roots": sorted(fs.write_mapping_roots),
                "packed_bitfields_count": len(fs.packed_bitfields),
                "missing_staticcalls_count": len(fs.missing_staticcalls),
                "elapsed_ms": round(fs.elapsed_ms, 1),
            },
        )
        return fs

    def inspect_function(self, target: int | str, sig: str) -> str:
        addr = self.stitcher.by_name[target] if isinstance(target, str) else (target & MASK160)
        art = self.stitcher.resolve_code_artifact(addr)
        if art is None:
            raise KeyError(f"Unknown target {target!r}")
        fs = self.lift_function(target, sig)
        return inspect_transition_algebra(art, fs)

    def compose(self, tx_specs: list[dict[str, Any]], **kwargs: Any) -> list[StitchedTrace]:
        return self.stitcher.compose_sequence(tx_specs, **kwargs)

    def check_reduction(self, trace: StitchedTrace, **kwargs: Any) -> CEGARResult:
        res = verify_reduction(
            trace,
            evm=kwargs.pop("evm", self.evm),
            artifacts=kwargs.pop("artifacts", self.contracts),
            round_index=len(self.cegar_history) + 1,
            **kwargs,
        )
        self.cegar_history.append(res)
        self._emit_receipt(
            "cegar",
            {
                "round_index": res.round_index,
                "reduction_name": res.reduction_name,
                "status": res.status,
                "backend_checked": res.backend_checked,
                "vacuity_verified": res.vacuity_verified,
                "premises_sat": res.premises_sat,
                "transition_sat": res.transition_sat,
                "divergence_class": res.divergence.divergence_class if res.divergence else None,
                "concrete_verified": res.divergence.concrete_verified if res.divergence else None,
                "vacuity_diagnostics": res.vacuity_diagnostics or None,
                "elapsed_ms": round(res.elapsed_ms, 1),
                "summary": res.summary,
            },
        )
        return res

    def check_inductive_invariant(self, **kwargs: Any) -> Any:
        from algevm.induction import BytecodeInductionEngine
        eng = BytecodeInductionEngine(self.contracts, evm=self.evm)
        rep = eng.check_inductive_invariant(**kwargs)
        self.induction_history.append(rep)
        self._emit_receipt("induction", rep.to_dict())
        return rep

    def mine_desyncs(
        self,
        *,
        selectors_by_addr: dict[int, list[str]] | None = None,
        skip_abi_views: bool = True,
        verify_z3: bool = True,
        ignore_slots: set[int] | None = None,
    ) -> list[Any]:
        from algevm.induction import CrossFunctionDesyncMiner
        sr = self.stitcher.build_coupling_report(
            selectors_by_addr=selectors_by_addr,
            skip_abi_views=skip_abi_views,
        )
        alerts = CrossFunctionDesyncMiner.mine_asymmetric_slot_updates(
            sr,
            contracts=self.contracts,
            ignore_slots=ignore_slots,
            verify_z3=verify_z3,
        )
        self.desync_history.extend(alerts)
        self._emit_receipt(
            "desync",
            {
                "contracts": sr.contracts,
                "functions_scanned": len(sr.functions),
                "alert_count": len(alerts),
                "alerts": [a.to_dict() for a in alerts[:25]],
            },
        )
        return alerts

    def verify_and_accelerate_n_step(self, **kwargs: Any) -> Any:
        from algevm.induction import NSemiGroupAccelerator
        cert = NSemiGroupAccelerator.verify_and_accelerate_rounding_cycle(
            evm=kwargs.pop("evm", self.evm),
            artifacts=kwargs.pop("artifacts", self.contracts),
            **kwargs,
        )
        self.nstep_history.append(cert)
        self._emit_receipt("nstep", cert.to_dict())
        return cert

    def prove_or_break_k_step(self, **kwargs: Any) -> Any:
        from algevm.induction import MultiStepCompositionEngine
        if self.evm is None:
            raise ValueError("prove_or_break_k_step requires a ConcreteEVM instance.")
        eng = MultiStepCompositionEngine(self.stitcher, self.evm)
        res = eng.prove_or_break_k_step(**kwargs)
        self._emit_receipt(
            "composition",
            {
                "probe_name": res.probe_name,
                "status": res.status,
                "tx_count": len(res.txs),
                "payability_passed": bool(res.payability.passed) if res.payability else False,
                "classification": res.payability.classification if res.payability else None,
                "kill_reason": res.payability.kill_reason if res.payability else None,
                # Deltas were read from the concrete replay by this engine, so a payable composition can
                # ground its own loss (and be the replay an `economic_grounding` points at).
                "attacker_net_delta": res.payability.attacker_net_delta if res.payability else 0,
                "victim_net_delta": res.payability.victim_net_delta if res.payability else 0,
                "symbolic_concrete_exact": bool(res.payability.symbolic_concrete_exact) if res.payability else False,
                "pnl_measured_from_replay": res.payability is not None,
                "elapsed_ms": round(res.elapsed_ms, 1),
                "summary": res.summary,
            },
        )
        if res.proof_judo is not None:
            self.judo_history.append(res.proof_judo)
            self._emit_receipt(
                "judo",
                {
                    "probe_name": res.probe_name,
                    "status": res.proof_judo.status,
                    "vacuity_verified": res.proof_judo.vacuity_verified,
                    "premises_sat": res.proof_judo.premises_sat,
                    "transition_sat": res.proof_judo.transition_sat,
                    "blocking_guards": res.proof_judo.blocking_guards,
                    "counterfactual_pivots": [
                        {k: v for k, v in pv.items() if k != "counterfactual_model"}
                        for pv in res.proof_judo.counterfactual_pivots
                    ],
                },
            )
        return res

    def probe_hypothesis(
        self,
        trace: StitchedTrace,
        *,
        objective: Callable[[StitchedTrace, BVToIntCompiler], z3.BoolRef],
        premises: Callable[[StitchedTrace, BVToIntCompiler], list[z3.BoolRef]] | None = None,
        watch_slots: list[tuple[int, int]] | None = None,
        timeout_ms: int = 5000,
    ) -> dict[str, Any]:
        """Test an attack objective on `trace`.
        - If SAT: extracts concrete txs and bit-exact replays them on a snapshot-cloned `ConcreteEVM`.
        - If UNSAT: automatically runs `UnsatCoreProofJudo` (3-check vacuity + exact blocking EVM PC/line
          + counterfactual guard drop) so the AI mathematician immediately knows which guard to route around!"""
        comp = BVToIntCompiler(wrap_arith=False)
        prems = list(premises(trace, comp)) if premises is not None else []
        obj = objective(trace, comp)
        g_conds = [comp.to_bool(g.expr) for g in trace.all_guards]
        ax = comp.extra_axioms()

        s = z3.Solver()
        s.set("timeout", timeout_ms)
        s.add(*prems, *ax, *g_conds, obj)
        r = s.check()
        if r == z3.sat:
            m = s.model()
            txs = extract_concrete_txs_from_model(trace, m, comp)
            exact = False
            tx_res: list[TxResult] = []
            if self.evm is not None:
                snap = self.evm.snapshot()
                try:
                    tx_res, exact, _ = replay_and_differential_check(
                        self.evm, txs, trace=trace, model=m, compiler=comp, watch_slots=watch_slots, strict_match=False
                    )
                finally:
                    self.evm.restore(snap)
            self._emit_receipt(
                "composition",
                {
                    "probe_name": "probe_hypothesis",
                    "status": "SAT",
                    "tx_count": len(txs),
                    "symbolic_concrete_exact": exact,
                    "payability_passed": False,
                },
            )
            return {
                "status": "SAT",
                "trace": trace,
                "model": m,
                "compiler": comp,
                "txs": txs,
                "tx_results": tx_res,
                "symbolic_concrete_exact": exact,
            }

        # Automatically pivot to UnsatCoreProofJudo on UNSAT!
        judo = UnsatCoreProofJudo.diagnose(
            trace,
            objective=objective,
            premises=premises,
            timeout_ms=timeout_ms,
            raise_on_vacuous=False,
        )
        self.judo_history.append(judo)
        self._emit_receipt(
            "judo",
            {
                "probe_name": "probe_hypothesis",
                "status": judo.status,
                "vacuity_verified": judo.vacuity_verified,
                "premises_sat": judo.premises_sat,
                "transition_sat": judo.transition_sat,
                "blocking_guards": judo.blocking_guards,
                "counterfactual_pivots": [
                    {k: v for k, v in pv.items() if k != "counterfactual_model"}
                    for pv in judo.counterfactual_pivots
                ],
            },
        )
        return {
            "status": judo.status,
            "judo": judo,
            "blocking_guards": judo.blocking_guards,
            "counterfactual_pivots": judo.counterfactual_pivots,
        }

    def escalate_micro_crack(self, **kwargs: Any) -> AmplificationResult:
        return RoundingAmplificationReducer.analyze_n_step_amplification(**kwargs)

    def synthesize_desync_chains(
        self,
        *,
        alerts: list[Any] | None = None,
        selectors_by_addr: dict[int, list[str]] | None = None,
        skip_abi_views: bool = True,
        min_k: int = 2,
        max_k: int = 4,
        max_alerts: int = 6,
        **kwargs: Any,
    ) -> list[Any]:
        """V9.1: Automatically mine asymmetric slot pairs and synthesize `k=2..4` cross-function
        exploit/desync chains directly in Z3 + bit-exact `ConcreteEVM` replay, emitting sealed
        `desync_chain` (and `judo` on UNSAT) receipts."""
        from algevm.induction import CrossFunctionDesyncMiner, DesyncChainSynthesizer

        sr = self.stitcher.build_coupling_report(
            selectors_by_addr=selectors_by_addr,
            skip_abi_views=skip_abi_views,
        )
        use_alerts = alerts
        if use_alerts is None:
            use_alerts = CrossFunctionDesyncMiner.mine_asymmetric_slot_updates(
                sr, contracts=self.contracts, verify_z3=True
            )
            self.desync_history.extend(use_alerts)
            self._emit_receipt(
                "desync",
                {
                    "contracts": sr.contracts,
                    "functions_scanned": len(sr.functions),
                    "alert_count": len(use_alerts),
                    "alerts": [a.to_dict() for a in use_alerts[:25]],
                },
            )
        results = DesyncChainSynthesizer.synthesize_all(
            self.stitcher,
            sr,
            use_alerts,
            evm=self.evm,
            min_k=min_k,
            max_k=max_k,
            max_alerts=max_alerts,
            **kwargs,
        )
        self.desync_chain_history.extend(results)
        for res in results:
            self._emit_receipt("desync_chain", res.to_dict())
            if res.proof_judo is not None:
                self.judo_history.append(res.proof_judo)
                self._emit_receipt(
                    "judo",
                    {
                        "probe_name": f"desync_chain_{res.alert_id}",
                        "status": res.proof_judo.status,
                        "vacuity_verified": res.proof_judo.vacuity_verified,
                        "premises_sat": res.proof_judo.premises_sat,
                        "transition_sat": res.proof_judo.transition_sat,
                        "blocking_guards": res.proof_judo.blocking_guards,
                        "counterfactual_pivots": [
                            {k: v for k, v in pv.items() if k != "counterfactual_model"}
                            for pv in res.proof_judo.counterfactual_pivots
                        ],
                    },
                )
        return results

    def self_verify_finding(self, **kwargs: Any) -> PayabilityVerdict:
        """V9.1 Self-Verifying Hunter primitive: runs the 5 Payability Gates locally on the hunter's
        own `ConcreteEVM` replay and seals a `self_verify` receipt (eliminating passive closer spam!).
        Surviving payable findings (`passed=True`) are then routed to `red_team_breaker` for
        independent confirmation + escalation."""
        # The gate sees only the numbers it is handed; the caller vouches here that the deltas were read
        # from the concrete replay, not computed. Unvouched deltas do not count as a measured loss.
        pnl_measured = bool(kwargs.pop("pnl_measured_from_replay", False))
        verdict = evaluate_payability_gates(**kwargs)
        self._emit_receipt(
            "self_verify",
            {
                "status": "SELF_VERIFIED_PAYABLE" if verdict.passed else verdict.classification,
                "payability_passed": verdict.passed,
                "passed": verdict.passed,
                "classification": verdict.classification,
                "kill_reason": verdict.kill_reason,
                "attacker_net_delta": verdict.attacker_net_delta,
                "victim_net_delta": verdict.victim_net_delta,
                "symbolic_concrete_exact": verdict.symbolic_concrete_exact,
                "concrete_verified": verdict.symbolic_concrete_exact,
                "pnl_measured_from_replay": pnl_measured,
            },
        )
        return verdict

    def verify_and_gate(self, **kwargs: Any) -> PayabilityVerdict:
        verdict = evaluate_payability_gates(**kwargs)
        self._emit_receipt(
            "prosecutor_gate",
            {
                "passed": verdict.passed,
                "classification": verdict.classification,
                "kill_reason": verdict.kill_reason,
                "attacker_net_delta": verdict.attacker_net_delta,
                "victim_net_delta": verdict.victim_net_delta,
                "symbolic_concrete_exact": verdict.symbolic_concrete_exact,
            },
        )
        return verdict

    # ---- V10 Cyborg Convenience Wrappers (Socratic, Spec Summaries, Concolic, IC3, Batch) ----

    def register_conservation_spec(self, spec: ConservationSpec) -> str | None:
        rid = self.socratic.register_conservation_spec(spec)
        if rid:
            self.receipts_emitted.append(rid)
        return rid

    def propose_conjecture(self, **kwargs: Any) -> SocraticConjecture:
        return self.socratic.propose_conjecture(**kwargs)

    def record_conjecture_verdict(self, conjecture_id: str, **kwargs: Any) -> str | None:
        rid = self.socratic.record_conjecture_verdict(conjecture_id, **kwargs)
        if rid:
            self.receipts_emitted.append(rid)
        return rid

    def challenge_safe_assumption(self, **kwargs: Any) -> AssumptionChallenge:
        return self.socratic.challenge_safe_assumption(**kwargs)

    def certify_and_register_spec_summary(
        self,
        summary: SymbolicSpecSummary,
        target: int | str,
        sig_or_selector: str,
        **kwargs: Any,
    ) -> SpecSummaryCertification:
        """Certify a 2-line algebraic summary against real bytecode and register it on `self.spec_registry`."""
        addr = self.stitcher.by_name[target] if isinstance(target, str) else (target & MASK160)
        art = self.stitcher.resolve_code_artifact(addr)
        if art is None:
            raise KeyError(f"Unknown target {target!r}")
        if summary.target_addr is None:
            summary.target_addr = addr
        cert = certify_spec_summary(
            summary,
            art,
            sig_or_selector,
            evm=kwargs.pop("evm", self.evm),
            target_addr=addr,
            ledger=self.ledger,
            **kwargs,
        )
        self.spec_cert_history.append(cert)
        if cert.receipt_id:
            self.receipts_emitted.append(cert.receipt_id)
        if summary.certified:
            self.spec_registry.register(summary)
        return cert

    def lift_concolic(
        self,
        target: int | str,
        sig: str,
        concrete_result_or_trace: Any,
        *,
        flip_guard_indices: set[int] | None = None,
        flip_pcs: set[int] | None = None,
    ) -> FunctionSummary:
        """V10 Concolic Hot-Path Lifting straight along a recorded ConcreteEVM branch trace."""
        addr = self.stitcher.by_name[target] if isinstance(target, str) else (target & MASK160)
        art = self.stitcher.resolve_code_artifact(addr)
        if art is None:
            raise KeyError(f"Unknown target {target!r}")
        if hasattr(concrete_result_or_trace, "dynamic_targets") and concrete_result_or_trace.dynamic_targets:
            self.stitcher.dynamic_targets.update(concrete_result_or_trace.dynamic_targets)
        sym = SymbolicEVM(**self.stitcher.sym_kwargs)
        return sym.lift_concolic_from_trace(
            art,
            sig,
            concrete_result_or_trace,
            flip_guard_indices=flip_guard_indices,
            flip_pcs=flip_pcs,
            fixed_address=addr,
            staticcall_cache=self.stitcher.staticcall_cache,
            concrete_evm=self.evm,
            spec_registry=self.spec_registry,
        )

    def reach_or_strengthen_cti(self, **kwargs: Any) -> Any:
        from algevm.induction import BytecodeInductionEngine
        eng = BytecodeInductionEngine(self.contracts, evm=self.evm)
        rep = eng.reach_or_strengthen_cti(stitcher=self.stitcher, **kwargs)
        self._emit_receipt("composition", {
            "probe_name": f"ic3_cti_{rep.cti_function}",
            "status": rep.status,
            "tx_count": len(rep.txs),
            "concrete_verified": rep.concrete_verified,
            "payability_passed": False,
            "elapsed_ms": round(rep.elapsed_ms, 1),
            "summary": rep.diagnostics,
        })
        return rep

    def probe_batch_duplicates(self, target: int | str, sig: str, **kwargs: Any) -> dict[str, Any]:
        return AliasingAndStaleViewProber.probe_batch_duplicate_elements(
            self.stitcher,
            target,
            sig,
            evm=kwargs.pop("evm", self.evm),
            **kwargs,
        )

    # ---- V11 / algevm v1.0 Breakthrough Engines (Yul SSA, 4-Solver Portfolio, EMT, Stoichiometry, GSpacer CHC, Tropical, Farkas, Diff Calculus, Forge PoC) ----

    def lift_yul_function(self, target: int | str, sig: str, **kwargs: Any) -> FunctionSummary:
        """V11 Track A1: Lift directly from `solc --ir-optimized` Yul SSA JSON AST (ZERO stack-juggling!)."""
        from algevm.yul_lifter import YulSymbolicLifter
        addr = self.stitcher.by_name[target] if isinstance(target, str) else (target & MASK160)
        art = self.stitcher.resolve_code_artifact(addr)
        if art is None:
            raise KeyError(f"Unknown target {target!r}")
        lifter = YulSymbolicLifter(**kwargs)
        fs = lifter.lift_function(
            art,
            sig,
            fixed_address=addr,
            chain_id=getattr(self.evm, "chain_id", 1),
            staticcall_cache=self.stitcher.staticcall_cache,
            concrete_evm=self.evm,
            spec_registry=self.spec_registry,
        )
        import hashlib
        self._emit_receipt(
            "lift",
            {
                "contract": art.name,
                "address": hex(addr),
                "signature": fs.signature,
                "selector": "0x" + fs.selector,
                "ir_track": "yul_ssa_ast",
                "bytecode_sha256": hashlib.sha256(art.runtime_bytecode).hexdigest(),
                "success_paths": len(fs.success_paths),
                "truncated_paths": fs.truncated_paths,
                "div_ops": sum(len(p.div_ops) for p in fs.success_paths),
                "elapsed_ms": round(fs.elapsed_ms, 1),
            },
        )
        return fs

    def solve_portfolio(self, constraints: list[z3.BoolRef], **kwargs: Any) -> Any:
        """V11 4-Solver Native SMT Portfolio (Bitwuzla + cvc5 + Z3 + Yices2 parallel race)."""
        from algevm.smt_portfolio import solve_portfolio
        return solve_portfolio(constraints, **kwargs)

    def discover_stoichiometry(
        self,
        *,
        selectors_by_addr: dict[int, list[str]] | None = None,
        skip_abi_views: bool = True,
        **kwargs: Any,
    ) -> Any:
        """V11 Breakthrough #1: Zero-template Stoichiometric Conservation Kernel + Leave-One-Out
        Broken-Symmetry Rank-Jump + Veronese-2 Rational-vs-Integer Rounding-Defect Discovery."""
        from algevm.stoichiometry import StoichiometricKernelEngine
        sr = self.stitcher.build_coupling_report(
            selectors_by_addr=selectors_by_addr,
            skip_abi_views=skip_abi_views,
        )
        rep = StoichiometricKernelEngine.discover_conservation_and_broken_symmetries(
            sr, contracts=self.contracts, **kwargs
        )
        self._emit_receipt("stoichiometry", rep.to_dict())
        return rep

    def extract_residual_egraph(self, lhs: z3.ArithRef, rhs: z3.ArithRef, **kwargs: Any) -> Any:
        """V11 Breakthrough #2: E-Graph Modulo Polynomial Rings (EMT) + Exact Euclidean Remainder Isolation."""
        from algevm.egraph_ring import EGraphRing
        rep = EGraphRing.extract_closed_form_residual(lhs, rhs, **kwargs)
        self._emit_receipt(
            "egraph",
            {
                "original_nodes": rep.original_nodes,
                "simplified_nodes": rep.simplified_nodes,
                "shrink_ratio": rep.shrink_ratio,
                "proven_sign": rep.proven_sign,
                "is_exact_zero": rep.is_exact_zero,
                "euclidean_links_used": rep.euclidean_links_used,
                "simplified_z3": str(rep.simplified_z3)[:300],
                "elapsed_ms": round(rep.elapsed_ms, 2),
            },
        )
        return rep

    def verify_unbounded_chc(self, target: int | str, **kwargs: Any) -> Any:
        """V11 Breakthrough #3a: Conservation-Seeded Z3 GSpacer Unbounded-k CHC Engine."""
        from algevm.chc_spacer import BytecodeGSpacerEngine
        addr = self.stitcher.by_name[target] if isinstance(target, str) else (target & MASK160)
        art = self.stitcher.resolve_code_artifact(addr)
        if art is None:
            raise KeyError(f"Unknown target {target!r}")
        eng = BytecodeGSpacerEngine(art, address=addr, evm=self.evm, sym_kwargs=self.stitcher.sym_kwargs)
        res = eng.verify_unbounded(**kwargs)
        self._emit_receipt("chc_spacer", res.to_dict())
        return res

    def solve_tropical_cycles(self, nodes: list[str], edges: list[Any], *, multiplicative: bool = False, **kwargs: Any) -> Any:
        """V11 Breakthrough #3b: Exact-Rational Karp Tropical Max-Plus Eigenvalue & Certified Lyapunov Barrier."""
        from algevm.chc_spacer import TropicalSpectralAccelerator
        if multiplicative:
            cert = TropicalSpectralAccelerator.solve_multiplicative_arbitrage(nodes, edges, **kwargs)
        else:
            cert = TropicalSpectralAccelerator.karp_max_cycle_mean(nodes, edges)
        self._emit_receipt("tropical_accel", cert.to_dict())
        return cert

    def solve_farkas_deadlock(self, **kwargs: Any) -> Any:
        """V11 Breakthrough #3c: Quantifier-Free Farkas Dual for Universal Multi-Argument Exit Deadlocks."""
        from algevm.chc_spacer import FarkasCliffEliminator
        cert = FarkasCliffEliminator.synthesize_universal_deadlock(**kwargs)
        self._emit_receipt("farkas_cliff", cert.to_dict())
        return cert

    def probe_superadditivity(self, **kwargs: Any) -> Any:
        """V11 Breakthrough #4a: 2-Safety Differential Calculus `D^2_f(x, y; S_0)` Splitting Prober."""
        from algevm.diff_calculus import BytecodeDifferentialCalculusEngine
        use_portfolio = kwargs.pop("use_portfolio", True)
        eng = BytecodeDifferentialCalculusEngine(self.stitcher, evm=self.evm, use_portfolio=use_portfolio)
        res = eng.probe_superadditivity(**kwargs)
        self._emit_receipt("diff_calculus", res.to_dict())
        return res

    def probe_lie_commutator(self, **kwargs: Any) -> Any:
        """V11 Breakthrough #4b: 2-Safety Lie Bracket `[T_A, T_B]` Value & Front-Run DoS Commutator."""
        from algevm.diff_calculus import BytecodeDifferentialCalculusEngine
        use_portfolio = kwargs.pop("use_portfolio", True)
        eng = BytecodeDifferentialCalculusEngine(self.stitcher, evm=self.evm, use_portfolio=use_portfolio)
        res = eng.probe_lie_commutator(**kwargs)
        self._emit_receipt("diff_calculus", res.to_dict())
        return res

    def probe_discrete_cliffs(self, **kwargs: Any) -> Any:
        """V11 Breakthrough #4c: 2-Safety Discrete 1-Wei Cliff & Monotonicity Inversion Prober."""
        from algevm.diff_calculus import BytecodeDifferentialCalculusEngine
        use_portfolio = kwargs.pop("use_portfolio", True)
        eng = BytecodeDifferentialCalculusEngine(self.stitcher, evm=self.evm, use_portfolio=use_portfolio)
        res = eng.probe_discrete_cliffs_and_monotonicity(**kwargs)
        self._emit_receipt("diff_calculus", res.to_dict())
        return res

    def export_and_verify_forge_poc(
        self,
        *,
        title: str,
        txs: list[ConcreteTx],
        opening_storage: dict[int, dict[int, int]] | None = None,
        slot_assertions: list[tuple[int, int, str, int]] | None = None,
        **kwargs: Any,
    ) -> Any:
        """V11 Automatic Offline Wall-2 Foundry `.t.sol` PoC Exporter & Verifier (`forge test --offline`)."""
        from algevm.poc_exporter import ForgePocExporter
        open_st = (
            opening_storage
            if opening_storage is not None
            else ({a: dict(self.evm.storage.get(a, {})) for a in self.contracts} if self.evm is not None else {})
        )
        res = ForgePocExporter.export_and_verify(
            title=title,
            contracts=self.contracts,
            opening_storage=open_st,
            txs=txs,
            slot_assertions=slot_assertions,
            **kwargs,
        )
        self._emit_receipt("forge_poc", res.to_dict())
        return res

    # ---- Continuum V12 / algevm v2.0 Attack-First Real-Dependency & Shock Primitives ----

    def hydrate_external_dependencies(self, bundle_or_path: Any) -> dict[str, Any]:
        """V12: Hydrate a Wall-1 captured `DependencyWorldBundle` into offline Wall-2 `self.evm`
        (eliminating sterile `MockERC20`/`MockAdapter` blinders!) and seal a `dep_hydration` receipt."""
        from algevm.dep_hydrator import DependencyWorldBundle
        if self.evm is None:
            raise ValueError("`hydrate_external_dependencies` requires an attached `evm` (AnvilRevmBackend / ConcreteEVM).")
        bundle = (
            bundle_or_path
            if isinstance(bundle_or_path, DependencyWorldBundle)
            else DependencyWorldBundle.load(bundle_or_path)
        )
        summary = bundle.hydrate_into_revm(self.evm)
        self._emit_receipt(
            "dep_hydration",
            {
                "chain_id": bundle.chain_id,
                "block_number": bundle.block_number,
                "root_targets": bundle.root_targets,
                **summary,
            },
        )
        return summary

    def capture_and_hydrate_access_list(
        self,
        rpc_url: str | list[str],
        probe_calls: list[dict[str, Any]],
        *,
        chain_id: int = 1,
        block_number: int | None = None,
        save_path: str | Path | None = None,
    ) -> dict[str, Any]:
        """V12.1: Run Wall-1 read-only `eth_createAccessList` on `probe_calls` to capture EVERY
        touched contract & nested keccak storage slot, optionally save the bundle, hydrate it
        into offline Wall-2 `self.evm`, and seal a `dep_hydration` receipt!"""
        from algevm.dep_hydrator import ExternalDependencyHydrator
        if self.evm is None:
            raise ValueError("`capture_and_hydrate_access_list` requires an attached `evm`.")
        hyd = ExternalDependencyHydrator(rpc_url, chain_id=chain_id)
        bundle = hyd.capture_via_access_list(probe_calls, block_number=block_number)
        if save_path is not None:
            bundle.save(save_path)
        summary = self.hydrate_external_dependencies(bundle)
        summary["probe_returns"] = dict(bundle.probe_returns)
        return summary

    def scan_high_impact_sinks(self, target: int | str, *, is_implementation: bool = False) -> Any:
        """V12: Run fast high-impact sink & canonical OZ boilerplate fingerprinting on `target`."""
        from algevm.shock_engine import scan_high_impact_sinks
        addr = self.stitcher.by_name[target] if isinstance(target, str) else (target & MASK160)
        art = self.stitcher.resolve_code_artifact(addr)
        if art is None:
            raise KeyError(f"Unknown target {target!r}")
        live_st = self.evm.storage.get(addr, {}) if self.evm is not None else self.stitcher.initial_concrete_storage.get(addr, {})
        rep = scan_high_impact_sinks(art, live_storage=live_st, is_implementation=is_implementation)
        self._emit_receipt("sink_scan", rep.to_dict())
        return rep

    def probe_readonly_reentrancy(self, **kwargs: Any) -> list[Any]:
        """V12: Deploy offline `ReadOnlyReentrancyObserver` on Rust `revm` to detect dirty mid-tx view distortions."""
        from algevm.shock_engine import AdversarialShockEngine
        revm = kwargs.pop("evm", self.evm)
        if revm is None:
            raise ValueError("`probe_readonly_reentrancy` requires an attached Rust `AnvilRevmBackend`.")
        findings = AdversarialShockEngine.probe_readonly_reentrancy(revm, **kwargs)
        for f in findings:
            self._emit_receipt("readonly_reentrancy", f.to_dict())
        return findings

    def probe_utilization_shock(self, **kwargs: Any) -> list[Any]:
        """V12: Inject real 100% ERC-4626/Morpho/Aave utilization (`maxWithdraw -> cap`) shock on Rust `revm`."""
        from algevm.shock_engine import AdversarialShockEngine
        revm = kwargs.pop("evm", self.evm)
        if revm is None:
            raise ValueError("`probe_utilization_shock` requires an attached Rust `AnvilRevmBackend`.")
        findings = AdversarialShockEngine.probe_utilization_shock(revm, **kwargs)
        for f in findings:
            self._emit_receipt("shock_probe", f.to_dict())
        return findings

    def probe_two_actor_sandwich(self, **kwargs: Any) -> Any:
        """V12: Execute concrete 2-actor `[Attacker_pre -> Victim -> Attacker_post]` extraction test on Rust `revm`."""
        from algevm.shock_engine import AdversarialShockEngine
        revm = kwargs.pop("evm", self.evm)
        if revm is None:
            raise ValueError("`probe_two_actor_sandwich` requires an attached Rust `AnvilRevmBackend`.")
        finding = AdversarialShockEngine.probe_two_actor_sandwich(revm, **kwargs)
        self._emit_receipt("shock_probe", finding.to_dict())
        return finding

    # NOTE: `record_fast_kill_clean` was intentionally REMOVED.
    # Declaring a seam "clean" / `FAST_KILL_CLEAN_SEAM` is forbidden (V14_CLEANLINESS_CLAIM_FORBIDDEN).
    # When a bounded conjecture hits UNSAT, record `HYPOTHESIS_UNSAT_IN_MODEL`, run
    # `challenge_safe_assumption(!A)`, and pivot to deeper coupling / external deps / cross-contract math.

    # ---- Continuum V13 / algevm v3.0 Capability-Rise Generator Primitives (C, A, B, D) ----

    def compile_causal_detector(
        self,
        *,
        archetype_id: str,
        name: str,
        premises: list[z3.BoolRef],
        transition_atoms: dict[str, z3.BoolRef],
        breach_predicate: z3.BoolRef,
        patch_guards: dict[str, z3.BoolRef],
        pattern_kind: str | None = None,
        structural_atoms: dict[str, Any] | None = None,
        priority: str = "HIGH_SIGNAL",
        source_protocol: str = "",
        library: Any = None,
        persist: bool = True,
        timeout_ms: int = 5000,
    ) -> tuple[Any, Any, dict[str, Any]]:
        """V13 Upgrade C: Extract Patch-Dual MUS + counterfactual verification -> compile into Stage-0 detector."""
        from algevm.causal_compiler import CompiledDetectorLibrary
        lib = library if library is not None else CompiledDetectorLibrary()
        core, det, reg = lib.compile_and_register(
            archetype_id=archetype_id,
            name=name,
            premises=premises,
            transition_atoms=transition_atoms,
            breach_predicate=breach_predicate,
            patch_guards=patch_guards,
            pattern_kind=pattern_kind,
            structural_atoms=structural_atoms,
            priority=priority,
            source_protocol=source_protocol,
            persist=persist,
            timeout_ms=timeout_ms,
        )
        self._emit_receipt(
            "causal_detector",
            {
                **core.to_dict(),
                "detector_id": det.detector_id if det is not None else None,
                "registration": reg,
            },
        )
        return core, det, reg

    def maximize_compositional_leak(self, **kwargs: Any) -> Any:
        """V13 Upgrade A: Maximize exact terminal committed-state observable over stitched call composition."""
        from algevm.compositional_synthesizer import CompositionalLeakSynthesizer
        use_portfolio = kwargs.pop("use_portfolio", False)
        synth = CompositionalLeakSynthesizer(self.stitcher, evm=self.evm, use_portfolio=use_portfolio)
        res = synth.maximize_composed_observable(**kwargs)
        self._emit_receipt("compositional_leak", res.to_dict())
        return res

    def synthesize_cross_function_leaks(self, **kwargs: Any) -> list[Any]:
        """V13 Upgrade A: Sweep candidate cross-function chains, eliminating zero-objective self-corrections."""
        from algevm.compositional_synthesizer import CompositionalLeakSynthesizer
        use_portfolio = kwargs.pop("use_portfolio", False)
        synth = CompositionalLeakSynthesizer(self.stitcher, evm=self.evm, use_portfolio=use_portfolio)
        results = synth.synthesize_cross_function_leaks(**kwargs)
        for r in results:
            self._emit_receipt("compositional_leak", r.to_dict())
        return results

    def harvest_spec_divergences(self, traces: StitchedTrace | list[StitchedTrace], **kwargs: Any) -> Any:
        """V13 Upgrade B: Boundary-straddling Spec-vs-Implementation Differential Oracle over lifted bytecode."""
        from algevm.spec_diff_oracle import DifferentialSpecOracle
        kwargs.setdefault("evm", self.evm)
        kwargs.setdefault("artifacts", self.contracts)
        rep = DifferentialSpecOracle.harvest_bytecode_vs_spec(traces, **kwargs)
        self._emit_receipt("spec_diff_oracle", rep.to_dict())
        return rep

    def harvest_mirror_vs_spec_pure(self, **kwargs: Any) -> Any:
        """V13 Upgrade B: Pure VM-agnostic Spec-vs-Implementation Differential Oracle (Rust/Move/WASM mirrors)."""
        from algevm.spec_diff_oracle import DifferentialSpecOracle
        rep = DifferentialSpecOracle.harvest_mirror_vs_spec_pure(**kwargs)
        self._emit_receipt("spec_diff_oracle", rep.to_dict())
        return rep

    def search_arming_region(self, trace: StitchedTrace, **kwargs: Any) -> Any:
        """V13 Upgrade D: Two-tier (`NATURAL_REACHABLE` vs `GOVERNANCE_PARAMETRIC`) bytecode arming boundary search."""
        from algevm.parametric_arming import ParametricArmingSynthesizer
        kwargs.setdefault("evm", self.evm)
        rep = ParametricArmingSynthesizer.search_bytecode_arming_region(trace, **kwargs)
        self._emit_receipt("parametric_arming", rep.to_dict())
        return rep

    def search_pure_arming_region(self, **kwargs: Any) -> Any:
        """V13 Upgrade D: Pure VM-agnostic two-tier parametric arming boundary search."""
        from algevm.parametric_arming import ParametricArmingSynthesizer
        rep = ParametricArmingSynthesizer.search_pure_arming_region(**kwargs)
        self._emit_receipt("parametric_arming", rep.to_dict())
        return rep

    # ---- Continuum V13.1 Novelty & Irreducibility Anti-Attractor Primitives ----

    def synthesize_irreducible_compositions(self, **kwargs: Any) -> list[dict[str, Any]]:
        """V13.1 Primary Anti-Attractor Search: Synthesize `f_1 ∘ ... ∘ f_k` leaks and formally
        prove whether EVERY individual fragment `f_i` conserves alone, ranking strictly by MoatScore."""
        from algevm.compositional_synthesizer import CompositionalLeakSynthesizer
        use_portfolio = kwargs.pop("use_portfolio", False)
        synth = CompositionalLeakSynthesizer(self.stitcher, evm=self.evm, use_portfolio=use_portfolio)
        ranked = synth.synthesize_irreducible_compositions(**kwargs)
        for item in ranked:
            self._emit_receipt("compositional_leak", item["composition"].to_dict())
            self._emit_receipt("novelty_audit", item["novelty"].to_dict())
        return ranked

    def score_novelty_irreducibility(self, **kwargs: Any) -> Any:
        """V13.1: Compute MoatScore = IrreducibleSpan * DualOriginBoost * AttractorDistance & seal `novelty_audit`."""
        from algevm.novelty_objective import NoveltyIrreducibilityEngine
        score = NoveltyIrreducibilityEngine.score_candidate(**kwargs)
        self._emit_receipt("novelty_audit", score.to_dict())
        return score

    def audit_irreducible_depth_z3(self, **kwargs: Any) -> Any:
        """V13.1: Formally prove exact `irreducible_depth` across Z3 fragments vs composition & seal `novelty_audit`."""
        from algevm.novelty_objective import NoveltyIrreducibilityEngine
        score = NoveltyIrreducibilityEngine.audit_irreducible_depth_z3(**kwargs)
        self._emit_receipt("novelty_audit", score.to_dict())
        return score

    # ---- Continuum V14.2 Wave-2 Compositional Self-Play & Receipt-Backed Dual-Axis MDL ----

    def run_patch_bypass_self_play(self, **kwargs: Any) -> Any:
        """V14.2: Multi-round Z3 Prover-vs-Patcher self-play with 3-check vacuity guard, sibling
        BypassProbes, secondary-invariant regression detection, and sealed `patch_self_play` receipt."""
        from algevm.wave2_selfplay import CompositionalSelfPlayEngine
        kwargs.setdefault("ledger", None)
        rep = CompositionalSelfPlayEngine.run_patch_bypass_self_play(**kwargs)
        payload = rep.to_dict()
        if "coverage" in kwargs and kwargs["coverage"] is not None:
            payload["coverage"] = kwargs["coverage"]
        rec = self._emit_receipt("patch_self_play", payload)
        if rec is not None:
            rep.receipt_id = str(rec["receipt_id"])
        return rep

    def record_wave2_composition(
        self,
        *,
        composition_id: str,
        status: str,
        prior_receipt_ids: list[str],
        contributing_lemmas: list[str] | None = None,
        summary: str = "",
        amplification_factor: float = 1.0,
        patch_bypass_proved: bool = False,
        witness: dict[str, Any] | None = None,
        coverage: list[Any] | None = None,
    ) -> dict[str, Any] | None:
        """V14.2: Seal a Wave-2 cross-primitive composition / escalation receipt referencing Wave-1 artifacts."""
        st = str(status).upper().strip()
        if st not in ("WAVE2_ESCALATED", "WAVE2_BOUNDED_EXHAUSTED"):
            raise ValueError(f"Wave-2 composition status must be WAVE2_ESCALATED or WAVE2_BOUNDED_EXHAUSTED, got {status!r}")
        payload: dict[str, Any] = {
            "schema": "algevm.wave2_composition.v14_2",
            "composition_id": composition_id,
            "status": st,
            "prior_receipt_ids": list(prior_receipt_ids),
            "contributing_lemmas": list(contributing_lemmas or []),
            "summary": summary,
            "amplification_factor": float(amplification_factor),
            "patch_bypass_proved": bool(patch_bypass_proved),
            "witness": dict(witness or {}),
        }
        if coverage is not None:
            payload["coverage"] = coverage
        return self._emit_receipt("wave2_composition", payload)

    def evaluate_mdl_from_receipts(
        self,
        *,
        finding_id: str,
        description: str,
        claimed_math_proofs: list[str] | tuple[str, ...] = (),
        evidence_receipt_ids: list[str] | tuple[str, ...] = (),
        gate: Any = None,
        **kwargs: Any,
    ) -> Any:
        """V14.2: Strictly receipt-backed Dual-Axis MDL evaluation (`MathMoat` vs `TopologyMoat`),
        automatically loading verified SHA-256 receipts from `self.ledger` and sealing `novelty_audit`."""
        from algevm.mdl_novelty import MDLNoveltyGate
        g = gate if gate is not None else MDLNoveltyGate()
        if self.ledger is not None and "manifold_dir" not in kwargs and "receipts_by_id" not in kwargs:
            kwargs["manifold_dir"] = self.ledger.manifold_dir
        verdict = g.evaluate_from_receipts(
            finding_id=finding_id,
            description=description,
            claimed_math_proofs=claimed_math_proofs,
            evidence_receipt_ids=evidence_receipt_ids,
            **kwargs,
        )
        self._emit_receipt("novelty_audit", verdict.to_dict())
        return verdict

    def audit_known_issues(
        self,
        *,
        finding_id: str,
        description: str,
        finding_receipt_ids: list[str] | tuple[str, ...],
        rulings: dict[str, tuple[str, str]] | None = None,
    ) -> dict[str, Any]:
        """Compare a finding with the run's published-audit corpus and seal `known_issue_audit`.

        `rulings` maps a matched issue ID to `("DUPLICATE" | "DISTINCT", reason)`. The gate accepts
        rulings only from a certifier who did not produce the finding."""
        from algevm.known_issues import audit
        from algevm.receipts import load_and_verify_receipts

        if self.ledger is None:
            raise ValueError("audit_known_issues needs a session with a manifold_dir")
        valid, _ = load_and_verify_receipts(self.ledger.manifold_dir)
        payload = audit(
            self.ledger.manifold_dir, valid, finding_id=finding_id, description=description,
            finding_receipt_ids=finding_receipt_ids, rulings=rulings,
        )
        self._emit_receipt("known_issue_audit", payload)
        return payload

    def ground_economics(
        self,
        *,
        finding_id: str,
        finding_receipt_ids: list[str] | tuple[str, ...],
        claimed_loss: int,
        unit: str,
        source: str,
        replay_receipt_id: str | None = None,
        conservation_deficit: int | None = None,
        deficit_evidence: str = "",
        arming_seconds: int = 0,
        live_horizon_seconds: int = 3600,
        reported_live: bool = True,
        reported_severity: str = "",
        severity_floor_units: int = 0,
        notes: str = "",
    ) -> dict[str, Any]:
        """Seal an `economic_grounding` receipt binding a payable finding's claimed loss to evidence.

        The gate accepts the loss only if `source="CONCRETE_REPLAY"` and `replay_receipt_id` points at a
        bit-exact replay whose measured loss is at least `claimed_loss`, and (when given) `claimed_loss` is
        within the proven `conservation_deficit`. A profit that needs `arming_seconds` beyond
        `live_horizon_seconds` cannot be `reported_live`."""
        from algevm.economic_grounding import EconomicGrounding

        payload = EconomicGrounding(
            finding_id=finding_id,
            finding_receipt_ids=list(finding_receipt_ids),
            claimed_loss=claimed_loss,
            unit=unit,
            source=source,
            replay_receipt_id=replay_receipt_id,
            conservation_deficit=conservation_deficit,
            deficit_evidence=deficit_evidence,
            arming_seconds=arming_seconds,
            live_horizon_seconds=live_horizon_seconds,
            reported_live=reported_live,
            reported_severity=reported_severity,
            severity_floor_units=severity_floor_units,
            notes=notes,
        ).to_dict()
        self._emit_receipt("economic_grounding", payload)
        return payload
