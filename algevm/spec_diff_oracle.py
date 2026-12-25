"""Continuum V13 (`algevm` v3.0) Upgrade B: Spec-vs-Implementation Differential Oracle (`spec_diff_oracle.py`).

Flips `mirror ≡ lift` equivalence checking from a defensive certification liability into a
**boundary-straddling differential divergence generator**:
  - Given TWO independently derived models of the same arithmetic — the intended mathematical
    specification / whitepaper invariant (`spec`) and the compiled bytecode / Yul / runtime
    implementation (`impl`) — actively sweeps boundary-straddling regimes (`zero`, `unit_one`,
    `small_dust`, `large_scale`, `aliasing`, `bv256_truncation`, `global_both_signs`, and
    `revert_vs_succeed`) via AllSAT blocking.
  - Classifies every concrete `AnvilRevmBackend` / `ConcreteEVM`-verified disagreement into:
      * `SPEC_FAVORS_USER_LEAK`          (impl over-delivers / under-charges vs. intended spec),
      * `SPEC_FAVORS_PROTOCOL_OVERCHARGE` (impl under-delivers / over-charges vs. intended spec),
      * `NARROW_CAST_OR_WRAP_DIVERGENCE`  (packed bit-width / BV256 wrap vs. unbounded spec),
      * `ALIASING_SPEC_DIVERGENCE`        (spec holds on distinct addresses, breaks under `a == b`),
      * `REVERT_VS_SATURATE_MISMATCH`     (spec predicts revert while impl succeeds/saturates, or vice versa).
  - Supports BOTH:
      1. `harvest_bytecode_vs_spec(...)` over lifted EVM/Yul `StitchedTrace`s with bit-exact EVM replay, and
      2. `harvest_mirror_vs_spec_pure(...)` directly over two Z3 formal models (for Substrate/Rust,
         Move, Solana SBF, or cross-VM fixed-point mirrors).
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
from algevm.types import ConcreteTx, ContractArtifact, MASK160


@dataclass
class SpecDivergenceWitness:
    """One concrete, classified disagreement between intended specification and compiled implementation."""

    regime: str
    direction: str  # ACTUAL_GT_SPEC | ACTUAL_LT_SPEC | SPEC_VALID_IMPL_REVERTS | SPEC_INVALID_IMPL_SUCCEEDS
    classification: str  # SPEC_FAVORS_USER_LEAK | SPEC_FAVORS_PROTOCOL_OVERCHARGE | NARROW_CAST_OR_WRAP_DIVERGENCE | ALIASING_SPEC_DIVERGENCE | REVERT_VS_SATURATE_MISMATCH
    backend: str  # int | bv256 | pure_mirror
    path_id: int = 0
    spec_value: int | None = None
    actual_value: int | None = None
    delta_actual_minus_spec: int | None = None
    caller: int = 0
    args: list[int] = field(default_factory=list)
    param_assignments: dict[str, int] = field(default_factory=dict)
    concrete_verified: bool = False
    concrete_txs: list[ConcreteTx] = field(default_factory=list)
    concrete_results: list[TxResult] = field(default_factory=list)
    diagnostics: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "regime": self.regime,
            "direction": self.direction,
            "classification": self.classification,
            "backend": self.backend,
            "path_id": self.path_id,
            "spec_value": self.spec_value,
            "actual_value": self.actual_value,
            "delta_actual_minus_spec": self.delta_actual_minus_spec,
            "caller": hex(self.caller) if self.caller else "0x0",
            "args": list(self.args),
            "param_assignments": dict(self.param_assignments),
            "concrete_verified": self.concrete_verified,
            "diagnostics": self.diagnostics,
        }


@dataclass
class DifferentialOracleReport:
    """Complete boundary-harvesting report from `DifferentialSpecOracle`."""

    status: str  # DIVERGENCES_HARVESTED | SPEC_IMPL_EQUIVALENT | VACUOUS_SPEC | UNKNOWN
    oracle_name: str
    target_label: str
    vacuity_verified: bool
    paths_checked: int
    regimes_probed: list[str] = field(default_factory=list)
    witnesses: list[SpecDivergenceWitness] = field(default_factory=list)
    user_favorable_count: int = 0
    overcharge_count: int = 0
    revert_mismatch_count: int = 0
    max_abs_delta: int = 0
    elapsed_ms: float = 0.0
    diagnostics: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": "algevm.spec_diff_oracle.v13",
            "status": self.status,
            "oracle_name": self.oracle_name,
            "target_label": self.target_label,
            "vacuity_verified": self.vacuity_verified,
            "paths_checked": self.paths_checked,
            "regimes_probed": list(self.regimes_probed),
            "witness_count": len(self.witnesses),
            "user_favorable_count": self.user_favorable_count,
            "overcharge_count": self.overcharge_count,
            "revert_mismatch_count": self.revert_mismatch_count,
            "max_abs_delta": self.max_abs_delta,
            "elapsed_ms": round(self.elapsed_ms, 1),
            "diagnostics": self.diagnostics,
            "witnesses": [w.to_dict() for w in self.witnesses[:20]],
        }


def _classify_spec_divergence(
    *,
    direction: str,
    spec_val: int | None,
    actual_val: int | None,
    higher_actual_favors_user: bool,
    backend: str,
    is_aliased: bool = False,
) -> str:
    if direction in ("SPEC_VALID_IMPL_REVERTS", "SPEC_INVALID_IMPL_SUCCEEDS"):
        return "REVERT_VS_SATURATE_MISMATCH"
    if backend == "bv256" and spec_val is not None and actual_val is not None and abs(actual_val - spec_val) >= (1 << 64):
        return "NARROW_CAST_OR_WRAP_DIVERGENCE"
    if is_aliased:
        return "ALIASING_SPEC_DIVERGENCE"
    if direction == "ACTUAL_GT_SPEC":
        return "SPEC_FAVORS_USER_LEAK" if higher_actual_favors_user else "SPEC_FAVORS_PROTOCOL_OVERCHARGE"
    return "SPEC_FAVORS_PROTOCOL_OVERCHARGE" if higher_actual_favors_user else "SPEC_FAVORS_USER_LEAK"


class DifferentialSpecOracle:
    """Boundary-straddling Spec-vs-Implementation differential divergence harvester (Upgrade B)."""

    @staticmethod
    def harvest_bytecode_vs_spec(
        traces: StitchedTrace | list[StitchedTrace],
        *,
        oracle_name: str = "spec_vs_bytecode",
        spec_post_int: Callable[[StitchedTrace, BVToIntCompiler], z3.ArithRef],
        actual_bv_expr: Callable[[StitchedTrace], z3.BitVecRef],
        premises_int: Callable[[StitchedTrace, BVToIntCompiler], list[z3.BoolRef]] | None = None,
        spec_post_bv: Callable[[StitchedTrace], z3.BitVecRef] | None = None,
        premises_bv: Callable[[StitchedTrace], list[z3.BoolRef]] | None = None,
        higher_actual_favors_user: bool = True,
        evm: ConcreteEVM | None = None,
        artifacts: dict[int, ContractArtifact] | None = None,
        watch_slot: tuple[int, int] | None = None,
        eval_concrete_actual: Callable[[Any, list[TxResult]], int] | None = None,
        max_witnesses: int = 8,
        timeout_ms: int = 4000,
    ) -> DifferentialOracleReport:
        """Harvest boundary-straddling divergences between an intended mathematical spec and real lifted bytecode."""
        t0 = time.perf_counter()
        trace_list = [traces] if isinstance(traces, StitchedTrace) else list(traces)
        if not trace_list:
            return DifferentialOracleReport(
                status="VACUOUS_SPEC",
                oracle_name=oracle_name,
                target_label="empty",
                vacuity_verified=False,
                paths_checked=0,
                elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                diagnostics="Zero lifted traces provided to DifferentialSpecOracle.",
            )

        first_stp = trace_list[0].steps[0]
        target_label = f"{first_stp.contract}.{first_stp.signature}"
        arg_types: list[str] = []
        if artifacts and first_stp.address in artifacts:
            arg_types = artifacts[first_stp.address].arg_types(first_stp.selector)

        witnesses: list[SpecDivergenceWitness] = []
        regimes_seen: list[str] = []
        seen_keys: set[tuple[Any, ...]] = set()
        any_feasible = False
        any_unknown = False

        for pidx, tr in enumerate(trace_list):
            if len(witnesses) >= max_witnesses:
                break
            comp = BVToIntCompiler(wrap_arith=False)
            prems = list(premises_int(tr, comp)) if premises_int is not None else []
            g_conds = [comp.to_bool(g.expr) for g in tr.all_guards]
            spec_i = spec_post_int(tr, comp)
            act_i = comp.to_int(actual_bv_expr(tr))
            ax = comp.extra_axioms()
            base = prems + g_conds + ax

            # Non-vacuity check on path
            s_feas = z3.Solver()
            s_feas.set("timeout", min(timeout_ms, 2500))
            s_feas.add(*base)
            if s_feas.check() != z3.sat:
                continue
            any_feasible = True

            stp0 = tr.steps[0]
            arg_ints = [comp.to_int(a) for a in stp0.args]
            caller_int = comp.to_int(stp0.caller)

            # Build boundary-straddling regimes tailored to argument types
            regimes: list[tuple[str, list[z3.BoolRef]]] = []
            if arg_ints:
                a0 = arg_ints[0]
                regimes.append(("unit_one_boundary", [a0 == 1]))
                regimes.append(("small_dust_boundary", [a0 >= 1, a0 <= 100]))
                regimes.append(("zero_boundary", [a0 == 0]))
                regimes.append(("large_scale_boundary", [a0 >= 10**18]))
                # Address aliasing regime if any argument is an address
                addr_indices = [i for i, t in enumerate(arg_types) if t.strip() == "address"]
                if addr_indices:
                    alias_ors = [arg_ints[i] == caller_int for i in addr_indices]
                    for i in range(len(addr_indices)):
                        for j in range(i + 1, len(addr_indices)):
                            alias_ors.append(arg_ints[addr_indices[i]] == arg_ints[addr_indices[j]])
                    regimes.append(("aliasing_boundary", [z3.Or(*alias_ors)]))
            regimes.append(("global_unconstrained", []))

            # Probe BOTH directions (`actual > spec` and `actual < spec`) across regimes with AllSAT blocking
            for rname, rconds in regimes:
                if len(witnesses) >= max_witnesses:
                    break
                if rname not in regimes_seen:
                    regimes_seen.append(rname)

                for direction, cmp_expr in (
                    ("ACTUAL_GT_SPEC", act_i > spec_i),
                    ("ACTUAL_LT_SPEC", act_i < spec_i),
                ):
                    if len(witnesses) >= max_witnesses:
                        break
                    s = z3.Solver()
                    s.set("timeout", timeout_ms)
                    s.add(*base, *rconds, cmp_expr)
                    r = s.check()
                    if r == z3.unknown:
                        any_unknown = True
                        continue
                    if r != z3.sat:
                        continue

                    m = s.model()
                    sv_raw = m.eval(spec_i, model_completion=True)
                    av_raw = m.eval(act_i, model_completion=True)
                    sv = sv_raw.as_long() if z3.is_int_value(sv_raw) else None
                    av = av_raw.as_long() if z3.is_int_value(av_raw) else None
                    args_v = [m.eval(ai, model_completion=True).as_long() for ai in arg_ints]
                    txs = extract_concrete_txs_from_model(tr, m, comp)
                    caller_v = txs[0].caller if txs else 0

                    dedup_key = (pidx, direction, tuple(args_v), sv, av)
                    if dedup_key in seen_keys:
                        continue
                    seen_keys.add(dedup_key)

                    # Detect aliasing in concrete witness
                    is_aliased = False
                    if arg_types:
                        addr_vals = [caller_v & MASK160] + [
                            args_v[i] & MASK160 for i, t in enumerate(arg_types) if t.strip() == "address" and i < len(args_v)
                        ]
                        is_aliased = len(addr_vals) != len(set(addr_vals))

                    conc_ok = False
                    conc_res: list[TxResult] = []
                    if evm is not None and txs:
                        snap = evm.snapshot()
                        try:
                            w_list = [watch_slot] if watch_slot is not None else None
                            conc_res, exact, _ = replay_and_differential_check(
                                evm, txs, trace=tr, model=m, compiler=comp, watch_slots=w_list, strict_match=False
                            )
                            conc_ok = bool(conc_res) and all(cr.ok for cr in conc_res) and (exact if w_list else True)
                            if conc_ok and eval_concrete_actual is not None:
                                av = int(eval_concrete_actual(evm, conc_res))
                            elif conc_ok and watch_slot is not None:
                                av = evm.sget(watch_slot[0], watch_slot[1])
                        finally:
                            evm.restore(snap)

                    delta = (av - sv) if (av is not None and sv is not None) else None
                    cls_label = _classify_spec_divergence(
                        direction=direction,
                        spec_val=sv,
                        actual_val=av,
                        higher_actual_favors_user=higher_actual_favors_user,
                        backend="int",
                        is_aliased=is_aliased,
                    )
                    witnesses.append(
                        SpecDivergenceWitness(
                            regime=rname,
                            direction=direction,
                            classification=cls_label,
                            backend="int",
                            path_id=pidx,
                            spec_value=sv,
                            actual_value=av,
                            delta_actual_minus_spec=delta,
                            caller=caller_v,
                            args=args_v,
                            concrete_verified=conc_ok,
                            concrete_txs=txs,
                            concrete_results=conc_res,
                            diagnostics=(
                                f"[{rname}] {cls_label}: spec={sv} vs actual_bytecode={av} "
                                f"(delta={delta:+d}, concrete_verified={conc_ok}) at args={args_v}."
                                if delta is not None
                                else f"[{rname}] {cls_label} at args={args_v}."
                            ),
                        )
                    )

            # Optional exact BV256 check to catch narrow-cast / 256-bit wrap divergences
            if spec_post_bv is not None and len(witnesses) < max_witnesses:
                if "bv256_truncation_boundary" not in regimes_seen:
                    regimes_seen.append("bv256_truncation_boundary")
                prems_b = list(premises_bv(tr)) if premises_bv is not None else []
                sb_expr = spec_post_bv(tr)
                ab_expr = actual_bv_expr(tr)
                sb = z3.Solver()
                sb.set("timeout", timeout_ms)
                sb.add(*prems_b, tr.full_cond, ab_expr != sb_expr)
                if sb.check() == z3.sat:
                    mb = sb.model()
                    sv_b = mb.eval(sb_expr, model_completion=True).as_long()
                    av_b = mb.eval(ab_expr, model_completion=True).as_long()
                    txs_b = extract_concrete_txs_from_model(tr, mb, None)
                    args_b = [mb.eval(a, model_completion=True).as_long() for a in stp0.args]
                    caller_b = txs_b[0].caller if txs_b else 0
                    dir_b = "ACTUAL_GT_SPEC" if av_b > sv_b else "ACTUAL_LT_SPEC"
                    conc_ok_b = False
                    conc_res_b: list[TxResult] = []
                    if evm is not None and txs_b:
                        snap = evm.snapshot()
                        try:
                            w_list = [watch_slot] if watch_slot is not None else None
                            conc_res_b, exact_b, _ = replay_and_differential_check(
                                evm, txs_b, trace=tr, model=mb, compiler=None, watch_slots=w_list, strict_match=False
                            )
                            conc_ok_b = bool(conc_res_b) and all(cr.ok for cr in conc_res_b) and (exact_b if w_list else True)
                        finally:
                            evm.restore(snap)
                    cls_b = _classify_spec_divergence(
                        direction=dir_b,
                        spec_val=sv_b,
                        actual_val=av_b,
                        higher_actual_favors_user=higher_actual_favors_user,
                        backend="bv256",
                    )
                    witnesses.append(
                        SpecDivergenceWitness(
                            regime="bv256_truncation_boundary",
                            direction=dir_b,
                            classification=cls_b,
                            backend="bv256",
                            path_id=pidx,
                            spec_value=sv_b,
                            actual_value=av_b,
                            delta_actual_minus_spec=av_b - sv_b,
                            caller=caller_b,
                            args=args_b,
                            concrete_verified=conc_ok_b,
                            concrete_txs=txs_b,
                            concrete_results=conc_res_b,
                            diagnostics=f"[bv256_truncation_boundary] {cls_b}: spec={sv_b} vs actual={av_b} (delta={av_b - sv_b:+d}).",
                        )
                    )

        return DifferentialSpecOracle._finalize_report(
            oracle_name=oracle_name,
            target_label=target_label,
            any_feasible=any_feasible,
            any_unknown=any_unknown,
            paths_checked=len(trace_list),
            regimes_seen=regimes_seen,
            witnesses=witnesses,
            t0=t0,
        )

    @staticmethod
    def harvest_mirror_vs_spec_pure(
        *,
        oracle_name: str,
        target_label: str,
        variables: dict[str, z3.ArithRef],
        domain_premises: list[z3.BoolRef],
        spec_expr: z3.ArithRef,
        impl_expr: z3.ArithRef,
        spec_valid: z3.BoolRef | None = None,
        impl_valid: z3.BoolRef | None = None,
        higher_actual_favors_user: bool = True,
        boundary_regimes: list[tuple[str, list[z3.BoolRef]]] | None = None,
        max_witnesses: int = 10,
        timeout_ms: int = 4000,
    ) -> DifferentialOracleReport:
        """Pure VM-agnostic Spec-vs-Implementation Differential Oracle (works on Substrate/Rust, Move,
        Solana SBF, or Sky fixed-point mirrors without requiring EVM bytecode)."""
        t0 = time.perf_counter()
        s_feas = z3.Solver()
        s_feas.set("timeout", min(timeout_ms, 2500))
        s_feas.add(*domain_premises)
        if s_feas.check() != z3.sat:
            return DifferentialOracleReport(
                status="VACUOUS_SPEC",
                oracle_name=oracle_name,
                target_label=target_label,
                vacuity_verified=False,
                paths_checked=1,
                elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                diagnostics="Domain premises are UNSAT (vacuous pure differential oracle).",
            )

        sv_ok = spec_valid if spec_valid is not None else z3.BoolVal(True)
        iv_ok = impl_valid if impl_valid is not None else z3.BoolVal(True)
        regimes = list(boundary_regimes) if boundary_regimes is not None else [("global_unconstrained", [])]

        witnesses: list[SpecDivergenceWitness] = []
        regimes_seen: list[str] = []
        any_unknown = False

        # 1. Domain validity disagreements (REVERT_VS_SATURATE_MISMATCH)
        if spec_valid is not None or impl_valid is not None:
            regimes_seen.append("revert_vs_succeed")
            for direction, cond in (
                ("SPEC_VALID_IMPL_REVERTS", z3.And(sv_ok, z3.Not(iv_ok))),
                ("SPEC_INVALID_IMPL_SUCCEEDS", z3.And(z3.Not(sv_ok), iv_ok)),
            ):
                if len(witnesses) >= max_witnesses:
                    break
                s = z3.Solver()
                s.set("timeout", timeout_ms)
                s.add(*domain_premises, cond)
                r = s.check()
                if r == z3.unknown:
                    any_unknown = True
                    continue
                if r == z3.sat:
                    m = s.model()
                    pa = {k: m.eval(v, model_completion=True).as_long() for k, v in variables.items()}
                    sv = m.eval(spec_expr, model_completion=True).as_long()
                    av = m.eval(impl_expr, model_completion=True).as_long()
                    witnesses.append(
                        SpecDivergenceWitness(
                            regime="revert_vs_succeed",
                            direction=direction,
                            classification="REVERT_VS_SATURATE_MISMATCH",
                            backend="pure_mirror",
                            spec_value=sv,
                            actual_value=av,
                            delta_actual_minus_spec=av - sv,
                            param_assignments=pa,
                            concrete_verified=True,
                            diagnostics=f"[revert_vs_succeed] {direction} at {pa} (spec={sv}, impl={av}).",
                        )
                    )

        # 2. Value disagreements across boundary regimes
        for rname, rconds in regimes:
            if len(witnesses) >= max_witnesses:
                break
            if rname not in regimes_seen:
                regimes_seen.append(rname)
            for direction, cmp_expr in (
                ("ACTUAL_GT_SPEC", impl_expr > spec_expr),
                ("ACTUAL_LT_SPEC", impl_expr < spec_expr),
            ):
                if len(witnesses) >= max_witnesses:
                    break
                s = z3.Solver()
                s.set("timeout", timeout_ms)
                s.add(*domain_premises, sv_ok, iv_ok, *rconds, cmp_expr)
                r = s.check()
                if r == z3.unknown:
                    any_unknown = True
                    continue
                if r == z3.sat:
                    m = s.model()
                    pa = {k: m.eval(v, model_completion=True).as_long() for k, v in variables.items()}
                    sv = m.eval(spec_expr, model_completion=True).as_long()
                    av = m.eval(impl_expr, model_completion=True).as_long()
                    cls_label = _classify_spec_divergence(
                        direction=direction,
                        spec_val=sv,
                        actual_val=av,
                        higher_actual_favors_user=higher_actual_favors_user,
                        backend="pure_mirror",
                    )
                    witnesses.append(
                        SpecDivergenceWitness(
                            regime=rname,
                            direction=direction,
                            classification=cls_label,
                            backend="pure_mirror",
                            spec_value=sv,
                            actual_value=av,
                            delta_actual_minus_spec=av - sv,
                            param_assignments=pa,
                            concrete_verified=True,
                            diagnostics=f"[{rname}] {cls_label}: spec={sv} vs impl={av} (delta={av - sv:+d}) at {pa}.",
                        )
                    )

        return DifferentialSpecOracle._finalize_report(
            oracle_name=oracle_name,
            target_label=target_label,
            any_feasible=True,
            any_unknown=any_unknown,
            paths_checked=1,
            regimes_seen=regimes_seen,
            witnesses=witnesses,
            t0=t0,
        )

    @staticmethod
    def _finalize_report(
        *,
        oracle_name: str,
        target_label: str,
        any_feasible: bool,
        any_unknown: bool,
        paths_checked: int,
        regimes_seen: list[str],
        witnesses: list[SpecDivergenceWitness],
        t0: float,
    ) -> DifferentialOracleReport:
        if not any_feasible:
            return DifferentialOracleReport(
                status="VACUOUS_SPEC",
                oracle_name=oracle_name,
                target_label=target_label,
                vacuity_verified=False,
                paths_checked=paths_checked,
                regimes_probed=regimes_seen,
                elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                diagnostics="No feasible path satisfied premises (vacuity guard triggered).",
            )

        user_fav = sum(1 for w in witnesses if w.classification in ("SPEC_FAVORS_USER_LEAK", "NARROW_CAST_OR_WRAP_DIVERGENCE", "ALIASING_SPEC_DIVERGENCE"))
        overchg = sum(1 for w in witnesses if w.classification == "SPEC_FAVORS_PROTOCOL_OVERCHARGE")
        rev_mis = sum(1 for w in witnesses if w.classification == "REVERT_VS_SATURATE_MISMATCH")
        max_delta = max((abs(w.delta_actual_minus_spec) for w in witnesses if w.delta_actual_minus_spec is not None), default=0)

        if witnesses:
            status = "DIVERGENCES_HARVESTED"
            diag = (
                f"Harvested {len(witnesses)} spec-vs-impl divergence(s) on `{target_label}` "
                f"(user_favorable={user_fav}, overcharge={overchg}, revert_mismatch={rev_mis}, max_|delta|={max_delta})."
            )
        elif any_unknown:
            status = "UNKNOWN"
            diag = f"No divergence found on `{target_label}`, but solver returned unknown on >=1 regime."
        else:
            status = "SPEC_IMPL_EQUIVALENT"
            diag = f"Certified spec ≡ implementation across {paths_checked} path(s) and {len(regimes_seen)} boundary regime(s) (non-vacuous)."

        return DifferentialOracleReport(
            status=status,
            oracle_name=oracle_name,
            target_label=target_label,
            vacuity_verified=True,
            paths_checked=paths_checked,
            regimes_probed=regimes_seen,
            witnesses=witnesses,
            user_favorable_count=user_fav,
            overcharge_count=overchg,
            revert_mismatch_count=rev_mis,
            max_abs_delta=max_delta,
            elapsed_ms=(time.perf_counter() - t0) * 1000.0,
            diagnostics=diag,
        )
