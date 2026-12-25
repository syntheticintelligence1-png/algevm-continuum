"""Bit-Exact Symbolic<->Concrete EVM Differential Verifier & 5-Gate Immunefi Payability Filter.

Hard-wires 5 non-negotiable payability gates so non-submittable findings (admin-only paths,
self-burns/donations, sub-gas dust, unreachable states, or symbolic over-approximations)
are mechanically killed before surfacing:
  Gate 1: unprivileged_eoa_only      (zero admin/ward/owner/contract-spoofed callers)
  Gate 2: economic_materiality       (attacker net gain > gas OR victim loss >= floor OR cheap permanent DoS;
                                      explicitly kills self-burns & voluntary donations!)
  Gate 3: reachable_opening          (starts from clean/unmodified deployed or snapshot opening state)
  Gate 4: bit_exact_concrete_replay  (replays ABI calldata on real bytecode in ConcreteEVM with bit-exact storage match)
  Gate 5: non_dust_amplified         (material impact exceeds materiality floor & cumulative gas cost)
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import z3

from algevm.compiler import abi_encode
from algevm.concrete_evm import ConcreteEVM, TxResult
from algevm.reducers import BVToIntCompiler
from algevm.stitcher import StitchedTrace
from algevm.sym_evm import as_int, bv
from algevm.types import ConcreteTx, MASK160, MASK256, PayabilityVerdict


VALID_IMPACT_CATEGORIES = {
    "DIRECT_THEFT_PRINCIPAL",
    "PERMANENT_FREEZE_PRINCIPAL",
    "PROTOCOL_INSOLVENCY",
    "GOVERNANCE_MANIPULATION",          # Immunefi V2.3 Critical — ZERO $50K TVL bar!
    "THEFT_UNCLAIMED_YIELD",            # Immunefi V2.3 High
    "PERMANENT_FREEZE_UNCLAIMED_YIELD", # Immunefi V2.3 High
    "TEMPORARY_FREEZE_FUNDS",           # Immunefi V2.3 High
    "LOSS_SOCIALIZATION",               # Often capped at Medium on strict programs
    "ACCOUNTING_ONLY",                  # Non-extractable / Info
}


@dataclass
class ProgramScopeRules:
    """Explicit Immunefi V2.3 program severity bar & exclusion rules (prevents Medium/High miscalibration)."""

    program_name: str = "generic"
    min_accepted_severity: str = "high"          # "critical" | "high" | "medium"
    critical_floor_units: int = 1                # Asset units (or USD*scale) required for Critical
    high_floor_units: int = 1                    # Asset units required for High
    high_temp_freeze_min_seconds: int = 3600     # Temporary freezing >= 1 hour
    allow_governance_zero_tvl_critical: bool = True
    allow_unclaimed_yield_high: bool = True
    loss_socialization_max_severity: str = "medium"
    require_live_state_executable: bool = True


class SymbolicConcreteMismatchError(AssertionError):
    """Raised if symbolic storage post-state differs by even 1 bit from ConcreteEVM replay."""


def extract_concrete_txs_from_model(
    trace: StitchedTrace,
    model: z3.ModelRef,
    compiler: BVToIntCompiler | None = None,
) -> list[ConcreteTx]:
    """Lift a Z3 SAT model (either Int or BV256 backend) into concrete ABI-encoded ConcreteTx objects."""

    def eval_word(expr: z3.BitVecRef) -> int:
        cv = as_int(expr)
        if cv is not None:
            return cv & MASK256
        if compiler is not None:
            ie = compiler.lookup(expr)
            v = model.eval(ie, model_completion=True)
            if z3.is_int_value(v):
                return v.as_long() & MASK256
        v = model.eval(expr, model_completion=True)
        if z3.is_bv_value(v):
            return v.as_long() & MASK256
        if z3.is_int_value(v):
            return v.as_long() & MASK256
        return 0

    txs: list[ConcreteTx] = []
    for stp in trace.steps:
        caller_i = eval_word(stp.caller) & MASK160
        raw_words = stp.calldata_words if getattr(stp, "calldata_words", None) else stp.args
        args_i = [eval_word(a) for a in raw_words]
        ts_i = eval_word(stp.timestamp)
        bn_i = eval_word(stp.blocknum)
        val_i = eval_word(stp.callvalue) if getattr(stp, "callvalue", None) is not None else 0
        cd = abi_encode("0x" + stp.selector, args_i)
        txs.append(
            ConcreteTx(
                caller=caller_i,
                target=stp.address,
                calldata=cd,
                value=val_i,
                timestamp=ts_i if ts_i > 0 else None,
                block_number=bn_i if bn_i > 0 else None,
                label=f"{stp.contract}.{stp.signature}",
            )
        )
    return txs


def replay_and_differential_check(
    evm: ConcreteEVM,
    txs: list[ConcreteTx],
    *,
    trace: StitchedTrace | None = None,
    model: z3.ModelRef | None = None,
    compiler: BVToIntCompiler | None = None,
    watch_slots: list[tuple[int, int]] | None = None,
    strict_match: bool = True,
) -> tuple[list[TxResult], bool, list[dict[str, Any]]]:
    """Execute `txs` on ConcreteEVM and bit-exact verify every watched slot against the Z3 model."""
    results: list[TxResult] = []
    for ctx in txs:
        res = evm.tx(
            ctx.caller,
            ctx.target,
            ctx.calldata,
            value=ctx.value,
            timestamp=ctx.timestamp,
            block_number=ctx.block_number,
        )
        results.append(res)

    mismatches: list[dict[str, Any]] = []
    all_ok = all(r.ok for r in results)

    if all_ok and trace is not None and model is not None and watch_slots:
        for addr, slot in watch_slots:
            concrete_val = evm.sget(addr, slot)
            sym_expr = trace.storage_at(addr, slot, initial=False)
            if compiler is not None:
                v = model.eval(compiler.to_int(sym_expr), model_completion=True)
                sym_val = (v.as_long() & MASK256) if z3.is_int_value(v) else -1
            else:
                v = model.eval(sym_expr, model_completion=True)
                sym_val = v.as_long() if z3.is_bv_value(v) else -1
            if sym_val != concrete_val:
                mismatches.append({
                    "addr": hex(addr),
                    "slot": hex(slot),
                    "symbolic": sym_val,
                    "concrete": concrete_val,
                })

    exact = all_ok and (len(mismatches) == 0)
    if strict_match and mismatches:
        raise SymbolicConcreteMismatchError(f"Symbolic vs Concrete EVM storage mismatch: {mismatches}")
    return results, exact, mismatches


def evaluate_payability_gates(
    *,
    txs: list[ConcreteTx],
    tx_results: list[TxResult],
    symbolic_concrete_exact: bool,
    privileged_addresses: set[int] | None = None,
    contract_addresses: set[int] | None = None,
    attacker_net_delta: int = 0,
    victim_net_delta: int = 0,
    gas_cost_in_asset: int = 0,
    min_material_gain: int = 1,
    min_victim_loss: int = 1,
    is_dos_proof: bool = False,
    dos_frozen_tvl: int = 0,
    dos_attacker_cost: int = 0,
    max_dos_cost_ratio_num: int = 1,
    max_dos_cost_ratio_den: int = 10,
    reachable_opening: bool = True,
    amplified_n_steps_gain: int | None = None,
    # V12 Immunefi V2.3 High/Critical Severity Differentiation
    impact_category: str = "DIRECT_THEFT_PRINCIPAL",
    scope_rules: ProgramScopeRules | None = None,
    critical_material_gain: int | None = None,
    critical_victim_loss: int | None = None,
    freeze_duration_seconds: int = 0,
    is_permanent_freeze: bool = False,
    governance_manipulated: bool = False,
) -> PayabilityVerdict:
    """Apply all 5 hard Immunefi V2.3 Critical/High payability gates.

    V12 Fixes:
      - Fixes unreachable `PAYABLE_HIGH` dead branch from V11!
      - Explicitly supports Immunefi V2.3 High impacts (`THEFT_UNCLAIMED_YIELD`,
        `PERMANENT_FREEZE_UNCLAIMED_YIELD`, `TEMPORARY_FREEZE_FUNDS`) and zero-TVL-bar
        Critical `GOVERNANCE_MANIPULATION`.
      - Enforces `ProgramScopeRules` (`min_accepted_severity`, `loss_socialization_max_severity`)
        so non-submittable Mediums are cleanly tagged `KILLED_BELOW_PROGRAM_FLOOR`.
    """
    priv = {a & MASK160 for a in (privileged_addresses or set())}
    contracts = {a & MASK160 for a in (contract_addresses or set())}
    gas_used = sum(r.gas_used for r in tx_results)
    cat = impact_category.upper()
    rules = scope_rules

    # Gate 1: 100% unprivileged EOA callers
    gate1_eoa = all(((t.caller & MASK160) not in priv and (t.caller & MASK160) not in contracts) for t in txs)

    # Gate 4: Bit-exact concrete replay
    gate4_replay = symbolic_concrete_exact and all(r.ok for r in tx_results)

    # Gate 3: Reachable clean opening state
    gate3_reach = reachable_opening

    # Gate 2 & Gate 5: Economic materiality, Governance Critical (0-TVL bar), & High impact classes
    effective_gain = amplified_n_steps_gain if amplified_n_steps_gain is not None else attacker_net_delta
    gov_crit = governance_manipulated or (cat == "GOVERNANCE_MANIPULATION" and (rules is None or rules.allow_governance_zero_tvl_critical))
    is_self_burn = (not is_dos_proof) and (not gov_crit) and (effective_gain <= 0) and (victim_net_delta >= 0)

    if gov_crit:
        gate2_material = True
        gate5_non_dust = True
    elif is_dos_proof:
        cheap_dos = (dos_frozen_tvl >= min_victim_loss) and (
            dos_attacker_cost * max_dos_cost_ratio_den <= dos_frozen_tvl * max_dos_cost_ratio_num
        )
        temp_ok = True
        if cat == "TEMPORARY_FREEZE_FUNDS" and not is_permanent_freeze and rules is not None:
            temp_ok = freeze_duration_seconds >= rules.high_temp_freeze_min_seconds
        gate2_material = cheap_dos and temp_ok
        gate5_non_dust = dos_frozen_tvl >= min_victim_loss
    else:
        direct_profit = (effective_gain - gas_cost_in_asset) >= min_material_gain
        victim_theft = (-victim_net_delta) >= min_victim_loss
        gate2_material = (not is_self_burn) and (direct_profit or victim_theft)
        gate5_non_dust = direct_profit or victim_theft

    gates = {
        "G1_unprivileged_eoa_only": gate1_eoa,
        "G2_economic_materiality": gate2_material,
        "G3_reachable_opening": gate3_reach,
        "G4_bit_exact_concrete_replay": gate4_replay,
        "G5_non_dust_amplified": gate5_non_dust,
    }

    if not gate1_eoa:
        return PayabilityVerdict(
            passed=False,
            classification="KILLED_PRIVILEGED",
            gates=gates,
            attacker_net_delta=attacker_net_delta,
            victim_net_delta=victim_net_delta,
            gas_used_total=gas_used,
            symbolic_concrete_exact=symbolic_concrete_exact,
            details={"impact_category": cat},
            kill_reason="Root caller is privileged admin/ward or spoofed protocol contract address.",
        )
    if not gate4_replay:
        return PayabilityVerdict(
            passed=False,
            classification="KILLED_REVERT_MISMATCH",
            gates=gates,
            attacker_net_delta=attacker_net_delta,
            victim_net_delta=victim_net_delta,
            gas_used_total=gas_used,
            symbolic_concrete_exact=symbolic_concrete_exact,
            details={"impact_category": cat},
            kill_reason="Concrete EVM replay reverted or disagreed with symbolic storage.",
        )
    if not gate3_reach:
        return PayabilityVerdict(
            passed=False,
            classification="KILLED_UNREACHABLE",
            gates=gates,
            attacker_net_delta=attacker_net_delta,
            victim_net_delta=victim_net_delta,
            gas_used_total=gas_used,
            symbolic_concrete_exact=symbolic_concrete_exact,
            details={"impact_category": cat},
            kill_reason="Opening state is not reachable from clean/live state.",
        )
    if is_self_burn:
        return PayabilityVerdict(
            passed=False,
            classification="KILLED_SELF_BURN",
            gates=gates,
            attacker_net_delta=attacker_net_delta,
            victim_net_delta=victim_net_delta,
            gas_used_total=gas_used,
            symbolic_concrete_exact=symbolic_concrete_exact,
            details={"impact_category": cat},
            kill_reason="Self-burn / voluntary donation: attacker_net_delta <= 0 and victim_net_delta >= 0.",
        )
    if not (gate2_material and gate5_non_dust):
        return PayabilityVerdict(
            passed=False,
            classification="KILLED_DUST",
            gates=gates,
            attacker_net_delta=attacker_net_delta,
            victim_net_delta=victim_net_delta,
            gas_used_total=gas_used,
            symbolic_concrete_exact=symbolic_concrete_exact,
            details={"impact_category": cat, "freeze_duration_seconds": freeze_duration_seconds},
            kill_reason=f"Economic impact below materiality/gas/duration threshold (gain={effective_gain}, gas={gas_cost_in_asset}, victim={victim_net_delta}).",
        )

    # Determine true Immunefi V2.3 severity (Critical vs High vs Medium)
    crit_gain_bar = critical_material_gain if critical_material_gain is not None else (
        rules.critical_floor_units if rules is not None else min_material_gain
    )
    crit_loss_bar = critical_victim_loss if critical_victim_loss is not None else (
        rules.critical_floor_units if rules is not None else min_victim_loss
    )
    if cat in ("LOSS_SOCIALIZATION", "ACCOUNTING_ONLY"):
        sev = "medium"
    elif gov_crit:
        sev = "critical"
    elif cat in ("THEFT_UNCLAIMED_YIELD", "PERMANENT_FREEZE_UNCLAIMED_YIELD", "TEMPORARY_FREEZE_FUNDS"):
        sev = "high"
    else:
        meets_crit = (
            (effective_gain - gas_cost_in_asset >= crit_gain_bar)
            or ((-victim_net_delta) >= crit_loss_bar)
            or (is_dos_proof and (is_permanent_freeze or cat == "PERMANENT_FREEZE_PRINCIPAL") and dos_frozen_tvl >= crit_loss_bar)
        )
        sev = "critical" if meets_crit else "high"

    # Enforce program minimum accepted severity (e.g. Origin accepts High & Critical only!)
    sev_rank = {"low": 1, "medium": 2, "high": 3, "critical": 4}
    min_rank = sev_rank.get((rules.min_accepted_severity if rules else "high").lower(), 3)
    if sev_rank[sev] < min_rank:
        return PayabilityVerdict(
            passed=False,
            classification="KILLED_BELOW_PROGRAM_FLOOR",
            gates=gates,
            attacker_net_delta=effective_gain,
            victim_net_delta=victim_net_delta,
            gas_used_total=gas_used,
            symbolic_concrete_exact=symbolic_concrete_exact,
            details={"impact_category": cat, "calibrated_severity": sev, "program_min": rules.min_accepted_severity if rules else "high"},
            kill_reason=f"Calibrated severity `{sev}` ({cat}) is below program minimum accepted severity `{rules.min_accepted_severity if rules else 'high'}`.",
        )

    cls = "PAYABLE_CRITICAL" if sev == "critical" else "PAYABLE_HIGH"
    return PayabilityVerdict(
        passed=True,
        classification=cls,
        gates=gates,
        attacker_net_delta=effective_gain,
        victim_net_delta=victim_net_delta,
        gas_used_total=gas_used,
        symbolic_concrete_exact=symbolic_concrete_exact,
        details={
            "impact_category": cat,
            "calibrated_severity": sev,
            "is_dos_proof": is_dos_proof,
            "dos_frozen_tvl": dos_frozen_tvl,
            "freeze_duration_seconds": freeze_duration_seconds,
            "governance_manipulated": gov_crit,
        },
    )


def evaluate_v14_grounded_payability(
    base_verdict: PayabilityVerdict,
    *,
    wall3_report: Any | None = None,
    liquidity_report: Any | None = None,
    mdl_verdict: Any | None = None,
    require_mdl_unique: bool = False,
) -> PayabilityVerdict:
    """Continuum V14 Grounding & Novelty Enforcement Layer (Spec Invariants #1 and #2).

    Wraps a standard 5-gate `PayabilityVerdict` and enforces:
      - **G6_wall3_live_and_unpriv_setup (Invariant #2):** Demotes any finding where
        `wall3_report.payable_live_eligible` is False (0 live instances armed OR state-setup
        requires privileged/counterparty calls — kills ARB-01-class false positives!).
      - **G7_live_liquidity_materiality (#23):** Demotes any finding whose realized net USD
        profit after live DEX slippage + flash-loan fee + gas is non-material.
      - **G8_mdl_novelty_calibrated (Invariant #1):** Records `MDLNoveltyGate` verdict and,
        when `require_mdl_unique=True`, blocks crowd-compressible findings (like ENZ-SEAM1)
        from passing the Moat-Unique submission bar.
    """
    gates = dict(base_verdict.gates)
    details = dict(base_verdict.details)

    g6 = True if wall3_report is None else bool(getattr(wall3_report, "payable_live_eligible", False))
    g7 = True if liquidity_report is None else bool(getattr(liquidity_report, "is_material", False))
    g8 = True if (mdl_verdict is None or not require_mdl_unique) else bool(getattr(mdl_verdict, "is_moat_unique", False))

    gates["G6_wall3_live_and_unpriv_setup"] = g6
    gates["G7_live_liquidity_materiality"] = g7
    gates["G8_mdl_novelty_calibrated"] = g8

    if wall3_report is not None:
        details["wall3"] = wall3_report.to_dict() if hasattr(wall3_report, "to_dict") else str(wall3_report)
    if liquidity_report is not None:
        details["live_liquidity_net_usd"] = float(getattr(liquidity_report, "net_profit_usd", 0.0))
    if mdl_verdict is not None:
        details["mdl_tier"] = getattr(mdl_verdict, "tier", "")
        details["mdl_bits"] = float(getattr(mdl_verdict, "total_mdl_bits", 0.0))
        details["mdl_sentence"] = getattr(mdl_verdict, "compressed_sentence", "")
        details["calibrated_p_unique"] = float(getattr(mdl_verdict, "calibrated_p_unique", 0.0))

    if not base_verdict.passed:
        return PayabilityVerdict(
            passed=False,
            classification=base_verdict.classification,
            gates=gates,
            attacker_net_delta=base_verdict.attacker_net_delta,
            victim_net_delta=base_verdict.victim_net_delta,
            gas_used_total=base_verdict.gas_used_total,
            symbolic_concrete_exact=base_verdict.symbolic_concrete_exact,
            details=details,
            kill_reason=base_verdict.kill_reason,
        )

    if not g6:
        w3_verdict = getattr(wall3_report, "verdict", "WALL3_BLOCKED")
        return PayabilityVerdict(
            passed=False,
            # Not looking is not a kill: hold the finding until the missing axes are sampled.
            classification=f"{'HELD' if w3_verdict == 'ARMING_UNDERSAMPLED' else 'KILLED'}_WALL3_{w3_verdict}",
            gates=gates,
            attacker_net_delta=base_verdict.attacker_net_delta,
            victim_net_delta=base_verdict.victim_net_delta,
            gas_used_total=base_verdict.gas_used_total,
            symbolic_concrete_exact=base_verdict.symbolic_concrete_exact,
            details=details,
            kill_reason=f"Wall-3 Live Reachability Oracle demoted finding ({w3_verdict}): {getattr(wall3_report, 'diagnostics', '')}",
        )

    if not g7:
        return PayabilityVerdict(
            passed=False,
            classification="KILLED_LIVE_SLIPPAGE_IMMATERIAL",
            gates=gates,
            attacker_net_delta=base_verdict.attacker_net_delta,
            victim_net_delta=base_verdict.victim_net_delta,
            gas_used_total=base_verdict.gas_used_total,
            symbolic_concrete_exact=base_verdict.symbolic_concrete_exact,
            details=details,
            kill_reason=f"Realized net USD after live DEX slippage/flash/gas is immaterial: {getattr(liquidity_report, 'diagnostics', '')}",
        )

    if not g8:
        return PayabilityVerdict(
            passed=False,
            classification="DEMOTED_CROWD_COMPRESSIBLE_DUP_RISK",
            gates=gates,
            attacker_net_delta=base_verdict.attacker_net_delta,
            victim_net_delta=base_verdict.victim_net_delta,
            gas_used_total=base_verdict.gas_used_total,
            symbolic_concrete_exact=base_verdict.symbolic_concrete_exact,
            details=details,
            kill_reason=f"MDL Novelty Gate flagged crowd-compressible dup risk: {getattr(mdl_verdict, 'diagnostics', '')}",
        )

    return PayabilityVerdict(
        passed=True,
        classification=base_verdict.classification,
        gates=gates,
        attacker_net_delta=base_verdict.attacker_net_delta,
        victim_net_delta=base_verdict.victim_net_delta,
        gas_used_total=base_verdict.gas_used_total,
        symbolic_concrete_exact=base_verdict.symbolic_concrete_exact,
        details=details,
        kill_reason="",
    )
