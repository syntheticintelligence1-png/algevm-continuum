"""
algevm.wall3_oracle — Phase III Grounding Teeth (Spec Invariant #2):
  - Wall-3 Live Reachability Oracle (enumerate-all-instances + unprivileged setup-path check)
  - Upgrade #9:  Joint Constrained Attack Optimization (P&L + reachability + slippage + gas)
  - Upgrade #10: Measure-Weighted Rounding Leak Integrator ($/day expected leak)
  - Upgrade #17: Governance / Parameter-Space Arming Map (exact admin-param arming boxes)
  - Upgrade #23: Live Liquidity-Aware Profitability Oracle (UniV2 / UniV3 / StableSwap slippage)
  - Upgrade #24: Flash-Loan Closure Relaxation (Morpho/Balancer/Aave atomic capital relaxation)

Core Principle (Spec Invariant #2):
  Nothing is `payable_live_eligible` without a LIVE, UNPRIVILEGED, PROFITABLE path.
  Specifically fixes the ARB-01 failure mode:
    1. Enumerates EVERY live deployed instance (439 vaults, 26 positions, etc.) rather
       than extrapolating from one hydrated instance.
    2. Audits privilege of BOTH the attack calls AND the state-setup path required to enter
       the armed region (demoting any armed region whose entry crosses an owner/manager/
       counterparty-gated call).
    3. Grounds profitability in exact live DEX/lending liquidity & slippage curves, flash-loan
       closure fees, and gas costs.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from fractions import Fraction
import json
import math
import statistics
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple
import time
import urllib.error
import urllib.request

import z3

from algevm.coverage import AxisCoverage, describe


# ============================================================================
# 1. Wall-3 Live Reachability Oracle (Enumerate-All-Instances + Setup Privilege)
# ============================================================================

@dataclass
class DeployedInstanceState:
    """Read-only hydrated state of one live deployed contract/vault/position instance."""
    instance_id: str
    address: str
    protocol: str = ""
    tvl_usd: float = 0.0
    state: Dict[str, Any] = field(default_factory=dict)
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class SetupStep:
    """One transition step required to move a live instance from theta_0 into an armed state."""
    function_sig: str
    caller_role: str  # "UNPRIVILEGED_EOA" | "OWNER" | "MANAGER" | "GOVERNANCE" | "COUNTERPARTY" | "KEEPER_RESTRICTED"
    contract: str = ""
    is_autonomous_drift: bool = False  # e.g., pure block.timestamp accrual with zero privileged tx
    description: str = ""

    @property
    def is_unprivileged_or_autonomous(self) -> bool:
        return self.caller_role.upper() in ("UNPRIVILEGED_EOA", "PERMISSIONLESS", "ANY_EOA") or self.is_autonomous_drift


# Temporal arming classes — arming is a function of time/keeper cadence, not a single block.
TEMPORAL_SNAPSHOT_ONLY = "SNAPSHOT_ONLY"          # only one block was read; no temporal evidence
TEMPORAL_ARMED_NOW = "ARMED_NOW"                  # within an armed window at the observed block
TEMPORAL_PERIODIC = "PERIODICALLY_ARMED"          # re-armed on a regular recurring cadence
TEMPORAL_INTERMITTENT = "INTERMITTENT_OBSERVED"   # armed >=2 times historically, irregular or stopped
TEMPORAL_ONE_SHOT = "ONE_SHOT_LATENT"             # armed exactly once historically
TEMPORAL_NEVER_OBSERVED = "NEVER_OBSERVED_ARMED"  # never seen armed across the whole history window
TEMPORAL_UNDERSAMPLED = "UNDERSAMPLED"            # arming is time-dependent but only one block sampled


@dataclass
class ArmingCadenceReport:
    """Reconstructed temporal arming behaviour of ONE live instance from historical arming onsets
    (e.g. `AuctionKicked` logs). The whole point: a seam armed only during a recurring keeper window
    reads `currently_armed=False` at most blocks, yet is a live, repeatedly-armed threat."""
    instance_id: str
    onset_count: int
    armed_now: bool
    recurring: bool
    period_s: float        # median inter-arrival of arming onsets (0 if < 2 onsets)
    window_s: float        # how long each arming stays live (e.g. AUCTION_LENGTH)
    duty_cycle: float      # fraction of wall-clock the instance is armed, window_s / period_s in [0,1]
    temporal_class: str
    note: str = ""
    history_span_s: float = 0.0  # how much history was searched for onsets


def reconstruct_arming_cadence(
    instance_id: str,
    arming_onset_timestamps: Sequence[int],
    *,
    armed_window_s: float,
    now_ts: int,
    min_onsets_for_recurring: int = 3,
    max_period_cv: float = 0.5,
    history_start_ts: Optional[int] = None,
) -> ArmingCadenceReport:
    """Turn a read-only history of arming onsets into a cadence verdict.

    `arming_onset_timestamps` are the block timestamps at which the instance became armed
    (mined read-only from historical logs). `armed_window_s` is how long each arming lasts
    (for the Yearn auctions, `AUCTION_LENGTH`). A single block can never decide this; that is
    exactly the blindspot this closes.
    """
    ts = sorted(int(t) for t in arming_onset_timestamps)
    n = len(ts)
    win = float(armed_window_s)
    start = history_start_ts if history_start_ts is not None else (ts[0] if ts else int(now_ts))
    span = float(max(0, int(now_ts) - int(start)))
    if n == 0:
        return ArmingCadenceReport(
            instance_id, 0, False, False, 0.0, win, 0.0,
            TEMPORAL_NEVER_OBSERVED, "no arming onset in history window", span,
        )
    last = ts[-1]
    now = int(now_ts)
    armed_now = (now >= last) and ((now - last) < win)
    diffs = [ts[i + 1] - ts[i] for i in range(n - 1)]
    period = float(statistics.median(diffs)) if diffs else 0.0
    recurring = False
    if len(diffs) >= (min_onsets_for_recurring - 1) and period > 0:
        mean = sum(diffs) / len(diffs)
        cv = (statistics.pstdev(diffs) / mean) if mean else 1e9
        # A schedule that has missed two periods has stopped; old regularity is not live arming.
        recurring = cv <= max_period_cv and (now - last) <= max(win, 2 * period)
    duty = min(1.0, win / period) if period > 0 else (1.0 if armed_now else 0.0)
    if armed_now:
        tclass = TEMPORAL_ARMED_NOW
    elif recurring:
        tclass = TEMPORAL_PERIODIC
    elif n >= 2:
        tclass = TEMPORAL_INTERMITTENT
    else:
        tclass = TEMPORAL_ONE_SHOT
    note = (
        f"onsets={n} period_s={period:.0f} window_s={win:.0f} duty={duty:.3f} "
        f"armed_now={armed_now} recurring={recurring}"
    )
    return ArmingCadenceReport(
        instance_id, n, armed_now, recurring, period, win, duty, tclass, note, span,
    )


@dataclass
class InstanceArmingStatus:
    instance_id: str
    address: str
    tvl_usd: float
    currently_armed: bool
    drivable_unprivileged: bool
    blocking_setup_roles: List[str] = field(default_factory=list)
    distance_to_armed: float = 0.0
    note: str = ""
    temporal_class: str = TEMPORAL_SNAPSHOT_ONLY
    arming_period_s: float = 0.0
    arming_window_s: float = 0.0
    arming_duty_cycle: float = 0.0
    observed_arming_onsets: int = 0


@dataclass
class Wall3ReachabilityReport:
    """Full Wall-3 ground-truth reachability verdict across ALL live deployed instances."""
    finding_id: str
    total_live_instances: int
    currently_armed_instances: int
    unprivileged_drivable_instances: int
    total_armed_tvl_usd: float
    setup_path_unprivileged: bool
    privileged_setup_blockers: List[str]
    payable_live_eligible: bool
    # "LIVE_ARMED_UNPRIVILEGED" | "PERIODICALLY_ARMED_CADENCE" | "DRIVABLE_UNPRIVILEGED"
    # | "PRIVILEGED_SETUP_ONLY" | "ARMING_UNDERSAMPLED" | "ZERO_LIVE_ARMED_LATENT"
    verdict: str
    cadence_armed_instances: int = 0
    undersampled_instances: int = 0
    coverage: Dict[str, Any] = field(default_factory=describe)
    instance_breakdown: List[InstanceArmingStatus] = field(default_factory=list)
    diagnostics: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "total_live_instances": self.total_live_instances,
            "currently_armed_instances": self.currently_armed_instances,
            "cadence_armed_instances": self.cadence_armed_instances,
            "undersampled_instances": self.undersampled_instances,
            "unprivileged_drivable_instances": self.unprivileged_drivable_instances,
            "total_armed_tvl_usd": round(self.total_armed_tvl_usd, 2),
            "setup_path_unprivileged": self.setup_path_unprivileged,
            "privileged_setup_blockers": list(self.privileged_setup_blockers),
            "payable_live_eligible": self.payable_live_eligible,
            "verdict": self.verdict,
            "coverage": self.coverage,
            "diagnostics": self.diagnostics,
        }


class Wall3LiveReachabilityOracle:
    """
    Wall-3 Read-Only Live Instance Enumeration & Setup-Path Privilege Oracle.
    Stays strictly Wall-1 read-only (`eth_call` only when hydrating from RPC; 100% offline
    when passed hydrated `DeployedInstanceState` snapshots).
    """

    @staticmethod
    def eth_call_readonly(rpc_url: str, to_addr: str, data_hex: str, block: str = "latest", timeout_s: float = 10.0) -> str:
        """Strictly read-only `eth_call` (Wall-1 compliant: zero state mutation, zero tx broadcast)."""
        payload = json.dumps({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "eth_call",
            "params": [{"to": to_addr, "data": data_hex}, block],
        }).encode("utf-8")
        req = urllib.request.Request(rpc_url, data=payload, headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            out = json.loads(resp.read().decode("utf-8"))
        if "error" in out:
            raise RuntimeError(f"eth_call error: {out['error']}")
        return str(out.get("result", "0x"))

    @staticmethod
    def evaluate_all_instances(
        finding_id: str,
        instances: Sequence[DeployedInstanceState],
        is_armed_fn: Callable[[Dict[str, Any]], bool],
        *,
        setup_steps: Sequence[SetupStep] = (),
        can_drive_unprivileged_fn: Optional[Callable[[Dict[str, Any]], bool]] = None,
        distance_to_armed_fn: Optional[Callable[[Dict[str, Any]], float]] = None,
        min_armed_tvl_usd: float = 1000.0,
        arming_history: Optional[Dict[str, ArmingCadenceReport]] = None,
        arming_is_time_dependent: bool = False,
        coverage: Sequence[AxisCoverage] = (),
    ) -> Wall3ReachabilityReport:
        """
        Enumerate EVERY live deployed instance and verify BOTH:
          (a) whether >= 1 live instance is currently armed or unprivileged-drivable, AND
          (b) whether the state-setup path crosses any privileged/counterparty gate.

        `coverage` declares how far each axis was varied. Unless every registered axis is
        covered, finding nothing armed is `ARMING_UNDERSAMPLED`, not `ZERO_LIVE_ARMED_LATENT`.
        """
        priv_blockers = [
            f"{st.contract + '.' if st.contract else ''}{st.function_sig}[role={st.caller_role}]"
            for st in setup_steps
            if not st.is_unprivileged_or_autonomous
        ]
        setup_unpriv = len(priv_blockers) == 0

        history = dict(arming_history or {})

        breakdown: List[InstanceArmingStatus] = []
        armed_count = 0
        drivable_count = 0
        cadence_count = 0
        undersampled_count = 0
        armed_tvl = 0.0

        for inst in instances:
            snapshot_armed = bool(is_armed_fn(inst.state))
            cad = history.get(inst.instance_id)

            # Temporal arming is a function of time/keeper cadence, so a single-block read can
            # neither confirm nor refute it. Prefer cadence history when present; otherwise, if
            # the arming predicate is time-dependent and we only read one block, say so honestly
            # instead of collapsing to a confident "latent/safe" verdict.
            if cad is not None:
                tclass = cad.temporal_class
                # A log-inferred window is not observed state, so it still needs an open setup path.
                armed_now = snapshot_armed or (cad.armed_now and setup_unpriv)
                periodic = (not armed_now) and tclass == TEMPORAL_PERIODIC
                undersampled = cad.history_span_s < 2 * cad.window_s
            else:
                armed_now = snapshot_armed
                periodic = False
                tclass = TEMPORAL_ARMED_NOW if armed_now else (
                    TEMPORAL_UNDERSAMPLED
                    if (arming_is_time_dependent and not armed_now)
                    else TEMPORAL_SNAPSHOT_ONLY
                )
                undersampled = tclass == TEMPORAL_UNDERSAMPLED

            dist = 0.0 if armed_now else (
                float(distance_to_armed_fn(inst.state)) if distance_to_armed_fn else 1.0
            )

            drivable = False
            if armed_now:
                armed_count += 1
                armed_tvl += float(inst.tvl_usd)
                note = "CURRENTLY_ARMED_LIVE"
            elif periodic and setup_unpriv:
                cadence_count += 1
                armed_tvl += float(inst.tvl_usd)
                note = f"PERIODICALLY_ARMED_CADENCE({cad.note})"
            else:
                if can_drive_unprivileged_fn is not None and setup_unpriv:
                    drivable = bool(can_drive_unprivileged_fn(inst.state))
                if drivable:
                    drivable_count += 1
                    armed_tvl += float(inst.tvl_usd)
                    note = "DRIVABLE_BY_UNPRIVILEGED_EOA"
                elif not setup_unpriv:
                    note = f"BLOCKED_BY_PRIVILEGED_SETUP({', '.join(priv_blockers)})"
                elif undersampled:
                    undersampled_count += 1
                    note = "ARMING_TIME_DEPENDENT_SINGLE_BLOCK_UNDERSAMPLED"
                elif periodic:
                    note = f"PERIODIC_BUT_PRIVILEGED_SETUP({cad.note})"
                else:
                    note = "UNARMED_NOT_DRIVABLE"

            counted = armed_now or drivable or (periodic and setup_unpriv)
            breakdown.append(
                InstanceArmingStatus(
                    instance_id=inst.instance_id,
                    address=inst.address,
                    tvl_usd=float(inst.tvl_usd),
                    currently_armed=armed_now,
                    drivable_unprivileged=drivable,
                    blocking_setup_roles=[] if counted else list(priv_blockers),
                    distance_to_armed=dist,
                    note=note,
                    temporal_class=tclass,
                    arming_period_s=float(cad.period_s) if cad else 0.0,
                    arming_window_s=float(cad.window_s) if cad else 0.0,
                    arming_duty_cycle=float(cad.duty_cycle) if cad else 0.0,
                    observed_arming_onsets=int(cad.onset_count) if cad else 0,
                )
            )

        rows = {c.axis: c for c in coverage}
        if "instance" in rows:
            rows["instance"] = replace(rows["instance"], sampled=len({i.address.lower() for i in instances}),
                                       exhaustive=False)
        # Time is measured from the histories supplied, unless the condition is declared static.
        spans = [history[i.instance_id].history_span_s for i in instances if i.instance_id in history]
        if history or arming_is_time_dependent:
            full = bool(instances) and len(spans) == len(instances) and all(
                history[i.instance_id].history_span_s >= 2 * history[i.instance_id].window_s for i in instances
            )
            rows["time"] = AxisCoverage("time", len(spans), exhaustive=full,
                                        basis=f"onset history, shortest span {min(spans, default=0.0):.0f}s")
        scope = describe(rows.values())

        if armed_count > 0 and armed_tvl >= min_armed_tvl_usd:
            verdict = "LIVE_ARMED_UNPRIVILEGED"
            eligible = True
        elif cadence_count > 0 and setup_unpriv and armed_tvl >= min_armed_tvl_usd:
            verdict = "PERIODICALLY_ARMED_CADENCE"
            eligible = True
        elif drivable_count > 0 and setup_unpriv and armed_tvl >= min_armed_tvl_usd:
            verdict = "DRIVABLE_UNPRIVILEGED"
            eligible = True
        elif not setup_unpriv:
            verdict = "PRIVILEGED_SETUP_ONLY"
            eligible = False
        elif undersampled_count > 0 or scope["unsampled_axes"]:
            verdict = "ARMING_UNDERSAMPLED"
            eligible = False
        else:
            verdict = "ZERO_LIVE_ARMED_LATENT"
            eligible = False

        diag = (
            f"[{verdict}] enumerated={len(instances)} live instances: "
            f"armed_now={armed_count}, cadence_armed={cadence_count}, "
            f"drivable_unpriv={drivable_count}, undersampled={undersampled_count}, "
            f"unsampled_axes={scope['unsampled_axes']}, "
            f"armed_tvl=${armed_tvl:,.2f}, setup_unpriv={setup_unpriv}, "
            f"blockers={priv_blockers} -> payable_live_eligible={eligible}"
        )
        return Wall3ReachabilityReport(
            finding_id=finding_id,
            total_live_instances=len(instances),
            currently_armed_instances=armed_count,
            unprivileged_drivable_instances=drivable_count,
            total_armed_tvl_usd=armed_tvl,
            setup_path_unprivileged=setup_unpriv,
            privileged_setup_blockers=priv_blockers,
            payable_live_eligible=eligible,
            verdict=verdict,
            cadence_armed_instances=cadence_count,
            undersampled_instances=undersampled_count,
            coverage=scope,
            instance_breakdown=breakdown,
            diagnostics=diag,
        )


# ============================================================================
# 2. Upgrade #23 — Live Liquidity-Aware Profitability Oracle
# ============================================================================

@dataclass
class LiquidityPool:
    """Hydrated live DEX pool reserve curve."""
    pool_id: str
    curve_type: str  # "UNIV2" | "UNIV3_LOCAL_TICK" | "STABLESWAP"
    reserve_in: float
    reserve_out: float
    fee_bps: float = 30.0
    price_out_usd: float = 1.0
    price_in_usd: float = 1.0
    amp_A: float = 100.0  # StableSwap amplification parameter A
    tick_liquidity_L: float = 0.0  # UniV3 virtual liquidity L (if UNIV3_LOCAL_TICK)
    sqrt_price_x: float = 1.0      # sqrt(reserve_out / reserve_in)

    def swap_out(self, amount_in: float) -> Tuple[float, float]:
        """Return `(amount_out, price_impact_bps)` for trading `amount_in` through this live pool."""
        if amount_in <= 0.0:
            return 0.0, 0.0
        eff_in = amount_in * (1.0 - self.fee_bps / 10000.0)
        ct = self.curve_type.upper()

        if ct == "UNIV2":
            if self.reserve_in <= 0.0 or self.reserve_out <= 0.0:
                return 0.0, 10000.0
            spot_rate = self.reserve_out / self.reserve_in
            out = (eff_in * self.reserve_out) / (self.reserve_in + eff_in)
            ideal_out = amount_in * spot_rate
            impact_bps = max(0.0, (1.0 - out / ideal_out) * 10000.0) if ideal_out > 0 else 10000.0
            return out, impact_bps

        if ct == "UNIV3_LOCAL_TICK":
            L = self.tick_liquidity_L if self.tick_liquidity_L > 0 else math.sqrt(max(1e-18, self.reserve_in * self.reserve_out))
            sp = self.sqrt_price_x if self.sqrt_price_x > 0 else math.sqrt(max(1e-18, self.reserve_out / max(1e-18, self.reserve_in)))
            # Exact UniV3 constant-L formula: dx = L * (1/sp_new - 1/sp) => sp_new = L / (L/sp + dx)
            # dy = L * (sp - sp_new)
            inv_sp_new = (1.0 / sp) + (eff_in / L)
            sp_new = 1.0 / inv_sp_new
            out = min(self.reserve_out, max(0.0, L * (sp - sp_new)))
            ideal_out = amount_in * (sp * sp)
            impact_bps = max(0.0, (1.0 - out / ideal_out) * 10000.0) if ideal_out > 0 else 10000.0
            return out, impact_bps

        if ct == "STABLESWAP":
            # Exact 2-coin Curve StableSwap invariant: 4 A (x + y) + D = 4 A D + D^3 / (4 x y)
            x0, y0, A = max(1e-9, self.reserve_in), max(1e-9, self.reserve_out), max(1.0, self.amp_A)
            D = self._stableswap_D(x0, y0, A)
            x1 = x0 + eff_in
            y1 = self._stableswap_y(x1, D, A)
            out = max(0.0, y0 - y1)
            impact_bps = max(0.0, (1.0 - out / amount_in) * 10000.0) if amount_in > 0 else 10000.0
            return out, impact_bps

        raise ValueError(f"Unsupported curve_type: {self.curve_type}")

    @staticmethod
    def _stableswap_D(x: float, y: float, A: float) -> float:
        S = x + y
        if S <= 0:
            return 0.0
        D = S
        Ann = 4.0 * A
        for _ in range(64):
            D_P = (D * D * D) / (4.0 * x * y)
            D_prev = D
            D = (Ann * S + 2.0 * D_P) * D / ((Ann - 1.0) * D + 3.0 * D_P)
            if abs(D - D_prev) <= 1e-9 * max(1.0, D):
                break
        return D

    @staticmethod
    def _stableswap_y(x: float, D: float, A: float) -> float:
        Ann = 4.0 * A
        c = (D * D * D) / (4.0 * x * Ann)
        b = x + D / Ann
        y = D
        for _ in range(64):
            y_prev = y
            y = (y * y + c) / (2.0 * y + b - D)
            if abs(y - y_prev) <= 1e-9 * max(1.0, y):
                break
        return y


@dataclass
class LiquidityProfitReport:
    gross_extracted_tokens: float
    gross_extracted_usd: float
    realized_exit_usd: float
    slippage_loss_usd: float
    price_impact_bps: float
    flash_fee_usd: float
    gas_cost_usd: float
    net_profit_usd: float
    is_profitable: bool
    is_material: bool
    diagnostics: str = ""


class LiveLiquidityOracle:
    """Converts raw extracted token quantities into realized USD net profit against real DEX depth."""

    def __init__(self, pools: Optional[Dict[str, LiquidityPool]] = None):
        self.pools: Dict[str, LiquidityPool] = dict(pools or {})

    def add_pool(self, pool: LiquidityPool) -> None:
        self.pools[pool.pool_id] = pool

    def evaluate_exit_profit(
        self,
        pool_id: str,
        gross_extracted_tokens: float,
        *,
        flash_loan_principal_usd: float = 0.0,
        flash_fee_bps: float = 0.0,
        gas_units: int = 450_000,
        gas_price_gwei: float = 15.0,
        eth_price_usd: float = 3000.0,
        materiality_floor_usd: float = 1000.0,
    ) -> LiquidityProfitReport:
        pool = self.pools[pool_id]
        gross_usd = gross_extracted_tokens * pool.price_in_usd
        out_tokens, impact_bps = pool.swap_out(gross_extracted_tokens)
        realized_usd = out_tokens * pool.price_out_usd
        slippage_usd = max(0.0, gross_usd - realized_usd)
        flash_fee_usd = flash_loan_principal_usd * (flash_fee_bps / 10000.0)
        gas_usd = (gas_units * gas_price_gwei * 1e-9) * eth_price_usd
        net_usd = realized_usd - flash_fee_usd - gas_usd
        diag = (
            f"pool={pool_id}({pool.curve_type}) gross=${gross_usd:,.2f} -> "
            f"realized=${realized_usd:,.2f} (impact={impact_bps:.1f}bps, slip=${slippage_usd:,.2f}), "
            f"flash_fee=${flash_fee_usd:,.2f}, gas=${gas_usd:,.2f} => net=${net_usd:,.2f}"
        )
        return LiquidityProfitReport(
            gross_extracted_tokens=gross_extracted_tokens,
            gross_extracted_usd=gross_usd,
            realized_exit_usd=realized_usd,
            slippage_loss_usd=slippage_usd,
            price_impact_bps=impact_bps,
            flash_fee_usd=flash_fee_usd,
            gas_cost_usd=gas_usd,
            net_profit_usd=net_usd,
            is_profitable=net_usd > 0.0,
            is_material=net_usd >= materiality_floor_usd,
            diagnostics=diag,
        )


# ============================================================================
# 3. Upgrade #24 — Flash-Loan Closure Relaxation
# ============================================================================

@dataclass
class FlashLoanProvider:
    name: str
    asset: str
    available_liquidity_usd: float
    fee_bps: float  # Morpho=0.0, Balancer=0.0, Maker=0.0, AaveV3=5.0


@dataclass
class FlashLoanClosureReport:
    capital_required_usd: float
    self_capital_usd: float
    borrowed_usd: float
    providers_used: List[Tuple[str, float, float]]  # (provider_name, borrowed_usd, fee_usd)
    total_flash_fee_usd: float
    feasible: bool
    repayment_covered: bool
    net_profit_after_repay_usd: float
    converted_theoretical_to_live: bool
    diagnostics: str = ""


class FlashLoanClosureOracle:
    """
    Upgrade #24: Mechanical relaxation of the capital constraint via atomic flash-loan
    closure ("any amount of any asset up to hydrated pool liquidity if repaid atomically").
    Greedily allocates cheapest-fee providers first (0 bps Morpho/Balancer before 5 bps Aave).
    """

    def __init__(self, providers: Optional[Sequence[FlashLoanProvider]] = None):
        self.providers: List[FlashLoanProvider] = list(providers or [
            FlashLoanProvider("MorphoBlue", "USDC", 150_000_000.0, 0.0),
            FlashLoanProvider("BalancerV2", "USDC", 80_000_000.0, 0.0),
            FlashLoanProvider("AaveV3", "USDC", 400_000_000.0, 5.0),
            FlashLoanProvider("MorphoBlue", "WETH", 250_000_000.0, 0.0),
            FlashLoanProvider("AaveV3", "WETH", 600_000_000.0, 5.0),
        ])

    def relax_capital_constraint(
        self,
        *,
        asset: str,
        capital_required_usd: float,
        gross_return_usd: float,
        self_capital_usd: float = 0.0,
        gas_cost_usd: float = 25.0,
    ) -> FlashLoanClosureReport:
        shortfall = max(0.0, capital_required_usd - self_capital_usd)
        matching = sorted(
            [p for p in self.providers if p.asset.upper() == asset.upper()],
            key=lambda p: p.fee_bps,
        )
        borrowed = 0.0
        total_fee = 0.0
        used: List[Tuple[str, float, float]] = []

        rem = shortfall
        for prov in matching:
            if rem <= 1e-9:
                break
            take = min(rem, prov.available_liquidity_usd)
            if take > 0:
                fee = take * (prov.fee_bps / 10000.0)
                used.append((prov.name, take, fee))
                borrowed += take
                total_fee += fee
                rem -= take

        feasible = rem <= 1e-6
        # Atomic repayment: gross_return_usd is net gain on top of returned principal, OR
        # caller passes total_cash_out - capital_required. Here gross_return_usd = gross gain above principal!
        net_after = gross_return_usd - total_fee - gas_cost_usd
        repay_ok = feasible and (net_after > 0.0)
        converted = (shortfall > 0.0) and repay_ok

        diag = (
            f"asset={asset} req=${capital_required_usd:,.2f} self=${self_capital_usd:,.2f} "
            f"borrowed=${borrowed:,.2f} fee=${total_fee:,.2f} net=${net_after:,.2f} "
            f"feasible={feasible} repay_ok={repay_ok}"
        )
        return FlashLoanClosureReport(
            capital_required_usd=capital_required_usd,
            self_capital_usd=self_capital_usd,
            borrowed_usd=borrowed,
            providers_used=used,
            total_flash_fee_usd=total_fee,
            feasible=feasible,
            repayment_covered=repay_ok,
            net_profit_after_repay_usd=net_after,
            converted_theoretical_to_live=converted,
            diagnostics=diag,
        )


# ============================================================================
# 4. Upgrade #9 — Attack as One Joint Constrained Optimization
# ============================================================================

@dataclass
class JointOptimizationResult:
    finding_id: str
    feasible_and_profitable: bool
    optimal_size_usd: float
    optimal_net_profit_usd: float
    optimal_gross_usd: float
    optimal_slippage_usd: float
    optimal_flash_fee_usd: float
    optimal_gas_usd: float
    wall3_report: Wall3ReachabilityReport
    flash_report: Optional[FlashLoanClosureReport] = None
    diagnostics: str = ""


class JointAttackOptimizer:
    """
    Upgrade #9: Solves jointly:
      maximize_u   NetPnL_USD(u)
      subject to   (Wall-3 unprivileged live reachability)
                   AND (flash-loan capital closure <= live lending liquidity)
                   AND (live DEX exit slippage curve)
                   AND (gas cost constraint)
    Both optimal sizing AND reachability certificate emerge from ONE joint solve!
    """

    @staticmethod
    def optimize(
        *,
        finding_id: str,
        wall3_report: Wall3ReachabilityReport,
        extraction_tokens_fn: Callable[[float], float],  # input capital_usd -> extracted tokens
        liquidity_oracle: LiveLiquidityOracle,
        exit_pool_id: str,
        flash_oracle: FlashLoanClosureOracle,
        borrow_asset: str = "USDC",
        self_capital_usd: float = 0.0,
        size_bounds_usd: Tuple[float, float] = (100.0, 50_000_000.0),
        gas_units: int = 500_000,
        gas_price_gwei: float = 15.0,
        eth_price_usd: float = 3000.0,
        grid_samples: int = 80,
    ) -> JointOptimizationResult:
        if not wall3_report.payable_live_eligible:
            return JointOptimizationResult(
                finding_id=finding_id,
                feasible_and_profitable=False,
                optimal_size_usd=0.0,
                optimal_net_profit_usd=0.0,
                optimal_gross_usd=0.0,
                optimal_slippage_usd=0.0,
                optimal_flash_fee_usd=0.0,
                optimal_gas_usd=0.0,
                wall3_report=wall3_report,
                diagnostics=f"INFEASIBLE: Wall-3 blocked ({wall3_report.verdict}): {wall3_report.diagnostics}",
            )

        lo, hi = max(1.0, size_bounds_usd[0]), max(size_bounds_usd[0] + 1.0, size_bounds_usd[1])
        # Cap upper search bound at total flash liquidity + self_capital
        max_cap = self_capital_usd + sum(
            p.available_liquidity_usd for p in flash_oracle.providers if p.asset.upper() == borrow_asset.upper()
        )
        hi = min(hi, max_cap)
        if hi <= lo:
            hi = lo * 2.0

        def eval_size(u: float) -> Tuple[float, LiquidityProfitReport, FlashLoanClosureReport]:
            raw_tokens = max(0.0, float(extraction_tokens_fn(u)))
            fl = flash_oracle.relax_capital_constraint(
                asset=borrow_asset,
                capital_required_usd=u,
                gross_return_usd=0.0,  # fee computed purely from borrowed amount
                self_capital_usd=self_capital_usd,
                gas_cost_usd=0.0,
            )
            eff_fee_bps = (fl.total_flash_fee_usd / fl.borrowed_usd * 10000.0) if fl.borrowed_usd > 0 else 0.0
            lp = liquidity_oracle.evaluate_exit_profit(
                exit_pool_id,
                raw_tokens,
                flash_loan_principal_usd=fl.borrowed_usd,
                flash_fee_bps=eff_fee_bps,
                gas_units=gas_units,
                gas_price_gwei=gas_price_gwei,
                eth_price_usd=eth_price_usd,
            )
            fl_final = flash_oracle.relax_capital_constraint(
                asset=borrow_asset,
                capital_required_usd=u,
                gross_return_usd=lp.realized_exit_usd,
                self_capital_usd=self_capital_usd,
                gas_cost_usd=lp.gas_cost_usd,
            )
            net = lp.net_profit_usd if fl_final.feasible else -1e18
            return net, lp, fl_final

        # Log-spaced global coarse scan (prevents missing interior optima across 6 orders of magnitude)
        log_lo, log_hi = math.log10(lo), math.log10(hi)
        candidates = [10.0 ** (log_lo + (log_hi - log_lo) * i / max(1, grid_samples - 1)) for i in range(grid_samples)]
        best_idx = 0
        best_tuple = eval_size(candidates[0])
        for idx, u in enumerate(candidates[1:], start=1):
            cur = eval_size(u)
            if cur[0] > best_tuple[0]:
                best_tuple = cur
                best_idx = idx

        # Local golden-section refinement around winning coarse bracket
        a = candidates[max(0, best_idx - 1)]
        b = candidates[min(len(candidates) - 1, best_idx + 1)]
        gr = (math.sqrt(5.0) - 1.0) / 2.0
        for _ in range(32):
            c = b - gr * (b - a)
            d = a + gr * (b - a)
            fc = eval_size(c)
            fd = eval_size(d)
            if fc[0] > fd[0]:
                b = d
                if fc[0] > best_tuple[0]:
                    best_tuple = fc
                    best_u = c
            else:
                a = c
                if fd[0] > best_tuple[0]:
                    best_tuple = fd
                    best_u = d

        u_star = 0.5 * (a + b)
        final_eval = eval_size(u_star)
        if final_eval[0] < best_tuple[0]:
            final_eval = best_tuple
            u_star = candidates[best_idx]

        net, lp, fl = final_eval
        ok = (net > 0.0) and fl.feasible and wall3_report.payable_live_eligible
        return JointOptimizationResult(
            finding_id=finding_id,
            feasible_and_profitable=ok,
            optimal_size_usd=round(u_star, 2),
            optimal_net_profit_usd=round(net, 2),
            optimal_gross_usd=round(lp.gross_extracted_usd, 2),
            optimal_slippage_usd=round(lp.slippage_loss_usd, 2),
            optimal_flash_fee_usd=round(lp.flash_fee_usd, 2),
            optimal_gas_usd=round(lp.gas_cost_usd, 2),
            wall3_report=wall3_report,
            flash_report=fl,
            diagnostics=(
                f"JointOpt[{finding_id}]: u*=${u_star:,.2f} => net=${net:,.2f} "
                f"(gross=${lp.gross_extracted_usd:,.2f}, slip=${lp.slippage_loss_usd:,.2f}, "
                f"flash=${lp.flash_fee_usd:,.2f}, gas=${lp.gas_cost_usd:,.2f}) | feasible={ok}"
            ),
        )


# ============================================================================
# 5. Upgrade #10 — Measure-Weighted Rounding Leaks ($/day expected leak)
# ============================================================================

@dataclass
class MeasureWeightedLeakReport:
    mechanism: str
    txs_per_day: float
    expected_leak_per_tx_usd: float
    expected_leak_usd_per_day: float
    annualized_leak_usd: float
    worst_bucket_leak_usd: float
    is_material_annual: bool
    diagnostics: str = ""


class MeasureWeightedLeakEstimator:
    """
    Upgrade #10: Integrates exact rounding defect functions over empirical transaction
    size & rate measures (rather than discarding per-tx dust when high volume makes it material).
    """

    @staticmethod
    def integrate_over_measure(
        mechanism: str,
        defect_usd_fn: Callable[[float], float],
        size_weight_histogram: Sequence[Tuple[float, float]],  # [(tx_size_usd, probability_weight), ...]
        *,
        txs_per_day: float,
        annual_materiality_usd: float = 50_000.0,
    ) -> MeasureWeightedLeakReport:
        total_w = sum(max(0.0, w) for _, w in size_weight_histogram)
        if total_w <= 0.0:
            raise ValueError("size_weight_histogram must have positive total weight")
        exp_per_tx = 0.0
        worst = 0.0
        for sz, w in size_weight_histogram:
            p = max(0.0, w) / total_w
            d = max(0.0, float(defect_usd_fn(sz)))
            exp_per_tx += p * d
            worst = max(worst, d)
        per_day = exp_per_tx * float(txs_per_day)
        annual = per_day * 365.0
        return MeasureWeightedLeakReport(
            mechanism=mechanism,
            txs_per_day=float(txs_per_day),
            expected_leak_per_tx_usd=exp_per_tx,
            expected_leak_usd_per_day=per_day,
            annualized_leak_usd=annual,
            worst_bucket_leak_usd=worst,
            is_material_annual=annual >= annual_materiality_usd,
            diagnostics=(
                f"[{mechanism}] E[leak/tx]=${exp_per_tx:,.4f} * {txs_per_day:,.1f} tx/day "
                f"= ${per_day:,.2f}/day (${annual:,.2f}/yr) | material={annual >= annual_materiality_usd}"
            ),
        )


# ============================================================================
# 6. Upgrade #17 — Governance / Parameter-Space Arming Map
# ============================================================================

@dataclass
class GovernanceParamAxis:
    name: str
    live_value: int
    min_value: int
    max_value: int
    unit: str = ""


@dataclass
class ParamArmingBoundary:
    axis_name: str
    live_value: int
    arming_threshold: Optional[int]
    direction: str  # "GEQ" | "LEQ" | "ALREADY_ARMED" | "NEVER_ARMED_IN_RANGE"
    distance_from_live: Optional[int]
    unit: str = ""
    human_summary: str = ""


@dataclass
class GovernanceArmingMapReport:
    finding_id: str
    armed_at_live: bool
    arming_boundaries: List[ParamArmingBoundary]
    joint_arming_witness: Optional[Dict[str, int]]
    deliverable_status: str  # "LIVE_ARMED" | "CONDITIONAL_GOVERNANCE_ARMING_MAP" | "UNARMABLE_IN_BOX"
    diagnostics: str = ""


class GovernanceParamArmingMap:
    """
    Upgrade #17: Computes exact governance/admin parameter boxes that arm a latent finding.
    Uses Z3 exact integer binary search per axis AND a joint multi-axis Z3 witness so latent
    findings become durable conditional deliverables ("arms iff fee_bps >= X").
    """

    @staticmethod
    def compute_arming_map(
        *,
        finding_id: str,
        axes: Sequence[GovernanceParamAxis],
        breach_predicate_builder: Callable[[Dict[str, z3.ArithRef]], z3.BoolRef],
        extra_constraints_builder: Optional[Callable[[Dict[str, z3.ArithRef]], List[z3.BoolRef]]] = None,
        timeout_ms: int = 3000,
    ) -> GovernanceArmingMapReport:
        z_vars = {ax.name: z3.Int(f"gov_{ax.name}") for ax in axes}
        breach = breach_predicate_builder(z_vars)
        extras = extra_constraints_builder(z_vars) if extra_constraints_builder else []

        def check_sat(constraints: Sequence[z3.BoolRef]) -> Tuple[bool, Optional[z3.ModelRef]]:
            s = z3.Solver()
            s.set("timeout", timeout_ms)
            for ax in axes:
                s.add(z_vars[ax.name] >= ax.min_value, z_vars[ax.name] <= ax.max_value)
            s.add(*extras, breach, *constraints)
            if s.check() == z3.sat:
                return True, s.model()
            return False, None

        # 1. Check live point
        live_ok, _ = check_sat([z_vars[ax.name] == ax.live_value for ax in axes])

        # 2. Check joint box feasibility
        joint_ok, joint_m = check_sat([])
        joint_witness = (
            {ax.name: joint_m.eval(z_vars[ax.name], model_completion=True).as_long() for ax in axes}
            if (joint_ok and joint_m is not None)
            else None
        )

        # 3. Compute exact 1D single-axis arming thresholds holding other axes at live_value
        boundaries: List[ParamArmingBoundary] = []
        for ax in axes:
            hold_others = [z_vars[o.name] == o.live_value for o in axes if o.name != ax.name]
            if live_ok:
                boundaries.append(
                    ParamArmingBoundary(
                        axis_name=ax.name,
                        live_value=ax.live_value,
                        arming_threshold=ax.live_value,
                        direction="ALREADY_ARMED",
                        distance_from_live=0,
                        unit=ax.unit,
                        human_summary=f"Already armed at live {ax.name}={ax.live_value}{ax.unit}",
                    )
                )
                continue

            # Search upward [live+1 .. max] for smallest threshold >= live
            up_sat, _ = check_sat(hold_others + [z_vars[ax.name] > ax.live_value])
            down_sat, _ = check_sat(hold_others + [z_vars[ax.name] < ax.live_value])

            if up_sat:
                lo, hi = ax.live_value + 1, ax.max_value
                ans = hi
                while lo <= hi:
                    mid = (lo + hi) // 2
                    ok, _ = check_sat(hold_others + [z_vars[ax.name] > ax.live_value, z_vars[ax.name] <= mid])
                    if ok:
                        ans = mid
                        hi = mid - 1
                    else:
                        lo = mid + 1
                boundaries.append(
                    ParamArmingBoundary(
                        axis_name=ax.name,
                        live_value=ax.live_value,
                        arming_threshold=ans,
                        direction="GEQ",
                        distance_from_live=ans - ax.live_value,
                        unit=ax.unit,
                        human_summary=f"Arms if governance raises {ax.name} from {ax.live_value} to >= {ans}{ax.unit}",
                    )
                )
            elif down_sat:
                lo, hi = ax.min_value, ax.live_value - 1
                ans = lo
                while lo <= hi:
                    mid = (lo + hi) // 2
                    ok, _ = check_sat(hold_others + [z_vars[ax.name] < ax.live_value, z_vars[ax.name] >= mid])
                    if ok:
                        ans = mid
                        lo = mid + 1
                    else:
                        hi = mid - 1
                boundaries.append(
                    ParamArmingBoundary(
                        axis_name=ax.name,
                        live_value=ax.live_value,
                        arming_threshold=ans,
                        direction="LEQ",
                        distance_from_live=ax.live_value - ans,
                        unit=ax.unit,
                        human_summary=f"Arms if governance lowers {ax.name} from {ax.live_value} to <= {ans}{ax.unit}",
                    )
                )
            else:
                boundaries.append(
                    ParamArmingBoundary(
                        axis_name=ax.name,
                        live_value=ax.live_value,
                        arming_threshold=None,
                        direction="NEVER_ARMED_IN_RANGE",
                        distance_from_live=None,
                        unit=ax.unit,
                        human_summary=f"{ax.name} alone cannot arm in [{ax.min_value}, {ax.max_value}]",
                    )
                )

        if live_ok:
            status = "LIVE_ARMED"
        elif joint_ok:
            status = "CONDITIONAL_GOVERNANCE_ARMING_MAP"
        else:
            status = "UNARMABLE_IN_BOX"

        return GovernanceArmingMapReport(
            finding_id=finding_id,
            armed_at_live=live_ok,
            arming_boundaries=boundaries,
            joint_arming_witness=joint_witness,
            deliverable_status=status,
            diagnostics=f"[{status}] live_armed={live_ok} joint_witness={joint_witness}",
        )


# ============================================================================
# Derived instance enumeration + setup-privilege classification (honest grounding)
# ============================================================================

@dataclass(frozen=True)
class GuardEvidence:
    """Bytecode/trace-derived access-control structure of ONE setup function.

    Produced by the lifter (which require()s on msg.sender are on the path, and which
    role the compared address holds per the proxy's admin/owner/manager slots), so the
    setup-path privilege is DERIVED, not hand-labeled on a SetupStep.
    """
    function_sig: str
    contract: str = ""
    has_sender_eq_owner_require: bool = False
    has_sender_eq_manager_require: bool = False
    has_sender_eq_governance_require: bool = False
    has_role_modifier: bool = False
    has_sender_eq_counterparty_require: bool = False   # e.g. require(msg.sender == borrower)
    only_block_timestamp_or_number_drift: bool = False  # pure accrual, zero privileged tx
    any_eoa_callable: bool = False


def classify_caller_role_from_guards(ev: GuardEvidence) -> SetupStep:
    """Derive the SetupStep caller_role from guard structure instead of trusting a label.

    This directly fixes the ARB-01 mislabel: a step that requires `msg.sender == borrower`
    (a counterparty) or `== manager` is NOT autonomous permissionless drift, so it must
    block `payable_live_eligible`.
    """
    if ev.only_block_timestamp_or_number_drift and not (
        ev.has_sender_eq_owner_require
        or ev.has_sender_eq_manager_require
        or ev.has_sender_eq_governance_require
        or ev.has_role_modifier
        or ev.has_sender_eq_counterparty_require
    ):
        return SetupStep(ev.function_sig, "UNPRIVILEGED_EOA", contract=ev.contract,
                         is_autonomous_drift=True, description="pure block.timestamp/number accrual")
    if ev.has_sender_eq_owner_require:
        role = "OWNER"
    elif ev.has_sender_eq_governance_require:
        role = "GOVERNANCE"
    elif ev.has_sender_eq_manager_require or ev.has_role_modifier:
        role = "MANAGER"
    elif ev.has_sender_eq_counterparty_require:
        role = "COUNTERPARTY"
    elif ev.any_eoa_callable:
        role = "UNPRIVILEGED_EOA"
    else:
        # No positive evidence of an open entrypoint -> treat as restricted, not autonomous.
        role = "KEEPER_RESTRICTED"
    return SetupStep(ev.function_sig, role, contract=ev.contract, is_autonomous_drift=False,
                     description=f"derived from guard structure of {ev.function_sig}")


def _sole_address_in_log(log: Dict[str, Any]) -> str:
    """Return the only address in a deployment log; raise if the choice would be a guess."""
    data = log.get("data", "0x")[2:]
    words = [t[2:] for t in log.get("topics", [])[1:]] + [data[i:i + 64] for i in range(0, len(data), 64)]
    # A small integer (an index, a fee) also has 12 leading zero bytes, so require a large value.
    found = {w[-40:] for w in words if len(w) == 64 and int(w[:24], 16) == 0 and int(w, 16) >= 1 << 96}
    if len(found) != 1:
        raise ValueError(
            f"deployment log contains {len(found)} possible addresses; pass instance_address_from_log to pick the instance"
        )
    return "0x" + found.pop()


def _rpc(rpc_url: str, method: str, params: List[Any], timeout_s: float) -> Any:
    payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode("utf-8")
    req = urllib.request.Request(rpc_url, data=payload, headers={"Content-Type": "application/json"})
    for attempt in range(6):
        try:
            with urllib.request.urlopen(req, timeout=timeout_s) as resp:
                out = json.loads(resp.read().decode("utf-8"))
            break
        except urllib.error.HTTPError as exc:
            if exc.code == 429 and attempt < 5:
                time.sleep(0.5 * 2**attempt)
                continue
            # Providers explain range and plan limits in the body, which HTTPError hides.
            raise RuntimeError(f"{method} HTTP {exc.code}: {exc.read().decode('utf-8', 'replace')[:500]}") from None
    if "error" in out:
        raise RuntimeError(f"{method} error: {out['error']}")
    return out.get("result")


def _block_number(rpc_url: str, block: Any, timeout_s: float) -> int:
    """Resolve an int, a hex string, or a tag such as "latest" or "finalized" to a block number."""
    if isinstance(block, int):
        return block
    if block.startswith("0x"):
        return int(block, 16)
    if block == "latest":
        return int(_rpc(rpc_url, "eth_blockNumber", [], timeout_s), 16)
    header = _rpc(rpc_url, "eth_getBlockByNumber", [block, False], timeout_s)
    if not header:
        raise RuntimeError(f"RPC returned no block for {block!r}")
    return int(header["number"], 16)


def enumerate_live_instances_via_logs(
    rpc_url: str,
    factory_address: str,
    deployment_event_topic0: str,
    *,
    from_block: int = 0,
    to_block: str = "latest",
    instance_address_from_log: Optional[Callable[[Dict[str, Any]], str]] = None,
    hydrate_state: Optional[Callable[[str], Dict[str, Any]]] = None,
    tvl_from_state: Optional[Callable[[Dict[str, Any]], float]] = None,
    protocol: str = "",
    max_logs: int = 100000,
    max_block_span: Optional[int] = None,
    timeout_s: float = 20.0,
) -> List[DeployedInstanceState]:
    """Enumerate EVERY deployed instance by reading the factory's deployment logs read-only
    (`eth_getLogs`), rather than extrapolating from one hydrated instance (the ARB-01 miss).

    `instance_address_from_log` extracts the new instance address from a log. The default only
    works when the log holds a single address and raises otherwise. `max_block_span` splits the
    range into requests of at most that many blocks, for providers that cap it. More than
    `max_logs` logs raises, because a partial list would look complete. `hydrate_state` pulls each instance's live
    getters read-only. Strictly Wall-1: zero writes, zero tx broadcast.
    """
    extract = instance_address_from_log or _sole_address_in_log
    query = {"address": factory_address, "topics": [deployment_event_topic0]}
    if max_block_span is None:
        ranges = [(hex(from_block) if isinstance(from_block, int) else from_block, to_block)]
    else:
        if max_block_span < 1:
            raise ValueError("max_block_span must be at least 1")
        start = _block_number(rpc_url, from_block, timeout_s)
        end = _block_number(rpc_url, to_block, timeout_s)
        ranges = (
            (hex(lo), hex(min(lo + max_block_span - 1, end)))
            for lo in range(start, end + 1, max_block_span)
        )
    logs: List[Dict[str, Any]] = []
    for lo, hi in ranges:
        logs.extend(_rpc(rpc_url, "eth_getLogs", [{**query, "fromBlock": lo, "toBlock": hi}], timeout_s) or [])
        if len(logs) > max_logs:
            raise RuntimeError(f"more than max_logs={max_logs} deployment logs; raise the limit to enumerate all of them")

    instances: List[DeployedInstanceState] = []
    seen: set = set()
    for i, log in enumerate(logs):
        addr = extract(log).lower()
        if addr in seen:
            continue
        seen.add(addr)
        state = hydrate_state(addr) if hydrate_state else {}
        tvl = float(tvl_from_state(state)) if tvl_from_state else 0.0
        instances.append(DeployedInstanceState(
            instance_id=f"{protocol or 'inst'}-{i}", address=addr, protocol=protocol,
            tvl_usd=tvl, state=state, metadata={"deploy_log_index": i},
        ))
    return instances


def mine_arming_onsets_via_logs(
    rpc_url: str,
    instance_address: str,
    arming_event_topic0: str,
    *,
    from_block: int = 0,
    to_block: str = "latest",
    max_logs: int = 100000,
    max_block_span: Optional[int] = None,
    timeout_s: float = 20.0,
) -> List[int]:
    """Read-only recover the block timestamps at which an instance became armed, from its
    historical arming logs (e.g. `AuctionKicked`). This is what lets `reconstruct_arming_cadence`
    decide a time-windowed arming that a single-block read can neither confirm nor refute.

    Strictly Wall-1: `eth_getLogs` + `eth_getBlockByNumber`, zero writes, zero tx broadcast.
    """
    query = {"address": instance_address, "topics": [arming_event_topic0]}
    if max_block_span is None:
        ranges = [(hex(from_block) if isinstance(from_block, int) else from_block, to_block)]
    else:
        if max_block_span < 1:
            raise ValueError("max_block_span must be at least 1")
        start = _block_number(rpc_url, from_block, timeout_s)
        end = _block_number(rpc_url, to_block, timeout_s)
        ranges = (
            (hex(lo), hex(min(lo + max_block_span - 1, end)))
            for lo in range(start, end + 1, max_block_span)
        )
    logs: List[Dict[str, Any]] = []
    for lo, hi in ranges:
        logs.extend(_rpc(rpc_url, "eth_getLogs", [{**query, "fromBlock": lo, "toBlock": hi}], timeout_s) or [])
        if len(logs) > max_logs:
            raise RuntimeError(f"more than max_logs={max_logs} arming logs; raise the limit to enumerate all of them")

    ts_by_block: Dict[int, int] = {}
    onsets: List[int] = []
    for log in logs:
        bn = int(log["blockNumber"], 16)
        if bn not in ts_by_block:
            header = _rpc(rpc_url, "eth_getBlockByNumber", [hex(bn), False], timeout_s)
            if not header:
                raise RuntimeError(f"RPC returned no block for {bn}")
            ts_by_block[bn] = int(header["timestamp"], 16)
        onsets.append(ts_by_block[bn])
    return sorted(onsets)


def cadence_from_logs(
    rpc_url: str,
    instance_id: str,
    instance_address: str,
    arming_event_topic0: str,
    *,
    armed_window_s: float,
    from_block: int = 0,
    to_block: str = "latest",
    now_ts: Optional[int] = None,
    max_block_span: Optional[int] = None,
    timeout_s: float = 20.0,
    min_onsets_for_recurring: int = 3,
    max_period_cv: float = 0.5,
) -> ArmingCadenceReport:
    """End-to-end read-only cadence reconstruction: mine arming onsets from logs, then classify."""
    onsets = mine_arming_onsets_via_logs(
        rpc_url, instance_address, arming_event_topic0,
        from_block=from_block, to_block=to_block,
        max_block_span=max_block_span, timeout_s=timeout_s,
    )
    if now_ts is None:
        header = _rpc(rpc_url, "eth_getBlockByNumber", ["latest", False], timeout_s)
        if not header:
            raise RuntimeError("RPC returned no block for 'latest'")
        now_ts = int(header["timestamp"], 16)
    start = _block_number(rpc_url, from_block, timeout_s)
    first = _rpc(rpc_url, "eth_getBlockByNumber", [hex(start), False], timeout_s)
    if not first:
        raise RuntimeError(f"RPC returned no block for {start}")
    end = _rpc(rpc_url, "eth_getBlockByNumber", [hex(_block_number(rpc_url, to_block, timeout_s)), False], timeout_s)
    if not end:
        raise RuntimeError(f"RPC returned no block for {to_block!r}")
    start_ts = int(first["timestamp"], 16)
    rep = reconstruct_arming_cadence(
        instance_id, onsets, armed_window_s=armed_window_s, now_ts=now_ts, history_start_ts=start_ts,
        min_onsets_for_recurring=min_onsets_for_recurring, max_period_cv=max_period_cv,
    )
    # Logs were only read up to `to_block`, which may be well before now.
    rep.history_span_s = float(max(0, int(end["timestamp"], 16) - start_ts))
    return rep
