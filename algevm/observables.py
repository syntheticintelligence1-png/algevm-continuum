"""
algevm.observables — Layer L2: Automatic Economic Observable Synthesis.

Synthesizes canonical protocol economic observables (TotalAssets, TotalSupply,
SharePrice/ExchangeRate, NAV, TotalDebt, CollateralValue, HealthFactor,
ProtocolSolvency, VirtualPrice/K-Invariant, AttackerNetPnL, VictimPrincipalLoss,
PendingQueueLiability) directly from contract ABIs, storage schemas, or token
ledgers so L1 trace mining, Phase-I holonomy/equivalence, and Phase-III
grounding share one unified economic vocabulary.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from fractions import Fraction
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple


@dataclass(frozen=True)
class EconomicObservable:
    """Canonical economic quantity over protocol state."""
    name: str
    kind: str  # "ASSETS" | "LIABILITIES" | "SOLVENCY" | "PRICE" | "PNL" | "INVARIANT" | "HEALTH" | "QUEUE"
    unit: str  # "USD" | "TOKEN" | "RAY" | "WAD" | "SHARES" | "RATIO"
    description: str
    source_selectors: Tuple[str, ...] = ()
    source_slots: Tuple[str, ...] = ()
    evaluator: Optional[Callable[[Dict[str, Any]], Any]] = field(default=None, compare=False, hash=False)

    def evaluate(self, state: Dict[str, Any]) -> Any:
        if self.evaluator is None:
            raise ValueError(f"Observable {self.name!r} has no bound evaluator")
        return self.evaluator(state)


# Canonical ABI selector heuristics for auto-discovery across ERC-4626, AMMs, Lending, Vaults, Queues
_OBSERVABLE_PATTERNS: List[Tuple[str, str, str, Tuple[str, ...], str]] = [
    ("total_assets", "ASSETS", "TOKEN", ("totalAssets()", "calcGav()", "getManagedAssets()", "getTotalAssets()"), "Gross protocol assets under management"),
    ("total_supply", "LIABILITIES", "SHARES", ("totalSupply()", "totalShares()", "getTotalSupply()"), "Total outstanding claim shares"),
    ("total_debt", "LIABILITIES", "TOKEN", ("totalBorrows()", "totalDebt()", "getDebtAssets()", "debtOf(address)", "maxRepay()"), "Aggregate protocol or position debt"),
    ("cash_liquidity", "ASSETS", "TOKEN", ("cash()", "availableLiquidity()", "getCash()", "idleAssets()"), "Immediately withdrawable cash reserves"),
    ("share_price", "PRICE", "WAD", ("convertToAssets(uint256)", "calcGrossShareValue()", "getSharePrice()", "pricePerShare()", "exchangeRateStored()", "getRate()"), "Redemption price per share"),
    ("virtual_price", "INVARIANT", "WAD", ("get_virtual_price()", "getVirtualPrice()", "getRate()"), "AMM invariant virtual price"),
    ("reserves", "ASSETS", "TOKEN", ("getReserves()", "getCollateralReserves(", "getDebtReserves(", "getPoolTokens(bytes32)"), "Pool reserves tuple"),
    ("health_factor", "HEALTH", "WAD", ("getUserAccountData(address)", "accountLiquidity(address,bool)", "healthFactor(address)", "canLiquidate()"), "Collateralization / liquidation health metric"),
    ("pending_queue", "QUEUE", "SHARES", ("pendingRedemptions()", "totalPendingShares()", "queueLength()", "withdrawalQueue()"), "Queued asynchronous redemption/settlement liabilities"),
]


class ObservableRegistry:
    """
    Holds and auto-synthesizes a protocol's Layer-L2 economic observable basis.
    Automatically appends derived conservation laws:
      - protocol_solvency = total_assets - total_liabilities
      - attacker_net_pnl  = sum_t price_t * (bal_post[attacker, t] - bal_pre[attacker, t])
      - victim_principal_loss = max(0, sum_{v in victims} (equity_pre[v] - equity_post[v]))
    """

    def __init__(self, protocol_name: str = "protocol"):
        self.protocol_name = protocol_name
        self._obs: Dict[str, EconomicObservable] = {}

    def register(self, obs: EconomicObservable) -> EconomicObservable:
        self._obs[obs.name] = obs
        return obs

    def get(self, name: str) -> EconomicObservable:
        return self._obs[name]

    def all(self) -> List[EconomicObservable]:
        return list(self._obs.values())

    def names(self) -> List[str]:
        return list(self._obs.keys())

    def by_kind(self, kind: str) -> List[EconomicObservable]:
        return [o for o in self._obs.values() if o.kind == kind]

    def discover_from_signatures(
        self,
        contract_signatures: Dict[str, Sequence[str]],
    ) -> List[EconomicObservable]:
        """
        Automatically mines canonical Layer-L2 economic observables from a map of
        `{contract_name: [function_signature, ...]}`.
        """
        discovered: List[EconomicObservable] = []
        for obs_base, kind, unit, patterns, desc in _OBSERVABLE_PATTERNS:
            matched: List[str] = []
            for cname, sigs in contract_signatures.items():
                for sig in sigs:
                    for pat in patterns:
                        if sig == pat or sig.startswith(pat):
                            matched.append(f"{cname}.{sig}")
                            break
            if matched:
                obs = EconomicObservable(
                    name=obs_base,
                    kind=kind,
                    unit=unit,
                    description=desc,
                    source_selectors=tuple(sorted(set(matched))),
                )
                self.register(obs)
                discovered.append(obs)

        # Synthesize derived conservation observables whenever assets & liabilities coexist
        if "total_assets" in self._obs and ("total_debt" in self._obs or "total_supply" in self._obs):
            liab_key = "total_debt" if "total_debt" in self._obs else "total_supply"
            solv = EconomicObservable(
                name="protocol_solvency",
                kind="SOLVENCY",
                unit="TOKEN",
                description=f"Derived conservation observable: total_assets - {liab_key}",
                source_selectors=self._obs["total_assets"].source_selectors + self._obs[liab_key].source_selectors,
                evaluator=lambda st, lk=liab_key: st.get("total_assets", 0) - st.get(lk, 0),
            )
            self.register(solv)
            discovered.append(solv)

        if "total_assets" in self._obs and "total_supply" in self._obs and "implied_nav_per_share" not in self._obs:
            nav = EconomicObservable(
                name="implied_nav_per_share",
                kind="PRICE",
                unit="WAD",
                description="Derived exact rational NAV per share: total_assets / total_supply",
                source_selectors=self._obs["total_assets"].source_selectors + self._obs["total_supply"].source_selectors,
                evaluator=lambda st: Fraction(st["total_assets"], st["total_supply"]) if st.get("total_supply", 0) > 0 else Fraction(0),
            )
            self.register(nav)
            discovered.append(nav)

        return discovered

    def bind_pnl_and_victim_observables(
        self,
        token_prices_usd: Dict[str, Fraction],
        attacker_prefix: str = "att_",
        victim_prefix: str = "vic_",
    ) -> Tuple[EconomicObservable, EconomicObservable]:
        """
        Binds exact multi-token USD-denominated Attacker Net P&L and Victim Principal Loss
        evaluators for Phase-I holonomy and Phase-III constrained optimization.
        """
        prices = {k: Fraction(v) for k, v in token_prices_usd.items()}

        def _eval_att_wealth(st: Dict[str, Any]) -> Fraction:
            tot = Fraction(0)
            for tok, px in prices.items():
                key = f"{attacker_prefix}{tok}"
                if key in st:
                    tot += Fraction(st[key]) * px
            return tot

        def _eval_vic_wealth(st: Dict[str, Any]) -> Fraction:
            tot = Fraction(0)
            for tok, px in prices.items():
                key = f"{victim_prefix}{tok}"
                if key in st:
                    tot += Fraction(st[key]) * px
            return tot

        att_obs = self.register(EconomicObservable(
            name="attacker_wealth_usd",
            kind="PNL",
            unit="USD",
            description="Multi-token USD-weighted attacker net wealth",
            evaluator=_eval_att_wealth,
        ))
        vic_obs = self.register(EconomicObservable(
            name="victim_wealth_usd",
            kind="PNL",
            unit="USD",
            description="Multi-token USD-weighted victim principal equity",
            evaluator=_eval_vic_wealth,
        ))
        return att_obs, vic_obs

    def evaluate_all(self, state: Dict[str, Any]) -> Dict[str, Any]:
        out: Dict[str, Any] = {}
        for name, obs in self._obs.items():
            if obs.evaluator is not None:
                out[name] = obs.evaluate(state)
            elif name in state:
                out[name] = state[name]
        return out

    def find_redundant_observable_pairs(self) -> List[Tuple[str, str, str]]:
        """
        Identifies pairs of observables / selectors that compute the SAME economic
        quantity via >=2 independent code paths (feeds #21 Redundant-Computation Equivalence).
        """
        pairs: List[Tuple[str, str, str]] = []
        # 1. Multiple selectors inside the same observable
        for name, obs in self._obs.items():
            sels = list(obs.source_selectors)
            for i in range(len(sels)):
                for j in range(i + 1, len(sels)):
                    pairs.append((name, sels[i], sels[j]))
        # 2. Explicit share_price vs derived implied_nav_per_share
        if "share_price" in self._obs and "implied_nav_per_share" in self._obs:
            for sel in self._obs["share_price"].source_selectors:
                pairs.append(("nav_vs_quoted_share_price", sel, "derived:total_assets/total_supply"))
        return pairs
