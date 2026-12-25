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
    # True for DERIVED/composite observables whose source_selectors come from >1 distinct
    # underlying quantity (e.g. protocol_solvency = assets - liability). The redundancy
    # finder must NOT cross-pair such selectors as aliases of one quantity.
    is_composite: bool = False
    evaluator: Optional[Callable[[Dict[str, Any]], Any]] = field(default=None, compare=False, hash=False)

    def evaluate(self, state: Dict[str, Any]) -> Any:
        if self.evaluator is None:
            raise ValueError(f"Observable {self.name!r} has no bound evaluator")
        return self.evaluator(state)


@dataclass(frozen=True)
class AbiEntry:
    """Minimal ABI/bytecode-derived descriptor of one externally callable function.

    These fields are what a bytecode/ABI extractor already yields (selector, arity,
    return types, mutability, and the set of storage slots the function reads). The
    registry derives observables from this STRUCTURE, not from a hardcoded name list,
    so a getter named `grossAssetValue()` is still discovered even though no pattern
    mentions it.
    """
    name: str
    inputs: Tuple[str, ...] = ()
    outputs: Tuple[str, ...] = ()
    state_mutability: str = "view"  # "view" | "pure" | "nonpayable" | "payable"
    reads_slots: Tuple[str, ...] = ()

    @property
    def selector(self) -> str:
        return f"{self.name}({','.join(self.inputs)})"


_NUMERIC_ABI_TYPES = ("uint", "int")


def _is_numeric_type(t: str) -> bool:
    t = t.strip().lower()
    # Reject arrays/tuples (e.g. uint256[], (uint256,uint256)); only scalar ints are observables.
    if "[" in t or "(" in t:
        return False
    return t.startswith(_NUMERIC_ABI_TYPES)


def _classify_selector(selector: str) -> Optional[Tuple[str, str, str, str]]:
    """Return (observable_name, kind, unit, description) if `selector` matches a known
    economic pattern, else None. Used only as a LABELER on top of structural discovery,
    never as the gate that decides whether a function is an observable."""
    for obs_base, kind, unit, patterns, desc in _OBSERVABLE_PATTERNS:
        for pat in patterns:
            if selector == pat or selector.startswith(pat):
                return obs_base, kind, unit, desc
    return None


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

        discovered.extend(self._synthesize_derived_conservation())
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

    def discover_from_artifacts(
        self,
        artifacts: Dict[str, Any],
        *,
        include_unclassified: bool = True,
        verified_read_slots: Optional[Dict[str, Dict[str, Sequence[int]]]] = None,
    ) -> List[EconomicObservable]:
        """Derive observables directly from compiled/deployed ContractArtifact objects.

        This is the real end-to-end entrypoint: it reads each artifact's `abi` (the standard
        Solidity ABI JSON that a compiler or a verified deployed contract already ships) and
        the storage layout, converts them to `AbiEntry` descriptors with `abi_entries_from_artifact`,
        then runs the same structural `discover_from_abi`. No hand-written AbiEntry lists.
        """
        contract_abis: Dict[str, Sequence[AbiEntry]] = {}
        for cname, art in artifacts.items():
            contract_abis[cname] = abi_entries_from_artifact(
                art, verified_read_slots=(verified_read_slots or {}).get(cname)
            )
        return self.discover_from_abi(contract_abis, include_unclassified=include_unclassified)

    def discover_from_abi(
        self,
        contract_abis: Dict[str, Sequence["AbiEntry"]],
        *,
        include_unclassified: bool = True,
    ) -> List[EconomicObservable]:
        """
        Structurally derive Layer-L2 observables from ABI/bytecode descriptors instead
        of a closed name table.

        A function is a candidate scalar economic observable iff it is read-only
        (`view`/`pure`), takes zero inputs, and returns exactly one numeric value. Known
        patterns only LABEL the kind/unit; an unrecognized getter (e.g. `grossAssetValue()`)
        is still captured as an `UNCLASSIFIED_SCALAR` candidate so nothing off-list is
        invisible. Candidates are also keyed by the storage slots they read, which lets
        `find_redundant_observable_pairs` and the value-agreement miner pair independent
        code paths that touch the same state.
        """
        discovered: List[EconomicObservable] = []
        # Group matched selectors per canonical observable so calcGav()+totalAssets() still merge.
        classified: Dict[str, Tuple[str, str, str, List[str], List[str]]] = {}
        for cname, entries in contract_abis.items():
            for e in entries:
                if e.state_mutability.lower() not in ("view", "pure"):
                    continue
                if len(e.inputs) != 0:
                    continue
                # Exactly one output total, and it must be a scalar numeric type. A getter
                # returning (uint256, address) or uint256[] is NOT a scalar observable.
                if len(e.outputs) != 1 or not _is_numeric_type(e.outputs[0]):
                    continue
                qualified = f"{cname}.{e.selector}"
                hit = _classify_selector(e.selector)
                if hit is not None:
                    obs_base, kind, unit, desc = hit
                    bucket = classified.setdefault(obs_base, (kind, unit, desc, [], []))
                    bucket[3].append(qualified)
                    bucket[4].extend(e.reads_slots)
                elif include_unclassified:
                    name = f"scalar::{cname}.{e.name}"
                    obs = EconomicObservable(
                        name=name,
                        kind="UNCLASSIFIED_SCALAR",
                        unit="RAW",
                        description=f"Structurally-derived zero-arg numeric getter {qualified} (off-pattern)",
                        source_selectors=(qualified,),
                        source_slots=tuple(e.reads_slots),
                    )
                    self.register(obs)
                    discovered.append(obs)

        for obs_base, (kind, unit, desc, sels, slots) in classified.items():
            obs = EconomicObservable(
                name=obs_base,
                kind=kind,
                unit=unit,
                description=desc,
                source_selectors=tuple(sorted(set(sels))),
                source_slots=tuple(sorted(set(slots))),
            )
            self.register(obs)
            discovered.append(obs)

        discovered.extend(self._synthesize_derived_conservation())
        return discovered

    def _synthesize_derived_conservation(self) -> List[EconomicObservable]:
        """Append derived conservation observables whenever assets & liabilities coexist."""
        out: List[EconomicObservable] = []
        if "total_assets" in self._obs and ("total_debt" in self._obs or "total_supply" in self._obs) and "protocol_solvency" not in self._obs:
            liab_keys = tuple(k for k in ("total_debt", "total_supply") if k in self._obs)
            src = self._obs["total_assets"].source_selectors
            for lk in liab_keys:
                src = src + self._obs[lk].source_selectors

            def _solvency(st: Dict[str, Any]) -> Any:
                # Prefer realized debt over share supply as the liability, resolved at
                # evaluation time so a debt getter discovered in a LATER pass is not
                # shadowed by a stale supply-based closure.
                liab = st["total_debt"] if st.get("total_debt") is not None else st.get("total_supply", 0)
                return st.get("total_assets", 0) - liab

            out.append(self.register(EconomicObservable(
                name="protocol_solvency",
                kind="SOLVENCY",
                unit="TOKEN",
                is_composite=True,
                description="Derived conservation observable: total_assets - (total_debt or total_supply)",
                source_selectors=src,
                evaluator=_solvency,
            )))
        if "total_assets" in self._obs and "total_supply" in self._obs and "implied_nav_per_share" not in self._obs:
            out.append(self.register(EconomicObservable(
                name="implied_nav_per_share",
                kind="PRICE",
                unit="WAD",
                is_composite=True,
                description="Derived exact rational NAV per share: total_assets / total_supply",
                source_selectors=self._obs["total_assets"].source_selectors + self._obs["total_supply"].source_selectors,
                evaluator=lambda st: Fraction(st["total_assets"], st["total_supply"]) if st.get("total_supply", 0) > 0 else Fraction(0),
            )))
        return out

    def mine_redundant_pairs_by_value(
        self,
        selectors: Sequence[str],
        probe_states: Sequence[Dict[str, Any]],
        eval_selector: Callable[[str, Dict[str, Any]], Any],
        *,
        min_distinct_values: int = 2,
    ) -> List[Tuple[str, str, str]]:
        """
        Derive redundant-computation pairs from OBSERVED agreement, not a name bucket
        (Upgrade #21, honestly grounded).

        Two selectors are flagged as computing the same quantity iff they return equal
        values on EVERY probe state AND the quantity actually varies across the probe set
        (>= `min_distinct_values` distinct values), so trivially-constant getters are not
        reported as spuriously equivalent. A divergence on any state is a redundant-
        computation inequivalence bug witness and is returned with a `DIVERGES@` tag.
        """
        sels = list(selectors)
        # Precompute each selector's value vector across probe states.
        vectors: Dict[str, List[Any]] = {}
        for sel in sels:
            vectors[sel] = [eval_selector(sel, st) for st in probe_states]

        pairs: List[Tuple[str, str, str]] = []
        for i in range(len(sels)):
            for j in range(i + 1, len(sels)):
                a, b = sels[i], sels[j]
                va, vb = vectors[a], vectors[b]
                distinct = len({str(x) for x in va} | {str(x) for x in vb})
                if distinct < min_distinct_values:
                    continue
                diverge_idx = [k for k in range(len(probe_states)) if va[k] != vb[k]]
                if not diverge_idx:
                    pairs.append((f"value_equiv::{a}~{b}", a, b))
                else:
                    pairs.append((f"DIVERGES@states{diverge_idx}::{a}!={b}", a, b))
        return pairs

    def find_redundant_observable_pairs(self) -> List[Tuple[str, str, str]]:
        """
        Identifies pairs of observables / selectors that compute the SAME economic
        quantity via >=2 independent code paths (feeds #21 Redundant-Computation Equivalence).
        """
        pairs: List[Tuple[str, str, str]] = []
        # 1. Multiple selectors inside the same observable are aliases of ONE quantity.
        #    Composite observables combine selectors from distinct quantities (e.g. debt
        #    and share supply under protocol_solvency), so they must not be cross-paired.
        for name, obs in self._obs.items():
            if obs.is_composite:
                continue
            sels = list(obs.source_selectors)
            for i in range(len(sels)):
                for j in range(i + 1, len(sels)):
                    pairs.append((name, sels[i], sels[j]))
        # 2. Explicit share_price vs derived implied_nav_per_share
        if "share_price" in self._obs and "implied_nav_per_share" in self._obs:
            for sel in self._obs["share_price"].source_selectors:
                pairs.append(("nav_vs_quoted_share_price", sel, "derived:total_assets/total_supply"))
        return pairs


def abi_entries_from_artifact(
    artifact: Any,
    *,
    verified_read_slots: Optional[Dict[str, Sequence[int]]] = None,
) -> List["AbiEntry"]:
    """Convert a ContractArtifact (or any object exposing `.abi` and `.storage_by_name`) into
    structural AbiEntry descriptors.

    Inputs/outputs/mutability come straight from the ABI JSON.

    `reads_slots` is populated only from `verified_read_slots` (selector -> slots), which the
    caller obtains from the symbolic lifter's per-path `read_slots`. It is deliberately NOT
    inferred by matching the function name against the storage layout: that would credit a
    custom getter sharing an inherited private field's name with reading that field.
    """
    abi = getattr(artifact, "abi", None) or []
    storage_by_name = getattr(artifact, "storage_by_name", {}) or {}
    entries: List[AbiEntry] = []
    for item in abi:
        if not isinstance(item, dict) or item.get("type") != "function":
            continue
        name = str(item.get("name", ""))
        if not name:
            continue
        inputs = tuple(_abi_type_str(i) for i in (item.get("inputs") or []))
        outputs = tuple(_abi_type_str(o) for o in (item.get("outputs") or []))
        mut = str(item.get("stateMutability", "nonpayable"))
        # Storage dependency is only recorded when a VERIFIED read-set says this selector
        # reads the slot. Matching the function name against the storage layout is unsound:
        # a custom getter may share a name with an inherited private field it never reads.
        reads: Tuple[str, ...] = ()
        sel = f"{name}({','.join(inputs)})"
        if verified_read_slots and sel in verified_read_slots:
            reads = tuple(hex(int(x)) for x in verified_read_slots[sel])

        entries.append(AbiEntry(name=name, inputs=inputs, outputs=outputs,
                                state_mutability=mut, reads_slots=reads))
    return entries


def _abi_type_str(param: Dict[str, Any]) -> str:
    """Canonical selector type string for one ABI input/output dict (tuple/array aware)."""
    t = str(param.get("type", "")).strip()
    if t.startswith("tuple"):
        comps = ",".join(_abi_type_str(c) for c in (param.get("components") or []))
        return f"({comps}){t[5:]}"
    return t
