"""Stage-0 Multi-Chain Live Activity & Pause-Bitmask Pre-Flight (`preflight.py`).

Runs in <15 seconds via strictly READ-ONLY Wall-1 JSON-RPC calls (`eth_blockNumber`,
`eth_getCode`, `eth_getBalance`, `eth_call` — ZERO state mutations, ZERO signing, ZERO
forking) across all candidate chains before launching a Continuum V9.1 swarm!

Prevents burning swarm tokens on low-TVL, dead, spoofed, or emergency-paused deployments by
checking every chain & contract for:
  1. Deployed bytecode presence & code size (`eth_getCode`),
  2. Live pause / emergency bitmask flags (`paused()`, `isPaused()`, `globalPaused()`,
     `live()`, `shutdown()`, `functionIds()`, `funcIds()`, `mintPaused()`, `borrowPaused()`),
  3. Canonical liquid token + native balances (`ERC20.balanceOf` + `eth_getBalance`) valued in
     USD via Chainlink `latestRoundData()` feeds or caller price tables (auto-flagging `$0`
     spoof tokens),
  4. Hard **GO / RETARGET_CHAIN / NO_GO_PAUSED_OR_DUST** verdict + sealed SHA-256 `preflight`
     receipt into `<manifold_dir>/artifacts/algevm_receipts/`.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
import json
from pathlib import Path
import time
from typing import Any, Callable
import urllib.request

from algevm.compiler import keccak256
from algevm.receipts import ReceiptLedger


# Default public read-only RPCs (overridable per chain in target spec)
DEFAULT_PUBLIC_RPCS: dict[str, str] = {
    "ethereum": "https://eth.llamarpc.com",
    "mainnet": "https://eth.llamarpc.com",
    "arbitrum": "https://arb1.arbitrum.io/rpc",
    "base": "https://mainnet.base.org",
    "optimism": "https://mainnet.optimism.io",
    "polygon": "https://polygon-rpc.com",
    "bsc": "https://bsc-dataseed.binance.org",
    "avalanche": "https://api.avax.network/ext/bc/C/rpc",
}

# Standard read-only pause / liveness probes: (label, selector_hex, kind)
# kind: "bool_pause" (nonzero => paused), "bool_live" (0 => paused/dead), "bitmask" (nonzero bits => paused selectors)
STANDARD_PAUSE_PROBES: list[tuple[str, str, str]] = [
    ("paused()", "5c975abb", "bool_pause"),
    ("isPaused()", "b187bd26", "bool_pause"),
    ("globalPaused()", "d3f7510f", "bool_pause"),
    ("live()", "957aa58c", "bool_live"),
    ("shutdown()", "fc0e74d1", "bool_pause"),
    ("functionIds()", "3644e515", "bitmask_skip"),  # guarded below with exact keccak selectors
]

def _sel(sig: str) -> str:
    return keccak256(sig.encode("utf-8"))[:4].hex()


PAUSE_PROBES_EXACT: list[tuple[str, str, str]] = [
    ("paused()", _sel("paused()"), "bool_pause"),
    ("isPaused()", _sel("isPaused()"), "bool_pause"),
    ("globalPaused()", _sel("globalPaused()"), "bool_pause"),
    ("live()", _sel("live()"), "bool_live"),
    ("shutdown()", _sel("shutdown()"), "bool_pause"),
    ("funcIds()", _sel("funcIds()"), "bitmask"),
    ("functionIds()", _sel("functionIds()"), "bitmask"),
    ("mintPaused()", _sel("mintPaused()"), "bool_pause"),
    ("borrowPaused()", _sel("borrowPaused()"), "bool_pause"),
]

SEL_BALANCE_OF = _sel("balanceOf(address)")
SEL_DECIMALS = _sel("decimals()")
SEL_LATEST_ROUND_DATA = _sel("latestRoundData()")
SEL_TOTAL_ASSETS = _sel("totalAssets()")


RpcTransport = Callable[[str, str, list[Any], float], Any]


def default_readonly_rpc(rpc_url: str, method: str, params: list[Any], timeout_s: float = 4.0) -> Any:
    """Strictly read-only Wall-1 JSON-RPC 2.0 transport (allowlisted read-only methods ONLY!)."""
    allowed = {"eth_blockNumber", "eth_chainId", "eth_getCode", "eth_getBalance", "eth_getStorageAt", "eth_call"}
    if method not in allowed:
        raise ValueError(f"Wall-1 violation: RPC method {method!r} is NOT in read-only allowlist {sorted(allowed)}")
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode("utf-8")
    req = urllib.request.Request(
        rpc_url,
        data=body,
        headers={"Content-Type": "application/json", "User-Agent": "algevm-preflight/0.4"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout_s) as resp:
        data = json.loads(resp.read().decode("utf-8", errors="replace"))
    if "error" in data and data["error"] is not None:
        raise RuntimeError(f"RPC error ({method}): {data['error']}")
    return data.get("result")


def _norm_addr(addr: str) -> str:
    s = str(addr).strip()
    if not s.lower().startswith("0x"):
        s = "0x" + s
    return "0x" + s[2:].lower().rjust(40, "0")


def _hex_to_int(val: Any) -> int | None:
    if isinstance(val, int):
        return val
    if not isinstance(val, str):
        return None
    s = val.strip()
    if not s or s in ("0x", "0X"):
        return None
    try:
        return int(s, 16)
    except ValueError:
        return None


@dataclass
class ContractActivityReport:
    chain: str
    name: str
    address: str
    has_code: bool
    code_bytes: int
    paused: bool
    pause_signals: list[dict[str, Any]] = field(default_factory=list)
    active_tvl_usd: float = 0.0
    token_balances: list[dict[str, Any]] = field(default_factory=list)
    native_eth: float = 0.0
    verdict: str = "ACTIVE"  # ACTIVE | PAUSED | NO_CODE | DUST

    def to_dict(self) -> dict[str, Any]:
        return {
            "chain": self.chain,
            "name": self.name,
            "address": self.address,
            "has_code": self.has_code,
            "code_bytes": self.code_bytes,
            "paused": self.paused,
            "pause_signals": list(self.pause_signals),
            "active_tvl_usd": round(self.active_tvl_usd, 2),
            "native_eth": round(self.native_eth, 6),
            "token_balances": list(self.token_balances),
            "verdict": self.verdict,
        }


@dataclass
class ChainPreflightReport:
    chain: str
    rpc_url: str
    block_number: int | None
    reachable: bool
    total_tvl_usd: float
    unpaused_tvl_usd: float
    active_contracts: int
    paused_contracts: int
    dead_contracts: int
    contracts: list[ContractActivityReport] = field(default_factory=list)
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "chain": self.chain,
            "rpc_url": self.rpc_url,
            "block_number": self.block_number,
            "reachable": self.reachable,
            "total_tvl_usd": round(self.total_tvl_usd, 2),
            "unpaused_tvl_usd": round(self.unpaused_tvl_usd, 2),
            "active_contracts": self.active_contracts,
            "paused_contracts": self.paused_contracts,
            "dead_contracts": self.dead_contracts,
            "contracts": [c.to_dict() for c in self.contracts],
            "error": self.error,
        }


@dataclass
class MultiChainPreflightReport:
    protocol: str
    verdict: str  # GO_HIGH_VALUE_LIVE | RETARGET_CHAIN | NO_GO_PAUSED_OR_DUST
    recommended_chain: str | None
    primary_chain: str | None
    min_tvl_usd: float
    total_unpaused_tvl_usd: float
    total_tvl_usd: float
    elapsed_ms: float
    chains: list[ChainPreflightReport] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": "algevm.multichain_preflight.v1",
            "protocol": self.protocol,
            "verdict": self.verdict,
            "recommended_chain": self.recommended_chain,
            "primary_chain": self.primary_chain,
            "min_tvl_usd": self.min_tvl_usd,
            "total_unpaused_tvl_usd": round(self.total_unpaused_tvl_usd, 2),
            "total_tvl_usd": round(self.total_tvl_usd, 2),
            "elapsed_ms": round(self.elapsed_ms, 1),
            "reasons": list(self.reasons),
            "chains": [c.to_dict() for c in self.chains],
        }


class MultiChainActivityPreflight:
    """15-second Wall-1 read-only multi-chain TVL + pause-bitmask pre-flight gate."""

    def __init__(
        self,
        *,
        rpc_transport: RpcTransport | None = None,
        timeout_s: float = 4.0,
        max_workers: int = 8,
    ) -> None:
        self.rpc: RpcTransport = rpc_transport or default_readonly_rpc
        self.timeout_s = timeout_s
        self.max_workers = max_workers

    def _eth_call_word(self, rpc_url: str, to: str, data_hex: str) -> int | None:
        try:
            res = self.rpc(rpc_url, "eth_call", [{"to": to, "data": data_hex}, "latest"], self.timeout_s)
        except Exception:
            return None
        if not isinstance(res, str) or len(res) < 66:
            return None
        return _hex_to_int(res[:66])

    def _probe_chainlink_usd(self, rpc_url: str, feed_addr: str) -> float | None:
        try:
            res = self.rpc(
                rpc_url,
                "eth_call",
                [{"to": _norm_addr(feed_addr), "data": "0x" + SEL_LATEST_ROUND_DATA}, "latest"],
                self.timeout_s,
            )
            if not isinstance(res, str) or len(res) < 2 + 64 * 2:
                return None
            # answer is word 1 (signed int256), standard Chainlink USD feeds have 8 decimals
            ans_raw = int(res[2 + 64 : 2 + 128], 16)
            if ans_raw >= (1 << 255):
                return None
            dec = self._eth_call_word(rpc_url, _norm_addr(feed_addr), "0x" + SEL_DECIMALS) or 8
            return ans_raw / float(10 ** min(dec, 18))
        except Exception:
            return None

    def _probe_contract(
        self,
        chain: str,
        rpc_url: str,
        spec: dict[str, Any],
        *,
        native_usd_price: float,
        token_prices_usd: dict[str, float],
        token_decimals: dict[str, int],
        custom_pause_probes: list[dict[str, Any]] | None = None,
    ) -> ContractActivityReport:
        name = str(spec.get("name", "Contract"))
        addr = _norm_addr(spec["address"])

        try:
            code_hex = self.rpc(rpc_url, "eth_getCode", [addr, "latest"], self.timeout_s)
        except Exception:
            code_hex = "0x"
        raw_code = (
            bytes.fromhex(code_hex[2:])
            if isinstance(code_hex, str) and code_hex.startswith("0x") and len(code_hex) > 2
            else b""
        )
        code_bytes = len(raw_code)
        if code_bytes == 0:
            return ContractActivityReport(
                chain=chain,
                name=name,
                address=addr,
                has_code=False,
                code_bytes=0,
                paused=True,
                verdict="NO_CODE",
            )

        # 1. Pause / activity probes (skip standard probes absent from non-proxy bytecode for 5x speed & 0 fallback FPs!)
        paused = False
        pause_signals: list[dict[str, Any]] = []
        is_likely_proxy = code_bytes < 400 or (b"\xf4" in raw_code and code_bytes < 1200)
        probes: list[tuple[str, str, str, int | None, bool]] = [
            (lbl, sel, kind, None, False) for lbl, sel, kind in PAUSE_PROBES_EXACT
        ]
        for cp in (custom_pause_probes or []) + list(spec.get("pause_probes") or []):
            sig = str(cp.get("sig", ""))
            sel = str(cp.get("selector", "")).lower().removeprefix("0x") or (_sel(sig) if sig else "")
            if sel:
                probes.append((sig or f"0x{sel}", sel, str(cp.get("kind", "bool_pause")), cp.get("critical_mask"), True))

        for lbl, sel, kind, crit_mask, is_custom in probes:
            if not is_custom and not is_likely_proxy and bytes.fromhex(sel) not in raw_code:
                continue
            w = self._eth_call_word(rpc_url, addr, "0x" + sel)
            if w is None:
                continue
            if kind == "bool_pause" and w in (1,):
                paused = True
                pause_signals.append({"probe": lbl, "value": w, "status": "PAUSED"})
            elif kind == "bool_live" and w == 0:
                paused = True
                pause_signals.append({"probe": lbl, "value": w, "status": "NOT_LIVE"})
            elif kind == "bitmask":
                mask_hit = (w & crit_mask) if crit_mask is not None else w
                if mask_hit != 0:
                    paused = True
                    pause_signals.append({"probe": lbl, "value": hex(w), "status": "BITMASK_PAUSED"})
                else:
                    pause_signals.append({"probe": lbl, "value": hex(w), "status": "UNPAUSED"})

        # 2. Native ETH + ERC-20 canonical balances valued in USD
        native_eth = 0.0
        tvl_usd = 0.0
        try:
            bal_hex = self.rpc(rpc_url, "eth_getBalance", [addr, "latest"], self.timeout_s)
            bal_wei = _hex_to_int(bal_hex) or 0
            native_eth = bal_wei / 1e18
            if native_eth > 0 and native_usd_price > 0:
                tvl_usd += native_eth * native_usd_price
        except Exception:
            pass

        tok_reports: list[dict[str, Any]] = []
        holder_padded = addr[2:].rjust(64, "0")
        for tok in spec.get("tokens") or []:
            if isinstance(tok, str):
                t_addr = _norm_addr(tok)
                t_sym = t_addr[:10]
                t_dec = token_decimals.get(t_addr, 18)
                t_price = token_prices_usd.get(t_addr, 0.0)
            else:
                t_addr = _norm_addr(tok["address"])
                t_sym = str(tok.get("symbol") or t_addr[:10])
                t_dec = int(tok.get("decimals", token_decimals.get(t_addr, 18)))
                t_price = float(tok.get("usd_price", token_prices_usd.get(t_addr, 0.0)))
                if t_price <= 0 and tok.get("chainlink_feed"):
                    cl_p = self._probe_chainlink_usd(rpc_url, str(tok["chainlink_feed"]))
                    if cl_p:
                        t_price = cl_p
            raw_bal = self._eth_call_word(rpc_url, t_addr, "0x" + SEL_BALANCE_OF + holder_padded)
            if raw_bal is None or raw_bal == 0:
                continue
            human = raw_bal / float(10 ** min(t_dec, 30))
            usd = human * t_price if t_price > 0 else 0.0
            tvl_usd += usd
            tok_reports.append({
                "symbol": t_sym,
                "token": t_addr,
                "balance": round(human, 6),
                "usd": round(usd, 2),
                "spoof_or_unpriced": t_price <= 0,
            })

        verdict = "PAUSED" if paused else ("ACTIVE" if tvl_usd > 0 else "DUST")
        return ContractActivityReport(
            chain=chain,
            name=name,
            address=addr,
            has_code=True,
            code_bytes=code_bytes,
            paused=paused,
            pause_signals=pause_signals,
            active_tvl_usd=tvl_usd,
            token_balances=tok_reports,
            native_eth=native_eth,
            verdict=verdict,
        )

    def _probe_chain(self, chain_spec: dict[str, Any]) -> ChainPreflightReport:
        chain = str(chain_spec.get("chain", "ethereum")).lower()
        rpc_url = str(chain_spec.get("rpc_url") or DEFAULT_PUBLIC_RPCS.get(chain, ""))
        if not rpc_url:
            return ChainPreflightReport(
                chain=chain, rpc_url="", block_number=None, reachable=False,
                total_tvl_usd=0.0, unpaused_tvl_usd=0.0, active_contracts=0,
                paused_contracts=0, dead_contracts=0, error="No RPC URL configured",
            )
        try:
            bn = _hex_to_int(self.rpc(rpc_url, "eth_blockNumber", [], self.timeout_s))
        except Exception as exc:
            return ChainPreflightReport(
                chain=chain, rpc_url=rpc_url, block_number=None, reachable=False,
                total_tvl_usd=0.0, unpaused_tvl_usd=0.0, active_contracts=0,
                paused_contracts=0, dead_contracts=0, error=str(exc),
            )

        native_price = float(chain_spec.get("native_usd_price", 0.0))
        if native_price <= 0 and chain_spec.get("native_chainlink_feed"):
            native_price = self._probe_chainlink_usd(rpc_url, str(chain_spec["native_chainlink_feed"])) or 0.0

        token_prices: dict[str, float] = {}
        token_decimals: dict[str, int] = {}
        for t_addr, t_info in (chain_spec.get("tokens") or {}).items():
            na = _norm_addr(t_addr)
            if isinstance(t_info, (int, float)):
                token_prices[na] = float(t_info)
            elif isinstance(t_info, dict):
                token_decimals[na] = int(t_info.get("decimals", 18))
                if "usd_price" in t_info:
                    token_prices[na] = float(t_info["usd_price"])
                elif t_info.get("chainlink_feed"):
                    cl_p = self._probe_chainlink_usd(rpc_url, str(t_info["chainlink_feed"]))
                    if cl_p:
                        token_prices[na] = cl_p

        custom_probes = list(chain_spec.get("pause_probes") or [])
        c_reports: list[ContractActivityReport] = []
        for cspec in chain_spec.get("contracts") or []:
            c_reports.append(
                self._probe_contract(
                    chain,
                    rpc_url,
                    cspec,
                    native_usd_price=native_price,
                    token_prices_usd=token_prices,
                    token_decimals=token_decimals,
                    custom_pause_probes=custom_probes,
                )
            )

        total_usd = sum(c.active_tvl_usd for c in c_reports)
        unpaused_usd = sum(c.active_tvl_usd for c in c_reports if c.has_code and not c.paused)
        active_n = sum(1 for c in c_reports if c.has_code and not c.paused)
        paused_n = sum(1 for c in c_reports if c.has_code and c.paused)
        dead_n = sum(1 for c in c_reports if not c.has_code)
        return ChainPreflightReport(
            chain=chain,
            rpc_url=rpc_url,
            block_number=bn,
            reachable=True,
            total_tvl_usd=total_usd,
            unpaused_tvl_usd=unpaused_usd,
            active_contracts=active_n,
            paused_contracts=paused_n,
            dead_contracts=dead_n,
            contracts=c_reports,
        )

    def run(
        self,
        spec: dict[str, Any],
        *,
        min_tvl_usd: float = 1_000_000.0,
        manifold_dir: str | Path | None = None,
        role: str = "stage0_compiler",
        agent_id: str = "stage0-preflight",
    ) -> MultiChainPreflightReport:
        """Execute parallel multi-chain Wall-1 read-only pre-flight and return Go/No-Go/Retarget verdict."""
        t0 = time.perf_counter()
        protocol = str(spec.get("protocol", "UnknownProtocol"))
        primary = str(spec.get("primary_chain", "")).lower() or None
        chain_specs = list(spec.get("chains") or [])

        chain_reports: list[ChainPreflightReport] = []
        if chain_specs:
            with ThreadPoolExecutor(max_workers=min(self.max_workers, max(1, len(chain_specs)))) as pool:
                futs = {pool.submit(self._probe_chain, cs): idx for idx, cs in enumerate(chain_specs)}
                indexed: list[tuple[int, ChainPreflightReport]] = []
                for f in as_completed(futs):
                    indexed.append((futs[f], f.result()))
                indexed.sort(key=lambda x: x[0])
                chain_reports = [r for _, r in indexed]

        total_usd = sum(c.total_tvl_usd for c in chain_reports)
        total_unpaused = sum(c.unpaused_tvl_usd for c in chain_reports)

        ranked = sorted(chain_reports, key=lambda c: (c.unpaused_tvl_usd, c.active_contracts), reverse=True)
        best = ranked[0] if ranked else None
        primary_rep = next((c for c in chain_reports if primary and c.chain == primary), None)

        reasons: list[str] = []
        if best is None or best.unpaused_tvl_usd < min_tvl_usd:
            verdict = "NO_GO_PAUSED_OR_DUST"
            recommended = best.chain if (best and best.unpaused_tvl_usd > 0) else None
            reasons.append(
                f"Max single-chain unpaused TVL (${best.unpaused_tvl_usd:,.2f} on {best.chain if best else 'none'}) "
                f"and total unpaused TVL (${total_unpaused:,.2f}) are below floor ${min_tvl_usd:,.2f}."
            )
            paused_tot = sum(c.paused_contracts for c in chain_reports)
            if paused_tot > 0:
                reasons.append(f"Detected {paused_tot} paused/bitmask-restricted contract(s) across probed chains.")
        elif primary_rep is not None and best.chain != primary_rep.chain and best.unpaused_tvl_usd > max(primary_rep.unpaused_tvl_usd * 1.5, min_tvl_usd):
            verdict = "RETARGET_CHAIN"
            recommended = best.chain
            reasons.append(
                f"Requested primary chain `{primary_rep.chain}` has only ${primary_rep.unpaused_tvl_usd:,.2f} unpaused TVL "
                f"({primary_rep.paused_contracts} paused), while `{best.chain}` has ${best.unpaused_tvl_usd:,.2f} unpaused TVL -> RETARGET to `{best.chain}`!"
            )
        else:
            verdict = "GO_HIGH_VALUE_LIVE"
            recommended = best.chain
            reasons.append(
                f"LIVE HIGH-VALUE GO: `{best.chain}` has ${best.unpaused_tvl_usd:,.2f} unpaused canonical TVL "
                f"across {best.active_contracts} active contract(s) (floor=${min_tvl_usd:,.2f})."
            )

        rep = MultiChainPreflightReport(
            protocol=protocol,
            verdict=verdict,
            recommended_chain=recommended,
            primary_chain=primary,
            min_tvl_usd=min_tvl_usd,
            total_unpaused_tvl_usd=total_unpaused,
            total_tvl_usd=total_usd,
            elapsed_ms=(time.perf_counter() - t0) * 1000.0,
            chains=chain_reports,
            reasons=reasons,
        )

        if manifold_dir is not None:
            mpath = Path(manifold_dir)
            art_dir = mpath / "artifacts"
            art_dir.mkdir(parents=True, exist_ok=True)
            (art_dir / "algevm_preflight.json").write_text(json.dumps(rep.to_dict(), indent=2), encoding="utf-8")
            ledger = ReceiptLedger(mpath, role=role, agent_id=agent_id)
            ledger.emit("preflight", rep.to_dict())

        return rep
