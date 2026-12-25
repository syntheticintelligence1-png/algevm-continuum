"""
pfield.evm_manifold — Zero-Stub Live Mainnet Rust `anvil` Fork Manifold &
Complete EVM Storage-Field Differential Observer (`prestateTracer(diffMode=true)`).

Executes against 100% real deployed mainnet contracts, proxies, libraries, and external
dependencies (Aave V3, Lido, Chainlink, Uniswap, Morpho, EVC) at native Rust `revm` speed
with O(1) `evm_snapshot`/`evm_revert` rollback and full per-slot storage diff extraction.
"""

from __future__ import annotations

import json
import os
import subprocess
import time
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from Crypto.Hash import keccak


def selector(sig: str) -> str:
    return "0x" + keccak.new(digest_bits=256, data=sig.encode()).hexdigest()[:8]


def encode_u256(val: int) -> str:
    if val < 0:
        val = (1 << 256) + val
    return f"{val:064x}"


def encode_addr(addr: str) -> str:
    a = addr.lower().replace("0x", "")
    return a.rjust(64, "0")


def call_data(sig: str, *words_hex: str) -> str:
    return selector(sig) + "".join(words_hex)


@dataclass
class ObservableSpec:
    name: str
    to: str
    data: str
    decode: Callable[[str], int] = lambda h: int(h, 16) if h and len(h) >= 66 else 0


@dataclass
class StateDiff:
    tx_hash: str
    success: bool
    gas_used: int
    revert_reason: str = ""
    storage_diffs: Dict[str, Dict[str, Tuple[str, str]]] = field(default_factory=dict)  # addr -> {slot: (pre, post)}
    balance_diffs: Dict[str, Tuple[int, int]] = field(default_factory=dict)
    observable_deltas: Dict[str, Tuple[int, int, int]] = field(default_factory=dict)  # name -> (pre, post, delta)


class AnvilManifold:
    """
    Manages a local Rust `anvil.exe` fork (strictly local execution — zero live-chain writes)
    and exposes exact differential storage & observable probing via `prestateTracer(diffMode=true)`.
    """

    def __init__(
        self,
        fork_url: Optional[str] = None,
        fork_block: Optional[int] = None,
        port: int = 18545,
        anvil_bin: Optional[str] = None,
        auto_start: bool = True,
    ):
        self.fork_url = fork_url
        self.fork_block = fork_block
        self.port = port
        self.rpc_url = f"http://127.0.0.1:{port}"
        self.anvil_bin = anvil_bin or os.path.join(os.environ.get("USERPROFILE", ""), ".foundry", "bin", "anvil.exe")
        self._proc: Optional[subprocess.Popen] = None
        self._id = 0
        if auto_start:
            self.start()

    def start(self) -> None:
        if self._proc is not None:
            return
        cmd = [self.anvil_bin, "--port", str(self.port), "--silent", "--steps-tracing", "--code-size-limit", "100000"]
        if self.fork_url:
            cmd += ["--fork-url", self.fork_url]
        if self.fork_block is not None:
            cmd += ["--fork-block-number", str(self.fork_block)]
        self._proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        # Wait for RPC readiness
        t0 = time.time()
        while time.time() - t0 < 25.0:
            try:
                bn = self.rpc("eth_blockNumber", [])
                if bn:
                    try:
                        self.rpc("anvil_autoImpersonateAccount", [True])
                    except Exception:
                        pass
                    return
            except Exception:
                time.sleep(0.25)
        self.stop()
        raise RuntimeError(f"anvil failed to start on port {self.port} (fork={self.fork_url})")

    def stop(self) -> None:
        if self._proc is not None:
            try:
                self._proc.terminate()
                self._proc.wait(timeout=3)
            except Exception:
                try:
                    self._proc.kill()
                except Exception:
                    pass
            self._proc = None

    def __enter__(self) -> "AnvilManifold":
        return self

    def __exit__(self, *args: Any) -> None:
        self.stop()

    def rpc(self, method: str, params: list) -> Any:
        self._id += 1
        payload = json.dumps({"jsonrpc": "2.0", "id": self._id, "method": method, "params": params}).encode()
        req = urllib.request.Request(self.rpc_url, data=payload, headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=30) as resp:
            out = json.loads(resp.read().decode())
        if "error" in out:
            raise RuntimeError(f"RPC error {method}: {out['error']}")
        return out.get("result")

    def snapshot(self) -> str:
        return self.rpc("evm_snapshot", [])

    def revert(self, snap_id: str) -> bool:
        return bool(self.rpc("evm_revert", [snap_id]))

    def warp(self, seconds: int) -> None:
        self.rpc("evm_increaseTime", [int(seconds)])
        self.rpc("evm_mine", [])

    def set_balance(self, addr: str, wei: int) -> None:
        self.rpc("anvil_setBalance", [addr, hex(int(wei))])

    def impersonate(self, addr: str) -> None:
        self.rpc("anvil_impersonateAccount", [addr])

    def stop_impersonate(self, addr: str) -> None:
        self.rpc("anvil_stopImpersonatingAccount", [addr])

    def eth_call(self, to: str, data: str, sender: Optional[str] = None) -> str:
        tx: Dict[str, Any] = {"to": to, "data": data}
        if sender:
            tx["from"] = sender
        return self.rpc("eth_call", [tx, "latest"])

    def read_observables(self, specs: Sequence[ObservableSpec]) -> Dict[str, int]:
        vals: Dict[str, int] = {}
        for sp in specs:
            try:
                raw = self.eth_call(sp.to, sp.data)
                vals[sp.name] = sp.decode(raw)
            except Exception:
                vals[sp.name] = -1
        return vals

    def erc20_balance(self, token: str, holder: str) -> int:
        raw = self.eth_call(token, call_data("balanceOf(address)", encode_addr(holder)))
        return int(raw, 16) if raw and len(raw) >= 66 else 0

    def send_tx_with_diff(
        self,
        sender: str,
        to: str,
        data: str,
        value: int = 0,
        gas: int = 8_000_000,
        observables: Sequence[ObservableSpec] = (),
        trace_storage: bool = True,
    ) -> StateDiff:
        pre_obs = self.read_observables(observables) if observables else {}
        try:
            tx_hash = self.rpc("eth_sendTransaction", [{
                "from": sender,
                "to": to,
                "data": data,
                "value": hex(int(value)),
                "gas": hex(int(gas)),
            }])
            receipt = None
            for _ in range(20):
                receipt = self.rpc("eth_getTransactionReceipt", [tx_hash])
                if receipt is not None:
                    break
                time.sleep(0.05)
            if receipt is None:
                self.rpc("evm_mine", [])
                receipt = self.rpc("eth_getTransactionReceipt", [tx_hash])
            if receipt is None:
                return StateDiff(tx_hash=str(tx_hash), success=False, gas_used=0, revert_reason="no receipt after mine")
        except Exception as e:
            return StateDiff(tx_hash="", success=False, gas_used=0, revert_reason=str(e))

        ok = int(receipt["status"], 16) == 1
        gas_used = int(receipt["gasUsed"], 16)
        storage_diffs: Dict[str, Dict[str, Tuple[str, str]]] = {}
        balance_diffs: Dict[str, Tuple[int, int]] = {}

        if trace_storage and ok:
            try:
                tr = self.rpc("debug_traceTransaction", [
                    tx_hash,
                    {"tracer": "prestateTracer", "tracerConfig": {"diffMode": True}},
                ])
                pre_map = tr.get("pre", {}) or {}
                post_map = tr.get("post", {}) or {}
                for addr in sorted(set(pre_map.keys()) | set(post_map.keys())):
                    p_pre = pre_map.get(addr, {})
                    p_post = post_map.get(addr, {})
                    if "balance" in p_pre or "balance" in p_post:
                        b0 = int(p_pre.get("balance", "0x0"), 16)
                        b1 = int(p_post.get("balance", "0x0"), 16)
                        if b0 != b1:
                            balance_diffs[addr] = (b0, b1)
                    s_pre = p_pre.get("storage", {}) or {}
                    s_post = p_post.get("storage", {}) or {}
                    slots = set(s_pre.keys()) | set(s_post.keys())
                    if slots:
                        sd: Dict[str, Tuple[str, str]] = {}
                        for sl in sorted(slots):
                            v0 = s_pre.get(sl, "0x" + "0" * 64)
                            v1 = s_post.get(sl, "0x" + "0" * 64)
                            if v0 != v1:
                                sd[sl] = (v0, v1)
                        if sd:
                            storage_diffs[addr] = sd
            except Exception:
                pass

        post_obs = self.read_observables(observables) if observables else {}
        obs_deltas = {
            k: (pre_obs[k], post_obs[k], post_obs[k] - pre_obs[k])
            for k in pre_obs
            if post_obs.get(k) != pre_obs.get(k)
        }
        return StateDiff(
            tx_hash=tx_hash,
            success=ok,
            gas_used=gas_used,
            storage_diffs=storage_diffs,
            balance_diffs=balance_diffs,
            observable_deltas=obs_deltas,
        )

    def probe_in_snapshot(self, fn: Callable[["AnvilManifold"], Any]) -> Any:
        snap = self.snapshot()
        try:
            return fn(self)
        finally:
            self.revert(snap)
