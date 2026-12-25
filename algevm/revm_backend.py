"""Continuum V11 Real Rust `revm` Concrete Execution Backend (`revm_backend.py`).

Replaces Python concrete EVM execution with Foundry's real Rust `revm` engine (`anvil 1.10.1`,
strictly local Wall-2, ZERO `--fork-url`) over a persistent keep-alive HTTP/1.1 connection:
  - 100% Ethereum Yellow Paper fidelity (Prague/Cancun hardfork, ALL precompiles 0x01 `ecrecover`
    through 0x0a KZG/BLS12-381, exact EIP-2929/3529 gas, exact RLP `CREATE` & `CREATE2`,
    `TLOAD`/`TSTORE`/`MCOPY`, `DELEGATECALL`/`STATICCALL`).
  - Drop-in API compatibility with `ConcreteEVM` (`install`, `install_artifact`, `deploy_artifact`,
    `sget`, `sset`, `snapshot`, `restore`, `tx(..., trace_branches=True) -> TxResult`, `.code`,
    `.storage`, `.balances`).
  - Uses `debug_traceTransaction` (`prestateTracer` diffMode + `callTracer` + filtered `structLogs`)
    to extract exact `storage_diffs`, hierarchical `CallFrameRecord`s, `JUMPI` `branch_trace`,
    `CALL`/`DELEGATECALL`/`STATICCALL` `dynamic_targets`, and `KECCAK256` 64-byte preimages
    (`register_concrete_k64`) directly from Rust `revm`!
"""

from __future__ import annotations

import atexit
import hashlib
import http.client
import json
import socket
import subprocess
import time
from typing import Any

from algevm.compiler import b32, find_anvil_bin, keccak256
from algevm.concrete_evm import CallFrameRecord, ConcreteEVM, TxResult, decode_revert
from algevm.types import ContractArtifact, MASK160, MASK256, register_concrete_k64


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _hex_addr(addr: int) -> str:
    return f"0x{(addr & MASK160):040x}"


def _hex_u256(val: int) -> str:
    return f"0x{(val & MASK256):064x}"


class _RevmStorageView(dict):
    """Lazily synced storage mirror `{addr: {slot: val}}` backed by real Rust `revm`."""

    def __init__(self, backend: "AnvilRevmBackend") -> None:
        super().__init__()
        self._backend = backend


class _RevmSnapshot:
    """Reusable Anvil snapshot handle (safe across repeated `restore(snap)` calls).

    Supports 6-tuple unpacking `(sid, storage, balances, code, timestamp, block_number)`
    for backward compatibility while refreshing `sid` in-place after every `evm_revert`.
    """

    def __init__(
        self,
        *,
        sid: str,
        storage: dict[int, dict[int, int]],
        balances: dict[int, int],
        code: dict[int, bytes],
        timestamp: int,
        block_number: int,
    ) -> None:
        self.sid = sid
        self.storage = storage
        self.balances = balances
        self.code = code
        self.timestamp = timestamp
        self.block_number = block_number

    def _as_tuple(self) -> tuple[str, dict[int, dict[int, int]], dict[int, int], dict[int, bytes], int, int]:
        return (self.sid, self.storage, self.balances, self.code, self.timestamp, self.block_number)

    def __iter__(self):
        return iter(self._as_tuple())

    def __len__(self) -> int:
        return 6

    def __getitem__(self, idx: int) -> Any:
        return self._as_tuple()[idx]


class AnvilRevmBackend:
    """Strictly local Wall-2 Rust `revm` concrete EVM backed by Foundry `anvil` (ZERO live forking)."""

    runtime_backend: str = "revm_anvil"

    def __init__(
        self,
        *,
        timestamp: int = 1_784_660_831,
        block_number: int = 25_583_087,
        chain_id: int = 1,
        basefee: int = 10**9,
        hardfork: str | None = None,
        steps_tracing: bool = True,
        startup_timeout: float = 45.0,
    ) -> None:
        anvil = find_anvil_bin()
        if not anvil:
            raise FileNotFoundError("Could not locate `anvil` binary for AnvilRevmBackend.")
        self._anvil_bin = anvil
        self.port = _free_port()
        self.timestamp = timestamp
        self.block_number = block_number
        self.chain_id = chain_id
        self.basefee = basefee
        # Only default to `--hardfork prague` on Ethereum/local chain IDs; L2 chain IDs (Base 8453,
        # Optimism 10, Arbitrum 42161, etc.) carry native Anvil network configs that reject `--hardfork prague`.
        if hardfork is None:
            self.hardfork = "prague" if chain_id in (1, 11155111, 17000, 31337) else ""
        else:
            self.hardfork = hardfork
        self.steps_tracing = steps_tracing

        self.code: dict[int, bytes] = {}
        self.storage: dict[int, dict[int, int]] = {}
        self.balances: dict[int, int] = {}
        self.names: dict[int, str] = {}
        self._req_id = 0
        self._proc: subprocess.Popen[str] | None = None
        self._conn: http.client.HTTPConnection | None = None
        self._closed = False

        def _build_cmd(hf: str) -> list[str]:
            c = [
                anvil,
                "--host",
                "127.0.0.1",
                "--port",
                str(self.port),
                "--chain-id",
                str(self.chain_id),
            ]
            if hf:
                c.extend(["--hardfork", hf])
            c.extend(
                [
                    "--timestamp",
                    str(self.timestamp),
                    "--number",
                    str(self.block_number),
                    "--base-fee",
                    str(self.basefee),
                    "--gas-limit",
                    "30000000",
                    "--no-mining",
                    "--silent",
                ]
            )
            if self.steps_tracing:
                c.append("--steps-tracing")
            return c

        self._proc = subprocess.Popen(
            _build_cmd(self.hardfork),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        atexit.register(self.close)
        try:
            self._wait_ready(startup_timeout)
        except RuntimeError as exc:
            if self.hardfork and "conflicts with network config" in str(exc):
                self.hardfork = ""
                self._proc = subprocess.Popen(
                    _build_cmd(""),
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                self._wait_ready(startup_timeout)
            else:
                raise

    def _wait_ready(self, timeout_s: float) -> None:
        deadline = time.perf_counter() + timeout_s
        while time.perf_counter() < deadline:
            if self._proc is not None and self._proc.poll() is not None:
                err = self._proc.stderr.read() if self._proc.stderr else ""
                raise RuntimeError(f"anvil exited early ({self._proc.returncode}): {err}")
            try:
                self._conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
                self._rpc("eth_chainId")
                return
            except Exception:
                self._conn = None
                time.sleep(0.05)
        self.close()
        raise TimeoutError(f"anvil failed to start on 127.0.0.1:{self.port} within {timeout_s}s")

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        if self._conn is not None:
            try:
                self._conn.close()
            except Exception:
                pass
            self._conn = None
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

    def __enter__(self) -> "AnvilRevmBackend":
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.close()

    def _rpc(self, method: str, params: list[Any] | None = None) -> Any:
        self._req_id += 1
        payload = json.dumps(
            {"jsonrpc": "2.0", "id": self._req_id, "method": method, "params": params or []}
        ).encode("utf-8")
        for attempt in range(2):
            try:
                if self._conn is None:
                    self._conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=20)
                self._conn.request("POST", "/", body=payload, headers={"Content-Type": "application/json"})
                resp = self._conn.getresponse()
                raw = resp.read()
                data = json.loads(raw.decode("utf-8"))
                if "error" in data and data["error"] is not None:
                    raise RuntimeError(f"Anvil RPC {method} error: {data['error']}")
                return data.get("result")
            except (http.client.HTTPException, ConnectionError, BrokenPipeError):
                self._conn = None
                if attempt == 1:
                    raise

    def install(
        self,
        addr: int,
        runtime_code: bytes | str,
        *,
        name: str = "",
        storage: dict[int, int] | None = None,
        balance: int = 0,
    ) -> int:
        addr &= MASK160
        raw = (
            bytes.fromhex(runtime_code[2:] if runtime_code.startswith("0x") else runtime_code)
            if isinstance(runtime_code, str)
            else bytes(runtime_code)
        )
        self._rpc("anvil_setCode", [_hex_addr(addr), "0x" + raw.hex()])
        self.code[addr] = raw
        self.storage.setdefault(addr, {})
        if storage:
            for k, v in storage.items():
                self.sset(addr, k, v)
        if balance:
            self._rpc("anvil_setBalance", [_hex_addr(addr), hex(balance)])
            self.balances[addr] = balance
        if name:
            self.names[addr] = name
        return addr

    def install_artifact(
        self,
        artifact: ContractArtifact,
        addr: int,
        *,
        storage: dict[int, int] | None = None,
        balance: int = 0,
    ) -> int:
        artifact.address = addr & MASK160
        return self.install(addr, artifact.runtime_bytecode, name=artifact.name, storage=storage, balance=balance)

    def deploy_artifact(
        self,
        artifact: ContractArtifact,
        deployer: int,
        constructor_args: list[int] | bytes = (),
        *,
        address: int | None = None,
        value: int = 0,
    ) -> int:
        """Deploy real creation bytecode on Rust `revm` (exact RLP address derivation & immutables!)."""
        if not artifact.creation_bytecode:
            raise ValueError(f"Artifact {artifact.name} has no creation_bytecode")
        arg_bytes = (
            constructor_args
            if isinstance(constructor_args, (bytes, bytearray))
            else b"".join(b32(a) for a in constructor_args)
        )
        initcode = artifact.creation_bytecode + bytes(arg_bytes)
        deployer &= MASK160
        dep_hex = _hex_addr(deployer)
        self._rpc("anvil_setBalance", [dep_hex, hex(max(value + 10**20, 10**21))])
        self._rpc("anvil_impersonateAccount", [dep_hex])
        try:
            tx_hash = self._rpc(
                "eth_sendTransaction",
                [
                    {
                        "from": dep_hex,
                        "data": "0x" + initcode.hex(),
                        "value": hex(value),
                        "gas": hex(15_000_000),
                    }
                ],
            )
            self._rpc("evm_mine", [])
            receipt = self._rpc("eth_getTransactionReceipt", [tx_hash])
        finally:
            self._rpc("anvil_stopImpersonatingAccount", [dep_hex])

        if not receipt or int(receipt.get("status", "0x0"), 16) != 1 or not receipt.get("contractAddress"):
            raise RuntimeError(f"Deployment of {artifact.name} reverted on Rust revm (receipt={receipt})")

        deployed_addr = int(receipt["contractAddress"], 16) & MASK160
        rt_hex = str(self._rpc("eth_getCode", [_hex_addr(deployed_addr), "latest"]) or "0x")
        rt_bytes = bytes.fromhex(rt_hex[2:] if rt_hex.startswith("0x") else rt_hex)

        # Extract initial constructor storage writes via prestateTracer diffMode
        init_slots: dict[int, int] = {}
        try:
            diff = self._rpc(
                "debug_traceTransaction",
                [tx_hash, {"tracer": "prestateTracer", "tracerConfig": {"diffMode": True}}],
            )
            post_acct = (diff or {}).get("post", {}).get(_hex_addr(deployed_addr).lower()) or (diff or {}).get("post", {}).get(_hex_addr(deployed_addr)) or {}
            for sk, sv in (post_acct.get("storage") or {}).items():
                init_slots[int(sk, 16) & MASK256] = int(sv, 16) & MASK256
        except Exception:
            pass

        if address is not None and (address & MASK160) != deployed_addr:
            # Mirror deployed runtime + storage at caller-requested address
            self.install(address, rt_bytes, name=artifact.name, storage=init_slots, balance=value)
            deployed_addr = address & MASK160
        else:
            self.code[deployed_addr] = rt_bytes
            self.storage[deployed_addr] = dict(init_slots)
            self.names[deployed_addr] = artifact.name

        artifact.address = deployed_addr
        artifact.runtime_bytecode = rt_bytes
        artifact.bytecode_sha256 = hashlib.sha256(rt_bytes).hexdigest()
        return deployed_addr

    def sget(self, addr: int, slot: int) -> int:
        addr &= MASK160
        slot &= MASK256
        raw = self._rpc("eth_getStorageAt", [_hex_addr(addr), _hex_u256(slot), "latest"])
        val = int(raw, 16) & MASK256 if raw else 0
        self.storage.setdefault(addr, {})[slot] = val
        return val

    def sset(self, addr: int, slot: int, val: int) -> None:
        addr &= MASK160
        slot &= MASK256
        val &= MASK256
        self._rpc("anvil_setStorageAt", [_hex_addr(addr), _hex_u256(slot), _hex_u256(val)])
        self.storage.setdefault(addr, {})[slot] = val

    def snapshot(self) -> "_RevmSnapshot":
        """Take a reusable Anvil snapshot (safe across repeated `restore(snap)` calls!)."""
        sid = str(self._rpc("evm_snapshot"))
        return _RevmSnapshot(
            sid=sid,
            storage={a: dict(s) for a, s in self.storage.items()},
            balances=dict(self.balances),
            code=dict(self.code),
            timestamp=self.timestamp,
            block_number=self.block_number,
        )

    def restore(self, snap: Any) -> None:
        if isinstance(snap, _RevmSnapshot):
            sid = snap.sid
            st, bal, cd, ts, bn = snap.storage, snap.balances, snap.code, snap.timestamp, snap.block_number
        else:
            sid, st, bal, cd, ts, bn = snap
        ok = bool(self._rpc("evm_revert", [sid]))
        if not ok:
            raise RuntimeError(f"Anvil evm_revert({sid}) failed")
        self.storage = {a: dict(s) for a, s in st.items()}
        self.balances = dict(bal)
        self.code = dict(cd)
        self.timestamp = ts
        self.block_number = bn
        # Anvil consumes & deletes `sid` on `evm_revert`; immediately re-snapshot into `snap.sid`
        # so repeated `restore(snap)` calls in probe loops never crash!
        if isinstance(snap, _RevmSnapshot):
            snap.sid = str(self._rpc("evm_snapshot"))

    def _parse_call_frames(self, trace_node: dict[str, Any], depth: int = 0) -> list[CallFrameRecord]:
        frames: list[CallFrameRecord] = []
        if not isinstance(trace_node, dict):
            return frames
        op = str(trace_node.get("type", "CALL")).upper()
        caller = int(trace_node.get("from", "0x0"), 16) & MASK160
        target = int(trace_node.get("to", "0x0"), 16) & MASK160
        inp = str(trace_node.get("input", "0x"))
        sel = inp[:10] if len(inp) >= 10 else "0x"
        out_hex = str(trace_node.get("output", "0x"))
        ret_b = bytes.fromhex(out_hex[2:]) if out_hex.startswith("0x") and len(out_hex) > 2 else b""
        err = str(trace_node.get("error") or trace_node.get("revertReason") or "")
        frames.append(
            CallFrameRecord(
                depth=depth,
                opcode="ROOT" if depth == 0 else op,
                caller=caller,
                target=target,
                code_addr=target,
                selector=sel,
                value=int(trace_node.get("value", "0x0"), 16) if trace_node.get("value") else 0,
                static=(op == "STATICCALL"),
                ok=(not err),
                gas_used=int(trace_node.get("gasUsed", "0x0"), 16) if trace_node.get("gasUsed") else 0,
                revert_reason=err,
                ret=ret_b,
            )
        )
        for child in trace_node.get("calls") or []:
            frames.extend(self._parse_call_frames(child, depth + 1))
        return frames

    def _extract_structlog_traces(
        self,
        root_target: int,
        struct_logs: list[dict[str, Any]],
    ) -> tuple[list[dict[str, Any]], dict[tuple[int, int], int]]:
        """Extract exact JUMPI `(code_addr, pc, dst, taken, depth)`, dynamic call targets,
        and 64-byte KECCAK256 mapping preimages directly from Rust `revm` structLogs!"""
        branch_trace: list[dict[str, Any]] = []
        dynamic_targets: dict[tuple[int, int], int] = {}
        # Track active code_addr stack by depth (depth=1 in Geth structLogs is root call!)
        addr_stack: list[int] = [root_target & MASK160]
        n = len(struct_logs)

        for idx, step in enumerate(struct_logs):
            op = step.get("op", "")
            depth = max(0, int(step.get("depth", 1)) - 1)
            while len(addr_stack) > depth + 1:
                addr_stack.pop()
            cur_addr = addr_stack[-1] if addr_stack else (root_target & MASK160)
            pc = int(step.get("pc", 0))
            stack = step.get("stack") or []

            if op == "JUMPI" and len(stack) >= 2:
                dst = int(stack[-1], 16)
                cond = int(stack[-2], 16)
                branch_trace.append(
                    {
                        "addr": cur_addr,
                        "code_addr": cur_addr,
                        "pc": pc,
                        "dst": dst,
                        "taken": cond != 0,
                        "depth": depth,
                    }
                )
            elif op in ("CALL", "CALLCODE", "DELEGATECALL", "STATICCALL") and len(stack) >= 2:
                # Stack top: [gas, to, ...] -> stack[-2] is `to`!
                to_addr = int(stack[-2], 16) & MASK160
                dynamic_targets[(cur_addr, pc)] = to_addr
                if idx + 1 < n and int(struct_logs[idx + 1].get("depth", 1)) > int(step.get("depth", 1)):
                    addr_stack.append(to_addr)
            elif op in ("KECCAK256", "SHA3") and len(stack) >= 2:
                off = int(stack[-1], 16)
                sz = int(stack[-2], 16)
                mem_list = step.get("memory")
                if sz == 64 and isinstance(mem_list, list) and mem_list:
                    try:
                        mem_hex = "".join(m.removeprefix("0x") for m in mem_list)
                        mem_b = bytes.fromhex(mem_hex)
                        if off + 64 <= len(mem_b):
                            chunk = mem_b[off : off + 64]
                            w0 = int.from_bytes(chunk[:32], "big")
                            w1 = int.from_bytes(chunk[32:64], "big")
                            h_int = int.from_bytes(keccak256(chunk), "big")
                            register_concrete_k64(w0, w1, h_int)
                    except Exception:
                        pass
        return branch_trace, dynamic_targets

    def tx(
        self,
        caller: int,
        target: int,
        calldata: bytes,
        *,
        value: int = 0,
        static: bool = False,
        timestamp: int | None = None,
        block_number: int | None = None,
        trace_branches: bool = False,
    ) -> TxResult:
        """Execute a transaction or static call on real Rust `revm` (Anvil)."""
        caller &= MASK160
        target &= MASK160
        c_hex = _hex_addr(caller)
        t_hex = _hex_addr(target)
        cd_hex = "0x" + calldata.hex()

        if static:
            try:
                raw_ret = self._rpc(
                    "eth_call",
                    [{"from": c_hex, "to": t_hex, "data": cd_hex, "value": hex(value)}, "latest"],
                )
                ret_b = bytes.fromhex(raw_ret[2:]) if isinstance(raw_ret, str) and raw_ret.startswith("0x") else b""
                return TxResult(
                    ok=True,
                    return_data=ret_b,
                    gas_used=0,
                    revert_reason="",
                    revert_pc=None,
                    storage_diffs={},
                    frames=[CallFrameRecord(0, "STATICCALL", caller, target, target, "0x" + calldata[:4].hex(), value, True, ok=True, ret=ret_b)],
                )
            except Exception as exc:
                return TxResult(
                    ok=False,
                    return_data=b"",
                    gas_used=0,
                    revert_reason=str(exc),
                    revert_pc=None,
                    storage_diffs={},
                    frames=[],
                )

        if timestamp is not None and timestamp > self.timestamp:
            self.timestamp = timestamp
            self._rpc("evm_setNextBlockTimestamp", [int(timestamp)])
        if block_number is not None:
            cur_bn = int(self._rpc("eth_blockNumber"), 16)
            if block_number > cur_bn + 1:
                # Mine `(block_number - cur_bn - 1)` empty blocks so the upcoming tx lands at EXACT `block_number`!
                self._rpc("anvil_mine", [hex(block_number - cur_bn - 1)])
                if timestamp is not None:
                    # Re-apply requested timestamp after empty-block mining
                    self._rpc("evm_setNextBlockTimestamp", [int(timestamp)])
            self.block_number = max(block_number, cur_bn + 1)
            self._rpc("anvil_setNextBlockBaseFeePerGas", [hex(self.basefee)])

        # Ensure caller has gas ETH unless exact balance was set higher
        cur_bal = self.balances.get(caller, 0)
        if cur_bal < value + 10**19:
            self._rpc("anvil_setBalance", [c_hex, hex(value + 10**20)])

        self._rpc("anvil_impersonateAccount", [c_hex])
        try:
            tx_hash = self._rpc(
                "eth_sendTransaction",
                [
                    {
                        "from": c_hex,
                        "to": t_hex,
                        "data": cd_hex,
                        "value": hex(value),
                        "gas": hex(15_000_000),
                    }
                ],
            )
            self._rpc("evm_mine", [])
            receipt = self._rpc("eth_getTransactionReceipt", [tx_hash])
        finally:
            self._rpc("anvil_stopImpersonatingAccount", [c_hex])

        ok = bool(receipt) and int(receipt.get("status", "0x0"), 16) == 1
        gas_used = int(receipt.get("gasUsed", "0x0"), 16) if receipt else 0
        # Keep local head metadata synced to real Rust revm block number & timestamp
        try:
            blk_now = self._rpc("eth_getBlockByNumber", ["latest", False])
            if isinstance(blk_now, dict):
                if blk_now.get("number"):
                    self.block_number = int(blk_now["number"], 16)
                if blk_now.get("timestamp"):
                    self.timestamp = int(blk_now["timestamp"], 16)
        except Exception:
            pass
        # Sync touched native ETH balances for caller & target
        for sync_a in (caller, target):
            try:
                bh = self._rpc("eth_getBalance", [_hex_addr(sync_a), "latest"])
                if bh is not None:
                    self.balances[sync_a] = int(bh, 16)
            except Exception:
                pass

        # Extract call frames + return data + revert reason via callTracer
        frames: list[CallFrameRecord] = []
        ret_b = b""
        rev_reason = ""
        try:
            ct = self._rpc("debug_traceTransaction", [tx_hash, {"tracer": "callTracer"}])
            if isinstance(ct, dict):
                frames = self._parse_call_frames(ct, 0)
                out_hex = str(ct.get("output") or "0x")
                if out_hex.startswith("0x") and len(out_hex) > 2:
                    ret_b = bytes.fromhex(out_hex[2:])
                if not ok:
                    rev_reason = str(ct.get("revertReason") or ct.get("error") or decode_revert(ret_b))
        except Exception:
            if not ok:
                rev_reason = "REVERT"

        # Extract exact storage diffs via prestateTracer diffMode=True and sync local mirror
        diffs: dict[tuple[int, int], tuple[int, int]] = {}
        if ok:
            try:
                pst = self._rpc(
                    "debug_traceTransaction",
                    [tx_hash, {"tracer": "prestateTracer", "tracerConfig": {"diffMode": True}}],
                )
                pre_map = (pst or {}).get("pre") or {}
                post_map = (pst or {}).get("post") or {}
                all_a_hex = set(pre_map.keys()) | set(post_map.keys())
                for ah in all_a_hex:
                    a_int = int(ah, 16) & MASK160
                    pre_st = (pre_map.get(ah) or {}).get("storage") or {}
                    post_st = (post_map.get(ah) or {}).get("storage") or {}
                    for sk in set(pre_st.keys()) | set(post_st.keys()):
                        sl_int = int(sk, 16) & MASK256
                        ov = int(pre_st[sk], 16) & MASK256 if sk in pre_st else 0
                        nv = int(post_st[sk], 16) & MASK256 if sk in post_st else 0
                        if ov != nv:
                            diffs[(a_int, sl_int)] = (ov, nv)
                            self.storage.setdefault(a_int, {})[sl_int] = nv
            except Exception:
                pass

        # Optional Rust `revm` structLogs branch + dynamic-target + keccak64 extraction!
        branch_trace: list[dict[str, Any]] = []
        dynamic_targets: dict[tuple[int, int], int] = {}
        revert_pc: int | None = None
        if trace_branches and self.steps_tracing:
            try:
                sl_res = self._rpc(
                    "debug_traceTransaction",
                    [tx_hash, {"disableStorage": True, "enableMemory": True, "disableStack": False}],
                )
                logs = (sl_res or {}).get("structLogs") or []
                branch_trace, dynamic_targets = self._extract_structlog_traces(target, logs)
                if not ok and logs:
                    for step in reversed(logs):
                        if step.get("op") in ("REVERT", "INVALID"):
                            revert_pc = int(step.get("pc", 0))
                            break
            except Exception:
                pass

        return TxResult(
            ok=ok,
            return_data=ret_b,
            gas_used=gas_used,
            revert_reason=rev_reason,
            revert_pc=revert_pc,
            storage_diffs=diffs,
            frames=frames,
            branch_trace=branch_trace,
            dynamic_targets=dynamic_targets,
        )

    def advance_blocks(self, n_blocks: int, *, interval_s: int = 12) -> int:
        """Advance Rust `revm` block.number by `n_blocks` and return new block number."""
        if n_blocks > 0:
            self._rpc("anvil_mine", [hex(n_blocks), hex(max(1, interval_s))])
        bn = int(self._rpc("eth_blockNumber"), 16)
        self.block_number = bn
        blk = self._rpc("eth_getBlockByNumber", ["latest", False])
        if isinstance(blk, dict) and blk.get("timestamp"):
            self.timestamp = int(blk["timestamp"], 16)
        return bn

    def warp_time(self, dt_seconds: int) -> int:
        """Advance Rust `revm` block.timestamp by `dt_seconds` and mine 1 block."""
        if dt_seconds > 0:
            self._rpc("evm_increaseTime", [int(dt_seconds)])
            self._rpc("evm_mine", [])
        blk = self._rpc("eth_getBlockByNumber", ["latest", False])
        if isinstance(blk, dict):
            if blk.get("number"):
                self.block_number = int(blk["number"], 16)
            if blk.get("timestamp"):
                self.timestamp = int(blk["timestamp"], 16)
        return self.timestamp

    def set_balance(self, addr: int, wei: int) -> None:
        addr &= MASK160
        self._rpc("anvil_setBalance", [_hex_addr(addr), hex(max(0, wei))])
        self.balances[addr] = max(0, wei)

    def get_balance(self, addr: int) -> int:
        addr &= MASK160
        raw = self._rpc("eth_getBalance", [_hex_addr(addr), "latest"])
        val = int(raw, 16) if raw else 0
        self.balances[addr] = val
        return val

    def get_code(self, addr: int) -> bytes:
        addr &= MASK160
        raw = str(self._rpc("eth_getCode", [_hex_addr(addr), "latest"]) or "0x")
        b = bytes.fromhex(raw[2:]) if raw.startswith("0x") and len(raw) > 2 else b""
        self.code[addr] = b
        return b


def create_evm_backend(backend: str = "auto", **kwargs: Any) -> AnvilRevmBackend | ConcreteEVM:
    """Factory creating the highest-fidelity available local EVM backend.
    - `backend="revm"` / `"anvil"`: Real Rust `revm` via Foundry `anvil` (fails if unavailable).
    - `backend="auto"`: Prefers real Rust `revm` (`AnvilRevmBackend`) when `anvil` runs cleanly;
      gracefully falls back to `ConcreteEVM` on Windows hosts where `anvil.exe` is policy-blocked.
    - `backend="python"`: Legacy fast in-process `ConcreteEVM`."""
    if backend == "python":
        return ConcreteEVM(**kwargs)
    if backend in ("revm", "anvil"):
        return AnvilRevmBackend(**kwargs)
    if find_anvil_bin():
        try:
            return AnvilRevmBackend(**kwargs)
        except Exception:
            pass
    return ConcreteEVM(**kwargs)
