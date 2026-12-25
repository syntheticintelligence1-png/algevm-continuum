"""Continuum V13.2 Universal External KV-Store Virtualizer, Role-Guard Recognizer,
and Deployed Solidity Library / PUSH20 Dependency Discovery (`kv_store.py`).

Eliminates the #1 blindspot of symbolic EVM engines on modern modular DeFi protocols
(GMX V2 DataStore + linked libraries, Synthetix V3 / Diamond AppStorage facades,
Euler V2 EVC/EVK, Uniswap V4 hooks, AccessControl/RoleStore gated keeper executors):

  1. **`KVDataStoreVirtualizer`**: Auto-detects external key-value storage contracts
     (e.g., `getUint/setUint/incrementUint/decrementUint/applyDeltaToUint/applyBoundedDeltaToUint`,
     `getInt/setInt/incrementInt/decrementInt/applyDeltaToInt`, `getBool/setBool`,
     `getAddress/setAddress`, `getBytes32/setBytes32`, `remove*`) and lifts their external
     CALL/STATICCALL transitions in O(1) directly into symbolic Z3 storage arrays inside
     `st.world_storage[kv_world_key(ds_addr, namespace)]` while populating `st.kv_reads` /
     `st.kv_writes` AND virtual slot roots for `StoichiometricKernelEngine`,
     `CrossFunctionDesyncMiner`, `CompiledDetectorLibrary`, and `CompositionalLeakSynthesizer`!

  2. **`RoleGuardVirtualizer`**: Auto-detects `RoleStore.hasRole(address,bytes32)` /
     OpenZeppelin `AccessControl.hasRole(bytes32,address)` / `isController(address)` checks.
     Records the exact role bytes32 & caller on `st.required_roles` while optionally allowing
     authorized keeper-execution paths to lift cleanly during Stage-0 math discovery (never
     conflating privileged admin config setters with permissionless/keeper user flows).

  3. **`detect_solidity_library_guard` & `extract_embedded_contract_refs`**: Opcode-accurate
     bytecode scanner (skipping PUSH immediates cleanly) that detects deployed Solidity
     `library` DELEGATECALL guards (`PUSH20 <self> ... ADDRESS EQ`) and extracts all hardcoded
     `PUSH20` library/DataStore/RoleStore dependencies directly from deployed bytecode.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import z3

from algevm.sym_evm import BV0, BV1, BV256, as_int, bv, fold_concrete_keccak, simp_bv
from algevm.types import ContractArtifact, ExtCallRecord, GuardTag, MASK160, MASK256


# Reserved negative world_storage keys for virtualized KV namespaces:
# Mathematically disjoint from:
#   - 160-bit contract addresses `[0, 2^160)`
#   - `SymbolicTokenLedger` keys `[-(2^161 + 2), -1]`
#   - `ETH_BAL_WORLD_KEY = -(1 << 164)`
#   - `TSTORAGE_WORLD_KEY_BASE = -(1 << 165)`
KV_WORLD_KEY_BASE = -(1 << 166)

_NAMESPACE_ID: dict[str, int] = {
    "uint": 0,
    "int": 1,
    "bool": 2,
    "address": 3,
    "bytes32": 4,
}


def kv_world_key(store_addr: int, namespace: str = "uint") -> int:
    """Unique negative `world_storage` key for `(store_addr, namespace)`."""
    ns_id = _NAMESPACE_ID.get(namespace, 0)
    return KV_WORLD_KEY_BASE - ((ns_id << 161) | (store_addr & MASK160))


def is_kv_world_key(key: int) -> bool:
    return key <= KV_WORLD_KEY_BASE


# Standard KV-store selectors (GMX V2 DataStore + generic EVM KV stores)
# Mapped to `(operation, namespace)` tuples:
STANDARD_KV_SELECTORS: dict[str, tuple[str, str]] = {
    # uint256
    "bd02d0f5": ("get", "uint"),                  # getUint(bytes32)
    "e2a4853a": ("set", "uint"),                  # setUint(bytes32,uint256)
    "340dbab3": ("inc", "uint"),                  # incrementUint(bytes32,uint256)
    "e98aabc1": ("dec", "uint"),                  # decrementUint(bytes32,uint256)
    "3dbacd1a": ("inc", "uint"),                  # applyDeltaToUint(bytes32,uint256)
    "32f85bbf": ("apply_delta", "uint"),          # applyDeltaToUint(bytes32,int256,string)
    "8ca498b0": ("apply_bounded_delta", "uint"),  # applyBoundedDeltaToUint(bytes32,int256)
    "42c3bd96": ("remove", "uint"),               # removeUint(bytes32)
    # int256
    "dc97d962": ("get", "int"),                   # getInt(bytes32)
    "3e49bed0": ("set", "int"),                   # setInt(bytes32,int256)
    "cbb093dd": ("inc", "int"),                   # incrementInt(bytes32,int256)
    "6fae54f0": ("dec", "int"),                   # decrementInt(bytes32,int256)
    "e4e36c4e": ("apply_delta", "int"),           # applyDeltaToInt(bytes32,int256)
    "e62461ce": ("remove", "int"),                # removeInt(bytes32)
    # bool
    "7ae1cfca": ("get", "bool"),                  # getBool(bytes32)
    "abfdcced": ("set", "bool"),                  # setBool(bytes32,bool)
    "9fe7ac12": ("remove", "bool"),               # removeBool(bytes32)
    # address
    "21f8a721": ("get", "address"),               # getAddress(bytes32)
    "ca446dd9": ("set", "address"),               # setAddress(bytes32,address)
    "9faf6fb6": ("remove", "address"),            # removeAddress(bytes32)
    # bytes32
    "a6ed563e": ("get", "bytes32"),               # getBytes32(bytes32)
    "4e91db08": ("set", "bytes32"),               # setBytes32(bytes32,bytes32)
    "cf6a8722": ("remove", "bytes32"),            # removeBytes32(bytes32)
    # Generic ERC-7201 / Diamond / Synthetix KV helper names (auto-matched by ABI too)
    "2650c750": ("get", "uint"),                  # getUint256(bytes32)
    "c7f758a8": ("set", "uint"),                  # setUint256(bytes32,uint256)
}

# Standard RoleStore / AccessControl selectors -> `(kind, account_arg_idx, role_arg_idx)`
STANDARD_ROLE_SELECTORS: dict[str, tuple[str, int, int | None]] = {
    "ac4ab3fb": ("hasRole_addr_role", 0, 1),   # GMX RoleStore.hasRole(address,bytes32)
    "91d14854": ("hasRole_role_addr", 1, 0),   # OZ AccessControl.hasRole(bytes32,address)
    "b429afeb": ("isController", 0, None),     # isController(address)
    "bf353dbb": ("wards", 0, None),            # Maker/Sky wards(address)
}

# Well-known GMX / DeFi role hashes (for accurate classification of admin vs keeper execution)
_ADMIN_ROLE_NAME_HINTS = (
    "ROLE_ADMIN",
    "TIMELOCK_ADMIN",
    "TIMELOCK_MULTISIG",
    "CONFIG_KEEPER",
    "CONTROLLER",
    "GOV",
    "DEFAULT_ADMIN",
    "OWNER",
)


def _keccak_bytes32(label: str) -> int:
    from algevm.compiler import keccak256

    return int.from_bytes(keccak256(label.encode("utf-8")), "big")


def _abi_encoded_string_keccak(label: str) -> int:
    """Solidity `keccak256(abi.encode(string))` used by GMX `Role.sol` & `Keys.sol`."""
    from algevm.compiler import keccak256

    raw = label.encode("utf-8")
    pad_len = ((len(raw) + 31) // 32) * 32
    enc = (
        (32).to_bytes(32, "big")
        + len(raw).to_bytes(32, "big")
        + raw.ljust(pad_len, b"\x00")
    )
    return int.from_bytes(keccak256(enc), "big")


KNOWN_ROLE_HASHES: dict[int, str] = {}
for _rname in (
    "ROLE_ADMIN",
    "TIMELOCK_ADMIN",
    "TIMELOCK_MULTISIG",
    "CONFIG_KEEPER",
    "CONTROLLER",
    "ROUTER_PLUGIN",
    "MARKET_KEEPER",
    "FEE_KEEPER",
    "ORDER_KEEPER",
    "FROZEN_ORDER_KEEPER",
    "PRICING_KEEPER",
    "LIQUIDATION_KEEPER",
    "ADL_KEEPER",
    "DONATION_KEEPER",
    "GLV_KEEPER",
    "LIMITED_CONFIG_KEEPER",
):
    KNOWN_ROLE_HASHES[_abi_encoded_string_keccak(_rname)] = _rname
    KNOWN_ROLE_HASHES[_keccak_bytes32(_rname)] = _rname

KNOWN_KV_KEY_LABELS: dict[int, str] = {}
for _kname in (
    "POOL_AMOUNT",
    "POOL_AMOUNT_ADJUSTMENT",
    "SWAP_IMPACT_POOL_AMOUNT",
    "POSITION_IMPACT_POOL_AMOUNT",
    "POSITION_IMPACT_POOL_DISTRIBUTED_AT",
    "OPEN_INTEREST",
    "OPEN_INTEREST_IN_TOKENS",
    "COLLATERAL_SUM",
    "CLAIMABLE_FUNDING_AMOUNT",
    "CLAIMABLE_COLLATERAL_AMOUNT",
    "CLAIMABLE_FEE_AMOUNT",
    "CLAIMABLE_UI_FEE_AMOUNT",
    "FUNDING_FEE_AMOUNT_PER_SIZE",
    "CLAIMABLE_FUNDING_AMOUNT_PER_SIZE",
    "CUMULATIVE_BORROWING_FACTOR",
    "TOTAL_BORROWING",
    "VIRTUAL_POOL_AMOUNT_FOR_LONG_TOKEN",
    "VIRTUAL_POOL_AMOUNT_FOR_SHORT_TOKEN",
    "VIRTUAL_INVENTORY_FOR_SWAPS",
    "VIRTUAL_INVENTORY_FOR_POSITIONS",
    "MAX_POOL_AMOUNT",
    "MAX_OPEN_INTEREST",
    "RESERVE_FACTOR",
    "OPEN_INTEREST_RESERVE_FACTOR",
    "MAX_PNL_FACTOR",
    "MIN_COLLATERAL_FACTOR",
    "MIN_COLLATERAL_USD",
    "MIN_POSITION_SIZE_USD",
    "GLV_SHIFT_LAST_EXECUTED_AT",
    "GLV_MAX_MARKET_COUNT",
    "GLV_SUPPORTED_MARKET_LIST",
    "IS_MARKET_DISABLED",
    "IS_GLV_DISABLED",
    "NONCE",
):
    KNOWN_KV_KEY_LABELS[_abi_encoded_string_keccak(_kname)] = _kname
    KNOWN_KV_KEY_LABELS[_keccak_bytes32(_kname)] = _kname


# ============================================================================
# 1. Opcode-Accurate Bytecode Scanners (Library Guard & PUSH20 Ref Discovery)
# ============================================================================

def extract_push20_addresses(code: bytes, *, max_pc: int | None = None, min_bytes: int = 16) -> list[int]:
    """Extract embedded contract addresses pushed via `PUSH16..PUSH20` (captures both standard 20-byte
    addresses and vanity leading-zero addresses like Permit2 / Uniswap V4 PoolManager!)."""
    out: list[int] = []
    seen: set[int] = set()
    i = 0
    n = len(code) if max_pc is None else min(len(code), max_pc)
    min_op = 0x5F + max(1, min(20, min_bytes))
    while i < n:
        op = code[i]
        if min_op <= op <= 0x73:
            k = op - 0x5F
            if i + 1 + k <= len(code):
                val = int.from_bytes(code[i + 1 : i + 1 + k], "big")
                if val != 0 and val != MASK160 and val not in seen:
                    seen.add(val)
                    out.append(val)
            i += 1 + k
        elif 0x60 <= op <= 0x7F:
            i += (op - 0x5F) + 1
        else:
            i += 1
    return out


def detect_solidity_library_guard(code: bytes, own_addr: int | None = None) -> bool:
    """Return True if `code` begins with Solidity's deployed-library DELEGATECALL protection:
    `PUSH<k> <own_addr> ... ADDRESS (0x30) EQ (0x14)` near the entrypoint preamble (PC < 64).

    When lifting a deployed Solidity `library` standalone, `SymbolicEVM` MUST supply a distinct
    delegate-caller `address_sym != own_addr` so this guard passes instead of reverting at PC ~28!"""
    if len(code) < 24:
        return False
    preamble_addrs = extract_push20_addresses(code, max_pc=64, min_bytes=1)
    if not preamble_addrs:
        return False
    # Check whether ADDRESS (0x30) and EQ (0x14) appear in the first 64 bytes
    has_address_op = False
    has_eq_op = False
    i = 0
    lim = min(len(code), 64)
    while i < lim:
        op = code[i]
        if op == 0x30:
            has_address_op = True
        elif op == 0x14:
            has_eq_op = True
        i += (op - 0x5F) + 1 if 0x60 <= op <= 0x7F else 1
    if not (has_address_op and has_eq_op):
        return False
    if own_addr is not None and (own_addr & MASK160) != 0:
        return (own_addr & MASK160) in preamble_addrs
    # Even if own_addr is unknown, Solidity library preamble always starts with PUSH20 right at PC 0..4
    return code[0] == 0x73 or (len(code) > 2 and code[1] == 0x73)


def extract_embedded_contract_refs(
    artifact: ContractArtifact,
    known_contracts: dict[int, ContractArtifact],
) -> list[int]:
    """Return all addresses in `known_contracts` embedded via `PUSH1..PUSH20` in `artifact.runtime_bytecode`."""
    own = artifact.address & MASK160
    pushed = extract_push20_addresses(artifact.runtime_bytecode, min_bytes=1)
    return [a for a in pushed if a in known_contracts and a != own]


# ============================================================================
# 2. External KV-Store Virtualizer (`DataStore` / Diamond AppStorage / ERC-7201)
# ============================================================================

@dataclass
class KVStoreSpec:
    address: int
    name: str
    selector_map: dict[str, tuple[str, str]] = field(default_factory=lambda: dict(STANDARD_KV_SELECTORS))


class KVDataStoreVirtualizer:
    """Lifts external KV-store `CALL`/`STATICCALL` operations (`getUint`, `setUint`, `incrementUint`,
    `decrementUint`, `applyDeltaToUint`, `applyBoundedDeltaToUint`, `getInt`, `setInt`, `getBool`, ...)
    directly into O(1) Z3 symbolic storage arrays inside `st.world_storage`!"""

    def __init__(
        self,
        *,
        initial_kv_values: dict[tuple[int, str, int], int] | None = None,
        key_labels: dict[int, str] | None = None,
    ) -> None:
        self.stores: dict[int, KVStoreSpec] = {}
        self.initial_kv_values: dict[tuple[int, str, int], int] = dict(initial_kv_values or {})
        self.key_labels: dict[int, str] = dict(KNOWN_KV_KEY_LABELS)
        if key_labels:
            self.key_labels.update(key_labels)

    def register_store(
        self,
        address: int,
        name: str = "DataStore",
        selector_map: dict[str, tuple[str, str]] | None = None,
    ) -> None:
        addr = address & MASK160
        smap = dict(STANDARD_KV_SELECTORS)
        if selector_map:
            smap.update(selector_map)
        self.stores[addr] = KVStoreSpec(address=addr, name=name, selector_map=smap)

    @classmethod
    def auto_detect(
        cls,
        contracts: dict[int, ContractArtifact],
        *,
        initial_kv_values: dict[tuple[int, str, int], int] | None = None,
    ) -> KVDataStoreVirtualizer:
        """Automatically detect any KV-store contracts in `contracts` via their ABI / entrypoint selectors.

        V13.2 Fix: Never misclassify deployed Solidity libraries (`detect_solidity_library_guard`) or
        handlers whose bytecode merely contains outbound `PUSH4` calls to `DataStore.getUint/setUint`!"""
        virt = cls(initial_kv_values=initial_kv_values)
        for addr, art in contracts.items():
            if detect_solidity_library_guard(art.runtime_bytecode, addr):
                continue
            # Prefer real ABI-verified entrypoints when ABI is present (ignores outbound CALL PUSH4 constants!)
            named_sels = {
                sh for sig, sh in art.method_identifiers.items() if not sig.startswith("fn_0x")
            }
            sels = named_sels if named_sels else set(art.selectors_to_sig.keys())
            matched = sels & set(STANDARD_KV_SELECTORS.keys())
            # Require >= 3 KV ops (e.g. getUint + setUint + incrementUint/getBool) to ensure true KV store
            if len(matched) >= 3 or (len(matched) >= 2 and ("e2a4853a" in matched and "bd02d0f5" in matched)):
                custom_map = dict(STANDARD_KV_SELECTORS)
                for sig, sh in art.method_identifiers.items():
                    fn = sig.split("(")[0]
                    if sh not in custom_map:
                        if fn in ("getUint", "getUint256"):
                            custom_map[sh] = ("get", "uint")
                        elif fn in ("setUint", "setUint256"):
                            custom_map[sh] = ("set", "uint")
                        elif fn == "incrementUint":
                            custom_map[sh] = ("inc", "uint")
                        elif fn == "decrementUint":
                            custom_map[sh] = ("dec", "uint")
                        elif fn == "applyBoundedDeltaToUint":
                            custom_map[sh] = ("apply_bounded_delta", "uint")
                        elif fn == "applyDeltaToUint":
                            custom_map[sh] = ("apply_delta", "uint")
                virt.register_store(addr, name=art.name, selector_map=custom_map)
        return virt

    def _get_or_init_array(
        self,
        st: Any,
        store_addr: int,
        namespace: str,
        step_prefix: str,
    ) -> tuple[int, z3.ArrayRef]:
        wkey = kv_world_key(store_addr, namespace)
        arr = st.world_storage.get(wkey)
        if arr is None:
            spec = self.stores[store_addr]
            arr = z3.Array(f"KV_{spec.name}_{namespace}", BV256, BV256)
            for (sa, ns, k_int), val in self.initial_kv_values.items():
                if (sa & MASK160) == store_addr and ns == namespace:
                    arr = z3.Store(arr, bv(k_int), bv(val))
            st.world_storage[wkey] = arr
        return wkey, arr

    def describe_key(self, key_expr: z3.BitVecRef) -> str:
        folded = fold_concrete_keccak(key_expr)
        ki = as_int(folded)
        if ki is not None:
            if ki in self.key_labels:
                return self.key_labels[ki]
            return f"0x{ki:064x}"[:18]
        # Recognize `K64(base_key, param)` / composite keccak key family
        if z3.is_app(folded) and folded.decl().name() == "K64" and folded.num_args() == 2:
            c0 = as_int(folded.arg(0))
            c1 = as_int(folded.arg(1))
            if c0 is not None and c0 in self.key_labels:
                return f"{self.key_labels[c0]}[sym]"
            if c1 is not None and c1 in self.key_labels:
                return f"{self.key_labels[c1]}[sym]"
        return str(folded)[:36]

    def handle_external_call(
        self,
        st: Any,
        rec: ExtCallRecord,
        *,
        step_prefix: str = "tx0",
        resolved_target: int | None = None,
    ) -> tuple[z3.BitVecRef, list[z3.BitVecRef], z3.BitVecRef] | None:
        """Intercept `CALL`/`STATICCALL` to any registered KV store and update virtual storage in O(1)."""
        if rec.opcode not in ("CALL", "STATICCALL"):
            return None
        if not isinstance(rec.selector, str):
            return None
        sel = rec.selector.lower().removeprefix("0x")
        t_int = resolved_target if resolved_target is not None else as_int(rec.target)
        # V13.2 Symbolic library-parameter routing: when a deployed Solidity library receives
        # `DataStore dataStore` as a symbolic argument (`Concat(0, Extract(159, 0, arg0))`) and
        # the world has a unique KV store, bind unambiguous KV selectors directly to that store!
        if t_int is None and len(self.stores) == 1 and sel in STANDARD_KV_SELECTORS:
            t_int = next(iter(self.stores.keys()))
        if t_int is None:
            return None
        t_int &= MASK160
        spec = self.stores.get(t_int)
        if spec is None:
            return None
        op_ns = spec.selector_map.get(sel)
        if op_ns is None or len(rec.args) < 1:
            return None

        op, ns = op_ns
        key_expr = fold_concrete_keccak(rec.args[0])
        key_label = self.describe_key(key_expr)
        wkey, arr = self._get_or_init_array(st, t_int, ns, step_prefix)

        if op == "get":
            val = simp_bv(z3.Select(arr, key_expr))
            st.kv_reads.append({
                "store_addr": t_int,
                "store_name": spec.name,
                "namespace": ns,
                "world_key": wkey,
                "key_expr": key_expr,
                "key_label": key_label,
                "op": op,
                "pc": rec.pc,
            })
            return (BV1, [val], bv(32))

        # Mutations require non-STATICCALL
        if rec.opcode == "STATICCALL":
            return (BV0, [], BV0)

        if op == "remove":
            old_val = simp_bv(z3.Select(arr, key_expr))
            new_arr = z3.Store(arr, key_expr, BV0)
            st.world_storage[wkey] = new_arr
            st.kv_reads.append({
                "store_addr": t_int, "store_name": spec.name, "namespace": ns,
                "world_key": wkey, "key_expr": key_expr, "key_label": key_label, "op": "remove_read", "pc": rec.pc,
            })
            st.kv_writes.append({
                "store_addr": t_int, "store_name": spec.name, "namespace": ns,
                "world_key": wkey, "key_expr": key_expr, "key_label": key_label,
                "old_val": old_val, "new_val": BV0, "op": op, "pc": rec.pc,
            })
            return (BV1, [], BV0)

        if len(rec.args) < 2:
            return None
        arg1 = rec.args[1]

        if op == "set":
            new_val = simp_bv(arg1)
            if ns == "bool":
                new_val = z3.If(new_val != BV0, BV1, BV0)
            elif ns == "address":
                new_val = simp_bv(new_val & bv(MASK160))
            old_val = simp_bv(z3.Select(arr, key_expr))
            st.world_storage[wkey] = z3.Store(arr, key_expr, new_val)
            st.kv_writes.append({
                "store_addr": t_int, "store_name": spec.name, "namespace": ns,
                "world_key": wkey, "key_expr": key_expr, "key_label": key_label,
                "old_val": old_val, "new_val": new_val, "op": op, "pc": rec.pc,
            })
            return (BV1, [new_val], bv(32))

        old_val = simp_bv(z3.Select(arr, key_expr))
        st.kv_reads.append({
            "store_addr": t_int, "store_name": spec.name, "namespace": ns,
            "world_key": wkey, "key_expr": key_expr, "key_label": key_label, "op": op, "pc": rec.pc,
        })

        if op == "inc":
            new_val = simp_bv(old_val + arg1)
            if ns == "uint":
                st.guards.append(
                    GuardTag(
                        tag_id=f"{step_prefix}_kv_inc_{rec.ordinal}",
                        contract=spec.name,
                        selector=sel,
                        pc=rec.pc,
                        kind="overflow",
                        branch_taken=True,
                        expr=z3.BVAddNoOverflow(old_val, arg1, False),
                        source_loc=f"{spec.name}.incrementUint({key_label})",
                        revert_hint="Panic(0x11): KV incrementUint overflow",
                    )
                )
        elif op == "dec":
            new_val = simp_bv(old_val - arg1)
            if ns == "uint":
                st.guards.append(
                    GuardTag(
                        tag_id=f"{step_prefix}_kv_dec_{rec.ordinal}",
                        contract=spec.name,
                        selector=sel,
                        pc=rec.pc,
                        kind="overflow",
                        branch_taken=True,
                        expr=z3.UGE(old_val, arg1),
                        source_loc=f"{spec.name}.decrementUint({key_label})",
                        revert_hint="Panic(0x11): KV decrementUint underflow",
                    )
                )
        elif op == "apply_delta":
            if ns == "uint":
                is_neg = z3.SLT(arg1, BV0)
                neg_mag = simp_bv(-arg1)
                st.guards.append(
                    GuardTag(
                        tag_id=f"{step_prefix}_kv_delta_{rec.ordinal}",
                        contract=spec.name,
                        selector=sel,
                        pc=rec.pc,
                        kind="require",
                        branch_taken=True,
                        expr=z3.If(is_neg, z3.UGE(old_val, neg_mag), z3.BVAddNoOverflow(old_val, arg1, False)),
                        source_loc=f"{spec.name}.applyDeltaToUint({key_label})",
                        revert_hint="DataStore: applyDeltaToUint out of bounds",
                    )
                )
                new_val = simp_bv(z3.If(is_neg, old_val - neg_mag, old_val + arg1))
            else:
                new_val = simp_bv(old_val + arg1)
        elif op == "apply_bounded_delta":
            # Exact saturating semantics: if `delta < 0 && old < -delta`, saturates to 0!
            is_neg = z3.SLT(arg1, BV0)
            neg_mag = simp_bv(-arg1)
            new_val = simp_bv(
                z3.If(
                    is_neg,
                    z3.If(z3.UGE(old_val, neg_mag), old_val - neg_mag, BV0),
                    old_val + arg1,
                )
            )
            st.guards.append(
                GuardTag(
                    tag_id=f"{step_prefix}_kv_bdelta_{rec.ordinal}",
                    contract=spec.name,
                    selector=sel,
                    pc=rec.pc,
                    kind="overflow",
                    branch_taken=True,
                    expr=z3.Implies(z3.Not(is_neg), z3.BVAddNoOverflow(old_val, arg1, False)),
                    source_loc=f"{spec.name}.applyBoundedDeltaToUint({key_label})",
                    revert_hint="DataStore: applyBoundedDeltaToUint positive overflow",
                )
            )
        else:
            return None

        st.world_storage[wkey] = z3.Store(arr, key_expr, new_val)
        st.kv_writes.append({
            "store_addr": t_int, "store_name": spec.name, "namespace": ns,
            "world_key": wkey, "key_expr": key_expr, "key_label": key_label,
            "old_val": old_val, "new_val": new_val, "op": op, "pc": rec.pc,
        })
        return (BV1, [new_val], bv(32))


# ============================================================================
# 3. Role-Guard Virtualizer (`RoleStore` / `AccessControl`)
# ============================================================================

class RoleGuardVirtualizer:
    """Intercepts external `RoleStore.hasRole` / `AccessControl.hasRole` `STATICCALL`s so
    keeper-executed user-flow math lifts cleanly during Stage-0 discovery while recording exact
    required roles for strict privilege classification (`PERMISSIONLESS_EOA` vs
    `KEEPER_USER_EXECUTOR` vs `PRIVILEGED_ADMIN`)."""

    def __init__(
        self,
        role_stores: dict[int, str] | None = None,
        *,
        relax_for_lifting: bool = True,
    ) -> None:
        self.role_stores: dict[int, str] = {a & MASK160: n for a, n in (role_stores or {}).items()}
        self.relax_for_lifting = relax_for_lifting

    @classmethod
    def auto_detect(
        cls,
        contracts: dict[int, ContractArtifact],
        *,
        relax_for_lifting: bool = True,
    ) -> RoleGuardVirtualizer:
        stores: dict[int, str] = {}
        for addr, art in contracts.items():
            if detect_solidity_library_guard(art.runtime_bytecode, addr):
                continue
            named_sels = {
                sh for sig, sh in art.method_identifiers.items() if not sig.startswith("fn_0x")
            }
            sels = named_sels if named_sels else set(art.selectors_to_sig.keys())
            if sels & {"ac4ab3fb", "91d14854"}:
                stores[addr & MASK160] = art.name
        return cls(stores, relax_for_lifting=relax_for_lifting)

    def handle_external_call(
        self,
        st: Any,
        rec: ExtCallRecord,
        *,
        resolved_target: int | None = None,
    ) -> tuple[z3.BitVecRef, list[z3.BitVecRef], z3.BitVecRef] | None:
        if rec.opcode not in ("STATICCALL", "CALL") or not isinstance(rec.selector, str):
            return None
        sel = rec.selector.lower().removeprefix("0x")
        info = STANDARD_ROLE_SELECTORS.get(sel)
        if info is None:
            return None
        t_int = resolved_target if resolved_target is not None else as_int(rec.target)
        # Match registered role store OR unambiguous `RoleStore.hasRole(address,bytes32)` selector
        if self.role_stores and t_int is not None and (t_int & MASK160) not in self.role_stores:
            if sel != "ac4ab3fb":
                return None

        kind, acc_idx, role_idx = info
        role_int = as_int(rec.args[role_idx]) if (role_idx is not None and role_idx < len(rec.args)) else None
        role_name = KNOWN_ROLE_HASHES.get(role_int, f"0x{role_int:064x}"[:18]) if role_int is not None else kind
        is_admin = any(h in role_name.upper() for h in _ADMIN_ROLE_NAME_HINTS)
        st.required_roles.append({
            "store_addr": hex(t_int & MASK160) if t_int is not None else str(rec.target)[:42],
            "selector": "0x" + sel,
            "role_name": role_name,
            "is_admin_role": is_admin,
            "account_expr": str(rec.args[acc_idx])[:48] if acc_idx < len(rec.args) else "",
            "pc": rec.pc,
        })
        if self.relax_for_lifting:
            return (BV1, [BV1], bv(32))
        return None


# ============================================================================
# 4. Symbolic Oracle / Price-Verifier Virtualizer (Zero `ecrecover` Loop Stalls!)
# ============================================================================

ORACLE_MIN_WORLD_KEY_BASE = -(1 << 167)
ORACLE_MAX_WORLD_KEY_BASE = -(1 << 167) - (1 << 161)

STANDARD_ORACLE_SELECTORS: dict[str, str] = {
    # GMX V2 Oracle
    "3d333c85": "set_prices_noop",          # setPrices((address[],address[],bytes[]))
    "c7a667f4": "set_prices_noop",          # setPricesForAtomicAction(...)
    "00ccf155": "clear_prices_noop",        # clearAllPrices()
    "070211e6": "noop",                     # validateSequencerUp()
    "5dcf7194": "get_min_max_price",        # getPrimaryPrice(address) -> (uint256,uint256)
    "6e0cb231": "get_min_max_price",        # getPrimaryRawPrice(address) -> (uint256,uint256)
    "a2bbd604": "get_min_max_price",        # primaryPrices(address) -> (uint256,uint256)
    "0c06c606": "get_min_max_price",        # primaryRawPrices(address) -> (uint256,uint256)
    "47cba33d": "set_min_max_price",        # setPrimaryPrice(address,(uint256,uint256))
    "71604245": "get_timestamp",            # maxTimestamp() -> uint256
    "f002606b": "get_timestamp",            # minTimestamp() -> uint256
    "7901828d": "get_count",                # getTokensWithPricesCount() -> uint256
    # Chainlink / Pyth generic verifiers
    "ef9e5e28": "set_prices_noop",          # Pyth updatePriceFeeds(bytes[])
    "feaf968c": "chainlink_latest_round",   # Chainlink latestRoundData() -> (roundId, answer, startedAt, updatedAt, answeredInRound)
    "50d25bcd": "chainlink_latest_answer",  # Chainlink latestAnswer() -> int256
}


class SymbolicOracleVirtualizer:
    """Virtualizes external signed-oracle pre-hooks (`Oracle.setPrices`, `Pyth.updatePriceFeeds`,
    `Oracle.getPrimaryPrice`, `Chainlink.latestRoundData`) in O(1) as symbolic price arrays
    `0 < P_min[token] <= P_max[token]` — eliminating `ecrecover`/signature-loop timeouts while
    preserving full symbolic price-spread sensitivity (`P_min < P_max`)!"""

    def __init__(self, oracles: dict[int, str] | None = None) -> None:
        self.oracles: dict[int, str] = {a & MASK160: n for a, n in (oracles or {}).items()}

    @classmethod
    def auto_detect(cls, contracts: dict[int, ContractArtifact]) -> SymbolicOracleVirtualizer:
        oracles: dict[int, str] = {}
        for addr, art in contracts.items():
            if detect_solidity_library_guard(art.runtime_bytecode, addr):
                continue
            named_sels = {
                sh for sig, sh in art.method_identifiers.items() if not sig.startswith("fn_0x")
            }
            sels = named_sels if named_sels else set(art.selectors_to_sig.keys())
            if len(sels & set(STANDARD_ORACLE_SELECTORS.keys())) >= 2 or (sels & {"5dcf7194", "3d333c85"}):
                oracles[addr & MASK160] = art.name
        return cls(oracles)

    def _arrays(self, st: Any, oracle_addr: int) -> tuple[int, int, z3.ArrayRef, z3.ArrayRef]:
        k_min = ORACLE_MIN_WORLD_KEY_BASE - (oracle_addr & MASK160)
        k_max = ORACLE_MAX_WORLD_KEY_BASE - (oracle_addr & MASK160)
        name = self.oracles.get(oracle_addr, f"Oracle_0x{oracle_addr:x}")
        a_min = st.world_storage.get(k_min)
        if a_min is None:
            a_min = z3.Array(f"ORACLE_{name}_Pmin", BV256, BV256)
            st.world_storage[k_min] = a_min
        a_max = st.world_storage.get(k_max)
        if a_max is None:
            a_max = z3.Array(f"ORACLE_{name}_Pmax", BV256, BV256)
            st.world_storage[k_max] = a_max
        return k_min, k_max, a_min, a_max

    def handle_external_call(
        self,
        st: Any,
        rec: ExtCallRecord,
        *,
        step_prefix: str = "tx0",
        resolved_target: int | None = None,
    ) -> tuple[z3.BitVecRef, list[z3.BitVecRef], z3.BitVecRef] | None:
        if rec.opcode not in ("CALL", "STATICCALL") or not isinstance(rec.selector, str):
            return None
        sel = rec.selector.lower().removeprefix("0x")
        kind = STANDARD_ORACLE_SELECTORS.get(sel)
        if kind is None:
            return None
        t_int = resolved_target if resolved_target is not None else as_int(rec.target)
        if t_int is None and len(self.oracles) == 1 and sel in ("5dcf7194", "6e0cb231", "a2bbd604", "0c06c606", "3d333c85", "00ccf155", "c7a667f4", "47cba33d"):
            t_int = next(iter(self.oracles.keys()))
        if t_int is None:
            return None
        t_int &= MASK160
        if self.oracles and t_int not in self.oracles:
            # Still allow unambiguous GMX Oracle selectors even if Oracle address came from storage
            if sel not in ("5dcf7194", "6e0cb231", "3d333c85", "00ccf155", "c7a667f4"):
                return None

        name = self.oracles.get(t_int, "Oracle")
        if kind in ("set_prices_noop", "clear_prices_noop", "noop"):
            return (BV1, [], BV0)
        if kind == "get_timestamp":
            ts = z3.BitVec(f"{step_prefix}_oracle_ts", 256)
            return (BV1, [ts], bv(32))
        if kind == "get_count":
            return (BV1, [bv(2)], bv(32))
        if kind == "get_min_max_price" and len(rec.args) >= 1:
            tok = simp_bv(rec.args[0] & bv(MASK160))
            _, _, a_min, a_max = self._arrays(st, t_int)
            pmin = simp_bv(z3.Select(a_min, tok))
            pmax = simp_bv(z3.Select(a_max, tok))
            st.guards.append(
                GuardTag(
                    tag_id=f"{step_prefix}_oracle_bounds_{rec.ordinal}",
                    contract=name,
                    selector=sel,
                    pc=rec.pc,
                    kind="premise",
                    branch_taken=True,
                    expr=z3.And(z3.UGT(pmin, BV0), z3.ULE(pmin, pmax)),
                    source_loc=f"{name}.getPrimaryPrice(token): 0 < P_min <= P_max",
                )
            )
            return (BV1, [pmin, pmax], bv(64))
        if kind == "set_min_max_price" and len(rec.args) >= 3 and rec.opcode == "CALL":
            tok = simp_bv(rec.args[0] & bv(MASK160))
            pmin, pmax = rec.args[1], rec.args[2]
            k_min, k_max, a_min, a_max = self._arrays(st, t_int)
            st.world_storage[k_min] = z3.Store(a_min, tok, pmin)
            st.world_storage[k_max] = z3.Store(a_max, tok, pmax)
            return (BV1, [], BV0)
        if kind == "chainlink_latest_round":
            _, _, a_min, _ = self._arrays(st, t_int)
            ans = simp_bv(z3.Select(a_min, BV0))
            st.guards.append(
                GuardTag(
                    tag_id=f"{step_prefix}_cl_pos_{rec.ordinal}",
                    contract=name,
                    selector=sel,
                    pc=rec.pc,
                    kind="premise",
                    branch_taken=True,
                    expr=z3.SGT(ans, BV0),
                    source_loc=f"{name}.latestRoundData(): answer > 0",
                )
            )
            ts = z3.BitVec(f"{step_prefix}_cl_ts", 256)
            return (BV1, [BV1, ans, ts, ts, BV1], bv(160))
        if kind == "chainlink_latest_answer":
            _, _, a_min, _ = self._arrays(st, t_int)
            ans = simp_bv(z3.Select(a_min, BV0))
            return (BV1, [ans], bv(32))
        return None
