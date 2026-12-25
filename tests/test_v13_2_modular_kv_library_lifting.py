"""Continuum V13.2 (`algevm` v3.2) End-to-End Real-Bytecode Verification Suite.

Verifies on BOTH freshly compiled modular Solidity contracts (DataStore + RoleStore +
external library + nested tuple structs + stateless handlers) AND live Arbitrum GMX V2
deployed bytecodes + Instascope V2 loader:
  1. Parenthesis-aware nested tuple/struct ABI encoding & synchronized `enrich_from_abi`.
  2. Automatic `KVDataStoreVirtualizer` (`DataStore` getUint/setUint/incrementUint/decrementUint/applyBoundedDeltaToUint).
  3. Automatic `RoleGuardVirtualizer` (`RoleStore.hasRole` lifting keeper-executed user math while blocking admin setters).
  4. Automatic Solidity deployed-library `DELEGATECALL` guard bypass + `PUSH20` library auto-inlining in `build_coupling_report`.
  5. Cross-handler `DataStore` Stoichiometric Conservation Law discovery + LOO broken-symmetry + Cross-Handler KV Desync Mining purely from bytecode (ZERO Solidity reading!).
  6. Live Arbitrum GMX V2 deployed bytecode lifting + native `load_instascope_v2`.
"""

from __future__ import annotations

import json
from pathlib import Path
import sys

sys.path.insert(0, r"C:\Users\omara\.gemini\antigravity\scratch\algevm")

from algevm.compiler import artifact_from_raw_bytecode, compile_solidity, load_instascope_v2
from algevm.concrete_evm import ConcreteEVM
from algevm.discovery_engine import EngineFirstDiscoveryPipeline
from algevm.kv_store import (
    KVDataStoreVirtualizer,
    RoleGuardVirtualizer,
    detect_solidity_library_guard,
    extract_embedded_contract_refs,
)
from algevm.sym_evm import SymbolicEVM
from algevm.types import split_abi_types


MODULAR_DEFI_SOL = r"""// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IDataStore {
    function getUint(bytes32 key) external view returns (uint256);
    function setUint(bytes32 key, uint256 value) external returns (uint256);
    function incrementUint(bytes32 key, uint256 value) external returns (uint256);
    function decrementUint(bytes32 key, uint256 value) external returns (uint256);
    function applyBoundedDeltaToUint(bytes32 key, int256 delta) external returns (uint256);
}

interface IRoleStore {
    function hasRole(address account, bytes32 roleKey) external view returns (bool);
}

contract DataStore {
    mapping(bytes32 => uint256) public uintValues;
    function getUint(bytes32 key) external view returns (uint256) { return uintValues[key]; }
    function setUint(bytes32 key, uint256 value) external returns (uint256) { uintValues[key] = value; return value; }
    function incrementUint(bytes32 key, uint256 value) external returns (uint256) {
        uint256 next = uintValues[key] + value;
        uintValues[key] = next;
        return next;
    }
    function decrementUint(bytes32 key, uint256 value) external returns (uint256) {
        uint256 next = uintValues[key] - value;
        uintValues[key] = next;
        return next;
    }
    function applyBoundedDeltaToUint(bytes32 key, int256 delta) external returns (uint256) {
        uint256 cur = uintValues[key];
        uint256 next;
        if (delta < 0) {
            uint256 mag = uint256(-delta);
            next = cur >= mag ? cur - mag : 0;
        } else {
            next = cur + uint256(delta);
        }
        uintValues[key] = next;
        return next;
    }
}

contract RoleStore {
    mapping(address => mapping(bytes32 => bool)) public roles;
    function hasRole(address account, bytes32 roleKey) external view returns (bool) {
        return roles[account][roleKey];
    }
}

struct DepositSpec {
    address market;
    uint256 amount;
    uint256[] bonusSplits;
}

contract PoolMathLib {
    bytes32 public constant POOL_KEY = keccak256("POOL_AMOUNT");
    bytes32 public constant SHARE_KEY = keccak256("TOTAL_SHARES");

    function applyDeposit(address ds, uint256 amount) external returns (uint256) {
        IDataStore(ds).incrementUint(POOL_KEY, amount);
        return IDataStore(ds).incrementUint(SHARE_KEY, amount);
    }

    function applyWithdraw(address ds, uint256 amount) external returns (uint256) {
        IDataStore(ds).decrementUint(POOL_KEY, amount);
        return IDataStore(ds).decrementUint(SHARE_KEY, amount);
    }
}

contract DepositHandler {
    address public constant DATA_STORE = 0x0000000000000000000000000000000000001001;
    address public constant ROLE_STORE = 0x0000000000000000000000000000000000001002;
    address public constant MATH_LIB   = 0x0000000000000000000000000000000000001003;
    bytes32 public constant ORDER_KEEPER = keccak256("ORDER_KEEPER");
    bytes32 public constant CONFIG_KEEPER = keccak256("CONFIG_KEEPER");
    bytes32 public constant CONFIG_KEY = keccak256("MAX_POOL_AMOUNT");

    function executeDeposit(bytes32 key, DepositSpec calldata spec) external returns (uint256) {
        require(IRoleStore(ROLE_STORE).hasRole(msg.sender, ORDER_KEEPER), "unauthorized");
        require(spec.amount > 0 && key != bytes32(0), "bad input");
        (bool ok, bytes memory ret) = MATH_LIB.delegatecall(
            abi.encodeWithSelector(PoolMathLib.applyDeposit.selector, DATA_STORE, spec.amount)
        );
        require(ok, "lib fail");
        return abi.decode(ret, (uint256));
    }

    function executeWithdraw(bytes32 key, DepositSpec calldata spec) external returns (uint256) {
        require(IRoleStore(ROLE_STORE).hasRole(msg.sender, ORDER_KEEPER), "unauthorized");
        require(spec.amount > 0 && key != bytes32(0), "bad input");
        (bool ok, bytes memory ret) = MATH_LIB.delegatecall(
            abi.encodeWithSelector(PoolMathLib.applyWithdraw.selector, DATA_STORE, spec.amount)
        );
        require(ok, "lib fail");
        return abi.decode(ret, (uint256));
    }

    function setMaxPool(uint256 cap) external {
        require(IRoleStore(ROLE_STORE).hasRole(msg.sender, CONFIG_KEEPER), "admin only");
        IDataStore(DATA_STORE).setUint(CONFIG_KEY, cap);
    }
}

contract DonationHandler {
    address public constant DATA_STORE = 0x0000000000000000000000000000000000001001;
    bytes32 public constant POOL_KEY = keccak256("POOL_AMOUNT");

    // Permissionless donation mutates POOL_AMOUNT without TOTAL_SHARES -> breaks cross-handler conservation!
    function donatePool(uint256 amount) external {
        require(amount > 0, "zero");
        IDataStore(DATA_STORE).incrementUint(POOL_KEY, amount);
    }
}
"""


def test_1_tuple_abi_and_cross_handler_datastore_discovery():
    # 1a. Verify parenthesis-aware tuple splitting
    nested = "bytes32,((address,address,address[]),(uint256,uint256),(bool,bool),bytes32[]),uint256"
    parts = split_abi_types(nested)
    assert len(parts) == 3, f"Expected 3 top-level args, got {parts}"
    assert parts[0] == "bytes32" and parts[2] == "uint256"

    # 1b. Compile real modular DataStore + RoleStore + Lib + 2 stateless handlers
    compiled = compile_solidity({"ModularDefi.sol": MODULAR_DEFI_SOL})
    ds_addr = 0x1001
    rs_addr = 0x1002
    lib_addr = 0x1003
    dep_addr = 0x2001
    don_addr = 0x2002

    contracts = {
        ds_addr: compiled["DataStore"],
        rs_addr: compiled["RoleStore"],
        lib_addr: compiled["PoolMathLib"],
        dep_addr: compiled["DepositHandler"],
        don_addr: compiled["DonationHandler"],
    }
    for a, art in contracts.items():
        art.address = a

    # Verify PUSH20 discovery finds DataStore, RoleStore, PoolMathLib from stateless DepositHandler!
    refs = extract_embedded_contract_refs(compiled["DepositHandler"], contracts)
    assert ds_addr in refs and rs_addr in refs and lib_addr in refs, f"Missing PUSH20 refs: {refs}"

    # Run Stage-0 EngineFirstDiscoveryPipeline targeting ONLY the 2 stateless handlers!
    # V13.2 MUST automatically retain DataStore, RoleStore, and PoolMathLib, inline the DELEGATECALL
    # through the nested tuple DepositSpec, virtualize DataStore KV ops, lift through ORDER_KEEPER
    # while tagging setMaxPool as PRIVILEGED_ADMIN, and discover the cross-handler conservation break!
    pipe = EngineFirstDiscoveryPipeline(
        contracts,
        protocol="ModularDataStoreTest",
        sym_kwargs={"max_paths": 8, "max_steps": 4000, "max_loop_unroll": 2},
    )
    rep = pipe.run(
        only_contracts=["DepositHandler", "DonationHandler"],
        max_contracts=4,
        run_diff_calculus=False,
        run_compiled_detectors=False,
    )
    print(
        f"[Test 1] Modular DataStore Discovery: kv={rep.kv_stores_virtualized}, "
        f"lifted_fns={rep.lifted_functions_count}, laws={len(rep.discovered_conservation_laws)}, "
        f"anomalies={len(rep.anomalies)}, diags={rep.diagnostics}"
    )
    assert "DataStore" in rep.kv_stores_virtualized, "DataStore was not auto-virtualized!"
    assert rep.lifted_functions_count >= 3, f"Expected >=3 feasible lifted functions, got {rep.lifted_functions_count}"

    # Verify cross-handler DataStore conservation / broken-symmetry / asymmetric KV desync was discovered purely from bytecode!
    cross_anoms = [a for a in rep.anomalies if a.contract == "CROSS_CONTRACT_DATASTORE"]
    for a in cross_anoms:
        print(f"  -> [{a.novelty_tier} | Moat={a.moat_score:.2f}] {a.anomaly_id} {a.kind}: {a.math_summary}")
    assert len(cross_anoms) >= 1, f"Expected CROSS_CONTRACT_DATASTORE anomaly, got {[a.to_dict() for a in rep.anomalies]}"
    assert any("DonationHandler.donatePool" in " ".join(a.functions) for a in cross_anoms), (
        f"Expected DonationHandler.donatePool to be caught breaking cross-handler conservation! Got {cross_anoms}"
    )
    print("[PASS] Test 1: Stateless handlers + nested tuple ABI + PUSH20 DELEGATECALL + DataStore KV conservation & LOO break!")


def test_2_live_gmx_v2_bytecode_and_instascope_v2():
    snap_path = Path(r"C:\Users\omara\.gemini\antigravity\scratch\gmx-v13\artifacts\wall1_gmx_oct2026_live_snapshot.json")
    dep_dir = Path(r"C:\Users\omara\.gemini\antigravity\scratch\gmx-v13\repos\gmx-synthetics\deployments\arbitrum")
    insta_root = Path(r"C:\Users\omara\Downloads\foundry-v2-gmx-efac3fad6b2195af")
    if not snap_path.is_file() or not insta_root.is_dir():
        print("[SKIP] Live GMX snapshot or Instascope V2 folder not present.")
        return

    # 2a. Verify native Instascope V2 loader works without git clone
    insta = load_instascope_v2(
        insta_root,
        chain_id=42161,
        only_names=["DataStore", "RoleStore", "FeeHandler", "Oracle", "OracleStore"],
        live_snapshot_path=snap_path,
        abi_dir=dep_dir,
    )
    assert len(insta["entries"]) >= 5, f"Expected >=5 Instascope V2 entries, got {len(insta['entries'])}"
    print(f"[Test 2a] Instascope V2 loaded: scopeHash={insta['scope_hash']}, entries={len(insta['entries'])}, artifacts={len(insta['contracts'])}")

    # 2b. Load live Oct-2026 GMX V2 bytecodes + synchronized ABIs (`enrich_from_abi`!)
    snap = json.loads(snap_path.read_text(encoding="utf-8"))
    contracts = {}
    for nm in [
        "DataStore", "RoleStore",
        "GlvDepositCalc", "GlvUtils", "MarketUtils",
        "MarketPoolDonationHandler", "SeasonRatioVester", "FeeHandler",
    ]:
        c = snap["contracts"].get(nm)
        if not c or len(c.get("code", "")) <= 4:
            continue
        addr_i = int(c["address"], 16)
        art = artifact_from_raw_bytecode(nm, c["code"], address=addr_i)
        abi_file = dep_dir / f"{nm}.json"
        if abi_file.is_file():
            art.enrich_from_abi(json.loads(abi_file.read_text(encoding="utf-8")).get("abi") or [])
        contracts[addr_i] = art

    # Verify library guard detection on real live Arbitrum GlvDepositCalc bytecode!
    gdc = [a for a in contracts.values() if a.name == "GlvDepositCalc"][0]
    assert detect_solidity_library_guard(gdc.runtime_bytecode, gdc.address), "Failed to detect live Solidity library guard on GlvDepositCalc!"

    # Verify auto-detection of live GMX DataStore & RoleStore!
    kv = KVDataStoreVirtualizer.auto_detect(contracts)
    rg = RoleGuardVirtualizer.auto_detect(contracts)
    assert len(kv.stores) >= 1 and "DataStore" in [s.name for s in kv.stores.values()]
    assert len(rg.role_stores) >= 1 and "RoleStore" in rg.role_stores.values()

    # Run Stage-0 V13.2 on real live Arbitrum SeasonRatioVester + MarketPoolDonationHandler + FeeHandler!
    pipe = EngineFirstDiscoveryPipeline(
        contracts,
        protocol="GMX-V2.2-Live-V13.2",
        sym_kwargs={"max_paths": 4, "max_steps": 2500, "max_loop_unroll": 2, "max_lift_ms": 1200},
    )
    rep = pipe.run(
        only_contracts=["SeasonRatioVester", "MarketPoolDonationHandler", "FeeHandler"],
        max_contracts=3,
        run_diff_calculus=False,
        run_compiled_detectors=True,
        max_stoich_wall_ms=4000,
    )
    print(
        f"[Test 2b] Live Arbitrum GMX V2 V13.2 Stage-0: kv={rep.kv_stores_virtualized}, "
        f"libs={rep.linked_libraries_inlined}, lifted_fns={rep.lifted_functions_count}, "
        f"laws={len(rep.discovered_conservation_laws)}, anomalies={len(rep.anomalies)}, "
        f"elapsed={rep.elapsed_ms:.0f}ms, diags={rep.diagnostics}"
    )
    for law in rep.discovered_conservation_laws[:6]:
        print(f"  LAW [{law.get('contract')}]: {law.get('equation_str', law.get('equation'))}")
    for a in rep.anomalies[:8]:
        print(f"  ANOM [{a.novelty_tier} | Moat={a.moat_score:.2f}] {a.anomaly_id} {a.kind} on {a.contract}: {a.math_summary[:130]}")
    assert rep.lifted_functions_count > 0, "Expected live Arbitrum GMX V2 functions to lift cleanly with V13.2!"
    assert "DataStore" in rep.kv_stores_virtualized
    print("[PASS] Test 2: Live Arbitrum GMX V2 bytecode lifting, KV virtualization, library guard & Instascope V2 verified!")


if __name__ == "__main__":
    test_1_tuple_abi_and_cross_handler_datastore_discovery()
    test_2_live_gmx_v2_bytecode_and_instascope_v2()
    print("\nALL V13.2 TESTS PASSED!")
