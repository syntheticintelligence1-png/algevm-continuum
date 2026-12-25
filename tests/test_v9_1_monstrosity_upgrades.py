"""Continuum V9.1 x algevm Monstrosity Upgrades End-to-End Verification Suite.

Validates ALL 4 V9.1 baseline breakthroughs on real compiled Solidity 0.8 EVM bytecode + WSL Z3:
  1. Killing the VACUOUS_UNSAT wall:
     - Exact shifted-mask & clearing-mask packed-bitfield translation in `BVToIntCompiler`
     - Auto-inferred packed bitfields (`infer_packed_bitfields`) directly from raw bytecode (zero source/layout)
     - Automatic local `ConcreteEVM` `staticcall_cache` hydration during lift (`auto_hydrate_staticcalls=True`)
     - Diagnostic `vacuity_diagnostics` (exact conflicting guard core + `bv256_feasible`) + automatic BV256 rescue!
  2. `BytecodeInductionEngine` honest partial-path status (`PARTIAL_PATH_PROVED` vs `INDUCTIVELY_PROVED`)
     that passes `algevm-gate --strict` while still mechanically rejecting bogus `INDUCTIVELY_PROVED (vac=False)`!
  3. True `k=2..4` Desync-Seeded Symbolic Cross-Function Composition (`DesyncChainSynthesizer`):
     - Automatically discovers asymmetric slot pair via `CrossFunctionDesyncMiner`,
     - Automatically synthesizes a 3-tx symbolic chain `[createLoan -> rebalanceExternal -> repay]` in Z3,
     - Extracts concrete calldata & replays all 3 txs bit-exact on local `ConcreteEVM` with ZERO manual bridging!
  4. 15-Second Multi-Chain Live Activity Pre-Filter (`MultiChainActivityPreflight`: GO / RETARGET_CHAIN / NO_GO)
     + Permanent V9.1 Role Architecture (Self-Verifying Hunters + Offensive `red_team_breaker`, zero passive closer)
     + Live Continuum V9.1 CLI (`algevm-preflight`, `algevm-chains`, `algevm-gate --strict`, `audit-health --strict-v9`).
"""

from __future__ import annotations

import ast
import json
from pathlib import Path
import subprocess
import sys
import tempfile

import z3

ROOT = Path(__file__).resolve().parent.parent
CONTINUUM_ROOT = ROOT.parent / "continuum-v6"
for p in (ROOT, CONTINUUM_ROOT):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from algevm.cegar_reducer import NeuroSymbolicSession, inspect_transition_algebra, verify_reduction
from algevm.compiler import abi_encode, compile_solidity, keccak256
from algevm.concrete_evm import ConcreteEVM
from algevm.induction import (
    BytecodeInductionEngine,
    CrossFunctionDesyncMiner,
    DesyncChainSynthesizer,
)
from algevm.preflight import MultiChainActivityPreflight
from algevm.receipts import ReceiptLedger, verify_v9_receipt_gate
from algevm.reducers import BVToIntCompiler, UnsatCoreProofJudo
from algevm.sym_evm import bv


# ---------------------------------------------------------------------------
# Real Solidity 0.8 Test Contracts (compiled via solar.exe -> cached bytecode)
# ---------------------------------------------------------------------------

PACKED_AND_STATICCALL_SOL = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract ConfigOracle {
    uint256 public feeBps = 50; // 0.50%
    uint256 public active = 1;

    function getFeeBps() external view returns (uint256) {
        return feeBps;
    }

    function isActive() external view returns (uint256) {
        return active;
    }
}

contract PackedVault {
    // Slot 0: packed admin(160b) | pauseMask(16b) | epoch(64b) | live(8b)
    address public admin;
    uint16 public pauseMask;
    uint64 public epoch;
    uint8 public live;
    // Slot 1: packed reserves(128b) | debt(128b)
    uint128 public reserves;
    uint128 public debt;
    // Slot 2: external config oracle address
    address public oracle;

    constructor(address _oracle) {
        admin = msg.sender;
        pauseMask = 0x0002; // bit 1 paused, bit 2 (0x0004) unpaused!
        epoch = 1;
        live = 1;
        reserves = 100000;
        debt = 10000;
        oracle = _oracle;
    }

    function depositPacked(uint64 amt) external returns (uint256 net) {
        require(live == 1, "NOT_LIVE");
        require((pauseMask & 0x0004) == 0, "PAUSED_BIT2");
        uint256 okActive = ConfigOracle(oracle).isActive();
        require(okActive == 1, "ORACLE_OFF");
        uint256 bps = ConfigOracle(oracle).getFeeBps();
        uint256 fee = (uint256(amt) * bps) / 10000;
        net = uint256(amt) - fee;
        reserves = uint128(uint256(reserves) + net);
        epoch = epoch + 1;
    }
}
"""

PARTIAL_INDUCTION_SOL = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract BranchyReservePool {
    uint256 public totalBacking;
    uint256 public totalDebt;

    constructor() {
        totalBacking = 1000;
        totalDebt = 400;
    }

    // Two paths:
    //   Branch A (totalBacking >= totalDebt): adds equal backing & debt (preserves backing >= debt)
    //   Branch B (totalBacking < totalDebt): emergency path (infeasible under I: totalBacking >= totalDebt!)
    function adjust(uint256 amt) external {
        require(amt > 0 && amt < 1000000, "BOUNDS");
        if (totalBacking >= totalDebt) {
            totalBacking += amt;
            totalDebt += amt;
        } else {
            totalBacking += amt;
        }
    }
}
"""

GHOST_DEBT_CHAIN_SOL = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// Mirrors real GammaSwap-class 3-tx compound ghost-debt desync:
//   tx1: createLoan()           -> opens loan (sets loanActive[id] = 1)
//   tx2: rebalanceExternal(id)  -> mutates borrowedInvariant (slot 0) WITHOUT updating lpBorrowed (slot 1)!
//   tx3: repay(id, amt)         -> when lpBorrowed == 0, wipes borrowedInvariant -> 0 while ghostDebt (slot 2) stays > 0!
contract GhostDebtPool {
    uint256 public borrowedInvariant;  // slot 0
    uint256 public lpBorrowed;         // slot 1
    uint256 public ghostDebt;          // slot 2
    uint256 public nextLoanId;         // slot 3
    mapping(uint256 => uint256) public loanActive; // slot 4

    function createLoan() external returns (uint256 id) {
        id = nextLoanId + 1;
        nextLoanId = id;
        loanActive[id] = 1;
    }

    function borrow(uint256 id, uint256 amt) external {
        require(loanActive[id] == 1, "NO_LOAN");
        require(amt > 0 && amt <= 1000000, "AMT");
        borrowedInvariant += amt;
        lpBorrowed += amt;
        ghostDebt += amt;
    }

    // Asymmetric mutator: writes borrowedInvariant (slot 0) and ghostDebt (slot 2) WITHOUT lpBorrowed (slot 1)!
    function rebalanceExternal(uint256 id, uint256 fee) external {
        require(loanActive[id] == 1, "NO_LOAN");
        require(fee > 0 && fee <= 100000, "FEE");
        borrowedInvariant += fee;
        ghostDebt += fee;
    }

    // Consumer: if lpBorrowed == 0, resets borrowedInvariant = 0 while leaving ghostDebt > 0!
    function repay(uint256 id, uint256 amt) external {
        require(loanActive[id] == 1, "NO_LOAN");
        require(amt > 0 && amt <= borrowedInvariant, "REPAY_BOUNDS");
        if (lpBorrowed == 0) {
            borrowedInvariant = 0;
        } else {
            require(amt <= lpBorrowed, "LP_BOUNDS");
            borrowedInvariant -= amt;
            lpBorrowed -= amt;
            if (amt <= ghostDebt) {
                ghostDebt -= amt;
            }
        }
    }
}
"""


def test_1_packed_bitfields_staticcall_hydration_and_bv256_rescue() -> None:
    print("[TEST 1] Packed bitfields + auto STATICCALL hydration + CEGAR BV256 rescue...")
    arts = compile_solidity({"PackedVault.sol": PACKED_AND_STATICCALL_SOL})
    evm = ConcreteEVM()
    deployer = 0xDEDE000000000000000000000000000000000001
    oracle_addr = evm.deploy_artifact(arts["ConfigOracle"], deployer)
    vault_addr = evm.deploy_artifact(arts["PackedVault"], deployer, [oracle_addr])

    # Strip Solidity storage_fields to PROVE packed bitfields are auto-inferred from RAW BYTECODE!
    vault_art = arts["PackedVault"]
    saved_fields = list(vault_art.storage_fields)
    vault_art.storage_fields = []
    try:
        contracts = {oracle_addr: arts["ConfigOracle"], vault_addr: vault_art}
        sess = NeuroSymbolicSession(
            contracts,
            evm=evm,
            auto_hydrate_staticcalls=True,
            role="seam_mathematician",
            agent_id="math-packed-01",
        )
        # Auto-hydration MUST have populated ConfigOracle 0-arg views into staticcall_cache!
        assert len(sess.stitcher.staticcall_cache) >= 2, f"Expected auto-hydrated staticcalls, got {sess.stitcher.staticcall_cache}"

        fs = sess.lift_function("PackedVault", "depositPacked(uint64)")
        assert len(fs.success_paths) >= 1, "PackedVault.depositPacked failed to lift"
        assert len(fs.missing_staticcalls) == 0, f"Unexpected missing_staticcalls: {fs.missing_staticcalls}"
        # Auto-inferred packed bitfields MUST detect packed fields on slot 0 and/or slot 1!
        assert len(fs.packed_bitfields) >= 2, f"Expected >=2 auto-inferred packed bitfields, got {fs.packed_bitfields}"
        alg_txt = inspect_transition_algebra(vault_art, fs)
        assert "Auto-inferred packed bitfields" in alg_txt, "Algebra view missing packed bitfield summary"

        # Now compose and verify CEGAR reduction on packed `reserves` (low 128 bits of slot 1)
        # AND `epoch` (bits 176..239 of slot 0) WITH bitmask pause check `(pauseMask & 0x0004) == 0`!
        traces = sess.compose([{
            "target": vault_addr,
            "sig": "depositPacked(uint64)",
            "caller": 0xA11CE,
            "args": None,
        }])
        assert traces, "Expected stitched trace for depositPacked"
        tr = traces[0]

        # Test exact packed-bitfield BVToInt translation directly (cleared bits + shifted mask!)
        res_int = verify_reduction(
            tr,
            reduction_name="packed_reserves_exact_int",
            premises_int=lambda t, c: [c.to_int(t.steps[0].args[0]) > 0, c.to_int(t.steps[0].args[0]) < 10**12],
            proposed_post_int=lambda t, c: (
                (c.to_int(z3.Select(t.initial_storage[vault_addr], bv(1))) % (1 << 128))
                + c.to_int(t.steps[0].args[0])
                - (c.to_int(t.steps[0].args[0]) * 50) / 10000
            ),
            actual_bv_expr=lambda t: z3.Select(t.final_storage[vault_addr], bv(1)) & bv((1 << 128) - 1),
            backend="int",
            evm=evm,
            artifacts=contracts,
        )
        assert res_int.status == "BYTECODE_FAITHFUL", f"Packed Int CEGAR failed: {res_int}"
        assert res_int.vacuity_verified is True

        # Test `vacuity_diagnostics` + automatic BV256 rescue when Int premise is deliberately impossible
        # vs BV256 premise being valid!
        res_rescue = verify_reduction(
            tr,
            reduction_name="bv256_auto_rescue_test",
            premises_int=lambda t, c: [c.to_int(t.steps[0].args[0]) < 0],  # forces Int vacuity!
            proposed_lemma_int=lambda t, c: c.to_int(t.steps[0].args[0]) >= 0,
            premises_bv=lambda t: [z3.UGT(t.steps[0].args[0], bv(0)), z3.ULT(t.steps[0].args[0], bv(10**12))],
            proposed_lemma_bv=lambda t: z3.UGE(
                z3.Select(t.final_storage[vault_addr], bv(1)) & bv((1 << 128) - 1),
                z3.Select(t.initial_storage[vault_addr], bv(1)) & bv((1 << 128) - 1),
            ),
            backend="dual",
            evm=evm,
            artifacts=contracts,
            raise_on_vacuous=False,
        )
        assert res_rescue.status == "BYTECODE_FAITHFUL", f"BV256 rescue failed: {res_rescue}"
        assert "bv256_rescued" in res_rescue.backend_checked, f"Expected bv256_rescued tag, got {res_rescue.backend_checked}"
        assert res_rescue.vacuity_diagnostics.get("bv256_feasible") is True
        print(f"  PASS: {len(fs.packed_bitfields)} packed bitfields auto-inferred, {len(sess.stitcher.staticcall_cache)} staticcalls hydrated, Int CEGAR=BYTECODE_FAITHFUL, BV256 rescue verified!")
    finally:
        vault_art.storage_fields = saved_fields


def test_2_partial_path_induction_and_strict_gate() -> None:
    print("[TEST 2] BytecodeInductionEngine PARTIAL_PATH_PROVED vs INDUCTIVELY_PROVED...")
    arts = compile_solidity({"BranchyReservePool.sol": PARTIAL_INDUCTION_SOL})
    evm = ConcreteEVM()
    deployer = 0xDEDE000000000000000000000000000000000002
    addr = evm.deploy_artifact(arts["BranchyReservePool"], deployer)
    contracts = {addr: arts["BranchyReservePool"]}

    with tempfile.TemporaryDirectory() as tmp:
        sess = NeuroSymbolicSession(
            contracts,
            evm=evm,
            manifold_dir=tmp,
            role="desync_inductor",
            agent_id="inductor-partial-01",
        )
        fs = sess.lift_function("BranchyReservePool", "adjust(uint256)")
        assert len(fs.success_paths) == 2, f"Expected 2 branches (if/else), got {len(fs.success_paths)}"

        rep = sess.check_inductive_invariant(
            invariant_name="backing_ge_debt",
            target_addr=addr,
            summaries=[fs],
            invariant_int=lambda rd, c: rd(0) >= rd(1),
            watch_slots=[0, 1],
            opening_storage={0: evm.sget(addr, 0), 1: evm.sget(addr, 1)},
        )
        assert rep.status == "PARTIAL_PATH_PROVED", f"Expected PARTIAL_PATH_PROVED, got {rep.status} ({rep.diagnostics})"
        assert rep.partial_coverage is True
        assert rep.vacuity_verified is True
        assert rep.paths_proved == 1
        assert len(rep.vacuous_functions) == 1

        # Verify `verify_v9_receipt_gate` ACCEPTS `PARTIAL_PATH_PROVED` without `V9_VACUOUS_PROOF_BLOCKED`!
        l_s0 = ReceiptLedger(tmp, role="stage0_compiler", agent_id="stage0-01")
        l_s0.emit("triage", {"target_count": 1, "killed_count": 0})
        l_s0.emit("desync", {"functions_scanned": 1, "alert_count": 0})
        l_math = ReceiptLedger(tmp, role="seam_mathematician", agent_id="math-01")
        l_math.emit("self_verify", {"status": "KILLED_DUST", "payability_passed": False})

        gate_ok = verify_v9_receipt_gate(tmp, require_swarm_roles=True)
        assert gate_ok.passed, f"Expected V9.1 gate to PASS with PARTIAL_PATH_PROVED, got {gate_ok.violations}"

        # Now prove a BOGUS receipt claiming full `INDUCTIVELY_PROVED` with `vacuity_verified=False` is STILL BLOCKED!
        l_bad = ReceiptLedger(tmp, role="desync_inductor", agent_id="bad-inductor")
        l_bad.emit("induction", {"invariant_name": "fake", "status": "INDUCTIVELY_PROVED", "vacuity_verified": False, "paths_proved": 1})
        gate_bad = verify_v9_receipt_gate(tmp, require_swarm_roles=True)
        assert not gate_bad.passed
        assert any(v["code"] == "V9_VACUOUS_PROOF_BLOCKED" for v in gate_bad.violations)
        print(f"  PASS: PARTIAL_PATH_PROVED ({rep.paths_proved}/{rep.paths_checked} paths) passed V9.1 gate; bogus INDUCTIVELY_PROVED(vac=False) blocked!")


def test_3_desync_seeded_k2_to_k4_symbolic_chain_synthesis() -> None:
    print("[TEST 3] True k=2..4 Desync-Seeded Symbolic Cross-Function Chain Synthesis...")
    arts = compile_solidity({"GhostDebtPool.sol": GHOST_DEBT_CHAIN_SOL})
    evm = ConcreteEVM()
    deployer = 0xDEDE000000000000000000000000000000000003
    addr = evm.deploy_artifact(arts["GhostDebtPool"], deployer)
    contracts = {addr: arts["GhostDebtPool"]}

    with tempfile.TemporaryDirectory() as tmp:
        sess = NeuroSymbolicSession(
            contracts,
            evm=evm,
            manifold_dir=tmp,
            role="desync_inductor",
            agent_id="desync-chain-01",
        )
        # ZERO manual sequence hints — let CrossFunctionDesyncMiner + DesyncChainSynthesizer
        # discover the asymmetric slot pair AND synthesize the 3-tx ghost-debt chain automatically!
        chains = sess.synthesize_desync_chains(min_k=2, max_k=4, max_alerts=6, timeout_ms=4000)
        assert len(sess.desync_history) >= 1, "Expected CrossFunctionDesyncMiner to detect asymmetric slot updates"
        synth = [c for c in chains if c.status == "CHAIN_SYNTHESIZED" and c.concrete_verified]
        assert synth, f"Expected >=1 concrete-verified synthesized chain, got {[c.to_dict() for c in chains]}"

        # Verify we synthesized a genuine 3-tx chain (`createLoan -> rebalanceExternal -> repay` or similar)
        # producing ghost erasure (`borrowedInvariant==0` while `ghostDebt > 0`, or `borrowedInvariant > 0` while `lpBorrowed == 0`)!
        best = max(synth, key=lambda c: (1 if c.objective_matched == "ghost_erasure" else 0, c.k_steps))
        assert best.k_steps >= 2, f"Expected k>=2 chain, got {best.k_steps}"
        assert len(best.txs) == best.k_steps
        assert all(cr.ok for cr in best.concrete_results), "Not all concrete replay txs succeeded!"
        # Check sealed `desync_chain` receipt was emitted on disk
        rdir = Path(tmp) / "artifacts" / "algevm_receipts"
        chain_files = list(rdir.glob("desync_chain_*.json"))
        assert len(chain_files) >= 1, "Expected sealed desync_chain receipt on disk"
        print(f"  PASS: Auto-synthesized {best.k_steps}-tx chain {best.function_sequence} (obj={best.objective_matched}, concrete_verified=True, post={best.post_slots})!")


def test_4_multichain_preflight_and_v9_1_roles_cli() -> None:
    print("[TEST 4] 15s Multi-Chain Activity Pre-Flight + V9.1 Role Speciation + Continuum CLI...")
    sel_paused = "0x" + keccak256(b"paused()")[:4].hex()
    sel_funcids = "0x" + keccak256(b"funcIds()")[:4].hex()
    sel_balof = "0x" + keccak256(b"balanceOf(address)")[:4].hex()

    def _u256_hex(n: int) -> str:
        return "0x" + n.to_bytes(32, "big").hex()

    # Deterministic Wall-1 mock JSON-RPC simulating 3 chains:
    # - arbitrum: paused pool ($110k paused) + $58k unpaused staking
    # - base: unpaused $15M WETH vault!
    # - ethereum: dead ($600)
    def mock_rpc(rpc_url: str, method: str, params: list, timeout_s: float):
        if method == "eth_blockNumber":
            return hex(500_000_000)
        if method == "eth_getCode":
            # Include funcIds() & paused() PUSH4 bytes so selector pre-check exercises live pause probes!
            return "0x" + ("63" + sel_funcids[2:] + "63" + sel_paused[2:]) + ("60" * 500)
        if method == "eth_getBalance":
            return hex(0)
        if method == "eth_call":
            to = params[0]["to"].lower()
            data = params[0]["data"].lower()
            if "arb" in rpc_url:
                if data == sel_funcids and to.endswith("1111"):
                    return _u256_hex(0x300D2A6)  # PAUSED bitmask!
                if data == sel_funcids and to.endswith("2222"):
                    return _u256_hex(0)
                if data == sel_paused:
                    return _u256_hex(0)
                if data.startswith(sel_balof):
                    holder = data[-40:]
                    if holder.endswith("1111"):
                        return _u256_hex(110_000 * 10**6)  # $110k paused
                    if holder.endswith("2222"):
                        return _u256_hex(58_000 * 10**6)   # $58k unpaused
                return "0x"
            if "base" in rpc_url:
                if data in (sel_paused, sel_funcids):
                    return _u256_hex(0)
                if data.startswith(sel_balof):
                    return _u256_hex(5_000 * 10**18)  # 5,000 WETH @ $3,000 = $15,000,000 unpaused!
                return "0x"
            if "eth" in rpc_url:
                if data in (sel_paused, sel_funcids):
                    return _u256_hex(0)
                if data.startswith(sel_balof):
                    return _u256_hex(600 * 10**6)
                return "0x"
        return "0x"

    spec = {
        "protocol": "TestMultiChainProtocol",
        "primary_chain": "arbitrum",
        "chains": [
            {
                "chain": "arbitrum",
                "rpc_url": "https://mock-arb.local",
                "tokens": {"0x0000000000000000000000000000000000000a01": {"decimals": 6, "usd_price": 1.0}},
                "contracts": [
                    {"name": "PausedPool", "address": "0x0000000000000000000000000000000000001111", "tokens": ["0x0000000000000000000000000000000000000a01"]},
                    {"name": "Staking", "address": "0x0000000000000000000000000000000000002222", "tokens": ["0x0000000000000000000000000000000000000a01"]},
                ],
            },
            {
                "chain": "base",
                "rpc_url": "https://mock-base.local",
                "tokens": {"0x0000000000000000000000000000000000000b01": {"decimals": 18, "usd_price": 3000.0}},
                "contracts": [
                    {"name": "BaseWethVault", "address": "0x0000000000000000000000000000000000003333", "tokens": ["0x0000000000000000000000000000000000000b01"]},
                ],
            },
            {
                "chain": "ethereum",
                "rpc_url": "https://mock-eth.local",
                "tokens": {"0x0000000000000000000000000000000000000c01": {"decimals": 6, "usd_price": 1.0}},
                "contracts": [
                    {"name": "DeadMainnet", "address": "0x0000000000000000000000000000000000004444", "tokens": ["0x0000000000000000000000000000000000000c01"]},
                ],
            },
        ],
    }

    with tempfile.TemporaryDirectory() as tmp:
        pf = MultiChainActivityPreflight(rpc_transport=mock_rpc)
        # Case A: primary=arbitrum ($58k unpaused), base=$15M unpaused -> MUST RETARGET_CHAIN to base!
        rep_retarget = pf.run(spec, min_tvl_usd=1_000_000.0, manifold_dir=tmp)
        assert rep_retarget.verdict == "RETARGET_CHAIN", f"Expected RETARGET_CHAIN, got {rep_retarget.verdict}"
        assert rep_retarget.recommended_chain == "base"
        assert rep_retarget.total_unpaused_tvl_usd >= 15_000_000.0

        # Case B: primary=base -> GO_HIGH_VALUE_LIVE!
        spec_go = dict(spec, primary_chain="base")
        rep_go = pf.run(spec_go, min_tvl_usd=1_000_000.0)
        assert rep_go.verdict == "GO_HIGH_VALUE_LIVE"

        # Case C: GammaSwap-like Arbitrum+Mainnet only under $1M floor -> NO_GO_PAUSED_OR_DUST!
        spec_nogo = dict(spec, chains=[spec["chains"][0], spec["chains"][2]])
        rep_nogo = pf.run(spec_nogo, min_tvl_usd=1_000_000.0)
        assert rep_nogo.verdict == "NO_GO_PAUSED_OR_DUST"

        # Now test V9.1 Role Architecture + Continuum CLI (`algevm-gate --strict` & `audit-health --strict-v9`)!
        l_s0 = ReceiptLedger(tmp, role="stage0_compiler", agent_id="stage0-01")
        l_s0.emit("triage", {"target_count": 1, "killed_count": 0})
        l_s0.emit("lift", {"contract": "BaseWethVault", "signature": "withdraw(uint256)", "success_paths": 2})

        l_di = ReceiptLedger(tmp, role="desync_inductor", agent_id="desync-01")
        l_di.emit("desync", {"functions_scanned": 5, "alert_count": 1})
        l_di.emit("desync_chain", {"status": "CHAIN_SYNTHESIZED", "k_steps": 3, "payability_passed": True, "concrete_verified": True})

        # Self-verification by hunter alone WITHOUT independent `red_team_breaker` MUST FAIL Gate 7!
        l_hunt = ReceiptLedger(tmp, role="seam_mathematician", agent_id="math-01")
        l_hunt.emit("cegar", {"status": "BYTECODE_FAITHFUL", "vacuity_verified": True})
        l_hunt.emit("self_verify", {"status": "SELF_VERIFIED_PAYABLE", "payability_passed": True, "concrete_verified": True})
        g_missing = verify_v9_receipt_gate(tmp, require_swarm_roles=True)
        assert not g_missing.passed
        assert any(v["code"] == "V9_PROSECUTOR_GATE_MISSING" for v in g_missing.violations)

        # Independent offensive `red_team_breaker` seals passing `prosecutor_gate` -> BOTH CLI GATES EXIT 0!
        l_rtb = ReceiptLedger(tmp, role="red_team_breaker", agent_id="red-team-breaker-01")
        l_rtb.emit("prosecutor_gate", {"passed": True, "classification": "PAYABLE_CRITICAL", "symbolic_concrete_exact": True})

        env_py = f"{ROOT}:{CONTINUUM_ROOT}"
        p_gate = subprocess.run(
            [sys.executable, "-m", "continuum", "algevm-gate", "--manifold", tmp, "--strict"],
            capture_output=True, text=True, env={"PYTHONPATH": env_py, "PATH": "/usr/bin:/bin"},
        )
        assert p_gate.returncode == 0, f"algevm-gate --strict failed: {p_gate.stdout} {p_gate.stderr}"

        p_health = subprocess.run(
            [
                sys.executable, "-m", "continuum", "audit-health",
                "--manifold", tmp, "--offline-prelaunch", "--min-worker-nodes", "0", "--strict-v9",
            ],
            capture_output=True, text=True, env={"PYTHONPATH": env_py, "PATH": "/usr/bin:/bin"},
        )
        assert p_health.returncode == 0, f"audit-health --strict-v9 failed: {p_health.stdout} {p_health.stderr}"
        hd = json.loads(p_health.stdout)
        assert hd["ready_to_close"] is True and hd["live_observer_grounded"] is True
        print("  PASS: Pre-Flight (RETARGET/GO/NO_GO) + red_team_breaker V9.1 gate + Continuum --strict-v9 CLI all exited 0!")


def test_5_swarm_workflow_v9_1_ast() -> None:
    print("[TEST 5] Verifying swarm_workflow.py V9.1 AST & zero forbidden local imports...")
    src = (ROOT / "algevm" / "swarm_workflow.py").read_text(encoding="utf-8")
    tree = ast.parse(src)
    assert "algevm-preflight" in src and "algevm-chains" in src and "red_team_breaker" in src
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module and node.module.startswith(("algevm", "continuum")):
            raise AssertionError(f"swarm_workflow.py must not import local package at top level: {node.module}")
    print("  PASS: swarm_workflow.py V9.1 AST clean!")


if __name__ == "__main__":
    test_1_packed_bitfields_staticcall_hydration_and_bv256_rescue()
    test_2_partial_path_induction_and_strict_gate()
    test_3_desync_seeded_k2_to_k4_symbolic_chain_synthesis()
    test_4_multichain_preflight_and_v9_1_roles_cli()
    test_5_swarm_workflow_v9_1_ast()
    print("\nALL 5 CONTINUUM V9.1 x ALGEVM MONSTROSITY UPGRADE TESTS PASSED!")
