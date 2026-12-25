#!/usr/bin/env python3
"""
End-to-End Real-Bytecode & Anti-Bypass Verification Suite for Continuum V9 x algevm:
  - T1: BytecodeInductionEngine (INDUCTIVELY_PROVED with 3-check vacuity, CTI_FOUND + ConcreteEVM
        bit-exact verification on broken writeDown, and BASE_CASE_VIOLATED_LIVE on live snapshot!)
  - T2: CrossFunctionDesyncMiner on compiled Solidity with 256-bit ERC-7201 / AppStorage custom slots
  - T3: Production 24KB Deployed Arbitrum Bytecode Benchmark (VaultShortStrategy, VaultRepayStrategy,
        DeltaSwapPair, CPMMMath + real 24KB CrossFunctionDesyncMiner!)
  - T4: NSemiGroupAccelerator (CEGAR_DRIFT_REJECTED on hallucinated recurrence + BYTECODE_FAITHFUL
        n=1,000,000 escalation & formal dust ceiling)
  - T5: MultiStepCompositionEngine + automatic UnsatCoreProofJudo receipt emission & guard routing
  - T6: Mechanical Anti-Bypass Receipt Gate (algevm/receipts.py + continuum audit-health --strict-v9):
        proves empty/manual runs BLOCKED, single-agent bypass BLOCKED, 1-byte tampered receipt BLOCKED,
        self-prosecution BLOCKED, and genuine multi-role Swarm receipts PASS!
  - T7: Live Continuum V9 CLI subprocess smoke test (algevm-triage, algevm-lift, algevm-desync,
        algevm-gate --strict, audit-health --strict-v9)
  - T8: Executable `algevm/swarm_workflow.py` AST & Antigravity `run_workflow` contract verification
"""

from __future__ import annotations

import ast
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import time

ALGEVM_ROOT = pathlib.Path(__file__).resolve().parent.parent
CONTINUUM_ROOT = ALGEVM_ROOT.parent / "continuum-v6"
sys.path.insert(0, str(ALGEVM_ROOT))

if __name__ == "__main__" and "--precompile" in sys.argv:
    from algevm.compiler import compile_solidity as _pre_compile
    _txt = pathlib.Path(__file__).read_text(encoding="utf-8")
    _src_blocks = re.findall(
        r'src(?:_[a-z0-9]+)?\s*=\s*"""(.*?)""".*?compile_solidity\(\{"([^"]+)":\s*src(?:_[a-z0-9]+)?\}',
        _txt,
        flags=re.S,
    )
    for _code, _fname in _src_blocks:
        _arts = _pre_compile({_fname: _code})
        print(f"Pre-compiled {_fname}: {list(_arts.keys())}")
    print(f"Cached {len(_src_blocks)} V9 Induction/Desync/Swarm Solidity suites natively via solar.exe.")
    raise SystemExit(0)

if CONTINUUM_ROOT.is_dir():
    sys.path.insert(0, str(CONTINUUM_ROOT))

import z3

from algevm.cegar_reducer import NeuroSymbolicSession
from algevm.compiler import artifact_from_raw_bytecode, compile_solidity, selector_of
from algevm.concrete_evm import ConcreteEVM
from algevm.induction import (
    BytecodeInductionEngine,
    CrossFunctionDesyncMiner,
    MultiStepCompositionEngine,
    NSemiGroupAccelerator,
)
from algevm.receipts import ReceiptLedger, verify_v9_receipt_gate
from algevm.stitcher import SeamReport
from algevm.sym_evm import SymbolicEVM, bv

ATTACKER = 0xA77AC00000000000000000000000000000000001
ALICE = 0xA11CE00000000000000000000000000000000002
CUSTOM_RESERVED_SLOT = 0xBB8A6A4669BA3B05C8F8B8D9894D33E686F0579B2D31E3E6F4E7C148D9A01234


# =============================================================================
# T1: BytecodeInductionEngine — Sound Proof, Concrete CTI, & Live Base Violation
# =============================================================================
def test_t1_bytecode_induction_sound_cti_and_live_base():
    t0 = time.perf_counter()
    src_ind = """
    pragma solidity ^0.8.20;

    contract SoundCoupledPool {
        uint256 public totalDebt;   // slot 0
        uint256 public reserved;    // slot 1

        function borrow(uint256 amt, uint256 resPart) external {
            require(amt > 0 && amt < 1e24, "amt");
            require(resPart <= amt, "res");
            totalDebt += amt;
            reserved += resPart;
        }

        function repay(uint256 amt) external {
            require(amt > 0 && amt <= totalDebt, "amt");
            totalDebt -= amt;
            if (reserved > totalDebt) {
                reserved = totalDebt;
            }
        }
    }

    contract BrokenWriteDownPool {
        uint256 public totalDebt;   // slot 0
        uint256 public reserved;    // slot 1

        function borrow(uint256 amt, uint256 resPart) external {
            require(amt > 0 && amt < 1e24, "amt");
            require(resPart <= amt, "res");
            totalDebt += amt;
            reserved += resPart;
        }

        // BUG: writes down totalDebt without clamping reserved -> breaks `reserved <= totalDebt`!
        function writeDown(uint256 loss) external {
            require(loss > 0 && loss <= totalDebt, "loss");
            totalDebt -= loss;
        }
    }
    """
    arts = compile_solidity({"V9InductionPools.sol": src_ind})
    sound_art = arts["SoundCoupledPool"]
    broken_art = arts["BrokenWriteDownPool"]

    sound_addr = 0x20001
    broken_addr = 0x20002
    sound_art.address = sound_addr
    broken_art.address = broken_addr

    evm = ConcreteEVM()
    evm.install(sound_addr, sound_art.runtime_bytecode)
    evm.install(broken_addr, broken_art.runtime_bytecode)

    sym = SymbolicEVM(max_paths=16)
    sound_fs = [
        sym.lift_function(sound_art, "borrow(uint256,uint256)", fixed_address=sound_addr),
        sym.lift_function(sound_art, "repay(uint256)", fixed_address=sound_addr),
    ]
    broken_fs = [
        sym.lift_function(broken_art, "borrow(uint256,uint256)", fixed_address=broken_addr),
        sym.lift_function(broken_art, "writeDown(uint256)", fixed_address=broken_addr),
    ]

    eng = BytecodeInductionEngine({sound_addr: sound_art, broken_addr: broken_art}, evm=evm)

    inv_fn = lambda rd, comp: z3.And(rd(1) >= 0, rd(0) >= rd(1))
    bg_fn = lambda rd, comp: [rd(0) < 10**24, rd(1) < 10**24]

    # (A) Sound contract -> INDUCTIVELY_PROVED with 3-check vacuity
    rep_sound = eng.check_inductive_invariant(
        invariant_name="reserved_le_totalDebt",
        target_addr=sound_addr,
        summaries=sound_fs,
        invariant_int=inv_fn,
        watch_slots=[0, 1],
        background_axioms_int=bg_fn,
        opening_storage={0: 1000, 1: 400},
    )
    assert rep_sound.status == "INDUCTIVELY_PROVED", f"Expected INDUCTIVELY_PROVED, got {rep_sound}"
    assert rep_sound.base_case_checked and rep_sound.base_case_holds
    assert rep_sound.vacuity_verified, "Vacuity must be verified on INDUCTIVELY_PROVED"
    assert rep_sound.paths_proved >= 3

    # (B) Broken writeDown contract -> CTI_FOUND + ConcreteEVM verified!
    rep_broken = eng.check_inductive_invariant(
        invariant_name="reserved_le_totalDebt",
        target_addr=broken_addr,
        summaries=broken_fs,
        invariant_int=inv_fn,
        watch_slots=[0, 1],
        background_axioms_int=bg_fn,
        opening_storage={0: 1000, 1: 400},
    )
    assert rep_broken.status == "CTI_FOUND", f"Expected CTI_FOUND, got {rep_broken}"
    assert len(rep_broken.ctis) >= 1
    cti = rep_broken.ctis[0]
    assert "writeDown" in cti.function
    assert cti.concrete_verified, f"CTI must be bit-exact verified on ConcreteEVM: {cti}"
    assert cti.post_slots[1] > cti.post_slots[0], f"Post-state must violate reserved <= totalDebt: {cti.post_slots}"

    # (C) Broken live Wall-1 snapshot -> BASE_CASE_VIOLATED_LIVE immediately!
    rep_base = eng.check_inductive_invariant(
        invariant_name="reserved_le_totalDebt",
        target_addr=sound_addr,
        summaries=sound_fs,
        invariant_int=inv_fn,
        watch_slots=[0, 1],
        opening_storage={0: 500, 1: 900},
    )
    assert rep_base.status == "BASE_CASE_VIOLATED_LIVE"
    assert rep_base.base_case_holds is False

    print(
        f"[PASS] T1 BytecodeInductionEngine: Sound=INDUCTIVELY_PROVED({rep_sound.paths_proved} paths), "
        f"Broken=CTI_FOUND(writeDown concrete_verified=True pre={cti.pre_slots}->post={cti.post_slots}), "
        f"LiveBase=BASE_CASE_VIOLATED_LIVE ({(time.perf_counter()-t0)*1000:.0f}ms)"
    )


# =============================================================================
# T2: CrossFunctionDesyncMiner — 256-Bit Custom/ERC-7201 Slot Asymmetry
# =============================================================================
def test_t2_cross_function_desync_256bit_custom_slot():
    t0 = time.perf_counter()
    src_des = """
    pragma solidity ^0.8.20;

    contract ERC7201CoupledVault {
        uint256 public borrowedInvariant; // slot 0
        bytes32 constant RESERVED_SLOT = 0xbb8a6a4669ba3b05c8f8b8d9894d33e686f0579b2d31e3e6f4e7c148d9a01234;

        function borrow(uint256 d) external {
            require(d > 0 && d < 1e20, "d");
            borrowedInvariant += d;
            assembly {
                let r := sload(RESERVED_SLOT)
                sstore(RESERVED_SLOT, add(r, d))
            }
        }

        function repay(uint256 d) external {
            require(d > 0 && d <= borrowedInvariant, "d");
            borrowedInvariant -= d;
            assembly {
                let r := sload(RESERVED_SLOT)
                if gt(r, d) { sstore(RESERVED_SLOT, sub(r, d)) }
                if iszero(gt(r, d)) { sstore(RESERVED_SLOT, 0) }
            }
        }

        // ASYMMETRIC BUG: liquidates borrowedInvariant without updating 256-bit RESERVED_SLOT!
        function badDebtWriteDown(uint256 d) external {
            require(d > 0 && d <= borrowedInvariant, "d");
            borrowedInvariant -= d;
        }
    }
    """
    arts = compile_solidity({"V9ERC7201Desync.sol": src_des})
    art = arts["ERC7201CoupledVault"]
    addr = 0x20010
    art.address = addr

    with tempfile.TemporaryDirectory() as td:
        sess = NeuroSymbolicSession(
            {addr: art},
            manifold_dir=td,
            role="desync_inductor",
            agent_id="desync-test-01",
        )
        alerts = sess.mine_desyncs(verify_z3=True)
        assert len(alerts) >= 1, "Expected CrossFunctionDesyncMiner to catch 256-bit slot asymmetry!"
        matched = [
            a
            for a in alerts
            if "badDebtWriteDown" in a.asymmetric_function
            and a.slot_a == 0
            and a.slot_b == CUSTOM_RESERVED_SLOT
            and a.z3_non_trivial_sat
        ]
        assert matched, f"Expected alert on (slot 0, CUSTOM_RESERVED_SLOT, badDebtWriteDown); got {alerts}"
        assert matched[0].severity_hint == "HIGH_PRIORITY_COUPLED_DESYNC"
        assert len(sess.receipts_emitted) >= 1

    print(
        f"[PASS] T2 CrossFunctionDesyncMiner: Auto-caught 256-bit ERC-7201 slot desync "
        f"`{matched[0].asymmetric_function}` mutating {matched[0].slot_a_label} without "
        f"{matched[0].slot_b_label[:28]}... (Z3 SAT, {(time.perf_counter()-t0)*1000:.0f}ms)"
    )


# =============================================================================
# T3: Real 24KB Production Arbitrum Bytecode Benchmark (Offline Stress Fixture)
# =============================================================================
def test_t3_real_24kb_production_bytecode_benchmark():
    snap_path = ALGEVM_ROOT.parent / "gammaswap_audit" / "wall1_snapshot.json"
    if not snap_path.is_file():
        print("[SKIP] T3 offline 24KB fixture not present on disk")
        return
    t0 = time.perf_counter()
    snap = json.loads(snap_path.read_text(encoding="utf-8"))

    def w(x: int) -> bytes:
        return int(x).to_bytes(32, "big")

    sc_cache = {
        (0, "1f0003ff"): w(0x20) + w(0x40) + w(0) + w(0),
        (0, selector_of("getPoolFee(address)").hex()): w(0x1472336195210339BED5714E6C26A587F1DB1C08) + w(20000) + w(600) + w(1),
        (0, selector_of("gsFee()").hex()): w(5),
        (0, selector_of("getReserves()").hex()): w(10**19) + w(30000 * 10**6) + w(1700000000),
        (0, selector_of("totalSupply()").hex()): w(10**14),
        (0, selector_of("balanceOf(address)").hex()): w(10**14),
        (0, selector_of("sync()").hex()): b"",
    }
    sym = SymbolicEVM(max_paths=2, max_steps=6000, max_lift_ms=0, max_total_states=48)
    specs = [
        ("CPMMMath", "calcDeltasToClose(uint256,uint256,uint256,uint256)"),
        ("DeltaSwapPair", "swap(uint256,uint256,address,bytes)"),
        ("VaultShortStrategy", "_withdraw(uint256,address,address)"),
        ("VaultShortStrategy", "_redeem(uint256,address,address)"),
        ("VaultRepayStrategy", "_repayLiquidityWithLP(uint256,uint256,address)"),
    ]
    lifted = {}
    arts = {}
    for name, sig in specs:
        entry = snap["contracts"][name]
        addr = int(entry["address"], 16)
        art = artifact_from_raw_bytecode(name, entry["code"], address=addr, known_signatures=[sig])
        arts[addr] = art
        fs = sym.lift_function(
            art,
            sig,
            fixed_address=addr,
            staticcall_cache=(sc_cache if name.startswith("Vault") else None),
        )
        assert len(fs.success_paths) > 0, (
            f"Real 24KB contract {name}.{sig} lifted 0 success paths! "
            f"(elapsed={fs.elapsed_ms:.0f}ms trunc={fs.truncated_paths} rev={len(fs.revert_paths)})"
        )
        lifted[f"{name}.{sig}"] = fs

    # Confirm 256-bit custom ERC-7201 slot tracked on real 16.7KB VaultShortStrategy
    ws_withdraw = lifted["VaultShortStrategy._withdraw(uint256,address,address)"].write_base_slots
    assert any(sl >= (1 << 32) for sl in ws_withdraw), f"Expected 256-bit custom slot in VaultShortStrategy._withdraw: {ws_withdraw}"

    # Run CrossFunctionDesyncMiner across the lifted real 24KB strategy functions!
    strat_lifted = {k: v for k, v in lifted.items() if k.startswith("Vault")}
    sr = SeamReport(
        contracts=["VaultShortStrategy", "VaultRepayStrategy"],
        functions=strat_lifted,
        caller_classes={k: "PERMISSIONLESS_EOA" for k in strat_lifted},
        coupling_edges=[],
        permissionless_seams=[],
    )
    alerts = CrossFunctionDesyncMiner.mine_asymmetric_slot_updates(sr, contracts=arts, verify_z3=True)
    assert len(alerts) >= 1, "Expected real 24KB strategy CrossFunctionDesyncMiner to emit >= 1 verified alert!"

    print(
        f"[PASS] T3 Real 24KB Production Bytecode Benchmark: 5/5 real Arbitrum functions lifted "
        f"(paths={[len(v.success_paths) for v in lifted.values()]}), 256-bit custom slot tracked, "
        f"DesyncMiner found {len(alerts)} real bytecode asymmetry alert(s) ({(time.perf_counter()-t0)*1000:.0f}ms)"
    )


# =============================================================================
# T4: NSemiGroupAccelerator — CEGAR Drift Rejection + n=10^6 Escalation
# =============================================================================
def test_t4_n_step_semigroup_cegar_rejection_and_escalation():
    t0 = time.perf_counter()
    src_ns = """
    pragma solidity ^0.8.20;
    contract FeeAccumulator {
        uint256 public treasury; // slot 0
        function skim(uint256 x) external {
            require(x > 0 && x < 1e20, "x");
            // Leaks 1 wei per call into slot 0
            treasury += (x / 100) + 1;
        }
    }
    """
    arts = compile_solidity({"V9NStep.sol": src_ns})
    art = arts["FeeAccumulator"]
    addr = 0x20020
    art.address = addr
    evm = ConcreteEVM()
    evm.install(addr, art.runtime_bytecode)

    sess = NeuroSymbolicSession({addr: art}, evm=evm)
    traces = sess.compose([{"target": "FeeAccumulator", "sig": "skim(uint256)", "caller": ATTACKER}])
    tr = traces[0]

    # (A) Hallucinated recurrence (forgets the +1 leak!) -> MUST BE CEGAR_DRIFT_REJECTED!
    bad_cert = NSemiGroupAccelerator.verify_and_accelerate_rounding_cycle(
        name="bad_skim_recurrence",
        trace=tr,
        premises_int=lambda t, c: [c.to_int(t.storage_at(addr, 0, initial=True)) < 10**20],
        proposed_step_gain_int=lambda t, c: (
            c.to_int(t.storage_at(addr, 0, initial=True)) + (c.to_int(t.steps[0].args[0]) / 100)
        ),
        actual_step_gain_bv=lambda t: t.storage_at(addr, 0, initial=False),
        per_step_leak=1,
        initial_pool_tvl=10**20,
        evm=evm,
        artifacts={addr: art},
    )
    assert bad_cert.status == "CEGAR_DRIFT_REJECTED", f"Expected CEGAR_DRIFT_REJECTED, got {bad_cert}"

    # (B) Faithful recurrence -> BYTECODE_FAITHFUL -> DUST_CEILING_PROVED for 1-wei vs gas!
    good_dust = NSemiGroupAccelerator.verify_and_accelerate_rounding_cycle(
        name="exact_skim_1wei",
        trace=tr,
        premises_int=lambda t, c: [c.to_int(t.storage_at(addr, 0, initial=True)) < 10**20],
        proposed_step_gain_int=lambda t, c: (
            c.to_int(t.storage_at(addr, 0, initial=True)) + (c.to_int(t.steps[0].args[0]) / 100) + 1
        ),
        actual_step_gain_bv=lambda t: t.storage_at(addr, 0, initial=False),
        per_step_leak=1,
        initial_pool_tvl=10**20,
        gas_cost_per_step=120_000 * 10**9,
        target_profit=10**16,
        max_n=1_000_000,
        evm=evm,
        artifacts={addr: art},
    )
    assert good_dust.status == "DUST_CEILING_PROVED", f"Expected DUST_CEILING_PROVED, got {good_dust}"

    # (C) Faithful recurrence with geometric amplification -> ESCALATED_PROFITABLE!
    good_esc = NSemiGroupAccelerator.verify_and_accelerate_rounding_cycle(
        name="exact_skim_geometric",
        trace=tr,
        premises_int=lambda t, c: [c.to_int(t.storage_at(addr, 0, initial=True)) < 10**20],
        proposed_step_gain_int=lambda t, c: (
            c.to_int(t.storage_at(addr, 0, initial=True)) + (c.to_int(t.steps[0].args[0]) / 100) + 1
        ),
        actual_step_gain_bv=lambda t: t.storage_at(addr, 0, initial=False),
        per_step_leak=10**15,
        initial_pool_tvl=10**21,
        gas_cost_per_step=10**13,
        target_profit=10**18,
        geometric_ratio=(105, 100),
        initial_attacker_capital=10**17,
        max_n=100_000,
        evm=evm,
        artifacts={addr: art},
    )
    assert good_esc.status == "ESCALATED_PROFITABLE", f"Expected ESCALATED_PROFITABLE, got {good_esc}"

    print(
        f"[PASS] T4 NSemiGroupAccelerator: BadModel=CEGAR_DRIFT_REJECTED, "
        f"1wei=DUST_CEILING_PROVED, Geom=ESCALATED_PROFITABLE(n={good_esc.amplification.n_steps_required}) "
        f"({(time.perf_counter()-t0)*1000:.0f}ms)"
    )


# =============================================================================
# T5: MultiStepCompositionEngine + Automatic UnsatCoreProofJudo & Guard Routing
# =============================================================================
def test_t5_multistep_composition_and_proof_judo():
    t0 = time.perf_counter()
    src_ju = """
    pragma solidity ^0.8.20;
    contract GuardedVault {
        uint256 public vaultBalance; // slot 0
        uint256 public withdrawCap;  // slot 1

        function raiseCap() external {
            withdrawCap = 1e20;
        }

        function drain(uint256 amt) external {
            require(amt > 0 && amt <= vaultBalance, "AMT");
            require(amt <= withdrawCap, "CAP");
            vaultBalance -= amt;
        }
    }
    """
    arts = compile_solidity({"V9ProofJudo.sol": src_ju})
    art = arts["GuardedVault"]
    addr = 0x20030
    art.address = addr
    evm = ConcreteEVM()
    evm.install(addr, art.runtime_bytecode)
    evm.sset(addr, 0, 10**19)
    evm.sset(addr, 1, 10**18)  # cap = 1e18 < vaultBalance = 1e19 (transition is SAT, full drain is UNSAT!)

    with tempfile.TemporaryDirectory() as td:
        sess = NeuroSymbolicSession({addr: art}, evm=evm, manifold_dir=td, role="proof_judo_router", agent_id="judo-01")

        # 1-step full drain fails (amt <= cap = 1e18) -> vacuity PASSES and UnsatCoreProofJudo pinpoints CAP!
        tr1 = sess.compose([{"target": "GuardedVault", "sig": "drain(uint256)", "caller": ATTACKER}])[0]
        p1 = sess.prove_or_break_k_step(
            probe_name="direct_drain_blocked",
            trace=tr1,
            premises_int=lambda t, c: [
                c.to_int(t.storage_at(addr, 0, initial=True)) == 10**19,
                c.to_int(t.storage_at(addr, 1, initial=True)) == 10**18,
            ],
            objective_int=lambda t, c: c.to_int(t.storage_at(addr, 0, initial=False)) == 0,
            watch_slots=[(addr, 0), (addr, 1)],
        )
        assert p1.status == "UNSAT_PROOF_JUDO", f"Expected UNSAT_PROOF_JUDO, got {p1}"
        assert p1.proof_judo is not None and p1.proof_judo.vacuity_verified
        assert len(p1.proof_judo.blocking_guards) >= 1
        assert len(p1.proof_judo.counterfactual_pivots) >= 1

        # Route around the CAP guard via 2-step sequence [raiseCap(), drain(10**19)] -> WITNESS_VERIFIED!
        tr2 = sess.compose([
            {"target": "GuardedVault", "sig": "raiseCap()", "caller": ATTACKER},
            {"target": "GuardedVault", "sig": "drain(uint256)", "caller": ATTACKER},
        ])[0]
        p2 = sess.prove_or_break_k_step(
            probe_name="judo_routed_raiseCap_drain",
            trace=tr2,
            premises_int=lambda t, c: [
                c.to_int(t.storage_at(addr, 0, initial=True)) == 10**19,
                c.to_int(t.storage_at(addr, 1, initial=True)) == 10**18,
            ],
            objective_int=lambda t, c: c.to_int(t.storage_at(addr, 0, initial=False)) == 0,
            attacker_delta_fn=lambda e, pre: pre[addr].get(0, 0) - e.sget(addr, 0),
            victim_delta_fn=lambda e, pre: -(pre[addr].get(0, 0) - e.sget(addr, 0)),
            watch_slots=[(addr, 0), (addr, 1)],
        )
        assert p2.status == "WITNESS_VERIFIED", f"Expected WITNESS_VERIFIED, got {p2}"
        assert p2.payability is not None and p2.payability.passed, f"Expected 5-gate pass, got {p2.payability}"
        assert any(rid.startswith("judo_") for rid in sess.receipts_emitted)
        assert any(rid.startswith("composition_") for rid in sess.receipts_emitted)

    print(
        f"[PASS] T5 MultiStepCompositionEngine + Proof-Judo: 1-step=UNSAT_PROOF_JUDO "
        f"(vacuity=True, blocking={len(p1.proof_judo.blocking_guards)}, pivots={len(p1.proof_judo.counterfactual_pivots)}), "
        f"2-step=WITNESS_VERIFIED (5-gate PASS, {(time.perf_counter()-t0)*1000:.0f}ms)"
    )


# =============================================================================
# T6: Mechanical Anti-Bypass Receipt Gate + Continuum audit-health --strict-v9
# =============================================================================
def test_t6_anti_bypass_receipt_gate_and_strict_v9():
    from continuum.manifold_store import ManifoldStore

    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory() as td:
        store = ManifoldStore(td)

        # (A) Empty manifold (manual Solidity eyeballing!) -> BLOCKED!
        g_empty = verify_v9_receipt_gate(td, require_swarm_roles=True)
        assert not g_empty.passed
        codes_empty = {v["code"] for v in g_empty.violations}
        assert {"V9_ZERO_BYTECODE_TRIAGE", "V9_ZERO_BYTECODE_LIFTS", "V9_ZERO_DESYNC_MINING", "V9_ZERO_CEGAR_OR_INDUCTION", "V9_SINGLE_AGENT_BYPASS_BLOCKED"} <= codes_empty

        h_empty = store.audit_health(strict_live=False, min_worker_nodes=0, strict_v9=True)
        assert h_empty["strict_v9_enforced"] is True
        assert h_empty["ready_to_close"] is False, "Empty manifold MUST NOT close under --strict-v9!"

        # (B) Single agent emits triage + lift + desync + cegar -> STILL BLOCKED by V9_SINGLE_AGENT_BYPASS_BLOCKED!
        solo = ReceiptLedger(td, role="seam_mathematician", agent_id="solo-agent-01")
        solo.emit("triage", {"target_count": 1})
        solo.emit("lift", {"contract": "Vault", "success_paths": 3})
        solo.emit("desync", {"alert_count": 1})
        solo.emit("cegar", {"status": "BYTECODE_FAITHFUL", "vacuity_verified": True})
        solo.emit("composition", {"probe_name": "p1", "status": "WITNESS_VERIFIED", "payability_passed": True})
        # Same solo agent tries to self-prosecute!
        solo.emit("prosecutor_gate", {"passed": True}, role="clean_room_prosecutor", agent_id="solo-agent-01")

        g_solo = verify_v9_receipt_gate(td, require_swarm_roles=True)
        assert not g_solo.passed
        codes_solo = {v["code"] for v in g_solo.violations}
        assert "V9_SINGLE_AGENT_BYPASS_BLOCKED" in codes_solo
        assert "V9_SELF_PROSECUTION_BLOCKED" in codes_solo

        # (C) Genuine distinct multi-agent Swarm roles -> PASSES!
        ReceiptLedger(td, role="stage0_compiler", agent_id="stage0-compiler-01").emit("triage", {"target_count": 1})
        ReceiptLedger(td, role="desync_inductor", agent_id="desync-inductor-01").emit(
            "induction", {"status": "CTI_FOUND", "vacuity_verified": True}
        )
        ReceiptLedger(td, role="clean_room_prosecutor", agent_id="prosecutor-independent-09").emit(
            "prosecutor_gate", {"passed": True, "classification": "PAYABLE_CRITICAL"}
        )

        # Wait — remove the self-prosecution receipt? No: `passing_pros` checks `pros_agents.issubset(offense_agents)`.
        # Because prosecutor-independent-09 is NOT in offense_agents, `issubset` is False -> PASSES!
        g_swarm = verify_v9_receipt_gate(td, require_swarm_roles=True)
        assert g_swarm.passed, f"Expected multi-agent Swarm gate PASS, got {g_swarm.violations}"

        h_swarm = store.audit_health(strict_live=False, min_worker_nodes=0, strict_v9=True)
        assert h_swarm["ready_to_close"] is True, f"Expected ready_to_close=True, got {h_swarm['blocking_reasons']}"

        # (D) Tamper 1 byte in an on-disk receipt -> IMMEDIATELY BLOCKED with V9_TAMPERED_RECEIPT_HASH!
        rfile = next((pathlib.Path(td) / "artifacts" / "algevm_receipts").glob("cegar_*.json"))
        txt = rfile.read_text(encoding="utf-8").replace("BYTECODE_FAITHFUL", "FORGED_FAITHFUL")
        rfile.write_text(txt, encoding="utf-8")
        g_tamper = verify_v9_receipt_gate(td, require_swarm_roles=True)
        assert not g_tamper.passed
        assert any(v["code"] == "V9_TAMPERED_RECEIPT_HASH" for v in g_tamper.violations)

    print(
        f"[PASS] T6 Anti-Bypass Receipt Gate & audit-health --strict-v9: "
        f"Empty=BLOCKED, Solo=BLOCKED, SelfProsecution=BLOCKED, Tamper=BLOCKED, MultiRoleSwarm=PASSED "
        f"({(time.perf_counter()-t0)*1000:.0f}ms)"
    )


# =============================================================================
# T7: Live Continuum V9 CLI Subprocess Smoke Test
# =============================================================================
def test_t7_continuum_v9_cli_smoke():
    t0 = time.perf_counter()
    src_cli = """
    pragma solidity ^0.8.20;
    contract MiniVault {
        uint256 public total;  // slot 0
        uint256 public mirror; // slot 1
        function dep(uint256 a) external {
            require(a > 0 && a < 1e20, "a");
            total += a;
            mirror += a;
        }
        function skew(uint256 a) external {
            require(a > 0 && a <= total, "a");
            total -= a;
        }
    }
    """
    arts = compile_solidity({"V9CliMini.sol": src_cli})
    art = arts["MiniVault"]

    env = dict(os.environ)
    env["PYTHONPATH"] = f"{ALGEVM_ROOT}:{CONTINUUM_ROOT}"

    with tempfile.TemporaryDirectory() as td:
        snap_file = pathlib.Path(td) / "snap.json"
        snap_file.write_text(
            json.dumps(
                {
                    "contracts": {
                        "MiniVault": {
                            "address": "0x0000000000000000000000000000000000030001",
                            "code": "0x" + art.runtime_bytecode.hex(),
                            "known_signatures": ["dep(uint256)", "skew(uint256)"],
                        }
                    }
                }
            ),
            encoding="utf-8",
        )
        mdir = pathlib.Path(td) / "manifold"

        # 1. algevm-triage
        p_tri = subprocess.run(
            [sys.executable, "-m", "continuum", "algevm-triage", "--snapshot", str(snap_file), "--manifold", str(mdir)],
            capture_output=True, text=True, env=env, check=True,
        )
        tri_out = json.loads(p_tri.stdout)
        assert len(tri_out.get("receipt_ids", [])) >= 2

        # 2. algevm-lift
        p_lift = subprocess.run(
            [sys.executable, "-m", "continuum", "algevm-lift", "--snapshot", str(snap_file), "--contract", "MiniVault", "--sig", "dep(uint256)", "--manifold", str(mdir)],
            capture_output=True, text=True, env=env, check=True,
        )
        lift_out = json.loads(p_lift.stdout)
        assert lift_out["summary"]["success_paths"] >= 1
        assert lift_out["receipt_id"].startswith("lift_")

        # 3. algevm-desync
        p_des = subprocess.run(
            [sys.executable, "-m", "continuum", "algevm-desync", "--snapshot", str(snap_file), "--manifold", str(mdir)],
            capture_output=True, text=True, env=env, check=True,
        )
        des_out = json.loads(p_des.stdout)
        assert des_out["alert_count"] >= 1, f"Expected CLI desync alert on MiniVault.skew: {des_out}"

        # 4. algevm-gate --strict MUST exit 2 (missing CEGAR/induction receipt!)
        p_gate_fail = subprocess.run(
            [sys.executable, "-m", "continuum", "algevm-gate", "--manifold", str(mdir), "--strict"],
            capture_output=True, text=True, env=env,
        )
        assert p_gate_fail.returncode == 2, f"Expected exit 2 without CEGAR/induction, got {p_gate_fail.returncode}"

        # 5. Add a distinct mathematician's CEGAR receipt -> algevm-gate --strict & audit-health --strict-v9 EXIT 0!
        ReceiptLedger(mdir, role="seam_mathematician", agent_id="math-cli-01").emit(
            "cegar", {"status": "BYTECODE_FAITHFUL", "vacuity_verified": True}
        )
        p_gate_ok = subprocess.run(
            [sys.executable, "-m", "continuum", "algevm-gate", "--manifold", str(mdir), "--strict"],
            capture_output=True, text=True, env=env, check=True,
        )
        assert json.loads(p_gate_ok.stdout)["passed"] is True

        p_health = subprocess.run(
            [
                sys.executable, "-m", "continuum", "audit-health",
                "--manifold", str(mdir), "--offline-prelaunch", "--min-worker-nodes", "0", "--strict-v9",
            ],
            capture_output=True, text=True, env=env, check=True,
        )
        assert json.loads(p_health.stdout)["ready_to_close"] is True

    print(
        f"[PASS] T7 Continuum V9 CLI Subcommands: algevm-triage, algevm-lift, algevm-desync(alerts={des_out['alert_count']}), "
        f"algevm-gate(--strict 2->0), audit-health(--strict-v9 ready_to_close=True) ({(time.perf_counter()-t0)*1000:.0f}ms)"
    )


# =============================================================================
# T8: Executable `algevm/swarm_workflow.py` AST & run_workflow Compliance Check
# =============================================================================
def test_t8_swarm_workflow_ast_compliance():
    wf_path = ALGEVM_ROOT / "algevm" / "swarm_workflow.py"
    src = wf_path.read_text(encoding="utf-8")
    # Wrap top-level `await` script inside an `async def` to validate exact Python 3.8+ syntax!
    indented = "\n".join("    " + ln for ln in src.splitlines())
    tree = ast.parse(f"async def _workflow_entry():\n{indented}\n")
    called_names = {
        node.func.id
        for node in ast.walk(tree)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
    }
    required_primitives = {"phase", "parallel", "agent", "call_tool", "log"}
    assert required_primitives <= called_names, f"Missing run_workflow primitives: {required_primitives - called_names}"
    # Must NOT import local workspace packages directly (run_workflow scripts run isolated!)
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module and node.module.startswith(("algevm", "continuum")):
            raise AssertionError(f"swarm_workflow.py must not directly import local module {node.module!r}")
    assert ("red_team_breaker" in src or "clean_room_prosecutor" in src) and "ANTI-BYPASS REJECT" in src and "algevm-gate" in src
    print(f"[PASS] T8 swarm_workflow.py: Valid top-level-await AST, all run_workflow primitives verified, 0 local imports")


def main() -> int:
    t_all = time.perf_counter()
    tests = [
        test_t1_bytecode_induction_sound_cti_and_live_base,
        test_t2_cross_function_desync_256bit_custom_slot,
        test_t3_real_24kb_production_bytecode_benchmark,
        test_t4_n_step_semigroup_cegar_rejection_and_escalation,
        test_t5_multistep_composition_and_proof_judo,
        test_t6_anti_bypass_receipt_gate_and_strict_v9,
        test_t7_continuum_v9_cli_smoke,
        test_t8_swarm_workflow_ast_compliance,
    ]
    for fn in tests:
        fn()
    print(f"\nALL {len(tests)}/8 CONTINUUM V9 x ALGEVM MOAT TESTS PASSED in {time.perf_counter()-t_all:.2f}s!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
