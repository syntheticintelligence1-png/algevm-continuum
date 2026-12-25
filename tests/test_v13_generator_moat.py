"""Continuum V13 (`algevm` v3.0) Capability-Rise Generator End-to-End Real-Bytecode Test Suite.

Verifies all four V13 generators (`C`, `A`, `B`, `D`) end-to-end against real compiled Solidity
bytecode (`solar.exe` / `solc`), real Z3 SMT, offline EVM execution (`ConcreteEVM`),
`EngineFirstDiscoveryPipeline`, `NeuroSymbolicSession`, and SHA-256 anti-bypass receipt gates:
  1. Upgrade C: Patch-Dual MUS Causal Core Extraction, Counterfactual Necessity, Structural
     Subsumption Dedup, and Automatic Stage-0 Compiled Detector Firing (`causal_compiler.py`)
  2. Upgrade A: Compositional Leak Synthesis — Zero-Objective Self-Correction Elimination vs.
     Exact Binary-Search Maximization Over Stitched Cross-Call Traces (`compositional_synthesizer.py`)
  3. Upgrade B: Spec-vs-Implementation Differential Oracle — Bytecode Boundary Harvesting +
     Safe Equivalence Proof + Pure Cross-VM Revert-vs-Saturate Harvesting (`spec_diff_oracle.py`)
  4. Upgrade D: Two-Tier Reachable-Region Parametric Arming — `ARMED_NATURAL_REACHABLE`
     (exact L1 boundary + concrete replay) vs. `CONDITIONAL_GOVERNANCE_HYPOTHESIS` (`OP-04`
     `payable_live_eligible=False`) vs. `UNARMED_ACROSS_REGION` (`parametric_arming.py`)
  5. V13 Receipt Integrity (`31` kinds, SHA-256 seals, `grounded_contract_count > 0`) &
     `--strict-v12` Gate Compatibility.
"""

from __future__ import annotations

from pathlib import Path
import sys
import tempfile

import z3

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from algevm.causal_compiler import (
    CompiledDetectorIR,
    CompiledDetectorLibrary,
    detector_subsumes,
)
from algevm.cegar_reducer import NeuroSymbolicSession
from algevm.compiler import compile_solidity
from algevm.concrete_evm import ConcreteEVM
from algevm.discovery_engine import EngineFirstDiscoveryPipeline
from algevm.parametric_arming import ParametricAxis
from algevm.receipts import load_and_verify_receipts, verify_v9_receipt_gate


# ============================================================================
# Test 1 — Upgrade C: Patch-Dual MUS, Subsumption Dedup & Stage-0 Detector Fire
# ============================================================================

IDENTITY_BRIDGE_SOL = """
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract IdentityBridge {
    uint256 public nonce;       // slot 0
    uint256 public bound;       // slot 1
    uint256 public marker;      // slot 2 (written on stake, NEVER checked in bind!)

    function stakeAndMark(uint256 x) external {
        require(x > 0, "zero");
        nonce = nonce + 1;
        marker = marker + x;
    }

    function wrapResetNonce() external {
        // Sibling path resets slot 0 back to 0, breaking monotonicity assumed by bindAccount()!
        nonce = 0;
    }

    function bindAccount() external {
        require(nonce == 0, "nonce nonzero");
        bound = 1;
    }
}
"""


def test_1_upgrade_c_patch_dual_compiler_subsumption_and_stage0_firing() -> None:
    print("\n=== [V13 Test 1] Upgrade C: Patch-Dual MUS, Subsumption & Stage-0 Detector Firing ===")
    arts = compile_solidity({"IdentityBridge.sol": IDENTITY_BRIDGE_SOL})
    art = arts["IdentityBridge"]
    addr = 0x1300_0001

    evm = ConcreteEVM()
    evm.install_artifact(art, addr, storage={0: 0, 1: 0, 2: 0})

    with tempfile.TemporaryDirectory() as td:
        tmp_lib_path = Path(td) / "compiled_detectors.json"
        # Start with an empty library to prove fresh compilation + firing!
        lib = CompiledDetectorLibrary(tmp_lib_path)
        lib.detectors.clear()
        lib.save()

        sess = NeuroSymbolicSession(
            {addr: art},
            evm=evm,
            manifold_dir=td,
            role="seam_mathematician",
            agent_id="v13-worker-c",
        )

        # Formalize the ARCH-09 rollback breach + 1 true causal guard + 2 irrelevant decoy guards!
        nonce_pre, nonce_mid, nonce_after = z3.Ints("nonce_pre nonce_mid nonce_after")
        marker_pre, marker_after, bound_after = z3.Ints("marker_pre marker_after bound_after")
        x = z3.Int("x")

        premises = [nonce_pre == 0, marker_pre == 0, x >= 1]
        transition_atoms = {
            "stake_sets_marker_and_nonce": z3.And(nonce_mid == nonce_pre + 1, marker_after == marker_pre + x),
            "sibling_nonce_reset_rollback": nonce_after == 0,
            "bind_checks_nonce_zero": z3.Implies(nonce_after == 0, bound_after == 1),
        }
        breach_predicate = z3.And(marker_after > 0, bound_after == 1)
        patch_guards = {
            "check_irreversible_marker_eq_zero": z3.Implies(bound_after == 1, marker_after == 0),
            "decoy_guard_x_positive": x >= 1,
            "decoy_guard_nonce_nonneg": nonce_after >= 0,
        }

        core, det, reg = sess.compile_causal_detector(
            archetype_id="ARCH-09-TEST",
            name="Cross-VM Nonce-Reset Marker Blindspot",
            premises=premises,
            transition_atoms=transition_atoms,
            breach_predicate=breach_predicate,
            patch_guards=patch_guards,
            priority="CRITICAL_SIGNAL",
            source_protocol="HydrationTest",
            library=lib,
            persist=True,
        )

        print(f"  MUS Core: status={core.status}, patch_guards={core.core_patch_guards}, "
              f"trans_atoms={core.core_transition_atoms}, cf_verified={core.counterfactual_verified}")
        assert core.status == "PROVEN_MINIMAL_CORE", f"Expected PROVEN_MINIMAL_CORE, got {core}"
        assert core.counterfactual_verified is True
        # Decoy guards MUST be pruned by deletion-based MUS shrinking!
        assert core.core_patch_guards == ["check_irreversible_marker_eq_zero"], (
            f"Decoy guards leaked into MUS: {core.core_patch_guards}"
        )
        assert det is not None and det.pattern_kind == "MONOTONE_GUARD_SIBLING_ROLLBACK"
        assert reg["status"] == "ADDED"

        # Subsumption & deduplication test: narrower detector is skipped, broader supersedes!
        narrower = CompiledDetectorIR(
            detector_id="DET-NARROW",
            source_archetype_id="ARCH-09-NARROW",
            name="Narrower Duplicate",
            pattern_kind="MONOTONE_GUARD_SIBLING_ROLLBACK",
            core_patch_guards=["g"],
            core_transition_atoms=["t"],
            predicate_atoms={
                "requires_sibling_decrement": True,
                "requires_guard_on_written_slot": True,
                "min_permissionless_mutators": 4,  # strictly narrower (>=4 vs >=2)
            },
            proven_core_sha256="narrow_hash",
        )
        assert detector_subsumes(det, narrower) is True
        reg_narrow = lib.register_detector(narrower, persist=True)
        assert reg_narrow["status"] == "SUBSUMED_SKIPPED", f"Expected SUBSUMED_SKIPPED, got {reg_narrow}"
        assert len(lib.detectors) == 1

        # Fire compiled detector automatically in Stage-0 `EngineFirstDiscoveryPipeline` on real bytecode!
        pipe = EngineFirstDiscoveryPipeline(
            {addr: art},
            protocol="IdentityBridgeTest",
            live_storage={addr: {0: 0, 1: 0, 2: 0}},
            evm=evm,
            manifold_dir=td,
        )
        disc = pipe.run(run_diff_calculus=False, run_compiled_detectors=True, detector_library=lib)
        causal_hits = [a for a in disc.anomalies if a.kind == "CAUSAL_DETECTOR_HIT"]
        print(f"  Stage-0 compiled_detectors_fired={disc.compiled_detectors_fired}, hits={len(causal_hits)}")
        assert disc.compiled_detectors_fired == 1
        assert len(causal_hits) >= 1, f"Compiled detector did not fire on IdentityBridge: {disc.anomalies}"
        assert causal_hits[0].details["detector_id"] == det.detector_id
        assert "wrapResetNonce()" in causal_hits[0].functions
        assert "bindAccount()" in causal_hits[0].functions
        print("  [PASS] Upgrade C proved MUS minimality, subsumption dedup, and automatic Stage-0 bytecode firing!")


# ============================================================================
# Test 2 — Upgrade A: Compositional Leak Synthesis (Self-Corrected vs. Maximized)
# ============================================================================

COMPOSITIONAL_SOL = """
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract SelfCorrectedVault {
    uint256 public reserves;      // slot 0
    uint256 public totalShares;   // slot 1
    uint256 public lastOut;       // slot 2

    // Subroutine-level quote rounds UP (looks anomalous in isolation!),
    // BUT committed `depositAndRedeem` recomputes forward using safe floor!
    function previewRoundedUp(uint256 a) public view returns (uint256) {
        return (a * totalShares + reserves - 1) / reserves;
    }

    function depositAndRedeem(uint256 a) external returns (uint256 outAssets) {
        require(a > 0 && a <= 1000000, "bounds");
        require(reserves > 0 && totalShares > 0, "init");
        // Ignore optimistic quote and commit exact safe floor roundtrip
        uint256 s = (a * totalShares) / reserves;
        uint256 newRes = reserves + a;
        uint256 newSup = totalShares + s;
        outAssets = (s * newRes) / newSup;
        reserves = newRes - outAssets;
        totalShares = newSup - s;
        lastOut = outAssets;
    }
}

contract CrossCallLeakPool {
    uint256 public vaultBalance;  // slot 0
    uint256 public credit;        // slot 1
    uint256 public bonusCap;      // slot 2 (= 500)
    uint256 public extracted;     // slot 3

    // Individually, deposit() conserves (vaultBalance += a, credit += a),
    // boost() adds capped pending bonus into credit (<= bonusCap),
    // withdraw() pays credit from vaultBalance.
    // Composing deposit(a) -> boost(a) -> withdraw() leaks up to EXACTLY `bonusCap` (500)!
    function deposit(uint256 a) external {
        require(a >= 10 && a <= 10000, "a bounds");
        vaultBalance = vaultBalance + a;
        credit = credit + a;
    }

    function boost(uint256 k) external {
        require(k >= 1 && k <= bonusCap, "k bounds");
        require(credit >= k, "need deposit");
        credit = credit + k;
    }

    function withdraw() external returns (uint256 paid) {
        require(credit > 0 && vaultBalance >= credit, "insolvent");
        paid = credit;
        vaultBalance = vaultBalance - paid;
        credit = 0;
        extracted = paid;
    }
}
"""


def test_2_upgrade_a_compositional_leak_self_correction_vs_cross_call_maximization() -> None:
    print("\n=== [V13 Test 2] Upgrade A: Compositional Leak Synthesis (Self-Corrected vs. Maximized) ===")
    arts = compile_solidity({"Compositional.sol": COMPOSITIONAL_SOL})
    safe_art = arts["SelfCorrectedVault"]
    leak_art = arts["CrossCallLeakPool"]
    safe_addr = 0x1300_0010
    leak_addr = 0x1300_0011

    evm = ConcreteEVM()
    evm.install_artifact(safe_art, safe_addr, storage={0: 1000, 1: 1000, 2: 0})
    evm.install_artifact(leak_art, leak_addr, storage={0: 20000, 1: 0, 2: 500, 3: 0})

    with tempfile.TemporaryDirectory() as td:
        sess = NeuroSymbolicSession(
            {safe_addr: safe_art, leak_addr: leak_art},
            evm=evm,
            manifold_dir=td,
            role="nstep_escalator",
            agent_id="v13-worker-a",
        )

        # 2a. Self-corrected composition -> MUST prove ZERO_LEAK_SELF_CORRECTED!
        res_safe = sess.maximize_compositional_leak(
            steps=[{"target": safe_addr, "sig": "depositAndRedeem(uint256)"}],
            observable_int=lambda tr, c: c.to_int(tr.storage_at(safe_addr, 2)) - c.to_int(tr.steps[0].args[0]),
            positive_exprs_fn=lambda tr, c: [z3.IntVal(1000)],
            label="self_corrected_roundtrip",
            min_leak=1,
            use_egraph=True,
        )
        print(f"  2a SelfCorrectedVault: status={res_safe.status}, self_corrected={res_safe.self_corrected_zero_leak}, "
              f"max_val={res_safe.max_objective_value}, egraph_sign={res_safe.egraph_proven_sign}")
        assert res_safe.status == "ZERO_LEAK_SELF_CORRECTED", f"Expected ZERO_LEAK_SELF_CORRECTED, got {res_safe}"
        assert res_safe.self_corrected_zero_leak is True
        assert res_safe.max_objective_value == 0

        # 2b. Cross-call composition `deposit(a) -> boost(k) -> withdraw()` -> MUST maximize to EXACT 500!
        res_leak = sess.maximize_compositional_leak(
            steps=[
                {"target": leak_addr, "sig": "deposit(uint256)"},
                {"target": leak_addr, "sig": "boost(uint256)"},
                {"target": leak_addr, "sig": "withdraw()"},
            ],
            observable_int=lambda tr, c: c.to_int(tr.storage_at(leak_addr, 3)) - c.to_int(tr.steps[0].args[0]),
            watch_slots=[(leak_addr, 0), (leak_addr, 3)],
            eval_concrete_obs=lambda ev, _r: 20000 - ev.sget(leak_addr, 0),  # exact net vault drain!
            label="deposit_boost_withdraw_exact_max",
            min_leak=1,
            max_objective_cap=10_000,
            use_egraph=True,
        )
        print(f"  2b CrossCallLeakPool: status={res_leak.status}, max_leak={res_leak.max_objective_value}, "
              f"exact={res_leak.is_exact_optimum}, concrete_obs={res_leak.concrete_objective_value}, "
              f"concrete_verified={res_leak.concrete_verified}, rounds={res_leak.optimization_rounds}")
        assert res_leak.status == "COMPOSITIONAL_LEAK_MAXIMIZED", f"Unexpected status: {res_leak}"
        assert res_leak.max_objective_value == 500, f"Expected exact max=500, got {res_leak.max_objective_value}"
        assert res_leak.is_exact_optimum is True
        assert res_leak.concrete_verified is True
        assert res_leak.concrete_objective_value == 500
        print("  [PASS] Upgrade A proved ZERO_LEAK_SELF_CORRECTED AND maximized cross-call leak to exact optimum 500!")


# ============================================================================
# Test 3 — Upgrade B: Spec-vs-Implementation Differential Oracle
# ============================================================================

DIFF_ORACLE_SOL = """
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract LeakyQuoteVault {
    uint256 public totalAssets;  // slot 0 (= 1000)
    uint256 public totalShares;  // slot 1 (= 300)
    uint256 public lastQuote;    // slot 2

    // BUG vs ERC-4626 floor spec: rounds UP (`ceil`) when converting shares to redeemed assets!
    function quoteRedeem(uint256 shares) external returns (uint256 assetsOut) {
        require(shares <= 1000000, "cap");
        require(totalShares > 0, "zero sup");
        assetsOut = (shares * totalAssets + totalShares - 1) / totalShares;
        lastQuote = assetsOut;
    }
}

contract SafeQuoteVault {
    uint256 public totalAssets;  // slot 0 (= 1000)
    uint256 public totalShares;  // slot 1 (= 300)
    uint256 public lastQuote;    // slot 2

    function quoteRedeem(uint256 shares) external returns (uint256 assetsOut) {
        require(shares <= 1000000, "cap");
        require(totalShares > 0, "zero sup");
        assetsOut = (shares * totalAssets) / totalShares;
        lastQuote = assetsOut;
    }
}
"""


def test_3_upgrade_b_spec_vs_impl_differential_oracle_bytecode_and_pure_mirror() -> None:
    print("\n=== [V13 Test 3] Upgrade B: Spec-vs-Implementation Differential Oracle ===")
    arts = compile_solidity({"DiffOracle.sol": DIFF_ORACLE_SOL})
    leaky_art = arts["LeakyQuoteVault"]
    safe_art = arts["SafeQuoteVault"]
    leaky_addr = 0x1300_0020
    safe_addr = 0x1300_0021

    evm = ConcreteEVM()
    evm.install_artifact(leaky_art, leaky_addr, storage={0: 1000, 1: 300, 2: 0})
    evm.install_artifact(safe_art, safe_addr, storage={0: 1000, 1: 300, 2: 0})

    with tempfile.TemporaryDirectory() as td:
        sess = NeuroSymbolicSession(
            {leaky_addr: leaky_art, safe_addr: safe_art},
            evm=evm,
            manifold_dir=td,
            role="seam_mathematician",
            agent_id="v13-worker-b",
        )

        # 3a. LeakyQuoteVault vs intended floor spec -> MUST harvest concrete SPEC_FAVORS_USER_LEAK!
        leaky_traces = sess.compose([{"caller": 0xA11CE, "target": leaky_addr, "sig": "quoteRedeem(uint256)"}])[:4]
        rep_leaky = sess.harvest_spec_divergences(
            leaky_traces,
            oracle_name="erc4626_redeem_floor_spec",
            spec_post_int=lambda tr, c: (c.to_int(tr.steps[0].args[0]) * 1000) / 300,
            actual_bv_expr=lambda tr: tr.storage_at(leaky_addr, 2),
            higher_actual_favors_user=True,
            watch_slot=(leaky_addr, 2),
        )
        print(f"  3a LeakyQuoteVault: status={rep_leaky.status}, witnesses={len(rep_leaky.witnesses)}, "
              f"user_fav={rep_leaky.user_favorable_count}, max_|delta|={rep_leaky.max_abs_delta}")
        assert rep_leaky.status == "DIVERGENCES_HARVESTED"
        assert rep_leaky.user_favorable_count >= 1
        assert all(w.concrete_verified for w in rep_leaky.witnesses)
        # Unit-one boundary (shares=1: floor=3, ceil=4, delta=+1) MUST be harvested!
        assert any(w.regime == "unit_one_boundary" and w.delta_actual_minus_spec == 1 for w in rep_leaky.witnesses)

        # 3b. SafeQuoteVault vs intended floor spec -> MUST certify SPEC_IMPL_EQUIVALENT (non-vacuous)!
        safe_traces = sess.compose([{"caller": 0xA11CE, "target": safe_addr, "sig": "quoteRedeem(uint256)"}])[:4]
        rep_safe = sess.harvest_spec_divergences(
            safe_traces,
            oracle_name="erc4626_safe_floor_spec",
            spec_post_int=lambda tr, c: (c.to_int(tr.steps[0].args[0]) * 1000) / 300,
            actual_bv_expr=lambda tr: tr.storage_at(safe_addr, 2),
            higher_actual_favors_user=True,
            watch_slot=(safe_addr, 2),
        )
        print(f"  3b SafeQuoteVault: status={rep_safe.status}, vacuity_verified={rep_safe.vacuity_verified}")
        assert rep_safe.status == "SPEC_IMPL_EQUIVALENT"
        assert rep_safe.vacuity_verified is True

        # 3c. Pure Cross-VM Mirror Oracle (Substrate/Rust saturating-vs-revert divergence!)
        u, C = z3.Ints("u C")
        rep_pure = sess.harvest_mirror_vs_spec_pure(
            oracle_name="slip_fee_sign_domain_oracle",
            target_label="Omnipool.invert_sell_side_fees",
            variables={"u": u, "C": C},
            domain_premises=[C == 100, u >= 1, u <= 200],
            spec_expr=u * 99,
            impl_expr=z3.If(u >= C, u * 99, u * 150),  # Phantom root on u < C!
            spec_valid=(u >= C),                       # Spec says Case A is ONLY valid for u >= C
            impl_valid=z3.BoolVal(True),               # Impl omits `u >= C` guard!
            higher_actual_favors_user=True,
            boundary_regimes=[("below_C_sign_flip", [u == C - 1]), ("global_unconstrained", [])],
        )
        print(f"  3c Pure Mirror Oracle: status={rep_pure.status}, revert_mismatch={rep_pure.revert_mismatch_count}, "
              f"witnesses={[w.classification for w in rep_pure.witnesses]}")
        assert rep_pure.status == "DIVERGENCES_HARVESTED"
        assert rep_pure.revert_mismatch_count >= 1
        assert any(w.direction == "SPEC_INVALID_IMPL_SUCCEEDS" for w in rep_pure.witnesses)
        print("  [PASS] Upgrade B harvested bytecode & cross-VM spec divergences AND proved safe equivalence!")


# ============================================================================
# Test 4 — Upgrade D: Two-Tier Parametric Arming Synthesizer
# ============================================================================

TIME_ARMED_SOL = """
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract TimeArmedPool {
    uint256 public startTs;     // slot 0 (= 1_000_000)
    uint256 public lastBonus;   // slot 1

    // Inert at live timestamp = 1_000_000 (elapsed = 0 -> bonus = 0).
    // Arms autonomously when block.timestamp >= startTs + 3600 (elapsed >= 3600 -> bonus = elapsed / 36)!
    function claimBonus(uint256 x) external returns (uint256 bonus) {
        require(x >= 1 && x <= 1000, "x bounds");
        require(block.timestamp >= startTs, "past");
        uint256 elapsed = block.timestamp - startTs;
        bonus = elapsed / 36;
        lastBonus = bonus;
    }
}
"""


def test_4_upgrade_d_two_tier_parametric_arming_natural_vs_governance_and_unarmed() -> None:
    print("\n=== [V13 Test 4] Upgrade D: Two-Tier Parametric Arming Synthesizer ===")
    arts = compile_solidity({"TimeArmed.sol": TIME_ARMED_SOL})
    art = arts["TimeArmedPool"]
    addr = 0x1300_0030
    live_ts = 1_000_000

    evm = ConcreteEVM(timestamp=live_ts)
    evm.install_artifact(art, addr, storage={0: live_ts, 1: 0})

    with tempfile.TemporaryDirectory() as td:
        sess = NeuroSymbolicSession(
            {addr: art},
            evm=evm,
            manifold_dir=td,
            role="cross_seam_collider",
            agent_id="v13-worker-d",
        )

        # 4a. Real Bytecode Tier-1 NATURAL_REACHABLE: find exact minimum timestamp where bonus >= 100!
        # Since bonus = (ts - 1_000_000) / 36, bonus >= 100 iff ts >= 1_003_600 (exact minimal L1 delta = 3600!).
        traces = sess.compose([{"caller": 0xA11CE, "target": addr, "sig": "claimBonus(uint256)"}])[:2]
        rep_nat = sess.search_arming_region(
            traces[0],
            label="time_armed_bonus_threshold",
            axes=[
                ParametricAxis(
                    name="timestamp",
                    tier="NATURAL_REACHABLE",
                    live_value=live_ts,
                    min_val=live_ts,
                    max_val=live_ts + 86_400,
                    env_kind="timestamp",
                    arming_transition_desc="Autonomous time progression (warp_time)",
                ),
            ],
            axis_z3_exprs=lambda tr, c: {"timestamp": c.to_int(tr.steps[0].timestamp)},
            observable_int=lambda tr, c: c.to_int(tr.storage_at(addr, 1)),
            threshold=100,
            watch_slots=[(addr, 1)],
            eval_concrete_obs=lambda ev, _r: ev.sget(addr, 1),
        )
        print(f"  4a TimeArmedPool: status={rep_nat.status}, tier={rep_nat.arming_tier}, "
              f"payable={rep_nat.payable_live_eligible}, armed_params={rep_nat.armed_params}, "
              f"L1={rep_nat.arming_l1_distance}, concrete_verified={rep_nat.concrete_verified}")
        assert rep_nat.status == "ARMED_NATURAL_REACHABLE"
        assert rep_nat.payable_live_eligible is True
        assert rep_nat.armed_params["timestamp"] == live_ts + 3600
        assert rep_nat.arming_l1_distance == 3600
        assert rep_nat.concrete_verified is True

        # 4b. Tier-2 CONDITIONAL_GOVERNANCE_HYPOTHESIS (strict OP-04 separation!)
        # Models SlipFee disabled live (slip_enabled=0); natural block drift B cannot arm it,
        # only governance enabling slip_enabled=1 AND B>=3 arms it!
        slip_enabled, idle_blocks = z3.Ints("slip_enabled idle_blocks")
        obs_gov = z3.If(z3.And(slip_enabled == 1, idle_blocks >= 3), 1000 * idle_blocks, 0)
        rep_gov = sess.search_pure_arming_region(
            label="governance_gated_slip_fee",
            axes=[
                ParametricAxis(
                    name="idle_blocks",
                    tier="NATURAL_REACHABLE",
                    live_value=1,
                    min_val=1,
                    max_val=100,
                    env_kind="abstract",
                    arming_transition_desc="Natural idle blocks B",
                ),
                ParametricAxis(
                    name="slip_enabled",
                    tier="GOVERNANCE_PARAMETRIC",
                    live_value=0,
                    min_val=0,
                    max_val=1,
                    env_kind="abstract",
                    arming_transition_desc="Governance.set_slip_fee(enabled=1)",
                ),
            ],
            axis_vars={"idle_blocks": idle_blocks, "slip_enabled": slip_enabled},
            domain_premises=[idle_blocks >= 1],
            observable_expr=obs_gov,
            threshold=3000,
        )
        print(f"  4b Governance-Gated: status={rep_gov.status}, payable={rep_gov.payable_live_eligible}, "
              f"armed_params={rep_gov.armed_params}, L1={rep_gov.arming_l1_distance}")
        assert rep_gov.status == "CONDITIONAL_GOVERNANCE_HYPOTHESIS"
        assert rep_gov.payable_live_eligible is False  # Strict OP-04 guardrail!
        assert rep_gov.armed_params == {"idle_blocks": 3, "slip_enabled": 1}
        assert rep_gov.arming_l1_distance == 3  # |3 - 1| + |1 - 0| = 3

        # 4c. Certified UNARMED_ACROSS_REGION across entire reachable box
        rep_safe = sess.search_pure_arming_region(
            label="unarmed_safe_region",
            axes=[
                ParametricAxis(name="idle_blocks", tier="NATURAL_REACHABLE", live_value=1, min_val=1, max_val=100, env_kind="abstract"),
                ParametricAxis(name="slip_enabled", tier="GOVERNANCE_PARAMETRIC", live_value=0, min_val=0, max_val=1, env_kind="abstract"),
            ],
            axis_vars={"idle_blocks": idle_blocks, "slip_enabled": slip_enabled},
            domain_premises=[idle_blocks >= 1],
            observable_expr=obs_gov,
            threshold=500_000,  # Max across entire box is 100,000 < 500,000!
        )
        print(f"  4c Unarmed Region: status={rep_safe.status}, vacuity_verified={rep_safe.vacuity_verified}")
        assert rep_safe.status == "UNARMED_ACROSS_REGION"
        assert rep_safe.vacuity_verified is True
        print("  [PASS] Upgrade D proved exact L1 natural arming, strict OP-04 governance segregation, and full-region safety!")


# ============================================================================
# Test 5 — V13 Receipt Integrity & Full `--strict-v12` Anti-Bypass Gate
# ============================================================================

def test_5_v13_receipt_integrity_and_strict_gate() -> None:
    print("\n=== [V13 Test 5] V13 Receipt Integrity & Strict Anti-Bypass Gate Compatibility ===")
    arts = compile_solidity({"TimeArmed.sol": TIME_ARMED_SOL})
    art = arts["TimeArmedPool"]
    addr = 0x1300_0040
    evm = ConcreteEVM(timestamp=1_000_000)
    evm.install_artifact(art, addr, storage={0: 1_000_000, 1: 0})

    with tempfile.TemporaryDirectory() as td:
        # 1. Stage-0 discovery & triage
        pipe = EngineFirstDiscoveryPipeline({addr: art}, protocol="V13GateTest", live_storage={addr: {0: 1_000_000, 1: 0}}, evm=evm, manifold_dir=td)
        pipe.run(run_diff_calculus=False, run_compiled_detectors=True)
        # Emit minimal triage + desync + socratic + V13 generator receipts across 3 distinct roles / 2 agents
        s1 = NeuroSymbolicSession({addr: art}, evm=evm, manifold_dir=td, role="seam_mathematician", agent_id="v13-math-1")
        s1._emit_receipt("triage", {"seams": 1})
        s1._emit_receipt("desync", {"alerts": 0})
        fs = s1.lift_function(addr, "claimBonus(uint256)")
        assert len(fs.success_paths) >= 1
        traces = s1.compose([{"caller": 0xA11CE, "target": addr, "sig": "claimBonus(uint256)"}])[:2]

        # V13 Generator B receipt
        s1.harvest_spec_divergences(
            traces,
            oracle_name="time_bonus_spec",
            spec_post_int=lambda tr, c: (c.to_int(tr.steps[0].timestamp) - 1_000_000) / 36,
            actual_bv_expr=lambda tr: tr.storage_at(addr, 1),
        )
        # V13 Generator D receipt from second distinct agent/role
        s2 = NeuroSymbolicSession({addr: art}, evm=evm, manifold_dir=td, role="cross_seam_collider", agent_id="v13-collider-2")
        s2.search_arming_region(
            traces[0],
            label="gate_arming",
            axes=[ParametricAxis(name="timestamp", tier="NATURAL_REACHABLE", live_value=1_000_000, min_val=1_000_000, max_val=1_086_400, env_kind="timestamp")],
            axis_z3_exprs=lambda tr, c: {"timestamp": c.to_int(tr.steps[0].timestamp)},
            observable_int=lambda tr, c: c.to_int(tr.storage_at(addr, 1)),
            threshold=100,
        )

        valid, tampered = load_and_verify_receipts(td)
        assert len(tampered) == 0, f"Tampered receipts: {tampered}"
        kinds = {r["kind"] for r in valid}
        assert "spec_diff_oracle" in kinds and "parametric_arming" in kinds
        for r in valid:
            if r["kind"] in ("spec_diff_oracle", "parametric_arming"):
                assert int(r["payload"].get("grounded_contract_count", 0)) == 1
                assert len(r["payload"].get("grounded_bytecode_sha256s", [])) == 1

        gate = verify_v9_receipt_gate(
            td,
            require_swarm_roles=True,
            require_desync_mining=True,
            require_cegar_or_induction=True,
            require_judo_on_unsat=True,
            require_socratic_dialectic=False,
            require_v11_formal=True,
            require_v12_attack_first=True,
            min_distinct_roles=3,
            min_distinct_agents=2,
        )
        print(f"  Strict Gate Report: passed={gate.passed}, summary={gate.summary}")
        assert gate.passed is True, f"Gate blocked unexpectedly: {gate.violations}"
        print("  [PASS] All V13 generator receipts sealed with SHA-256 + bytecode grounding and passed `--strict-v12`!")


def main() -> None:
    test_1_upgrade_c_patch_dual_compiler_subsumption_and_stage0_firing()
    test_2_upgrade_a_compositional_leak_self_correction_vs_cross_call_maximization()
    test_3_upgrade_b_spec_vs_impl_differential_oracle_bytecode_and_pure_mirror()
    test_4_upgrade_d_two_tier_parametric_arming_natural_vs_governance_and_unarmed()
    test_5_v13_receipt_integrity_and_strict_gate()
    print("\nALL 5 CONTINUUM V13 (`algevm` v3.0) GENERATOR MOAT REAL-BYTECODE TESTS PASSED!")


if __name__ == "__main__":
    main()
