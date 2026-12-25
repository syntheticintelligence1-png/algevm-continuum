"""Continuum V13.1 (`algevm` v3.1) Novelty & Irreducibility Anti-Attractor Real-Bytecode Test Suite.

Proves end-to-end on real compiled Solidity bytecode (`solar.exe`), real Z3 SMT, offline EVM
(`ConcreteEVM`), `EngineFirstDiscoveryPipeline`, and `--strict-v13` receipt gates:
  1. `synthesize_irreducible_compositions` automatically separates a depth-1 commodity single-guard
     bug (`CommodityVault` -> `COMMODITY_HIGH_DUP_RISK`, `k_irred=1`) from a 2-contract, 3-step
     individually-conserving composition (`VaultCore + BonusHook` -> every fragment proved
     `ZERO_LEAK_SELF_CORRECTED` alone, strict prefix depth-2 proved safe, ONLY full depth-3
     composition maximizes to `max_leak=400`, `concrete_verified=True`, `MOAT_UNIQUE_CANDIDATE`)!
  2. `audit_irreducible_depth_z3` distinguishes depth-1 unread-storage-guard attractors from
     3-fragment cross-boundary compositions.
  3. Stage-0 `EngineFirstDiscoveryPipeline` attaches `moat_score` / `novelty_tier` and sorts
     commodity depth-1 attractors strictly below higher-novelty anomalies.
  4. `--strict-v13` (`require_v13_novelty=True`) mechanically blocks commodity-only runs with
     `V13_COMMODITY_ATTRACTOR_ONLY_BLOCKED` and passes once an irreducible composition is sealed.
"""

from __future__ import annotations

from pathlib import Path
import sys
import tempfile

import z3

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from algevm.cegar_reducer import NeuroSymbolicSession
from algevm.compiler import compile_solidity
from algevm.concrete_evm import ConcreteEVM
from algevm.discovery_engine import EngineFirstDiscoveryPipeline
from algevm.novelty_objective import MOAT_TIER_ORDER, NoveltyIrreducibilityEngine
from algevm.receipts import verify_v9_receipt_gate


TWO_SYSTEMS_SOL = """
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// System 1: Depth-1 Commodity Attractor (leaks in ONE single function call — high dupe risk!)
contract CommodityVault {
    uint256 public reserves;   // slot 0 (= 10000)
    uint256 public paidOut;    // slot 1

    function claimUnchecked(uint256 x) external {
        require(x >= 1 && x <= 1000, "x bounds");
        reserves = reserves - x;
        paidOut = paidOut + x;
    }
}

// System 2: Irreducible 2-Contract, 3-Step Composition!
//   - VaultCore.deposit(a) alone  -> net outflow = 0 (CONSERVES!)
//   - BonusHook.syncPoints(k)     -> calls VaultCore.creditBonus(k), net outflow = 0 (CONSERVES!)
//   - VaultCore.withdraw() alone  -> reverts when credit == 0, net outflow = 0 (CONSERVES!)
//   - Prefix deposit -> syncPoints -> net outflow = 0 (CONSERVES!)
//   - ONLY full 2-contract depth-3 chain deposit(a) -> syncPoints(k) -> withdraw() leaks up to 400!
interface IVaultCore {
    function creditBonus(uint256 k) external;
}

contract VaultCore {
    uint256 public reserves;   // slot 0 (= 20000)
    uint256 public credit;     // slot 1 (= 0)
    uint256 public bonusCap;   // slot 2 (= 400)
    uint256 public deposited;  // slot 3 (= 0)
    uint256 public withdrawn;  // slot 4 (= 0)

    function deposit(uint256 a) external {
        require(a >= 10 && a <= 5000, "a bounds");
        reserves = reserves + a;
        credit = credit + a;
        deposited = deposited + a;
    }

    function creditBonus(uint256 k) external {
        require(k >= 1 && k <= bonusCap, "k cap");
        require(credit >= k, "need active deposit");
        credit = credit + k;
    }

    function withdraw() external returns (uint256 out) {
        require(credit > 0 && reserves >= credit, "nothing");
        out = credit;
        reserves = reserves - out;
        credit = 0;
        withdrawn = withdrawn + out;
    }
}

contract BonusHook {
    address public vault;      // slot 0 (= VaultCore address)
    uint256 public synced;     // slot 1

    function syncPoints(uint256 k) external {
        require(k >= 1 && k <= 1000, "k bounds");
        synced = synced + k;
        IVaultCore(vault).creditBonus(k);
    }
}
"""


def test_1_real_bytecode_irreducible_2contract_depth3_vs_commodity_depth1() -> None:
    print("\n=== [V13.1 Test 1] Real-Bytecode Irreducible 2-Contract Depth-3 vs. Commodity Depth-1 ===")
    arts = compile_solidity({"TwoSystems.sol": TWO_SYSTEMS_SOL})
    comm_art = arts["CommodityVault"]
    vault_art = arts["VaultCore"]
    hook_art = arts["BonusHook"]

    comm_addr = 0x1310_0001
    vault_addr = 0x1310_0002
    hook_addr = 0x1310_0003

    evm = ConcreteEVM()
    evm.install_artifact(comm_art, comm_addr, storage={0: 10000, 1: 0})
    evm.install_artifact(vault_art, vault_addr, storage={0: 20000, 1: 0, 2: 400, 3: 0, 4: 0})
    evm.install_artifact(hook_art, hook_addr, storage={0: vault_addr, 1: 0})

    with tempfile.TemporaryDirectory() as td:
        sess = NeuroSymbolicSession(
            {comm_addr: comm_art, vault_addr: vault_art, hook_addr: hook_art},
            evm=evm,
            manifold_dir=td,
            role="cross_seam_collider",
            agent_id="v13-1-collider",
        )

        # Observable = net excess outflow from protocol reserves (paidOut - deposited) across either system:
        #   - On CommodityVault: slot 1 (`paidOut`)
        #   - On VaultCore:      slot 4 (`withdrawn`) - slot 3 (`deposited`)
        def _net_outflow(tr, comp):
            return (
                comp.to_int(tr.storage_at(comm_addr, 1))
                + comp.to_int(tr.storage_at(vault_addr, 4))
                - comp.to_int(tr.storage_at(vault_addr, 3))
            )

        ranked = sess.synthesize_irreducible_compositions(
            candidate_sequences=[
                (
                    "commodity_single_guard_claim",
                    [{"caller": 0xA11CE, "target": comm_addr, "sig": "claimUnchecked(uint256)"}],
                ),
                (
                    "irreducible_2contract_deposit_hook_withdraw",
                    [
                        {"caller": 0xA11CE, "target": vault_addr, "sig": "deposit(uint256)"},
                        {"caller": 0xA11CE, "target": hook_addr, "sig": "syncPoints(uint256)"},
                        {"caller": 0xA11CE, "target": vault_addr, "sig": "withdraw()"},
                    ],
                ),
            ],
            observable_int=_net_outflow,
            eval_concrete_obs=lambda ev, _r: ev.sget(comm_addr, 1) + (ev.sget(vault_addr, 4) - ev.sget(vault_addr, 3)),
            watch_slots=[(vault_addr, 0), (vault_addr, 4)],
            min_leak=1,
            max_objective_cap=5000,
        )

        assert len(ranked) == 2, f"Expected 2 scored sequences, got {len(ranked)}"
        top = ranked[0]
        bot = ranked[1]
        print(f"  #1 Ranked: {top['label']} | tier={top['tier']} | MoatScore={top['moat_score']:.2f} | "
              f"k_irred={top['irreducible_depth']} | indiv_safe={top['all_fragments_individually_safe']} | "
              f"contracts={top['novelty'].core_contract_span} | max_leak={top['composition'].max_objective_value} | "
              f"concrete_verified={top['composition'].concrete_verified}")
        print(f"    fragment_proofs={top['novelty'].fragment_safety_proofs}")
        print(f"  #2 Ranked: {bot['label']} | tier={bot['tier']} | MoatScore={bot['moat_score']:.2f} | "
              f"k_irred={bot['irreducible_depth']} | indiv_safe={bot['all_fragments_individually_safe']} | "
              f"max_leak={bot['composition'].max_objective_value} | action={bot['novelty'].action_recommendation}")

        # Irreducible 2-contract depth-3 composition MUST win #1 as MOAT_UNIQUE_CANDIDATE!
        assert top["label"] == "irreducible_2contract_deposit_hook_withdraw"
        assert top["tier"] == "MOAT_UNIQUE_CANDIDATE"
        assert top["irreducible_depth"] == 3
        assert top["all_fragments_individually_safe"] is True
        assert top["novelty"].core_contract_span == 2
        assert top["novelty"].attractor_distance == 1.0
        assert top["moat_score"] >= 6.0
        assert top["composition"].max_objective_value == 400
        assert top["composition"].concrete_verified is True

        # Depth-1 single-guard bug MUST sink to #2 as COMMODITY_HIGH_DUP_RISK!
        assert bot["label"] == "commodity_single_guard_claim"
        assert bot["tier"] == "COMMODITY_HIGH_DUP_RISK"
        assert bot["irreducible_depth"] == 1
        assert bot["all_fragments_individually_safe"] is False
        assert bot["novelty"].action_recommendation == "FILE_FAST_OR_SKIP_HIGH_DUP_RISK"

        # With `require_all_fragments_safe=True`, depth-1 commodity leak is filtered out automatically!
        only_moat = sess.synthesize_irreducible_compositions(
            candidate_sequences=[
                ("commodity_single_guard_claim", [{"caller": 0xA11CE, "target": comm_addr, "sig": "claimUnchecked(uint256)"}]),
                (
                    "irreducible_2contract_deposit_hook_withdraw",
                    [
                        {"caller": 0xA11CE, "target": vault_addr, "sig": "deposit(uint256)"},
                        {"caller": 0xA11CE, "target": hook_addr, "sig": "syncPoints(uint256)"},
                        {"caller": 0xA11CE, "target": vault_addr, "sig": "withdraw()"},
                    ],
                ),
            ],
            observable_int=_net_outflow,
            require_all_fragments_safe=True,
            min_leak=1,
            max_objective_cap=5000,
        )
        assert len(only_moat) == 1 and only_moat[0]["label"] == "irreducible_2contract_deposit_hook_withdraw"
        print("  [PASS] Irreducible 2-contract depth-3 composition proved MOAT_UNIQUE_CANDIDATE; depth-1 auto-tagged COMMODITY_HIGH_DUP_RISK!")


def test_2_z3_irreducible_depth_audit_commodity_vs_cross_boundary() -> None:
    print("\n=== [V13.1 Test 2] Pure Z3 Irreducible Depth Audit (Depth-1 Unread Guard vs. Depth-3 Cross-Pallet) ===")
    # Case A: Depth-1 single-guard unread map (like HYD-EVM-03 mechanism)
    marker, bound = z3.Ints("marker bound")
    s_comm = NoveltyIrreducibilityEngine.audit_irreducible_depth_z3(
        candidate_id="CAND-UNREAD-MAP",
        label="EvmAccounts.bind_ignores_MarkedEvmAccounts",
        fragment_specs=[
            {
                "name": "validate_bind_evm_address",
                "contract": "pallet_evm_accounts",
                "assertions": [marker > 0, bound == 1],
                "breach": z3.And(marker > 0, bound == 1),
            }
        ],
        composed_assertions=[marker > 0, bound == 1],
        composed_breach=z3.And(marker > 0, bound == 1),
        attractor_tags=["unread_storage_guard"],
        summary_text="MarkedEvmAccounts written once and never read in validate_bind_evm_address.",
    )
    print(f"  Case A (Unread Guard): {s_comm.diagnostics}")
    assert s_comm.tier == "COMMODITY_HIGH_DUP_RISK"
    assert s_comm.irreducible_depth == 1
    assert "unread_storage_guard" in s_comm.matched_crowd_attractors

    # Case B: 3-fragment cross-contract individually-conserving composition
    a, b, c = z3.Ints("a b c")
    s_moat = NoveltyIrreducibilityEngine.audit_irreducible_depth_z3(
        candidate_id="CAND-3FRAG-CROSS",
        label="PoolA.mint -> RouterB.rebalance -> PoolC.settle",
        fragment_specs=[
            {"name": "PoolA.mint", "contract": "PoolA", "assertions": [a == 0], "breach": a > 0},
            {"name": "RouterB.rebalance", "contract": "RouterB", "assertions": [b == 0], "breach": b > 0},
            {"name": "PoolC.settle", "contract": "PoolC", "assertions": [c == 0], "breach": c > 0},
        ],
        composed_assertions=[a == 10, b == 20, c == a + b],
        composed_breach=c > 25,
        core_vm_boundaries=1,
    )
    print(f"  Case B (3-Frag Cross-Contract): {s_moat.diagnostics}")
    assert s_moat.tier == "MOAT_UNIQUE_CANDIDATE"
    assert s_moat.irreducible_depth == 3
    assert s_moat.all_fragments_individually_safe is True
    assert s_moat.core_contract_span == 3
    assert s_moat.moat_score > s_comm.moat_score * 10.0
    print("  [PASS] Pure Z3 irreducibility audit cleanly separates depth-1 unread-guard attractors from deep compositions!")


def test_3_stage0_anti_attractor_reranking_and_strict_v13_gate() -> None:
    print("\n=== [V13.1 Test 3] Stage-0 Anti-Attractor Re-Ranking & `--strict-v13` Moat Gate ===")
    arts = compile_solidity({"TwoSystems.sol": TWO_SYSTEMS_SOL})
    vault_art = arts["VaultCore"]
    hook_art = arts["BonusHook"]
    vault_addr = 0x1310_0012
    hook_addr = 0x1310_0013

    evm = ConcreteEVM()
    evm.install_artifact(vault_art, vault_addr, storage={0: 20000, 1: 0, 2: 400, 3: 0, 4: 0})
    evm.install_artifact(hook_art, hook_addr, storage={0: vault_addr, 1: 0})

    with tempfile.TemporaryDirectory() as td:
        # 3a. Stage-0 Discovery automatically annotates and sorts by `(novelty_tier, -moat_score)`
        pipe = EngineFirstDiscoveryPipeline(
            {vault_addr: vault_art, hook_addr: hook_art},
            protocol="V13_1_Stage0Test",
            live_storage={vault_addr: {0: 20000, 1: 0, 2: 400, 3: 0, 4: 0}, hook_addr: {0: vault_addr, 1: 0}},
            evm=evm,
            manifold_dir=td,
        )
        rep = pipe.run(run_diff_calculus=False, run_compiled_detectors=True)
        assert len(rep.anomalies) >= 1
        # Verify monotonic sorting by (MOAT_TIER_ORDER, -moat_score)
        sort_keys = [(MOAT_TIER_ORDER[a.novelty_tier], -round(a.moat_score, 4)) for a in rep.anomalies]
        assert sort_keys == sorted(sort_keys), f"Anomalies not anti-attractor sorted: {sort_keys}"
        print(f"  3a Stage-0 emitted {len(rep.anomalies)} anomaly(ies), top={rep.anomalies[0].novelty_tier} "
              f"(Moat={rep.anomalies[0].moat_score:.2f}, kind={rep.anomalies[0].kind}), "
              f"bottom={rep.anomalies[-1].novelty_tier} (Moat={rep.anomalies[-1].moat_score:.2f})")

        # 3b. `--strict-v13` MUST BLOCK a run that only emits depth-1 commodity attractors!
        s1 = NeuroSymbolicSession({vault_addr: vault_art, hook_addr: hook_art}, evm=evm, manifold_dir=td, role="seam_mathematician", agent_id="w1")
        s1._emit_receipt("triage", {"seams": 1})
        s1._emit_receipt("desync", {"alerts": 1})
        s1.lift_function(vault_addr, "deposit(uint256)")
        s1.score_novelty_irreducibility(
            candidate_id="COMM-1",
            label="depth1_commodity",
            irreducible_depth=1,
            core_fn_span=1,
            core_contract_span=1,
            dual_origin="SINGLE_FRAGMENT_CHECKER",
            attractor_tags=["single_fn_missing_check"],
        )
        s2 = NeuroSymbolicSession({vault_addr: vault_art, hook_addr: hook_art}, evm=evm, manifold_dir=td, role="cross_seam_collider", agent_id="w2")
        s2._emit_receipt("stoichiometry", {"linear_laws_count": 1, "broken_symmetries_count": 0})
        s2.lift_function(hook_addr, "syncPoints(uint256)")

        gate_blocked = verify_v9_receipt_gate(
            td,
            require_swarm_roles=True,
            require_desync_mining=True,
            require_cegar_or_induction=True,
            require_judo_on_unsat=True,
            require_v11_formal=True,
            require_v12_attack_first=True,
            require_v13_novelty=True,
            min_distinct_roles=3,
            min_distinct_agents=2,
        )
        codes = [v["code"] for v in gate_blocked.violations]
        print(f"  3b Commodity-Only `--strict-v13` Gate: passed={gate_blocked.passed}, codes={codes}")
        assert gate_blocked.passed is False
        assert "V13_COMMODITY_ATTRACTOR_ONLY_BLOCKED" in codes

        # 3c. Once worker runs `synthesize_irreducible_compositions` (k_irred=3, 2 contracts), `--strict-v13` PASSES!
        s2.synthesize_irreducible_compositions(
            candidate_sequences=[
                (
                    "irreducible_2contract_deposit_hook_withdraw",
                    [
                        {"caller": 0xA11CE, "target": vault_addr, "sig": "deposit(uint256)"},
                        {"caller": 0xA11CE, "target": hook_addr, "sig": "syncPoints(uint256)"},
                        {"caller": 0xA11CE, "target": vault_addr, "sig": "withdraw()"},
                    ],
                )
            ],
            observable_int=lambda tr, c: c.to_int(tr.storage_at(vault_addr, 4)) - c.to_int(tr.storage_at(vault_addr, 3)),
            min_leak=1,
            max_objective_cap=2000,
        )

        gate_passed = verify_v9_receipt_gate(
            td,
            require_swarm_roles=True,
            require_desync_mining=True,
            require_cegar_or_induction=True,
            require_judo_on_unsat=True,
            require_v11_formal=True,
            require_v12_attack_first=True,
            require_v13_novelty=True,
            min_distinct_roles=3,
            min_distinct_agents=2,
        )
        print(f"  3c Post-Irreducible-Search `--strict-v13` Gate: passed={gate_passed.passed}, summary={gate_passed.summary}")
        assert gate_passed.passed is True, f"Expected pass, got violations={gate_passed.violations}"
        print("  [PASS] Stage-0 anti-attractor re-ranking and `--strict-v13` Moat Gate verified!")


def main() -> None:
    test_1_real_bytecode_irreducible_2contract_depth3_vs_commodity_depth1()
    test_2_z3_irreducible_depth_audit_commodity_vs_cross_boundary()
    test_3_stage0_anti_attractor_reranking_and_strict_v13_gate()
    print("\nALL 3 CONTINUUM V13.1 (`algevm` v3.1) NOVELTY & IRREDUCIBILITY REAL-BYTECODE TESTS PASSED!")


if __name__ == "__main__":
    main()
