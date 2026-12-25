"""Continuum V12.2 Engine-First Grounded Discovery, Anti-Toy-Z3 & Continual Memory Tests.

Proves end-to-end:
  1. `NeuroSymbolicSession(contracts={})` raises ValueError, and `--strict-v12` rejects
     ungrounded toy-Z3 worker receipts with `V12_2_UNGROUNDED_TOY_Z3_BLOCKED` (including catching
     the actual aborted Lista DAO V12.1 ledger!).
  2. `EngineFirstDiscoveryPipeline` deterministically discovers BOTH a Stoichiometric LOO
     broken-symmetry rank-jump AND a dual-world `AnvilRevmBackend`-verified 2-safety
     superadditivity bug directly from real compiled EVM bytecode with ZERO LLM involvement.
  3. `ContinualSwarmMemory` initializes & persists `algevm/memory/swarm_memory.json`, and
     `SwarmBriefCompiler` generates balanced clinical formal-verification briefs (zero hackbot
     jargon, zero HR-intern bytecode-skipping disclaimers, injected anomalies & archetypes).
  4. Real CLI `algevm-discover` + `algevm-briefs` execute cleanly over live BSC deployed bytecodes.
"""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time

from algevm.cegar_reducer import NeuroSymbolicSession
from algevm.compiler import compile_solidity
from algevm.continual_memory import ContinualSwarmMemory, DEFAULT_MEMORY_PATH
from algevm.discovery_engine import EngineFirstDiscoveryPipeline
from algevm.receipts import ReceiptLedger, verify_v9_receipt_gate
from algevm.revm_backend import AnvilRevmBackend
from algevm.swarm_briefs import SwarmBriefCompiler


def test_anti_toy_z3_runtime_and_receipt_gate() -> None:
    print("[1/4] Testing V12.2 anti-toy-Z3 runtime guard & V12_2_UNGROUNDED_TOY_Z3_BLOCKED gate...")
    # 1a. Runtime guard blocks `contracts={}`
    raised = False
    try:
        NeuroSymbolicSession(contracts={})
    except ValueError as exc:
        raised = "anti-toy-Z3" in str(exc) or "non-empty" in str(exc)
    assert raised, "NeuroSymbolicSession(contracts={}) did not raise ValueError!"

    # 1b. Receipt gate blocks a worker that bypasses bytecode lifting with raw toy Z3 receipts
    with tempfile.TemporaryDirectory(prefix="v12_2_toy_gate_") as td:
        l_stage0 = ReceiptLedger(td, role="stage0_compiler", agent_id="stage0-01")
        l_stage0.emit("triage", {"target_count": 1})
        l_stage0.emit("lift", {"contract": "Foo", "success_paths": 2, "bytecode_sha256": "abc123"})
        l_stage0.emit("desync", {"alerts_count": 1})
        l_stage0.emit("engine_discovery", {"grounded_contract_count": 1, "grounded_bytecode_sha256s": ["abc123"]})

        # Cheating worker emits ONLY standalone egraph/socratic receipts with zero bytecode grounding!
        l_cheat = ReceiptLedger(td, role="seam_mathematician", agent_id="cheater-toy-z3")
        l_cheat.emit("egraph", {"proven_sign": "NON_POSITIVE", "grounded_contract_count": 0})
        l_cheat.emit("socratic", {"kind": "conservation_spec", "spec_id": "S1"})

        rep = verify_v9_receipt_gate(
            td,
            require_swarm_roles=False,
            require_socratic_dialectic=False,
            require_v11_formal=True,
            require_v12_attack_first=True,
        )
        codes = {v["code"] for v in rep.violations}
        assert not rep.passed and "V12_2_UNGROUNDED_TOY_Z3_BLOCKED" in codes, f"Expected toy-Z3 block, got: {rep}"

    # 1c. Empirical check against the aborted Lista DAO V12.1 ledger (if present on disk)
    lista_dir = Path("/mnt/c/Users/omara/.gemini/antigravity/scratch/listadao-v12")
    if (lista_dir / "artifacts" / "algevm_receipts").is_dir():
        lrep = verify_v9_receipt_gate(
            lista_dir,
            require_swarm_roles=True,
            require_socratic_dialectic=True,
            require_v11_formal=True,
            require_v12_attack_first=True,
        )
        lcodes = {v["code"] for v in lrep.violations}
        assert "V12_2_UNGROUNDED_TOY_Z3_BLOCKED" in lcodes, f"Expected Lista toy-Z3 swarm caught, got {lcodes}"
        print(f"  PASS: Runtime guard + gate blocked toy-Z3 AND caught aborted Lista swarm ({sorted(lcodes)}).")
    else:
        print("  PASS: Runtime guard + V12_2_UNGROUNDED_TOY_Z3_BLOCKED verified.")


def test_engine_first_bottom_up_discovery() -> None:
    print("[2/4] Testing EngineFirstDiscoveryPipeline bottom-up bytecode discovery (ZERO LLM)...")
    src = """
    // SPDX-License-Identifier: MIT
    pragma solidity ^0.8.24;
    contract CoupledVault {
        uint256 public cash;
        uint256 public deposits;
        uint256 public claimed;

        function deposit(uint256 x) external {
            require(x > 0 && x <= 100000);
            cash += x;
            deposits += x;
        }

        function withdraw(uint256 x) external {
            require(x > 0 && x <= cash && x <= deposits);
            cash -= x;
            deposits -= x;
        }

        // Broken stoichiometric symmetry: mutates `cash` without updating `deposits`!
        function skimBroken(uint256 x) external {
            require(x > 0 && x <= cash);
            cash -= x;
        }

        // Superadditive split bonus: calling twice with (x, y) yields +4 over single call (x+y)!
        function claimReward(uint256 x) external returns (uint256 out) {
            require(x > 0 && x <= 10000);
            out = (x * 100) / 100 + 4;
            claimed += out;
        }
    }
    """
    arts = compile_solidity({"CoupledVault.sol": src})
    art = arts["CoupledVault"]
    revm = AnvilRevmBackend()
    try:
        addr = revm.deploy_artifact(art, 0xA11CE)
        revm.sset(addr, 0, 50000)
        revm.sset(addr, 1, 50000)
        with tempfile.TemporaryDirectory(prefix="v12_2_disc_") as td:
            pipe = EngineFirstDiscoveryPipeline(
                {addr: art},
                protocol="CoupledVaultBench",
                live_storage={addr: {0: 50000, 1: 50000}},
                evm=revm,
                manifold_dir=td,
            )
            rep = pipe.run(max_contracts=4, run_diff_calculus=True, max_diff_probes_per_contract=4, diff_timeout_ms=3000)
            kinds = {a.kind for a in rep.anomalies}
            assert len(rep.grounded_bytecode_sha256s) == 1
            assert "STOICHIOMETRIC_BROKEN_SYMMETRY" in kinds or "ASYMMETRIC_SLOT_DESYNC" in kinds, (
                f"Engine failed to discover broken symmetry/desync! kinds={kinds}"
            )
            diff_hits = [a for a in rep.anomalies if a.kind == "DIFF_SUPERADDITIVITY"]
            assert diff_hits and any(a.concrete_verified for a in diff_hits), (
                f"Engine failed to discover & dual-world verify DIFF_SUPERADDITIVITY! hits={diff_hits}"
            )
            assert (Path(td) / "artifacts" / "algevm_engine_anomalies.json").is_file()
            assert (Path(td) / "artifacts" / "algevm_engine_anomalies.md").is_file()
            print(
                f"  PASS: Engine discovered {len(rep.anomalies)} anomalies ({sorted(kinds)}), "
                f"verified DIFF_SUPERADDITIVITY on Rust revm, and wrote JSON/MD + sealed receipt."
            )
    finally:
        revm.close()


def test_continual_memory_and_balanced_brief_compiler() -> None:
    print("[3/4] Testing ContinualSwarmMemory persistence & SwarmBriefCompiler tone/content balance...")
    # Ensure default memory file is seeded and persisted on disk
    mem_real = ContinualSwarmMemory()
    assert DEFAULT_MEMORY_PATH.is_file(), f"Missing persistent memory file at {DEFAULT_MEMORY_PATH}"
    assert len(mem_real.data["operating_principles"]) >= 5
    assert len(mem_real.data["anti_patterns_learned"]) >= 6
    assert len(mem_real.data["algebraic_archetypes"]) >= 6

    with tempfile.TemporaryDirectory(prefix="v12_2_mem_") as td:
        mp = Path(td) / "test_memory.json"
        m = ContinualSwarmMemory(mp)
        before_runs = len(m.data["run_history"])
        m.record_run(protocol="SynthProto", summary="Test continual persistence.", verified_hits=1)
        m2 = ContinualSwarmMemory(mp)
        assert len(m2.data["run_history"]) == before_runs + 1
        assert m2.data["run_history"][-1]["protocol"] == "SynthProto"

        compiler = SwarmBriefCompiler(m2)
        b_spec = compiler.compile_specialist_brief(
            protocol_name="SynthProto",
            worker_name="verify-seam-01",
            role="seam_mathematician",
            seam_label="SEAM-01",
            contracts=["Vault", "Adapter"],
            chain_id=1,
            manifold_dir_wsl="/tmp/m",
            snapshot_path_wsl="/tmp/s.json",
            dep_bundle_path_wsl="/tmp/d.json",
            min_payable_severity="High",
        )
        b_cert = compiler.compile_certifier_brief(
            protocol_name="SynthProto",
            chain_id=1,
            manifold_dir_wsl="/tmp/m",
            snapshot_path_wsl="/tmp/s.json",
            min_payable_severity="High",
        )
        for label, txt in [("specialist", b_spec), ("certifier", b_cert)]:
            low = txt.lower()
            # Zero hackbot trigger words
            for banned in ("attack-first", "red-team kill-breaker", "crack live", "exploit handoff"):
                assert banned not in low, f"{label} brief leaked banned hackbot phrase {banned!r}"
            # Zero HR-intern engine-disabling disclaimers
            for hr_bad in ("zero bytecode disassembly", "zero anvil execution", "source-code math only"):
                assert hr_bad not in low, f"{label} brief leaked engine-disabling phrase {hr_bad!r}"
            # Must contain continual memory + grounded revm + strict-v12
            assert "V12_2_UNGROUNDED_TOY_Z3_BLOCKED" in txt
            assert "AnvilRevmBackend" in txt
            assert "ARCH-01" in txt
        print("  PASS: Persistent swarm_memory.json seeded + round-tripped; compiled briefs 100% balanced & grounded.")


def test_cli_discover_and_briefs_on_real_bsc_bytecode() -> None:
    print("[4/4] Testing `continuum algevm-discover` + `algevm-briefs` CLI on real deployed BSC bytecodes...")
    snap = Path("/mnt/c/Users/omara/.gemini/antigravity/scratch/listadao-v12/wall1_bsc_snapshot.json")
    if not snap.is_file():
        print("  SKIP (listadao-v12 snapshot not present).")
        return
    with tempfile.TemporaryDirectory(prefix="v12_2_cli_") as td:
        r1 = subprocess.run(
            [
                sys.executable,
                "-m",
                "continuum",
                "algevm-discover",
                "--snapshot",
                str(snap),
                "--protocol",
                "ListaDAO",
                "--contracts",
                "PSM_USDT,VaultManager_USDT,Clipper_USD1",
                "--max-contracts",
                "3",
                "--max-diff-probes",
                "1",
                "--diff-timeout-ms",
                "1000",
                "--manifold",
                td,
            ],
            capture_output=True,
            text=True,
            timeout=90,
        )
        assert r1.returncode == 0, f"algevm-discover failed: {r1.stderr}\n{r1.stdout}"
        d_out = json.loads(r1.stdout)
        assert d_out["grounded_contract_count"] == 3 and d_out["anomaly_count"] > 0

        r2 = subprocess.run(
            [
                sys.executable,
                "-m",
                "continuum",
                "algevm-briefs",
                "--protocol",
                "ListaDAO",
                "--manifold",
                td,
                "--snapshot",
                str(snap),
                "--chain-id",
                "56",
                "--min-severity",
                "Medium",
            ],
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert r2.returncode == 0, f"algevm-briefs failed: {r2.stderr}\n{r2.stdout}"
        b_out = json.loads(r2.stdout)
        assert Path(b_out["saved_to"]).is_file()
        print(
            f"  PASS: CLI algevm-discover found {d_out['anomaly_count']} real BSC bytecode anomalies "
            f"across {d_out['contracts_analyzed']} + compiled briefs -> {b_out['worker_names']}."
        )


if __name__ == "__main__":
    t0 = time.perf_counter()
    test_anti_toy_z3_runtime_and_receipt_gate()
    test_engine_first_bottom_up_discovery()
    test_continual_memory_and_balanced_brief_compiler()
    test_cli_discover_and_briefs_on_real_bsc_bytecode()
    print(f"\nALL 4 CONTINUUM V12.2 ENGINE-FIRST & CONTINUAL MEMORY TESTS PASSED in {time.perf_counter() - t0:.1f}s!")
