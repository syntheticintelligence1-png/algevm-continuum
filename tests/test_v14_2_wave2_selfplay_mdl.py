"""Tests for Continuum V14.2: Receipt-Backed Dual-Axis MDL + Wave-2 Compositional Self-Play."""

from __future__ import annotations

import json
import pytest
import z3

from algevm.blackboard import SharedLemmaBlackboard
from algevm.calibration_ledger import CalibrationLedger
from algevm.cli import main as cli_main
from algevm.compounding import CandidatePatch
from algevm.coverage import AxisCoverage
from algevm.known_issues import add_source, audit
from algevm.mdl_novelty import MDLNoveltyGate, TopologyEvidence
from algevm.receipts import ReceiptLedger, load_and_verify_receipts, verify_v9_receipt_gate
from algevm.socratic import ConservationSpec, SocraticDialecticLedger
from algevm.wave2_selfplay import BypassProbe, CompositionalSelfPlayEngine


ENGINE_ANOMS = [["Vault.deposit(uint256)"], ["Vault.redeem(uint256)", "Fee.settle()"]]
OWN_TARGETS = ["Vault.deposit(uint256)", "Vault.redeem(uint256)"]


def _seed_valid_steered_wave1(tmp_path) -> tuple[ReceiptLedger, SocraticDialecticLedger, str]:
    led = ReceiptLedger(tmp_path, role="seam_mathematician", agent_id="m1")
    led.emit("engine_discovery", {"anomaly_function_sets": ENGINE_ANOMS}, role="stage0_compiler", agent_id="s0")
    for fn in ("deposit(uint256)", "redeem(uint256)"):
        led.emit("lift", {"contract": "Vault", "signature": fn, "success_paths": 1})
    soc = SocraticDialecticLedger(led)
    soc.register_conservation_spec(
        ConservationSpec(
            spec_id="S1",
            seam_id="vault-seam",
            contracts=["Vault"],
            backing_terms=["assets"],
            liability_terms=["shares"],
            conservation_equation="assets >= shares",
            coupled_slots=["0", "1"],
            value_objective="dV > 0",
            open_stress_questions=["Does a naive 1-guard patch break sibling paths?"],
        )
    )
    soc.propose_conjecture(
        conjecture_id="C1",
        spec_id="S1",
        statement="Cross-function withdrawal & fee refill desyncs conservation",
        targets=OWN_TARGETS,
        prediction="SAT when refill lands before settle",
        kill_condition="UNSAT for all refill sizes",
    )
    comp_rec = led.emit("compositional_leak", {"status": "COMPOSITIONAL_LEAK_MAXIMIZED", "function_sequence": OWN_TARGETS})
    soc.record_conjecture_verdict("C1", status="REFUTED_LATENT", algevm_receipt_ids=[comp_rec["receipt_id"]])
    return led, soc, comp_rec["receipt_id"]


def test_unbacked_mdl_math_claims_stripped_and_forged_moat_blocked(tmp_path):
    led, _, _ = _seed_valid_steered_wave1(tmp_path)
    # Emit a purely negative receipt — it must NOT back a positive math-moat claim!
    neg = led.emit("cegar", {"status": "BYTECODE_FAITHFUL", "vacuity_verified": True})

    gate = MDLNoveltyGate(ledger=CalibrationLedger(tmp_path / "cal.json"))
    v_unbacked = gate.evaluate_from_receipts(
        finding_id="FAKE-MATH-01",
        description="Cross-contract interaction using stale snapshot",
        claimed_math_proofs=["groebner_nonlinear_ideal_escape", "nonzero_holonomy_curvature"],
        evidence_receipt_ids=[neg["receipt_id"]],
        manifold_dir=tmp_path,
        patch_locality_guards=3,
    )
    assert v_unbacked.receipt_backed is True
    assert v_unbacked.is_moat_unique is False
    assert v_unbacked.math_moat_bits == 0.0
    assert v_unbacked.verified_math_receipts == {}
    assert set(v_unbacked.unbacked_math_claims) == {
        "groebner_nonlinear_ideal_escape",
        "nonzero_holonomy_curvature",
    }

    # If a caller tries to forge a V14.2 `novelty_audit` claiming MOAT_UNIQUE with unbacked claims or missing refs,
    # V14 steering MUST block it with `V14_UNBACKED_MDL_MATH_CLAIM`!
    led.emit(
        "novelty_audit",
        {
            "mdl_schema": "algevm.mdl_novelty.v14_2",
            "finding_id": "FORGED-01",
            "tier": "MOAT_UNIQUE",
            "is_moat_unique": True,
            "receipt_backed": False,
            "verified_math_receipts": {},
            "unbacked_math_claims": ["groebner_nonlinear_ideal_escape"],
        },
    )
    rep = verify_v9_receipt_gate(tmp_path, require_v14_steering=True)
    codes = {v["code"] for v in rep.violations}
    assert "V14_UNBACKED_MDL_MATH_CLAIM" in codes


def test_dual_axis_topology_moat_vs_math_moat_and_selfplay_upgrade(tmp_path):
    led, _, comp_rid = _seed_valid_steered_wave1(tmp_path)
    gate = MDLNoveltyGate(ledger=CalibrationLedger(tmp_path / "cal.json"))

    # Readable 3-contract live-clone chain with HIGH topology moat (22 clones, 2 off-repo contracts, live cadence)
    # but ZERO verified mathematical proof receipts -> honestly classified as TOPOLOGY_MOAT_ONLY, NOT MOAT_UNIQUE!
    topo = TopologyEvidence(
        external_unscoped_contracts=2,
        live_clones_enumerated=22,
        live_storage_or_cadence_required=True,
        cross_protocol_hops=2,
        evidence_receipt_ids=(comp_rid,),
    )
    v_topo_only = gate.evaluate_from_receipts(
        finding_id="CLONE-CHAIN-01",
        description="Three-contract refill before reset across 22 deployed clones",
        claimed_math_proofs=[],
        evidence_receipt_ids=[comp_rid],
        manifold_dir=tmp_path,
        topology=topo,
        patch_locality_guards=1,
    )
    assert v_topo_only.topology_moat_tier == "HIGH_TOPOLOGY_MOAT"
    assert v_topo_only.topology_moat_bits >= 6.0
    assert v_topo_only.math_moat_tier == "READABLE_COMPOSITION"
    assert v_topo_only.moat_profile == "TOPOLOGY_MOAT_ONLY"
    assert v_topo_only.is_moat_unique is False

    # Now run real Z3 Patch-Bypass Self-Play proving naive 1-guard P1 regresses secondary monotonicity!
    sp_rep = CompositionalSelfPlayEngine.run_patch_bypass_self_play(
        finding_id="CLONE-CHAIN-01",
        var_domains={"amount": (1, 1000), "refill": (0, 1000), "reset_mode": (0, 1)},
        base_constraints_fn=lambda e: [e["amount"] >= 10],
        original_breach_fn=lambda e: z3.And(e["refill"] > 0, e["reset_mode"] == 0),
        candidate_patches=[
            # P1: naive 1-guard fix forces reset_mode=1 on refill, regressing price monotonicity!
            CandidatePatch("P1_NAIVE", "Force reset on refill (1 guard)", 1, lambda e: [z3.Implies(e["refill"] > 0, e["reset_mode"] == 1)]),
            # P2: architectural 2-guard fix blocks async refill during active window without forcing reset
            CandidatePatch("P2_CLEAN", "Escrow async refill + isolate window (2 guards)", 2, lambda e: [e["refill"] == 0, e["reset_mode"] == 0]),
        ],
        secondary_invariant_breaches={
            "SEC_PRICE_MONOTONICITY": lambda e: z3.And(e["refill"] > 0, e["reset_mode"] == 1),
        },
        prior_receipt_ids=[comp_rid],
        ledger=led,
    )
    assert sp_rep.status == "SELF_PLAY_CONVERGED"
    assert sp_rep.naive_patch_broken is True
    assert sp_rep.minimal_patch_opens_collateral is True
    assert sp_rep.min_clean_guard_count == 2
    assert sp_rep.converged_patch_id == "P2_CLEAN"
    assert sp_rep.receipt_id is not None

    # Re-evaluate MDL backed by REAL `compositional_leak` + `patch_self_play` receipts -> DUAL_MOAT!
    v_dual = gate.evaluate_from_receipts(
        finding_id="CLONE-CHAIN-01",
        description="Three-contract refill before reset across 22 deployed clones",
        claimed_math_proofs=["composite_cross_protocol_holonomy", "patch_survival_self_play_bypass"],
        evidence_receipt_ids=[comp_rid, sp_rep.receipt_id],
        manifold_dir=tmp_path,
        topology=topo,
        k_irred=3,
        live_armed_instances=3,
        setup_unprivileged=True,
    )
    assert v_dual.receipt_backed is True
    assert v_dual.unbacked_math_claims == []
    assert v_dual.patch_locality_guards == 2  # auto-derived from sealed patch_self_play receipt!
    assert v_dual.patch_opens_collateral_break is True
    assert v_dual.is_moat_unique is True
    assert v_dual.math_moat_tier == "TRUE_MATH_MOAT"
    assert v_dual.topology_moat_tier == "HIGH_TOPOLOGY_MOAT"
    assert v_dual.moat_profile == "DUAL_MOAT"
    nov = led.emit("novelty_audit", v_dual.to_dict())["receipt_id"]
    add_source(tmp_path, "no published audits", [])
    led.emit("known_issue_audit", audit(
        tmp_path, load_and_verify_receipts(tmp_path)[0], finding_id="CLONE-CHAIN-01",
        description="Three-contract refill before reset", finding_receipt_ids=[nov],
    ))

    gate_rep = verify_v9_receipt_gate(tmp_path, require_v14_steering=True, require_wave2_selfplay=True)
    v14_codes = {v["code"] for v in gate_rep.violations if v["code"].startswith("V14_")}
    assert v14_codes == set()


def test_multi_round_percolator_style_selfplay_catches_sibling_bypass_regression_and_brick(tmp_path):
    led, _, comp_rid = _seed_valid_steered_wave1(tmp_path)

    # Models Percolator #483 Wave-2 self-play:
    # - Original breach: Op-11 (op_id=11) with fee_bps > 0 skips settle (settle_op11=0)
    # - Sibling bypass: Op-13 bilateral close (op_id=13) with fee_bps == 0 skips settle (settle_op13=0)
    # - Secondary invariant: `OthersKeepTheirs` breaks if rounding_mode == 1 (mulDivCeil over-charges)
    # - Vacuous brick patch: `op_id == -1` makes base model UNSAT -> MUST be caught as PATCH_VACUOUS_BRICKS_PROTOCOL!
    rep = CompositionalSelfPlayEngine.run_patch_bypass_self_play(
        finding_id="PERC-483-W2",
        var_domains={
            "op_id": (11, 13),
            "fee_bps": (0, 50),
            "settle_op11": (0, 1),
            "settle_op13": (0, 1),
            "rounding_mode": (0, 1),
        },
        base_constraints_fn=lambda e: [z3.Or(e["op_id"] == 11, e["op_id"] == 13)],
        original_breach_fn=lambda e: z3.And(e["op_id"] == 11, e["fee_bps"] > 0, e["settle_op11"] == 0),
        bypass_probes=[
            BypassProbe(
                bypass_id="OP13_ZERO_FEE_BILATERAL_CLOSE",
                description="Op 13 bilateral close with fee_bps==0 bypasses Op-11-only or fee>0-only guard",
                path_kind="zero_fee_bilateral_close",
                breach_fn=lambda e: z3.And(e["op_id"] == 13, e["fee_bps"] == 0, e["settle_op13"] == 0),
            ),
        ],
        candidate_patches=[
            CandidatePatch(
                "P1_OP11_ONLY",
                "Require settle on Op 11 only (1 guard)",
                1,
                lambda e: [e["settle_op11"] == 1],
            ),
            CandidatePatch(
                "P2_MULDIV_CEIL",
                "Settle both ops but switch rounding to mulDivCeil (2 guards)",
                2,
                lambda e: [e["settle_op11"] == 1, e["settle_op13"] == 1, e["rounding_mode"] == 1],
            ),
            CandidatePatch(
                "P3_VACUOUS_BRICK",
                "Impossible require(false) patch",
                2,
                lambda e: [e["op_id"] == 99],
            ),
            CandidatePatch(
                "P4_CERTIFIED_CLEAN",
                "Settle Op11 + Op13 unconditionally and preserve floor rounding (3 guards)",
                3,
                lambda e: [e["settle_op11"] == 1, e["settle_op13"] == 1, e["rounding_mode"] == 0],
            ),
        ],
        secondary_invariant_breaches={
            "OTHERS_KEEP_THEIRS_CONSERVATION": lambda e: e["rounding_mode"] == 1,
        },
        prior_receipt_ids=[comp_rid],
        ledger=led,
    )

    assert rep.status == "SELF_PLAY_CONVERGED"
    assert rep.vacuity_checked is True
    assert rep.naive_patch_broken is True
    assert "OP13_ZERO_FEE_BILATERAL_CLOSE" in rep.surviving_bypasses_on_minimal
    assert rep.min_clean_guard_count == 3
    assert rep.converged_patch_id == "P4_CERTIFIED_CLEAN"

    by_pid = {r.patch_id: r for r in rep.rounds}
    assert by_pid["P1_OP11_ONLY"].original_breach_eliminated is True
    assert "OP13_ZERO_FEE_BILATERAL_CLOSE" in by_pid["P1_OP11_ONLY"].sibling_bypasses
    assert by_pid["P2_MULDIV_CEIL"].clean_convergence is False
    assert "OTHERS_KEEP_THEIRS_CONSERVATION" in by_pid["P2_MULDIV_CEIL"].collateral_regressions
    assert by_pid["P3_VACUOUS_BRICK"].patch_satisfiable is False
    assert "PATCH_VACUOUS_BRICKS_PROTOCOL" in by_pid["P3_VACUOUS_BRICK"].collateral_regressions
    assert by_pid["P4_CERTIFIED_CLEAN"].clean_convergence is True


def test_wave2_target_miner_blackboard_coverage_and_cli(tmp_path):
    led, _, comp_rid = _seed_valid_steered_wave1(tmp_path)
    # Emit a second breach from another agent + an undersampled negative receipt
    led2 = ReceiptLedger(tmp_path, role="seam_mathematician", agent_id="m2")
    led2.emit("shock_probe", {"status": "ANOMALY_FOUND", "contract": "OracleAdapter"})
    led2.emit(
        "shock_probe",
        {
            "status": "NO_TRIGGER_IN_TESTED_SHOCK",
            "coverage": [AxisCoverage("instance", 1, 1, basis="single pool").to_dict()],
        },
    )

    # Seed a cross-seam transitive contradiction on SharedLemmaBlackboard
    bb = SharedLemmaBlackboard(tmp_path / "artifacts" / "blackboard.jsonl")
    bb.post_lemma("m1", "seam-a", "EQUALITY", "vault.nav", "oracle.price", "==", contracts=["Vault", "Oracle"])
    bb.post_lemma("m2", "seam-b", "DESYNC", "vault.nav", "oracle.price", "!=", contracts=["Vault", "Oracle"])

    # Before Wave-2 runs, `--require-wave2` MUST fail with `V14_WAVE2_SELFPLAY_MISSING`
    pre_gate = verify_v9_receipt_gate(tmp_path, require_v14_steering=True, require_wave2_selfplay=True)
    assert "V14_WAVE2_SELFPLAY_MISSING" in {v["code"] for v in pre_gate.violations}

    # Mine Wave-2 targets deterministically via CLI and verify all 3 categories appear
    out_json = tmp_path / "artifacts" / "wave2_targets.json"
    rc = cli_main(["wave2-targets", "--manifold", str(tmp_path), "--target", "TestProto", "--out", str(out_json)])
    assert rc == 0
    bundle = json.loads(out_json.read_text(encoding="utf-8"))
    cats = {t["category"] for t in bundle["targets"]}
    assert "PATCH_BYPASS_SELF_PLAY" in cats
    assert "CROSS_PRIMITIVE_ESCALATION" in cats
    assert "UNSAMPLED_AXIS_ESCALATION" in cats
    assert len(bundle["worker_briefs"]) >= 1

    # Negative Wave-2 composition receipt is automatically scoped by `coverage.attach`!
    w2_neg = led.emit(
        "wave2_composition",
        {
            "composition_id": "W2-COMP-1",
            "status": "WAVE2_BOUNDED_EXHAUSTED",
            "prior_receipt_ids": [comp_rid],
            "summary": "No amplification at k<=3",
        },
    )
    assert w2_neg["payload"]["coverage"]["scope"] == "UNDERSAMPLED"

    # Now Wave-2 gate passes cleanly with zero V14 violations!
    post_gate = verify_v9_receipt_gate(tmp_path, require_v14_steering=True, require_wave2_selfplay=True)
    assert "V14_WAVE2_SELFPLAY_MISSING" not in {v["code"] for v in post_gate.violations}
    assert "V14_UNSCOPED_ABSENCE" not in {v["code"] for v in post_gate.violations}
