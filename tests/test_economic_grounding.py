"""Regression: Alchemix Cluster 3 was reported High ($87.8k at risk) from formula math, but an
executed fork PoC nets ~break-even and the provable conservation deficit is ~$28. A payable
finding's dollar figure must be the loss its own replay measured, within the proven deficit."""

import pytest

from algevm.cegar_reducer import NeuroSymbolicSession
from algevm.economic_grounding import EconomicGrounding, check_run, grounding_violations, measured_loss
from algevm.receipts import ReceiptLedger, load_and_verify_receipts


def payable(tmp_path, *, agent="hunter", exact=True, measured=True, attacker=0, victim=0):
    return ReceiptLedger(tmp_path, agent_id=agent).emit(
        "self_verify",
        {
            "status": "SELF_VERIFIED_PAYABLE",
            "payability_passed": True,
            "symbolic_concrete_exact": exact,
            "pnl_measured_from_replay": measured,
            "attacker_net_delta": attacker,
            "victim_net_delta": victim,
        },
    )["receipt_id"]


def ground(tmp_path, fid, **kw):
    params = dict(
        finding_id="C3", finding_receipt_ids=[fid], claimed_loss=0, unit="MYT", source="CONCRETE_REPLAY",
        replay_receipt_id=fid,
    )
    params.update(kw)
    return ReceiptLedger(tmp_path, agent_id="cert").emit("economic_grounding", EconomicGrounding(**params).to_dict())["receipt_id"]


def codes(tmp_path):
    valid, _ = load_and_verify_receipts(tmp_path)
    return {v["code"] for v in check_run(valid)}


def test_measured_loss_reads_only_bitexact_replays():
    def loss(kind="self_verify", **p):
        return measured_loss({"kind": kind, "payload": {
            "symbolic_concrete_exact": True, "pnl_measured_from_replay": True, "victim_net_delta": -28, **p}})
    assert loss() == 28
    assert loss(symbolic_concrete_exact=False) is None
    assert loss(kind="parametric_arming") is None


def test_exact_replay_does_not_vouch_for_the_numbers(tmp_path):
    # A trivial trace replays exactly while the reported delta is a hand-fed formula result.
    payable(tmp_path, exact=True, measured=False, victim=-87_800)
    assert "V14_UNGROUNDED_IMPACT" in codes(tmp_path)


def test_formula_impact_is_not_grounded(tmp_path):
    fid = payable(tmp_path, victim=-28)
    ground(tmp_path, fid, claimed_loss=87_800, source="FORMULA", replay_receipt_id=None)
    assert "V14_UNGROUNDED_IMPACT" in codes(tmp_path)


def test_claim_above_measured_replay_is_blocked(tmp_path):
    fid = payable(tmp_path, victim=-28)
    ground(tmp_path, fid, claimed_loss=87_800)
    assert "V14_UNGROUNDED_IMPACT" in codes(tmp_path)


def test_claim_above_conservation_deficit_is_blocked(tmp_path):
    fid = payable(tmp_path, victim=-28)
    ground(tmp_path, fid, claimed_loss=28, conservation_deficit=10)
    assert "V14_LOSS_EXCEEDS_DEFICIT" in codes(tmp_path)


def test_latent_profit_cannot_be_reported_live(tmp_path):
    fid = payable(tmp_path, victim=-28)
    ground(tmp_path, fid, claimed_loss=28, conservation_deficit=28, arming_seconds=10_000_000, reported_live=True)
    assert "V14_LATENT_REPORTED_LIVE" in codes(tmp_path)


def test_executed_and_bounded_claim_passes(tmp_path):
    fid = payable(tmp_path, victim=-28)
    ground(tmp_path, fid, claimed_loss=28, conservation_deficit=28, arming_seconds=0)
    assert codes(tmp_path) == set()


def test_payable_witness_without_measured_loss_needs_grounding(tmp_path):
    payable(tmp_path, exact=False, victim=-28)
    assert "V14_UNGROUNDED_IMPACT" in codes(tmp_path)


def test_ordinary_pipeline_witness_with_measured_loss_is_not_blocked(tmp_path):
    payable(tmp_path, victim=-5000)
    assert codes(tmp_path) == set()



def measured_composition(tmp_path, *, agent="hunter", attacker=0, victim=0):
    """A k-step composition receipt whose deltas were read from the concrete replay."""
    return ReceiptLedger(tmp_path, agent_id=agent).emit(
        "composition",
        {
            "probe_name": "kstep", "status": "WITNESS_VERIFIED", "payability_passed": True,
            "symbolic_concrete_exact": True, "pnl_measured_from_replay": True,
            "attacker_net_delta": attacker, "victim_net_delta": victim,
        },
    )["receipt_id"]


def test_measured_composition_grounds_its_loss(tmp_path):
    # Finding 2: a payable k-step composition carries measured deltas, so it is not blocked and can be
    # the replay an explicit grounding points at.
    cid = measured_composition(tmp_path, victim=-5000)
    assert measured_loss({"kind": "composition", "payload": {
        "symbolic_concrete_exact": True, "pnl_measured_from_replay": True, "victim_net_delta": -5000}}) == 5000
    assert codes(tmp_path) == set()


def test_grounding_can_point_at_a_measured_composition(tmp_path):
    cid = measured_composition(tmp_path, victim=-28)
    ground(tmp_path, cid, finding_receipt_ids=[cid], claimed_loss=28, replay_receipt_id=cid, conservation_deficit=28)
    assert codes(tmp_path) == set()


def test_grounded_loss_below_reported_severity_is_flagged(tmp_path):
    # Finding 3: a loss grounded far below the severity it was reported at must be recalibrated.
    fid = payable(tmp_path, victim=-28)
    ground(tmp_path, fid, claimed_loss=28, conservation_deficit=28,
           reported_severity="high", severity_floor_units=5000)
    assert "V14_LOSS_BELOW_REPORTED_SEVERITY" in codes(tmp_path)


def test_source_must_be_known():
    with pytest.raises(ValueError):
        EconomicGrounding(finding_id="C3", finding_receipt_ids=["r"], claimed_loss=1, unit="MYT", source="VIBES")


def test_concrete_replay_must_name_a_replay():
    with pytest.raises(ValueError):
        EconomicGrounding(finding_id="C3", finding_receipt_ids=["r"], claimed_loss=1, unit="MYT", source="CONCRETE_REPLAY")


def test_session_ground_economics_seals_receipt(tmp_path):
    sess = NeuroSymbolicSession({}, manifold_dir=tmp_path, agent_id="cert", allow_empty_contracts=True)
    fid = payable(tmp_path, victim=-28)
    out = sess.ground_economics(
        finding_id="C3", finding_receipt_ids=[fid], claimed_loss=28, unit="MYT",
        source="CONCRETE_REPLAY", replay_receipt_id=fid, conservation_deficit=28,
    )
    assert out["schema"] == "algevm.economic_grounding.v1"
    valid, _ = load_and_verify_receipts(tmp_path)
    assert any(r["kind"] == "economic_grounding" for r in valid)
    assert check_run(valid) == []
