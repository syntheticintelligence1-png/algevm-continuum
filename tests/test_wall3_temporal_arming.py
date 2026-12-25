"""Wall-3 temporal arming blindspot: a single-block read cannot decide a time-windowed /
keeper-cadence arming (the Yearn auction miss). These tests pin the fix."""
import pytest

from algevm.coverage import AXES, AxisCoverage
from algevm.wall3_oracle import (
    ArmingCadenceReport,
    DeployedInstanceState,
    SetupStep,
    Wall3LiveReachabilityOracle as W3,
    reconstruct_arming_cadence,
    TEMPORAL_ARMED_NOW,
    TEMPORAL_PERIODIC,
    TEMPORAL_INTERMITTENT,
    TEMPORAL_ONE_SHOT,
    TEMPORAL_NEVER_OBSERVED,
    TEMPORAL_UNDERSAMPLED,
)

AUCTION_LENGTH = 86_400  # 24h
COOLDOWN = 72_000        # 20h keeper cadence (< AUCTION_LENGTH => overlap window)
UNPRIV = SetupStep("take(address,uint256,address,bytes)", "UNPRIVILEGED_EOA")


def _inst(tvl=100_000.0):
    return DeployedInstanceState(instance_id="0xclone", address="0xclone", tvl_usd=tvl, state={})


# ---------- cadence reconstruction ----------

def test_regular_keeper_cadence_is_periodic_even_when_snapshot_is_cold():
    # 10 kicks ~21h apart; "now" is 23h after the last kick => snapshot NOT armed (24h elapsed window
    # not yet closed, but we place now just past so armed_now False to prove periodic still fires).
    base = 1_000_000
    onsets = [base + i * 75_600 for i in range(10)]  # 21h spacing
    now = onsets[-1] + AUCTION_LENGTH + 10  # just past the armed window -> cold snapshot
    cad = reconstruct_arming_cadence("c", onsets, armed_window_s=AUCTION_LENGTH, now_ts=now)
    assert cad.temporal_class == TEMPORAL_PERIODIC
    assert cad.recurring is True
    assert cad.onset_count == 10
    assert 75_000 < cad.period_s < 76_000
    assert 0.0 < cad.duty_cycle <= 1.0


def test_within_window_is_armed_now():
    base = 1_000_000
    onsets = [base + i * 75_600 for i in range(5)]
    now = onsets[-1] + 1000  # inside the 24h window
    cad = reconstruct_arming_cadence("c", onsets, armed_window_s=AUCTION_LENGTH, now_ts=now)
    assert cad.armed_now is True
    assert cad.temporal_class == TEMPORAL_ARMED_NOW


def test_single_onset_is_one_shot_not_periodic():
    cad = reconstruct_arming_cadence("c", [1_000_000], armed_window_s=AUCTION_LENGTH,
                                     now_ts=1_000_000 + AUCTION_LENGTH + 5)
    assert cad.temporal_class == TEMPORAL_ONE_SHOT
    assert cad.recurring is False


def test_no_history_is_never_observed():
    cad = reconstruct_arming_cadence("c", [], armed_window_s=AUCTION_LENGTH, now_ts=2_000_000)
    assert cad.temporal_class == TEMPORAL_NEVER_OBSERVED


def test_irregular_spacing_is_intermittent_not_periodic():
    onsets = [0, 10_000, 500_000, 510_000]  # wildly irregular
    cad = reconstruct_arming_cadence("c", onsets, armed_window_s=AUCTION_LENGTH,
                                     now_ts=510_000 + AUCTION_LENGTH + 1)
    assert cad.temporal_class == TEMPORAL_INTERMITTENT
    assert cad.recurring is False


# ---------- the blindspot: single-block read must NOT claim latent/clean ----------

def test_cold_snapshot_without_history_is_undersampled_not_latent():
    rep = W3.evaluate_all_instances(
        finding_id="F-01",
        instances=[_inst()],
        is_armed_fn=lambda st: False,          # cold at this block
        setup_steps=[UNPRIV],
        arming_is_time_dependent=True,          # arming depends on time -> one block can't decide
    )
    assert rep.verdict == "ARMING_UNDERSAMPLED"
    assert rep.payable_live_eligible is False
    assert rep.undersampled_instances == 1
    # must not masquerade as a clean/latent verdict
    assert rep.verdict != "ZERO_LIVE_ARMED_LATENT"


def test_cold_snapshot_is_latent_only_when_every_axis_was_covered():
    rep = W3.evaluate_all_instances(
        finding_id="F",
        instances=[_inst()],
        is_armed_fn=lambda st: False,
        setup_steps=[UNPRIV],
        coverage=[AxisCoverage(a, 1, 1, basis="fixture") for a in AXES],
    )
    assert rep.verdict == "ZERO_LIVE_ARMED_LATENT"
    assert rep.coverage["scope"] == "ABSENT_IN_SAMPLED_SCOPE"


def test_periodic_cadence_history_makes_cold_snapshot_payable():
    base = 1_000_000
    onsets = [base + i * 75_600 for i in range(12)]
    now = onsets[-1] + AUCTION_LENGTH + 100  # cold right now
    cad = reconstruct_arming_cadence("0xclone", onsets, armed_window_s=AUCTION_LENGTH, now_ts=now)
    assert cad.temporal_class == TEMPORAL_PERIODIC
    rep = W3.evaluate_all_instances(
        finding_id="F-01",
        instances=[_inst()],
        is_armed_fn=lambda st: False,          # cold snapshot
        setup_steps=[UNPRIV],
        arming_history={"0xclone": cad},
        arming_is_time_dependent=True,
    )
    assert rep.verdict == "PERIODICALLY_ARMED_CADENCE"
    assert rep.cadence_armed_instances == 1
    assert rep.payable_live_eligible is True
    b = rep.instance_breakdown[0]
    assert b.temporal_class == TEMPORAL_PERIODIC
    assert b.arming_period_s > 0 and b.arming_window_s == AUCTION_LENGTH


def test_periodic_cadence_but_privileged_setup_is_not_payable():
    base = 1_000_000
    onsets = [base + i * 75_600 for i in range(12)]
    cad = reconstruct_arming_cadence("0xclone", onsets, armed_window_s=AUCTION_LENGTH,
                                     now_ts=onsets[-1] + AUCTION_LENGTH + 100)
    gov = SetupStep("enable(address)", "GOVERNANCE")
    rep = W3.evaluate_all_instances(
        finding_id="F-01",
        instances=[_inst()],
        is_armed_fn=lambda st: False,
        setup_steps=[gov],
        arming_history={"0xclone": cad},
        arming_is_time_dependent=True,
    )
    assert rep.verdict == "PRIVILEGED_SETUP_ONLY"
    assert rep.payable_live_eligible is False


def test_armed_now_history_counts_as_live_armed():
    base = 1_000_000
    onsets = [base + i * 75_600 for i in range(12)]
    now = onsets[-1] + 500  # inside window
    cad = reconstruct_arming_cadence("0xclone", onsets, armed_window_s=AUCTION_LENGTH, now_ts=now)
    assert cad.armed_now is True
    rep = W3.evaluate_all_instances(
        finding_id="F-01",
        instances=[_inst()],
        is_armed_fn=lambda st: False,  # snapshot missed it, history says armed now
        setup_steps=[UNPRIV],
        arming_history={"0xclone": cad},
        arming_is_time_dependent=True,
    )
    assert rep.verdict == "LIVE_ARMED_UNPRIVILEGED"
    assert rep.currently_armed_instances == 1


def test_low_tvl_periodic_is_not_eligible():
    base = 1_000_000
    onsets = [base + i * 75_600 for i in range(12)]
    cad = reconstruct_arming_cadence("0xclone", onsets, armed_window_s=AUCTION_LENGTH,
                                     now_ts=onsets[-1] + AUCTION_LENGTH + 100)
    rep = W3.evaluate_all_instances(
        finding_id="F-01",
        instances=[_inst(tvl=10.0)],  # below min_armed_tvl_usd
        is_armed_fn=lambda st: False,
        setup_steps=[UNPRIV],
        arming_history={"0xclone": cad},
        arming_is_time_dependent=True,
    )
    assert rep.payable_live_eligible is False


def test_backward_compatible_snapshot_armed_path_unchanged():
    rep = W3.evaluate_all_instances(
        finding_id="F",
        instances=[_inst()],
        is_armed_fn=lambda st: True,
        setup_steps=[UNPRIV],
    )
    assert rep.verdict == "LIVE_ARMED_UNPRIVILEGED"
    assert rep.payable_live_eligible is True
    assert rep.cadence_armed_instances == 0
    assert rep.undersampled_instances == 0


def test_cadence_from_logs_mines_onsets_and_classifies(monkeypatch):
    import algevm.wall3_oracle as w3
    base = 1_000_000
    # 6 kicks ~21h apart, each at its own block
    kicks = [(5000 + i * 100, base + i * 75_600) for i in range(6)]
    logs = [{"blockNumber": hex(bn), "topics": ["0xKICK"]} for bn, _ in kicks]
    ts_map = {bn: ts for bn, ts in kicks}

    calls = {"getLogs": 0, "blocks": 0}

    def fake_rpc(url, method, params, timeout_s):
        if method == "eth_getLogs":
            calls["getLogs"] += 1
            return logs
        if method == "eth_blockNumber":
            return hex(kicks[-1][0] + 50)
        if method == "eth_getBlockByNumber":
            calls["blocks"] += 1
            if params[0] == "latest":
                return {"number": hex(kicks[-1][0] + 50), "timestamp": hex(kicks[-1][1] + AUCTION_LENGTH + 10)}
            bn = int(params[0], 16)
            ts = {0: base - 10_000, kicks[-1][0] + 50: kicks[-1][1] + 50}.get(bn) or ts_map[bn]
            return {"number": params[0], "timestamp": hex(ts)}
        raise AssertionError(method)

    monkeypatch.setattr(w3, "_rpc", fake_rpc)
    cad = w3.cadence_from_logs(
        "rpc://x", "0xclone", "0xclone", "0xKICK",
        armed_window_s=AUCTION_LENGTH,
    )
    assert cad.onset_count == 6
    assert cad.temporal_class in (TEMPORAL_PERIODIC, TEMPORAL_INTERMITTENT)
    assert cad.period_s > 0
    assert cad.history_span_s == 5 * 75_600 + 50 + 10_000  # start to `to_block`, not to now
    # one block-header read per distinct kick block (+3 for now, start and end)
    assert calls["blocks"] == 9


def test_stopped_schedule_is_not_payable():
    onsets = [1_000_000 + i * 75_600 for i in range(12)]
    cad = reconstruct_arming_cadence("0xclone", onsets, armed_window_s=AUCTION_LENGTH,
                                     now_ts=onsets[-1] + 13 * 86_400)
    assert cad.recurring is False
    assert cad.temporal_class == TEMPORAL_INTERMITTENT
    rep = W3.evaluate_all_instances(
        finding_id="F-01", instances=[_inst()], is_armed_fn=lambda st: False,
        setup_steps=[UNPRIV], arming_history={"0xclone": cad}, arming_is_time_dependent=True,
    )
    assert rep.cadence_armed_instances == 0
    assert rep.payable_live_eligible is False


def test_log_inferred_window_with_privileged_setup_is_not_payable():
    onsets = [1_000_000 + i * 75_600 for i in range(12)]
    cad = reconstruct_arming_cadence("0xclone", onsets, armed_window_s=AUCTION_LENGTH, now_ts=onsets[-1] + 500)
    assert cad.armed_now is True
    rep = W3.evaluate_all_instances(
        finding_id="F-01", instances=[_inst()], is_armed_fn=lambda st: False,
        setup_steps=[SetupStep("enable(address)", "GOVERNANCE")],
        arming_history={"0xclone": cad}, arming_is_time_dependent=True,
    )
    assert rep.verdict == "PRIVILEGED_SETUP_ONLY"
    assert rep.payable_live_eligible is False
