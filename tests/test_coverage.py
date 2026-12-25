"""An absence is only as wide as what was sampled, whatever axis was missed."""
import ast
from pathlib import Path

import pytest

from algevm import coverage as cov
from algevm.coverage import AXES, AxisCoverage, attach, coverage_violations, describe
from algevm.gates import PayabilityVerdict, evaluate_v14_grounded_payability
from algevm.receipts import ReceiptLedger, verify_v9_receipt_gate
from algevm.wall3_oracle import DeployedInstanceState, Wall3LiveReachabilityOracle as W3

FULL = [AxisCoverage(a, 1, 1, basis="fixture") for a in AXES]


def cold(instances=1, rows=(), **kw):
    return W3.evaluate_all_instances(
        "F", [DeployedInstanceState(f"i{i}", f"0x{i}", tvl_usd=1e6) for i in range(instances)],
        lambda st: False, coverage=rows, **kw)


@pytest.mark.parametrize("axis", list(AXES))
def test_missing_any_single_axis_downgrades_the_absence(axis):
    rep = cold(rows=[c for c in FULL if c.axis != axis])
    assert rep.verdict == "ARMING_UNDERSAMPLED"
    assert rep.coverage["unsampled_axes"] == [axis]


def test_reading_three_of_22_instances_is_not_an_absence():
    rows = [c for c in FULL if c.axis != "instance"]
    # Claiming 22 were read does not help: the oracle counts the ones it was given.
    rep = cold(3, rows + [AxisCoverage("instance", 22, 22, exhaustive=True, basis="claimed")])
    assert rep.verdict == "ARMING_UNDERSAMPLED"
    assert rep.coverage["unsampled_axes"] == ["instance"]


def test_declared_time_coverage_cannot_replace_history():
    rep = cold(rows=FULL, arming_is_time_dependent=True)
    assert rep.verdict == "ARMING_UNDERSAMPLED"
    assert "time" in rep.coverage["unsampled_axes"]


@pytest.mark.parametrize("row", [
    AxisCoverage("time", 5), AxisCoverage("time", 5, 5), AxisCoverage("time", 5, basis="no total"),
    AxisCoverage("time", 0, 0, basis="x"), AxisCoverage("time", 0, exhaustive=True, basis="x"),
])
def test_unfounded_rows_do_not_count(row):
    assert not row.covered


def test_new_axis_applies_to_every_later_absence(monkeypatch):
    monkeypatch.setattr(cov, "AXES", dict(AXES))
    cov.register_axis("oracle_round", "Was every oracle round tried?")
    assert describe(FULL)["unsampled_axes"] == ["oracle_round"]
    sealed = {"receipt_id": "r", "payload": attach({"status": "UNSAT_CERTIFIED"})}
    monkeypatch.setattr(cov, "AXES", dict(AXES))
    assert coverage_violations([sealed]) == []  # a gate that never registered it still accepts the row


def test_axis_registered_later_leaves_old_receipts_valid_but_open(monkeypatch):
    old = {"receipt_id": "old", "payload": attach({"status": "UNSAT_CERTIFIED", "coverage": [c.to_dict() for c in FULL]})}
    monkeypatch.setattr(cov, "AXES", dict(AXES))
    cov.register_axis("oracle_round", "Was every oracle round tried?")
    assert coverage_violations([old]) == []
    assert cov.undersampled_receipts([old]) == {"oracle_round": ["old"]}


def test_ledger_scopes_negatives_including_nested_and_leaves_positives_alone(tmp_path):
    led = ReceiptLedger(tmp_path)
    neg = led.emit("shock_probe", {"probes": [{"status": "NO_TRIGGER_IN_TESTED_SHOCK"}]})
    pos = led.emit("shock_probe", {"probes": [{"status": "ANOMALY_FOUND"}]})
    assert neg["payload"]["coverage"]["scope"] == "UNDERSAMPLED"
    assert "coverage" not in pos["payload"]
    rep = verify_v9_receipt_gate(tmp_path, require_v14_steering=True)
    assert "V14_UNSCOPED_ABSENCE" not in {v["code"] for v in rep.violations}
    assert rep.undersampled_absences["time"] == [neg["receipt_id"]]


@pytest.mark.parametrize("payload", [
    {"status": "KILLED_UNREACHABLE"}, {"status": "KILLED_DUST"}, {"passed": False, "classification": "KILLED_SELF_BURN"},
    {"classification": "HELD_WALL3_ARMING_UNDERSAMPLED"},
])
def test_rejected_findings_are_scoped(payload):
    assert attach(payload)["coverage"]["scope"] == "UNDERSAMPLED"


@pytest.mark.parametrize("coverage", [None, {}, {"scope": "ABSENT_IN_SAMPLED_SCOPE", "unsampled_axes": [], "axes": []}])
def test_gate_blocks_an_absence_that_hides_its_gaps(tmp_path, monkeypatch, coverage):
    monkeypatch.setattr("algevm.receipts.attach", lambda p: p)
    ReceiptLedger(tmp_path).emit("judo", {"status": "UNSAT_CERTIFIED", "coverage": coverage})
    rep = verify_v9_receipt_gate(tmp_path, require_v14_steering=True)
    assert "V14_UNSCOPED_ABSENCE" in {v["code"] for v in rep.violations}


def test_undersampled_finding_is_held_not_killed():
    base = PayabilityVerdict(passed=True, classification="PAYABLE", gates={}, attacker_net_delta=1, victim_net_delta=-1,
                             gas_used_total=1, symbolic_concrete_exact=True, details={}, kill_reason="")
    out = evaluate_v14_grounded_payability(base, wall3_report=cold())
    assert out.passed is False
    assert out.classification == "HELD_WALL3_ARMING_UNDERSAMPLED"


# Verdicts that report something found, unknown, or purely procedural.
NOT_ABSENCE = set("""ABORTED_PREFLIGHT_NO_GO ACTIVE ADDED AMPLIFIED_MATERIAL ANOMALY_FOUND ANOMALY_SYMBOLIC_ONLY
ANOMALY_VERIFIED ARMED_NATURAL_REACHABLE ARMED_NOW ARMED_NOW_LIVE BASE_CASE_VIOLATED_LIVE BITMASK_PAUSED
CEGAR_DRIFT_REJECTED CERTIFIED_CEGAR_AND_CONCRETE CERTIFIED_CONCRETE_BATTERY CHAIN_SYNTHESIZED
COMPOSITIONAL_LEAK_MAXIMIZED CONDITIONAL_GOVERNANCE_ARMING_MAP CONDITIONAL_GOVERNANCE_HYPOTHESIS
COUNTEREXAMPLE_ABSTRACT COUNTEREXAMPLE_VERIFIED CTI_FOUND DIVERGENCES_HARVESTED DIVERGENCE_FOUND DRIFT_CLOSING_IN
DRIVABLE_UNPRIVILEGED ESCALATED_PROFITABLE GO_HIGH_VALUE_LIVE HUNT_PRIORITY_1 HUNT_PRIORITY_2
IRREVERSIBLE_TRAP_PROVED LIVE_ARMED LIVE_ARMED_UNPRIVILEGED NOT_COMPILED NO_CODE OPEN PATCHED_NOT_UNSAT PAUSED
PERIODICALLY_ARMED_CADENCE POSITIVE_CYCLE_FOUND PROVEN_MINIMAL_CORE REACHABLE_EXPLOIT_CONFIRMED
REAL_ECONOMIC_BREACH REFUTED_COUNTEREXAMPLE RETARGET_CHAIN SAT_DIRECT SELF_PLAY_CONVERGED
SELF_PLAY_PATCH_BROKEN SELF_PLAY_UNRESOLVED SELF_VERIFIED_PAYABLE SUBSUMED_SKIPPED
SUPERSEDED_BY_PIVOT SUPERSEDED_NARROWER UNBOUNDED_LEAK_FOUND UNIVERSAL_DEADLOCK_CERTIFIED UNKNOWN UNPAUSED
VACUOUS_INIT VACUOUS_SPEC VACUOUS_UNSAT WAVE2_ESCALATED WITNESS_VERIFIED""".split())


def test_every_engine_verdict_is_classified():
    """A new verdict must be declared an absence or not, so it cannot skip coverage unnoticed."""
    found = set()
    for path in (Path(cov.__file__).parent).glob("*.py"):
        for node in ast.walk(ast.parse(path.read_text())):
            values = []
            if isinstance(node, ast.keyword) and node.arg in ("status", "verdict"):
                values = [node.value]
            elif isinstance(node, ast.Assign) and any(
                (getattr(t, "id", None) or getattr(t, "attr", None)) in ("status", "verdict") for t in node.targets):
                values = [node.value]
            elif isinstance(node, ast.Dict):
                values = [v for k, v in zip(node.keys, node.values)
                          if isinstance(k, ast.Constant) and k.value in ("status", "verdict")]
            found |= {c.value for v in values for c in ast.walk(v) if isinstance(c, ast.Constant)
                      and isinstance(c.value, str) and len(c.value) > 3 and c.value.replace("_", "").isalnum() and c.value.isupper()}
    assert found - cov.NEGATIVE_VERDICTS - NOT_ABSENCE == set()


@pytest.mark.parametrize("answers,expected", [
    (["unknown"] * 2 + ["sat"], "sat"), (["unsat"], "unsat"), (["unknown"] * 7, "unknown"),
])
def test_solver_timeout_is_retried_and_never_becomes_no_leak(monkeypatch, answers, expected):
    import z3
    from algevm import reducers
    left = iter(answers)
    real = z3.Solver.check
    def check(self):
        ans = getattr(z3, next(left))
        return real(self) if ans == z3.sat else ans
    monkeypatch.setattr(z3.Solver, "check", check)
    assert reducers._check_with_seeds([z3.Int("x") > 0], 100)[0] == getattr(z3, expected)


def test_undecided_roundtrip_is_counted(monkeypatch):
    from types import SimpleNamespace
    import z3
    from algevm import reducers
    monkeypatch.setattr(reducers, "_check_with_seeds", lambda conds, t: (z3.unknown, None))
    stitcher = SimpleNamespace(compose_sequence=lambda txs: [SimpleNamespace(all_guards=[])])
    out = reducers.RoundingAmplificationReducer.probe_roundtrip_leak(
        stitcher, entry_tx={}, exit_tx={}, net_gain_bv=lambda tr: (z3.BitVec("a", 256), z3.BitVec("b", 256)))
    assert out == {"sat": False, "traces_checked": 1, "undecided": 1}
