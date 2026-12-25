import pytest

from algevm.receipts import ReceiptLedger, verify_v9_receipt_gate
from algevm.socratic import ConservationSpec, SocraticDialecticLedger

ENGINE = [["Vault.deposit(uint256)"], ["Vault.redeem(uint256)", "Fee.settle()"]]
OWN = ["Vault.deposit(uint256)", "Vault.redeem(uint256)"]


def run(
    tmp_path, *, targets=OWN, prediction="SAT at supply=1", kill="UNSAT for all supply",
    engine_first=True, evidence_after=True, close=True, witness=None, rewrite=False,
):
    led = ReceiptLedger(tmp_path, role="seam_mathematician", agent_id="m1")
    disc = lambda: led.emit("engine_discovery", {"anomaly_function_sets": ENGINE}, role="stage0_compiler", agent_id="s0")
    if engine_first:
        disc()
    for fn in ("deposit(uint256)", "redeem(uint256)"):
        led.emit("lift", {"contract": "Vault", "signature": fn, "success_paths": 1})
    soc = SocraticDialecticLedger(led)
    soc.register_conservation_spec(ConservationSpec(
        spec_id="S", seam_id="x", contracts=["Vault"], backing_terms=["a"], liability_terms=["b"],
        conservation_equation="a>=b", coupled_slots=["0", "1"], value_objective="dV>0", open_stress_questions=["?"],
    ))
    ids = []
    if not evidence_after:
        ids.append(led.emit("cegar", {"status": "BYTECODE_FAITHFUL"})["receipt_id"])
    soc.propose_conjecture(conjecture_id="C", spec_id="S", statement="deposit then redeem gains", targets=targets, prediction=prediction, kill_condition=kill)
    if evidence_after:
        ids.append(led.emit("cegar", {"status": "BYTECODE_FAITHFUL"})["receipt_id"])
    if witness:
        w = led.emit("self_verify", {"status": "SELF_VERIFIED_PAYABLE", "payability_passed": True})["receipt_id"]
        if witness == "cited":
            ids.append(w)
    if rewrite:
        soc.conjectures["C"].prediction = "what we saw"
    if close:
        soc.record_conjecture_verdict("C", status="REFUTED_LATENT", algevm_receipt_ids=ids)
    if not engine_first:
        disc()
    rep = verify_v9_receipt_gate(tmp_path, require_v14_steering=True)
    return {v["code"] for v in rep.violations if v["code"].startswith("V14_")}


@pytest.mark.parametrize("kw", [{}, {"witness": "cited"}])
def test_steered_run_passes(tmp_path, kw):
    assert run(tmp_path, **kw) == set()


@pytest.mark.parametrize("kw,code", [
    ({"targets": ["Vault.deposit(uint256)"]}, "V14_NO_STEERING"),
    ({"targets": OWN + ["Vault.invented()"]}, "V14_NO_STEERING"),
    ({"targets": []}, "V14_NO_STEERING"),
    ({"prediction": " "}, "V14_NO_STEERING"),
    ({"kill": ""}, "V14_NO_STEERING"),
    ({"close": False}, "V14_NO_STEERING"),
    ({"evidence_after": False}, "V14_NO_STEERING"),
    ({"engine_first": False}, "V14_CONJECTURE_BEFORE_ENGINE"),
    ({"rewrite": True}, "V14_CONJECTURE_REWRITTEN"),
    ({"witness": "orphan"}, "V14_FINDING_WITHOUT_CONJECTURE"),
])
def test_unsteered_run_is_blocked(tmp_path, kw, code):
    assert code in run(tmp_path, **kw)


def test_dispatcher_with_no_conjecture_is_blocked(tmp_path):
    led = ReceiptLedger(tmp_path, agent_id="m1")
    led.emit("engine_discovery", {"anomaly_function_sets": ENGINE})
    led.emit("desync_chain", {"status": "CHAIN_SYNTHESIZED"})
    codes = {v["code"] for v in verify_v9_receipt_gate(tmp_path, require_v14_steering=True).violations}
    assert "V14_NO_STEERING" in codes


def test_real_discovery_and_session_share_one_function_namespace(tmp_path):
    """Discovery's anomaly names must match lifted names, or every conjecture would look like steering."""
    from algevm.cegar_reducer import NeuroSymbolicSession
    from algevm.compiler import compile_solidity
    from algevm.discovery_engine import EngineFirstDiscoveryPipeline
    from algevm.receipts import load_and_verify_receipts

    art = compile_solidity({"V.sol": """
    pragma solidity ^0.8.20;
    interface IFee { function settle() external; }
    contract Vault {
      IFee public fee; uint256 public total;
      function redeem() external { try fee.settle() {} catch {} total -= 1; }
      function deposit(uint256 a) external { total += a; }
    }"""})["Vault"]
    EngineFirstDiscoveryPipeline({0xBEEF: art}, protocol="t", manifold_dir=tmp_path).run(
        run_diff_calculus=False, run_compiled_detectors=False
    )
    sess = NeuroSymbolicSession({0xBEEF: art}, manifold_dir=tmp_path, role="seam_mathematician", agent_id="m1")
    for fn in ("redeem()", "deposit(uint256)"):
        sess.lift_function(0xBEEF, fn)
    valid, _ = load_and_verify_receipts(tmp_path)
    handed = {f for r in valid if r["kind"] == "engine_discovery" for s in r["payload"]["anomaly_function_sets"] for f in s}
    lifted = {f'{r["payload"]["contract"]}.{r["payload"]["signature"]}' for r in valid if r["kind"] == "lift"}
    assert "Vault.redeem()" in handed & lifted
    assert handed <= lifted, handed - lifted
