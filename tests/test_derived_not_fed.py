"""Adversarial tests: these FAIL if the L2/L6/Wall-3 layers regress to hand-fed inputs.

Every test here deliberately withholds the thing the old happy-path tests supplied by hand:
  - off-list getter names the pattern table never heard of,
  - findings with NO manually-passed structural_tags,
  - privilege derived from guard structure instead of a human label,
  - instance enumeration from logs, not a pre-hydrated snapshot.
If a detector silently falls back to name-matching or trusting the caller, these break.
"""
import json
import urllib.request
from unittest import mock

import pytest

from algevm.observables import AbiEntry, ObservableRegistry
from algevm.mdl_novelty import (
    MDLNoveltyGate,
    StructuralEvidence,
    StructuralTagDeriver,
    evaluate_finding_from_structure,
)
from algevm.wall3_oracle import (
    DeployedInstanceState,
    GuardEvidence,
    Wall3LiveReachabilityOracle,
    classify_caller_role_from_guards,
    enumerate_live_instances_via_logs,
)


# ---------------------------------------------------------------------------
# L2: observables must come from STRUCTURE, not the name table
# ---------------------------------------------------------------------------

def test_offlist_getter_is_still_discovered_as_scalar():
    """A protocol that names its GAV getter something the table never saw must NOT be invisible."""
    reg = ObservableRegistry()
    abis = {
        "WeirdVault": [
            AbiEntry("grossAssetValue", (), ("uint256",), "view", ("0x05",)),  # off-list
            AbiEntry("totalSupply", (), ("uint256",), "view", ("0x02",)),      # on-list
            AbiEntry("owner", (), ("address",), "view"),                        # non-numeric -> excluded
            AbiEntry("poke", (), ("uint256",), "nonpayable"),                   # mutating -> excluded
            AbiEntry("balanceOf", ("address",), ("uint256",), "view"),          # has input -> excluded
        ],
    }
    found = reg.discover_from_abi(abis)
    names = {o.name for o in found}
    # off-list getter survives as an unclassified scalar
    assert any(n.startswith("scalar::WeirdVault.grossAssetValue") for n in names)
    # on-list getter is still labeled canonically
    assert "total_supply" in names
    # the non-numeric / mutating / parameterized functions are NOT observables
    assert not any("owner" in n for n in names)
    assert not any("poke" in n for n in names)
    assert not any("balanceOf" in n for n in names)


def test_redundant_pairs_are_mined_from_values_not_names():
    """Two differently-named getters that agree on every varying probe are flagged equivalent;
    two that diverge on one state produce a DIVERGES witness. Name buckets never see this."""
    reg = ObservableRegistry()
    probes = [{"x": 10}, {"x": 20}, {"x": 30}]

    def ev(sel, st):
        if sel == "gavA":
            return st["x"] * 2
        if sel == "gavB":
            return st["x"] + st["x"]        # same quantity, different code path
        if sel == "gavC":
            return st["x"] * 2 if st["x"] != 20 else st["x"] * 2 + 1  # diverges at x=20
        return 0

    pairs = reg.mine_redundant_pairs_by_value(["gavA", "gavB", "gavC"], probes, ev)
    tags = {p[0].split("::")[0] for p in pairs}
    joined = " ".join(p[0] for p in pairs)
    assert "value_equiv" in tags           # gavA ~ gavB
    assert "gavA~gavB" in joined
    assert "DIVERGES@states[1]" in joined   # gavC breaks at index 1 (x=20)


def test_constant_getters_are_not_spuriously_equivalent():
    reg = ObservableRegistry()
    probes = [{"x": 1}, {"x": 2}]
    pairs = reg.mine_redundant_pairs_by_value(
        ["k1", "k2"], probes, lambda sel, st: 7, min_distinct_values=2
    )
    assert pairs == []  # both constant -> not reported


# ---------------------------------------------------------------------------
# L6/MDL: structural tags must be DERIVED from bytecode/trace evidence
# ---------------------------------------------------------------------------

def test_enz_tags_derived_from_structure_not_handed():
    """Feed ONLY opcode/trace evidence (no structural_tags). The deriver must reconstruct the
    gas-grief + hook-skip signature so the gate still demotes ENZ-SEAM1 to crowd-compressible."""
    ev = StructuralEvidence(
        has_caught_call=True,
        swallows_empty_revert=True,
        oog_in_subcall=True,
        checks_gasleft_guard=False,
        fee_or_settlement_rolled_back=True,
        min_guard_insertions=0,  # let the deriver infer the single gasleft guard
    )
    tags = StructuralTagDeriver.derive(ev)
    assert "eip150_63_64" in tags
    assert "unguarded_try_catch" in tags
    assert "fee_skip" in tags

    guards, collateral = StructuralTagDeriver.derive_patch_locality(ev)
    assert guards == 1 and collateral is False

    gate = MDLNoveltyGate()
    verdict = evaluate_finding_from_structure(
        gate,
        finding_id="ENZ-SEAM1-H1",
        description="caught call OOGs and fee settlement rolls back",
        evidence=ev,
        irreducible_math_proofs=[],   # NO post-hoc math certificate supplied
        k_irred=3,
        live_armed_instances=10,
        setup_unprivileged=True,
    )
    assert verdict.is_moat_unique is False


def test_prose_math_cannot_rescue_a_structurally_shallow_finding():
    """Dressing a one-guard try/catch finding in 'holonomy' prose must not earn MOAT_UNIQUE
    when the structural evidence shows a single-guard local patch closes it."""
    ev = StructuralEvidence(
        has_caught_call=True, swallows_empty_revert=True, oog_in_subcall=True,
        fee_or_settlement_rolled_back=True, min_guard_insertions=1,
    )
    gate = MDLNoveltyGate()
    verdict = evaluate_finding_from_structure(
        gate,
        finding_id="FAKE-DEEP",
        description="nonzero holonomy curvature over the fee manifold (prose only)",
        evidence=ev,
        irreducible_math_proofs=[],
        k_irred=5,
        live_armed_instances=5,
        setup_unprivileged=True,
    )
    assert verdict.is_moat_unique is False


# ---------------------------------------------------------------------------
# Wall-3: privilege derived from guards, instances enumerated from logs
# ---------------------------------------------------------------------------

def test_counterparty_guard_blocks_autonomous_drift_classification():
    """ARB-01 regression: require(msg.sender == borrower) is a COUNTERPARTY gate, not drift."""
    step = classify_caller_role_from_guards(GuardEvidence(
        function_sig="borrow(uint256)", contract="ArbitraryLoan",
        has_sender_eq_counterparty_require=True,
    ))
    assert step.caller_role == "COUNTERPARTY"
    assert step.is_autonomous_drift is False
    assert step.is_unprivileged_or_autonomous is False


def test_pure_timestamp_accrual_is_autonomous():
    step = classify_caller_role_from_guards(GuardEvidence(
        function_sig="accrueInterest()", contract="Pool",
        only_block_timestamp_or_number_drift=True,
    ))
    assert step.caller_role == "UNPRIVILEGED_EOA"
    assert step.is_autonomous_drift is True


def test_enumerate_instances_from_logs_reads_all_deployments():
    """Enumeration must surface EVERY deployment from the factory logs, not one snapshot."""
    fake_logs = {
        "jsonrpc": "2.0", "id": 1,
        "result": [
            {"topics": ["0xdeploytopic", "0x" + "11" * 32], "data": "0x"},
            {"topics": ["0xdeploytopic", "0x" + "22" * 32], "data": "0x"},
            {"topics": ["0xdeploytopic", "0x" + "11" * 32], "data": "0x"},  # dup -> collapsed
        ],
    }

    class FakeResp:
        def __init__(self, payload):
            self._p = payload
        def read(self):
            return json.dumps(self._p).encode()
        def __enter__(self):
            return self
        def __exit__(self, *a):
            return False

    def hydrate(addr):
        return {"addr": addr, "tvl": 5000.0}

    with mock.patch.object(urllib.request, "urlopen", return_value=FakeResp(fake_logs)):
        insts = enumerate_live_instances_via_logs(
            "http://rpc.invalid", "0xFactory", "0xdeploytopic",
            hydrate_state=hydrate, tvl_from_state=lambda s: s["tvl"], protocol="arb",
        )
    addrs = {i.address for i in insts}
    assert len(insts) == 2            # dup collapsed
    assert "0x" + "11" * 20 in addrs
    assert all(i.tvl_usd == 5000.0 for i in insts)


def test_wall3_rejects_privileged_setup_accepts_unprivileged():
    """End-to-end: enumerate -> derive privilege from guards -> Wall-3 verdict.

    The ARB-01 shape: NO instance is currently armed, so reaching the bug requires the
    setup path. When that path is owner/counterparty-gated the finding must not be
    payable-eligible; when it is autonomous drift it must be.
    """
    unarmed = [
        DeployedInstanceState(instance_id="i0", address="0xa", protocol="p",
                              tvl_usd=10000.0, state={"armed": False}),
        DeployedInstanceState(instance_id="i1", address="0xb", protocol="p",
                              tvl_usd=20000.0, state={"armed": False}),
    ]
    is_armed = lambda s: bool(s.get("armed"))
    drivable = lambda s: True  # the state CAN be driven to armed, the question is by whom

    priv_step = classify_caller_role_from_guards(GuardEvidence(
        function_sig="borrow(uint256)", has_sender_eq_counterparty_require=True))
    rep_priv = Wall3LiveReachabilityOracle.evaluate_all_instances(
        "ARB-01", unarmed, is_armed_fn=is_armed,
        setup_steps=[priv_step], can_drive_unprivileged_fn=drivable,
    )
    assert rep_priv.currently_armed_instances == 0
    assert rep_priv.payable_live_eligible is False
    assert any("borrow" in b for b in rep_priv.privileged_setup_blockers)

    open_step = classify_caller_role_from_guards(GuardEvidence(
        function_sig="accrue()", only_block_timestamp_or_number_drift=True))
    rep_open = Wall3LiveReachabilityOracle.evaluate_all_instances(
        "LIVE-01", unarmed, is_armed_fn=is_armed,
        setup_steps=[open_step], can_drive_unprivileged_fn=drivable,
    )
    assert rep_open.unprivileged_drivable_instances == 2
    assert rep_open.payable_live_eligible is True


def test_wall3_zero_live_armed_with_no_drive_path_is_latent():
    """A finding with no armed instance and no unprivileged drive path is LATENT, not payable."""
    unarmed = [DeployedInstanceState(instance_id="i0", address="0xa", protocol="p",
                                     tvl_usd=10000.0, state={"armed": False})]
    rep = Wall3LiveReachabilityOracle.evaluate_all_instances(
        "LATENT-01", unarmed, is_armed_fn=lambda s: bool(s.get("armed")),
        can_drive_unprivileged_fn=lambda s: False,
    )
    assert rep.payable_live_eligible is False


# ---------------------------------------------------------------------------
# Regression: review findings on discover_from_abi / solvency synthesis
# ---------------------------------------------------------------------------

def test_array_and_tuple_getters_are_not_scalar_observables():
    reg = ObservableRegistry()
    abis = {
        "V": [
            AbiEntry("getReserves", (), ("uint112", "uint112", "uint32"), "view"),  # tuple -> excluded
            AbiEntry("balances", (), ("uint256[]",), "view"),                         # array -> excluded
            AbiEntry("priceAndSource", (), ("uint256", "address"), "view"),           # int+addr -> excluded
            AbiEntry("grossAssetValue", (), ("uint256",), "view", ("0x05",)),         # scalar -> kept
        ],
    }
    found = reg.discover_from_abi(abis)
    names = {o.name for o in found}
    assert any("grossAssetValue" in n for n in names)
    assert not any("getReserves" in n for n in names)
    assert not any("balances" in n for n in names)
    assert not any("priceAndSource" in n for n in names)


def test_solvency_prefers_debt_even_when_discovered_after_supply():
    """A debt getter found in a later discovery pass must not be shadowed by a stale
    supply-based solvency closure."""
    reg = ObservableRegistry()
    reg.discover_from_abi({"V": [
        AbiEntry("totalAssets", (), ("uint256",), "view"),
        AbiEntry("totalSupply", (), ("uint256",), "view"),
    ]})
    # later pass adds the debt getter
    reg.discover_from_abi({"Debt": [AbiEntry("totalBorrows", (), ("uint256",), "view")]})
    solv = reg._obs["protocol_solvency"]
    # state carrying debt -> solvency uses debt, not supply
    assert solv.evaluate({"total_assets": 100, "total_debt": 40, "total_supply": 999}) == 60
    # state without debt -> falls back to supply
    assert solv.evaluate({"total_assets": 100, "total_supply": 30}) == 70


def test_composite_solvency_does_not_fake_debt_supply_equivalence():
    """protocol_solvency pulls selectors from both debt and supply, but those are distinct
    quantities and must NOT be reported as a redundant-computation pair."""
    reg = ObservableRegistry()
    reg.discover_from_abi({"V": [
        AbiEntry("totalAssets", (), ("uint256",), "view"),
        AbiEntry("totalSupply", (), ("uint256",), "view"),
        AbiEntry("totalBorrows", (), ("uint256",), "view"),
    ]})
    assert reg._obs["protocol_solvency"].is_composite is True
    pairs = reg.find_redundant_observable_pairs()
    joined = " ".join(f"{a}|{b}|{c}" for a, b, c in pairs)
    # no pair should claim the debt getter and the supply getter are the same quantity
    assert "totalBorrows" not in joined or "totalSupply" not in joined
    assert all("protocol_solvency" != name for name, _, _ in pairs)


# ---------------------------------------------------------------------------
# Bytecode-grounded: compile real Solidity and derive EVERYTHING from bytecode.
# These fail if the extractors regress to needing hand-built AbiEntry/evidence.
# ---------------------------------------------------------------------------
import pytest as _pytest

try:
    from algevm.compiler import compile_solidity, selector_of
    _HAVE_SOLC = compile_solidity is not None
except Exception:
    _HAVE_SOLC = False

_needs_solc = _pytest.mark.skipif(not _HAVE_SOLC, reason="no solc/solar compiler available")

_ENZ_SRC = """
pragma solidity ^0.8.20;
interface IFee { function settle() external; }
contract Vault {
  address public owner; address public borrower;
  uint256 public totalAssets; uint256 public totalSupply; IFee public feeManager;
  function redeemSharesInKind() external { try feeManager.settle() {} catch {} totalSupply -= 1; }
  function redeemBubbling() external { feeManager.settle(); totalSupply -= 1; }
  function grossAssetValue() external view returns (uint256){ return totalAssets; }
  function ownerSet(uint256 a) external { require(msg.sender==owner); totalAssets=a; }
  function borrow(uint256 a) external { require(msg.sender==borrower); totalAssets+=a; }
  function accrue() external { totalAssets = block.timestamp; }
}
"""


@_needs_solc
def test_lifter_structural_evidence_distinguishes_caught_from_bubbling():
    """Compile real Solidity, lift it, and derive the structural shape with NO hand-set flags.

    The caught-vs-bubbling distinction is the ENZ-SEAM1 core, and it must be a semantic test
    (a succeeded path satisfiable with the sub-call's ok_sym false), not an opcode pattern,
    so it holds whichever compiler produced the bytecode.
    """
    from algevm.stitcher import MultiContractStitcher
    from algevm.bytecode_structure import derive_structural_evidence_from_summary
    from algevm.mdl_novelty import StructuralTagDeriver, MDLNoveltyGate, evaluate_finding_from_structure

    art = compile_solidity({"V.sol": _ENZ_SRC})["Vault"]
    addr = 0xBEEF
    sr = MultiContractStitcher({addr: art}).build_coupling_report(skip_abi_views=True)
    by_sig = {fs.signature: (k, fs) for k, fs in sr.functions.items()}

    k_c, fs_caught = by_sig["redeemSharesInKind()"]
    ev_caught = derive_structural_evidence_from_summary(
        fs_caught, caller_class=sr.caller_classes.get(k_c, "")
    )
    assert ev_caught.has_caught_call is True
    assert ev_caught.fee_or_settlement_rolled_back is True

    k_b, fs_bubble = by_sig["redeemBubbling()"]
    ev_bubble = derive_structural_evidence_from_summary(
        fs_bubble, caller_class=sr.caller_classes.get(k_b, "")
    )
    assert ev_bubble.has_caught_call is False, "a bubbling call must not be reported as caught"

    tags = StructuralTagDeriver.derive(ev_caught)
    assert {"fee_skip", "hook_bypass"} <= set(tags)

    verdict = evaluate_finding_from_structure(
        MDLNoveltyGate(), finding_id="ENZ-LIFT", description="caught fee hook, derived from lifter",
        evidence=ev_caught, k_irred=3, live_armed_instances=10, setup_unprivileged=True,
    )
    assert verdict.is_moat_unique is False


@_needs_solc
def test_caller_class_drives_wall3_privilege_without_hand_labels():
    from algevm.stitcher import MultiContractStitcher
    from algevm.bytecode_structure import derive_guard_evidence_from_caller_class
    from algevm.wall3_oracle import classify_caller_role_from_guards

    art = compile_solidity({"V.sol": _ENZ_SRC})["Vault"]
    addr = 0xBEEF
    sr = MultiContractStitcher({addr: art}).build_coupling_report(skip_abi_views=True)

    roles = {}
    for k, fs in sr.functions.items():
        g = derive_guard_evidence_from_caller_class(
            fs.signature, sr.caller_classes.get(k, ""), contract=fs.contract
        )
        roles[fs.signature] = classify_caller_role_from_guards(g)

    # a sender-gated setter must NOT be classified as unprivileged/autonomous
    assert roles["ownerSet(uint256)"].is_unprivileged_or_autonomous is False
    assert roles["borrow(uint256)"].is_unprivileged_or_autonomous is False
    # an open entrypoint must be
    assert roles["accrue()"].caller_role == "UNPRIVILEGED_EOA"


@_needs_solc
def test_observables_derived_from_real_artifact_abi():
    from algevm.observables import ObservableRegistry, abi_entries_from_artifact
    art = compile_solidity({"V.sol": _ENZ_SRC})["Vault"]
    found = ObservableRegistry().discover_from_artifacts({"Vault": art})
    names = {o.name for o in found}
    assert "total_assets" in names and "total_supply" in names
    assert any("grossAssetValue" in n for n in names)   # off-list getter survives

    # reads_slots is only populated from a VERIFIED read-set, never a name match
    plain = {e.name: e for e in abi_entries_from_artifact(art)}
    assert all(e.reads_slots == () for e in plain.values())
    vrs = {"totalAssets()": [2]}
    with_reads = {e.name: e for e in abi_entries_from_artifact(art, verified_read_slots=vrs)}
    assert with_reads["totalAssets"].reads_slots == ("0x2",)


@_needs_solc
def test_discovery_pipeline_emits_bytecode_structural_anomaly_and_observables():
    from algevm.discovery_engine import EngineFirstDiscoveryPipeline
    art = compile_solidity({"V.sol": _ENZ_SRC})["Vault"]
    art.address = 0x1234
    rep = EngineFirstDiscoveryPipeline({0x1234: art}, protocol="t").run(
        run_diff_calculus=False, run_compiled_detectors=False
    )
    struct = [a for a in rep.anomalies if a.kind == "STRUCTURAL_CAUGHT_CALL"]
    assert any("redeemSharesInKind" in (a.functions[0] if a.functions else "") for a in struct), \
        f"expected a lifter-derived caught-call anomaly, got {[(a.kind, a.functions) for a in rep.anomalies]}"
    obs_names = {o["name"] for o in rep.economic_observables}
    assert "total_assets" in obs_names


@_needs_solc
def test_custom_getter_sharing_a_field_name_is_not_credited_with_reading_it():
    """Without a verified read-set, a name match alone must NOT attribute any slot."""
    from algevm.observables import abi_entries_from_artifact
    src = """
    pragma solidity ^0.8.20;
    contract Base { uint256 private hidden; uint256 public shown; }
    contract Child is Base {
        uint256 public other;
        function hidden() external view returns (uint256) { return other; }
    }
    """
    art = compile_solidity({"C.sol": src})["Child"]
    entries = {e.name: e for e in abi_entries_from_artifact(art)}
    # name match alone attributes nothing (sound-by-default)
    assert entries["hidden"].reads_slots == ()
    assert entries["shown"].reads_slots == ()
    # only an explicit verified read-set attributes a slot, and only for the selector that reads it
    vrs = {"hidden()": [2]}  # the custom getter actually reads `other` at slot 2
    with_reads = {e.name: e for e in abi_entries_from_artifact(art, verified_read_slots=vrs)}
    assert with_reads["hidden"].reads_slots == ("0x2",)
    assert "0x0" not in with_reads["hidden"].reads_slots  # never the inherited `hidden` slot


@_needs_solc
def test_same_named_deployments_do_not_drop_observables():
    """Two deployments of the same contract must not collide into one observable set."""
    from algevm.observables import ObservableRegistry
    art = compile_solidity({"V.sol": _ENZ_SRC})["Vault"]
    found = ObservableRegistry().discover_from_artifacts(
        {"Vault@0x1": art, "Vault@0x2": art}
    )
    sels = {s for o in found for s in o.source_selectors}
    assert any(s.startswith("Vault@0x1.") for s in sels)
    assert any(s.startswith("Vault@0x2.") for s in sels)
