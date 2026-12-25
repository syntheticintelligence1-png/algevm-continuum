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
            {"topics": ["0xdeploytopic", "0x" + "00" * 12 + "11" * 20], "data": "0x"},
            {"topics": ["0xdeploytopic", "0x" + "00" * 12 + "22" * 20], "data": "0x"},
            {"topics": ["0xdeploytopic", "0x" + "00" * 12 + "11" * 20], "data": "0x"},  # dup -> collapsed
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

    # `settle()` mutates the external fee manager's state, so swallowing its revert rolls the
    # fee settlement back. That callee-mutation fact is exactly what separates a fee skip from
    # a swallowed notification; the pipeline resolves it from the protocol's own summaries, so
    # here we supply the same signal rather than presuming every caught call settles.
    _settle_sel = "0x" + __import__("algevm.compiler", fromlist=["keccak256"]).keccak256(b"settle()")[:4].hex()

    def _settle_mutates(_tgt, sel_hex):
        return ("0x" + sel_hex.lower().removeprefix("0x")) == _settle_sel

    k_c, fs_caught = by_sig["redeemSharesInKind()"]
    ev_caught = derive_structural_evidence_from_summary(
        fs_caught,
        caller_class=sr.caller_classes.get(k_c, ""),
        callee_mutates_state=_settle_mutates,
    )
    assert ev_caught.has_caught_call is True
    assert ev_caught.fee_or_settlement_rolled_back is True

    # The SAME caught call, with a callee that mutates nothing (a pure notification), must NOT
    # be tagged as a fee skip -- that was the over-tagging the engine used to do.
    ev_notify = derive_structural_evidence_from_summary(
        fs_caught, caller_class=sr.caller_classes.get(k_c, ""),
        callee_mutates_state=lambda _t, _s: False,
    )
    assert ev_notify.has_caught_call is True
    assert ev_notify.fee_or_settlement_rolled_back is False
    assert "fee_skip" not in StructuralTagDeriver.derive(ev_notify)
    assert "swallowed_external_call" in StructuralTagDeriver.derive(ev_notify)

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


_GATES_SRC = """
pragma solidity ^0.8.20;
interface IFee { function settle() external; function ping() external; }
contract Fee { uint256 public paid; function settle() external { paid += 1; } function ping() external {} }
contract Vault {
  address public owner; address public manager; address public borrower;
  uint256 public ts; IFee public fee; mapping(address=>uint256) public bal;
  function settleCaught() external { try fee.settle() {} catch {} ts -= 1; }
  function notifyCaught() external { try fee.ping() {} catch {} ts -= 1; }
  function guardedCaught() external { require(gasleft() > 500000); try fee.settle() {} catch {} ts -= 1; }
  function ownerOnly(uint256 a) external { require(msg.sender==owner); ts=a; }
  function managerOnly(uint256 a) external { require(msg.sender==manager); ts=a; }
  function borrowerOnly(uint256 a) external { require(msg.sender==borrower); ts=a; }
  function notOwner(uint256 a) external { require(msg.sender!=owner); ts=a; }
  function withdraw(uint256 a) external { require(bal[msg.sender]>=a); bal[msg.sender]-=a; }
}
"""


def _lift_gates():
    from algevm.stitcher import MultiContractStitcher
    arts = compile_solidity({"V.sol": _GATES_SRC})
    v, f = arts["Vault"], arts["Fee"]
    sr = MultiContractStitcher({0xBEEF: v, 0xFEE: f}).build_coupling_report(
        skip_abi_views=True, inline_calls=True, max_inline_depth=2
    )
    return v, f, sr


@_needs_solc
def test_gasleft_floor_derived_from_runtime_bytecode():
    """A `require(gasleft() > X)` before a caught call is read off the runtime bytecode's
    GAS/compare/JUMPI shape, which the symbolic lifter cannot see (it models GAS as a
    constant). The unguarded call must NOT carry the floor flag; the guarded one must."""
    from algevm.bytecode_structure import derive_structural_evidence_from_summary
    v, _f, sr = _lift_gates()
    by = {fs.signature: (k, fs) for k, fs in sr.functions.items() if fs.contract == "Vault"}

    kk, fs_open = by["settleCaught()"]
    ev_open = derive_structural_evidence_from_summary(
        fs_open, caller_class=sr.caller_classes.get(kk, ""), code=v.runtime_bytecode
    )
    assert ev_open.has_caught_call is True
    assert ev_open.checks_gasleft_guard is False
    assert ev_open.oog_in_subcall is True  # bare GAS forwarded to the sub-call (EIP-150)

    kg, fs_guard = by["guardedCaught()"]
    ev_guard = derive_structural_evidence_from_summary(
        fs_guard, caller_class=sr.caller_classes.get(kg, ""), code=v.runtime_bytecode
    )
    assert ev_guard.checks_gasleft_guard is True


@_needs_solc
def test_swallowed_notification_is_not_fee_skip():
    """A swallowed call whose callee mutates no state is a notification, not a fee skip, so it
    gets the generic `swallowed_external_call` tag, never `fee_skip`/`hook_bypass`."""
    from algevm.bytecode_structure import derive_structural_evidence_from_summary
    from algevm.mdl_novelty import StructuralTagDeriver
    v, f, sr = _lift_gates()
    writes = {}
    for k, fs in sr.functions.items():
        writes[fs.selector] = bool(fs.write_base_slots or fs.write_mapping_roots)

    def callee_mutates(_tgt, sel_hex):
        return writes.get(sel_hex)

    by = {fs.signature: (k, fs) for k, fs in sr.functions.items() if fs.contract == "Vault"}
    ks, fs_settle = by["settleCaught()"]
    kn, fs_notify = by["notifyCaught()"]
    ev_settle = derive_structural_evidence_from_summary(
        fs_settle, caller_class=sr.caller_classes.get(ks, ""),
        code=v.runtime_bytecode, callee_mutates_state=callee_mutates)
    ev_notify = derive_structural_evidence_from_summary(
        fs_notify, caller_class=sr.caller_classes.get(kn, ""),
        code=v.runtime_bytecode, callee_mutates_state=callee_mutates)
    assert "fee_skip" in StructuralTagDeriver.derive(ev_settle)
    assert "fee_skip" not in StructuralTagDeriver.derive(ev_notify)
    assert "swallowed_external_call" in StructuralTagDeriver.derive(ev_notify)


@_needs_solc
def test_roles_resolved_to_owner_manager_borrower_from_layout():
    """The role is read off WHICH storage word msg.sender is compared against, so owner,
    manager and a per-position borrower are distinguished -- the coarse caller class cannot.
    A negated `sender != owner` is NOT an owner gate."""
    from algevm.bytecode_structure import derive_guard_evidence_from_summary
    from algevm.wall3_oracle import classify_caller_role_from_guards
    v, _f, sr = _lift_gates()
    by = {fs.signature: (k, fs) for k, fs in sr.functions.items() if fs.contract == "Vault"}

    def role(sig):
        k, fs = by[sig]
        ge = derive_guard_evidence_from_summary(fs, artifact=v, caller_class=sr.caller_classes.get(k, ""))
        return classify_caller_role_from_guards(ge).caller_role

    assert role("ownerOnly(uint256)") == "OWNER"
    assert role("managerOnly(uint256)") == "MANAGER"
    assert role("borrowerOnly(uint256)") == "COUNTERPARTY"
    # `require(sender != owner)` gates nothing against an attacker EOA.
    assert role("notOwner(uint256)") == "UNPRIVILEGED_EOA"
    # `bal[msg.sender] >= a` mentions the caller but is not an access gate.
    assert role("withdraw(uint256)") == "UNPRIVILEGED_EOA"


@_needs_solc
def test_discovery_wires_mdl_and_wall3_into_anomaly_details():
    """The pipeline must run BOTH outward gates on every structural anomaly and attach their
    verdicts -- derived end-to-end, nothing hand-fed. A live-armed unprivileged instance is
    not assumed, and the MDL tier binds the anomaly's novelty tier."""
    from algevm.discovery_engine import EngineFirstDiscoveryPipeline
    arts = compile_solidity({"V.sol": _GATES_SRC})
    v, f = arts["Vault"], arts["Fee"]
    v.address = 0xBEEF
    f.address = 0xFEE
    rep = EngineFirstDiscoveryPipeline(
        {0xBEEF: v, 0xFEE: f}, protocol="gates",
        live_storage={0xBEEF: {3: 100, 4: 0xFEE}},
    ).run(run_diff_calculus=False, run_compiled_detectors=False)

    structs = [a for a in rep.anomalies if a.kind.startswith("STRUCT")]
    assert structs, "no structural anomalies emitted"
    for a in structs:
        assert "mdl_tier" in a.details
        assert "wall3_verdict" in a.details
        assert a.details["setup_role"] == "UNPRIVILEGED_EOA"

    settle = next(a for a in structs if a.functions == ["settleCaught()"])
    assert "fee_skip" in settle.details["structural_tags"]
    # Populated storage is not an exploit condition, so with no predicate arming is unknown.
    assert settle.details["wall3_verdict"] == "ARMING_NOT_EVALUATED"
    # The try/catch + fee-skip shape is FULLY named by crowd grammar primitives (zero
    # irreducible residual), so MDL must demote it to crowd-compressible -- more named
    # tokens means MORE compressible, not more novel -- and that binds the novelty tier.
    assert settle.details["mdl_tier"] == "CROWD_COMPRESSIBLE_HIGH_DUP_RISK"
    assert settle.novelty_tier == "COMMODITY_HIGH_DUP_RISK"
    assert settle.moat_score <= 0.25
    assert settle.details["wall3_payable_live_eligible"] is False

    notify = next(a for a in structs if a.functions == ["notifyCaught()"])
    assert "fee_skip" not in notify.details["structural_tags"]


@_needs_solc
def test_wall3_payability_needs_predicate_tvl_and_open_caller():
    from algevm.discovery_engine import EngineFirstDiscoveryPipeline
    arts = compile_solidity({"V.sol": _GATES_SRC})

    def details(threshold=None, tvl=5_000_000.0):
        preds = {} if threshold is None else {
            f"Vault.{fn}()": (lambda slots: slots.get(3, 0) > threshold) for fn in ("settleCaught", "notifyCaught")
        }
        rep = EngineFirstDiscoveryPipeline(
            {0xBEEF: arts["Vault"], 0xFEE: arts["Fee"]}, protocol="gates",
            live_storage={0xBEEF: {3: 100, 4: 0xFEE}}, live_tvl_usd={0xBEEF: tvl}, arming_predicates=preds,
        ).run(run_diff_calculus=False, run_compiled_detectors=False)
        return next(a.details for a in rep.anomalies if a.functions == ["settleCaught()"] and a.kind.startswith("STRUCT"))

    assert details()["wall3_payable_live_eligible"] is False
    assert details(threshold=100)["wall3_payable_live_eligible"] is False
    assert details(threshold=50, tvl=0.0)["wall3_payable_live_eligible"] is False
    assert details(threshold=50)["wall3_payable_live_eligible"] is True


@_needs_solc
def test_same_named_deployments_each_get_structural_anomalies():
    from algevm.discovery_engine import EngineFirstDiscoveryPipeline
    arts = compile_solidity({"V.sol": _GATES_SRC})
    rep = EngineFirstDiscoveryPipeline(
        {0xBEEF: arts["Vault"], 0xCAFE: arts["Vault"], 0xFEE: arts["Fee"]}, protocol="gates",
    ).run(run_diff_calculus=False, run_compiled_detectors=False)
    assert {a.address for a in rep.anomalies if a.functions == ["settleCaught()"] and a.kind.startswith("STRUCT")} == {hex(0xBEEF), hex(0xCAFE)}


@_needs_solc
def test_arming_history_applies_only_to_its_own_deployment():
    from algevm.discovery_engine import EngineFirstDiscoveryPipeline
    from algevm.wall3_oracle import reconstruct_arming_cadence
    arts = compile_solidity({"V.sol": _GATES_SRC})
    sig = "Vault.settleCaught()"
    onsets = [1_000_000 + i * 75_600 for i in range(6)]
    cad = reconstruct_arming_cadence(hex(0xBEEF), onsets, armed_window_s=3_600, now_ts=onsets[-1] + 7_200)
    rep = EngineFirstDiscoveryPipeline(
        {0xBEEF: arts["Vault"], 0xCAFE: arts["Vault"], 0xFEE: arts["Fee"]}, protocol="gates",
        live_storage={a: {3: 100, 4: 0xFEE} for a in (0xBEEF, 0xCAFE)},
        live_tvl_usd={0xBEEF: 5e6, 0xCAFE: 5e6},
        arming_predicates={sig: lambda slots: False},
        arming_cadence={(0xBEEF, sig): cad}, arming_time_dependent={sig},
    ).run(run_diff_calculus=False, run_compiled_detectors=False)
    got = {a.address: (a.details["wall3_verdict"], a.details["wall3_payable_live_eligible"])
           for a in rep.anomalies if a.functions == ["settleCaught()"] and a.kind.startswith("STRUCT")}
    assert got == {
        hex(0xBEEF): ("PERIODICALLY_ARMED_CADENCE", True),
        hex(0xCAFE): ("ARMING_UNDERSAMPLED", False),
    }
