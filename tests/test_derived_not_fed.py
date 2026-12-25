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
