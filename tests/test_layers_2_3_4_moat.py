#!/usr/bin/env python3
"""
End-to-End Real-Bytecode Verification Suite for Layers 2, 3, and 4 (`ARCHITECTURE.md`):
  - Layer 2: AlphaProof CEGAR `verify_reduction` (Aliasing drift -> refine -> BYTECODE_FAITHFUL,
             Dual Int+BV256 silent uint96 truncation drift -> refine -> BYTECODE_FAITHFUL,
             Rounding direction flip, VacuousUnsatError enforcement, NeuroSymbolicSession Proof-Judo)
  - Layer 3: Stage-0 `SeamTriage` Kill-Filter (KILL_ZERO_STATE_MUTATION, KILL_ADMIN_ONLY,
             KILL_PURE_1D_MONOTONE vs HUNT_PRIORITY_1 coupled multi-contract reentrancy seam)
  - Layer 4: Live `continuum-v6` V8 integration (`continuum.algevm_adapter`: bytecode-exact
             LiftedFunctionAnalysis, War-Room v4 shards, real `evaluate_prosecutor_gate` PASS & KILL)
"""

from __future__ import annotations

import pathlib
import re
import sys
import time

ALGEVM_ROOT = pathlib.Path(__file__).resolve().parent.parent
CONTINUUM_ROOT = ALGEVM_ROOT.parent / "continuum-v6"
sys.path.insert(0, str(ALGEVM_ROOT))

if __name__ == "__main__" and "--precompile" in sys.argv:
    from algevm.compiler import compile_solidity as _pre_compile
    _txt = pathlib.Path(__file__).read_text(encoding="utf-8")
    _src_blocks = re.findall(r'src(?:_[a-z0-9]+)?\s*=\s*"""(.*?)""".*?compile_solidity\(\{"([^"]+)":\s*src(?:_[a-z0-9]+)?\}', _txt, flags=re.S)
    for _code, _fname in _src_blocks:
        _arts = _pre_compile({_fname: _code})
        print(f"Pre-compiled {_fname}: {list(_arts.keys())}")
    print(f"Cached {len(_src_blocks)} Layer 2-4 Solidity suites natively via solar.exe.")
    raise SystemExit(0)

if CONTINUUM_ROOT.is_dir():
    sys.path.insert(0, str(CONTINUUM_ROOT))

import z3

from algevm.cegar_reducer import (
    NeuroSymbolicSession,
    inspect_transition_algebra,
    verify_reduction,
)
from algevm.compiler import abi_encode, compile_solidity, mapping_slot
from algevm.concrete_evm import ConcreteEVM
from algevm.gates import evaluate_payability_gates
from algevm.reducers import VacuousUnsatError
from algevm.sym_evm import K64, bv
from algevm.triage import SeamTriage
from algevm.types import ConcreteTx

ATTACKER = 0x000000000000000000000000A77AC00000000000000000000000000000000001 & ((1 << 160) - 1)
DEPLOYER = 0x000000000000000000000000DEDE000000000000000000000000000000000003 & ((1 << 160) - 1)


# =============================================================================
# TEST L2-A: Multi-Round CEGAR Loop — Aliasing Corner Caught -> Refined -> Proved
# =============================================================================
def test_layer2_cegar_aliasing_refinement():
    t0 = time.perf_counter()
    src_a = """
    pragma solidity ^0.8.20;
    contract CegarAliasToken {
        mapping(address => uint256) public balanceOf;
        function transfer(address to, uint256 amt) external returns (bool) {
            uint256 bf = balanceOf[msg.sender];
            uint256 bt = balanceOf[to];
            require(bf >= amt && amt > 0, "bal");
            balanceOf[msg.sender] = bf - amt;
            balanceOf[to] = bt + amt;
            return true;
        }
    }
    """
    arts = compile_solidity({"CegarAlias.sol": src_a})
    evm = ConcreteEVM()
    tok = evm.deploy_artifact(arts["CegarAliasToken"], DEPLOYER)
    bsl = arts["CegarAliasToken"].slot_of("balanceOf").slot
    evm.sset(tok, mapping_slot(ATTACKER, bsl), 1_000)

    sess = NeuroSymbolicSession({tok: arts["CegarAliasToken"]}, evm=evm)
    # Verify 1-page algebraic view shows named storage field `balanceOf` and guards!
    view = sess.inspect_function("CegarAliasToken", "transfer(address,uint256)")
    assert "balanceOf" in view and "Guards:" in view

    to_sym = z3.BitVec("to_cegar", 256)
    amt_sym = z3.BitVec("amt_cegar", 256)
    tr = sess.compose([
        {"target": "CegarAliasToken", "sig": "transfer(address,uint256)", "caller": ATTACKER, "args": [to_sym, amt_sym]}
    ])[0]
    k_att = K64(bv(ATTACKER), bv(bsl))

    # ROUND 1: Naive LLM reduction assumes `bal_after == bal_before - amt` (forgetting `to == caller`!)
    r1 = sess.check_reduction(
        tr,
        reduction_name="naive_transfer_decrement",
        backend="int",
        premises_int=lambda t, c: [
            c.to_int(to_sym) < (1 << 160),
            c.to_int(amt_sym) >= 1,
            c.to_int(amt_sym) <= 1_000,
        ],
        proposed_post_int=lambda t, c: c.to_int(t.storage_at(tok, k_att, initial=True)) - c.to_int(amt_sym),
        actual_bv_expr=lambda t: t.storage_at(tok, k_att, initial=False),
        watch_slot=(tok, mapping_slot(ATTACKER, bsl)),
    )
    assert r1.status == "DIVERGENCE_FOUND" and r1.divergence is not None
    assert r1.divergence.divergence_class == "ALIASING_CORNER", f"Expected ALIASING_CORNER, got {r1.divergence}"
    assert r1.divergence.concrete_verified, "Divergence must be concretely verified on ConcreteEVM!"
    assert r1.divergence.actual_bytecode_value > 1_000

    # ROUND 2: AI refines its 1-page reduction using the CEGAR hint (`to == caller` branches to `bal + amt`!)
    r2 = sess.check_reduction(
        tr,
        reduction_name="refined_alias_aware_transfer",
        backend="int",
        premises_int=lambda t, c: [
            c.to_int(to_sym) < (1 << 160),
            c.to_int(amt_sym) >= 1,
            c.to_int(amt_sym) <= 1_000,
        ],
        proposed_post_int=lambda t, c: z3.If(
            c.to_int(to_sym) == ATTACKER,
            c.to_int(t.storage_at(tok, k_att, initial=True)) + c.to_int(amt_sym),
            c.to_int(t.storage_at(tok, k_att, initial=True)) - c.to_int(amt_sym),
        ),
        actual_bv_expr=lambda t: t.storage_at(tok, k_att, initial=False),
    )
    assert r2.status == "BYTECODE_FAITHFUL" and r2.vacuity_verified, f"Expected BYTECODE_FAITHFUL, got {r2}"
    assert len(sess.cegar_history) == 2
    print(f"[PASS L2-A] CEGAR Aliasing Loop ({(time.perf_counter()-t0)*1000:.0f}ms): R1={r1.divergence.divergence_class} (proposed={r1.divergence.proposed_value} vs evm={r1.divergence.actual_bytecode_value}, concrete=True) -> R2={r2.status}")


# =============================================================================
# TEST L2-B: Dual Int+BV256 CEGAR — Silent uint96 Truncation Caught -> Refined
# =============================================================================
def test_layer2_cegar_dual_bv256_truncation():
    t0 = time.perf_counter()
    src_b = """
    pragma solidity ^0.8.20;
    contract CegarPackedVault {
        struct Acct { uint96 credit; uint160 owner; }
        mapping(address => Acct) public accts;
        mapping(address => uint256) public payout;
        function withdraw(uint256 amt) external {
            Acct memory a = accts[msg.sender];
            uint96 deb = uint96(amt);
            require(a.credit >= deb && amt > 0, "credit");
            unchecked { a.credit -= deb; }
            accts[msg.sender] = a;
            payout[msg.sender] += amt;
        }
    }
    """
    arts = compile_solidity({"CegarPacked.sol": src_b})
    evm = ConcreteEVM()
    addr = evm.deploy_artifact(arts["CegarPackedVault"], DEPLOYER)
    acct_sl = arts["CegarPackedVault"].slot_of("accts").slot
    pay_sl = arts["CegarPackedVault"].slot_of("payout").slot
    evm.sset(addr, mapping_slot(ATTACKER, acct_sl), 100 | (ATTACKER << 96))

    sess = NeuroSymbolicSession({addr: arts["CegarPackedVault"]}, evm=evm)
    amt_sym = z3.BitVec("amt_p", 256)
    tr = sess.compose([
        {"target": "CegarPackedVault", "sig": "withdraw(uint256)", "caller": ATTACKER, "args": [amt_sym]}
    ])[0]
    k_acct = K64(bv(ATTACKER), bv(acct_sl))
    k_pay = K64(bv(ATTACKER), bv(pay_sl))
    mask96 = bv((1 << 96) - 1)

    # ROUND 1: AI assumes conservation: `payout_delta == credit_before - credit_after`
    r1 = sess.check_reduction(
        tr,
        reduction_name="naive_credit_conservation",
        backend="bv256",
        premises_bv=lambda t: [z3.ULE(amt_sym, bv(1 << 100))],
        proposed_lemma_bv=lambda t: (
            (t.storage_at(addr, k_pay, initial=False) - t.storage_at(addr, k_pay, initial=True))
            == ((t.storage_at(addr, k_acct, initial=True) & mask96) - (t.storage_at(addr, k_acct, initial=False) & mask96))
        ),
        watch_slot=(addr, mapping_slot(ATTACKER, pay_sl)),
    )
    assert r1.status == "DIVERGENCE_FOUND" and r1.divergence is not None
    assert r1.divergence.divergence_class == "NARROW_CAST_TRUNCATION", f"Got {r1.divergence}"
    assert r1.divergence.concrete_verified and r1.divergence.args[0] >= (1 << 96)

    # ROUND 2: AI refines its lemma to model the exact `uint96` truncation (`credit_debited == amt & (2^96 - 1)`)!
    r2 = sess.check_reduction(
        tr,
        reduction_name="refined_uint96_truncation_law",
        backend="bv256",
        premises_bv=lambda t: [z3.ULE(amt_sym, bv(1 << 100))],
        proposed_lemma_bv=lambda t: (
            ((t.storage_at(addr, k_acct, initial=True) & mask96) - (t.storage_at(addr, k_acct, initial=False) & mask96))
            == (amt_sym & mask96)
        ),
    )
    assert r2.status == "BYTECODE_FAITHFUL" and r2.vacuity_verified

    # Verify Mandatory 3-Check Vacuity Guard rejects contradictory premises with VacuousUnsatError!
    vac_caught = False
    try:
        verify_reduction(
            tr,
            reduction_name="vacuous_test",
            backend="bv256",
            premises_bv=lambda t: [amt_sym == bv(0), amt_sym == bv(1)],
            proposed_lemma_bv=lambda t: z3.BoolVal(False),
            raise_on_vacuous=True,
        )
    except VacuousUnsatError:
        vac_caught = True
    assert vac_caught, "CEGAR verify_reduction MUST reject vacuous premises!"
    print(f"[PASS L2-B] Dual BV256 CEGAR Truncation + Vacuity Guard ({(time.perf_counter()-t0)*1000:.0f}ms): R1={r1.divergence.divergence_class} (amt={r1.divergence.args[0]}, concrete=True) -> R2={r2.status}, vacuity_guard=ENFORCED")


# =============================================================================
# TEST L2-C: Rounding Direction Flip + NeuroSymbolicSession Auto Proof-Judo
# =============================================================================
def test_layer2_cegar_rounding_and_session_judo():
    t0 = time.perf_counter()
    src_c = """
    pragma solidity ^0.8.20;
    contract CeilWithdrawVault {
        uint256 public totalAssets;
        uint256 public totalSupply;
        mapping(address => uint256) public shares;
        mapping(address => uint256) public cash;
        function withdraw(uint256 s) external {
            require(s > 0 && shares[msg.sender] >= s, "wd");
            require(totalAssets >= totalSupply, "insolvent");
            uint256 amt = (s * totalAssets + totalSupply - 1) / totalSupply;
            shares[msg.sender] -= s;
            totalSupply -= s;
            totalAssets -= amt;
            cash[msg.sender] += amt;
        }
    }
    """
    arts = compile_solidity({"CeilVault.sol": src_c})
    evm = ConcreteEVM()
    va = evm.deploy_artifact(arts["CeilWithdrawVault"], DEPLOYER)
    ta_sl, ts_sl, sh_sl, ca_sl = (arts["CeilWithdrawVault"].slot_of(k).slot for k in ("totalAssets", "totalSupply", "shares", "cash"))
    evm.sset(va, ta_sl, 1003)
    evm.sset(va, ts_sl, 1000)
    evm.sset(va, mapping_slot(ATTACKER, sh_sl), 50)

    sess = NeuroSymbolicSession({va: arts["CeilWithdrawVault"]}, evm=evm)
    s_sym = z3.BitVec("s_ceil", 256)
    tr = sess.compose([
        {"target": "CeilWithdrawVault", "sig": "withdraw(uint256)", "caller": ATTACKER, "args": [s_sym]}
    ])[0]
    k_cash = K64(bv(ATTACKER), bv(ca_sl))

    # Round 1: AI wrongly assumes floor rounding `(s * 1003) / 1000` -> CEGAR catches ROUNDING_DIRECTION_FLIP!
    r1 = sess.check_reduction(
        tr,
        reduction_name="assumed_floor_withdraw",
        backend="int",
        premises_int=lambda t, c: [c.to_int(s_sym) >= 1, c.to_int(s_sym) <= 50],
        proposed_post_int=lambda t, c: (c.to_int(s_sym) * 1003) / 1000,
        actual_bv_expr=lambda t: t.storage_at(va, k_cash, initial=False),
        watch_slot=(va, mapping_slot(ATTACKER, ca_sl)),
    )
    assert r1.status == "DIVERGENCE_FOUND" and r1.divergence.divergence_class == "ROUNDING_DIRECTION_FLIP"
    assert r1.divergence.concrete_verified and r1.divergence.actual_bytecode_value == r1.divergence.proposed_value + 1

    # Round 2: AI refines to exact ceiling `(s * 1003 + 999) / 1000` -> BYTECODE_FAITHFUL!
    r2 = sess.check_reduction(
        tr,
        reduction_name="exact_ceil_withdraw",
        backend="int",
        premises_int=lambda t, c: [c.to_int(s_sym) >= 1, c.to_int(s_sym) <= 50],
        proposed_post_int=lambda t, c: (c.to_int(s_sym) * 1003 + 999) / 1000,
        actual_bv_expr=lambda t: t.storage_at(va, k_cash, initial=False),
    )
    assert r2.status == "BYTECODE_FAITHFUL"

    # Also test NeuroSymbolicSession.probe_hypothesis auto Proof-Judo pivot on UNSAT (insolvent guard)!
    sess_sym = NeuroSymbolicSession({va: arts["CeilWithdrawVault"]}, evm=None)
    tr_sym = sess_sym.compose([
        {"target": "CeilWithdrawVault", "sig": "withdraw(uint256)", "caller": ATTACKER, "args": [s_sym]}
    ])[0]
    probe = sess_sym.probe_hypothesis(
        tr_sym,
        premises=lambda t, c: [
            c.to_int(t.storage_at(va, K64(bv(ATTACKER), bv(sh_sl)), initial=True)) == 50,
            c.to_int(t.storage_at(va, ts_sl, initial=True)) == 1000,
            c.to_int(t.storage_at(va, ta_sl, initial=True)) >= 500,
            c.to_int(t.storage_at(va, ta_sl, initial=True)) <= 2000,
            c.to_int(t.storage_at(va, k_cash, initial=True)) == 0,
        ],
        objective=lambda t, c: c.to_int(t.storage_at(va, ta_sl, initial=True)) < c.to_int(t.storage_at(va, ts_sl, initial=True)),
    )
    assert probe["status"] == "UNSAT_CERTIFIED"
    assert any("insolvent" in p["revert_hint"] for p in probe["counterfactual_pivots"])
    print(f"[PASS L2-C] CEGAR Rounding Flip + Session Auto Proof-Judo ({(time.perf_counter()-t0)*1000:.0f}ms): R1={r1.divergence.divergence_class} (+1 ceil) -> R2={r2.status}, ProofJudo pivot={probe['counterfactual_pivots'][0]['revert_hint']}")


# =============================================================================
# TEST L3: Stage-0 SeamTriage Non-Monotonicity & Admin Kill-Filter
# =============================================================================
def test_layer3_stage0_seam_triage_kill_filter():
    t0 = time.perf_counter()
    src_t = """
    pragma solidity ^0.8.20;
    contract PureViewHelper {
        function addOne(uint256 x) external pure returns (uint256) { return x + 1; }
    }
    contract GovAdminVault {
        address public owner;
        uint256 public treasury;
        constructor() { owner = msg.sender; }
        function setTreasury(uint256 x) external {
            require(msg.sender == owner, "onlyOwner");
            treasury = x;
        }
    }
    contract Simple1DWrapper {
        uint256 public totalWrapped;
        mapping(address => uint256) public wrapped;
        function wrap(uint256 amt) external {
            require(amt > 0, "zero");
            wrapped[msg.sender] += amt;
            totalWrapped += amt;
        }
        function unwrap(uint256 amt) external {
            require(amt > 0 && wrapped[msg.sender] >= amt, "bal");
            wrapped[msg.sender] -= amt;
            totalWrapped -= amt;
        }
    }
    contract TriageDirtyVault {
        uint256 public totalAssets;
        uint256 public totalShares;
        mapping(address => uint256) public shares;
        function sharePrice() external view returns (uint256) {
            return (totalAssets * 1e18) / totalShares;
        }
        function withdraw(uint256 s) external {
            require(s > 0 && shares[msg.sender] >= s && totalShares > s, "wd");
            uint256 out = (s * totalAssets) / totalShares;
            shares[msg.sender] -= s;
            totalShares -= s;
            (bool ok,) = payable(msg.sender).call{value: out}("");
            require(ok, "eth");
            totalAssets -= out;
        }
    }
    contract TriageConsumer {
        TriageDirtyVault public immutable vault;
        mapping(address => uint256) public debt;
        constructor(address _v) { vault = TriageDirtyVault(_v); }
        function borrow(uint256 coll) external {
            uint256 p = vault.sharePrice();
            debt[msg.sender] += (coll * p) / 1e18;
        }
    }
    """
    arts = compile_solidity({"TriageSuite.sol": src_t})
    evm = ConcreteEVM()
    a_view = evm.deploy_artifact(arts["PureViewHelper"], DEPLOYER)
    a_gov = evm.deploy_artifact(arts["GovAdminVault"], DEPLOYER)
    a_1d = evm.deploy_artifact(arts["Simple1DWrapper"], DEPLOYER)
    a_dv = evm.deploy_artifact(arts["TriageDirtyVault"], DEPLOYER)
    a_con = evm.deploy_artifact(arts["TriageConsumer"], DEPLOYER, [a_dv])

    # Seed non-integer live ratio on TriageDirtyVault to test live-state extreme detection!
    evm.sset(a_dv, arts["TriageDirtyVault"].slot_of("totalAssets").slot, 1003)
    evm.sset(a_dv, arts["TriageDirtyVault"].slot_of("totalShares").slot, 1000)

    deployed = {
        a_view: arts["PureViewHelper"],
        a_gov: arts["GovAdminVault"],
        a_1d: arts["Simple1DWrapper"],
        a_dv: arts["TriageDirtyVault"],
        a_con: arts["TriageConsumer"],
    }
    tri = SeamTriage(deployed, evm=evm).run()
    killed_by_name = {c: k.verdict for k in tri.killed_seams for c in k.contracts}
    assert killed_by_name.get("PureViewHelper") == "KILL_ZERO_STATE_MUTATION", f"Killed map: {killed_by_name}"
    assert killed_by_name.get("GovAdminVault") == "KILL_ADMIN_ONLY", f"Killed map: {killed_by_name}"
    assert killed_by_name.get("Simple1DWrapper") == "KILL_PURE_1D_MONOTONE", f"Killed map: {killed_by_name}"

    assert len(tri.target_seams) == 1, f"Expected exactly 1 surviving coupled seam, got {tri.target_seams}"
    top = tri.target_seams[0]
    assert set(top.contracts) == {"TriageDirtyVault", "TriageConsumer"}
    assert top.verdict == "HUNT_PRIORITY_1"
    assert "READ_ONLY_OR_CEI_REENTRANCY" in top.recommended_lenses
    assert "CROSS_CONTRACT_MULTI_ACTOR_INFLATION" in top.recommended_lenses
    assert any("non-integer scalar ratio" in ex for ex in top.live_state_extremes)
    print(f"[PASS L3] Stage-0 SeamTriage Kill-Filter ({(time.perf_counter()-t0)*1000:.0f}ms): killed={killed_by_name}, promoted={top.contracts} ({top.verdict}, score={top.dimensionality_score}, lenses={top.recommended_lenses})")


# =============================================================================
# TEST L4: Live Continuum V8 + War-Room v4 Integration (`continuum.algevm_adapter`)
# =============================================================================
def test_layer4_continuum_v8_live_integration():
    t0 = time.perf_counter()
    from continuum.algevm_adapter import (
        compile_bytecode_shards_for_war_room,
        evaluate_algevm_verdict_with_prosecutor_gate,
        lift_bytecode_to_continuum_analysis,
    )

    src_l4 = """
    pragma solidity ^0.8.20;
    contract L4BuggyToken {
        mapping(address => uint256) public balanceOf;
        function transfer(address to, uint256 amt) external returns (bool) {
            uint256 bf = balanceOf[msg.sender];
            uint256 bt = balanceOf[to];
            require(bf >= amt && amt > 0, "bal");
            balanceOf[msg.sender] = bf - amt;
            balanceOf[to] = bt + amt;
            return true;
        }
    }
    contract L4AdminOnly {
        address public owner;
        uint256 public v;
        constructor() { owner = msg.sender; }
        function set(uint256 x) external { require(msg.sender == owner, "onlyOwner"); v = x; }
    }
    """
    arts = compile_solidity({"L4Continuum.sol": src_l4})
    evm = ConcreteEVM()
    a_tok = evm.deploy_artifact(arts["L4BuggyToken"], DEPLOYER)
    a_adm = evm.deploy_artifact(arts["L4AdminOnly"], DEPLOYER)
    bsl = arts["L4BuggyToken"].slot_of("balanceOf").slot

    # 1. Bytecode-exact LiftedFunctionAnalysis replacing regex z3_lifter.py!
    analysis, fs, algebra_txt = lift_bytecode_to_continuum_analysis(
        arts["L4BuggyToken"], "transfer(address,uint256)", fixed_address=a_tok
    )
    assert analysis.contract == "L4BuggyToken" and analysis.function == "transfer"
    assert len(analysis.guards) >= 1 and "balanceOf" in algebra_txt

    # 2. War-Room v4 coupled bytecode shards with admin contract pre-killed!
    shards = compile_bytecode_shards_for_war_room({a_tok: arts["L4BuggyToken"], a_adm: arts["L4AdminOnly"]}, evm=evm)
    assert shards["schema"] == "war_room_v4.algevm_bytecode_shards.v1"
    assert any("L4AdminOnly" in k["contracts"] and k["verdict"] == "KILL_ADMIN_ONLY" for k in shards["killed_seams"])
    assert any("L4BuggyToken" in s["contracts"] for s in shards["surviving_shards"])

    # 3. Live Continuum V8 Prosecutor Gate PASS on real PAYABLE_CRITICAL concrete replay!
    evm.sset(a_tok, mapping_slot(ATTACKER, bsl), 10**18)
    tx = ConcreteTx(ATTACKER, a_tok, abi_encode("transfer(address,uint256)", [ATTACKER, 10**18]), label="L4BuggyToken.transfer")
    r_tx = evm.tx(tx.caller, tx.target, tx.calldata)
    assert r_tx.ok and evm.sget(a_tok, mapping_slot(ATTACKER, bsl)) == 2 * 10**18
    v_pass = evaluate_payability_gates(
        txs=[tx], tx_results=[r_tx], symbolic_concrete_exact=True,
        privileged_addresses={DEPLOYER}, contract_addresses={a_tok},
        attacker_net_delta=10**18, victim_net_delta=0, gas_cost_in_asset=10**14, min_material_gain=10**17,
    )
    p_pass = evaluate_algevm_verdict_with_prosecutor_gate(
        title="Unprivileged self-transfer balance duplication in L4BuggyToken.transfer",
        verdict=v_pass,
        txs=[tx],
        impact_usd=250_000.0,
        bounded_loss_after_self_mitigation_usd=250_000.0,
        two_sentence_pitch=(
            "An unprivileged EOA calling transfer(msg.sender, balance) doubles its token balance in one transaction because balanceOf[to] is cached before debiting balanceOf[msg.sender]. "
            "Repeating the call drains protocol liquidity exceeding $250,000 with no victim self-mitigation possible."
        ),
        live_addresses=[hex(a_tok)],
    )
    assert p_pass["prosecutor_gate"]["verdict"] == "PROSECUTOR_PASS", f"Expected PROSECUTOR_PASS, got {p_pass['prosecutor_gate']}"

    # 4. Live Continuum V8 Prosecutor Gate KILL on a self-burn / sub-floor witness!
    v_kill = evaluate_payability_gates(
        txs=[tx], tx_results=[r_tx], symbolic_concrete_exact=True,
        privileged_addresses={DEPLOYER}, contract_addresses={a_tok},
        attacker_net_delta=-10**18, victim_net_delta=0, gas_cost_in_asset=10**14,
    )
    p_kill = evaluate_algevm_verdict_with_prosecutor_gate(
        title="Self-burn test",
        verdict=v_kill,
        txs=[tx],
        impact_usd=0.0,
        bounded_loss_after_self_mitigation_usd=0.0,
        two_sentence_pitch="Caller burns own balance with zero victim loss. No external funds are at risk.",
        live_addresses=[hex(a_tok)],
    )
    assert p_kill["prosecutor_gate"]["verdict"] == "PROSECUTOR_CLOSURE_KILL"
    print(f"[PASS L4] Continuum V8 Live Integration ({(time.perf_counter()-t0)*1000:.0f}ms): bytecode_lifter=OK, war_room_shards={len(shards['surviving_shards'])} live / {len(shards['killed_seams'])} killed, prosecutor_gate=PASS+KILL verified")


if __name__ == "__main__":
    t_all = time.perf_counter()
    test_layer2_cegar_aliasing_refinement()
    test_layer2_cegar_dual_bv256_truncation()
    test_layer2_cegar_rounding_and_session_judo()
    test_layer3_stage0_seam_triage_kill_filter()
    test_layer4_continuum_v8_live_integration()
    print(f"\nALL 5 LAYER 2-4 MOAT TESTS PASSED IN {time.perf_counter() - t_all:.2f}s!")
