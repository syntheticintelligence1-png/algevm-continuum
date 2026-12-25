"""Continuum V10 Cyborg Moat — End-to-End Real-Bytecode Verification Suite (`test_v10_cyborg_moat.py`).

Tests ALL 5 V10 Cyborg upgrades against REAL compiled Solidity 0.8 contracts (solar.exe -> Z3 -> ConcreteEVM):
  1. Socratic Conservation-First & Anti-Goodhart Gate (`socratic.py` + `receipts.py` `require_socratic_dialectic=True`)
  2. Pure EVM World-Physics `SymbolicTokenLedger` (zero bug-class hardcoding; Z3 synthesizes multi-tx ERC-20 extraction!)
  3. Cyborg Modular Math Summaries (`SpecSummaryRegistry` + `certify_spec_summary` over real Babylonian `sqrt` loop!)
  4. Concolic Hot-Path Lifting (`lift_concolic_from_trace` + guard flipping) + Storage-Loaded `DELEGATECALL` resolution!
  5. Closed IC3/PDR `reach_or_strengthen_cti` (reachable exploit vs unreachable lemma strengthening) + `len=2` Duplicate-Element Batch Prober!
"""

from __future__ import annotations

import pathlib
import sys
import tempfile
import time

import z3

ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from algevm import (
    ConservationSpec,
    ConcreteEVM,
    MASK160,
    MASK256,
    NeuroSymbolicSession,
    ReceiptLedger,
    SpecSummaryRegistry,
    SymbolicSpecSummary,
    SymbolicTokenLedger,
    SymbolicTokenSpec,
    abi_encode,
    bv,
    compile_solidity,
    exact_sqrt_relation,
    mapping_slot,
    verify_v9_receipt_gate,
)
from algevm.gates import extract_concrete_txs_from_model, replay_and_differential_check
from algevm.reducers import BVToIntCompiler


# ============================================================================
# Real Solidity 0.8 Target Contracts (Precompilable on Windows via solar.exe)
# ============================================================================

SOL_ERC20_AND_VAULT = r"""
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract MockERC20 {
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
        totalSupply += amount;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        require(balanceOf[msg.sender] >= amount, "bal");
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        require(balanceOf[from] >= amount, "bal");
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        return true;
    }
}

interface IERC20 {
    function balanceOf(address a) external view returns (uint256);
    function transfer(address to, uint256 amt) external returns (bool);
    function transferFrom(address from, address to, uint256 amt) external returns (bool);
}

contract ShareVault {
    address public token;            // slot 0
    uint256 public totalShares;      // slot 1
    mapping(address => uint256) public sharesOf; // slot 2

    constructor(address _token) {
        token = _token;
    }

    function deposit(uint256 assets) external returns (uint256 shares) {
        require(assets > 0, "zero");
        uint256 balBefore = IERC20(token).balanceOf(address(this));
        require(IERC20(token).transferFrom(msg.sender, address(this), assets), "tf");
        if (totalShares == 0) {
            shares = assets;
        } else {
            shares = (assets * totalShares) / balBefore;
        }
        totalShares += shares;
        sharesOf[msg.sender] += shares;
    }

    function redeem(uint256 shares) external returns (uint256 assets) {
        require(shares > 0 && sharesOf[msg.sender] >= shares, "sh");
        uint256 bal = IERC20(token).balanceOf(address(this));
        assets = (shares * bal) / totalShares;
        sharesOf[msg.sender] -= shares;
        totalShares -= shares;
        require(IERC20(token).transfer(msg.sender, assets), "t");
    }
}
"""


SOL_BABYLONIAN_SQRT_POOL = r"""
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract BabylonianMathLib {
    function sqrt(uint256 y) external pure returns (uint256 z) {
        if (y > 3) {
            z = y;
            uint256 x = y / 2 + 1;
            while (x < z) {
                z = x;
                x = (y / x + x) / 2;
            }
        } else if (y != 0) {
            z = 1;
        }
    }
}

interface IMathLib {
    function sqrt(uint256 y) external pure returns (uint256);
}

contract SqrtPool {
    address public mathLib;          // slot 0
    uint256 public totalLp;          // slot 1
    uint256 public lastProduct;      // slot 2

    constructor(address _mathLib) {
        mathLib = _mathLib;
    }

    function mintLp(uint256 x, uint256 y) external returns (uint256 lp) {
        require(x > 0 && y > 0, "zero");
        uint256 prod = x * y;
        lp = IMathLib(mathLib).sqrt(prod);
        require(lp > 0, "dust");
        lastProduct = prod;
        totalLp += lp;
    }
}
"""


SOL_CONCOLIC_DELEGATE_ROUTER = r"""
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract CoreStrategy {
    address public implSlot;         // slot 0 (matches Router)
    uint256 public totalCredit;      // slot 1 (matches Router)

    function credit(uint256 amount, uint256 bonusFlag) external returns (uint256) {
        require(amount > 0 && amount < 1e18, "bounds");
        uint256 delta = bonusFlag == 7 ? amount * 2 : amount;
        totalCredit += delta;
        return totalCredit;
    }
}

contract BranchyRouter {
    address public strategyImpl;     // slot 0 (loaded dynamically at runtime for DELEGATECALL!)
    uint256 public totalCredit;      // slot 1 (mutated inside CoreStrategy via DELEGATECALL!)

    constructor(address _impl) {
        strategyImpl = _impl;
    }

    function route(uint256 flags, uint256 amount) external returns (uint256) {
        uint256 acc = amount;
        // 8 cascading branches -> 2^8 = 256 symbolic paths under naive DFS, 1 path under concolic slicing!
        if ((flags & 1) != 0) { acc += 1; } else { acc += 2; }
        if ((flags & 2) != 0) { acc += 3; } else { acc += 4; }
        if ((flags & 4) != 0) { acc += 5; } else { acc += 6; }
        if ((flags & 8) != 0) { acc += 7; } else { acc += 8; }
        if ((flags & 16) != 0) { acc += 9; } else { acc += 10; }
        if ((flags & 32) != 0) { acc += 11; } else { acc += 12; }
        if ((flags & 64) != 0) { acc += 13; } else { acc += 14; }
        uint256 bonusFlag = (flags & 128) != 0 ? 7 : 0;

        address impl = strategyImpl;
        (bool ok, bytes memory ret) = impl.delegatecall(
            abi.encodeWithSignature("credit(uint256,uint256)", acc, bonusFlag)
        );
        require(ok, "delegate_fail");
        return abi.decode(ret, (uint256));
    }
}
"""


SOL_IC3_LEDGERS = r"""
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract ReachableBugLedger {
    uint256 public totalDebt;        // slot 0
    uint256 public reservedDebt;     // slot 1

    function borrow(uint256 amt) external {
        require(amt > 0 && amt < 1e18, "amt");
        totalDebt += amt;
        reservedDebt += amt;
    }

    function writeDown(uint256 loss) external {
        require(loss > 0 && loss <= totalDebt, "loss");
        // BUG: reduces totalDebt without reducing reservedDebt -> breaks `reservedDebt <= totalDebt`!
        totalDebt -= loss;
    }
}

contract SafeGuardedLedger {
    uint256 public counter;          // slot 0
    uint256 public magicFlag;        // slot 1 (starts 0, NEVER settable by permissionless callers!)

    function inc(uint256 x) external {
        require(x <= 50, "big");
        if (magicFlag == 999) {
            // Unreachable from clean s0=(0, 0), causes spurious 1-step CTI on `counter <= 100`!
            counter += 500;
        } else {
            require(counter + x <= 100, "cap");
            counter += x;
        }
    }
}
"""


SOL_BATCH_DUP_VAULT = r"""
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract BatchRewardVault {
    uint256 public totalPaid;                   // slot 0
    mapping(uint256 => uint256) public pending; // slot 1

    function seed(uint256 id, uint256 amt) external {
        pending[id] = amt;
    }

    function batchClaim(uint256[] calldata ids) external returns (uint256 payout) {
        require(ids.length > 0 && ids.length <= 4, "len");
        // BUG: sums pending[ids[i]] BEFORE clearing pending[ids[i]], so [id, id] double-pays!
        for (uint256 i = 0; i < ids.length; i++) {
            uint256 r = pending[ids[i]];
            require(r > 0, "empty");
            payout += r;
        }
        for (uint256 i = 0; i < ids.length; i++) {
            pending[ids[i]] = 0;
        }
        totalPaid += payout;
    }
}
"""


# ============================================================================
# TEST 1: Socratic Conservation-First & Anti-Goodhart Gate (`--strict-v10`)
# ============================================================================

def test_1_socratic_dialectic_and_anti_goodhart_gate() -> None:
    print("[TEST 1] Socratic Conservation-First & Anti-Goodhart V10 Gate...")
    t0 = time.perf_counter()

    # Verify ConservationSpec rejects degenerate 1-slot leaf specs
    bad_spec = ConservationSpec(
        spec_id="BAD-1",
        seam_id="SEAM-LEAF",
        contracts=["Vault"],
        backing_terms=["slot[0]"],
        liability_terms=[],
        conservation_equation="x == x",
        coupled_slots=["slot[0]"],
        value_objective="none",
        open_stress_questions=[],
    )
    errs = bad_spec.validate()
    assert len(errs) >= 3, f"Expected >=3 validation errors on degenerate spec, got {errs}"

    with tempfile.TemporaryDirectory(prefix="algevm_v10_soc_") as tmp:
        # Emit minimal valid V9 receipts across 3 roles (passes V9, MUST FAIL V10 Anti-Goodhart!)
        l0 = ReceiptLedger(tmp, role="stage0_compiler", agent_id="s0-01")
        l0.emit("triage", {"target_seams": [{"seam_id": "S1"}]})
        l0.emit("lift", {"contract": "Vault", "signature": "calcFee(uint256)", "success_paths": 1})
        l1 = ReceiptLedger(tmp, role="desync_inductor", agent_id="desync-01")
        l1.emit("desync", {"alert_count": 0, "alerts": []})
        l2 = ReceiptLedger(tmp, role="seam_mathematician", agent_id="math-01")
        l2.emit("cegar", {"reduction_name": "leaf_fee", "status": "BYTECODE_FAITHFUL", "vacuity_verified": True})

        # Passes V9 baseline, BLOCKED by V10 Socratic gate!
        g_v9 = verify_v9_receipt_gate(tmp, require_socratic_dialectic=False)
        assert g_v9.passed, f"Expected V9 baseline pass, got {g_v9.violations}"

        g_v10_a = verify_v9_receipt_gate(tmp, require_socratic_dialectic=True)
        codes_a = {v["code"] for v in g_v10_a.violations}
        assert not g_v10_a.passed
        assert "V10_MISSING_CONSERVATION_SPEC" in codes_a, f"Missing V10_MISSING_CONSERVATION_SPEC: {codes_a}"
        assert "V10_LEAF_ONLY_CEGAR_BLOCKED" in codes_a, f"Missing V10_LEAF_ONLY_CEGAR_BLOCKED: {codes_a}"

        # Register ConservationSpec + leaf-only conjecture -> STILL blocked by V10_LEAF_ONLY_CEGAR_BLOCKED!
        from algevm.socratic import SocraticDialecticLedger
        soc = SocraticDialecticLedger(l2)
        soc.register_conservation_spec(
            ConservationSpec(
                spec_id="SPEC-VAULT-1",
                seam_id="SEAM-1",
                contracts=["ShareVault", "MockERC20"],
                backing_terms=["Token[ASSET][ShareVault]"],
                liability_terms=["slot[1](totalShares) * exchangeRate"],
                conservation_equation="Token[ASSET][ShareVault] >= sum_u value(sharesOf[u])",
                coupled_slots=["Token[ASSET][ShareVault]", "ShareVault.slot[1](totalShares)", "ShareVault.slot[2](sharesOf)"],
                value_objective="DeltaV_attacker(S_0 -> S_k) > 0",
                open_stress_questions=["Can direct external ERC-20 transfers decouple balanceOf from totalShares at small share supply?"],
            )
        )
        soc.propose_conjecture(conjecture_id="C-LEAF", spec_id="SPEC-VAULT-1", scope="leaf_helper", statement="Fee rounding <= 1 wei")
        g_v10_b = verify_v9_receipt_gate(tmp, require_socratic_dialectic=True)
        codes_b = {v["code"] for v in g_v10_b.violations}
        assert "V10_LEAF_ONLY_CEGAR_BLOCKED" in codes_b, f"Leaf-only conjecture should still be blocked: {codes_b}"

        # Propose system_coupled conjecture and mark HYPOTHESIS_UNSAT_IN_MODEL without challenging safe assumption -> V10_UNPROBED_SAFE_ASSUMPTION!
        soc.propose_conjecture(
            conjecture_id="C-COUPLED",
            spec_id="SPEC-VAULT-1",
            scope="system_coupled",
            statement="Exchange rate monotonicity holds across multi-actor deposit/transfer/redeem.",
        )
        # PROVED_SOUND must be rejected outright at runtime!
        try:
            soc.record_conjecture_verdict("C-COUPLED", status="PROVED_SOUND", algevm_receipt_ids=["cegar_0001"])
            raise AssertionError("PROVED_SOUND must be forbidden!")
        except ValueError:
            pass
        soc.record_conjecture_verdict(
            "C-COUPLED",
            status="HYPOTHESIS_UNSAT_IN_MODEL",
            algevm_receipt_ids=["cegar_0001"],
            obstruction_summary="Bounded 1-tx model returned UNSAT; external direct transfer not yet modeled.",
        )
        g_v10_c = verify_v9_receipt_gate(tmp, require_socratic_dialectic=True)
        codes_c = {v["code"] for v in g_v10_c.violations}
        assert "V10_UNPROBED_SAFE_ASSUMPTION" in codes_c, f"Expected V10_UNPROBED_SAFE_ASSUMPTION, got {codes_c}"

        # Run mandatory AssumptionChallenge(!A) -> V10 gate PASSES cleanly!
        soc.challenge_safe_assumption(
            challenge_id="CH-1",
            conjecture_id="C-COUPLED",
            safe_assumption="totalShares == 0 only happens once at launch",
            negated_hypothesis="Attacker deposits 1 wei first, transfers tokens directly, then victim deposits and rounds to 0 shares",
            attempted_counter_route="Multi-tx SymbolicTokenLedger composition with kind='token_transfer'",
            assumption_broken=True,
            algevm_receipt_ids=["composition_0001"],
            verdict_notes="Assumption broken by exact conservation physics!",
        )
        g_v10_pass = verify_v9_receipt_gate(tmp, require_socratic_dialectic=True)
        assert g_v10_pass.passed, f"Expected V10 gate PASS after full Socratic dialectic, got {g_v10_pass.violations}"
        assert g_v10_pass.counts_by_kind["socratic"] >= 5

    print(f"  PASS ({(time.perf_counter() - t0)*1000:.1f}ms): V10 anti-Goodhart & assumption-negation gates verified.")


# ============================================================================
# TEST 2: Pure EVM World-Physics `SymbolicTokenLedger` (Zero Bug Templates!)
# ============================================================================

def test_2_symbolic_token_ledger_world_physics() -> None:
    print("[TEST 2] Pure EVM World-Physics SymbolicTokenLedger (Real MockERC20 + ShareVault)...")
    t0 = time.perf_counter()

    arts = compile_solidity({"ERC20Vault.sol": SOL_ERC20_AND_VAULT})
    tok_art = arts["MockERC20"]
    vault_art = arts["ShareVault"]

    DEPLOYER = 0xD00001
    ATTACKER = 0xA11CE
    VICTIM = 0xB0B

    evm = ConcreteEVM()
    tok_addr = evm.deploy_artifact(tok_art, DEPLOYER)
    vault_addr = evm.deploy_artifact(vault_art, DEPLOYER, [tok_addr])

    # Mint real opening ERC-20 capital on ConcreteEVM
    assert evm.tx(DEPLOYER, tok_addr, abi_encode(tok_art.selector_bytes("mint(address,uint256)"), [ATTACKER, 10_000])).ok
    assert evm.tx(DEPLOYER, tok_addr, abi_encode(tok_art.selector_bytes("mint(address,uint256)"), [VICTIM, 5_000])).ok

    # Register pure world-physics token specification (ZERO bug-class hints!)
    tok_ledger = SymbolicTokenLedger(
        [
            SymbolicTokenSpec(
                address=tok_addr,
                symbol="ASSET",
                decimals=18,
                unit_weight=1,
                initial_balances={ATTACKER: 10_000, VICTIM: 5_000, vault_addr: 0},
                initial_total_supply=15_000,
                default_zero=True,
            )
        ]
    )

    sess = NeuroSymbolicSession(
        {vault_addr: vault_art},
        evm=evm,
        token_ledger=tok_ledger,
        auto_hydrate_staticcalls=True,
    )

    # Pure world-physics multi-actor sequence: deposit -> transfer -> victim deposit -> redeem
    # Notice: NO bug-class predicate — ONLY pure conservation profit `net_actor_value_delta_int(ATTACKER) > 0`!
    traces = sess.compose(
        [
            {"target": vault_addr, "sig": "deposit(uint256)", "caller": ATTACKER, "args": None},
            {"kind": "token_transfer", "token": "ASSET", "caller": ATTACKER, "to": vault_addr, "amount": None},
            {"target": vault_addr, "sig": "deposit(uint256)", "caller": VICTIM, "args": [5_000]},
            {"target": vault_addr, "sig": "redeem(uint256)", "caller": ATTACKER, "args": None},
        ]
    )
    assert len(traces) > 0, "Expected stitched traces with SymbolicTokenLedger"

    found_txs = None
    found_profit = 0
    for tr in traces:
        comp = BVToIntCompiler(wrap_arith=False)
        att_delta = tok_ledger.net_actor_value_delta_int(tr, comp, ATTACKER)
        vic_delta = tok_ledger.net_actor_value_delta_int(tr, comp, VICTIM)
        g_conds = [comp.to_bool(g.expr) for g in tr.all_guards]
        s = z3.Solver()
        s.set("timeout", 5000)
        s.add(*g_conds, *comp.extra_axioms(), att_delta >= 1_000)
        if s.check() == z3.sat:
            m = s.model()
            found_txs = extract_concrete_txs_from_model(tr, m, comp)
            found_profit = m.eval(att_delta, model_completion=True).as_long()
            break

    assert found_txs is not None and found_profit >= 1_000, "Z3 failed to synthesize conservation profit via SymbolicTokenLedger!"

    # Replay ALL 4 transactions on REAL MockERC20 + ShareVault bytecode in ConcreteEVM!
    snap = evm.snapshot()
    try:
        results = []
        for ctx in found_txs:
            r = evm.tx(ctx.caller, ctx.target, ctx.calldata)
            assert r.ok, f"ConcreteEVM tx {ctx.label} reverted: {r.revert_reason}"
            results.append(r)

        bal_att_after = evm.sget(tok_addr, mapping_slot(ATTACKER, 0))
        bal_vic_after = evm.sget(tok_addr, mapping_slot(VICTIM, 0))
        actual_profit = bal_att_after - 10_000
        assert actual_profit == found_profit, f"Symbolic profit {found_profit} != ConcreteEVM profit {actual_profit}!"
        assert actual_profit >= 1_000 and bal_vic_after == 0
    finally:
        evm.restore(snap)

    print(
        f"  PASS ({(time.perf_counter() - t0)*1000:.1f}ms): Z3 synthesized 4-tx ERC-20 extraction "
        f"(net_profit=+{actual_profit} tokens, bit-exact on real MockERC20+ShareVault bytecode)!"
    )


# ============================================================================
# TEST 3: Cyborg Modular Math Summaries (`SpecSummaryRegistry` + Babylonian `sqrt`)
# ============================================================================

def test_3_cyborg_modular_spec_summary_sqrt() -> None:
    print("[TEST 3] Cyborg Modular Spec Summaries (Real Babylonian sqrt Loop -> O(1) 2-Line Spec)...")
    t0 = time.perf_counter()

    arts = compile_solidity({"BabylonianSqrtPool.sol": SOL_BABYLONIAN_SQRT_POOL})
    lib_art = arts["BabylonianMathLib"]
    pool_art = arts["SqrtPool"]

    DEPLOYER = 0xD00002
    ATTACKER = 0xA11CE

    evm = ConcreteEVM()
    lib_addr = evm.deploy_artifact(lib_art, DEPLOYER)
    pool_addr = evm.deploy_artifact(pool_art, DEPLOYER, [lib_addr])

    with tempfile.TemporaryDirectory(prefix="algevm_v10_spec_") as tmp:
        sess = NeuroSymbolicSession(
            {lib_addr: lib_art, pool_addr: pool_art},
            evm=evm,
            auto_hydrate_staticcalls=False,
            manifold_dir=tmp,
            role="seam_mathematician",
            agent_id="math-spec-01",
        )

        # (A) Negative test: a WRONG spec (`y*y == x`, forgetting floor truncation) MUST be refuted!
        wrong_spec = SymbolicSpecSummary(
            summary_id="sqrt_wrong",
            name="BabylonianMathLib.sqrt_wrong",
            arity=1,
            relation_bv=lambda ins, outs: [z3.ZeroExt(256, outs[0]) * z3.ZeroExt(256, outs[0]) == z3.ZeroExt(256, ins[0])],
        )
        wrong_cert = sess.certify_and_register_spec_summary(wrong_spec, lib_addr, "sqrt(uint256)")
        assert wrong_cert.status == "REFUTED_COUNTEREXAMPLE", f"Expected wrong spec refuted, got {wrong_cert.status}"
        assert not wrong_spec.certified

        # (B) Positive test: exact 2-line floor-sqrt spec (`y^2 <= x < (y+1)^2`) certifies across 25 boundary/255-bit vectors!
        sqrt_spec = SymbolicSpecSummary(
            summary_id="sqrt_exact",
            name="BabylonianMathLib.sqrt",
            arity=1,
            relation_bv=exact_sqrt_relation,
        )
        cert = sess.certify_and_register_spec_summary(sqrt_spec, lib_addr, "sqrt(uint256)")
        assert cert.status in ("CERTIFIED_CONCRETE_BATTERY", "CERTIFIED_CEGAR_AND_CONCRETE"), f"Cert failed: {cert}"
        assert sqrt_spec.certified and cert.samples_passed >= 20 and cert.receipt_id is not None

        # (C) Compose SqrtPool.mintLp(x, y) using the certified 2-line spec: ZERO loop truncation, solves large nonlinear x*y!
        traces = sess.compose(
            [{"target": pool_addr, "sig": "mintLp(uint256,uint256)", "caller": ATTACKER, "args": None}]
        )
        assert len(traces) >= 1
        # Verify the spec summary was actually intercepted into guards!
        tr = traces[0]
        assert any(g.kind == "spec_summary" for g in tr.all_guards), "Expected spec_summary guards in composed trace!"

        comp = BVToIntCompiler(wrap_arith=False)
        lp_final = comp.to_int(tr.storage_at(pool_addr, 1))
        prod_final = comp.to_int(tr.storage_at(pool_addr, 2))
        x_i = comp.to_int(tr.steps[0].args[0])
        y_i = comp.to_int(tr.steps[0].args[1])
        g_conds = [comp.to_bool(g.expr) for g in tr.all_guards]

        # Ask Z3 for a concrete large non-square mint where lp == 1337 and floor truncation remainder >= 2500!
        s = z3.Solver()
        s.set("timeout", 4000)
        s.add(
            *g_conds,
            *comp.extra_axioms(),
            x_i >= 100,
            y_i >= 100,
            lp_final == 1337,
            prod_final - lp_final * lp_final >= 2500,
        )
        assert s.check() == z3.sat, "Z3 failed to solve nonlinear SqrtPool query with SpecSummary!"
        m = s.model()
        txs = extract_concrete_txs_from_model(tr, m, comp)

        # Replay on REAL ConcreteEVM executing the REAL Babylonian while-loop bytecode!
        snap = evm.snapshot()
        try:
            res, exact, mismatches = replay_and_differential_check(
                evm, txs, trace=tr, model=m, compiler=comp, watch_slots=[(pool_addr, 1), (pool_addr, 2)], strict_match=True
            )
            assert exact and res[0].ok and evm.sget(pool_addr, 1) == 1337
            rem = evm.sget(pool_addr, 2) - 1337 * 1337
            assert rem >= 2500
        finally:
            evm.restore(snap)

    print(
        f"  PASS ({(time.perf_counter() - t0)*1000:.1f}ms): Certified 2-line sqrt spec ({cert.samples_passed} vectors), "
        f"solved nonlinear SqrtPool with 0 loop unrolling, bit-exact on real Babylonian loop (lp=1337, rem={rem})!"
    )


# ============================================================================
# TEST 4: Concolic Hot-Path Lifting + Storage-Loaded `DELEGATECALL` Resolution
# ============================================================================

def test_4_concolic_hot_path_and_delegatecall_resolution() -> None:
    print("[TEST 4] Concolic Hot-Path Lifting (256-Branch Router -> 1 Path) + Storage-Loaded DELEGATECALL...")
    t0 = time.perf_counter()

    arts = compile_solidity({"ConcolicDelegateRouter.sol": SOL_CONCOLIC_DELEGATE_ROUTER})
    strat_art = arts["CoreStrategy"]
    router_art = arts["BranchyRouter"]

    DEPLOYER = 0xD00003
    ATTACKER = 0xA11CE

    evm = ConcreteEVM()
    strat_addr = evm.deploy_artifact(strat_art, DEPLOYER)
    router_addr = evm.deploy_artifact(router_art, DEPLOYER, [strat_addr])

    # Run ONE concrete tx with `trace_branches=True` (`flags=0` -> all `else` branches, `bonusFlag=0`)
    cd_seed = abi_encode(router_art.selector_bytes("route(uint256,uint256)"), [0, 100])
    snap0 = evm.snapshot()
    seed_res = evm.tx(ATTACKER, router_addr, cd_seed, trace_branches=True)
    evm.restore(snap0)

    assert seed_res.ok, f"Seed concrete tx failed: {seed_res.revert_reason}"
    assert len(seed_res.branch_trace) >= 8, f"Expected >=8 recorded JUMPI branches, got {len(seed_res.branch_trace)}"
    assert len(seed_res.dynamic_targets) >= 1, "Expected dynamic DELEGATECALL target recorded!"

    # Lift concolically along the recorded trace + compose storage-loaded DELEGATECALL automatically!
    sess = NeuroSymbolicSession(
        {router_addr: router_art, strat_addr: strat_art},
        evm=evm,
        sym_kwargs={"max_paths": 8},
    )

    # (A) Concolic single-path hot-slice (no 256-path explosion!)
    t_conc = time.perf_counter()
    fs_conc = sess.lift_concolic(router_addr, "route(uint256,uint256)", seed_res)
    conc_ms = (time.perf_counter() - t_conc) * 1000.0
    assert len(fs_conc.success_paths) == 1, f"Expected exactly 1 concolic hot path, got {len(fs_conc.success_paths)}"
    assert fs_conc.truncated_paths == 0

    # (B) Compose through MultiContractStitcher with `concolic_branch_trace` + automatic storage-loaded DELEGATECALL!
    # Notice: `strategyImpl` sits in Router slot 0 (NOT hardcoded in bytecode); stitcher resolves it via `_resolve_storage_loaded_addr`!
    traces_normal = sess.compose(
        [
            {
                "target": router_addr,
                "sig": "route(uint256,uint256)",
                "caller": ATTACKER,
                "args": None,
                "concolic_branch_trace": seed_res.branch_trace,
            }
        ]
    )
    assert len(traces_normal) == 1
    tr_n = traces_normal[0]

    # Solve for `totalCredit == 500` along the concolic path and verify bit-exact on ConcreteEVM!
    comp_n = BVToIntCompiler(wrap_arith=False)
    cred_n = comp_n.to_int(tr_n.storage_at(router_addr, 1))
    s_n = z3.Solver()
    s_n.set("timeout", 3000)
    s_n.add(*[comp_n.to_bool(g.expr) for g in tr_n.all_guards], *comp_n.extra_axioms(), cred_n == 500)
    assert s_n.check() == z3.sat, "Failed to solve concolic DELEGATECALL trace!"
    m_n = s_n.model()
    txs_n = extract_concrete_txs_from_model(tr_n, m_n, comp_n)
    snap = evm.snapshot()
    try:
        r_n, exact_n, _ = replay_and_differential_check(
            evm, txs_n, trace=tr_n, model=m_n, compiler=comp_n, watch_slots=[(router_addr, 1)], strict_match=True
        )
        assert exact_n and r_n[0].ok and evm.sget(router_addr, 1) == 500
    finally:
        evm.restore(snap)

    # (C) Flip the 7th symbolic branch (`flags & 128`) -> discovers the `bonusFlag == 7` (2x multiplier!) adjacent branch!
    traces_flip = sess.compose(
        [
            {
                "target": router_addr,
                "sig": "route(uint256,uint256)",
                "caller": ATTACKER,
                "args": [None if False else z3.BitVec("fl_flip", 256), bv(100)],
                "concolic_branch_trace": seed_res.branch_trace,
                "concolic_flip_indices": {7},
            }
        ]
    )
    # Normal path with amount=100, flags=0 adds (2+4+6+8+10+12+14)=56 -> acc=156, bonus=0 -> credit=156.
    # Flipped bit 7 -> bonusFlag=7 -> credit = 2 * 156 = 312!
    found_bonus = False
    for tr_f in traces_flip:
        comp_f = BVToIntCompiler(wrap_arith=False)
        cred_f = comp_f.to_int(tr_f.storage_at(router_addr, 1))
        s_f = z3.Solver()
        s_f.set("timeout", 3000)
        s_f.add(*[comp_f.to_bool(g.expr) for g in tr_f.all_guards], *comp_f.extra_axioms(), cred_f == 312)
        if s_f.check() == z3.sat:
            m_f = s_f.model()
            txs_f = extract_concrete_txs_from_model(tr_f, m_f, comp_f)
            snap = evm.snapshot()
            try:
                r_f, exact_f, _ = replay_and_differential_check(
                    evm, txs_f, trace=tr_f, model=m_f, compiler=comp_f, watch_slots=[(router_addr, 1)], strict_match=True
                )
                if exact_f and r_f[0].ok and evm.sget(router_addr, 1) == 312:
                    found_bonus = True
                    break
            finally:
                evm.restore(snap)
    assert found_bonus, "Expected concolic guard flip to discover the 2x bonusFlag=7 DELEGATECALL branch (credit=312)!"

    print(
        f"  PASS ({(time.perf_counter() - t0)*1000:.1f}ms, concolic_lift={conc_ms:.1f}ms): "
        f"Concolic 1-path hot slice + guard flip (312) + storage-loaded DELEGATECALL verified bit-exact!"
    )


# ============================================================================
# TEST 5: Closed IC3/PDR `reach_or_strengthen_cti` + `len=2` Duplicate Batch Prober
# ============================================================================

def test_5_ic3_reachability_loop_and_duplicate_batch_prober() -> None:
    print("[TEST 5] Closed IC3/PDR Reachability Loop + len=2 Duplicate-Element Batch/Multicall Prober...")
    t0 = time.perf_counter()

    # ---- Part 5A: Closed IC3/PDR Reachability Loop ----
    arts_ic3 = compile_solidity({"IC3Ledgers.sol": SOL_IC3_LEDGERS})
    bug_art = arts_ic3["ReachableBugLedger"]
    safe_art = arts_ic3["SafeGuardedLedger"]

    DEPLOYER = 0xD00004
    evm = ConcreteEVM()
    bug_addr = evm.deploy_artifact(bug_art, DEPLOYER)
    safe_addr = evm.deploy_artifact(safe_art, DEPLOYER)

    sess = NeuroSymbolicSession({bug_addr: bug_art, safe_addr: safe_art}, evm=evm)
    sr = sess.stitcher.build_coupling_report(skip_abi_views=True)

    # 5A.1: ReachableBugLedger -> CTI on `writeDown`, IC3 loop proves REACHABLE in 2 txs `[borrow -> writeDown]`!
    bug_sums = [sess.lift_function(bug_addr, "borrow(uint256)"), sess.lift_function(bug_addr, "writeDown(uint256)")]
    ind_bug = sess.check_inductive_invariant(
        invariant_name="reserved_le_total",
        target_addr=bug_addr,
        summaries=bug_sums,
        invariant_int=lambda rd, _c: rd(1) <= rd(0),
        watch_slots=[0, 1],
        opening_storage={0: 0, 1: 0},
    )
    assert ind_bug.status == "CTI_FOUND" and len(ind_bug.ctis) >= 1
    ic3_bug = sess.reach_or_strengthen_cti(
        cti=ind_bug.ctis[0],
        seam_report=sr,
        target_addr=bug_addr,
        invariant_int=lambda rd, _c: rd(1) <= rd(0),
        watch_slots=[0, 1],
        opening_storage={0: 0, 1: 0},
        max_k=3,
    )
    assert ic3_bug.status == "REACHABLE_EXPLOIT_CONFIRMED", f"Expected REACHABLE_EXPLOIT_CONFIRMED, got {ic3_bug}"
    assert ic3_bug.concrete_verified and ic3_bug.k_steps == 2 and ic3_bug.post_slots[1] > ic3_bug.post_slots[0]

    # 5A.2: SafeGuardedLedger -> spurious CTI (`magicFlag == 999`), IC3 loop proves UNREACHABLE -> lemma strengthening hint!
    safe_sums = [sess.lift_function(safe_addr, "inc(uint256)")]
    ind_safe = sess.check_inductive_invariant(
        invariant_name="counter_le_100",
        target_addr=safe_addr,
        summaries=safe_sums,
        invariant_int=lambda rd, _c: rd(0) <= 100,
        watch_slots=[0, 1],
        opening_storage={0: 0, 1: 0},
    )
    assert ind_safe.status == "CTI_FOUND" and len(ind_safe.ctis) >= 1
    ic3_safe = sess.reach_or_strengthen_cti(
        cti=ind_safe.ctis[0],
        seam_report=sr,
        target_addr=safe_addr,
        invariant_int=lambda rd, _c: rd(0) <= 100,
        watch_slots=[0, 1],
        opening_storage={0: 0, 1: 0},
        max_k=3,
    )
    assert ic3_safe.status == "UNREACHABLE_AT_K_STRENGTHEN_LEMMA", f"Expected UNREACHABLE_AT_K_STRENGTHEN_LEMMA, got {ic3_safe}"
    assert "Strengthen I(S)" in ic3_safe.ic3_strengthening_lemma_hint

    # ---- Part 5B: len=2 Duplicate-Element Batch/Multicall Prober ----
    arts_batch = compile_solidity({"BatchDupVault.sol": SOL_BATCH_DUP_VAULT})
    batch_art = arts_batch["BatchRewardVault"]

    evm_b = ConcreteEVM()
    batch_addr = evm_b.deploy_artifact(batch_art, DEPLOYER)
    # Seed pending[42] = 1000
    assert evm_b.tx(DEPLOYER, batch_addr, abi_encode(batch_art.selector_bytes("seed(uint256,uint256)"), [42, 1_000])).ok

    sess_b = NeuroSymbolicSession({batch_addr: batch_art}, evm=evm_b)
    dup = sess_b.probe_batch_duplicates(
        batch_addr,
        "batchClaim(uint256[])",
        duplicate_objective=lambda tr, comp, _elems: comp.to_int(tr.storage_at(batch_addr, 0)) > 1_000,
        watch_slots=[(batch_addr, 0)],
    )
    assert dup["sat"] and dup["concrete_verified"], f"Duplicate batch prober failed: {dup}"
    assert dup["duplicate_element"] == 42

    # Double-check ConcreteEVM payout on the synthesized calldata
    snap = evm_b.snapshot()
    try:
        res_b = evm_b.tx(dup["txs"][0].caller, dup["txs"][0].target, dup["txs"][0].calldata)
        assert res_b.ok and evm_b.sget(batch_addr, 0) == 2_000
    finally:
        evm_b.restore(snap)

    print(
        f"  PASS ({(time.perf_counter() - t0)*1000:.1f}ms): IC3 confirmed reachable 2-tx exploit ({ic3_bug.function_sequence}) "
        f"& classified spurious CTI unreachable; len=2 Batch Prober synthesized [42, 42] double-claim (paid=2000) bit-exact!"
    )


def main() -> int:
    t0 = time.perf_counter()
    test_1_socratic_dialectic_and_anti_goodhart_gate()
    test_2_symbolic_token_ledger_world_physics()
    test_3_cyborg_modular_spec_summary_sqrt()
    test_4_concolic_hot_path_and_delegatecall_resolution()
    test_5_ic3_reachability_loop_and_duplicate_batch_prober()
    print(f"\nALL 5 CONTINUUM V10 CYBORG MOAT TESTS PASSED in {(time.perf_counter() - t0):.2f}s!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
