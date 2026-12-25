"""Continuum V11 / algevm v1.0 Apex Breakthrough Test Suite (`test_v11_apex_breakthrough.py`).

End-to-end verification on REAL compiled Solidity contracts + REAL Rust `revm` (`AnvilRevmBackend`) +
REAL offline `forge test --offline` + REAL `solc-0.8.28` `irOptimizedAst` Yul SSA IR +
4-Solver C++ SMT Portfolio (`Bitwuzla` + `cvc5` + `Z3` + `Yices2`) + ALL 4 Zero-Template
Mathematical Breakthrough Engines + V11 Anti-Bypass SHA-256 Receipt Gate:

  1. Real Rust `revm` (`ecrecover` 0x01 precompile + branch tracing) + 4-Solver SMT Portfolio + Auto Foundry PoC
  2. `solc --ir-optimized` Yul SSA JSON AST Lifter + Named `kind="yul_function"` SpecSummary (ZERO PCs!)
  3. E-Graph Modulo Polynomial Rings (EMT) + Auto Positive-Denominator Clearing on ERC-4626 & Division Towers
  4. Stoichiometric Conservation Kernel + Leave-One-Out Rank-Jump + Veronese-2 Quadratic AMM Rounding-Flip
  5. Conservation-Seeded Unbounded-k (k=6 + Safe Unbounded) Z3 GSpacer CHC + Karp Tropical Max-Plus + Farkas Cliff
  6. 2-Safety Differential Calculus (`D^2_f`, `[T_A, T_B]` value & front-run DoS, 1-wei cross-branch cliff) + V11 Gate
"""

from __future__ import annotations

from fractions import Fraction
from pathlib import Path
import tempfile
import z3

from algevm.cegar_reducer import NeuroSymbolicSession
from algevm.chc_spacer import (
    BytecodeGSpacerEngine,
    FarkasCliffEliminator,
    TropicalSpectralAccelerator,
)
from algevm.compiler import abi_encode, compile_solidity, keccak256
from algevm.diff_calculus import BytecodeDifferentialCalculusEngine
from algevm.egraph_ring import EGraphRing
from algevm.poc_exporter import ForgePocExporter
from algevm.receipts import ReceiptLedger, verify_v9_receipt_gate
from algevm.revm_backend import AnvilRevmBackend
from algevm.smt_portfolio import solve_portfolio
from algevm.spec_summaries import SpecSummaryRegistry, SymbolicSpecSummary, exact_sqrt_relation
from algevm.stitcher import MultiContractStitcher
from algevm.stoichiometry import StoichiometricKernelEngine
from algevm.types import ConcreteTx
from algevm.yul_lifter import YulSymbolicLifter


# ============================================================================
# Test 1: Real Rust `revm` (ecrecover precompile!) + 4-Solver Portfolio + ForgePoC
# ============================================================================

def test_01_real_rust_revm_ecrecover_portfolio_and_forge_poc() -> None:
    # Real Solidity contract invoking EVM precompile 0x01 (`ecrecover`), which a dummy Python EVM CANNOT run!
    src = """
    // SPDX-License-Identifier: MIT
    pragma solidity ^0.8.20;

    contract SigVault {
        address public signer;
        uint256 public unlockedCount;

        function unlockWithSig(bytes32 digest, uint8 v, bytes32 r, bytes32 s) external {
            address rec = ecrecover(digest, v, r, s);
            require(rec != address(0) && rec == signer, "BAD_SIG");
            unlockedCount += 1;
        }
    }
    """
    art = compile_solidity({"SigVault.sol": src}, include_yul_ir=False)["SigVault"]

    # Real secp256k1 signature generated with Anvil's default funded account #0 (0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266)
    # Using Foundry's known test key #0 signed digest via Anvil's `eth_sign` / deterministic ecrecover vector:
    # Standard known-valid secp256k1 test vector (Ethereum Yellow Paper / go-ethereum ecrecover vector):
    # privkey = 0x4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318
    # address = 0x2c7536E3605D9C16a7a3D7b1898e529396a65c23
    # Let's sign live via Anvil's unlocked account #0 (`eth_signTransaction` / `personal_sign`)? Even simpler & 100% deterministic:
    # Call Anvil's `eth_sign` on Anvil account #0 inside `AnvilRevmBackend`!
    with AnvilRevmBackend() as revm:
        vault_addr = 0x1111000000000000000000000000000000001111
        revm.install_artifact(art, vault_addr)

        # Obtain a 100% real ECDSA signature from Anvil's built-in test account #0 (offline local anvil!)
        acct0_hex = revm._rpc("eth_accounts", [])[0]
        acct0_int = int(acct0_hex, 16)
        raw_msg = keccak256(b"algevm-v11-revm-ecrecover-test")
        sig_hex = revm._rpc("eth_sign", [acct0_hex, "0x" + raw_msg.hex()])
        sig_bytes = bytes.fromhex(sig_hex.removeprefix("0x"))
        r_int = int.from_bytes(sig_bytes[0:32], "big")
        s_int = int.from_bytes(sig_bytes[32:64], "big")
        v_int = sig_bytes[64]
        if v_int < 27:
            v_int += 27
        # Ethereum eth_sign prefixes "\x19Ethereum Signed Message:\n32" + raw_msg
        digest = keccak256(b"\x19Ethereum Signed Message:\n32" + raw_msg)
        digest_int = int.from_bytes(digest, "big")

        # Seed slot 0 (`signer`) = acct0_int
        revm.sset(vault_addr, 0, acct0_int)
        cd = abi_encode(art.selector_bytes("unlockWithSig(bytes32,uint8,bytes32,bytes32)"), [digest_int, v_int, r_int, s_int])

        # Execute on REAL Rust `revm` with `trace_branches=True`!
        res = revm.tx(0xA11CE, vault_addr, cd, trace_branches=True)
        assert res.ok, f"ecrecover tx failed on real Rust revm: {res.revert_reason}"
        assert revm.sget(vault_addr, 1) == 1, f"expected unlockedCount == 1, got {revm.sget(vault_addr, 1)}"
        assert (vault_addr, 1) in res.storage_diffs and res.storage_diffs[(vault_addr, 1)] == (0, 1)
        assert len(res.branch_trace) > 0, "Expected real JUMPI branch skeleton from Rust revm structLogs!"

        # Export & verify a zero-dependency offline Foundry `.t.sol` PoC executing that exact ecrecover tx!
        tx_witness = ConcreteTx(caller=0xA11CE, target=vault_addr, calldata=cd, label="unlockWithSig_ecrecover")
        poc = ForgePocExporter.export_and_verify(
            title="sigvault_ecrecover",
            contracts={vault_addr: art},
            opening_storage={vault_addr: {0: acct0_int}},
            txs=[tx_witness],
            slot_assertions=[(vault_addr, 1, "==", 1)],
        )
        assert poc.passed, f"Offline forge test failed: {poc.stdout}\n{poc.stderr}"
        assert len(poc.poc_sha256) == 64

    # Verify 4-Solver Native SMT Portfolio (Bitwuzla + cvc5 + Z3 + Yices2)
    x, y = z3.BitVecs("x y", 256)
    pr_bv = solve_portfolio(
        [z3.UGT(x, 100), z3.UGT(y, 100), (x * y) == z3.BitVecVal(101 * 103, 256), z3.ULT(x, 1000), z3.ULT(y, 1000)],
        logic="QF_BV",
        timeout_ms=5000,
    )
    assert pr_bv.status == "sat", f"QF_BV portfolio failed: {pr_bv}"
    assert pr_bv.winner in ("bitwuzla", "cvc5", "z3", "yices2")

    a, b = z3.Ints("a b")
    pr_nia = solve_portfolio([a > 10, b > 10, a * b == 300, a > b], logic="QF_NIA", timeout_ms=5000)
    assert pr_nia.status == "sat", f"QF_NIA portfolio failed: {pr_nia}"
    assert pr_nia.winner in ("cvc5", "z3")
    print(
        f"[PASS] Test 1: Real Rust revm ecrecover (branches={len(res.branch_trace)}), "
        f"ForgePocExporter PASS ({poc.elapsed_ms:.0f}ms), Portfolio winners BV={pr_bv.winner} NIA={pr_nia.winner}"
    )


# ============================================================================
# Test 2: `solc` Yul SSA JSON AST Lifter + Named `kind="yul_function"` SpecSummary
# ============================================================================

def test_02_yul_ssa_ir_lifter_and_named_yul_spec_summary() -> None:
    src = """
    // SPDX-License-Identifier: MIT
    pragma solidity ^0.8.20;

    contract BabylonianSqrtVault {
        uint256 public lastShares;

        function _sqrt(uint256 y) internal pure returns (uint256 z) {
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

        function depositSqrt(uint256 x) external returns (uint256 shares) {
            require(x > 0 && x < 1e30, "RANGE");
            shares = _sqrt(x);
            lastShares = shares;
        }

        function previewSqrt(uint256 x) external pure returns (uint256) {
            return _sqrt(x);
        }
    }
    """
    art = compile_solidity({"BabylonianSqrtVault.sol": src}, include_yul_ir=True)["BabylonianSqrtVault"]
    assert art.yul_ir_ast is not None, "Expected solc irOptimizedAst JSON!"

    # Register named Yul function SpecSummary (`kind="yul_function"`, ZERO fragile PCs!)
    reg = SpecSummaryRegistry(
        [
            SymbolicSpecSummary(
                summary_id="yul_sqrt",
                name="fun_sqrt",
                arity=1,
                relation_bv=exact_sqrt_relation,
                kind="yul_function",
                description="Exact 2-inequality floor(sqrt(y)) spec intercepting Yul fun_sqrt by name!",
            )
        ]
    )

    lifter = YulSymbolicLifter(max_paths=16, max_loop_unroll=4)
    vault_addr = 0x2222000000000000000000000000000000002222
    fs = lifter.lift_function(art, "depositSqrt(uint256)", fixed_address=vault_addr, spec_registry=reg)
    assert len(fs.success_paths) >= 1, "YulSymbolicLifter produced 0 success paths!"
    ps = fs.success_paths[0]
    assert not ps.loop_truncated, "Named Yul SpecSummary should eliminate Babylonian loop truncation completely!"
    assert any(g.kind == "spec_summary" for g in ps.guards), "Expected Yul SpecSummary guard injected!"

    # Solve in Z3 for an exact `x` whose `lastShares == 12345` (would require ~15+ Babylonian loop iterations without SpecSummary!)
    s = z3.Solver()
    s.set("timeout", 5000)
    post_shares = z3.Select(ps.storage_out, z3.BitVecVal(0, 256))
    s.add(ps.path_cond, post_shares == z3.BitVecVal(12345, 256))
    assert s.check() == z3.sat, "Z3 failed to solve depositSqrt(x) == 12345 via Yul SpecSummary!"
    m = s.model()
    x_val = m.eval(ps.arg_syms[0], model_completion=True).as_long()
    assert 12345 * 12345 <= x_val < 12346 * 12346

    # Bit-exact verification against REAL Rust `revm`!
    with AnvilRevmBackend() as revm:
        revm.install_artifact(art, vault_addr)
        cd = abi_encode(art.selector_bytes("depositSqrt(uint256)"), [x_val])
        res = revm.tx(0xA11CE, vault_addr, cd)
        assert res.ok
        assert revm.sget(vault_addr, 0) == 12345
    print(f"[PASS] Test 2: Yul SSA IR Lifter + Named `yul_function` SpecSummary solved x={x_val} -> sqrt=12345 bit-exact on revm!")


# ============================================================================
# Test 3: E-Graph Modulo Polynomial Rings (EMT) on ERC-4626 & Division Towers
# ============================================================================

def test_03_egraph_modulo_polynomial_rings_erc4626_and_towers() -> None:
    a, T, S = z3.Ints("a T S")

    # 3a. Sound floor-down ERC-4626 roundtrip: RAW un-cleared degree-3 nested division!
    s_sound = (a * S) / T
    out_sound = (s_sound * (T + a)) / (S + s_sound)
    rep_sound = EGraphRing.extract_closed_form_residual(out_sound, a, positive_exprs=[a, T, S])
    assert rep_sound.proven_sign == "NON_POSITIVE", f"Expected NON_POSITIVE on sound ERC-4626, got {rep_sound}"
    assert rep_sound.cleared_denominator_z3 is not None

    # 3b. Buggy ceil-up ERC-4626 deposit: `(a*S + T - 1) / T` -> exposes positive leak `T - 1 - r1 - r2`!
    s_buggy = (a * S + T - 1) / T
    out_buggy = (s_buggy * (T + a)) / (S + s_buggy)
    rep_buggy = EGraphRing.extract_closed_form_residual(out_buggy, a, positive_exprs=[a, T, S])
    assert rep_buggy.proven_sign == "UNKNOWN", f"Buggy ceil-up ERC-4626 should NOT be NON_POSITIVE: {rep_buggy}"
    # Confirm Z3 immediately finds positive rounding leak on the simplified linear residual!
    s_leak = z3.Solver()
    s_leak.add(a >= 1, T >= 10, S >= 1, *rep_buggy.remainder_axioms, *rep_buggy.positivity_assumptions, rep_buggy.simplified_z3 > 0)
    assert s_leak.check() == z3.sat

    # 3c. Division-tower collapse: `floor(floor(x / 1000) / 1000) == floor(x / 1000000)`!
    x = z3.Int("x")
    rep_tower = EGraphRing.extract_closed_form_residual((x / 1000) / 1000, x / 1_000_000, nonneg_exprs=[x])
    assert rep_tower.is_exact_zero and rep_tower.proven_sign == "ZERO", f"Division tower failed: {rep_tower}"

    # 3d. Exact monomial GCD WAD-scale cancellation: `floor((a * WAD) / (T * WAD)) == floor(a / T)`!
    W = z3.IntVal(10**18)
    rep_gcd = EGraphRing.extract_closed_form_residual((a * W) / (T * W), a / T, positive_exprs=[a, T])
    assert rep_gcd.is_exact_zero and rep_gcd.proven_sign == "ZERO", f"Scale GCD cancellation failed: {rep_gcd}"

    print(
        f"[PASS] Test 3: EMT EGraphRing proved raw ERC-4626 sound ({rep_sound.simplified_z3} <= 0 in {rep_sound.elapsed_ms:.1f}ms), "
        f"isolated buggy ceil leak ({rep_buggy.simplified_z3}), & collapsed div-tower/GCD to exact 0!"
    )


# ============================================================================
# Test 4: Stoichiometric Conservation Kernel + Leave-One-Out + Veronese-2 AMM
# ============================================================================

def test_04_stoichiometric_kernel_leave_one_out_and_veronese2_amm() -> None:
    # 4a. 4-Variable + Mapping-Sum Coupled Treasury with 1 asymmetric balance-sheet breaker
    src_tr = """
    // SPDX-License-Identifier: MIT
    pragma solidity ^0.8.20;

    contract TreasuryLedger {
        uint256 public vaultCash;
        uint256 public userDeposits;
        uint256 public protocolFees;
        uint256 public pendingClaims;
        mapping(address => uint256) public userBal;

        function deposit(uint256 amt) external {
            vaultCash += amt;
            userDeposits += amt;
            userBal[msg.sender] += amt;
        }
        function queueClaim(uint256 amt) external {
            require(userBal[msg.sender] >= amt && userDeposits >= amt);
            userBal[msg.sender] -= amt;
            userDeposits -= amt;
            pendingClaims += amt;
        }
        function collectFee(uint256 f) external {
            require(pendingClaims >= f);
            pendingClaims -= f;
            protocolFees += f;
        }
        function emergencySlash(uint256 amt) external {
            require(vaultCash >= amt);
            vaultCash -= amt;
        }
    }
    """
    art_tr = compile_solidity({"TreasuryLedger.sol": src_tr}, include_yul_ir=False)["TreasuryLedger"]
    tr_addr = 0x4444000000000000000000000000000000004444
    st_tr = MultiContractStitcher({tr_addr: art_tr})
    sr_tr = st_tr.build_coupling_report(skip_abi_views=True)
    rep_tr = StoichiometricKernelEngine.discover_conservation_and_broken_symmetries(sr_tr, contracts={tr_addr: art_tr})

    # Must auto-discover the mapping-sum law `userDeposits - sum(userBal) == const`
    assert any(
        "userDeposits" in l.equation_str and "sum(" in l.equation_str and l.z3_inductively_certified
        for l in rep_tr.linear_laws
    ), f"Missing mapping-sum conservation law: {rep_tr.linear_laws}"

    # Must pinpoint `emergencySlash` via Leave-One-Out rank jump breaking the 4-variable balance sheet!
    slash_breaks = [
        b for b in rep_tr.broken_symmetries if "emergencySlash" in b.breaker_function and b.rank_jump >= 1
    ]
    assert slash_breaks, f"Expected Leave-One-Out rank-jump alert for emergencySlash, got {rep_tr.broken_symmetries}"
    eq_4var = slash_breaks[0].law.equation_str
    for tok in ("vaultCash", "userDeposits", "protocolFees", "pendingClaims"):
        assert tok in eq_4var, f"Expected 4-var law containing {tok}, got {eq_4var}"

    # 4b. Veronese-2 Constant-Product AMM: discovers `r0 * r1 == const (rational)` & flags buggy ceil swap!
    src_amm = """
    // SPDX-License-Identifier: MIT
    pragma solidity ^0.8.20;

    contract ConstantProductAMM {
        uint256 public r0;
        uint256 public r1;

        function swap0to1Floor(uint256 dx) external {
            require(dx > 0 && r0 > 0 && r1 > 0);
            uint256 dy = (dx * r1) / (r0 + dx);
            require(dy > 0 && dy < r1);
            r0 += dx;
            r1 -= dy;
        }
        function swap1to0BuggyCeil(uint256 dy) external {
            require(dy > 0 && r0 > 0 && r1 > 0);
            uint256 dx = (dy * r0 + r1 + dy - 1) / (r1 + dy);
            require(dx > 0 && dx < r0);
            r1 += dy;
            r0 -= dx;
        }
    }
    """
    art_amm = compile_solidity({"ConstantProductAMM.sol": src_amm}, include_yul_ir=False)["ConstantProductAMM"]
    amm_addr = 0x4445000000000000000000000000000000004445
    st_amm = MultiContractStitcher({amm_addr: art_amm})
    sr_amm = st_amm.build_coupling_report(skip_abi_views=True)
    rep_amm = StoichiometricKernelEngine.discover_conservation_and_broken_symmetries(sr_amm, contracts={amm_addr: art_amm})

    assert any("r0*ConstantProductAMM.r1" in q.equation_str for q in rep_amm.quadratic_laws), f"Expected r0*r1 law: {rep_amm.quadratic_laws}"
    amm_breaks = [b for b in rep_amm.broken_symmetries if "swap1to0BuggyCeil" in b.breaker_function]
    assert amm_breaks, f"Expected Veronese-2 rounding-flip alert on swap1to0BuggyCeil: {rep_amm.broken_symmetries}"

    print(
        f"[PASS] Test 4: Stoichiometry auto-discovered 4-var law `{eq_4var}` broken by emergencySlash "
        f"AND Veronese-2 AMM law `r0*r1 == const` broken by swap1to0BuggyCeil!"
    )


# ============================================================================
# Test 5: Conservation-Seeded GSpacer Unbounded-k (k=6 + Safe) + Tropical + Farkas
# ============================================================================

def test_05_gspacer_unbounded_k6_tropical_karp_and_farkas_cliff() -> None:
    # 5a. Depth-6 exploit (past V9/V10 k<=4 ceiling!) synthesized from real bytecode & verified on Rust revm!
    src_k6 = """
    // SPDX-License-Identifier: MIT
    pragma solidity ^0.8.20;

    contract SixStepVault {
        uint256 public stepCount;
        uint256 public vaultCash;
        uint256 public liability;

        function charge() external {
            require(stepCount < 5);
            stepCount += 1;
        }
        function drainOnceCharged() external {
            require(stepCount == 5 && vaultCash >= 100);
            vaultCash -= 100;
        }
    }
    """
    art_k6 = compile_solidity({"SixStepVault.sol": src_k6}, include_yul_ir=False)["SixStepVault"]
    k6_addr = 0x5555000000000000000000000000000000005555
    with AnvilRevmBackend() as revm:
        revm.install_artifact(art_k6, k6_addr)
        eng = BytecodeGSpacerEngine(art_k6, address=k6_addr, evm=revm)
        r_bug = eng.verify_unbounded(
            slot_indices=[0, 1, 2],
            init_pred=lambda s: [s[0] == 0, s[1] == 100, s[2] == 100],
            bad_pred=lambda s: s[1] < s[2],
        )
        assert r_bug.status == "COUNTEREXAMPLE_VERIFIED", f"GSpacer failed on k=6 vault: {r_bug}"
        assert r_bug.depth_k == 6, f"Expected exact depth_k=6, got {r_bug.depth_k}"
        assert r_bug.concrete_verified
        assert r_bug.function_sequence == ["charge()"] * 5 + ["drainOnceCharged()"]

    # 5b. Patched SafeSixStepVault -> conservation-seeded GSpacer proves UNBOUNDED safety for ALL k in N!
    src_safe = """
    // SPDX-License-Identifier: MIT
    pragma solidity ^0.8.20;

    contract SafeSixStepVault {
        uint256 public stepCount;
        uint256 public vaultCash;
        uint256 public liability;

        function charge() external {
            require(stepCount < 5);
            stepCount += 1;
        }
        function repayOnceCharged() external {
            require(stepCount == 5 && vaultCash >= 100 && liability >= 100);
            vaultCash -= 100;
            liability -= 100;
        }
    }
    """
    art_safe = compile_solidity({"SafeSixStepVault.sol": src_safe}, include_yul_ir=False)["SafeSixStepVault"]
    safe_addr = 0x5556000000000000000000000000000000005556
    sr_safe = MultiContractStitcher({safe_addr: art_safe}).build_coupling_report(skip_abi_views=True)
    sto_safe = StoichiometricKernelEngine.discover_conservation_and_broken_symmetries(sr_safe, contracts={safe_addr: art_safe})
    r_safe = BytecodeGSpacerEngine(art_safe, address=safe_addr).verify_unbounded(
        slot_indices=[0, 1, 2],
        init_pred=lambda s: [s[0] == 0, s[1] == 100, s[2] == 100],
        bad_pred=lambda s: s[1] < s[2],
        stoichiometry_report=sto_safe,
    )
    assert r_safe.status == "INDUCTIVELY_SAFE_UNBOUNDED", f"Expected unbounded safety proof: {r_safe}"
    assert r_safe.vacuity_verified
    assert r_safe.conservation_laws_seeded >= 1, "Expected Stoichiometry conservation law seeded into GSpacer!"

    # 5c. Exact-Rational Karp Tropical Max-Plus: arbitrage cycle vs certified Lyapunov barrier!
    arb = TropicalSpectralAccelerator.solve_multiplicative_arbitrage(
        ["USDC", "WETH", "WBTC"],
        [
            ("USDC", "WETH", Fraction(1, 2000), "usdc_weth"),
            ("WETH", "WBTC", Fraction(1, 20), "weth_wbtc"),
            ("WBTC", "USDC", Fraction(40500, 1), "wbtc_usdc"),
        ],
    )
    assert arb.status == "POSITIVE_CYCLE_FOUND" and arb.cycle_product_ratio == Fraction(81, 80)

    lyap = TropicalSpectralAccelerator.solve_multiplicative_arbitrage(
        ["USDC", "WETH", "WBTC"],
        [
            ("USDC", "WETH", Fraction(997, 2_000_000), "usdc_weth_fee"),
            ("WETH", "WBTC", Fraction(997, 20_000), "weth_wbtc_fee"),
            ("WBTC", "USDC", Fraction(39500, 1), "wbtc_usdc_fee"),
        ],
    )
    assert lyap.status == "LYAPUNOV_CERTIFIED_IMPOSSIBLE" and lyap.lyapunov_verified

    # 5d. Quantifier-Free Farkas Dual on 2D multi-argument exit deadlock (`u1 + u2 >= minRepay /\ u1 <= c1 /\ u2 <= c2`)
    min_repay, cap1, cap2 = z3.Ints("min_repay cap1 cap2")
    fark = FarkasCliffEliminator.synthesize_universal_deadlock(
        state_vars=[min_repay, cap1, cap2],
        state_domain=[min_repay >= 100, cap1 >= 0, cap2 >= 0, cap1 <= 40, cap2 <= 40],
        G_matrix=[
            [-z3.IntVal(1), -z3.IntVal(1)],  # -u1 - u2 <= -min_repay
            [z3.IntVal(1), z3.IntVal(0)],    # u1 <= cap1
            [z3.IntVal(0), z3.IntVal(1)],    # u2 <= cap2
        ],
        h_vector=[-min_repay, cap1, cap2],
        nonneg_u=True,
    )
    assert fark.status == "UNIVERSAL_DEADLOCK_CERTIFIED" and fark.independently_verified_unsat

    print(
        f"[PASS] Test 5: GSpacer synthesized k=6 revm-verified exploit + proved unbounded safe "
        f"(seeded={r_safe.conservation_laws_seeded}), Tropical arb={arb.cycle_product_ratio}/Lyapunov OK, Farkas 2D deadlock certified!"
    )


# ============================================================================
# Test 6: 2-Safety Differential Calculus (`D^2_f`, `[A,B]`, 1-Wei Cliff) + V11 Gate
# ============================================================================

def test_06_differential_calculus_and_v11_strict_receipt_gate() -> None:
    src = """
    // SPDX-License-Identifier: MIT
    pragma solidity ^0.8.20;

    contract DiffLab {
        uint256 public totalFees;
        uint256 public poolCap;
        uint256 public deposited;
        uint256 public rewardRate;
        uint256 public lastClaimed;

        function depositWithFloorFee(uint256 amt) external {
            require(amt > 0 && amt <= 10000);
            uint256 fee = (amt * 5) / 100;
            totalFees += fee;
            deposited += amt;
        }
        function fillCap(uint256 amt) external {
            require(amt > 0 && deposited + amt <= poolCap);
            deposited += amt;
        }
        function boostRate() external {
            rewardRate += 10;
        }
        function claimReward() external {
            lastClaimed = rewardRate;
        }
        function tieredFee(uint256 amt) external returns (uint256 fee) {
            require(amt > 0 && amt <= 100000);
            if (amt <= 1000) {
                fee = amt / 100;
            } else {
                fee = (amt * 20) / 100;
            }
            totalFees += fee;
        }
    }
    """
    art = compile_solidity({"DiffLab.sol": src}, include_yul_ir=False)["DiffLab"]
    addr = 0x6666000000000000000000000000000000006666

    with tempfile.TemporaryDirectory(prefix="algevm_v11_gate_") as tmp_dir:
        m_dir = Path(tmp_dir)
        # First verify `--strict-v11` BLOCKS a manifold with zero V11 formal receipts!
        pre_ledger = ReceiptLedger(m_dir, role="stage0_compiler", agent_id="stage0-01")
        pre_ledger.emit("triage", {"seams": 1})
        pre_ledger.emit("lift", {"success_paths": 2}, role="seam_mathematician", agent_id="math-01")
        pre_ledger.emit("desync", {"alert_count": 0}, role="desync_inductor", agent_id="ind-01")
        pre_ledger.emit("cegar", {"status": "BYTECODE_FAITHFUL", "vacuity_verified": True}, role="seam_mathematician", agent_id="math-01")
        gate_missing_v11 = verify_v9_receipt_gate(m_dir, require_v11_formal=True)
        assert not gate_missing_v11.passed
        assert any(v["code"] == "V11_MISSING_ALGEBRAIC_BREAKTHROUGH" for v in gate_missing_v11.violations)

        # Now run all 4 Differential Calculus operators via NeuroSymbolicSession on REAL Rust revm!
        with AnvilRevmBackend() as revm:
            revm.install_artifact(art, addr)
            revm.sset(addr, 1, 100)  # poolCap = 100
            revm.sset(addr, 3, 5)    # rewardRate = 5

            sess = NeuroSymbolicSession(
                {addr: art},
                evm=revm,
                manifold_dir=m_dir,
                role="seam_mathematician",
                agent_id="math-01",
            )

            # 6a. Super-additivity fee-bypass splitting `D^2_f`
            sup = sess.probe_superadditivity(
                target=addr,
                sig="depositWithFloorFee(uint256)",
                observable_int=lambda tr, c: c.to_int(z3.Select(tr.final_storage[addr], z3.BitVecVal(0, 256))),
                eval_concrete_obs=lambda e, rs: e.sget(addr, 0),
                direction="world2_lt_world1",
                min_delta=1,
            )
            assert sup.status == "ANOMALY_VERIFIED" and sup.dual_world_verified
            assert sup.world2_observable < sup.world1_observable

            # 6b. Lie Bracket Value Commutator `[boostRate, claimReward]`
            comm = sess.probe_lie_commutator(
                step_a={"target": addr, "sig": "boostRate()"},
                step_b={"target": addr, "sig": "claimReward()"},
                mode="value",
                observable_int=lambda tr, c: c.to_int(z3.Select(tr.final_storage[addr], z3.BitVecVal(4, 256))),
                eval_concrete_obs=lambda e, rs: e.sget(addr, 4),
                min_delta=1,
            )
            assert comm.status == "ANOMALY_VERIFIED" and comm.dual_world_verified
            assert comm.world1_observable == 15 and comm.world2_observable == 5

            # 6c. Front-Run Feasibility-Asymmetry DoS `[fillCap, fillCap]`
            dos = sess.probe_lie_commutator(
                step_a={"target": addr, "sig": "fillCap(uint256)"},
                step_b={"target": addr, "sig": "fillCap(uint256)"},
                mode="feasibility_dos",
            )
            assert dos.status == "ANOMALY_VERIFIED" and dos.dual_world_verified
            assert [r.ok for r in dos.world1_results] == [True]
            assert [r.ok for r in dos.world2_results] == [True, False]

            # 6d. Exact 1-Wei Cross-Branch Discontinuity Cliff (`u=1000 -> u+1=1001`, fee `10 -> 200`)
            cliff = sess.probe_discrete_cliffs(
                target=addr,
                sig="tieredFee(uint256)",
                observable_int=lambda tr, c: c.to_int(z3.Select(tr.final_storage[addr], z3.BitVecVal(0, 256))),
                eval_concrete_obs=lambda e, rs: e.sget(addr, 0),
                mode="cliff",
                input_step=1,
                cliff_threshold=100,
            )
            assert cliff.status == "ANOMALY_VERIFIED" and cliff.dual_world_verified
            assert cliff.world1_observable == 10 and cliff.world2_observable == 200 and cliff.delta_observable == 190

        # Verify `--strict-v11` now PASSES with 0 violations!
        gate_ok = verify_v9_receipt_gate(m_dir, require_v11_formal=True)
        assert gate_ok.passed, f"Expected V11 strict gate PASS, got {gate_ok}"
        assert gate_ok.counts_by_kind.get("diff_calculus", 0) == 4

    print(
        f"[PASS] Test 6: All 4 Differential Calculus operators verified dual-world on real Rust revm "
        f"(superadd {sup.world1_observable}->{sup.world2_observable}, comm 15vs5, frontrun-DoS, 1-wei cliff 10->200) "
        f"& V11 strict receipt gate enforced!"
    )


if __name__ == "__main__":
    test_01_real_rust_revm_ecrecover_portfolio_and_forge_poc()
    test_02_yul_ssa_ir_lifter_and_named_yul_spec_summary()
    test_03_egraph_modulo_polynomial_rings_erc4626_and_towers()
    test_04_stoichiometric_kernel_leave_one_out_and_veronese2_amm()
    test_05_gspacer_unbounded_k6_tropical_karp_and_farkas_cliff()
    test_06_differential_calculus_and_v11_strict_receipt_gate()
    print("\nALL 6 CONTINUUM V11 / ALGEVM v1.0 APEX BREAKTHROUGH TESTS PASSED!")
