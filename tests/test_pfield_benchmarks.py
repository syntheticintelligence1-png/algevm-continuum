"""
Regression & Ground-Truth Benchmark Tests for `algevm.pfield`
(Global Micro-Perturbation Field & Holonomy Engine integrated into algevm).
"""

import os
import sys
import time

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import z3
from algevm.pfield import (
    AnvilManifold,
    DualField,
    DualProgram,
    FieldTensorEngine,
)


def test_1_balancer_v2_micro_perturbation_cliff():
    WAD = 10**18

    def exact_out_swap(f: DualField, st: dict, inp: dict) -> dict:
        bx, by, rate_y = st["bx"], st["by"], st["rate_y"]
        dy = inp["dy"]
        f.require(dy > 0, "dy>0")
        f.require(dy < by, "dy<by")
        vy = f.div_down(by * rate_y, f.const(WAD), "upscale_by")
        dy_up = f.div_down(dy * rate_y, f.const(WAD), "upscale_dy_bug")
        f.require(dy_up < vy, "dy_up<vy")
        dx_in = f.div_up(bx * dy_up, vy - dy_up, "calc_dx_in")
        return {"bx": bx + dx_in, "by": by - dy, "rate_y": rate_y, "dx_in": dx_in}

    def phi_invariant_loss(f: DualField, pre: dict, post: dict, inp: dict):
        return pre["bx"] * pre["by"] - post["bx"] * post["by"]

    def domain(solver: z3.Solver, s: dict, u: dict):
        solver.add(s["bx"] >= 10, s["bx"] <= 10**9)
        solver.add(s["by"] >= 5, s["by"] <= 10**6)
        solver.add(s["rate_y"] == 1_173_456_789_123_456_789)
        solver.add(u["dy"] >= 1, u["dy"] < s["by"])

    prog = DualProgram(
        name="BalancerV2_ExactOut_UpscaleDown",
        state_vars=["bx", "by", "rate_y"],
        input_vars=["dy"],
        transition_fn=exact_out_swap,
        phi_fn=phi_invariant_loss,
        domain_fn=domain,
    )

    t0 = time.time()
    res = prog.solve_defect_sign_flip(prefer_small_denom=True, timeout_ms=5000)
    dt = (time.time() - t0) * 1000
    assert res.status == "SIGN_FLIP_FOUND"
    assert res.defect_delta is not None and res.defect_delta > 0
    print(f"[PASS] test_1a Defect Tensor ({dt:.1f}ms): {res.notes}")

    def act_buy_y(f: DualField, st: dict, inp: dict):
        post = exact_out_swap(f, st, inp)
        cost = post["dx_in"] - f.div_down(inp["dy"] * st["rate_y"], f.const(WAD), "val_dy")
        return {"bx": post["bx"], "by": post["by"], "rate_y": st["rate_y"]}, cost

    def act_sell_y(f: DualField, st: dict, inp: dict):
        bx, by, rate_y = st["bx"], st["by"], st["rate_y"]
        dy_in = inp["dy"]
        vy = f.div_down(by * rate_y, f.const(WAD), "rev_vy")
        dy_up = f.div_down(dy_in * rate_y, f.const(WAD), "rev_dy")
        dx_out = f.div_down(bx * dy_up, vy + dy_up, "rev_dx_out")
        cost = f.div_down(dy_in * rate_y, f.const(WAD), "rev_val_dy") - dx_out
        return {"bx": bx - dx_out, "by": by + dy_in, "rate_y": rate_y}, cost

    eng = FieldTensorEngine(
        protocol_name="BalancerV2_Model",
        state_vars=["bx", "by", "rate_y"],
        actions={"buy_y": act_buy_y, "sell_y": act_sell_y},
        observables={"K_invariant": lambda f, s: s["bx"] * s["by"]},
    )
    hyst = eng.scan_hysteresis_tensor(
        regimes={"deformed_small_balance": {"bx": 10_000_000, "by": 20, "rate_y": 1_173_456_789_123_456_789}},
        reversible_pairs=[("buy_y<->sell_y", "buy_y", "sell_y", lambda d, s: {"dy": d}, lambda d, s0, sm: {"dy": d})],
        scales=[1, 2, 3, 5, 7],
        n_steps_horizons=(10, 50, 200),
    )
    draining = [h for h in hyst if h.drifted_coords.get("obs:K_invariant", 0) < 0]
    assert len(draining) > 0
    print(f"[PASS] test_1b Hysteresis Ratchet: {len(draining)} draining regimes detected")


def test_2_micro_split_super_additivity():
    def withdraw_with_floor_fee(f: DualField, st: dict, inp: dict) -> dict:
        bal = st["vault_bal"]
        x = inp["x"]
        f.require(x > 0 and x <= bal if f.mode != "Z3" else z3.And(x > 0, x <= bal), "bounds")
        fee = f.div_down(x * f.const(30), f.const(10_000), "fee_floor")
        payout = x - fee
        return {"vault_bal": bal - payout, "payout": payout}

    prog = DualProgram(
        name="FloorFeeVault_MicroSplit",
        state_vars=["vault_bal"],
        input_vars=["x"],
        transition_fn=withdraw_with_floor_fee,
        phi_fn=lambda f, pre, post, inp: post["payout"],
    )
    res = prog.optimize_micro_split(base_state={"vault_bal": 100_000}, split_input_var="x", total_X=33_300, max_steps=150)
    assert res.is_super_additive and res.super_additive_gain == 99
    print(f"[PASS] test_2 Micro-Split: +{res.super_additive_gain} ({res.gain_bps:.2f} bps)")


def test_3_commutator_and_deferred_holonomy():
    def act_a(f: DualField, st: dict, inp: dict):
        x = inp["x"]
        f.require(x > 0, "x>0")
        return {"C": st["C"], "D": st["D"] + x, "vouchers": st["vouchers"]}, -x

    def act_b(f: DualField, st: dict, inp: dict):
        bonus = f.div_down(st["D"], f.const(10), "transient_bonus")
        return {"C": st["C"], "D": st["D"], "vouchers": st["vouchers"] + bonus}, -bonus

    def act_c(f: DualField, st: dict, inp: dict):
        x = inp["x"]
        f.require(x <= st["D"], "repay<=D")
        return {"C": st["C"], "D": st["D"] - x, "vouchers": st["vouchers"]}, x

    eng = FieldTensorEngine(
        protocol_name="EVC_Deferred_Model",
        state_vars=["C", "D", "vouchers"],
        actions={"borrow": act_a, "read_transient": act_b, "repay": act_c},
        observables={"vouchers": lambda f, s: s["vouchers"]},
        domain_fn=lambda solver, s: solver.add(s["C"] == 1000, s["D"] == 0, s["vouchers"] == 0),
    )
    cb = eng.solve_commutator_symbolic("borrow", "read_transient", ["x"], [], objective_obs="vouchers")
    assert cb is not None and cb.state_commutator.get("vouchers", 0) != 0
    hc = eng.solve_holonomy_cycle(
        name="EVC_Transient_Holonomy",
        sequence=[("borrow", ["x"]), ("read_transient", []), ("repay", ["x"])],
        extra_constraints_fn=lambda solver, states, inps, ng: solver.add(states[0]["D"] == 0, states[-1]["D"] == 0, ng > 0),
    )
    assert hc.status == "POSITIVE_HOLONOMY" and hc.net_wealth_gain > 0
    print(f"[PASS] test_3 Lie-Bracket & Deferred Holonomy: dW={hc.net_wealth_gain}")


def test_4_top_level_algevm_exports_and_anvil():
    import algevm
    assert tuple(int(x) for x in algevm.__version__.split(".")) >= (3, 3, 0)
    for sym in ("DualField", "DualProgram", "FieldTensorEngine", "AnvilManifold", "ReachabilityTunneler"):
        assert getattr(algevm, sym) is not None
    with AnvilManifold(fork_url=None, port=18553) as m:
        snap = m.snapshot()
        alice = "0x000000000000000000000000000000000000A11c"
        bob = "0x000000000000000000000000000000000000B0b0"
        m.set_balance(alice, 10**19)
        diff = m.send_tx_with_diff(alice, bob, "0x", value=10**18, trace_storage=True)
        assert diff.success and diff.gas_used == 21000
        assert m.revert(snap)
    print("[PASS] test_4 top-level algevm exports + AnvilManifold")


if __name__ == "__main__":
    test_1_balancer_v2_micro_perturbation_cliff()
    test_2_micro_split_super_additivity()
    test_3_commutator_and_deferred_holonomy()
    test_4_top_level_algevm_exports_and_anvil()
    print("\nALL algevm.pfield TESTS PASSED!")
