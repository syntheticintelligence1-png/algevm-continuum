"""General EVM World-Physics Symbolic Token & Conservation Ledger (`token_ledger.py`).

CRITICAL DESIGN PHILOSOPHY (ZERO BUG-CLASS OVER-SPECIFICATION):
This module is NOT a pattern detector or bug-template library. It models the exact
**conservation physics of the EVM multi-token world** (`ERC-20` + native ETH) as first-class
symbolic Z3 arrays inside `MultiContractStitcher`:
  - Every registered token `T` maintains a symbolic balance map `B[T]: Address -> uint256`
    and `totalSupply[T]: uint256` (plus optional real-world token semantics such as decimals,
    fee-on-transfer bps, or non-bool legacy `transfer` return data like USDT).
  - Standard ERC-20 `CALL`/`STATICCALL` invocations (`balanceOf`, `totalSupply`, `transfer`,
    `transferFrom`, `approve`, `allowance`, `decimals`) are handled symbolically in O(1)
    WITHOUT exploding path count on SafeERC20 wrappers or freezing `balanceOf(pool)` to a
    stale constant!
  - Because `B[T][actor]` is threaded continuously across EVERY step of a `k`-tx sequence
    (including arbitrary permissionless actor `ERC20.transfer` steps and arbitrary bounded
    initial actor capital `K >= 0` with net-value conservation `ΔV_actor = Σ w_T (B_n[T][a] - B_0[T][a])`),
    the Socratic AI Mathematician + Z3 can discover **completely novel, arbitrary-mechanism**
    value-extraction sequences purely from EVM conservation physics!
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import z3

from algevm.compiler import keccak256
from algevm.sym_evm import BV0, BV1, BV256, bv, simp_bv
from algevm.types import GuardTag, MASK160, MASK256


def _sel4(sig: str) -> str:
    return keccak256(sig.encode("utf-8"))[:4].hex()


SEL_BALANCE_OF = _sel4("balanceOf(address)")
SEL_TOTAL_SUPPLY = _sel4("totalSupply()")
SEL_TRANSFER = _sel4("transfer(address,uint256)")
SEL_TRANSFER_FROM = _sel4("transferFrom(address,address,uint256)")
SEL_APPROVE = _sel4("approve(address,uint256)")
SEL_ALLOWANCE = _sel4("allowance(address,address)")
SEL_DECIMALS = _sel4("decimals()")


@dataclass
class SymbolicTokenSpec:
    """Pure world-physics specification of one ERC-20 token (zero bug assumptions)."""

    address: int
    symbol: str
    decimals: int = 18
    unit_weight: int = 1                # Relative valuation weight (e.g., USD * 10^6 per base unit or normalized scalar)
    initial_balances: dict[int, int] = field(default_factory=dict)
    initial_total_supply: int | None = None
    fee_on_transfer_bps: int = 0        # Optional real-world FoT semantics (0 for standard ERC-20)
    returns_bool: bool = True           # False for legacy USDT-style void transfer/transferFrom
    default_zero: bool = False          # If False, uninitialized holders are symbolic non-negative balances


class SymbolicTokenLedger:
    """First-class symbolic ERC-20 balance sheet threaded across stitched EVM transactions.

    Lives alongside `world_storage` inside `MultiContractStitcher` (keyed by synthetic negative
    address keys `-(token_addr + 1)` inside `world_storage` so Z3 state threading across branches,
    reentrancy hooks, and multi-tx `compose_sequence` is 100% automatic and branch-isolated!).
    """

    def __init__(self, tokens: list[SymbolicTokenSpec] | None = None) -> None:
        self.tokens: dict[int, SymbolicTokenSpec] = {}
        self.by_symbol: dict[str, int] = {}
        for t in tokens or []:
            self.register(t)

    def register(self, spec: SymbolicTokenSpec) -> None:
        addr = spec.address & MASK160
        spec.address = addr
        self.tokens[addr] = spec
        self.by_symbol[spec.symbol] = addr

    @staticmethod
    def bal_world_key(token_addr: int) -> int:
        """Reserved negative key in `world_storage` holding `Array(BV256, BV256)` of `token.balances`."""
        return -((token_addr & MASK160) * 2 + 1)

    @staticmethod
    def sup_world_key(token_addr: int) -> int:
        """Reserved negative key in `world_storage` holding 1-slot `totalSupply` array (`slot 0`)."""
        return -((token_addr & MASK160) * 2 + 2)

    def build_initial_world_entries(
        self,
        *,
        overrides: dict[int, dict[int, int | z3.BitVecRef]] | None = None,
    ) -> dict[int, z3.ArrayRef]:
        """Construct initial Z3 balance & supply arrays for every registered token."""
        out: dict[int, z3.ArrayRef] = {}
        for t_addr, spec in self.tokens.items():
            bal_arr: z3.ArrayRef = (
                z3.K(BV256, BV0)
                if spec.default_zero
                else z3.Array(f"TokBal_{spec.symbol}", BV256, BV256)
            )
            for holder, amount in spec.initial_balances.items():
                bal_arr = z3.Store(bal_arr, bv(holder & MASK160), bv(amount))
            if overrides and t_addr in overrides:
                for holder, val in overrides[t_addr].items():
                    bal_arr = z3.Store(
                        bal_arr,
                        bv(holder & MASK160),
                        bv(val) if isinstance(val, int) else val,
                    )
            out[self.bal_world_key(t_addr)] = bal_arr

            sup_arr: z3.ArrayRef = z3.Array(f"TokSup_{spec.symbol}", BV256, BV256)
            if spec.initial_total_supply is not None:
                sup_arr = z3.Store(sup_arr, BV0, bv(spec.initial_total_supply))
            elif spec.initial_balances and spec.default_zero:
                sup_arr = z3.Store(sup_arr, BV0, bv(sum(spec.initial_balances.values())))
            out[self.sup_world_key(t_addr)] = sup_arr
        return out

    def balance_of_bv(self, world_storage: dict[int, z3.ArrayRef], token: int | str, holder: int | z3.BitVecRef) -> z3.BitVecRef:
        t_addr = self.by_symbol[token] if isinstance(token, str) else (token & MASK160)
        h_bv = bv(holder & MASK160) if isinstance(holder, int) else simp_bv(holder & bv(MASK160))
        arr = world_storage[self.bal_world_key(t_addr)]
        return simp_bv(z3.Select(arr, h_bv))

    def total_supply_bv(self, world_storage: dict[int, z3.ArrayRef], token: int | str) -> z3.BitVecRef:
        t_addr = self.by_symbol[token] if isinstance(token, str) else (token & MASK160)
        arr = world_storage[self.sup_world_key(t_addr)]
        return simp_bv(z3.Select(arr, BV0))

    def net_actor_value_delta_int(
        self,
        trace: Any,
        comp: Any,
        actor: int | z3.BitVecRef,
        *,
        weights: dict[int | str, int] | None = None,
    ) -> z3.ArithRef:
        """Exact conservation-grounded net economic change `Σ_T w_T * (B_final[T][actor] - B_init[T][actor])`.

        Subsumes zero-capital attacks, bounded-capital attacks, flash-borrowed capital (since any
        borrowed & repaid principal cancels to 0 in `B_final - B_init`!), and cross-token arbitrage
        WITHOUT hard-coding any bug class!
        """
        total: z3.ArithRef = z3.IntVal(0)
        for t_addr, spec in self.tokens.items():
            w = spec.unit_weight
            if weights is not None:
                if t_addr in weights:
                    w = weights[t_addr]
                elif spec.symbol in weights:
                    w = weights[spec.symbol]
            if w == 0:
                continue
            b_init = comp.to_int(self.balance_of_bv(trace.initial_storage, t_addr, actor))
            b_final = comp.to_int(self.balance_of_bv(trace.final_storage, t_addr, actor))
            total = total + z3.IntVal(w) * (b_final - b_init)
        return total

    def handle_external_call(
        self,
        st: Any,
        rec: Any,
        *,
        caller_addr: int,
        step_prefix: str,
        resolved_target: int | None = None,
    ) -> tuple[z3.BitVecRef, list[z3.BitVecRef], z3.BitVecRef] | None:
        """Intercept an EVM `CALL`/`STATICCALL` to a registered ERC-20 token and execute its
        exact symbolic conservation law on `st.world_storage` in O(1)."""
        from algevm.sym_evm import as_int

        t_int = resolved_target if resolved_target is not None else as_int(rec.target)
        if t_int is None:
            return None
        t_addr = t_int & MASK160
        spec = self.tokens.get(t_addr)
        if spec is None or not isinstance(rec.selector, str):
            return None

        sel = rec.selector.lower().removeprefix("0x")
        bkey = self.bal_world_key(t_addr)
        skey = self.sup_world_key(t_addr)
        if bkey not in st.world_storage:
            init_e = self.build_initial_world_entries()
            st.world_storage.setdefault(bkey, init_e[bkey])
            st.world_storage.setdefault(skey, init_e[skey])

        bal_arr = st.world_storage[bkey]
        sup_arr = st.world_storage[skey]

        if sel == SEL_BALANCE_OF and len(rec.args) >= 1:
            who = simp_bv(rec.args[0] & bv(MASK160))
            val = simp_bv(z3.Select(bal_arr, who))
            return (BV1, [val], bv(32))

        if sel == SEL_TOTAL_SUPPLY:
            return (BV1, [simp_bv(z3.Select(sup_arr, BV0))], bv(32))

        if sel == SEL_DECIMALS:
            return (BV1, [bv(spec.decimals)], bv(32))

        if sel == SEL_ALLOWANCE:
            # Permissive allowance (max uint256) unless modeled explicitly
            return (BV1, [bv(MASK256)], bv(32))

        if sel == SEL_APPROVE:
            return (BV1, [BV1] if spec.returns_bool else [], bv(32 if spec.returns_bool else 0))

        if sel in (SEL_TRANSFER, SEL_TRANSFER_FROM):
            if rec.opcode == "STATICCALL":
                return (BV0, [], BV0)
            if sel == SEL_TRANSFER and len(rec.args) >= 2:
                src = bv(caller_addr & MASK160)
                dst = simp_bv(rec.args[0] & bv(MASK160))
                amt = rec.args[1]
            elif sel == SEL_TRANSFER_FROM and len(rec.args) >= 3:
                src = simp_bv(rec.args[0] & bv(MASK160))
                dst = simp_bv(rec.args[1] & bv(MASK160))
                amt = rec.args[2]
            else:
                return None

            src_bal = simp_bv(z3.Select(bal_arr, src))
            # Exact ERC-20 solvency guard: `src_bal >= amt`
            st.guards.append(
                GuardTag(
                    tag_id=f"{step_prefix}_tok_{spec.symbol}_c{rec.ordinal}_bal",
                    contract=f"ERC20:{spec.symbol}",
                    selector=sel,
                    pc=rec.pc,
                    kind="require",
                    branch_taken=True,
                    expr=z3.UGE(src_bal, amt),
                    source_loc=f"ERC20({spec.symbol}).{sel}",
                    revert_hint="ERC20: insufficient balance",
                )
            )
            # Exact conservation update (correctly handles self-transfer `src == dst` via sequential Store!)
            after_sub = z3.Store(bal_arr, src, simp_bv(src_bal - amt))
            recv_amt = (
                simp_bv(amt - z3.UDiv(amt * bv(spec.fee_on_transfer_bps), bv(10_000)))
                if spec.fee_on_transfer_bps > 0
                else amt
            )
            dst_bal_after_sub = simp_bv(z3.Select(after_sub, dst))
            st.guards.append(
                GuardTag(
                    tag_id=f"{step_prefix}_tok_{spec.symbol}_c{rec.ordinal}_ovf",
                    contract=f"ERC20:{spec.symbol}",
                    selector=sel,
                    pc=rec.pc,
                    kind="overflow",
                    branch_taken=True,
                    expr=z3.UGE(simp_bv(dst_bal_after_sub + recv_amt), dst_bal_after_sub),
                    source_loc=f"ERC20({spec.symbol}).{sel}",
                    revert_hint="ERC20: balance overflow",
                )
            )
            st.world_storage[bkey] = z3.Store(after_sub, dst, simp_bv(dst_bal_after_sub + recv_amt))
            return (BV1, [BV1] if spec.returns_bool else [], bv(32 if spec.returns_bool else 0))

        return None

    def apply_direct_transfer_step(
        self,
        world_storage: dict[int, z3.ArrayRef],
        *,
        token: int | str,
        sender: z3.BitVecRef,
        recipient: z3.BitVecRef,
        amount: z3.BitVecRef,
        step_prefix: str,
    ) -> tuple[dict[int, z3.ArrayRef], list[GuardTag]]:
        """Execute a first-class top-level ERC-20 `transfer(recipient, amount)` step inside
        `MultiContractStitcher.compose_sequence` (pure EVM world action — lets Z3 synthesize
        arbitrary token movements including direct transfers, balance skews, or capital routing!)."""
        t_addr = self.by_symbol[token] if isinstance(token, str) else (token & MASK160)
        spec = self.tokens[t_addr]
        bkey = self.bal_world_key(t_addr)
        new_world = dict(world_storage)
        bal_arr = new_world[bkey]

        src = simp_bv(sender & bv(MASK160))
        dst = simp_bv(recipient & bv(MASK160))
        src_bal = simp_bv(z3.Select(bal_arr, src))

        guards = [
            GuardTag(
                tag_id=f"{step_prefix}_tok_{spec.symbol}_bal",
                contract=f"ERC20:{spec.symbol}",
                selector=SEL_TRANSFER,
                pc=0,
                kind="require",
                branch_taken=True,
                expr=z3.UGE(src_bal, amount),
                source_loc=f"ERC20({spec.symbol}).transfer",
                revert_hint="ERC20: insufficient balance",
            )
        ]
        after_sub = z3.Store(bal_arr, src, simp_bv(src_bal - amount))
        recv_amt = (
            simp_bv(amount - z3.UDiv(amount * bv(spec.fee_on_transfer_bps), bv(10_000)))
            if spec.fee_on_transfer_bps > 0
            else amount
        )
        dst_bal_after_sub = simp_bv(z3.Select(after_sub, dst))
        guards.append(
            GuardTag(
                tag_id=f"{step_prefix}_tok_{spec.symbol}_ovf",
                contract=f"ERC20:{spec.symbol}",
                selector=SEL_TRANSFER,
                pc=0,
                kind="overflow",
                branch_taken=True,
                expr=z3.UGE(simp_bv(dst_bal_after_sub + recv_amt), dst_bal_after_sub),
                source_loc=f"ERC20({spec.symbol}).transfer",
                revert_hint="ERC20: balance overflow",
            )
        )
        new_world[bkey] = z3.Store(after_sub, dst, simp_bv(dst_bal_after_sub + recv_amt))
        return new_world, guards
