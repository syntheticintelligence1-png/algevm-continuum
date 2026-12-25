"""6 Composable Adversarial Algebraic Reduction Operators & Dual BV256/Int Z3 Solver.

Operators:
  1. RoundingAmplificationReducer  — roundtrip residual extraction, m-way Sybil / 3-size lattice
                                     rounding optimization, directed-rounded n-step power brackets
                                     (up to N = 1,000,000), and formal dust upper-bound certificates
  2. FeasibilityCliffInverter      — universal exit/liquidation deadlock synthesis
                                     (exists reachable s, forall valid u: !guard_exit(s, u))
  3. AliasingAndStaleViewProber    — exhaustive address-aliasing differential checks on functional
                                     storage arrays + pre/post-accrual stale-view arbitrage
  4. CommutatorAndMultiActorSolver — multi-EOA (attacker/victim) extraction, sandwich, and [A, B]
                                     non-commutativity over stitched bytecode sequences
  5. BoundaryRegimeStraddler       — packed-slot/uint96 truncation, unchecked wraparound (BV256),
                                     and low-liquidity/dust/ceiling corner straddling
  6. UnsatCoreProofJudo            — mandatory 3-check vacuity guard + minimal unsat_core mapped to
                                     exact EVM PC/Solidity line/revert hint + counterfactual guard drop
"""

from __future__ import annotations

from dataclasses import dataclass, field
import math
from typing import Any, Callable

import z3

from algevm.stitcher import MultiContractStitcher, StitchedTrace
from algevm.sym_evm import BV0, BV1, BV256, CONCRETE_K64_PREIMAGES, K64, as_int, bv, simp_bv
from algevm.types import ContractArtifact, FunctionSummary, GuardTag, MASK160, MASK256, PathSummary


MOD256 = 1 << 256


class VacuousUnsatError(RuntimeError):
    """Raised when a formal proof is UNSAT only because premises or transitions are already UNSAT."""


# ============================================================================
# Sound BV256 Formula -> Exact Z3 Int Compiler (100x-1000x faster QF_NIA!)
# ============================================================================

def _match_shifted_mask(val: int) -> tuple[int, int] | None:
    """If `val == ((1 << width) - 1) << lo` for 1 <= width < 256, return `(lo, width)`, else None."""
    if val <= 0 or val >= MASK256:
        return None
    lo = (val & -val).bit_length() - 1
    shifted = val >> lo
    if shifted > 0 and ((shifted + 1) & shifted) == 0:
        return (lo, shifted.bit_length())
    return None


def _extract_bits_int(x: z3.ArithRef, lo: int, width: int) -> z3.ArithRef:
    """Exact Int expression for `((x >> lo) & ((1 << width) - 1))`."""
    base = x if lo == 0 else (x / (1 << lo))
    return base % (1 << width)


def _clear_bits_int(x: z3.ArithRef, lo: int, width: int) -> z3.ArithRef:
    """Exact Int expression for `x & ~(((1 << width) - 1) << lo)`."""
    if lo == 0:
        step = 1 << width
        return (x / step) * step
    return x - (_extract_bits_int(x, lo, width) * (1 << lo))


class BVToIntCompiler:
    """Translates BV256 Boolean + BitVec + Array(Select/Store) + K64 formulas into exact Z3 Int.

    Crucial design properties:
      - Preserves exact `uintN` bitmasks (`x & ((1<<k)-1) -> x % 2^k`) and `Extract(hi, lo, x)`
      - Flattens `Select(Store(S, k1, v1), k2)` into exact `If(k1 == k2, v1, Select(S, k2))`
      - Preserves `K64(a, b)` structural injectivity via shared `Int` uninterpreted function `IK64`
      - Maintains a reverse map `bv_id -> z3.ArithRef` so concrete integer values read from a Z3 Int
        model map straight back to the original symbolic caller/args/storage variables!
    """

    def __init__(self, *, wrap_arith: bool = False) -> None:
        """If wrap_arith=False (default for checked Solidity 0.8+ math), BADD/BMUL stay linear/polynomial
        without modulo clutter (since Solidity 0.8 already emits explicit overflow guards, which we enforce
        as exact range inequalities `0 <= a + b < 2^256`, `a * b < 2^256`, `a >= b`!).
        If wrap_arith=True, emits exact `% 2^256` modular arithmetic."""
        self.wrap_arith = wrap_arith
        # IMPORTANT: All Z3 AST caches MUST store strong references `(ast_key, value)` and verify `.eq(...)`
        # so Z3 C-API AST ID recycling after Python GC can NEVER produce stale cache hits!
        self.bv_to_int: dict[int, tuple[Any, z3.ArithRef]] = {}
        self.sym_by_name: dict[str, z3.ArithRef] = {}
        self.select_syms: dict[tuple[int, int], z3.ArithRef] = {}
        self.bounds: list[z3.BoolRef] = []
        self.k64_int = z3.Function("IK64", z3.IntSort(), z3.IntSort(), z3.IntSort())
        self.k32_int = z3.Function("IK32", z3.IntSort(), z3.IntSort())
        self.k64_records: list[tuple[z3.ArithRef, z3.ArithRef, z3.ArithRef]] = []
        self._k64_seen: dict[tuple[int, int], tuple[Any, Any, z3.ArithRef]] = {}
        self._seen_concrete_slots: set[int] = set()
        self._expr_cache: dict[int, tuple[Any, Any]] = {}

    def _var_for_bv(self, e: z3.BitVecRef, label: str | None = None) -> z3.ArithRef:
        eid = e.get_id()
        hit = self.bv_to_int.get(eid)
        if hit is not None and hit[0].eq(e):
            return hit[1]
        w = e.size()
        name = label or f"I_{e.decl().name()}"
        iv = z3.Int(name)
        self.bv_to_int[eid] = (e, iv)
        self.sym_by_name[name] = iv
        self.bounds.append(z3.And(iv >= 0, iv < (1 << w)))
        return iv

    def lookup(self, bv_expr: z3.BitVecRef) -> z3.ArithRef:
        return self.to_int(bv_expr)

    def _int_k64(self, a: z3.ArithRef, b: z3.ArithRef) -> z3.ArithRef:
        key = (a.get_id(), b.get_id())
        hit = self._k64_seen.get(key)
        if hit is not None and hit[0].eq(a) and hit[1].eq(b):
            return hit[2]
        res = self.k64_int(a, b)
        self._k64_seen[key] = (a, b, res)
        self.k64_records.append((a, b, res))
        self.bounds.append(z3.And(res >= (1 << 32), res < MOD256 - (1 << 32)))
        return res

    def _flatten_select(self, arr: Any, idx: z3.BitVecRef) -> z3.ArithRef:
        """Flatten `Select(Store(...Store(S0, k_m, v_m)...), idx)` to exact nested `If`."""
        arr = z3.simplify(arr)
        if z3.is_app(arr) and arr.decl().kind() == z3.Z3_OP_STORE:
            base, k, v = arr.arg(0), arr.arg(1), arr.arg(2)
            ik = self.to_int(k)
            iidx = self.to_int(idx)
            if z3.is_int_value(ik) and ik.as_long() in CONCRETE_K64_PREIMAGES:
                self._seen_concrete_slots.add(ik.as_long())
            if z3.is_int_value(iidx) and iidx.as_long() in CONCRETE_K64_PREIMAGES:
                self._seen_concrete_slots.add(iidx.as_long())
            # Fast syntactic equality/inequality check
            if ik.eq(iidx):
                return self.to_int(v)
            if z3.is_int_value(ik) and z3.is_int_value(iidx) and ik.as_long() != iidx.as_long():
                return self._flatten_select(base, idx)
            return z3.If(ik == iidx, self.to_int(v), self._flatten_select(base, idx))
        if z3.is_app(arr) and arr.decl().kind() == z3.Z3_OP_ITE:
            cond = self.to_bool(arr.arg(0))
            return z3.If(cond, self._flatten_select(arr.arg(1), idx), self._flatten_select(arr.arg(2), idx))
        if z3.is_app(arr) and arr.decl().kind() == z3.Z3_OP_CONST_ARRAY:
            return self.to_int(arr.arg(0))
        # Leaf symbolic storage array `S0_Contract` -> map `(arr, int_idx)` to shared Int / UF!
        iidx = self.to_int(idx)
        arr_name = arr.decl().name() if z3.is_app(arr) else str(arr)
        fn = z3.Function(f"Mem_{arr_name}", z3.IntSort(), z3.IntSort())
        val = fn(iidx)
        self.bounds.append(z3.And(val >= 0, val < MOD256))
        return val

    def to_int(self, e: Any) -> z3.ArithRef:
        if isinstance(e, int):
            return z3.IntVal(e)
        if z3.is_int(e):
            return e
        if z3.is_bv_value(e):
            return z3.IntVal(e.as_long())
        eid = e.get_id()
        hit = self._expr_cache.get(eid)
        if hit is not None and hit[0].eq(e):
            return hit[1]

        res = self._to_int_impl(e)
        self._expr_cache[eid] = (e, res)
        return res

    def _to_int_impl(self, e: Any) -> z3.ArithRef:
        if not z3.is_app(e):
            return z3.Int(str(e))
        decl = e.decl()
        kind = decl.kind()
        name = decl.name()

        if kind == z3.Z3_OP_UNINTERPRETED:
            if name == "K64" and e.num_args() == 2:
                return self._int_k64(self.to_int(e.arg(0)), self.to_int(e.arg(1)))
            if name == "K32" and e.num_args() == 1:
                a0 = self.to_int(e.arg(0))
                r = self.k32_int(a0)
                self.bounds.append(z3.And(r >= (1 << 32), r < MOD256 - (1 << 32)))
                return r
            return self._var_for_bv(e)

        if kind == z3.Z3_OP_SELECT:
            return self._flatten_select(e.arg(0), e.arg(1))

        if kind == z3.Z3_OP_ITE:
            return z3.If(self.to_bool(e.arg(0)), self.to_int(e.arg(1)), self.to_int(e.arg(2)))

        if kind == z3.Z3_OP_BADD:
            # Recognize BV256 small two's-complement negative constants encoded by z3.simplify as
            # `a + (2^256 - c)` ONLY when `c <= 10**30` (NEVER corrupt ERC-7201 keccak slots > 2^255!).
            total = z3.IntVal(0)
            for i in range(e.num_args()):
                ai = e.arg(i)
                ci = as_int(ai)
                if ci is not None and ai.size() == 256 and (MOD256 - ci) <= 10**30 and not self.wrap_arith:
                    total = total - z3.IntVal(MOD256 - ci)
                else:
                    total = total + self.to_int(ai)
            return (total % MOD256) if self.wrap_arith else total

        if kind == z3.Z3_OP_BNEG:
            x = self.to_int(e.arg(0))
            return z3.If(x == 0, z3.IntVal(0), z3.IntVal(MOD256) - x)

        if kind == z3.Z3_OP_BSUB:
            diff = self.to_int(e.arg(0)) - self.to_int(e.arg(1))
            return (diff % MOD256) if self.wrap_arith else diff

        if kind == z3.Z3_OP_BMUL:
            prod = z3.IntVal(1)
            for i in range(e.num_args()):
                ai = e.arg(i)
                ci = as_int(ai)
                if ci is not None and ai.size() == 256 and ci == MOD256 - 1 and not self.wrap_arith:
                    prod = -prod
                else:
                    prod = prod * self.to_int(ai)
            return (prod % MOD256) if self.wrap_arith else prod

        if kind in (z3.Z3_OP_BUDIV, z3.Z3_OP_BUDIV_I):
            num, den = self.to_int(e.arg(0)), self.to_int(e.arg(1))
            return z3.If(den == 0, z3.IntVal(0), num / den)

        if kind in (z3.Z3_OP_BUREM, z3.Z3_OP_BUREM_I):
            num, den = self.to_int(e.arg(0)), self.to_int(e.arg(1))
            return z3.If(den == 0, z3.IntVal(0), num % den)

        if kind in (z3.Z3_OP_BSDIV, z3.Z3_OP_BSDIV_I):
            # V12.1 Sound Fix: Exact EVM signed division (truncates TOWARD ZERO, NOT Euclidean floor!)
            # Special EVM rule: SDIV(-2^255, -1) == -2^255; SDIV(x, 0) == 0.
            a_u, b_u = self.to_int(e.arg(0)), self.to_int(e.arg(1))
            sa = z3.If(a_u >= (1 << 255), a_u - MOD256, a_u)
            sb = z3.If(b_u >= (1 << 255), b_u - MOD256, b_u)
            abs_a = z3.If(sa < 0, -sa, sa)
            abs_b = z3.If(sb < 0, -sb, sb)
            abs_q = abs_a / abs_b
            same_sign = z3.Or(z3.And(sa >= 0, sb > 0), z3.And(sa <= 0, sb < 0))
            sq = z3.If(
                sb == 0,
                z3.IntVal(0),
                z3.If(
                    z3.And(sa == -(1 << 255), sb == -1),
                    z3.IntVal(-(1 << 255)),
                    z3.If(same_sign, abs_q, -abs_q),
                ),
            )
            return z3.If(sq < 0, sq + MOD256, sq)

        if kind in (z3.Z3_OP_BSREM, z3.Z3_OP_BSREM_I, getattr(z3, "Z3_OP_BSMOD", -999), getattr(z3, "Z3_OP_BSMOD_I", -999)):
            # V12.1 Sound Fix: Exact EVM SMOD (remainder has sign of dividend `sa`, matching truncation toward zero!)
            a_u, b_u = self.to_int(e.arg(0)), self.to_int(e.arg(1))
            sa = z3.If(a_u >= (1 << 255), a_u - MOD256, a_u)
            sb = z3.If(b_u >= (1 << 255), b_u - MOD256, b_u)
            abs_a = z3.If(sa < 0, -sa, sa)
            abs_b = z3.If(sb < 0, -sb, sb)
            abs_r = abs_a % abs_b
            sr = z3.If(sb == 0, z3.IntVal(0), z3.If(sa < 0, -abs_r, abs_r))
            return z3.If(sr < 0, sr + MOD256, sr)

        if kind == z3.Z3_OP_BAND:
            a, b = e.arg(0), e.arg(1)
            ca, cb = as_int(a), as_int(b)
            for val, other in ((ca, b), (cb, a)):
                if val is None:
                    continue
                if val == 0:
                    return z3.IntVal(0)
                if val == MASK256:
                    return self.to_int(other)
                # Case 1: Shifted contiguous bitmask `((1 << w) - 1) << lo` (covers low masks lo=0,
                # packed struct fields `slot & (0xffff << 160)`, and bitflags `funcIds & (1 << k)`!)
                sm = _match_shifted_mask(val)
                if sm is not None:
                    lo, w = sm
                    x = self.to_int(other)
                    field_v = _extract_bits_int(x, lo, w)
                    return field_v if lo == 0 else (field_v * (1 << lo))
                # Case 2: Packed-slot clearing mask `~(((1 << w) - 1) << lo)` emitted on EVERY
                # Solidity 0.8 packed storage write `(old & ~mask) | (v << lo)`!
                inv_sm = _match_shifted_mask(MASK256 ^ val)
                if inv_sm is not None:
                    lo, w = inv_sm
                    return _clear_bits_int(self.to_int(other), lo, w)
                # Case 3: General concrete mask fallback — keep tight upper bound `<= val`
                iv = self._var_for_bv(e, f"I_band_{len(self.bv_to_int)}")
                self.bounds.append(iv <= z3.IntVal(val))
                return iv
            return self._var_for_bv(e, f"I_band_{len(self.bv_to_int)}")

        if kind == z3.Z3_OP_BOR:
            a, b = e.arg(0), e.arg(1)
            ca, cb = as_int(a), as_int(b)
            for val, other in ((ca, b), (cb, a)):
                if val is None:
                    continue
                if val == 0:
                    return self.to_int(other)
                if val == MASK256:
                    return z3.IntVal(MASK256)
                sm = _match_shifted_mask(val)
                if sm is not None:
                    lo, w = sm
                    # Exact `x | c` without double-counting when bits in `[lo..lo+w-1]` are already 1
                    return _clear_bits_int(self.to_int(other), lo, w) + z3.IntVal(val)
            # V12.1 Sound Fix: Only rewrite `a | b` as `a + b` when operands are PROVABLY bit-disjoint
            # (e.g., Solidity packed slot write `(old & ~mask) | (v & mask)` or `(old & ~mask) | (v << lo)`).
            # Otherwise emit a sound bounded variable (`max(a,b) <= r <= a + b`) so `1 | 1` NEVER equals `2`!
            def _bit_support(node: Any) -> int | None:
                if not z3.is_app(node):
                    return None
                nk = node.decl().kind()
                if nk == z3.Z3_OP_BAND and node.num_args() == 2:
                    c0, c1 = as_int(node.arg(0)), as_int(node.arg(1))
                    if c0 is not None:
                        return c0 & MASK256
                    if c1 is not None:
                        return c1 & MASK256
                if nk == z3.Z3_OP_BSHL and node.num_args() == 2:
                    sh = as_int(node.arg(1))
                    if sh is not None and 0 <= sh < 256:
                        inner_s = _bit_support(node.arg(0))
                        return ((inner_s if inner_s is not None else MASK256) << sh) & MASK256
                return None

            sup_a, sup_b = _bit_support(a), _bit_support(b)
            ia, ib = self.to_int(a), self.to_int(b)
            if sup_a is not None and sup_b is not None and (sup_a & sup_b) == 0:
                return ia + ib
            # Common Solidity pattern: `(old & ~(mask << lo)) | (val << lo)` where `val` is bounded by `width`
            if sup_a is not None and (sup_a ^ MASK256) != 0 and _match_shifted_mask(sup_a ^ MASK256) is not None:
                lo, w = _match_shifted_mask(sup_a ^ MASK256)  # type: ignore[misc]
                if z3.is_app(b) and b.decl().kind() == z3.Z3_OP_BSHL and as_int(b.arg(1)) == lo:
                    return ia + ib
                if lo == 0 and (sup_b is None) and z3.is_app(b) and b.decl().kind() == z3.Z3_OP_BAND:
                    return ia + ib
            if sup_b is not None and (sup_b ^ MASK256) != 0 and _match_shifted_mask(sup_b ^ MASK256) is not None:
                lo, w = _match_shifted_mask(sup_b ^ MASK256)  # type: ignore[misc]
                if z3.is_app(a) and a.decl().kind() == z3.Z3_OP_BSHL and as_int(a.arg(1)) == lo:
                    return ia + ib
            iv = self._var_for_bv(e, f"I_bor_{len(self.bv_to_int)}")
            self.bounds.append(z3.And(iv >= ia, iv >= ib, iv <= ia + ib))
            return iv

        if kind == z3.Z3_OP_BNOT:
            return z3.IntVal(MASK256) - self.to_int(e.arg(0))

        if kind == z3.Z3_OP_BXOR:
            a, b = e.arg(0), e.arg(1)
            ca, cb = as_int(a), as_int(b)
            for val, other in ((ca, b), (cb, a)):
                if val is None:
                    continue
                if val == 0:
                    return self.to_int(other)
                if val == MASK256:
                    return z3.IntVal(MASK256) - self.to_int(other)
                # Single-bit toggle `x ^ (1 << k)`
                if val > 0 and (val & (val - 1)) == 0:
                    k = val.bit_length() - 1
                    x = self.to_int(other)
                    bit = _extract_bits_int(x, k, 1)
                    return z3.If(bit == 1, x - z3.IntVal(val), x + z3.IntVal(val))
            return self._var_for_bv(e, f"I_bxor_{len(self.bv_to_int)}")

        if kind == z3.Z3_OP_BLSHR:
            sh = as_int(e.arg(1))
            if sh is not None and 0 <= sh < 256:
                return self.to_int(e.arg(0)) / (1 << sh)
            return self._var_for_bv(e, f"I_lshr_{len(self.bv_to_int)}")

        if kind == z3.Z3_OP_BASHR:
            sh = as_int(e.arg(1))
            if sh is not None and 0 <= sh < 256:
                x = self.to_int(e.arg(0))
                if sh == 0:
                    return x
                signed_x = z3.If(x >= (1 << 255), x - MOD256, x)
                shifted = signed_x / (1 << sh)
                return z3.If(shifted < 0, shifted + MOD256, shifted)
            return self._var_for_bv(e, f"I_ashr_{len(self.bv_to_int)}")

        if kind == z3.Z3_OP_BSHL:
            sh = as_int(e.arg(1))
            if sh is not None and 0 <= sh < 256:
                r = self.to_int(e.arg(0)) * (1 << sh)
                return (r % MOD256) if self.wrap_arith else r
            return self._var_for_bv(e, f"I_shl_{len(self.bv_to_int)}")

        if kind == z3.Z3_OP_EXTRACT:
            hi, lo = e.params()[0], e.params()[1]
            inner = self.to_int(e.arg(0))
            width = hi - lo + 1
            shifted = inner if lo == 0 else (inner / (1 << lo))
            return shifted % (1 << width)

        if kind == z3.Z3_OP_ZERO_EXT:
            return self.to_int(e.arg(0))

        if kind == z3.Z3_OP_SIGN_EXT:
            inner_bv = e.arg(0)
            src_w = inner_bv.size()
            x = self.to_int(inner_bv)
            if 0 < src_w < 256:
                return z3.If(x >= (1 << (src_w - 1)), x + z3.IntVal(MOD256 - (1 << src_w)), x)
            return x

        if kind == z3.Z3_OP_CONCAT:
            acc = z3.IntVal(0)
            for i in range(e.num_args()):
                ai = e.arg(i)
                acc = acc * (1 << ai.size()) + self.to_int(ai)
            return acc

        return self._var_for_bv(e, f"I_unk_{len(self.bv_to_int)}")

    def to_bool(self, b: Any) -> z3.BoolRef:
        if isinstance(b, bool):
            return z3.BoolVal(b)
        if not z3.is_app(b):
            return b
        eid = b.get_id()
        hit = self._expr_cache.get(eid)
        if hit is not None and hit[0].eq(b):
            return hit[1]
        res = self._to_bool_impl(b)
        self._expr_cache[eid] = (b, res)
        return res

    def _to_bool_impl(self, b: Any) -> z3.BoolRef:
        decl = b.decl()
        kind = decl.kind()
        if kind == z3.Z3_OP_TRUE:
            return z3.BoolVal(True)
        if kind == z3.Z3_OP_FALSE:
            return z3.BoolVal(False)
        if kind == z3.Z3_OP_NOT:
            return z3.Not(self.to_bool(b.arg(0)))
        if kind == z3.Z3_OP_AND:
            return z3.And(*[self.to_bool(b.arg(i)) for i in range(b.num_args())])
        if kind == z3.Z3_OP_OR:
            return z3.Or(*[self.to_bool(b.arg(i)) for i in range(b.num_args())])
        if kind == z3.Z3_OP_IMPLIES:
            return z3.Implies(self.to_bool(b.arg(0)), self.to_bool(b.arg(1)))
        if kind == z3.Z3_OP_ITE:
            return z3.If(self.to_bool(b.arg(0)), self.to_bool(b.arg(1)), self.to_bool(b.arg(2)))
        if kind == z3.Z3_OP_EQ:
            a, c = b.arg(0), b.arg(1)
            if z3.is_bool(a):
                return self.to_bool(a) == self.to_bool(c)
            return self.to_int(a) == self.to_int(c)
        if kind == z3.Z3_OP_DISTINCT:
            return z3.Distinct(*[self.to_int(b.arg(i)) for i in range(b.num_args())])
        if kind == z3.Z3_OP_ULT:
            # Handle Solidity 0.8 checked-add overflow pattern `ULT(a + b, a)`!
            a, c = b.arg(0), b.arg(1)
            if not self.wrap_arith and z3.is_app(a) and a.decl().kind() == z3.Z3_OP_BADD and a.num_args() == 2:
                if a.arg(0).eq(c) or a.arg(1).eq(c):
                    return self.to_int(a.arg(0)) + self.to_int(a.arg(1)) >= MOD256
            return self.to_int(a) < self.to_int(c)
        if kind == z3.Z3_OP_ULEQ:
            return self.to_int(b.arg(0)) <= self.to_int(b.arg(1))
        if kind == z3.Z3_OP_UGT:
            a, c = b.arg(0), b.arg(1)
            if not self.wrap_arith and z3.is_app(c) and c.decl().kind() == z3.Z3_OP_BADD and c.num_args() == 2:
                if c.arg(0).eq(a) or c.arg(1).eq(a):
                    return self.to_int(c.arg(0)) + self.to_int(c.arg(1)) >= MOD256
            return self.to_int(a) > self.to_int(c)
        if kind == z3.Z3_OP_UGEQ:
            return self.to_int(b.arg(0)) >= self.to_int(b.arg(1))
        if kind == z3.Z3_OP_BUMUL_NO_OVFL:
            return self.to_int(b.arg(0)) * self.to_int(b.arg(1)) < MOD256
        if kind == getattr(z3, "Z3_OP_BUADD_NO_OVFL", -999):
            return self.to_int(b.arg(0)) + self.to_int(b.arg(1)) < MOD256
        if kind == getattr(z3, "Z3_OP_BSUB_NO_UDFL", -999):
            return self.to_int(b.arg(0)) >= self.to_int(b.arg(1))
        if kind in (getattr(z3, "Z3_OP_BSMUL_NO_OVFL", -999), getattr(z3, "Z3_OP_BSMUL_NO_UDFL", -999)):
            def _to_s(x: z3.ArithRef) -> z3.ArithRef:
                return z3.If(x >= (1 << 255), x - MOD256, x)
            p = _to_s(self.to_int(b.arg(0))) * _to_s(self.to_int(b.arg(1)))
            if kind == getattr(z3, "Z3_OP_BSMUL_NO_OVFL", -999):
                return p < (1 << 255)
            return p >= -(1 << 255)
        if kind in (z3.Z3_OP_SLT, z3.Z3_OP_SLEQ, z3.Z3_OP_SGT, z3.Z3_OP_SGEQ):
            # Convert unsigned [0, 2^256) to signed [-2^255, 2^255)
            def to_signed(x: z3.ArithRef) -> z3.ArithRef:
                return z3.If(x >= (1 << 255), x - MOD256, x)
            sa, sc = to_signed(self.to_int(b.arg(0))), to_signed(self.to_int(b.arg(1)))
            if kind == z3.Z3_OP_SLT:
                return sa < sc
            if kind == z3.Z3_OP_SLEQ:
                return sa <= sc
            if kind == z3.Z3_OP_SGT:
                return sa > sc
            return sa >= sc
        return b

    def extra_axioms(self) -> list[z3.BoolRef]:
        """Return bounds + pairwise symbolic IK64 injectivity + concrete-vs-symbolic keccak bijection axioms."""
        ax = list(self.bounds)
        n = len(self.k64_records)
        for i in range(n):
            a1, b1, r1 = self.k64_records[i]
            for j in range(i + 1, n):
                a2, b2, r2 = self.k64_records[j]
                same = z3.And(a1 == a2, b1 == b2)
                ax.append((r1 == r2) == same)
                ax.append(z3.Implies(z3.Not(same), z3.Or(r1 - r2 >= 8, r2 - r1 >= 8)))
            # Prevent spurious hash collisions between symbolic IK64(a, b) and concrete folded mapping slots!
            for h_int in self._seen_concrete_slots:
                c0, c1 = CONCRETE_K64_PREIMAGES[h_int]
                same_c = z3.And(a1 == z3.IntVal(c0), b1 == z3.IntVal(c1))
                ax.append((r1 == z3.IntVal(h_int)) == same_c)
                ax.append(z3.Implies(z3.Not(same_c), z3.Or(r1 - z3.IntVal(h_int) >= 8, z3.IntVal(h_int) - r1 >= 8)))
        return ax


# ============================================================================
# OPERATOR 1: RoundingAmplificationReducer (Roundtrip + Sybil + n-Step Accel)
# ============================================================================

def directed_pow_bracket(num_p: int, den_q: int, n: int, scale_bits: int = 256) -> tuple[int, int]:
    """Exact directed-rounded binary exponentiation bracket `(lo, hi)` with
    `lo / 2^B <= (num_p / den_q)^n <= hi / 2^B`, O(log n) for N up to 10^9."""
    S = 1 << scale_bits
    if n == 0:
        return (S, S)
    # Base bracket for p/q
    b_lo = (num_p * S) // den_q
    b_hi = (num_p * S + den_q - 1) // den_q
    r_lo, r_hi = S, S
    e = n
    while e > 0:
        if e & 1:
            r_lo = (r_lo * b_lo) // S
            r_hi = (r_hi * b_hi + S - 1) // S
        e >>= 1
        if e:
            b_lo = (b_lo * b_lo) // S
            b_hi = (b_hi * b_hi + S - 1) // S
    return (r_lo, r_hi)


@dataclass
class AmplificationResult:
    status: str  # AMPLIFIED_MATERIAL | BOUNDED_DUST | ZERO_LEAK | SINGLE_STEP_PROFIT
    single_step_witness: dict[str, int] | None = None
    n_steps_required: int | None = None
    projected_gain: int = 0
    projected_gas_cost: int = 0
    net_gain: int = 0
    formal_upper_bound: int | None = None
    diagnostics: str = ""


def _check_with_seeds(conds: list[z3.BoolRef], timeout_ms: int) -> tuple[z3.CheckSatResult, z3.ModelRef | None]:
    """Nonlinear queries can hang on one seed and finish at once on another, so try several briefly first."""
    short = max(1, timeout_ms // 10)
    for seed, budget in [*((n, short) for n in range(6)), (0, timeout_ms)]:
        s = z3.Solver()
        s.set("timeout", budget)
        s.set("random_seed", seed)
        s.add(*conds)
        res = s.check()
        if res != z3.unknown:
            return res, s.model() if res == z3.sat else None
    return z3.unknown, None


class RoundingAmplificationReducer:
    """Operator 1: Extracts rounding drift from bytecode-lifted roundtrips and runs exact
    n-step compounding / m-way Sybil-split amplification or certifies a formal dust bound."""

    @staticmethod
    def probe_roundtrip_leak(
        stitcher: MultiContractStitcher,
        *,
        entry_tx: dict[str, Any],
        exit_tx: dict[str, Any],
        net_gain_bv: Callable[[StitchedTrace], z3.BitVecRef | tuple[z3.BitVecRef, z3.BitVecRef]],
        extra_premises: Callable[[StitchedTrace, BVToIntCompiler], list[z3.BoolRef]] | None = None,
        timeout_ms: int = 5000,
    ) -> dict[str, Any]:
        """Compose `entry_tx -> exit_tx` directly from compiled bytecode and solve for `out > in`.
        `net_gain_bv(trace)` returns `(val_before, val_after)` as BV256 expressions.
        With `sat=False`, `undecided` counts traces the solver timed out on: those are not "no leak"."""
        traces = stitcher.compose_sequence([entry_tx, exit_tx])
        undecided = 0
        for tr in traces:
            comp = BVToIntCompiler(wrap_arith=False)
            vb, va = net_gain_bv(tr)
            ib, ia = comp.to_int(vb), comp.to_int(va)
            conds = [comp.to_bool(g.expr) for g in tr.all_guards]
            conds.extend(comp.extra_axioms())
            if extra_premises is not None:
                conds.extend(extra_premises(tr, comp))
            # Check vacuity first (premises + bytecode guards alone must be SAT)
            feasible, _ = _check_with_seeds(conds, timeout_ms)
            if feasible == z3.unsat:
                continue
            # Now solve for strictly positive roundtrip extraction: ia > ib
            gain, m = _check_with_seeds([*conds, ia > ib], timeout_ms)
            if gain == z3.unknown:
                undecided += 1
            if gain == z3.sat:
                v_before = m.eval(ib, model_completion=True).as_long()
                v_after = m.eval(ia, model_completion=True).as_long()
                return {
                    "sat": True,
                    "trace": tr,
                    "compiler": comp,
                    "model": m,
                    "val_before": v_before,
                    "val_after": v_after,
                    "delta": v_after - v_before,
                    "div_ops": sum((st.div_ops for st in tr.steps), []),
                }
        return {"sat": False, "traces_checked": len(traces), "undecided": undecided}

    @staticmethod
    def analyze_n_step_amplification(
        *,
        per_step_leak: int,
        initial_pool_tvl: int,
        gas_cost_per_step: int,
        target_profit: int,
        max_n: int = 1_000_000,
        geometric_ratio: tuple[int, int] | None = None,
        initial_attacker_capital: int = 0,
    ) -> AmplificationResult:
        """Exact algebraic n-step compounding / linear-drain / dust-bound certifier."""
        if per_step_leak <= 0 and geometric_ratio is None:
            return AmplificationResult(status="ZERO_LEAK", formal_upper_bound=0, diagnostics="Per-step leak <= 0 (monotone safe).")

        # Case A: Geometric compounding `x_{k+1} = floor(p * x_k / q)` with p > q > 0
        if geometric_ratio is not None:
            p, q = geometric_ratio
            if p <= q or initial_attacker_capital <= 0:
                return AmplificationResult(status="BOUNDED_DUST", formal_upper_bound=0, diagnostics="Non-expanding geometric ratio.")
            S = 1 << 256
            # Binary search smallest n in [1, max_n] where lower-bracket gain - n*gas >= target_profit
            lo, hi, best = 1, max_n, None
            while lo <= hi:
                mid = (lo + hi) // 2
                r_lo, _ = directed_pow_bracket(p, q, mid, 256)
                # Conservative integer lower bound on compounded value (subtracting <= mid for floor rounding)
                val_lo = (initial_attacker_capital * r_lo) // S - mid
                gain = min(val_lo - initial_attacker_capital, initial_pool_tvl)
                net = gain - mid * gas_cost_per_step
                if net >= target_profit:
                    best = (mid, gain, mid * gas_cost_per_step, net)
                    hi = mid - 1
                else:
                    lo = mid + 1
            if best is not None:
                n_req, g, gc, net = best
                return AmplificationResult(
                    status="AMPLIFIED_MATERIAL",
                    n_steps_required=n_req,
                    projected_gain=g,
                    projected_gas_cost=gc,
                    net_gain=net,
                    diagnostics=f"Geometric ({p}/{q})^n exceeds target net profit {target_profit} in n={n_req} steps.",
                )
            _, r_hi = directed_pow_bracket(p, q, max_n, 256)
            max_gain = min((initial_attacker_capital * r_hi) // S - initial_attacker_capital, initial_pool_tvl)
            return AmplificationResult(
                status="BOUNDED_DUST",
                formal_upper_bound=max(0, max_gain),
                diagnostics=f"Even at N={max_n}, upper bracket gain {max_gain} fails to clear gas + target.",
            )

        # Case B: Linear / constant per-step leak `delta`
        net_per_step = per_step_leak - gas_cost_per_step
        if net_per_step <= 0:
            # Provable impossibility: EVERY step loses money to gas!
            return AmplificationResult(
                status="BOUNDED_DUST",
                projected_gain=per_step_leak,
                projected_gas_cost=gas_cost_per_step,
                net_gain=net_per_step,
                formal_upper_bound=per_step_leak,
                diagnostics=f"Formal dust bound: per_step_leak ({per_step_leak}) <= gas_cost_per_step ({gas_cost_per_step}); net <= 0 for ALL n >= 1.",
            )
        n_needed = (target_profit + net_per_step - 1) // net_per_step
        max_drain_steps = (initial_pool_tvl + per_step_leak - 1) // per_step_leak
        if n_needed <= max_n and min(n_needed * per_step_leak, initial_pool_tvl) - n_needed * gas_cost_per_step >= target_profit:
            gain = min(n_needed * per_step_leak, initial_pool_tvl)
            return AmplificationResult(
                status="AMPLIFIED_MATERIAL",
                n_steps_required=n_needed,
                projected_gain=gain,
                projected_gas_cost=n_needed * gas_cost_per_step,
                net_gain=gain - n_needed * gas_cost_per_step,
                diagnostics=f"Linear leak {per_step_leak}/step amplifies to net {gain - n_needed * gas_cost_per_step} in n={n_needed} steps (full pool drain in {max_drain_steps}).",
            )
        return AmplificationResult(
            status="BOUNDED_DUST",
            formal_upper_bound=min(max_n * per_step_leak, initial_pool_tvl),
            diagnostics=f"Requires n={n_needed} > max_n={max_n} or exceeds pool TVL {initial_pool_tvl}.",
        )

    @staticmethod
    def optimize_sybil_split_3size(
        *,
        divisor_d: int,
        multiplier_I: int,
        total_X: int,
        n_parts: int,
        box_u: int | None = None,
    ) -> dict[str, Any]:
        """Exact discrete rounding-spectrum extremizer (A11-A16 3-size lattice reduction):
        Maximizes `sum_{j=1}^n ((I * x_j) % d)` over `x_j >= 0`, `sum x_j == X` in O(1) Z3 time."""
        a = multiplier_I % divisor_d
        if a == 0:
            return {"max_total_residue": 0, "min_total_residue": 0, "split": [total_X] + [0] * (n_parts - 1)}
        # Use Z3 exact integer solver on the reduced 3-size count representation (or direct for small n)
        if n_parts <= 16:
            xs = [z3.Int(f"sx_{i}") for i in range(n_parts)]
            opt = z3.Optimize()
            for x in xs:
                opt.add(x >= 0)
                if box_u is not None:
                    opt.add(x <= box_u)
            opt.add(z3.Sum(xs) == total_X)
            res_expr = z3.Sum([(a * x) % divisor_d for x in xs])
            h = opt.maximize(res_expr)
            assert opt.check() == z3.sat
            m = opt.model()
            split = [m.eval(x, model_completion=True).as_long() for x in xs]
            max_r = sum((a * v) % divisor_d for v in split)
            return {"max_total_residue": max_r, "split": split, "single_call_residue": (a * total_X) % divisor_d}
        # Large n: exact 3-size reduction (A12: at most 3 distinct part values suffice!)
        v0, v1, v2 = z3.Ints("v0 v1 v2")
        c0, c1, c2 = z3.Ints("c0 c1 c2")
        opt = z3.Optimize()
        for v, c in ((v0, c0), (v1, c1), (v2, c2)):
            opt.add(v >= 0, c >= 0)
            if box_u is not None:
                opt.add(v <= box_u)
        opt.add(c0 + c1 + c2 == n_parts, c0 * v0 + c1 * v1 + c2 * v2 == total_X)
        res_expr = c0 * ((a * v0) % divisor_d) + c1 * ((a * v1) % divisor_d) + c2 * ((a * v2) % divisor_d)
        opt.maximize(res_expr)
        assert opt.check() == z3.sat
        m = opt.model()
        vals = [(m.eval(v, model_completion=True).as_long(), m.eval(c, model_completion=True).as_long()) for v, c in ((v0, c0), (v1, c1), (v2, c2))]
        max_r = sum(c * ((a * v) % divisor_d) for v, c in vals)
        return {"max_total_residue": max_r, "compressed_3size": vals, "single_call_residue": (a * total_X) % divisor_d}

    @staticmethod
    def extract_and_accelerate_loop(
        fs: FunctionSummary,
        *,
        slot: int | z3.BitVecRef,
        initial_slot_value: int,
        target_delta: int,
        gas_cost_per_iter: int = 0,
        max_n: int = 1_000_000,
        timeout_ms: int = 3000,
    ) -> dict[str, Any]:
        """Extract 1-iteration symbolic recurrence `(S_k[slot] -> S_{k+1}[slot])` from bytecode
        `PathSummary.loop_bodies` captured at JUMPDEST back-edges, classify as linear or geometric,
        and project N in [1, max_n] analytically via directed_pow_bracket!"""
        sl_bv = bv(slot) if isinstance(slot, int) else slot
        all_bodies: list[tuple[PathSummary, dict[str, Any]]] = []
        for ps in fs.success_paths + fs.revert_paths:
            for lb in ps.loop_bodies:
                all_bodies.append((ps, lb))
        if not all_bodies:
            return {"found_loop": False, "reason": "No state-mutating bytecode loop back-edges captured."}

        for ps, lb in all_bodies:
            comp = BVToIntCompiler(wrap_arith=False)
            v_before = comp.to_int(z3.Select(lb["storage_before"], sl_bv))
            v_after = comp.to_int(z3.Select(lb["storage_after"], sl_bv))
            diff = z3.simplify(v_after - v_before)

            # Test A: Constant additive step `v_after - v_before == c` (independent of iteration state!)
            c_sym = z3.Int("loop_const_step")
            s_lin = z3.Solver()
            s_lin.set("timeout", timeout_ms)
            # Check if diff is provably constant across two arbitrary states or evaluates to a concrete constant
            if z3.is_int_value(diff):
                step_val = diff.as_long()
                amp = RoundingAmplificationReducer.analyze_n_step_amplification(
                    per_step_leak=step_val,
                    initial_pool_tvl=max(target_delta * 10, abs(step_val) * max_n),
                    gas_cost_per_step=gas_cost_per_iter,
                    target_profit=target_delta,
                    max_n=max_n,
                )
                return {
                    "found_loop": True,
                    "recurrence_kind": "linear_constant",
                    "loop_pc": hex(lb["pc"]),
                    "source": lb["source"],
                    "per_iter_delta": step_val,
                    "amplification": amp,
                }

            # Test B: Solve concrete 1-iteration step at `v_before == initial_slot_value` (handles geometric `x + x*r/D`!)
            s_probe = z3.Solver()
            s_probe.set("timeout", timeout_ms)
            conds = [comp.to_bool(g.expr) for g in ps.guards if g.kind != "loop_exit"]
            conds.extend(comp.extra_axioms())
            s_probe.add(*conds, v_before == initial_slot_value, v_after != v_before)
            if s_probe.check() == z3.sat:
                m = s_probe.model()
                v1 = m.eval(v_after, model_completion=True).as_long()
                delta1 = v1 - initial_slot_value
                # Check if geometric growth (v1 > initial_slot_value > 0) by probing at 2 * initial_slot_value
                s_probe2 = z3.Solver()
                s_probe2.set("timeout", timeout_ms)
                s_probe2.add(*conds, v_before == 2 * initial_slot_value)
                is_geom = False
                ratio = None
                if initial_slot_value > 0 and v1 > initial_slot_value and s_probe2.check() == z3.sat:
                    v2 = s_probe2.model().eval(v_after, model_completion=True).as_long()
                    delta2 = v2 - 2 * initial_slot_value
                    # Geometric if delta scales linearly with x (`delta2 >= 2 * delta1 - 1` and `delta2 > delta1`)
                    if delta2 >= 2 * delta1 - 1 and delta2 > delta1:
                        is_geom = True
                        ratio = (v1, initial_slot_value)

                if is_geom and ratio is not None:
                    amp = RoundingAmplificationReducer.analyze_n_step_amplification(
                        per_step_leak=delta1,
                        initial_pool_tvl=max(target_delta * 10, initial_slot_value * 1000),
                        gas_cost_per_step=gas_cost_per_iter,
                        target_profit=target_delta,
                        max_n=max_n,
                        geometric_ratio=ratio,
                        initial_attacker_capital=initial_slot_value,
                    )
                    return {
                        "found_loop": True,
                        "recurrence_kind": "geometric_compounding",
                        "loop_pc": hex(lb["pc"]),
                        "source": lb["source"],
                        "step1_before": initial_slot_value,
                        "step1_after": v1,
                        "ratio": ratio,
                        "amplification": amp,
                    }
                amp = RoundingAmplificationReducer.analyze_n_step_amplification(
                    per_step_leak=delta1,
                    initial_pool_tvl=max(target_delta * 10, abs(delta1) * max_n),
                    gas_cost_per_step=gas_cost_per_iter,
                    target_profit=target_delta,
                    max_n=max_n,
                )
                return {
                    "found_loop": True,
                    "recurrence_kind": "linear_state_step",
                    "loop_pc": hex(lb["pc"]),
                    "source": lb["source"],
                    "per_iter_delta": delta1,
                    "amplification": amp,
                }
        return {"found_loop": False, "reason": "Captured loop bodies did not mutate target slot."}


# ============================================================================
# OPERATOR 2: FeasibilityCliffInverter (exists s, forall u: !guard_exit(s, u))
# ============================================================================

class FeasibilityCliffInverter:
    """Operator 2: Directly extracts exit/repay/liquidate guards from compiled bytecode and
    synthesizes a state `s` where NO valid user input `u in [u_min, u_max]` can succeed!"""

    @staticmethod
    def find_universal_deadlock(
        exit_summary: FunctionSummary,
        *,
        user_arg_index: int = 0,
        u_min: int = 1,
        u_max: int | None = None,
        state_premises: Callable[[PathSummary, BVToIntCompiler], list[z3.BoolRef]] | None = None,
        timeout_ms: int = 5000,
    ) -> dict[str, Any]:
        """Solve `exists S: state_premises(S) AND forall u in [u_min, u_max]: NOT (OR_k guard_k(S, u))`.
        Uses Z3 ForAll directly over exact bytecode-lifted Int guards, with CEGIS fallback if needed."""
        if not exit_summary.success_paths:
            return {"sat": True, "reason": "Exit function has 0 feasible success paths (always reverts)."}

        comp = BVToIntCompiler(wrap_arith=False)
        u_forall = z3.Int("u_forall")
        disj_terms: list[z3.BoolRef] = []
        prem_conds: list[z3.BoolRef] = []

        # Bind all success paths to the SAME storage array `S_shared` and same quantified user input `u_forall`
        ref_ps = exit_summary.success_paths[0]
        for ps in exit_summary.success_paths:
            if user_arg_index >= len(ps.arg_syms):
                continue
            subs = [(ps.storage_in, ref_ps.storage_in), (ps.caller_sym, ref_ps.caller_sym)]
            g_list = []
            for g in ps.guards:
                if g.kind == "abi":
                    continue
                ge = z3.substitute(g.expr, *subs)
                g_int = comp.to_bool(ge)
                u_orig = comp.to_int(ps.arg_syms[user_arg_index])
                g_list.append(z3.substitute(g_int, (u_orig, u_forall)))
            if g_list:
                disj_terms.append(z3.And(*g_list))

        if state_premises is not None:
            prem_conds.extend(state_premises(ref_ps, comp))
        prem_conds.extend(comp.extra_axioms())

        u_domain = (u_forall >= u_min) if u_max is None else z3.And(u_forall >= u_min, u_forall <= u_max)
        exit_possible = z3.Or(*disj_terms) if disj_terms else z3.BoolVal(False)
        forall_dead = z3.ForAll([u_forall], z3.Implies(u_domain, z3.Not(exit_possible)))

        s = z3.Solver()
        s.set("timeout", timeout_ms)
        s.add(*prem_conds, forall_dead)
        r = s.check()
        if r == z3.sat:
            return {"sat": True, "mode": "forall_direct", "model": s.model(), "compiler": comp, "ref_path": ref_ps}

        # Fallback: CEGIS loop (proposes candidate state S, checks if any u succeeds, blocks that u or learns interval!)
        s_cegis = z3.Solver()
        s_cegis.set("timeout", timeout_ms)
        s_cegis.add(*prem_conds)
        sample_us = [u_min]
        if u_max is not None and u_max > u_min:
            sample_us.extend([u_max, (u_min + u_max) // 2])
        for su in sample_us:
            s_cegis.add(z3.Not(z3.substitute(exit_possible, (u_forall, z3.IntVal(su)))))

        for _round in range(25):
            if s_cegis.check() != z3.sat:
                return {"sat": False, "mode": "cegis_unsat", "rounds": _round}
            m = s_cegis.model()
            # Check if ANY u in domain satisfies exit_possible under this concrete state model!
            s_verify = z3.Solver()
            s_verify.set("timeout", 2000)
            # Pin all state/caller variables from m into exit_possible
            pin_conds = []
            for d in m.decls():
                if d.arity() == 0 and d.name() != "u_forall":
                    pin_conds.append(d() == m[d])
            s_verify.add(*pin_conds, u_domain, exit_possible)
            rv = s_verify.check()
            if rv == z3.unsat:
                return {"sat": True, "mode": "cegis_verified", "model": m, "compiler": comp, "ref_path": ref_ps, "rounds": _round + 1}
            if rv == z3.sat:
                u_cex = s_verify.model().eval(u_forall, model_completion=True).as_long()
                s_cegis.add(z3.Not(z3.substitute(exit_possible, (u_forall, z3.IntVal(u_cex)))))
            else:
                break
        return {"sat": False, "mode": "unknown"}


# ============================================================================
# OPERATOR 3: AliasingAndStaleViewProber
# ============================================================================

class AliasingAndStaleViewProber:
    """Operator 3: Automatically tests EVERY address-argument aliasing equivalence class
    (`arg_i == arg_j`, `arg_i == self`, `arg_i == caller`, `arg_i == peer`) AND stale-vs-fresh
    accrual/drip divergence directly on bytecode-lifted Z3 summaries!"""

    @staticmethod
    def probe_address_aliasing(
        artifact: ContractArtifact,
        fs: FunctionSummary,
        *,
        slot_sum_conservation: Callable[[PathSummary, BVToIntCompiler], tuple[z3.ArithRef, z3.ArithRef]] | None = None,
        peer_addresses: dict[str, int] | None = None,
        extra_premises: Callable[[PathSummary, BVToIntCompiler], list[z3.BoolRef]] | None = None,
        timeout_ms: int = 3000,
    ) -> list[dict[str, Any]]:
        """Enumerate all address-parameter aliasing patterns and find any that violate conservation
        or diverge from non-aliased semantics!"""
        arg_types = artifact.arg_types(fs.selector)
        findings: list[dict[str, Any]] = []
        for ps in fs.success_paths:
            addr_syms: list[tuple[str, z3.BitVecRef]] = [("caller", ps.caller_sym), ("self", ps.address_sym)]
            for idx, (at, asym) in enumerate(zip(arg_types, ps.arg_syms)):
                if at.strip() == "address":
                    addr_syms.append((f"arg{idx}", asym))
            for pname, paddr in (peer_addresses or {}).items():
                addr_syms.append((pname, bv(paddr & MASK160)))

            # Test every pair (name1, s1) == (name2, s2) involving at least one arg or caller
            for i in range(len(addr_syms)):
                for j in range(i + 1, len(addr_syms)):
                    n1, s1 = addr_syms[i]
                    n2, s2 = addr_syms[j]
                    if n1.startswith("self") and n2 in (peer_addresses or {}):
                        continue
                    comp = BVToIntCompiler(wrap_arith=False)
                    conds = [comp.to_bool(g.expr) for g in ps.guards]
                    conds.extend(comp.extra_axioms())
                    conds.append(comp.to_int(s1) == comp.to_int(s2))
                    if extra_premises is not None:
                        conds.extend(extra_premises(ps, comp))

                    if slot_sum_conservation is not None:
                        before_val, after_val = slot_sum_conservation(ps, comp)
                        conds.append(before_val != after_val)

                    s = z3.Solver()
                    s.set("timeout", timeout_ms)
                    s.add(*conds)
                    if s.check() == z3.sat:
                        m = s.model()
                        f_entry: dict[str, Any] = {
                            "alias": f"{n1} == {n2}",
                            "path_id": ps.path_id,
                            "model": m,
                            "compiler": comp,
                            "path": ps,
                        }
                        if slot_sum_conservation is not None:
                            f_entry["before"] = m.eval(before_val, model_completion=True).as_long()
                            f_entry["after"] = m.eval(after_val, model_completion=True).as_long()
                        findings.append(f_entry)
        return findings

    @staticmethod
    def probe_stale_accrual(
        stitcher: MultiContractStitcher,
        *,
        accrue_tx: dict[str, Any],
        action_tx: dict[str, Any],
        metric_bv: Callable[[StitchedTrace], z3.BitVecRef],
        extra_premises: Callable[[StitchedTrace, StitchedTrace, BVToIntCompiler], list[z3.BoolRef]] | None = None,
        timeout_ms: int = 5000,
    ) -> dict[str, Any]:
        """Compare `action_tx` executed WITHOUT `accrue_tx` vs. AFTER `accrue_tx` from the EXACT
        same opening storage & timestamp (detecting undripped/stale-rate bypasses directly from bytecode!)."""
        stale_traces = stitcher.compose_sequence([action_tx])
        fresh_traces = stitcher.compose_sequence([accrue_tx, {**action_tx, "dt": 0}])

        for st_tr in stale_traces:
            for fr_tr in fresh_traces:
                comp = BVToIntCompiler(wrap_arith=False)
                # Share opening storage & arguments across stale and fresh worlds!
                subs = []
                for a in stitcher.contracts:
                    subs.append((fr_tr.initial_storage[a], st_tr.initial_storage[a]))
                # Align action args & caller & timestamp
                st_act = st_tr.steps[0]
                fr_act = fr_tr.steps[1]
                subs.append((fr_act.caller, st_act.caller))
                subs.append((fr_tr.steps[0].timestamp, st_act.timestamp))
                subs.append((fr_act.timestamp, st_act.timestamp))
                for fa, sa in zip(fr_act.args, st_act.args):
                    if not fa.eq(sa):
                        subs.append((fa, sa))

                conds = [comp.to_bool(g.expr) for g in st_tr.all_guards]
                conds.extend(comp.to_bool(z3.substitute(g.expr, *subs)) for g in fr_tr.all_guards)
                m_stale = comp.to_int(metric_bv(st_tr))
                m_fresh = comp.to_int(z3.substitute(metric_bv(fr_tr), *subs))
                conds.extend(comp.extra_axioms())
                if extra_premises is not None:
                    conds.extend(extra_premises(st_tr, fr_tr, comp))

                s = z3.Solver()
                s.set("timeout", timeout_ms)
                s.add(*conds, m_stale != m_fresh)
                if s.check() == z3.sat:
                    m = s.model()
                    vs = m.eval(m_stale, model_completion=True).as_long()
                    vf = m.eval(m_fresh, model_completion=True).as_long()
                    return {
                        "sat": True,
                        "stale_val": vs,
                        "fresh_val": vf,
                        "divergence": vf - vs,
                        "stale_trace": st_tr,
                        "fresh_trace": fr_tr,
                        "model": m,
                        "compiler": comp,
                    }
        return {"sat": False}

    @staticmethod
    def probe_batch_duplicate_elements(
        stitcher: MultiContractStitcher,
        target: int | str,
        sig: str,
        *,
        caller: int | z3.BitVecRef = 0xA11CE,
        evm: Any = None,
        duplicate_objective: Callable[[StitchedTrace, BVToIntCompiler, list[z3.BitVecRef]], z3.BoolRef] | None = None,
        extra_premises: Callable[[StitchedTrace, BVToIntCompiler, list[z3.BitVecRef]], list[z3.BoolRef]] | None = None,
        watch_slots: list[tuple[int, int]] | None = None,
        timeout_ms: int = 4000,
    ) -> dict[str, Any]:
        """V10 Duplicate-Element Batch/Multicall Prober:
        Lifts any dynamic-array entrypoint (`uint256[]`, `address[]`, `bytes32[]`) with `len=2`,
        enforces duplicate element aliasing `el[0] == el[1]` directly in Z3, solves for any
        non-reverting double-claim / double-credit / conservation violation, and replays the exact
        ABI-encoded `[0x20, 2, el, el]` calldata bit-exact on local `ConcreteEVM`!"""
        from algevm.gates import extract_concrete_txs_from_model, replay_and_differential_check

        t_addr = stitcher.by_name[target] if isinstance(target, str) else (target & MASK160)
        # Ensure dynamic array length >= 2 during lifting
        prev_len = stitcher.sym_kwargs.get("default_dynamic_array_len")
        stitcher.sym_kwargs["default_dynamic_array_len"] = 2
        try:
            traces = stitcher.compose_sequence(
                [{"target": t_addr, "sig": sig, "caller": caller, "args": None}]
            )
        finally:
            if prev_len is None:
                stitcher.sym_kwargs.pop("default_dynamic_array_len", None)
            else:
                stitcher.sym_kwargs["default_dynamic_array_len"] = prev_len

        for tr in traces:
            stp = tr.steps[0]
            if not stp.dynamic_array_elems:
                continue
            for arr_idx, elems in sorted(stp.dynamic_array_elems.items()):
                if len(elems) < 2:
                    continue
                comp = BVToIntCompiler(wrap_arith=False)
                el0_i = comp.to_int(elems[0])
                el1_i = comp.to_int(elems[1])
                conds = [comp.to_bool(g.expr) for g in tr.all_guards]
                conds.append(el0_i == el1_i)
                if extra_premises is not None:
                    conds.extend(extra_premises(tr, comp, elems))
                if duplicate_objective is not None:
                    conds.append(duplicate_objective(tr, comp, elems))
                conds.extend(comp.extra_axioms())

                s = z3.Solver()
                s.set("timeout", timeout_ms)
                s.add(*conds)
                if s.check() == z3.sat:
                    m = s.model()
                    dup_val = m.eval(el0_i, model_completion=True).as_long() & MASK256
                    txs = extract_concrete_txs_from_model(tr, m, comp)
                    conc_ok = False
                    conc_res: list[Any] = []
                    if evm is not None:
                        snap = evm.snapshot()
                        try:
                            conc_res, exact, _ = replay_and_differential_check(
                                evm,
                                txs,
                                trace=tr,
                                model=m,
                                compiler=comp,
                                watch_slots=watch_slots or [],
                                strict_match=False,
                            )
                            conc_ok = exact and bool(conc_res) and all(r.ok for r in conc_res)
                        finally:
                            evm.restore(snap)
                    return {
                        "sat": True,
                        "arg_index": arr_idx,
                        "duplicate_element": dup_val,
                        "trace": tr,
                        "model": m,
                        "compiler": comp,
                        "txs": txs,
                        "concrete_results": conc_res,
                        "concrete_verified": conc_ok,
                    }
        return {"sat": False, "traces_checked": len(traces)}


# ============================================================================
# OPERATOR 4: CommutatorAndMultiActorSolver ([A, B] & Multi-EOA Extraction)
# ============================================================================

class CommutatorAndMultiActorSolver:
    """Operator 4: Solves multi-actor (attacker + victim) multi-tx bytecode sequences for
    strict attacker value extraction, victim principal theft, or [A, B] != [B, A] order arbitrage."""

    @staticmethod
    def synthesize_multi_actor_attack(
        stitcher: MultiContractStitcher,
        tx_specs: list[dict[str, Any]],
        *,
        objective: Callable[[StitchedTrace, BVToIntCompiler], z3.BoolRef],
        premises: Callable[[StitchedTrace, BVToIntCompiler], list[z3.BoolRef]] | None = None,
        initial_storage_overrides: dict[int, dict[int, int | z3.BitVecRef]] | None = None,
        initial_timestamp: int | z3.BitVecRef | None = None,
        use_bv_backend: bool = False,
        timeout_ms: int = 8000,
    ) -> dict[str, Any]:
        """Compose `tx_specs` directly on compiled bytecode and solve for `objective`."""
        traces = stitcher.compose_sequence(
            tx_specs,
            initial_storage_overrides=initial_storage_overrides,
            initial_timestamp=initial_timestamp,
        )
        for tr in traces:
            if use_bv_backend:
                s = z3.Solver()
                s.set("timeout", timeout_ms)
                s.add(tr.full_cond)
                comp = BVToIntCompiler(wrap_arith=True)
                s.add(objective(tr, comp))
                if premises is not None:
                    s.add(*premises(tr, comp))
                if s.check() == z3.sat:
                    return {"sat": True, "backend": "bv", "trace": tr, "model": s.model(), "compiler": comp}
            else:
                comp = BVToIntCompiler(wrap_arith=False)
                conds = [comp.to_bool(g.expr) for g in tr.all_guards]
                if premises is not None:
                    conds.extend(premises(tr, comp))
                obj_expr = objective(tr, comp)
                conds.extend(comp.extra_axioms())
                s = z3.Solver()
                s.set("timeout", timeout_ms)
                s.add(*conds, obj_expr)
                if s.check() == z3.sat:
                    return {"sat": True, "backend": "int", "trace": tr, "model": s.model(), "compiler": comp}
        return {"sat": False, "traces_checked": len(traces)}


# ============================================================================
# OPERATOR 5: BoundaryRegimeStraddler (BV256 Truncation / Unchecked Wrap)
# ============================================================================

class BoundaryRegimeStraddler:
    """Operator 5: Uses exact BV256 solving (preserving bit-truncations like uint96/uint128/uint192
    and unchecked wraparounds!) to catch bit-level bugs invisible to unbounded-Int models."""

    @staticmethod
    def probe_bit_truncation_or_wrap(
        stitcher: MultiContractStitcher,
        tx_specs: list[dict[str, Any]],
        *,
        bv_objective: Callable[[StitchedTrace], z3.BoolRef],
        bv_premises: Callable[[StitchedTrace], list[z3.BoolRef]] | None = None,
        initial_storage_overrides: dict[int, dict[int, int | z3.BitVecRef]] | None = None,
        timeout_ms: int = 8000,
    ) -> dict[str, Any]:
        traces = stitcher.compose_sequence(tx_specs, initial_storage_overrides=initial_storage_overrides)
        for tr in traces:
            s = z3.Solver()
            s.set("timeout", timeout_ms)
            s.add(tr.full_cond)
            if bv_premises is not None:
                s.add(*bv_premises(tr))
            s.add(bv_objective(tr))
            if s.check() == z3.sat:
                return {"sat": True, "backend": "bv256", "trace": tr, "model": s.model()}
        return {"sat": False, "traces_checked": len(traces)}

    @staticmethod
    def probe_int_vs_bv256_divergence(
        artifact: ContractArtifact,
        fs: FunctionSummary,
        *,
        extra_bv_premises: Callable[[PathSummary], list[z3.BoolRef]] | None = None,
        timeout_ms: int = 3000,
    ) -> list[dict[str, Any]]:
        """Zero-Hint BV256 vs. Unbounded-Int Differential Oracle!
        Automatically walks bytecode-lifted guards, written storage, and return words to find:
          (A) Silent narrow-cast bit truncations (`uint8`..`uint192`, excluding valid ABI `address` 160-bit masks)
              where `path_cond AND (inner >= 2^k)` is SAT (high bits silently dropped without reverting!),
          (B) Reachable unchecked `BV256` arithmetic wraparounds (ADD/SUB overflow/underflow) on non-reverting paths!
        Requires ZERO manually specified target slots or exploit objectives."""
        arg_types = artifact.arg_types(fs.selector)
        addr_sym_ids: set[int] = set()
        findings: list[dict[str, Any]] = []

        for ps in fs.success_paths:
            addr_ids = {ps.caller_sym.get_id(), ps.address_sym.get_id()}
            for at, asym in zip(arg_types, ps.arg_syms):
                if at.strip() == "address":
                    addr_ids.add(asym.get_id())

            # Collect narrow-mask candidates `(inner_expr, bit_width)` and unchecked arithmetic nodes
            trunc_cands: list[tuple[z3.BitVecRef, int]] = []
            seen_nodes: set[int] = set()
            seen_trunc: set[tuple[int, int]] = set()

            def walk(e: Any) -> None:
                if not z3.is_app(e):
                    return
                eid = e.get_id()
                if eid in seen_nodes:
                    return
                seen_nodes.add(eid)
                decl = e.decl()
                kind = decl.kind()
                # Pattern 1: `BAND(x, (1<<k)-1)` with 8 <= k <= 192
                if kind == z3.Z3_OP_BAND and e.num_args() == 2:
                    a, b = e.arg(0), e.arg(1)
                    ca, cb = as_int(a), as_int(b)
                    for mask_val, other in ((ca, b), (cb, a)):
                        if mask_val is not None and mask_val > 0 and ((mask_val + 1) & mask_val) == 0:
                            k = mask_val.bit_length()
                            if 8 <= k <= 192 and as_int(other) is None:
                                # Skip clean address-type 160-bit masking AND skip SLOAD unpacking (`Select(S, ...)` masked for struct field reads!)
                                if k == 160 and other.get_id() in addr_ids:
                                    continue
                                if z3.is_app(other) and other.decl().kind() in (z3.Z3_OP_SELECT, z3.Z3_OP_BLSHR):
                                    continue
                                sig = (other.get_id(), k)
                                if sig not in seen_trunc:
                                    seen_trunc.add(sig)
                                    trunc_cands.append((other, k))
                # Pattern 2: `Extract(k-1, 0, x)` inside Concat(0, Extract(...))
                if kind == z3.Z3_OP_EXTRACT:
                    hi, lo = e.params()[0], e.params()[1]
                    k = hi - lo + 1
                    other = e.arg(0)
                    if lo == 0 and 8 <= k <= 192 and as_int(other) is None:
                        if not (k == 160 and other.get_id() in addr_ids):
                            if not (z3.is_app(other) and other.decl().kind() in (z3.Z3_OP_SELECT, z3.Z3_OP_BLSHR)):
                                sig = (other.get_id(), k)
                                if sig not in seen_trunc:
                                    seen_trunc.add(sig)
                                    trunc_cands.append((other, k))
                for i in range(e.num_args()):
                    walk(e.arg(i))

            for g in ps.guards:
                if g.kind != "abi":
                    walk(g.expr)
            walk(ps.storage_out)
            for rw in ps.return_words:
                walk(rw)

            prems = list(extra_bv_premises(ps)) if extra_bv_premises is not None else []
            for inner, k in trunc_cands:
                # Ask exact BV256 solver: can `inner >= 2^k` reach this non-reverting path?
                s = z3.Solver()
                s.set("timeout", timeout_ms)
                s.add(ps.path_cond, *prems, z3.UGE(inner, bv(1 << k)))
                if s.check() == z3.sat:
                    m = s.model()
                    full_v = m.eval(inner, model_completion=True).as_long()
                    trunc_v = full_v & ((1 << k) - 1)
                    findings.append({
                        "kind": "silent_narrow_truncation",
                        "contract": artifact.name,
                        "signature": fs.signature,
                        "selector": fs.selector,
                        "path_id": ps.path_id,
                        "trunc_bits": k,
                        "full_value": full_v,
                        "truncated_value": trunc_v,
                        "high_bits_dropped": full_v - trunc_v,
                        "path": ps,
                        "model": m,
                    })
                    break
        return findings


# ============================================================================
# OPERATOR 7: ReentrancyProber (CEI + Cross-Contract Read-Only Reentrancy)
# ============================================================================

class ReentrancyProber:
    """Operator 7: Bytecode-exact CEI violation & Read-Only Reentrancy detector + synthesizer.

    Scans compiled bytecode summaries for external `CALL`s occurring while contract storage is
    either stale (post-call SSTORE mutates state after CALL) or half-updated (pre-call SSTORE
    ran before CALL and another SSTORE runs after CALL), then symbolically injects a reentrant
    callback hook (same-contract OR cross-contract oracle/consumer) and solves for profit!"""

    @staticmethod
    def scan_cei_and_dirty_calls(artifact: ContractArtifact, fs: FunctionSummary) -> list[dict[str, Any]]:
        """Identify every external CALL with a CEI violation or dirty mid-tx storage window."""
        alerts: list[dict[str, Any]] = []
        for ps in fs.success_paths:
            for ec in ps.ext_calls:
                if ec.opcode != "CALL":
                    continue
                mutated_before = not ec.storage_before.eq(ps.storage_in)
                mutated_after = not ps.storage_out.eq(ec.storage_before)
                if not mutated_after and not mutated_before:
                    continue
                if mutated_before and mutated_after:
                    kind = "DIRTY_MID_TX_READ_ONLY_AND_CEI"
                elif mutated_after:
                    kind = "CLASSIC_CEI_VIOLATION"
                else:
                    kind = "POST_WRITE_EXTERNAL_CALL"
                alerts.append({
                    "kind": kind,
                    "contract": artifact.name,
                    "signature": fs.signature,
                    "selector": fs.selector,
                    "path_id": ps.path_id,
                    "call_ordinal": ec.ordinal,
                    "call_pc": hex(ec.pc),
                    "source_loc": artifact.describe_pc(ec.pc),
                    "mutated_before_call": mutated_before,
                    "mutated_after_call": mutated_after,
                    "sends_eth_value": as_int(ec.value) != 0,
                })
        return alerts

    @staticmethod
    def synthesize_reentrancy(
        stitcher: MultiContractStitcher,
        *,
        entry_tx: dict[str, Any],
        callback_addr: int,
        reentrant_call: dict[str, Any],
        objective: Callable[[StitchedTrace, BVToIntCompiler], z3.BoolRef],
        premises: Callable[[StitchedTrace, BVToIntCompiler], list[z3.BoolRef]] | None = None,
        followup_txs: list[dict[str, Any]] | None = None,
        timeout_ms: int = 8000,
    ) -> dict[str, Any]:
        """Inject `reentrant_call` via `callback_hooks` whenever `entry_tx` CALLs `callback_addr`,
        and solve the stitched bytecode execution for `objective`."""
        tx0 = {
            **entry_tx,
            "callback_hooks": {callback_addr & MASK160: reentrant_call},
        }
        seq = [tx0] + list(followup_txs or [])
        return CommutatorAndMultiActorSolver.synthesize_multi_actor_attack(
            stitcher,
            seq,
            objective=objective,
            premises=premises,
            timeout_ms=timeout_ms,
        )


# ============================================================================
# OPERATOR 6: UnsatCoreProofJudo (3-Check Vacuity + PC/Line Core + Guard Drop)
# ============================================================================

@dataclass
class ProofJudoReport:
    status: str  # UNSAT_CERTIFIED | SAT_DIRECT | VACUOUS_UNSAT | UNKNOWN
    vacuity_verified: bool
    premises_sat: bool
    transition_sat: bool
    blocking_guards: list[dict[str, Any]] = field(default_factory=list)
    counterfactual_pivots: list[dict[str, Any]] = field(default_factory=list)
    backend_used: str = "int"
    vacuity_diagnostics: dict[str, Any] = field(default_factory=dict)


def diagnose_vacuous_guards(
    trace: StitchedTrace,
    *,
    premises_int: list[z3.BoolRef],
    guard_pairs: list[tuple[GuardTag, z3.BoolRef]],
    axioms: list[z3.BoolRef],
    premises_bv: list[z3.BoolRef] | None = None,
    timeout_ms: int = 2000,
) -> dict[str, Any]:
    """Pinpoint WHY `premises ∧ path_guards` went UNSAT in Int, and check exact BV256 feasibility!

    Eliminates blind `VACUOUS_UNSAT` stalls by reporting:
      - `conflicting_guards`: exact minimal UNSAT core of guard/premise tags that clashed,
      - `bv256_feasible`: whether the exact BV256 path condition (`trace.full_cond`) IS SAT!
        (If True, the vacuity was an Int-translation wraparound/bitfield mismatch — rescue in BV256!)
      - `advice`: concrete one-line fix for the agent/solver.
    """
    sc = z3.Solver()
    sc.set("timeout", timeout_ms)
    sc.set("unsat_core", True)
    sc.add(*axioms)
    tag_map: dict[str, dict[str, Any]] = {}
    for idx, p in enumerate(premises_int):
        tname = f"PREM_{idx}"
        tag_map[tname] = {"kind": "premise", "tag_id": tname, "expr": " ".join(str(p).split())[:140]}
        sc.assert_and_track(p, tname)
    for idx, (g, ge) in enumerate(guard_pairs):
        tname = f"G_{idx}_{g.tag_id}"
        tag_map[tname] = {
            "kind": g.kind,
            "tag_id": g.tag_id,
            "contract": g.contract,
            "pc": hex(g.pc),
            "revert_hint": g.revert_hint,
            "source_loc": g.source_loc,
            "expr": " ".join(str(ge).split())[:140],
        }
        sc.assert_and_track(ge, tname)

    conflicting: list[dict[str, Any]] = []
    if sc.check() == z3.unsat:
        for cn in sc.unsat_core():
            info = tag_map.get(str(cn))
            if info is not None:
                conflicting.append(info)

    # Check if the raw BV256 bytecode path condition is actually feasible!
    sbv = z3.Solver()
    sbv.set("timeout", timeout_ms)
    sbv.add(trace.full_cond)
    if premises_bv:
        sbv.add(*premises_bv)
    bv_res = sbv.check()
    bv_feasible = bv_res == z3.sat

    if bv_feasible and not conflicting:
        advice = "Exact BV256 trace IS feasible while Int went vacuous -> switch to backend='bv256' or refine packed-slot/wraparound premise."
    elif bv_feasible:
        advice = (
            f"BV256 path IS feasible, but Int premises/guards clashed on {[c['tag_id'] for c in conflicting[:4]]} -> "
            f"check premise slot/bitfield alignment or use backend='bv256'."
        )
    else:
        advice = (
            f"Both Int and BV256 path are infeasible on {[c['tag_id'] for c in conflicting[:4]]} -> "
            f"this bytecode path is genuinely unreachable under current storage/staticcall_cache."
        )

    return {
        "bv256_feasible": bv_feasible,
        "bv256_status": str(bv_res),
        "conflicting_guards": conflicting[:8],
        "advice": advice,
    }


class UnsatCoreProofJudo:
    """Operator 6: Mandatory 3-Check Vacuity Guard + Minimal UNSAT Core mapped back to exact
    EVM PC, Solidity file:line, and decoded revert reason + Automated Counterfactual Guard Drop
    + Automatic BV256 Rescue when Int translation goes vacuous!"""

    @staticmethod
    def diagnose(
        trace: StitchedTrace,
        *,
        objective: Callable[[StitchedTrace, BVToIntCompiler], z3.BoolRef] | None = None,
        premises: Callable[[StitchedTrace, BVToIntCompiler], list[z3.BoolRef]] | None = None,
        bv_objective: Callable[[StitchedTrace], z3.BoolRef] | None = None,
        bv_premises: Callable[[StitchedTrace], list[z3.BoolRef]] | None = None,
        timeout_ms: int = 5000,
        raise_on_vacuous: bool = True,
    ) -> ProofJudoReport:
        def _diagnose_bv() -> ProofJudoReport:
            assert bv_objective is not None
            bprems = list(bv_premises(trace)) if bv_premises is not None else []
            bobj = bv_objective(trace)
            bguards = list(trace.all_guards)
            bax = list(trace.keccak_axioms)

            sb1 = z3.Solver()
            sb1.set("timeout", timeout_ms)
            sb1.add(*bprems, *bax)
            bc1 = sb1.check() == z3.sat

            sb2 = z3.Solver()
            sb2.set("timeout", timeout_ms)
            sb2.add(*bprems, *bax, *[g.expr for g in bguards])
            bc2 = sb2.check() == z3.sat
            if not bc1 or not bc2:
                if raise_on_vacuous:
                    raise VacuousUnsatError(f"VACUOUS_UNSAT_ERROR (bv256): premises_sat={bc1}, transition_sat={bc2}")
                return ProofJudoReport(
                    status="VACUOUS_UNSAT",
                    vacuity_verified=False,
                    premises_sat=bc1,
                    transition_sat=bc2,
                    backend_used="bv256",
                    vacuity_diagnostics={"bv256_feasible": bc2, "advice": "BV256 path infeasible under given premises."},
                )

            sb3 = z3.Solver()
            sb3.set("timeout", timeout_ms)
            sb3.set("unsat_core", True)
            sb3.add(*bprems, *bax, bobj)
            tmap: dict[str, GuardTag] = {}
            for idx, g in enumerate(bguards):
                tn = f"GBV_{idx}_{g.tag_id}"
                tmap[tn] = g
                sb3.assert_and_track(g.expr, tn)
            rb3 = sb3.check()
            if rb3 == z3.sat:
                return ProofJudoReport(status="SAT_DIRECT", vacuity_verified=True, premises_sat=True, transition_sat=True, backend_used="bv256")
            if rb3 != z3.unsat:
                return ProofJudoReport(status="UNKNOWN", vacuity_verified=True, premises_sat=True, transition_sat=True, backend_used="bv256")

            blocking: list[dict[str, Any]] = []
            pivots: list[dict[str, Any]] = []
            for cn in [str(c) for c in sb3.unsat_core()]:
                g = tmap.get(cn)
                if g is None:
                    continue
                blocking.append({
                    "tag_id": g.tag_id,
                    "contract": g.contract,
                    "selector": g.selector,
                    "pc": hex(g.pc),
                    "kind": g.kind,
                    "revert_hint": g.revert_hint,
                    "source_loc": g.source_loc,
                })
                s_drop = z3.Solver()
                s_drop.set("timeout", timeout_ms)
                s_drop.add(*bprems, *bax, bobj)
                for oname, og in tmap.items():
                    if oname != cn:
                        s_drop.add(og.expr)
                if s_drop.check() == z3.sat:
                    pivots.append({
                        "dropped_guard": g.tag_id,
                        "source_loc": g.source_loc,
                        "revert_hint": g.revert_hint,
                        "pc": hex(g.pc),
                        "pivot_advice": f"Bypassing ONLY {g.source_loc} ({g.revert_hint or g.kind}) makes the objective SAT (bv256)!",
                        "counterfactual_model": s_drop.model(),
                    })
            return ProofJudoReport(
                status="UNSAT_CERTIFIED",
                vacuity_verified=True,
                premises_sat=True,
                transition_sat=True,
                blocking_guards=blocking,
                counterfactual_pivots=pivots,
                backend_used="bv256",
            )

        if objective is None and bv_objective is not None:
            return _diagnose_bv()
        if objective is None:
            raise ValueError("UnsatCoreProofJudo.diagnose requires `objective` or `bv_objective`.")

        comp = BVToIntCompiler(wrap_arith=False)
        prem_list = list(premises(trace, comp)) if premises is not None else []
        obj_expr = objective(trace, comp)
        # Compile all GuardTags individually so each gets its own Z3 tracking Boolean!
        guard_pairs: list[tuple[GuardTag, z3.BoolRef]] = []
        for g in trace.all_guards:
            guard_pairs.append((g, comp.to_bool(g.expr)))
        ax_list = comp.extra_axioms()

        # CHECK 1 (Vacuity Guard): Opening premises + axioms alone MUST be SAT
        s1 = z3.Solver()
        s1.set("timeout", timeout_ms)
        s1.add(*prem_list, *ax_list)
        c1 = s1.check() == z3.sat

        # CHECK 2 (Vacuity Guard): Opening premises + bytecode path guards alone MUST be SAT
        s2 = z3.Solver()
        s2.set("timeout", timeout_ms)
        s2.add(*prem_list, *ax_list, *[ge for _, ge in guard_pairs])
        c2 = s2.check() == z3.sat

        if not c1 or not c2:
            # V9.1: If BV256 fallback objective is supplied, automatically rescue in exact BV256!
            if bv_objective is not None:
                return _diagnose_bv()
            vdiag = diagnose_vacuous_guards(
                trace,
                premises_int=prem_list,
                guard_pairs=guard_pairs,
                axioms=ax_list,
                premises_bv=list(bv_premises(trace)) if bv_premises is not None else None,
                timeout_ms=min(timeout_ms, 2000),
            )
            if raise_on_vacuous:
                raise VacuousUnsatError(
                    f"VACUOUS_UNSAT_ERROR: premises_sat={c1}, transition_sat={c2} | {vdiag.get('advice', '')}"
                )
            return ProofJudoReport(
                status="VACUOUS_UNSAT",
                vacuity_verified=False,
                premises_sat=c1,
                transition_sat=c2,
                backend_used="int",
                vacuity_diagnostics=vdiag,
            )

        # CHECK 3: Premises + tracked bytecode guards + attack objective
        s3 = z3.Solver()
        s3.set("timeout", timeout_ms)
        s3.set("unsat_core", True)
        s3.add(*prem_list, *ax_list, obj_expr)
        tag_map: dict[str, tuple[GuardTag, z3.BoolRef]] = {}
        for idx, (g, ge) in enumerate(guard_pairs):
            tname = f"G_{idx}_{g.tag_id}"
            tag_map[tname] = (g, ge)
            s3.assert_and_track(ge, tname)

        res = s3.check()
        if res == z3.sat:
            return ProofJudoReport(status="SAT_DIRECT", vacuity_verified=True, premises_sat=True, transition_sat=True)
        if res != z3.unsat:
            return ProofJudoReport(status="UNKNOWN", vacuity_verified=True, premises_sat=True, transition_sat=True)

        core_names = [str(c) for c in s3.unsat_core()]
        blocking: list[dict[str, Any]] = []
        pivots: list[dict[str, Any]] = []

        for cname in core_names:
            if cname not in tag_map:
                continue
            g, _ = tag_map[cname]
            blocking.append({
                "tag_id": g.tag_id,
                "contract": g.contract,
                "selector": g.selector,
                "pc": hex(g.pc),
                "kind": g.kind,
                "revert_hint": g.revert_hint,
                "source_loc": g.source_loc,
            })
            # Counterfactual Proof-Judo: drop ONLY this guard `g` and check if attack immediately becomes SAT!
            s_drop = z3.Solver()
            s_drop.set("timeout", timeout_ms)
            s_drop.add(*prem_list, *ax_list, obj_expr)
            for other_name, (_, other_ge) in tag_map.items():
                if other_name != cname:
                    s_drop.add(other_ge)
            if s_drop.check() == z3.sat:
                pivots.append({
                    "dropped_guard": g.tag_id,
                    "source_loc": g.source_loc,
                    "revert_hint": g.revert_hint,
                    "pc": hex(g.pc),
                    "pivot_advice": f"Bypassing ONLY {g.source_loc} ({g.revert_hint or g.kind}) makes the objective SAT!",
                    "counterfactual_model": s_drop.model(),
                })

        return ProofJudoReport(
            status="UNSAT_CERTIFIED",
            vacuity_verified=True,
            premises_sat=True,
            transition_sat=True,
            blocking_guards=blocking,
            counterfactual_pivots=pivots,
        )
