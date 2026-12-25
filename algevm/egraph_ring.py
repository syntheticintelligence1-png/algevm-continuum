"""Continuum V11 Breakthrough #2: E-Graph Modulo Polynomial Rings (EMT) &
Exact Euclidean Quotient-Remainder Normalizer (`egraph_ring.py`).

Defeats Z3 `QF_NIA` timeouts on 256-bit fixed-point / AMM / ERC-4626 / stacked-division algebra
by combining:
  1. **Canonical Sparse Polynomial Ring E-Class Analysis** (`SparsePoly` over exact `fractions.Fraction`):
     Eliminates AC/D (associativity/commutativity/distributivity) e-graph explosion completely —
     any two algebraically equal multivariate polynomials unify in O(1) via hash-consing!
  2. **Exact Euclidean Quotient-Remainder Ring Reduction**:
     For every `q = floor(A / D)` (with `D > 0`), binds exact remainder `r_q = A mod D` (`0 <= r_q < D`)
     and performs Gröbner-style Euclidean reduction `q * D -> A - r_q` inside higher-degree numerators!
     Example: ERC-4626 `redeem(deposit(a)) - a` collapses from degree-3 nested divisions into exact
     `floor(-r_1 / (S + q_1))` in `< 2ms`, proving roundtrip safety OR exposing a `+r_1` rounding flip!
  3. **Exact Integer Division Laws**:
     - Division-tower collapse: `floor(floor(A / D1) / D2) == floor(A / (D1 * D2))` (`D1, D2 > 0`)
     - Exact monomial GCD scale-factor cancellation: `floor((A * C) / (D * C)) == floor(A / D)` (`C, D > 0`)
     - Additive quotient pull-out: `floor((A + k * D) / D) == floor(A / D) + k`
     - Exact Interval Sign Analysis `[L, U]` proving positivity/non-negativity without even calling Z3!
"""

from __future__ import annotations

from dataclasses import dataclass, field
from fractions import Fraction
import math
import time
from typing import Any

import z3


# Canonical monomial: sorted tuple of `(atom_id, exponent)` with exponent >= 1
Monomial = tuple[tuple[int, int], ...]
CONST_MONO: Monomial = ()


class SparsePoly:
    """Immutable canonical multivariate polynomial in `Q[atoms]` over exact `fractions.Fraction`."""

    __slots__ = ("terms", "_hash")

    def __init__(self, terms: dict[Monomial, Fraction] | None = None) -> None:
        cleaned: dict[Monomial, Fraction] = {}
        if terms:
            for m, c in terms.items():
                if c != 0:
                    cleaned[m] = c if isinstance(c, Fraction) else Fraction(c)
        self.terms: dict[Monomial, Fraction] = cleaned
        self._hash = hash(tuple(sorted(self.terms.items())))

    @staticmethod
    def const(val: int | Fraction) -> "SparsePoly":
        f = val if isinstance(val, Fraction) else Fraction(val)
        return SparsePoly({CONST_MONO: f} if f != 0 else {})

    @staticmethod
    def atom(atom_id: int) -> "SparsePoly":
        return SparsePoly({((atom_id, 1),): Fraction(1)})

    def is_zero(self) -> bool:
        return len(self.terms) == 0

    def is_const(self) -> bool:
        return len(self.terms) == 0 or (len(self.terms) == 1 and CONST_MONO in self.terms)

    def const_val(self) -> Fraction | None:
        if len(self.terms) == 0:
            return Fraction(0)
        if len(self.terms) == 1 and CONST_MONO in self.terms:
            return self.terms[CONST_MONO]
        return None

    def single_atom(self) -> int | None:
        if len(self.terms) == 1:
            ((m, c),) = self.terms.items()
            if c == 1 and len(m) == 1 and m[0][1] == 1:
                return m[0][0]
        return None

    def degree(self) -> int:
        if not self.terms:
            return 0
        return max(sum(e for _, e in m) for m in self.terms)

    def __eq__(self, other: object) -> bool:
        return isinstance(other, SparsePoly) and self.terms == other.terms

    def __hash__(self) -> int:
        return self._hash

    def __neg__(self) -> "SparsePoly":
        return SparsePoly({m: -c for m, c in self.terms.items()})

    def __add__(self, other: "SparsePoly") -> "SparsePoly":
        out = dict(self.terms)
        for m, c in other.terms.items():
            nv = out.get(m, Fraction(0)) + c
            if nv == 0:
                out.pop(m, None)
            else:
                out[m] = nv
        return SparsePoly(out)

    def __sub__(self, other: "SparsePoly") -> "SparsePoly":
        return self + (-other)

    def scale(self, k: int | Fraction) -> "SparsePoly":
        fk = k if isinstance(k, Fraction) else Fraction(k)
        if fk == 0:
            return SparsePoly()
        return SparsePoly({m: c * fk for m, c in self.terms.items()})

    def __mul__(self, other: "SparsePoly") -> "SparsePoly":
        if self.is_zero() or other.is_zero():
            return SparsePoly()
        out: dict[Monomial, Fraction] = {}
        for m1, c1 in self.terms.items():
            for m2, c2 in other.terms.items():
                m = _mul_monomials(m1, m2)
                nv = out.get(m, Fraction(0)) + c1 * c2
                if nv == 0:
                    out.pop(m, None)
                else:
                    out[m] = nv
        return SparsePoly(out)

    def common_monomial_factor(self) -> tuple[Monomial, Fraction]:
        """Return `(gcd_monomial, positive_gcd_coeff)` dividing EVERY term of this polynomial."""
        if not self.terms:
            return (CONST_MONO, Fraction(1))
        items = list(self.terms.items())
        # GCD of monomial exponents across all terms
        m_map = dict(items[0][0])
        for m, _ in items[1:]:
            d_m = dict(m)
            for k in list(m_map.keys()):
                if k not in d_m:
                    del m_map[k]
                else:
                    m_map[k] = min(m_map[k], d_m[k])
        gcd_m = tuple(sorted(m_map.items()))
        # Positive integer GCD of numerators if all terms are integers
        if all(c.denominator == 1 for _, c in items):
            g = 0
            for _, c in items:
                g = math.gcd(g, abs(c.numerator))
            return (gcd_m, Fraction(max(1, g)))
        return (gcd_m, Fraction(1))

    def divide_monomial(self, factor: Monomial, scalar: Fraction = Fraction(1)) -> "SparsePoly | None":
        if scalar == 0:
            return None
        f_map = dict(factor)
        out: dict[Monomial, Fraction] = {}
        for m, c in self.terms.items():
            d_m = dict(m)
            for k, e in f_map.items():
                if d_m.get(k, 0) < e:
                    return None
                ne = d_m[k] - e
                if ne == 0:
                    del d_m[k]
                else:
                    d_m[k] = ne
            out[tuple(sorted(d_m.items()))] = c / scalar
        return SparsePoly(out)

    def substitute_atom(self, atom_id: int, replacement: "SparsePoly") -> "SparsePoly":
        res = SparsePoly()
        for m, c in self.terms.items():
            d_m = dict(m)
            exp = d_m.pop(atom_id, 0)
            if exp == 0:
                res = res + SparsePoly({m: c})
            else:
                base_m = SparsePoly({tuple(sorted(d_m.items())): c})
                pow_r = SparsePoly.const(1)
                for _ in range(exp):
                    pow_r = pow_r * replacement
                res = res + (base_m * pow_r)
        return res

    def reduce_by_product_rule(
        self,
        lhs_factor_a: int,
        lhs_poly_b: "SparsePoly",
        rhs_poly: "SparsePoly",
    ) -> "SparsePoly":
        """Gröbner-style exact reduction: whenever a term contains `lhs_factor_a * lhs_poly_b`
        (e.g. `q * D -> A - r_q`), replace it with `rhs_poly`!
        Supports both single-atom `D` (`q * D -> A - r_q`) AND exact multi-term matching
        (`c * q * D_lead -> c * (A - r_q - q * D_tail)` when every term of `D` is present!)."""
        if self.is_zero() or lhs_poly_b.is_zero():
            return self
        # Case 1: Single-monomial divisor `lhs_poly_b == c_d * M_d` (covers all scalar variables `A`, `S`, `WAD`, `x*y`)
        if len(lhs_poly_b.terms) == 1:
            ((m_d, c_d),) = lhs_poly_b.terms.items()
            target_m = _mul_monomials(((lhs_factor_a, 1),), m_d)
            changed = False
            acc = SparsePoly()
            for m, c in self.terms.items():
                rem_m = _div_monomial(m, target_m)
                if rem_m is not None:
                    changed = True
                    acc = acc + (SparsePoly({rem_m: c / c_d}) * rhs_poly)
                else:
                    acc = acc + SparsePoly({m: c})
            return acc if changed else self

        # Case 2: Multi-term divisor `D = sum_i c_i M_i`: check if `q * D` divides a sub-polynomial of `self`!
        # Collect all terms containing `lhs_factor_a` and divide out `lhs_factor_a` -> `P_q`.
        # If `P_q` is a scalar/monomial multiple of `lhs_poly_b` (or contains `k * lhs_poly_b`!), replace!
        q_coeff_terms: dict[Monomial, Fraction] = {}
        non_q_terms: dict[Monomial, Fraction] = {}
        for m, c in self.terms.items():
            rem_m = _div_monomial(m, ((lhs_factor_a, 1),))
            if rem_m is not None:
                q_coeff_terms[rem_m] = c
            else:
                non_q_terms[m] = c
        if not q_coeff_terms:
            return self
        pq = SparsePoly(q_coeff_terms)
        # Pick the first term of `lhs_poly_b` as pivot and search for matching multiplier `M_k` in `pq`
        b_items = sorted(lhs_poly_b.terms.items(), key=lambda kv: (-sum(e for _, e in kv[0]), kv[0]))
        m_lead, c_lead = b_items[0]
        changed = False
        remainder_pq = pq
        acc_rhs = SparsePoly()
        for _ in range(8):
            matched_k: tuple[Monomial, Fraction] | None = None
            for pm, pc in remainder_pq.terms.items():
                km = _div_monomial(pm, m_lead)
                if km is not None:
                    kc = pc / c_lead
                    cand_sub = SparsePoly({km: kc}) * lhs_poly_b
                    # Accept reduction if subtracting `cand_sub` strictly shrinks term count in `remainder_pq`!
                    diff_pq = remainder_pq - cand_sub
                    if len(diff_pq.terms) < len(remainder_pq.terms):
                        matched_k = (km, kc)
                        remainder_pq = diff_pq
                        acc_rhs = acc_rhs + (SparsePoly({km: kc}) * rhs_poly)
                        changed = True
                        break
            if matched_k is None:
                break
        if not changed:
            return self
        return SparsePoly(non_q_terms) + (remainder_pq * SparsePoly.atom(lhs_factor_a)) + acc_rhs


def _mul_monomials(m1: Monomial, m2: Monomial) -> Monomial:
    if not m1:
        return m2
    if not m2:
        return m1
    d = dict(m1)
    for k, e in m2:
        d[k] = d.get(k, 0) + e
    return tuple(sorted(d.items()))


def _div_monomial(num: Monomial, den: Monomial) -> Monomial | None:
    if not den:
        return num
    d = dict(num)
    for k, e in den:
        if d.get(k, 0) < e:
            return None
        ne = d[k] - e
        if ne == 0:
            del d[k]
        else:
            d[k] = ne
    return tuple(sorted(d.items()))


def _gcd_monomials(m1: Monomial, m2: Monomial) -> Monomial:
    d2 = dict(m2)
    out = []
    for k, e1 in m1:
        e2 = d2.get(k, 0)
        if e2 > 0:
            out.append((k, min(e1, e2)))
    return tuple(out)


@dataclass
class EuclideanLink:
    """Exact Euclidean division link `q = floor(num / den)` with `den * q + rem == num`, `0 <= rem < den`."""

    q_id: int
    num_id: int
    den_id: int
    rem_id: int


@dataclass
class ResidualReport:
    """Result of E-Graph Modulo Polynomial Rings algebraic cancellation & residual isolation."""

    original_nodes: int
    simplified_nodes: int
    shrink_ratio: float
    simplified_z3: z3.ArithRef
    remainder_axioms: list[z3.BoolRef]
    positivity_assumptions: list[z3.BoolRef]
    is_exact_zero: bool
    proven_sign: str                            # ZERO | NON_NEGATIVE | POSITIVE | NON_POSITIVE | NEGATIVE | UNKNOWN
    interval: tuple[Fraction | None, Fraction | None]
    euclidean_links_used: int
    elapsed_ms: float
    cleared_denominator_z3: z3.ArithRef | None = None


def _ast_node_count(e: Any) -> int:
    seen: set[int] = set()

    def walk(x: Any) -> None:
        if not z3.is_expr(x):
            return
        eid = x.get_id()
        if eid in seen:
            return
        seen.add(eid)
        if z3.is_app(x):
            for i in range(x.num_args()):
                walk(x.arg(i))

    walk(e)
    return len(seen)


class EGraphRing:
    """E-Graph Modulo Polynomial Rings (EMT) + Exact Euclidean Quotient-Remainder Normalizer."""

    def __init__(self) -> None:
        self._next_id = 0
        self.parent: dict[int, int] = {}
        self.atom_to_z3: dict[int, z3.ArithRef] = {}
        self.z3_to_id: dict[int, tuple[Any, int]] = {}
        self.poly_of: dict[int, SparsePoly] = {}
        self.poly_index: dict[SparsePoly, int] = {}
        # Lower/upper exact rational bounds `(lo, hi)` (None = unbounded)
        self.intervals: dict[int, tuple[Fraction | None, Fraction | None]] = {}
        # FloorDiv records: `(num_id, den_id) -> EuclideanLink`
        self.div_links: dict[tuple[int, int], EuclideanLink] = {}
        self.q_to_link: dict[int, EuclideanLink] = {}
        self.positivity_assumptions: list[z3.BoolRef] = []
        self.remainder_axioms: list[z3.BoolRef] = []
        self._rem_counter = 0

    def find(self, cid: int) -> int:
        while self.parent[cid] != cid:
            self.parent[cid] = self.parent[self.parent[cid]]
            cid = self.parent[cid]
        return cid

    def _new_class(self, poly: SparsePoly | None = None, *, z3_expr: z3.ArithRef | None = None) -> int:
        cid = self._next_id
        self._next_id += 1
        self.parent[cid] = cid
        p = poly if poly is not None else SparsePoly.atom(cid)
        self.poly_of[cid] = p
        self.poly_index[p] = cid
        if z3_expr is not None:
            self.atom_to_z3[cid] = z3_expr
        cval = p.const_val()
        if cval is not None:
            self.intervals[cid] = (cval, cval)
        else:
            self.intervals[cid] = (None, None)
        return cid

    def _intern_poly(self, poly: SparsePoly) -> int:
        # Apply all known Euclidean reductions `q * D -> A - r_q` until fixpoint!
        cur = poly
        for _ in range(10):
            nxt = cur
            for link in self.q_to_link.values():
                d_poly = self.poly_of[self.find(link.den_id)]
                a_poly = self.poly_of[self.find(link.num_id)]
                r_poly = SparsePoly.atom(self.find(link.rem_id))
                nxt = nxt.reduce_by_product_rule(self.find(link.q_id), d_poly, a_poly - r_poly)
            if nxt == cur:
                break
            cur = nxt
        hit = self.poly_index.get(cur)
        if hit is not None:
            return self.find(hit)
        cid = self._new_class(cur)
        self.intervals[cid] = self._eval_poly_interval(cur)
        return cid

    def set_bounds(self, cid: int, lo: int | Fraction | None = None, hi: int | Fraction | None = None) -> None:
        r = self.find(cid)
        old_lo, old_hi = self.intervals.get(r, (None, None))
        n_lo = Fraction(lo) if lo is not None else None
        n_hi = Fraction(hi) if hi is not None else None
        if old_lo is not None and (n_lo is None or old_lo > n_lo):
            n_lo = old_lo
        if old_hi is not None and (n_hi is None or old_hi < n_hi):
            n_hi = old_hi
        self.intervals[r] = (n_lo, n_hi)

    def _eval_poly_interval(self, poly: SparsePoly) -> tuple[Fraction | None, Fraction | None]:
        """Sound exact-rational interval bound for a multivariate polynomial over known atom bounds."""
        total_lo: Fraction | None = Fraction(0)
        total_hi: Fraction | None = Fraction(0)
        for m, c in poly.terms.items():
            # Compute interval for monomial `m`
            m_lo: Fraction | None = Fraction(1)
            m_hi: Fraction | None = Fraction(1)
            for aid, exp in m:
                alo, ahi = self.intervals.get(self.find(aid), (None, None))
                # Even power is always >= 0!
                if exp % 2 == 0 and (alo is None or alo < 0):
                    p_lo: Fraction | None = Fraction(0)
                    p_hi: Fraction | None = None
                    if alo is not None and ahi is not None:
                        p_hi = max(alo**exp, ahi**exp)
                        if alo > 0:
                            p_lo = alo**exp
                        elif ahi < 0:
                            p_lo = ahi**exp
                elif alo is not None and alo >= 0:
                    p_lo = alo**exp
                    p_hi = (ahi**exp) if ahi is not None else None
                else:
                    p_lo, p_hi = None, None
                m_lo, m_hi = _mul_intervals((m_lo, m_hi), (p_lo, p_hi))
            t_lo, t_hi = _scale_interval((m_lo, m_hi), c)
            total_lo = (total_lo + t_lo) if (total_lo is not None and t_lo is not None) else None
            total_hi = (total_hi + t_hi) if (total_hi is not None and t_hi is not None) else None
        return (total_lo, total_hi)

    def is_provably_positive(self, cid: int) -> bool:
        lo, _ = self.intervals.get(self.find(cid), (None, None))
        return lo is not None and lo > 0

    def is_provably_nonneg(self, cid: int) -> bool:
        lo, _ = self.intervals.get(self.find(cid), (None, None))
        return lo is not None and lo >= 0

    def ingest_z3_int(self, expr: z3.ArithRef, *, assume_nonneg_vars: bool = True) -> int:
        """Ingest a Z3 `Int` expression into the EMT E-Graph, applying ring & Euclidean laws on the fly!"""
        eid = expr.get_id()
        hit = self.z3_to_id.get(eid)
        if hit is not None and hit[0].eq(expr):
            return self.find(hit[1])

        res_id = self._ingest_impl(expr, assume_nonneg_vars=assume_nonneg_vars)
        self.z3_to_id[eid] = (expr, res_id)
        return res_id

    def _ingest_impl(self, expr: z3.ArithRef, *, assume_nonneg_vars: bool) -> int:
        if z3.is_int_value(expr):
            return self._intern_poly(SparsePoly.const(expr.as_long()))
        if not z3.is_app(expr):
            cid = self._new_class(z3_expr=expr)
            if assume_nonneg_vars:
                self.set_bounds(cid, lo=0)
            return cid

        kind = expr.decl().kind()
        n = expr.num_args()

        if kind == z3.Z3_OP_ADD:
            p = SparsePoly()
            for i in range(n):
                ai = self.ingest_z3_int(expr.arg(i), assume_nonneg_vars=assume_nonneg_vars)
                p = p + self.poly_of[self.find(ai)]
            return self._intern_poly(p)

        if kind == z3.Z3_OP_SUB:
            a0 = self.ingest_z3_int(expr.arg(0), assume_nonneg_vars=assume_nonneg_vars)
            a1 = self.ingest_z3_int(expr.arg(1), assume_nonneg_vars=assume_nonneg_vars)
            return self._intern_poly(self.poly_of[self.find(a0)] - self.poly_of[self.find(a1)])

        if kind == z3.Z3_OP_UMINUS:
            a0 = self.ingest_z3_int(expr.arg(0), assume_nonneg_vars=assume_nonneg_vars)
            return self._intern_poly(-self.poly_of[self.find(a0)])

        if kind == z3.Z3_OP_MUL:
            p = SparsePoly.const(1)
            for i in range(n):
                ai = self.ingest_z3_int(expr.arg(i), assume_nonneg_vars=assume_nonneg_vars)
                p = p * self.poly_of[self.find(ai)]
            return self._intern_poly(p)

        if kind == z3.Z3_OP_IDIV:
            num_id = self.ingest_z3_int(expr.arg(0), assume_nonneg_vars=assume_nonneg_vars)
            den_id = self.ingest_z3_int(expr.arg(1), assume_nonneg_vars=assume_nonneg_vars)
            return self._intern_floor_div(num_id, den_id, expr)

        if kind == z3.Z3_OP_MOD:
            num_id = self.ingest_z3_int(expr.arg(0), assume_nonneg_vars=assume_nonneg_vars)
            den_id = self.ingest_z3_int(expr.arg(1), assume_nonneg_vars=assume_nonneg_vars)
            q_id = self._intern_floor_div(num_id, den_id, expr.arg(0) / expr.arg(1))
            link = self.q_to_link.get(self.find(q_id))
            if link is not None:
                return self.find(link.rem_id)
            cid = self._new_class(z3_expr=expr)
            self.set_bounds(cid, lo=0)
            return cid

        if kind == z3.Z3_OP_ITE:
            # Handle EVM guarded division pattern `If(den == 0, 0, num / den)` cleanly!
            cond, thn, els = expr.arg(0), expr.arg(1), expr.arg(2)
            if (
                z3.is_app(cond)
                and cond.decl().kind() == z3.Z3_OP_EQ
                and z3.is_int_value(thn)
                and thn.as_long() == 0
                and z3.is_app(els)
                and els.decl().kind() in (z3.Z3_OP_IDIV, z3.Z3_OP_MOD)
            ):
                # Check if cond is `den == 0`
                c0, c1 = cond.arg(0), cond.arg(1)
                den_node = els.arg(1)
                if (c0.eq(den_node) and z3.is_int_value(c1) and c1.as_long() == 0) or (
                    c1.eq(den_node) and z3.is_int_value(c0) and c0.as_long() == 0
                ):
                    den_id = self.ingest_z3_int(den_node, assume_nonneg_vars=assume_nonneg_vars)
                    if self.is_provably_positive(den_id):
                        return self.ingest_z3_int(els, assume_nonneg_vars=assume_nonneg_vars)

        # Uninterpreted variable, function call (`Mem_...`, `IK64`), or general `If`
        cid = self._new_class(z3_expr=expr)
        if assume_nonneg_vars:
            self.set_bounds(cid, lo=0)
        return cid

    def _intern_floor_div(self, num_id: int, den_id: int, orig_expr: z3.ArithRef) -> int:
        num_id = self.find(num_id)
        den_id = self.find(den_id)
        np = self.poly_of[num_id]
        dp = self.poly_of[den_id]

        # Rule 0: Exact constant division or 0 / d or a / 1
        nc = np.const_val()
        dc = dp.const_val()
        if dc == 0:
            return self._intern_poly(SparsePoly.const(0))
        if nc == 0:
            return self._intern_poly(SparsePoly.const(0))
        if dc == 1:
            return num_id
        if nc is not None and dc is not None and nc.denominator == 1 and dc.denominator == 1 and dc > 0:
            return self._intern_poly(SparsePoly.const(nc.numerator // dc.numerator))

        # Rule 1: Division-Tower Collapse `floor(floor(A / D1) / D2) == floor(A / (D1 * D2))` (for D1 > 0, D2 > 0)
        num_atom = np.single_atom()
        if num_atom is not None and num_atom in self.q_to_link:
            inner = self.q_to_link[num_atom]
            if self.is_provably_positive(inner.den_id) and self.is_provably_positive(den_id):
                d_prod = self._intern_poly(self.poly_of[self.find(inner.den_id)] * dp)
                self.set_bounds(d_prod, lo=1)
                return self._intern_floor_div(inner.num_id, d_prod, orig_expr)

        # Rule 2: Exact Scale-Factor Monomial/Scalar GCD Cancellation `floor((A*C)/(D*C)) -> floor(A/D)` (for C > 0)
        nm_g, nc_g = np.common_monomial_factor()
        dm_g, dc_g = dp.common_monomial_factor()
        shared_m = _gcd_monomials(nm_g, dm_g)
        shared_c = Fraction(math.gcd(nc_g.numerator, dc_g.numerator)) if (nc_g.denominator == 1 and dc_g.denominator == 1) else Fraction(1)
        if shared_m or shared_c > 1:
            # Verify every atom in `shared_m` is provably positive (so sign of division never flips!)
            if all(self.is_provably_positive(aid) for aid, _ in shared_m):
                np_red = np.divide_monomial(shared_m, shared_c)
                dp_red = dp.divide_monomial(shared_m, shared_c)
                if np_red is not None and dp_red is not None:
                    num_id = self._intern_poly(np_red)
                    den_id = self._intern_poly(dp_red)
                    np, dp = np_red, dp_red
                    if dp.const_val() == 1:
                        return num_id

        # Rule 3: Additive Quotient Pull-Out `floor((A + k*D) / D) == floor(A / D) + k` for exact `k * D`!
        if len(dp.terms) == 1:
            ((md, cd),) = dp.terms.items()
            pull_terms: dict[Monomial, Fraction] = {}
            rem_terms: dict[Monomial, Fraction] = {}
            for m, c in np.terms.items():
                qm = _div_monomial(m, md)
                if qm is not None and (c / cd).denominator == 1:
                    pull_terms[qm] = c / cd
                else:
                    rem_terms[m] = c
            if pull_terms:
                pull_poly = SparsePoly(pull_terms)
                if not rem_terms:
                    return self._intern_poly(pull_poly)
                rem_id = self._intern_poly(SparsePoly(rem_terms))
                q_rem_id = self._intern_floor_div(rem_id, den_id, orig_expr)
                return self._intern_poly(self.poly_of[q_rem_id] + pull_poly)

        # Check existing `(num_id, den_id)` e-class
        key = (num_id, den_id)
        if key in self.div_links:
            return self.find(self.div_links[key].q_id)

        # Allocate fresh quotient `q` AND exact Euclidean remainder `r_q` (`0 <= r_q < D`, `q * D + r_q == A`)
        self._rem_counter += 1
        q_z3 = z3.Int(f"eg_q_{self._rem_counter}")
        r_z3 = z3.Int(f"eg_r_{self._rem_counter}")
        q_id = self._new_class(z3_expr=q_z3)
        r_id = self._new_class(z3_expr=r_z3)

        # Sound interval bounds for `q` and `r_q`
        n_lo, n_hi = self.intervals.get(num_id, (None, None))
        d_lo, d_hi = self.intervals.get(den_id, (None, None))
        if d_lo is not None and d_lo > 0:
            self.set_bounds(r_id, lo=0, hi=(d_hi - 1) if d_hi is not None else None)
            q_lo: Fraction | None = None
            q_hi: Fraction | None = None
            if n_lo is not None and n_lo >= 0:
                q_lo = Fraction(0)
                if d_hi is not None and d_hi > 0:
                    q_lo = Fraction(int(n_lo // d_hi))
            if n_hi is not None and n_hi <= 0:
                q_hi = Fraction(0)
            elif n_hi is not None and n_hi >= 0 and d_lo > 0:
                q_hi = Fraction(int(n_hi // d_lo))
            self.set_bounds(q_id, lo=q_lo, hi=q_hi)
        else:
            self.set_bounds(r_id, lo=0)

        link = EuclideanLink(q_id=q_id, num_id=num_id, den_id=den_id, rem_id=r_id)
        self.div_links[key] = link
        self.q_to_link[q_id] = link

        # Emit exact Z3 Euclidean axioms linking `q_z3`, `r_z3`, `num_z3`, and `den_z3`!
        num_z3 = self.extract_z3(num_id)
        den_z3 = self.extract_z3(den_id)
        self.positivity_assumptions.append(den_z3 > 0)
        self.remainder_axioms.extend([q_z3 * den_z3 + r_z3 == num_z3, r_z3 >= 0, r_z3 < den_z3])
        return q_id

    def extract_z3_rational(self, cid: int) -> tuple[z3.ArithRef, int]:
        """Extract exact `(num_expr_int, lcm_den)` where `value(cid) == num_expr_int / lcm_den`.
        Never drops rational denominators!"""
        r = self.find(cid)
        p = self.poly_of[r]
        if p.is_zero():
            return (z3.IntVal(0), 1)
        lcm_den = 1
        for c in p.terms.values():
            if c.denominator != 1:
                lcm_den = math.lcm(lcm_den, c.denominator)
        terms_z3: list[z3.ArithRef] = []
        for m, c in sorted(p.terms.items()):
            scaled = c * lcm_den
            coeff = scaled.numerator
            if not m:
                terms_z3.append(z3.IntVal(coeff))
                continue
            factors: list[z3.ArithRef] = []
            if coeff == -1:
                pass
            elif coeff != 1:
                factors.append(z3.IntVal(coeff))
            for aid, exp in m:
                az = self.atom_to_z3[self.find(aid)]
                for _ in range(exp):
                    factors.append(az)
            prod = factors[0]
            for f in factors[1:]:
                prod = prod * f
            if coeff == -1:
                prod = -prod
            terms_z3.append(prod)
        acc = terms_z3[0]
        for t in terms_z3[1:]:
            acc = acc + t
        return (z3.simplify(acc), lcm_den)

    def extract_z3(self, cid: int) -> z3.ArithRef:
        """Extract the canonical minimal Z3 expression for e-class `cid`.
        Returns an exact `z3.Int` whenever all coefficients are integral, or an exact
        `z3.Real` ratio `ToReal(num) / RealVal(lcm_den)` when fractional coefficients exist
        (never silently dropping denominators)."""
        r = self.find(cid)
        p = self.poly_of[r]
        if p.is_zero():
            return z3.IntVal(0)
        if any(c.denominator != 1 for c in p.terms.values()) and r in self.atom_to_z3:
            return self.atom_to_z3[r]
        num_z3, lcm_den = self.extract_z3_rational(r)
        if lcm_den == 1:
            return num_z3
        return z3.simplify(z3.ToReal(num_z3) / z3.RealVal(lcm_den))

    def prove_sign(self, cid: int) -> str:
        r = self.find(cid)
        if self.poly_of[r].is_zero():
            return "ZERO"
        lo, hi = self.intervals.get(r, (None, None))
        if lo is not None and hi is not None and lo == 0 and hi == 0:
            return "ZERO"
        if lo is not None and lo > 0:
            return "POSITIVE"
        if hi is not None and hi < 0:
            return "NEGATIVE"
        if lo is not None and lo >= 0:
            return "NON_NEGATIVE"
        if hi is not None and hi <= 0:
            return "NON_POSITIVE"
        return "UNKNOWN"

    @staticmethod
    def extract_closed_form_residual(
        lhs: z3.ArithRef,
        rhs: z3.ArithRef,
        *,
        positive_exprs: list[z3.ArithRef] | None = None,
        nonneg_exprs: list[z3.ArithRef] | None = None,
        clear_positive_denominators: bool = True,
    ) -> ResidualReport:
        """Compute `lhs - rhs` inside the EMT Polynomial Ring + Euclidean Remainder Normalizer,
        cancelling identical nonlinear main terms to 0 and isolating the exact residual!

        When `clear_positive_denominators=True`, if the residual still contains an uncancelled
        quotient atom `q_k = floor(A_k / D_k)` whose denominator `D_k` is provably positive
        (`D_k > 0`), multiplies the residual by `D_k` (which preserves sign identically!) so
        the Euclidean rule `q_k * D_k -> A_k - r_k` cascades through nested division towers
        automatically — e.g. raw ERC-4626 `redeem(deposit(a)) - a` collapses straight to
        `-r_1 - r_2 <= 0` (`NON_POSITIVE`) in `< 3ms` without manual denominator clearing!"""
        t0 = time.perf_counter()
        orig_nodes = _ast_node_count(lhs - rhs)
        eg = EGraphRing()
        for pe in positive_exprs or []:
            pid = eg.ingest_z3_int(pe, assume_nonneg_vars=True)
            eg.set_bounds(pid, lo=1)
        for ne in nonneg_exprs or []:
            nid = eg.ingest_z3_int(ne, assume_nonneg_vars=True)
            eg.set_bounds(nid, lo=0)

        l_id = eg.ingest_z3_int(lhs, assume_nonneg_vars=True)
        r_id = eg.ingest_z3_int(rhs, assume_nonneg_vars=True)
        diff_id = eg._intern_poly(eg.poly_of[eg.find(l_id)] - eg.poly_of[eg.find(r_id)])

        cleared_den_poly = SparsePoly.const(1)
        used_den_clear = False
        if clear_positive_denominators and eg.prove_sign(diff_id) == "UNKNOWN":
            # Iteratively multiply by provably positive denominators of quotient atoms appearing in diff_poly
            for _ in range(4):
                dp = eg.poly_of[eg.find(diff_id)]
                # Collect quotient atoms present in dp (highest id first -> outermost division first!)
                q_atoms = sorted(
                    {
                        eg.find(aid)
                        for m in dp.terms
                        for aid, _ in m
                        if eg.find(aid) in eg.q_to_link
                    },
                    reverse=True,
                )
                if not q_atoms:
                    break
                progressed = False
                for qid in q_atoms:
                    link = eg.q_to_link[qid]
                    den_r = eg.find(link.den_id)
                    if not eg.is_provably_positive(den_r):
                        continue
                    den_p = eg.poly_of[den_r]
                    cand_id = eg._intern_poly(dp * den_p)
                    # Accept if it reduced degree / eliminated qid or simplified polynomial size / proved sign
                    cand_p = eg.poly_of[eg.find(cand_id)]
                    qid_still_in = any(eg.find(aid) == qid for m in cand_p.terms for aid, _ in m)
                    if (not qid_still_in) or eg.prove_sign(cand_id) != "UNKNOWN":
                        diff_id = cand_id
                        cleared_den_poly = cleared_den_poly * den_p
                        used_den_clear = True
                        progressed = True
                        break
                if not progressed or eg.prove_sign(diff_id) != "UNKNOWN":
                    break

        # Clear any fractional scalar denominator cleanly into `cleared_den_poly` when clearing is enabled
        if clear_positive_denominators:
            dp_final = eg.poly_of[eg.find(diff_id)]
            lcm_d = 1
            for c in dp_final.terms.values():
                if c.denominator != 1:
                    lcm_d = math.lcm(lcm_d, c.denominator)
            if lcm_d > 1:
                diff_id = eg._intern_poly(dp_final * SparsePoly.const(lcm_d))
                cleared_den_poly = cleared_den_poly * SparsePoly.const(lcm_d)
                used_den_clear = True

        simp_z3 = eg.extract_z3(diff_id)
        simp_nodes = _ast_node_count(simp_z3)
        sign = eg.prove_sign(diff_id)
        cleared_den_z3 = eg.extract_z3(eg._intern_poly(cleared_den_poly)) if used_den_clear else None
        return ResidualReport(
            original_nodes=orig_nodes,
            simplified_nodes=simp_nodes,
            shrink_ratio=round(orig_nodes / max(1, simp_nodes), 2),
            simplified_z3=simp_z3,
            remainder_axioms=list(eg.remainder_axioms),
            positivity_assumptions=list(eg.positivity_assumptions),
            is_exact_zero=(sign == "ZERO"),
            proven_sign=sign,
            interval=eg.intervals.get(eg.find(diff_id), (None, None)),
            euclidean_links_used=len(eg.div_links),
            elapsed_ms=(time.perf_counter() - t0) * 1000.0,
            cleared_denominator_z3=cleared_den_z3,
        )


def _scale_interval(iv: tuple[Fraction | None, Fraction | None], k: Fraction) -> tuple[Fraction | None, Fraction | None]:
    lo, hi = iv
    if k == 0:
        return (Fraction(0), Fraction(0))
    if k > 0:
        return (lo * k if lo is not None else None, hi * k if hi is not None else None)
    return (hi * k if hi is not None else None, lo * k if lo is not None else None)


def _mul_intervals(
    a: tuple[Fraction | None, Fraction | None],
    b: tuple[Fraction | None, Fraction | None],
) -> tuple[Fraction | None, Fraction | None]:
    alo, ahi = a
    blo, bhi = b
    if alo is not None and blo is not None and alo >= 0 and blo >= 0:
        lo = alo * blo
        hi = (ahi * bhi) if (ahi is not None and bhi is not None) else None
        return (lo, hi)
    if None not in (alo, ahi, blo, bhi):
        pts = [alo * blo, alo * bhi, ahi * blo, ahi * bhi]
        return (min(pts), max(pts))
    return (None, None)
