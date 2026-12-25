"""Continuum V11 Breakthrough #1: Stoichiometric Conservation Kernel (`ker(N^T)`),
Leave-One-Out Broken-Symmetry Rank-Jump & Veronese-2 Rational-vs-Integer Rounding-Defect Engine (`stoichiometry.py`).

Applies **Chemical Reaction Network Theory (CRNT) / Petri-Net P-Invariants** + **Exact Rational
Vanishing-Ideal Invariant Synthesis** directly to lifted EVM/Yul state transitions:
  1. Extracts unified state coordinates across contracts:
     - Base slots & 256-bit ERC-7201 / AppStorage slots,
     - Auto-unpacked packed bitfields (`fs.packed_bitfields`),
     - `SymbolicTokenLedger` ERC-20 pool/contract balances,
     - **Exact Aggregate Mapping Sums** `Sigma_r = sum_k M[k]` (automatically discovering
       `totalSupply == sum(balances)` & `totalShares == sum(sharesOf)` without quantified arrays!).
  2. Computes exact rational RREF left nullspace `ker_Q(N^T)` + exact-rational **LLL Lattice Reduction**
     to AUTOMATICALLY DISCOVER hidden $m$-dimensional conservation laws `c^T S = const` (zero guessing!).
  3. **Leave-One-Function-Out Rank-Jump Theorem**:
     `dim ker(N_{-j}^T) > dim ker(N^T)` immediately identifies ANY function `f_j` breaking a multi-variable
     conservation law preserved by every sibling function — generalizing 2-slot desync mining to
     arbitrary $m$-dimensional coupled balance sheets!
  4. **Veronese Degree-2 Rational-Relaxed (`T^Q`) vs Integer (`T^Z`) Separation**:
     Discovers nonlinear invariants (`x * y = k`, share-price conservation) in exact `fractions.Fraction`,
     then computes exact integer-vs-rational rounding defect `R_f = P(T_f^Z) - P(T_f^Q)` across every
     function to pinpoint wrong-direction rounding leaks automatically!
"""

from __future__ import annotations

from dataclasses import dataclass, field
from fractions import Fraction
import math
import time
from typing import Any

import z3

from algevm.reducers import BVToIntCompiler
from algevm.socratic import ConservationSpec
from algevm.stitcher import SeamReport
from algevm.sym_evm import BV0, BV256, as_int, bv, fold_concrete_keccak
from algevm.types import ContractArtifact, MASK160, MASK256, PathSummary


# ============================================================================
# 1. Exact Rational Linear Algebra (`Fraction` RREF Nullspace + Exact LLL)
# ============================================================================

def exact_rref_nullspace(rows: list[list[Fraction]]) -> list[list[int]]:
    """Compute exact primitive integer basis for the RIGHT nullspace `{x in Z^n : A x = 0}`
    using exact `fractions.Fraction` Gauss-Jordan RREF (ZERO floating-point error!)."""
    if not rows:
        return []
    m = len(rows)
    n = len(rows[0])
    A = [list(r) for r in rows]

    pivot_cols: list[int] = []
    r = 0
    for c in range(n):
        if r >= m:
            break
        piv = None
        for i in range(r, m):
            if A[i][c] != 0:
                piv = i
                break
        if piv is None:
            continue
        A[r], A[piv] = A[piv], A[r]
        pv = A[r][c]
        A[r] = [v / pv for v in A[r]]
        for i in range(m):
            if i != r and A[i][c] != 0:
                fac = A[i][c]
                A[i] = [A[i][j] - fac * A[r][j] for j in range(n)]
        pivot_cols.append(c)
        r += 1

    pivot_set = set(pivot_cols)
    free_cols = [c for c in range(n) if c not in pivot_set]
    basis: list[list[int]] = []
    for fc in free_cols:
        vec = [Fraction(0)] * n
        vec[fc] = Fraction(1)
        for row_idx, pc in enumerate(pivot_cols):
            vec[pc] = -A[row_idx][fc]
        basis.append(_primitive_int_vec(vec))
    return basis


def exact_left_nullspace(matrix_m_by_k: list[list[Fraction]], *, max_lll_dim: int = 24) -> list[list[int]]:
    """Compute exact primitive integer basis for `ker_Q(N^T) = {c in Z^m : c^T N = 0}`."""
    if not matrix_m_by_k:
        return []
    m = len(matrix_m_by_k)
    k = len(matrix_m_by_k[0])
    if k == 0:
        return [[1 if i == j else 0 for j in range(m)] for i in range(m)]
    # Transpose N (m x k) -> N^T (k x m)
    nt = [[matrix_m_by_k[i][j] for i in range(m)] for j in range(k)]
    basis = exact_rref_nullspace(nt)
    # V12 Fix: Avoid O(d^4) exact-Fraction LLL explosion on high-dimensional Veronese-2 bases!
    if len(basis) <= max_lll_dim:
        return lll_reduce_basis(basis)
    return basis


def _primitive_int_vec(vec: list[Fraction]) -> list[int]:
    lcm_den = 1
    for x in vec:
        lcm_den = math.lcm(lcm_den, x.denominator)
    ints = [int(x * lcm_den) for x in vec]
    g = 0
    for v in ints:
        g = math.gcd(g, abs(v))
    if g > 1:
        ints = [v // g for v in ints]
    # Canonical sign: first nonzero entry positive
    for v in ints:
        if v != 0:
            if v < 0:
                ints = [-x for x in ints]
            break
    return ints


def _dot_q(u: list[Fraction], v: list[Fraction]) -> Fraction:
    return sum((a * b for a, b in zip(u, v)), Fraction(0))


def _round_nearest_q(x: Fraction) -> int:
    # Exact nearest integer (ties half-up)
    q, r = divmod(x.numerator, x.denominator)
    if 2 * r >= x.denominator:
        return q + 1
    return q


def lll_reduce_basis(basis: list[list[int]], delta: Fraction = Fraction(3, 4)) -> list[list[int]]:
    """Exact-rational LLL lattice basis reduction yielding shortest, sparsest conservation laws!"""
    if len(basis) <= 1:
        return [list(v) for v in basis]
    B: list[list[Fraction]] = [[Fraction(x) for x in v] for v in basis]
    n = len(B)

    def gram_schmidt() -> tuple[list[list[Fraction]], list[list[Fraction]], list[Fraction]]:
        B_star: list[list[Fraction]] = []
        mu: list[list[Fraction]] = [[Fraction(0)] * n for _ in range(n)]
        norms: list[Fraction] = []
        for i in range(n):
            v = list(B[i])
            for j in range(i):
                if norms[j] != 0:
                    mu[i][j] = _dot_q(B[i], B_star[j]) / norms[j]
                    v = [v[t] - mu[i][j] * B_star[j][t] for t in range(len(v))]
            B_star.append(v)
            norms.append(_dot_q(v, v))
        return B_star, mu, norms

    B_star, mu, norms = gram_schmidt()
    k = 1
    guard = 0
    while k < n and guard < 2000:
        guard += 1
        for j in range(k - 1, -1, -1):
            if abs(mu[k][j]) > Fraction(1, 2):
                q = _round_nearest_q(mu[k][j])
                B[k] = [B[k][t] - q * B[j][t] for t in range(len(B[k]))]
                B_star, mu, norms = gram_schmidt()
        if norms[k] >= (delta - mu[k][k - 1] ** 2) * norms[k - 1]:
            k += 1
        else:
            B[k], B[k - 1] = B[k - 1], B[k]
            B_star, mu, norms = gram_schmidt()
            k = max(k - 1, 1)

    return [_primitive_int_vec(v) for v in B]


# ============================================================================
# 2. Data Structures & Unified Bytecode State Coordinates
# ============================================================================

@dataclass(frozen=True)
class StateCoordinate:
    """One atomic numeric coordinate in the unified multi-contract protocol state vector."""

    coord_id: str
    contract: str
    address: int
    kind: str                                   # slot | bitfield | mapping_sum | token_bal | kv_key | kv_family_sum
    slot_or_root: int
    bit_offset: int = 0
    bit_width: int = 256
    token_addr: int | None = None
    label: str = ""
    kv_world_key: int | None = None
    kv_key_label: str = ""


@dataclass
class ConservationLaw:
    """Automatically discovered multi-variable conservation invariant (`degree 1` linear or `degree 2` Veronese)."""

    law_id: str
    degree: int                                 # 1 (linear sum c_i S_i = const) | 2 (quadratic/bilinear)
    coeffs: dict[str, int]                      # coordinate/monomial label -> integer coefficient
    equation_str: str
    preserved_functions: list[str]
    broken_by_functions: list[str]
    z3_inductively_certified: bool = False
    rounding_sign_by_fn: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "law_id": self.law_id,
            "degree": self.degree,
            "coeffs": dict(self.coeffs),
            "equation_str": self.equation_str,
            "preserved_functions": list(self.preserved_functions),
            "broken_by_functions": list(self.broken_by_functions),
            "z3_inductively_certified": self.z3_inductively_certified,
            "rounding_sign_by_fn": dict(self.rounding_sign_by_fn),
        }


@dataclass
class BrokenSymmetryAlert:
    """Detected Leave-One-Out conservation rank jump or wrong-direction rounding symmetry break."""

    alert_id: str
    kind: str                                   # LEAVE_ONE_OUT_CONSERVATION_BREAK | VERONESE_ROUNDING_DIRECTION_FLIP
    law: ConservationLaw
    breaker_function: str
    rank_jump: int
    witness_delta: Fraction | int
    diagnostics: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "alert_id": self.alert_id,
            "kind": self.kind,
            "law_id": self.law.law_id,
            "equation_str": self.law.equation_str,
            "breaker_function": self.breaker_function,
            "rank_jump": self.rank_jump,
            "witness_delta": str(self.witness_delta),
            "diagnostics": self.diagnostics,
        }


@dataclass
class StoichiometryReport:
    """Full V11 Stoichiometric Conservation Kernel & Broken-Symmetry Discovery Certificate."""

    coordinates: list[StateCoordinate]
    functions_analyzed: list[str]
    linear_laws: list[ConservationLaw]
    quadratic_laws: list[ConservationLaw]
    broken_symmetries: list[BrokenSymmetryAlert]
    nullity_full: int
    elapsed_ms: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": "algevm.stoichiometry_report.v1",
            "coordinates": [c.label or c.coord_id for c in self.coordinates],
            "functions_analyzed": list(self.functions_analyzed),
            "nullity_full": self.nullity_full,
            "linear_laws": [l.to_dict() for l in self.linear_laws],
            "quadratic_laws": [l.to_dict() for l in self.quadratic_laws],
            "broken_symmetries": [b.to_dict() for b in self.broken_symmetries],
            "elapsed_ms": round(self.elapsed_ms, 1),
        }

    def to_conservation_spec(self, *, spec_id: str = "SPEC-STOICH-AUTO", seam_id: str = "SEAM-AUTO") -> ConservationSpec:
        """Auto-generate a grounded V10 Socratic `ConservationSpec` from discovered laws!"""
        contracts = sorted({c.contract for c in self.coordinates})
        all_laws = self.linear_laws + self.quadratic_laws
        eq = " ; ".join(l.equation_str for l in all_laws[:3]) if all_laws else "No exact linear/deg-2 conservation law"
        backing = [c.label or c.coord_id for c in self.coordinates if c.kind in ("token_bal", "slot")][:4] or [self.coordinates[0].label]
        liab = [c.label or c.coord_id for c in self.coordinates if c.kind in ("mapping_sum", "bitfield", "slot")][-4:] or [self.coordinates[-1].label]
        qs = [
            f"Broken symmetry detected on {b.breaker_function} violating {b.law.equation_str}"
            for b in self.broken_symmetries[:4]
        ] or ["Can multi-step transitions or rounding defects break the discovered conservation kernel?"]
        return ConservationSpec(
            spec_id=spec_id,
            seam_id=seam_id,
            contracts=contracts or ["Protocol"],
            backing_terms=backing,
            liability_terms=liab,
            conservation_equation=eq,
            coupled_slots=[c.label or c.coord_id for c in self.coordinates[:8]],
            value_objective="DeltaV_attacker(S_0 -> S_k) > 0 OR ConservationLaw violation != 0",
            open_stress_questions=qs,
        )


# ============================================================================
# 3. Exact Symbolic Mapping-Sum Delta Extractor & Exact Rational Evaluator
# ============================================================================

def _extract_mapping_net_delta_int(ps: PathSummary, root_slot: int, comp: BVToIntCompiler) -> z3.ArithRef:
    """Walk the `Store` chain of `ps.storage_out` and compute the EXACT symbolic net sum change
    `Delta Sigma_r = sum_{distinct written keys k} (M_final[k] - M_init[k])` for mapping `root_slot`!
    Properly deduplicates keys written multiple times in the same tx (even symbolic aliasing `k1 == k2`)!"""
    writes: list[tuple[z3.BitVecRef, z3.BitVecRef]] = []  # ordered chronological (key_slot_bv, written_val_bv)

    def walk(arr: Any) -> None:
        if not z3.is_app(arr):
            return
        if arr.decl().kind() == z3.Z3_OP_STORE:
            walk(arr.arg(0))
            k_expr = fold_concrete_keccak(arr.arg(1))
            if z3.is_app(k_expr) and k_expr.decl().name() == "K64" and k_expr.num_args() == 2:
                if as_int(k_expr.arg(1)) == root_slot:
                    writes.append((k_expr, arr.arg(2)))

    walk(ps.storage_out)
    if not writes:
        return z3.IntVal(0)

    # Walk chronological writes, maintaining final value per distinct written slot via last-write wins
    # Exact telescoping sum: for each write index i, its contribution `(new_val_i - prev_val_i)`
    # summed sequentially equals `sum_{distinct k} (M_final[k] - M_init[k])` REGARDLESS of key aliasing!
    # Proof: if k_1 == k_2, `(v1 - M0[k1]) + (v2 - v1) = v2 - M0[k1]`!
    # If k_1 != k_2, `(v1 - M0[k1]) + (v2 - M0[k2])`!
    cur_arr = ps.storage_in
    total_delta: z3.ArithRef = z3.IntVal(0)
    for k_bv, v_bv in writes:
        prev_v = comp.to_int(z3.Select(cur_arr, k_bv))
        new_v = comp.to_int(v_bv)
        total_delta = total_delta + (new_v - prev_v)
        cur_arr = z3.Store(cur_arr, k_bv, v_bv)
    return total_delta


def _eval_bv_as_rational(
    expr: Any,
    model: z3.ModelRef,
    comp: BVToIntCompiler,
    *,
    memo: dict[int, tuple[Any, Fraction]] | None = None,
) -> Fraction:
    """Evaluate a lifted Z3 BV256 expression in EXACT RATIONAL ARITHMETIC (`T^Q`) where
    `BUDIV(a, b)` evaluates to exact rational `a / b` (zero floor truncation!) and `BUREM` to `0`,
    anchored at the concrete inputs/pre-storage of `model`!"""
    if memo is None:
        memo = {}
    if isinstance(expr, int):
        return Fraction(expr)
    if z3.is_bv_value(expr):
        return Fraction(expr.as_long())
    if z3.is_int_value(expr):
        return Fraction(expr.as_long())
    eid = expr.get_id()
    hit = memo.get(eid)
    if hit is not None and hit[0].eq(expr):
        return hit[1]

    def _finish(val: Fraction) -> Fraction:
        memo[eid] = (expr, val)
        return val

    if not z3.is_app(expr):
        v = model.eval(comp.to_int(expr), model_completion=True)
        return _finish(Fraction(v.as_long() if z3.is_int_value(v) else 0))

    kind = expr.decl().kind()
    if kind == z3.Z3_OP_UNINTERPRETED:
        v = model.eval(comp.to_int(expr), model_completion=True)
        return _finish(Fraction(v.as_long() if z3.is_int_value(v) else 0))
    if kind == z3.Z3_OP_SELECT:
        arr = expr.arg(0)
        idx = expr.arg(1)
        # If reading from a mutated Store chain, evaluate through Store rationally; if leaf storage_in, read from model!
        if z3.is_app(arr) and arr.decl().kind() == z3.Z3_OP_STORE:
            idx_v = model.eval(comp.to_int(idx), model_completion=True).as_long()
            k_v = model.eval(comp.to_int(arr.arg(1)), model_completion=True).as_long()
            if idx_v == k_v:
                return _finish(_eval_bv_as_rational(arr.arg(2), model, comp, memo=memo))
            return _finish(_eval_bv_as_rational(z3.Select(arr.arg(0), idx), model, comp, memo=memo))
        v = model.eval(comp.to_int(expr), model_completion=True)
        return _finish(Fraction(v.as_long() if z3.is_int_value(v) else 0))
    if kind == z3.Z3_OP_ITE:
        cond_b = model.eval(comp.to_bool(expr.arg(0)), model_completion=True)
        branch = expr.arg(1) if z3.is_true(cond_b) else expr.arg(2)
        return _finish(_eval_bv_as_rational(branch, model, comp, memo=memo))
    if kind == z3.Z3_OP_BADD:
        total = Fraction(0)
        for i in range(expr.num_args()):
            ai = expr.arg(i)
            ci = as_int(ai)
            if ci is not None and ai.size() == 256 and ci > (1 << 255):
                total -= Fraction((1 << 256) - ci)
            else:
                total += _eval_bv_as_rational(ai, model, comp, memo=memo)
        return _finish(total)
    if kind == z3.Z3_OP_BSUB:
        return _finish(
            _eval_bv_as_rational(expr.arg(0), model, comp, memo=memo)
            - _eval_bv_as_rational(expr.arg(1), model, comp, memo=memo)
        )
    if kind == z3.Z3_OP_BMUL:
        prod = Fraction(1)
        for i in range(expr.num_args()):
            ai = expr.arg(i)
            ci = as_int(ai)
            if ci is not None and ai.size() == 256 and ci == (1 << 256) - 1:
                prod = -prod
            else:
                prod *= _eval_bv_as_rational(ai, model, comp, memo=memo)
        return _finish(prod)
    if kind in (z3.Z3_OP_BUDIV, z3.Z3_OP_BUDIV_I):
        num = _eval_bv_as_rational(expr.arg(0), model, comp, memo=memo)
        den = _eval_bv_as_rational(expr.arg(1), model, comp, memo=memo)
        return _finish(Fraction(0) if den == 0 else num / den)
    if kind in (z3.Z3_OP_BUREM, z3.Z3_OP_BUREM_I):
        return _finish(Fraction(0))
    if kind == z3.Z3_OP_ZERO_EXT:
        return _finish(_eval_bv_as_rational(expr.arg(0), model, comp, memo=memo))

    # Fallback: read exact concrete value from model
    v = model.eval(comp.to_int(expr), model_completion=True)
    return _finish(Fraction(v.as_long() if z3.is_int_value(v) else 0))


def _base_array_of(arr: Any) -> Any:
    """Walk a Z3 `Store(Store(base, k1, v1), k2, v2)` chain back to its initial array `base`."""
    cur = arr
    depth = 0
    while z3.is_app(cur) and cur.decl().kind() == z3.Z3_OP_STORE and depth < 128:
        cur = cur.arg(0)
        depth += 1
    return cur


def _coord_pre_post_int(
    coord: StateCoordinate,
    ps: PathSummary,
    comp: BVToIntCompiler,
) -> tuple[z3.ArithRef, z3.ArithRef, z3.BitVecRef | None, z3.BitVecRef | None]:
    """Return `(pre_int, post_int, pre_bv, post_bv)` for one coordinate on `ps`."""
    if coord.kind == "kv_key" and coord.kv_world_key is not None:
        arr_out = (ps.world_storage_out or {}).get(coord.kv_world_key)
        if arr_out is None:
            return (z3.IntVal(0), z3.IntVal(0), None, None)
        arr_in = _base_array_of(arr_out)
        k_bv = bv(coord.slot_or_root)
        pre_bv = z3.Select(arr_in, k_bv)
        post_bv = z3.Select(arr_out, k_bv)
        return (comp.to_int(pre_bv), comp.to_int(post_bv), pre_bv, post_bv)
    if coord.kind == "kv_family_sum" and coord.kv_world_key is not None:
        writes = [
            kw
            for kw in (getattr(ps, "kv_writes", None) or [])
            if kw.get("world_key") == coord.kv_world_key and kw.get("key_label") == coord.kv_key_label
        ]
        if not writes:
            return (z3.IntVal(0), z3.IntVal(0), None, None)
        delta_terms = [comp.to_int(kw["new_val"]) - comp.to_int(kw["old_val"]) for kw in writes]
        net_delta = z3.Sum(*delta_terms) if len(delta_terms) > 1 else delta_terms[0]
        return (z3.IntVal(0), net_delta, None, None)
    if coord.kind == "mapping_sum":
        if ps.contract != coord.contract:
            return (z3.IntVal(0), z3.IntVal(0), None, None)
        delta = _extract_mapping_net_delta_int(ps, coord.slot_or_root, comp)
        return (z3.IntVal(0), delta, None, None)
    if coord.kind == "bitfield":
        if ps.contract != coord.contract:
            return (z3.IntVal(0), z3.IntVal(0), None, None)
        pre_raw = z3.Select(ps.storage_in, bv(coord.slot_or_root))
        post_raw = z3.Select(ps.storage_out, bv(coord.slot_or_root))
        hi = coord.bit_offset + coord.bit_width - 1
        pre_bv = z3.Extract(hi, coord.bit_offset, pre_raw)
        post_bv = z3.Extract(hi, coord.bit_offset, post_raw)
        return (comp.to_int(pre_bv), comp.to_int(post_bv), pre_bv, post_bv)
    if coord.kind == "token_bal" and coord.token_addr is not None:
        from algevm.token_ledger import SymbolicTokenLedger
        bkey = SymbolicTokenLedger.bal_world_key(coord.token_addr)
        if bkey in ps.world_storage_out:
            # Read post balance of contract
            post_bv = z3.Select(ps.world_storage_out[bkey], bv(coord.address & MASK160))
            return (z3.IntVal(0), comp.to_int(post_bv), None, post_bv)
    if ps.contract != coord.contract:
        return (z3.IntVal(0), z3.IntVal(0), None, None)
    pre_bv = z3.Select(ps.storage_in, bv(coord.slot_or_root))
    post_bv = z3.Select(ps.storage_out, bv(coord.slot_or_root))
    return (comp.to_int(pre_bv), comp.to_int(post_bv), pre_bv, post_bv)


def _format_linear_law(coords: list[StateCoordinate], vec: list[int]) -> tuple[dict[str, int], str]:
    coeffs: dict[str, int] = {}
    parts: list[str] = []
    for c, w in zip(coords, vec):
        if w == 0:
            continue
        lbl = c.label or c.coord_id
        coeffs[lbl] = w
        sign = " + " if (parts and w > 0) else (" - " if (parts and w < 0) else ("-" if w < 0 else ""))
        mag = abs(w)
        term = lbl if mag == 1 else f"{mag}*{lbl}"
        parts.append(sign + term)
    return coeffs, ("".join(parts) + " == const") if parts else "0 == 0"


# ============================================================================
# 4. Stoichiometric Conservation Kernel & Broken-Symmetry Discovery Engine
# ============================================================================

class StoichiometricKernelEngine:
    """Automatically discovers linear & degree-2 conservation laws `ker_Q(N^T)`, Leave-One-Out
    broken-symmetry functions, and Veronese-2 rational-vs-integer rounding leaks directly from bytecode."""

    @staticmethod
    def extract_state_coordinates(
        seam_report: SeamReport,
        *,
        contracts: dict[int, ContractArtifact] | None = None,
        ignore_slots: set[int] | None = None,
    ) -> list[StateCoordinate]:
        by_name = {art.name: (a, art) for a, art in (contracts or {}).items()}
        ignored = set(ignore_slots or ())
        coords: list[StateCoordinate] = []
        seen: set[str] = set()

        # Slots the DECLARED storage layout says hold exactly one full-width variable. The
        # bitfield inference works from observed AND-masks, so comparing a plain uint256
        # against a small constant (e.g. `vaultCash >= 100` -> mask 0x7f) looks identical to
        # a 7-bit packed field. Treating such a slot as packed makes the state coordinate a
        # narrow window, and a conservation law that holds on the full slot (`a - b` when both
        # decrease by 100) is then false inside that window, so a true law is reported broken.
        # The layout is authoritative, so it overrides the heuristic.
        unpacked_full_slots: set[tuple[str, int]] = set()
        for _a, _art in (contracts or {}).items():
            fields_by_slot: dict[int, list[Any]] = {}
            for sf in getattr(_art, "storage_fields", []) or []:
                fields_by_slot.setdefault(sf.slot, []).append(sf)
            for sl, flds in fields_by_slot.items():
                if len(flds) == 1 and int(getattr(flds[0], "byte_size", 0)) == 32:
                    unpacked_full_slots.add((_art.name, sl))

        # Collect packed bitfields per contract slot
        packed_by_contract_slot: dict[tuple[str, int], list[dict[str, Any]]] = {}
        for fkey, fs in seam_report.functions.items():
            if seam_report.caller_classes.get(fkey) == "PRIVILEGED_ADMIN":
                continue
            for pf in fs.packed_bitfields:
                sl = int(pf["slot_int"])
                if sl in ignored:
                    continue
                if (fs.contract, sl) in unpacked_full_slots:
                    continue
                key = (fs.contract, sl)
                lst = packed_by_contract_slot.setdefault(key, [])
                if not any(x["bit_offset"] == pf["bit_offset"] and x["bit_width"] == pf["bit_width"] for x in lst):
                    lst.append(pf)

        for fkey, fs in sorted(seam_report.functions.items()):
            if seam_report.caller_classes.get(fkey) == "PRIVILEGED_ADMIN" or not fs.success_paths:
                continue
            addr, art = by_name.get(fs.contract, (0, None))
            slot_names: dict[int, str] = {}
            if art is not None:
                for sf in art.storage_fields:
                    slot_names.setdefault(sf.slot, sf.label)

            for sl in sorted(fs.write_base_slots):
                if sl in ignored:
                    continue
                pfs = packed_by_contract_slot.get((fs.contract, sl))
                if pfs and len(pfs) >= 2:
                    for pf in sorted(pfs, key=lambda x: x["bit_offset"]):
                        cid = f"{fs.contract}.slot[{sl}][{pf['bits']}]"
                        if cid not in seen:
                            seen.add(cid)
                            coords.append(
                                StateCoordinate(
                                    coord_id=cid,
                                    contract=fs.contract,
                                    address=addr,
                                    kind="bitfield",
                                    slot_or_root=sl,
                                    bit_offset=int(pf["bit_offset"]),
                                    bit_width=int(pf["bit_width"]),
                                    label=cid,
                                )
                            )
                else:
                    lbl = f"{fs.contract}.{slot_names[sl]}" if sl in slot_names else f"{fs.contract}.slot[{sl}]"
                    cid = f"{fs.contract}.slot[{sl}]"
                    if cid not in seen:
                        seen.add(cid)
                        coords.append(
                            StateCoordinate(
                                coord_id=cid,
                                contract=fs.contract,
                                address=addr,
                                kind="slot",
                                slot_or_root=sl,
                                label=lbl,
                            )
                        )

            for root in sorted(fs.write_mapping_roots):
                if root in ignored:
                    continue
                lbl = f"sum({fs.contract}.{slot_names[root]})" if root in slot_names else f"sum({fs.contract}.map[{root}])"
                cid = f"{fs.contract}.map_sum[{root}]"
                if cid not in seen:
                    seen.add(cid)
                    coords.append(
                        StateCoordinate(
                            coord_id=cid,
                            contract=fs.contract,
                            address=addr,
                            kind="mapping_sum",
                            slot_or_root=root,
                            label=lbl,
                        )
                    )

            # V13.2 External KV-store (`DataStore`) coordinates (both concrete bytes32 keys and symbolic families!)
            for ps in fs.success_paths:
                for kw in (getattr(ps, "kv_writes", None) or []):
                    ns = kw.get("namespace", "uint")
                    if ns not in ("uint", "int"):
                        continue
                    wkey = int(kw["world_key"])
                    s_name = str(kw.get("store_name", "DataStore"))
                    s_addr = int(kw.get("store_addr", 0))
                    k_lbl = str(kw.get("key_label", "key"))
                    k_int = as_int(fold_concrete_keccak(kw["key_expr"]))
                    if k_int is not None:
                        cid = f"{s_name}.{ns}[{k_lbl}]"
                        if cid not in seen:
                            seen.add(cid)
                            coords.append(
                                StateCoordinate(
                                    coord_id=cid,
                                    contract=s_name,
                                    address=s_addr,
                                    kind="kv_key",
                                    slot_or_root=k_int,
                                    label=cid,
                                    kv_world_key=wkey,
                                    kv_key_label=k_lbl,
                                )
                            )
                    else:
                        cid = f"sum({s_name}.{ns}[{k_lbl}])"
                        if cid not in seen:
                            seen.add(cid)
                            coords.append(
                                StateCoordinate(
                                    coord_id=cid,
                                    contract=s_name,
                                    address=s_addr,
                                    kind="kv_family_sum",
                                    slot_or_root=0,
                                    label=cid,
                                    kv_world_key=wkey,
                                    kv_key_label=k_lbl,
                                )
                            )
        return coords

    @staticmethod
    def _sample_function_deltas(
        fs_key: str,
        ps: PathSummary,
        coords: list[StateCoordinate],
        *,
        n_samples: int = 5,
        timeout_ms: int = 600,
    ) -> list[dict[str, Any]]:
        """Sample exact diverse feasible transitions `(pre_Z, post_Z, pre_Q, post_Q)` directly via Z3
        with diversity-blocking clauses so degenerate `arg=0` samples never distort the nullspace!"""
        comp = BVToIntCompiler(wrap_arith=False)
        coord_exprs = [_coord_pre_post_int(c, ps, comp) for c in coords]
        g_conds = [comp.to_bool(g.expr) for g in ps.guards]
        ax = comp.extra_axioms()

        # Prefer realistic non-degenerate positive state & args (with fallback if path needs 0)
        pos_hints = []
        for idx, c in enumerate(coords):
            if c.kind in ("slot", "bitfield", "kv_key"):
                pre_i = coord_exprs[idx][0]
                pos_hints.append(z3.And(pre_i >= 10, pre_i <= 10**9))
        for a in ps.arg_syms:
            ai = comp.to_int(a)
            pos_hints.append(z3.And(ai >= 1, ai <= 10**6))

        samples: list[dict[str, Any]] = []
        s = z3.Solver()
        s.set("timeout", timeout_ms)
        s.add(*g_conds, *ax)

        # Require at least one coordinate changes if possible
        any_change = z3.Or(*[post_i != pre_i for pre_i, post_i, _, _ in coord_exprs]) if coord_exprs else z3.BoolVal(True)
        for sample_idx in range(n_samples):
            s.push()
            if sample_idx < n_samples - 1:
                s.add(any_change)
                if sample_idx == 0 and pos_hints:
                    # Try realistic positive state first; if UNSAT, fall back without hints
                    s.push()
                    s.add(*pos_hints)
                    if s.check() != z3.sat:
                        s.pop()
                        if s.check() != z3.sat:
                            s.pop()
                            break
                    else:
                        m = s.model()
                        s.pop()
                        s.pop()
                        samples.append(_extract_sample_record(m, coords, coord_exprs, comp))
                        # Block identical pre-state & arg tuple to force linearly independent columns!
                        _block_sample(s, m, ps, coord_exprs, comp)
                        continue
            if s.check() != z3.sat:
                s.pop()
                break
            m = s.model()
            s.pop()
            samples.append(_extract_sample_record(m, coords, coord_exprs, comp))
            _block_sample(s, m, ps, coord_exprs, comp)
        return samples

    @staticmethod
    def discover_conservation_and_broken_symmetries(
        seam_report: SeamReport,
        *,
        contracts: dict[int, ContractArtifact] | None = None,
        ignore_slots: set[int] | None = None,
        samples_per_path: int = 5,
        discover_quadratic: bool = True,
        verify_z3: bool = True,
        timeout_ms: int = 1200,
        max_wall_ms: int = 12_000,
        max_q2_coords: int = 10,
    ) -> StoichiometryReport:
        """Run the full V11 Stoichiometric Conservation Kernel + Leave-One-Out Broken-Symmetry +
        Veronese-2 Rational-vs-Integer Rounding-Defect Discovery pipeline over `seam_report`!"""
        t0 = time.perf_counter()
        wall_deadline = t0 + (max_wall_ms / 1000.0) if max_wall_ms > 0 else float("inf")
        coords = StoichiometricKernelEngine.extract_state_coordinates(
            seam_report, contracts=contracts, ignore_slots=ignore_slots
        )
        m = len(coords)
        if m < 2:
            return StoichiometryReport(coords, [], [], [], [], 0, (time.perf_counter() - t0) * 1000.0)

        # Sample transitions per permissionless function
        fn_samples: dict[str, list[dict[str, Any]]] = {}
        fn_summaries: dict[str, Any] = {}
        for fkey, fs in sorted(seam_report.functions.items()):
            if seam_report.caller_classes.get(fkey) == "PRIVILEGED_ADMIN" or not fs.success_paths:
                continue
            all_s: list[dict[str, Any]] = []
            for ps in fs.success_paths[:4]:
                all_s.extend(
                    StoichiometricKernelEngine._sample_function_deltas(
                        fkey, ps, coords, n_samples=samples_per_path, timeout_ms=min(timeout_ms, 600)
                    )
                )
            # Keep functions with at least one non-zero delta column
            nz = [s for s in all_s if any(d != 0 for d in s["delta_z"])]
            if nz:
                fn_samples[fkey] = nz
                fn_summaries[fkey] = fs

        fn_list = sorted(fn_samples.keys())
        if not fn_list:
            return StoichiometryReport(coords, [], [], [], [], m, (time.perf_counter() - t0) * 1000.0)

        # --- Level 1: Full Linear Stoichiometry Matrix N (m x M) ---
        full_cols: list[list[Fraction]] = []
        for fk in fn_list:
            for smp in fn_samples[fk]:
                full_cols.append([Fraction(x) for x in smp["delta_z"]])
        N_full = [[full_cols[j][i] for j in range(len(full_cols))] for i in range(m)]
        full_basis = exact_left_nullspace(N_full)

        linear_laws: list[ConservationLaw] = []
        law_counter = 0

        def _verify_linear_law_z3(vec: list[int], target_fns: list[str]) -> tuple[list[str], list[str]]:
            if not verify_z3:
                return (list(target_fns), [])
            preserved: list[str] = []
            broken: list[str] = []
            for fk in target_fns:
                fs = fn_summaries[fk]
                fn_ok = True
                for ps in fs.success_paths[:4]:
                    comp = BVToIntCompiler(wrap_arith=False)
                    lhs_d: z3.ArithRef = z3.IntVal(0)
                    for c, w in zip(coords, vec):
                        if w == 0:
                            continue
                        pre_i, post_i, _, _ = _coord_pre_post_int(c, ps, comp)
                        lhs_d = lhs_d + z3.IntVal(w) * (post_i - pre_i)
                    s = z3.Solver()
                    s.set("timeout", timeout_ms)
                    s.add(*[comp.to_bool(g.expr) for g in ps.guards], *comp.extra_axioms(), lhs_d != 0)
                    if s.check() != z3.unsat:
                        fn_ok = False
                        break
                if fn_ok:
                    preserved.append(fk)
                else:
                    broken.append(fk)
            return preserved, broken

        # Certify full global conservation laws
        for vec in full_basis:
            # Skip trivial 1-variable constant slots (slots never mutated by anything)
            if sum(1 for x in vec if x != 0) < 2:
                continue
            law_counter += 1
            coeffs, eq_str = _format_linear_law(coords, vec)
            pres, brk = _verify_linear_law_z3(vec, fn_list)
            linear_laws.append(
                ConservationLaw(
                    law_id=f"LAW-LIN-{law_counter:02d}",
                    degree=1,
                    coeffs=coeffs,
                    equation_str=eq_str,
                    preserved_functions=pres,
                    broken_by_functions=brk,
                    z3_inductively_certified=(verify_z3 and len(brk) == 0),
                )
            )

        # --- Leave-One-Function-Out Broken-Symmetry Rank-Jump Theorem! ---
        broken_alerts: list[BrokenSymmetryAlert] = []
        alert_counter = 0
        if len(fn_list) >= 2:
            full_dim = len(full_basis)
            for omit_fn in fn_list:
                loo_cols: list[list[Fraction]] = []
                for fk in fn_list:
                    if fk == omit_fn:
                        continue
                    for smp in fn_samples[fk]:
                        loo_cols.append([Fraction(x) for x in smp["delta_z"]])
                if not loo_cols:
                    continue
                N_loo = [[loo_cols[j][i] for j in range(len(loo_cols))] for i in range(m)]
                loo_basis = exact_left_nullspace(N_loo)
                rank_jump = len(loo_basis) - full_dim
                if rank_jump <= 0:
                    continue

                # Identify the exact new conservation vectors in ker(N_{-j}^T) \ ker(N^T)!
                for vec in loo_basis:
                    if sum(1 for x in vec if x != 0) < 2:
                        continue
                    # Check if omit_fn actually breaks `vec`
                    omit_deltas = [
                        sum(w * d for w, d in zip(vec, smp["delta_z"]))
                        for smp in fn_samples[omit_fn]
                    ]
                    nz_deltas = [d for d in omit_deltas if d != 0]
                    if not nz_deltas:
                        continue
                    # Confirm all other functions satisfy `vec` symbolically in Z3!
                    other_fns = [f for f in fn_list if f != omit_fn]
                    pres, brk_others = _verify_linear_law_z3(vec, other_fns)
                    if brk_others:
                        continue  # Not a true symmetry preserved by all siblings!
                    law_counter += 1
                    alert_counter += 1
                    coeffs, eq_str = _format_linear_law(coords, vec)
                    law = ConservationLaw(
                        law_id=f"LAW-SYM-{law_counter:02d}",
                        degree=1,
                        coeffs=coeffs,
                        equation_str=eq_str,
                        preserved_functions=pres,
                        broken_by_functions=[omit_fn],
                        z3_inductively_certified=verify_z3,
                    )
                    linear_laws.append(law)
                    broken_alerts.append(
                        BrokenSymmetryAlert(
                            alert_id=f"BROKEN-SYM-{alert_counter:02d}",
                            kind="LEAVE_ONE_OUT_CONSERVATION_BREAK",
                            law=law,
                            breaker_function=omit_fn,
                            rank_jump=rank_jump,
                            witness_delta=nz_deltas[0],
                            diagnostics=(
                                f"Rank jump +{rank_jump}: ALL sibling functions {pres} preserve `{eq_str}`, "
                                f"while `{omit_fn}` breaks it by delta={nz_deltas[0]:+d}!"
                            ),
                        )
                    )

        # --- Level 2: Veronese Degree-2 Rational-Relaxed (`T^Q`) vs Integer (`T^Z`) Separation ---
        quad_laws: list[ConservationLaw] = []
        if discover_quadratic and time.perf_counter() < wall_deadline:
            # Restrict to actually-mutated coordinates (including token_balance & mapping_sum!)
            # capped to `max_q2_coords` so 24KB contracts never hang in O(d^4) LLL!
            slot_indices = [
                i
                for i, c in enumerate(coords)
                if c.kind in ("slot", "bitfield", "token_balance", "mapping_sum")
                and any(smp["delta_z"][i] != 0 for fk in fn_list for smp in fn_samples[fk])
            ][:max_q2_coords]
            if len(slot_indices) >= 2:
                # Build degree-2 Veronese monomials: pairwise products S_i * S_j (i <= j)
                pairs: list[tuple[int, int]] = []
                for a_pos in range(len(slot_indices)):
                    for b_pos in range(a_pos, len(slot_indices)):
                        pairs.append((slot_indices[a_pos], slot_indices[b_pos]))
                # Build rational Veronese delta matrix over ALL transitions using exact T^Q!
                q_cols: list[list[Fraction]] = []
                for fk in fn_list:
                    for smp in fn_samples[fk]:
                        pre_q = smp["pre_q"]
                        post_q = smp["post_q"]
                        q_cols.append([post_q[i] * post_q[j] - pre_q[i] * pre_q[j] for i, j in pairs])
                if q_cols:
                    N_q2 = [[q_cols[col][row] for col in range(len(q_cols))] for row in range(len(pairs))]
                    q2_basis = exact_left_nullspace(N_q2)
                    for qvec in q2_basis:
                        # Skip pure squares of unchanging slots
                        active = [(pairs[k], qvec[k]) for k in range(len(pairs)) if qvec[k] != 0]
                        if not active:
                            continue
                        # Require at least one involved slot actually changes in some sample
                        involved_idx = {idx for (i, j), _ in active for idx in (i, j)}
                        if not any(
                            any(smp["delta_z"][idx] != 0 for idx in involved_idx)
                            for fk in fn_list
                            for smp in fn_samples[fk]
                        ):
                            continue
                        # Compute exact Integer-vs-Rational Rounding Defect `R_f = P(T^Z) - P(T^Q)` per function!
                        coeffs_q2: dict[str, int] = {}
                        eq_parts: list[str] = []
                        for (i, j), w in active:
                            li = coords[i].label or coords[i].coord_id
                            lj = coords[j].label or coords[j].coord_id
                            mlbl = f"{li}^2" if i == j else f"{li}*{lj}"
                            coeffs_q2[mlbl] = w
                            sign = " + " if (eq_parts and w > 0) else (" - " if (eq_parts and w < 0) else ("-" if w < 0 else ""))
                            eq_parts.append(sign + (mlbl if abs(w) == 1 else f"{abs(w)}*{mlbl}"))
                        eq_str_q2 = "".join(eq_parts) + " == const (rational)"

                        signs_by_fn: dict[str, str] = {}
                        neg_fns: list[tuple[str, Fraction]] = []
                        pos_fns: list[tuple[str, Fraction]] = []
                        for fk in fn_list:
                            defects: list[Fraction] = []
                            for smp in fn_samples[fk]:
                                pz = sum(w * Fraction(smp["post_z"][i] * smp["post_z"][j]) for (i, j), w in active)
                                pq = sum(w * (smp["post_q"][i] * smp["post_q"][j]) for (i, j), w in active)
                                defects.append(pz - pq)
                            if all(d == 0 for d in defects):
                                signs_by_fn[fk] = "EXACT_ZERO"
                            elif all(d >= 0 for d in defects):
                                signs_by_fn[fk] = "FAVORS_PLUS (>=0)"
                                pos_fns.append((fk, max(defects)))
                            elif all(d <= 0 for d in defects):
                                signs_by_fn[fk] = "FAVORS_MINUS (<=0)"
                                neg_fns.append((fk, min(defects)))
                            else:
                                signs_by_fn[fk] = "MIXED_SIGN"
                                neg_fns.append((fk, min(defects)))
                                pos_fns.append((fk, max(defects)))

                        law_counter += 1
                        qlaw = ConservationLaw(
                            law_id=f"LAW-Q2-{law_counter:02d}",
                            degree=2,
                            coeffs=coeffs_q2,
                            equation_str=eq_str_q2,
                            preserved_functions=list(fn_list),
                            broken_by_functions=[fk for fk, _ in neg_fns] if (pos_fns and neg_fns) else [],
                            z3_inductively_certified=False,
                            rounding_sign_by_fn=signs_by_fn,
                        )
                        quad_laws.append(qlaw)

                        # Flag opposite-sign rounding direction flips across sibling functions!
                        if pos_fns and neg_fns:
                            for bfn, bdelta in neg_fns:
                                alert_counter += 1
                                broken_alerts.append(
                                    BrokenSymmetryAlert(
                                        alert_id=f"ROUND-FLIP-{alert_counter:02d}",
                                        kind="VERONESE_ROUNDING_DIRECTION_FLIP",
                                        law=qlaw,
                                        breaker_function=bfn,
                                        rank_jump=0,
                                        witness_delta=bdelta,
                                        diagnostics=(
                                            f"Nonlinear rational invariant `{eq_str_q2}`: integer rounding defect "
                                            f"R_f = P(T^Z) - P(T^Q) flips negative ({bdelta}) on `{bfn}` while sibling(s) "
                                            f"{[p[0] for p in pos_fns]} round >= 0!"
                                        ),
                                    )
                                )

                # Leave-One-Function-Out on Veronese-2 T^Q!
                # Catches nonlinear formulas where a ceil-bias `(A + D - 1) / D` or buggy swap breaks a
                # rational quadratic invariant (e.g., `r0*r1 == const`) preserved by all sibling functions!
                if len(fn_list) >= 2 and time.perf_counter() < wall_deadline:
                    full_q2_nullity = len(q2_basis) if q_cols else 0
                    seen_q2_eqs = {ql.equation_str for ql in quad_laws}
                    for drop_fn in fn_list:
                        if time.perf_counter() >= wall_deadline:
                            break
                        sub_q_cols: list[list[Fraction]] = []
                        for fk in fn_list:
                            if fk == drop_fn:
                                continue
                            for smp in fn_samples[fk]:
                                pre_q = smp["pre_q"]
                                post_q = smp["post_q"]
                                sub_q_cols.append([post_q[i] * post_q[j] - pre_q[i] * pre_q[j] for i, j in pairs])
                        if not sub_q_cols:
                            continue
                        N_sub_q2 = [[sub_q_cols[col][row] for col in range(len(sub_q_cols))] for row in range(len(pairs))]
                        sub_q2_basis = exact_left_nullspace(N_sub_q2)
                        if len(sub_q2_basis) <= full_q2_nullity:
                            continue
                        rank_jump_q2 = len(sub_q2_basis) - full_q2_nullity
                        for qvec in sub_q2_basis:
                            active = [(pairs[k], qvec[k]) for k in range(len(pairs)) if qvec[k] != 0]
                            if not active:
                                continue
                            involved_idx = {idx for (i, j), _ in active for idx in (i, j)}
                            # Must involve >=2 distinct changing slots (e.g. r0*r1, not trivial c^2)
                            if len(involved_idx) < 2:
                                continue
                            if not any(
                                any(smp["delta_z"][idx] != 0 for idx in involved_idx)
                                for fk in fn_list
                                if fk != drop_fn
                                for smp in fn_samples[fk]
                            ):
                                continue
                            # Check that `drop_fn` actually violates it in T^Z or T^Q!
                            drop_deltas_z = [
                                sum(w * Fraction(smp["post_z"][i] * smp["post_z"][j] - smp["pre_z"][i] * smp["pre_z"][j]) for (i, j), w in active)
                                for smp in fn_samples[drop_fn]
                            ]
                            if all(d == 0 for d in drop_deltas_z):
                                continue
                            coeffs_q2 = {}
                            eq_parts = []
                            for (i, j), w in active:
                                li = coords[i].label or coords[i].coord_id
                                lj = coords[j].label or coords[j].coord_id
                                mlbl = f"{li}^2" if i == j else f"{li}*{lj}"
                                coeffs_q2[mlbl] = w
                                sign = " + " if (eq_parts and w > 0) else (" - " if (eq_parts and w < 0) else ("-" if w < 0 else ""))
                                eq_parts.append(sign + (mlbl if abs(w) == 1 else f"{abs(w)}*{mlbl}"))
                            eq_str_q2 = "".join(eq_parts) + " == const (rational)"
                            if eq_str_q2 in seen_q2_eqs:
                                continue
                            seen_q2_eqs.add(eq_str_q2)

                            signs_by_fn = {}
                            for fk in fn_list:
                                defects = [
                                    sum(w * Fraction(smp["post_z"][i] * smp["post_z"][j] - smp["pre_z"][i] * smp["pre_z"][j]) for (i, j), w in active)
                                    for smp in fn_samples[fk]
                                ]
                                if all(d == 0 for d in defects):
                                    signs_by_fn[fk] = "EXACT_ZERO"
                                elif all(d >= 0 for d in defects):
                                    signs_by_fn[fk] = "FAVORS_PLUS (>=0)"
                                elif all(d <= 0 for d in defects):
                                    signs_by_fn[fk] = "FAVORS_MINUS (<=0)"
                                else:
                                    signs_by_fn[fk] = "MIXED_SIGN"

                            law_counter += 1
                            qlaw = ConservationLaw(
                                law_id=f"LAW-Q2-{law_counter:02d}",
                                degree=2,
                                coeffs=coeffs_q2,
                                equation_str=eq_str_q2,
                                preserved_functions=[fk for fk in fn_list if fk != drop_fn],
                                broken_by_functions=[drop_fn],
                                z3_inductively_certified=False,
                                rounding_sign_by_fn=signs_by_fn,
                            )
                            quad_laws.append(qlaw)
                            alert_counter += 1
                            worst_d = min(drop_deltas_z, key=lambda d: (d >= 0, d))
                            broken_alerts.append(
                                BrokenSymmetryAlert(
                                    alert_id=f"Q2-BREAK-{alert_counter:02d}",
                                    kind="LEAVE_ONE_OUT_QUADRATIC_BREAK",
                                    law=qlaw,
                                    breaker_function=drop_fn,
                                    rank_jump=rank_jump_q2,
                                    witness_delta=worst_d,
                                    diagnostics=(
                                        f"Leave-One-Out Veronese-2 rank jump (+{rank_jump_q2}): `{eq_str_q2}` is "
                                        f"preserved by {[fk for fk in fn_list if fk != drop_fn]} yet BROKEN by "
                                        f"`{drop_fn}` (delta={worst_d}, signs={signs_by_fn})!"
                                    ),
                                )
                            )

        return StoichiometryReport(
            coordinates=coords,
            functions_analyzed=fn_list,
            linear_laws=linear_laws,
            quadratic_laws=quad_laws,
            broken_symmetries=broken_alerts,
            nullity_full=len(full_basis),
            elapsed_ms=(time.perf_counter() - t0) * 1000.0,
        )


def _extract_sample_record(
    model: z3.ModelRef,
    coords: list[StateCoordinate],
    coord_exprs: list[tuple[z3.ArithRef, z3.ArithRef, z3.BitVecRef | None, z3.BitVecRef | None]],
    comp: BVToIntCompiler,
) -> dict[str, Any]:
    pre_z: list[int] = []
    post_z: list[int] = []
    delta_z: list[int] = []
    pre_q: list[Fraction] = []
    post_q: list[Fraction] = []
    memo: dict[int, tuple[Any, Fraction]] = {}

    for (pre_i, post_i, pre_bv, post_bv) in coord_exprs:
        v_pre = model.eval(pre_i, model_completion=True)
        v_post = model.eval(post_i, model_completion=True)
        ipre = v_pre.as_long() if z3.is_int_value(v_pre) else 0
        ipost = v_post.as_long() if z3.is_int_value(v_post) else 0
        pre_z.append(ipre)
        post_z.append(ipost)
        delta_z.append(ipost - ipre)
        if pre_bv is not None and post_bv is not None:
            pre_q.append(_eval_bv_as_rational(pre_bv, model, comp, memo=memo))
            post_q.append(_eval_bv_as_rational(post_bv, model, comp, memo=memo))
        else:
            pre_q.append(Fraction(ipre))
            post_q.append(Fraction(ipost))
    return {"pre_z": pre_z, "post_z": post_z, "delta_z": delta_z, "pre_q": pre_q, "post_q": post_q}


def _block_sample(
    solver: z3.Solver,
    model: z3.ModelRef,
    ps: PathSummary,
    coord_exprs: list[tuple[z3.ArithRef, z3.ArithRef, Any, Any]],
    comp: BVToIntCompiler,
) -> None:
    """Add a diversity clause forcing the next sample to pick distinct args or pre-state."""
    diffs: list[z3.BoolRef] = []
    for a in ps.arg_syms:
        ai = comp.to_int(a)
        v = model.eval(ai, model_completion=True)
        if z3.is_int_value(v):
            diffs.append(ai != z3.IntVal(v.as_long()))
    for pre_i, _, pre_bv, _ in coord_exprs:
        if pre_bv is not None:
            v = model.eval(pre_i, model_completion=True)
            if z3.is_int_value(v):
                diffs.append(pre_i != z3.IntVal(v.as_long()))
    if diffs:
        solver.add(z3.Or(*diffs))
