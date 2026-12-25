"""
pfield.dual_field — Dual-Track Exact Rational (Q) vs EVM Integer (Z) vs Native Z3 Compiler,
Exact Rounding-Defect Tensor Field D(S, u) = T_Z(S, u) - T_Q(S, u),
Small-Denominator / Residue-Class Singularity Solver, and
Generalized A11-A16 3-Part-Size Super-Additive Micro-Split Optimizer.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from fractions import Fraction
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple, Union

import z3

WAD = 10**18
RAY = 10**27
HALF_RAY = 5 * 10**26
BPS = 10_000
MAX_UINT256 = (1 << 256) - 1


class DualField:
    """
    Polymorphic arithmetic backend executing the EXACT SAME transition law across three modes:
      - mode="Z"  : exact EVM arbitrary-precision integer arithmetic (floor/ceil/half-up)
      - mode="Q"  : exact infinite-precision rational arithmetic (fractions.Fraction, zero rounding)
      - mode="Z3" : native Z3 symbolic arithmetic (Int/Real exact Euclidean constraints, 0 bit-blasting)
    """

    def __init__(self, mode: str, solver: Optional[z3.Solver] = None, prefix: str = "df"):
        if mode not in ("Z", "Q", "Z3"):
            raise ValueError(f"Unsupported DualField mode: {mode}")
        self.mode = mode
        self.solver = solver
        self.prefix = prefix
        self._aux_idx = 0
        self.constraints: List[z3.BoolRef] = []
        self.denominators: List[Tuple[str, Any, Any]] = []  # (label, numer, denom)

    def _fresh_int(self, tag: str) -> z3.ArithRef:
        self._aux_idx += 1
        return z3.Int(f"{self.prefix}_{tag}_{self._aux_idx}")

    def _add(self, c: z3.BoolRef) -> None:
        self.constraints.append(c)
        if self.solver is not None:
            self.solver.add(c)

    def const(self, v: int) -> Any:
        if self.mode == "Q":
            return Fraction(v, 1)
        if self.mode == "Z":
            return int(v)
        return z3.IntVal(int(v))

    def require(self, cond: Any, msg: str = "") -> None:
        if self.mode == "Z3":
            self._add(cond)
        else:
            if not cond:
                raise ValueError(f"DualField guard reverted: {msg}")

    # --- Basic Operations ---
    def add(self, a: Any, b: Any) -> Any:
        return a + b

    def sub(self, a: Any, b: Any) -> Any:
        return a - b

    def mul(self, a: Any, b: Any) -> Any:
        return a * b

    def sub_or_zero(self, a: Any, b: Any) -> Any:
        if self.mode == "Z3":
            return z3.If(a > b, a - b, z3.IntVal(0))
        return a - b if a > b else (Fraction(0) if self.mode == "Q" else 0)

    def max(self, a: Any, b: Any) -> Any:
        if self.mode == "Z3":
            return z3.If(a >= b, a, b)
        return a if a >= b else b

    def min(self, a: Any, b: Any) -> Any:
        if self.mode == "Z3":
            return z3.If(a <= b, a, b)
        return a if a <= b else b

    def ite(self, cond: Any, t_val: Any, f_val: Any) -> Any:
        if self.mode == "Z3":
            return z3.If(cond, t_val, f_val)
        return t_val if cond else f_val

    # --- Exact Euclidean Floor / Ceil / Half-Up Divisions ---
    def div_down(self, n: Any, d: Any, label: str = "div_down") -> Any:
        """Exact non-negative floor(n / d) in Z/Z3, exact n/d in Q."""
        self.denominators.append((label, n, d))
        if self.mode == "Q":
            if d == 0:
                raise ZeroDivisionError(label)
            return Fraction(n) / Fraction(d)
        if self.mode == "Z":
            if d <= 0:
                raise ZeroDivisionError(f"{label}: denom={d}")
            return int(n) // int(d)
        # Exact Euclidean decomposition in Z3 (non-negative n, positive d)
        self._add(d > 0)
        self._add(n >= 0)
        q = self._fresh_int(f"q_{label}")
        r = self._fresh_int(f"r_{label}")
        self._add(q >= 0)
        self._add(r >= 0)
        self._add(r < d)
        self._add(q * d + r == n)
        return q

    def div_up(self, n: Any, d: Any, label: str = "div_up") -> Any:
        """Exact non-negative ceil(n / d) in Z/Z3, exact n/d in Q."""
        self.denominators.append((label, n, d))
        if self.mode == "Q":
            if d == 0:
                raise ZeroDivisionError(label)
            return Fraction(n) / Fraction(d)
        if self.mode == "Z":
            if d <= 0:
                raise ZeroDivisionError(f"{label}: denom={d}")
            n_i, d_i = int(n), int(d)
            return 0 if n_i == 0 else (n_i + d_i - 1) // d_i
        self._add(d > 0)
        self._add(n >= 0)
        q = self._fresh_int(f"qu_{label}")
        r = self._fresh_int(f"ru_{label}")
        self._add(q >= 0)
        self._add(r >= 0)
        self._add(r < d)
        # n == 0 -> q == 0, r == 0; else q*d - r == n
        self._add(z3.If(n == 0, z3.And(q == 0, r == 0), q * d - r == n))
        return q

    def mul_div_down(self, a: Any, b: Any, d: Any, label: str = "mulDivDown") -> Any:
        return self.div_down(a * b, d, label=label)

    def mul_div_up(self, a: Any, b: Any, d: Any, label: str = "mulDivUp") -> Any:
        return self.div_up(a * b, d, label=label)

    def wad_mul_down(self, a: Any, b: Any, label: str = "wadMulDown") -> Any:
        return self.mul_div_down(a, b, self.const(WAD), label=label)

    def wad_mul_up(self, a: Any, b: Any, label: str = "wadMulUp") -> Any:
        return self.mul_div_up(a, b, self.const(WAD), label=label)

    def wad_div_down(self, a: Any, b: Any, label: str = "wadDivDown") -> Any:
        return self.mul_div_down(a, self.const(WAD), b, label=label)

    def wad_div_up(self, a: Any, b: Any, label: str = "wadDivUp") -> Any:
        return self.mul_div_up(a, self.const(WAD), b, label=label)

    def ray_mul_half_up(self, a: Any, b: Any, label: str = "rayMul") -> Any:
        """Exact Aave V3 WadRayMath.rayMul: (a * b + HALF_RAY) // RAY."""
        if self.mode == "Q":
            return (Fraction(a) * Fraction(b)) / Fraction(RAY, 1)
        return self.div_down(a * b + self.const(HALF_RAY), self.const(RAY), label=label)

    def ray_div_half_up(self, a: Any, b: Any, label: str = "rayDiv") -> Any:
        """Exact Aave V3 WadRayMath.rayDiv: (a * RAY + b // 2) // b."""
        if self.mode == "Q":
            return (Fraction(a) * Fraction(RAY, 1)) / Fraction(b)
        half_b = self.div_down(b, self.const(2), label=f"{label}_halfb")
        return self.div_down(a * self.const(RAY) + half_b, b, label=label)

    def sqrt_down(self, x: Any, label: str = "sqrt") -> Any:
        """Exact integer floor(sqrt(x)) in Z/Z3 (y^2 <= x < (y+1)^2), high-precision Q approx."""
        if self.mode == "Z":
            if x < 0:
                raise ValueError(f"sqrt negative: {x}")
            return math.isqrt(int(x))
        if self.mode == "Q":
            # High-precision rational Newton sqrt (60+ decimal digits)
            if x < 0:
                raise ValueError(f"sqrt negative: {x}")
            if x == 0:
                return Fraction(0)
            scale = 10**36
            val = math.isqrt(int(Fraction(x) * scale * scale))
            return Fraction(val, scale)
        self._add(x >= 0)
        y = self._fresh_int(f"sqrt_{label}")
        self._add(y >= 0)
        self._add(y * y <= x)
        self._add(x < (y + 1) * (y + 1))
        return y


@dataclass
class DefectSignFlipResult:
    """Result of solving for exact rounding-defect sign flips D_Phi = Phi(T_Z) - Phi(T_Q) > 0."""
    op_name: str
    status: str  # "SIGN_FLIP_FOUND" | "ALWAYS_SAFE_CONSERVATIVE" | "UNKNOWN"
    witness_state: Dict[str, int] = field(default_factory=dict)
    witness_input: Dict[str, int] = field(default_factory=dict)
    phi_Z: Optional[Fraction] = None
    phi_Q: Optional[Fraction] = None
    defect_delta: Optional[Fraction] = None
    relative_defect_bps: float = 0.0
    small_denom_hit: Optional[Tuple[str, int, int]] = None  # (label, numer, denom)
    notes: str = ""


@dataclass
class MicroSplitResult:
    """Result of generalized A11-A16 m-way micro-perturbation split optimization."""
    op_name: str
    total_X: int
    single_tx_phi: int
    best_split_phi: int
    super_additive_gain: int
    optimal_part_sizes: List[Tuple[int, int]]  # [(size, count), ...]
    m_steps: int
    gain_bps: float
    is_super_additive: bool


class DualProgram:
    """
    Wraps a coupled protocol transition function `fn(f: DualField, state: dict, inp: dict) -> new_state`
    and an economic observable `phi_fn(f: DualField, pre_state, post_state, inp) -> scalar`
    to run:
      1. Exact Z vs Q defect evaluation at any concrete point.
      2. Z3 Exact Defect Sign-Flip & Small-Denominator Singularity search over the ENTIRE domain.
      3. Bit-exact differential calibration against live Rust `anvil` EVM execution.
      4. Generalized A11-A16 super-additive micro-perturbation split optimization.
    """

    def __init__(
        self,
        name: str,
        state_vars: Sequence[str],
        input_vars: Sequence[str],
        transition_fn: Callable[[DualField, Dict[str, Any], Dict[str, Any]], Dict[str, Any]],
        phi_fn: Callable[[DualField, Dict[str, Any], Dict[str, Any], Dict[str, Any]], Any],
        domain_fn: Optional[Callable[[z3.Solver, Dict[str, z3.ArithRef], Dict[str, z3.ArithRef]], None]] = None,
    ):
        self.name = name
        self.state_vars = list(state_vars)
        self.input_vars = list(input_vars)
        self.transition_fn = transition_fn
        self.phi_fn = phi_fn
        self.domain_fn = domain_fn

    def eval_Z(self, state: Dict[str, int], inp: Dict[str, int]) -> Tuple[Dict[str, int], int, List[Tuple[str, int, int]]]:
        f = DualField("Z")
        s_in = {k: int(state[k]) for k in self.state_vars}
        u_in = {k: int(inp[k]) for k in self.input_vars}
        post = self.transition_fn(f, s_in, u_in)
        phi = self.phi_fn(f, s_in, post, u_in)
        return post, int(phi), [(lbl, int(n), int(d)) for lbl, n, d in f.denominators]

    def eval_Q(self, state: Dict[str, Union[int, Fraction]], inp: Dict[str, Union[int, Fraction]]) -> Tuple[Dict[str, Fraction], Fraction]:
        f = DualField("Q")
        s_in = {k: Fraction(state[k]) for k in self.state_vars}
        u_in = {k: Fraction(inp[k]) for k in self.input_vars}
        post = self.transition_fn(f, s_in, u_in)
        phi = self.phi_fn(f, s_in, post, u_in)
        return post, Fraction(phi)

    def defect_at(self, state: Dict[str, int], inp: Dict[str, int]) -> Tuple[Fraction, Fraction, Fraction]:
        """Returns (phi_Z, phi_Q, defect = phi_Z - phi_Q) using exact Fraction arithmetic."""
        _, phi_z, _ = self.eval_Z(state, inp)
        _, phi_q = self.eval_Q(state, inp)
        fz = Fraction(phi_z, 1)
        return fz, phi_q, fz - phi_q

    def calibrate_against_evm(
        self,
        evm_eval_fn: Callable[[Dict[str, int], Dict[str, int]], Dict[str, int]],
        samples: Sequence[Tuple[Dict[str, int], Dict[str, int]]],
        check_keys: Optional[Sequence[str]] = None,
    ) -> Tuple[bool, List[Dict[str, Any]]]:
        """
        Mandatory 0-wei calibration assertion between DualProgram (mode='Z') and real EVM execution.
        Returns (all_exact, list_of_divergences).
        """
        divergences: List[Dict[str, Any]] = []
        keys = list(check_keys) if check_keys is not None else self.state_vars
        for idx, (st, inp) in enumerate(samples):
            post_z, _, _ = self.eval_Z(st, inp)
            post_evm = evm_eval_fn(st, inp)
            for k in keys:
                if k in post_z and k in post_evm:
                    if int(post_z[k]) != int(post_evm[k]):
                        divergences.append({
                            "sample_idx": idx,
                            "var": k,
                            "model_Z": int(post_z[k]),
                            "live_EVM": int(post_evm[k]),
                            "delta": int(post_evm[k]) - int(post_z[k]),
                            "state": st,
                            "input": inp,
                        })
        return len(divergences) == 0, divergences

    def solve_defect_sign_flip(
        self,
        extra_constraints_fn: Optional[Callable[[z3.Solver, Dict[str, z3.ArithRef], Dict[str, z3.ArithRef], Dict[str, z3.ArithRef], z3.ArithRef], None]] = None,
        prefer_small_denom: bool = True,
        timeout_ms: int = 8000,
    ) -> DefectSignFlipResult:
        """
        Symbolically searches the ENTIRE state-action manifold in native Z3 for ANY
        point (S, u) where exact discrete EVM execution beats the conservation bound
        (phi_Z > 0 for attacker gain, or phi_Z > phi_Q when phi_Q == 0),
        AND verifies the exact Rational Q vs Integer Z defect delta!
        """
        solver = z3.Solver()
        solver.set("timeout", timeout_ms)

        s_sym = {k: z3.Int(f"s_{k}") for k in self.state_vars}
        u_sym = {k: z3.Int(f"u_{k}") for k in self.input_vars}
        for v in list(s_sym.values()) + list(u_sym.values()):
            solver.add(v >= 0)

        if self.domain_fn is not None:
            self.domain_fn(solver, s_sym, u_sym)

        f_z = DualField("Z3", solver=solver, prefix="dz")
        post_z = self.transition_fn(f_z, s_sym, u_sym)
        phi_z = self.phi_fn(f_z, s_sym, post_z, u_sym)

        if extra_constraints_fn is not None:
            extra_constraints_fn(solver, s_sym, u_sym, post_z, phi_z)
        else:
            solver.add(phi_z > 0)

        # If prefer_small_denom, first try finding a high-leverage small-denominator singularity
        res = None
        if prefer_small_denom and f_z.denominators:
            solver.push()
            small_clauses = [z3.And(d > 0, d <= 1000) for _, _, d in f_z.denominators]
            solver.add(z3.Or(*small_clauses))
            r_small = solver.check()
            if r_small == z3.sat:
                res = r_small
            else:
                solver.pop()

        if res is None:
            res = solver.check()

        if res == z3.unsat:
            return DefectSignFlipResult(
                op_name=self.name,
                status="ALWAYS_SAFE_CONSERVATIVE",
                notes="Z3 proved phi_Z > 0 is UNSAT across the entire symbolic domain.",
            )
        if res != z3.sat:
            return DefectSignFlipResult(
                op_name=self.name,
                status="UNKNOWN",
                notes=f"Z3 returned {res} (timeout={timeout_ms}ms).",
            )

        m = solver.model()
        w_s = {k: m.eval(s_sym[k], model_completion=True).as_long() for k in self.state_vars}
        w_u = {k: m.eval(u_sym[k], model_completion=True).as_long() for k in self.input_vars}

        # Exact concrete Z vs Q defect check on the Z3 witness
        _, phi_z_c, denoms_c = self.eval_Z(w_s, w_u)
        _, phi_q_c = self.eval_Q(w_s, w_u)
        fz = Fraction(phi_z_c, 1)
        defect = fz - phi_q_c

        # Find tightest denominator hit
        small_hit = None
        if denoms_c:
            small_hit = min(denoms_c, key=lambda t: t[2])

        # Relative defect bps vs primary input magnitude
        in_mag = max([abs(v) for v in w_u.values() if v != 0] or [1])
        rel_bps = float(defect / Fraction(in_mag, 1)) * 10_000.0

        return DefectSignFlipResult(
            op_name=self.name,
            status="SIGN_FLIP_FOUND",
            witness_state=w_s,
            witness_input=w_u,
            phi_Z=fz,
            phi_Q=phi_q_c,
            defect_delta=defect,
            relative_defect_bps=rel_bps,
            small_denom_hit=small_hit,
            notes=f"Exact witness: phi_Z={phi_z_c}, phi_Q={float(phi_q_c):.6f}, defect={float(defect):.6f} ({rel_bps:.2f} bps)",
        )

    def optimize_micro_split(
        self,
        base_state: Dict[str, int],
        split_input_var: str,
        total_X: int,
        fixed_inputs: Optional[Dict[str, int]] = None,
        candidate_part_sizes: Optional[Sequence[int]] = None,
        max_steps: int = 200,
    ) -> MicroSplitResult:
        """
        Generalized A11-A16 Super-Additive Micro-Perturbation Split Optimizer:
        Compares 1 macro execution T(S, X) against m-step sequential micro-splitting
        x_1 + ... + x_m = X, testing exact residue-class optimal micro-part sizes
        derived directly from the active denominators D_k(S) of T(S, X) plus 2/3-size mixes!
        """
        fixed = dict(fixed_inputs or {})
        inp_single = dict(fixed)
        inp_single[split_input_var] = int(total_X)
        _, single_phi, denoms = self.eval_Z(base_state, inp_single)

        # Automatically synthesize exact mathematical residue-class candidate sizes from denominators!
        cand_sizes: set[int] = {1, 2, 3, 5, 7, 10}
        if candidate_part_sizes:
            cand_sizes.update(int(x) for x in candidate_part_sizes if 0 < x < total_X)

        # From every active denominator D in T(S, X), extract exact rounding-cliff sizes:
        #   - x where ceil(a*x/d) or floor(a*x/d) maximizes residue d-1
        #   - x in {d-1, d, d+1, d//2, total_X//k}
        for _, numer, denom in denoms:
            if denom > 1:
                for probe in (denom - 1, denom, denom + 1, denom // 2, denom // 3):
                    if 0 < probe < total_X:
                        cand_sizes.add(probe)
                # Ratio cliff: if numer = X * coeff, find smallest x with floor(x * coeff / denom) == 0 vs 1
                if total_X > 0 and numer > 0:
                    coeff = numer // total_X if numer >= total_X else 0
                    if coeff > 0:
                        unit_x = denom // coeff
                        for delta in (-1, 0, 1, 2):
                            px = unit_x + delta
                            if 0 < px < total_X:
                                cand_sizes.add(px)

        for k in (2, 3, 4, 5, 8, 10, 16, 20, 50, 100):
            if total_X // k > 0:
                cand_sizes.add(total_X // k)

        best_phi = single_phi
        best_parts: List[Tuple[int, int]] = [(total_X, 1)]
        best_m = 1

        def _run_sequence(parts: List[Tuple[int, int]]) -> Optional[int]:
            st = dict(base_state)
            tot_phi = 0
            steps = 0
            for sz, cnt in parts:
                for _ in range(cnt):
                    steps += 1
                    if steps > max_steps:
                        return None
                    inp = dict(fixed)
                    inp[split_input_var] = sz
                    try:
                        st, p, _ = self.eval_Z(st, inp)
                    except Exception:
                        return None
                    tot_phi += p
            return tot_phi

        # 1. Evaluate 2-part-size uniform splits (q copies of p_size + 1 remainder)
        ranked_sizes: List[Tuple[float, int]] = []
        for sz in sorted(cand_sizes):
            if sz <= 0 or sz >= total_X:
                continue
            q, rem = divmod(total_X, sz)
            if q + (1 if rem > 0 else 0) <= max_steps:
                parts = [(sz, q)] + ([(rem, 1)] if rem > 0 else [])
                phi_val = _run_sequence(parts)
                if phi_val is not None:
                    ranked_sizes.append((phi_val / max(1, total_X), sz))
                    if phi_val > best_phi:
                        best_phi = phi_val
                        best_parts = parts
                        best_m = q + (1 if rem > 0 else 0)
            else:
                # Sample rate over max_steps prefix + remainder lump to detect asymptotic super-additivity!
                k_rep = max_steps - 1
                rem_lump = total_X - k_rep * sz
                if rem_lump > 0:
                    parts = [(sz, k_rep), (rem_lump, 1)]
                    phi_val = _run_sequence(parts)
                    if phi_val is not None and phi_val > best_phi:
                        best_phi = phi_val
                        best_parts = parts
                        best_m = k_rep + 1

        # 2. Evaluate 3-part-size lattice combinations from top-6 part sizes (A11-A16 theorem!)
        ranked_sizes.sort(reverse=True)
        top_sz = [sz for _, sz in ranked_sizes[:6]]
        for i in range(len(top_sz)):
            for j in range(i + 1, len(top_sz)):
                s1, s2 = top_sz[i], top_sz[j]
                if s1 + s2 <= total_X:
                    c1 = min(10, total_X // (2 * s1))
                    rem1 = total_X - c1 * s1
                    c2 = min(10, rem1 // s2)
                    rem2 = rem1 - c2 * s2
                    parts = [(s1, c1), (s2, c2)] + ([(rem2, 1)] if rem2 > 0 else [])
                    parts = [(s, c) for s, c in parts if s > 0 and c > 0]
                    phi_val = _run_sequence(parts)
                    if phi_val is not None and phi_val > best_phi:
                        best_phi = phi_val
                        best_parts = parts
                        best_m = sum(c for _, c in parts)

        gain = best_phi - single_phi
        denom_ref = max(1, abs(single_phi), abs(total_X))
        gain_bps = (gain / denom_ref) * 10_000.0
        return MicroSplitResult(
            op_name=self.name,
            total_X=total_X,
            single_tx_phi=single_phi,
            best_split_phi=best_phi,
            super_additive_gain=gain,
            optimal_part_sizes=best_parts,
            m_steps=best_m,
            gain_bps=gain_bps,
            is_super_additive=gain > 0,
        )
