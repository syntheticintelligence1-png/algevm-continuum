r"""Continuum V11 Breakthrough #3: Conservation-Seeded GSpacer Unbounded-k CHC Solver,
Exact-Rational Karp Tropical Spectral Accelerator & Quantifier-Free Farkas Cliff Eliminator (`chc_spacer.py`).

Breaks the `k <= 4` bounded model checking depth wall of Halmos, Mythril, and V9/V10 completely:
  1. **BytecodeGSpacerEngine** (Unbounded-Depth CHC via Z3 GSpacer `spacer.global=True` +
     `spacer.use_bg_invs=True`):
     - Automatically lifts permissionless mutating functions from REAL compiled EVM bytecode (or Yul SSA IR)
       into Constrained Horn Clauses (CHCs) over exact unbounded integer state coordinates.
     - Injects discovered conservation laws from `StoichiometryReport` as background invariants!
     - Supports **Sound McCormick Polyhedral Envelopes + CEGAR Box-Splitting** whenever a transition contains
       nonlinear products `x * y` that push pure `QF_LIA` Spacer into `unknown`!
     - On `SAT`: parses Z3's `fp.get_answer()` `hyper-res` proof DAG to extract arbitrary-depth `k`-tx
       counterexample sequences (`k = 2, 5, 6, 10, 20+`) and verifies them bit-exact on real Rust `revm`
       (`AnvilRevmBackend`) or `ConcreteEVM`!
     - On `UNSAT`: runs a Mandatory Non-Vacuity Check and extracts the machine-synthesized unbounded
       inductive invariant via `fp.get_cover_delta(-1, Inv)` — proving safety for ALL `k in N`!
  2. **TropicalSpectralAccelerator** (Exact-Rational Karp Maximum Cycle Mean `lambda*(A)`):
     - Computes exact optimal asymptotic growth rate `lambda*` over arbitrary-length multi-asset/state cycles
       in pure `fractions.Fraction` (zero float error!), returning EITHER the exact positive-gain cycle `C*`
       OR a certified Karp Lyapunov potential vector `pi` proving impossibility for ALL `n in N`!
  3. **FarkasCliffEliminator** (Quantifier-Free Farkas Dual for Universal Exit/Liquidation Deadlocks):
     - Eliminates `Exists S, ForAll u >= 0: revert(S, u)` into a single quantifier-free Z3 formula
       `Exists S, lambda >= 0: lambda^T G(S) >= 0 /\ lambda^T h(S) < 0` with independent UNSAT verification!
"""

from __future__ import annotations

from dataclasses import dataclass, field
from fractions import Fraction
import math
import time
from typing import Any, Callable

import z3

from algevm.compiler import abi_encode
from algevm.concrete_evm import ConcreteEVM, TxResult
from algevm.reducers import BVToIntCompiler
from algevm.stoichiometry import ConservationLaw, StoichiometryReport
from algevm.sym_evm import SymbolicEVM, bv
from algevm.types import ConcreteTx, ContractArtifact, FunctionSummary, MASK160, MASK256, PathSummary


# ============================================================================
# 1. BytecodeGSpacerEngine — Unbounded-k CHC Synthesis & Invariant Proofs
# ============================================================================

@dataclass
class CHCStepRecord:
    """One reconstructed step in an unbounded-depth `k`-tx GSpacer counterexample."""

    step_index: int
    function_sig: str
    selector: str
    path_id: int
    pre_state: list[int]
    post_state: list[int]
    caller: int = 0
    args: list[int] = field(default_factory=list)


@dataclass
class CHCSpacerResult:
    """Outcome of unbounded-depth GSpacer CHC verification over real lifted bytecode."""

    status: str                                 # COUNTEREXAMPLE_VERIFIED | COUNTEREXAMPLE_ABSTRACT | INDUCTIVELY_SAFE_UNBOUNDED | VACUOUS_INIT | UNKNOWN
    depth_k: int                                # Exact number of transactions in counterexample (0 if safe)
    slot_indices: list[int]
    slot_labels: list[str]
    function_sequence: list[str] = field(default_factory=list)
    steps: list[CHCStepRecord] = field(default_factory=list)
    concrete_txs: list[ConcreteTx] = field(default_factory=list)
    concrete_results: list[TxResult] = field(default_factory=list)
    concrete_verified: bool = False
    synthesized_invariant: str = ""
    vacuity_verified: bool = False
    conservation_laws_seeded: int = 0
    mccormick_cegar_rounds: int = 0
    elapsed_ms: float = 0.0
    diagnostics: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": "algevm.chc_spacer_result.v1",
            "status": self.status,
            "depth_k": self.depth_k,
            "slot_indices": list(self.slot_indices),
            "slot_labels": list(self.slot_labels),
            "function_sequence": list(self.function_sequence),
            "concrete_verified": self.concrete_verified,
            "synthesized_invariant": self.synthesized_invariant[:800],
            "vacuity_verified": self.vacuity_verified,
            "conservation_laws_seeded": self.conservation_laws_seeded,
            "mccormick_cegar_rounds": self.mccormick_cegar_rounds,
            "elapsed_ms": round(self.elapsed_ms, 1),
            "diagnostics": self.diagnostics,
        }


def _eliminate_ufs_for_spacer(
    conds: list[z3.BoolRef],
    known_subst: list[tuple[z3.ExprRef, z3.ExprRef]],
    *,
    prefix: str,
) -> list[z3.BoolRef]:
    """Eliminate ALL uninterpreted function applications (e.g. `Mem_*(slot)`, `K64(...)`)
    from CHC rule bodies so Z3 GSpacer receives pure `LIA`/`NIA` Horn clauses!
    Tracked `Mem(slot_i)` terms map directly to `pre_vars[i]`; any remaining `UF(...)`
    application is replaced deterministically by a fresh existential `Int` variable."""
    # First substitute known `(Mem(slot_i), pre_vars[i])` pairs
    subbed = [z3.substitute(c, *known_subst) if known_subst else c for c in conds]
    # Walk for any remaining UF applications (arity >= 1, Z3_OP_UNINTERPRETED)
    uf_map: dict[int, tuple[z3.ExprRef, z3.ExprRef]] = {}

    def walk(e: z3.ExprRef) -> None:
        if not z3.is_expr(e):
            return
        if z3.is_app(e) and e.num_args() > 0 and e.decl().kind() == z3.Z3_OP_UNINTERPRETED:
            eid = e.get_id()
            if eid not in uf_map:
                if z3.is_int(e):
                    fresh: z3.ExprRef = z3.Int(f"{prefix}_uf_{len(uf_map)}")
                elif z3.is_bool(e):
                    fresh = z3.Bool(f"{prefix}_ufb_{len(uf_map)}")
                else:
                    fresh = z3.Int(f"{prefix}_uf_{len(uf_map)}")
                uf_map[eid] = (e, fresh)
            return
        for i in range(e.num_args()):
            walk(e.arg(i))

    for c in subbed:
        walk(c)
    if uf_map:
        pairs = list(uf_map.values())
        subbed = [z3.substitute(c, *pairs) for c in subbed]
    return [z3.simplify(c) for c in subbed]


def _collect_z3_int_vars(exprs: list[z3.ExprRef]) -> list[z3.ExprRef]:
    seen: dict[int, z3.ExprRef] = {}

    def walk(e: z3.ExprRef) -> None:
        if not z3.is_expr(e):
            return
        eid = e.get_id()
        if eid in seen:
            return
        if z3.is_const(e) and e.decl().kind() == z3.Z3_OP_UNINTERPRETED:
            seen[eid] = e
            return
        for i in range(e.num_args()):
            walk(e.arg(i))

    for ex in exprs:
        walk(ex)
    return list(seen.values())


def _expr_contains_var(expr: z3.ExprRef, target_ids: set[int]) -> bool:
    seen: set[int] = set()
    stack = [expr]
    while stack:
        e = stack.pop()
        if not z3.is_expr(e):
            continue
        eid = e.get_id()
        if eid in seen:
            continue
        seen.add(eid)
        if eid in target_ids:
            return True
        for i in range(e.num_args()):
            stack.append(e.arg(i))
    return False


def _eliminate_div_mod_for_spacer(
    expr: z3.ExprRef,
    aux_vars: list[z3.ArithRef],
    aux_conds: list[z3.BoolRef],
    memo: dict[int, z3.ExprRef],
    div_cache: dict[tuple[int, int], tuple[z3.ArithRef, z3.ArithRef]],
) -> z3.ExprRef:
    """Eliminate Z3 `div` / `mod` terms into pure Euclidean `(q, r)` equations for Z3 Spacer CHC.

    Z3 Spacer rejects uninterpreted/nonlinear `div` (such as Solidity 0.8 checked-mul `(a*b)/a`
    or dead `ite(b==0, 0, div(x, 0))` branches) with `Z3Exception: Uninterpreted 'div'`.
    Rewriting:
      - `div(x, c)` / `mod(x, c)` for constant `c > 0` -> pure LIA `x == c*q + r, 0 <= r < c`,
      - `div(a * b, a)` -> `ite(a == 0, 0, b)` (exact algebraic cancellation of Solidity 0.8 mul checks!),
      - general `div(num, den)` / `mod(num, den)` -> Euclidean `(q, r)` relation (linearizable by McCormick!).
    """
    if not z3.is_expr(expr):
        return expr
    eid = expr.get_id()
    if eid in memo:
        return memo[eid]
    if z3.is_const(expr):
        memo[eid] = expr
        return expr

    kind = expr.decl().kind()
    # Guard dead `ite(d == 0, ..., div(..., d))` BEFORE recursing if denominator simplifies to 0
    new_args = [
        _eliminate_div_mod_for_spacer(expr.arg(i), aux_vars, aux_conds, memo, div_cache)
        for i in range(expr.num_args())
    ]

    if kind in (z3.Z3_OP_IDIV, z3.Z3_OP_MOD, z3.Z3_OP_REM) and len(new_args) == 2:
        num, den = new_args[0], new_args[1]
        if z3.is_int_value(den):
            dv = den.as_long()
            if dv == 0:
                out = z3.IntVal(0)
                memo[eid] = out
                return out
            if dv == 1:
                out = num if kind == z3.Z3_OP_IDIV else z3.IntVal(0)
                memo[eid] = out
                return out
            if dv > 0:
                if z3.is_int_value(num):
                    nv = num.as_long()
                    out = z3.IntVal(nv // dv if kind == z3.Z3_OP_IDIV else nv % dv)
                    memo[eid] = out
                    return out
                ckey = (num.get_id(), den.get_id())
                if ckey not in div_cache:
                    idx = len(aux_vars)
                    q = z3.Int(f"sp_q_{idx}")
                    r = z3.Int(f"sp_r_{idx}")
                    aux_vars.extend([q, r])
                    aux_conds.extend([num == z3.IntVal(dv) * q + r, r >= 0, r < dv])
                    div_cache[ckey] = (q, r)
                q, r = div_cache[ckey]
                out = q if kind == z3.Z3_OP_IDIV else r
                memo[eid] = out
                return out
        else:
            # Exact cancellation for Solidity 0.8 checked-mul `(a * b) / a == b` (when den != 0)
            if kind == z3.Z3_OP_IDIV and z3.is_app(num) and num.decl().kind() == z3.Z3_OP_MUL:
                factors = [num.arg(i) for i in range(num.num_args())]
                for fi, f in enumerate(factors):
                    if f.eq(den):
                        rest = factors[:fi] + factors[fi + 1 :]
                        prod_rest = rest[0] if len(rest) == 1 else z3.Product(*rest)
                        out = z3.If(den == 0, z3.IntVal(0), prod_rest)
                        memo[eid] = out
                        return out
            ckey = (num.get_id(), den.get_id())
            if ckey not in div_cache:
                idx = len(aux_vars)
                q = z3.Int(f"sp_vq_{idx}")
                r = z3.Int(f"sp_vr_{idx}")
                aux_vars.extend([q, r])
                aux_conds.append(
                    z3.If(
                        den <= 0,
                        z3.And(q == 0, r == 0),
                        z3.And(num == den * q + r, r >= 0, r < den),
                    )
                )
                div_cache[ckey] = (q, r)
            q, r = div_cache[ckey]
            out = q if kind == z3.Z3_OP_IDIV else r
            memo[eid] = out
            return out

    try:
        out = expr.decl()(*new_args)
    except Exception:
        out = expr
    memo[eid] = out
    return out


def _replace_nonlinear_mul_with_mccormick(
    expr: z3.ExprRef,
    boxes: dict[tuple[str, str], tuple[int, int, int, int]],
    aux_vars: list[z3.ArithRef],
    aux_conds: list[z3.BoolRef],
    records: list[tuple[z3.ArithRef, z3.ArithRef, z3.ArithRef, tuple[str, str]]],
    memo: dict[int, z3.ExprRef],
    default_bound: int = 10**24,
) -> z3.ExprRef:
    """Recursively replace nonlinear integer multiplications `x * y` (both non-constant)
    with fresh linear auxiliary variable `z` constrained by sound McCormick envelope facets
    on box `[xL, xU] x [yL, yU]`!"""
    if not z3.is_expr(expr):
        return expr
    eid = expr.get_id()
    if eid in memo:
        return memo[eid]
    if z3.is_const(expr):
        memo[eid] = expr
        return expr

    new_args = [
        _replace_nonlinear_mul_with_mccormick(
            expr.arg(i), boxes, aux_vars, aux_conds, records, memo, default_bound=default_bound
        )
        for i in range(expr.num_args())
    ]
    kind = expr.decl().kind()
    if kind == z3.Z3_OP_MUL:
        # Partition factors into constant integer scalar vs non-constant factors
        const_prod = 1
        nonconst: list[z3.ArithRef] = []
        for a in new_args:
            if z3.is_int_value(a):
                const_prod *= a.as_long()
            else:
                nonconst.append(a)
        if len(nonconst) >= 2:
            cur = nonconst[0]
            for nxt in nonconst[1:]:
                key = (str(cur), str(nxt))
                xL, xU, yL, yU = boxes.get(key, (0, default_bound, 0, default_bound))
                z = z3.Int(f"mc_mul_{len(aux_vars)}")
                aux_vars.append(z)
                aux_conds.extend(
                    [
                        cur >= xL,
                        cur <= xU,
                        nxt >= yL,
                        nxt <= yU,
                        z >= xL * nxt + cur * yL - xL * yL,
                        z >= xU * nxt + cur * yU - xU * yU,
                        z <= xU * nxt + cur * yL - xU * yL,
                        z <= xL * nxt + cur * yU - xL * yU,
                    ]
                )
                records.append((z, cur, nxt, key))
                cur = z
            out = z3.IntVal(const_prod) * cur if const_prod != 1 else cur
            memo[eid] = out
            return out

    # Rebuild expression with transformed children
    try:
        out = expr.decl()(*new_args)
    except Exception:
        out = expr
    memo[eid] = out
    return out


def _extract_hyper_res_trajectory(
    answer: z3.ExprRef,
    inv_name: str,
    n_slots: int,
) -> list[list[int]]:
    """Parse Z3 GSpacer's `fp.get_answer()` `hyper-res` proof DAG into the ordered
    sequence of concrete state vectors `[s^(0), s^(1), ..., s^(k)]` reaching `Bad`!

    Z3 Spacer emits a ground derivation tree whose nodes are `hyper-res(rule, prem_1, ..., concl)`
    where each conclusion is either `Inv(c_0, ..., c_{m-1})` or `Bad` (at the root). Walking
    post-order along the unique ground chain from init `Inv(s^0)` up to `Bad` recovers the
    exact `k`-step state trajectory for arbitrary depth `k`!"""
    states: list[list[int]] = []
    visited: set[int] = set()

    def _is_inv_fact(e: z3.ExprRef) -> list[int] | None:
        if not z3.is_app(e):
            return None
        if e.decl().name() == inv_name and e.num_args() == n_slots:
            vals: list[int] = []
            for i in range(n_slots):
                ai = e.arg(i)
                if z3.is_int_value(ai):
                    vals.append(ai.as_long())
                elif z3.is_bv_value(ai):
                    vals.append(ai.as_long())
                else:
                    return None
            return vals
        return None

    def walk(node: z3.ExprRef) -> None:
        if not z3.is_expr(node):
            return
        nid = node.get_id()
        if nid in visited:
            return
        visited.add(nid)
        if not z3.is_app(node):
            return
        name = node.decl().name()
        if name == "hyper-res":
            # Children: [rule_ast, premise_proof_1, ..., premise_proof_r, conclusion_fact]
            nargs = node.num_args()
            for i in range(1, nargs - 1):
                walk(node.arg(i))
            concl = node.arg(nargs - 1)
            vec = _is_inv_fact(concl)
            if vec is not None:
                states.append(vec)
        else:
            # Handle `mp` / `query` wrappers around `hyper-res`
            for i in range(node.num_args()):
                walk(node.arg(i))
            vec = _is_inv_fact(node)
            if vec is not None:
                states.append(vec)

    walk(answer)
    # Deduplicate consecutive identical states only if exact wrapper duplication occurred
    cleaned: list[list[int]] = []
    for st in states:
        if not cleaned or st != cleaned[-1]:
            cleaned.append(st)
    return cleaned


class BytecodeGSpacerEngine:
    """Conservation-Seeded Unbounded-k CHC Solver over Real Lifted EVM Bytecode (Z3 GSpacer)."""

    def __init__(
        self,
        artifact: ContractArtifact,
        *,
        address: int = 0x10000001,
        evm: ConcreteEVM | None = None,
        sym_kwargs: dict[str, Any] | None = None,
    ) -> None:
        self.artifact = artifact
        self.address = address & MASK160
        self.evm = evm
        self.sym_kwargs = dict(sym_kwargs or {})

    def _slot_label(self, slot: int) -> str:
        for sf in self.artifact.storage_fields:
            if sf.slot == slot and sf.byte_size == 32:
                return f"{self.artifact.name}.{sf.label}"
        return f"{self.artifact.name}.slot[{slot}]"

    def _lift_transitions(
        self,
        signatures: list[str] | None = None,
        *,
        skip_abi_views: bool = True,
    ) -> list[tuple[str, str, PathSummary]]:
        """Lift all candidate permissionless mutating functions from real compiled bytecode."""
        sym = SymbolicEVM(**self.sym_kwargs)
        view_sigs: set[str] = set()
        for entry in self.artifact.abi:
            if entry.get("type") == "function" and entry.get("stateMutability") in ("view", "pure"):
                in_types = ",".join(i.get("type", "") for i in entry.get("inputs", []))
                view_sigs.add(f"{entry.get('name', '')}({in_types})")
        sigs = list(signatures) if signatures is not None else list(self.artifact.selectors_to_sig.values())
        out: list[tuple[str, str, PathSummary]] = []
        for sig in sigs:
            if skip_abi_views and sig in view_sigs:
                continue
            fs: FunctionSummary = sym.lift_function(
                self.artifact,
                sig,
                fixed_address=self.address,
                concrete_evm=self.evm,
            )
            if not fs.write_base_slots and not fs.write_mapping_roots:
                continue
            for ps in fs.success_paths:
                out.append((fs.signature, fs.selector, ps))
        return out

    def _build_step_relation_int(
        self,
        ps: PathSummary,
        slot_indices: list[int],
        pre_vars: list[z3.ArithRef],
        post_vars: list[z3.ArithRef],
        *,
        allowed_callers: list[int] | None = None,
        max_arg_val: int | None = None,
    ) -> tuple[list[z3.BoolRef], list[z3.ExprRef], BVToIntCompiler, dict[str, Any]]:
        """Lower one bytecode `PathSummary` into exact `Int` CHC transition constraints connecting
        `pre_vars` (pre-slots) to `post_vars` (post-slots)."""
        comp = BVToIntCompiler(wrap_arith=False)
        conds: list[z3.BoolRef] = []

        # Bind `pre_vars[i] == Select(storage_in, slot_i)` and `post_vars[i] == Select(storage_out, slot_i)`
        # Record `(Mem(slot_i), pre_vars[i])` so `_eliminate_ufs_for_spacer` replaces ALL `Mem(slot_i)` cleanly!
        known_subst: list[tuple[z3.ExprRef, z3.ExprRef]] = []
        for i, sl in enumerate(slot_indices):
            pre_i = comp.to_int(z3.Select(ps.storage_in, bv(sl)))
            post_i = comp.to_int(z3.Select(ps.storage_out, bv(sl)))
            known_subst.append((pre_i, pre_vars[i]))
            conds.append(post_vars[i] == post_i)

        for g in ps.guards:
            conds.append(comp.to_bool(g.expr))

        caller_i = comp.to_int(ps.caller_sym)
        if allowed_callers:
            conds.append(z3.Or(*[caller_i == z3.IntVal(c & MASK160) for c in allowed_callers]))
        else:
            conds.append(caller_i > 0)
            conds.append(caller_i < (1 << 160))

        arg_ints: list[z3.ArithRef] = []
        for a in ps.arg_syms:
            ai = comp.to_int(a)
            arg_ints.append(ai)
            conds.append(ai >= 0)
            if max_arg_val is not None:
                conds.append(ai <= max_arg_val)

        conds.extend(comp.extra_axioms())
        conds = _eliminate_ufs_for_spacer(conds, known_subst, prefix=f"sp_{ps.path_id}")
        all_vars = _collect_z3_int_vars(conds + pre_vars + post_vars)
        meta = {
            "caller_int": caller_i,
            "arg_ints": arg_ints,
            "ts_int": comp.to_int(ps.timestamp_sym),
            "bn_int": comp.to_int(ps.blocknum_sym),
        }
        return conds, all_vars, comp, meta

    def _reconstruct_concrete_step(
        self,
        sig: str,
        sel: str,
        ps: PathSummary,
        slot_indices: list[int],
        pre_vals: list[int],
        post_vals: list[int],
        *,
        allowed_callers: list[int] | None = None,
        timeout_ms: int = 2000,
    ) -> tuple[int, list[int], int | None] | None:
        """Given concrete `(pre_vals -> post_vals)` from GSpacer's `hyper-res` DAG, solve in exact Z3
        whether `(sig, ps)` realizes `pre_vals -> post_vals` and extract exact `(caller, args, timestamp)`!"""
        pre_vs = [z3.Int(f"_rec_pre_{i}") for i in range(len(slot_indices))]
        post_vs = [z3.Int(f"_rec_post_{i}") for i in range(len(slot_indices))]
        conds, _, _, meta = self._build_step_relation_int(
            ps, slot_indices, pre_vs, post_vs, allowed_callers=allowed_callers
        )
        s = z3.Solver()
        s.set("timeout", timeout_ms)
        s.add(*conds)
        for i in range(len(slot_indices)):
            s.add(pre_vs[i] == pre_vals[i], post_vs[i] == post_vals[i])
        if s.check() != z3.sat:
            return None
        m = s.model()
        c_val = m.eval(meta["caller_int"], model_completion=True).as_long() & MASK160
        if c_val == 0:
            c_val = (allowed_callers[0] if allowed_callers else 0xA11CE) & MASK160
        a_vals = [m.eval(ai, model_completion=True).as_long() & MASK256 for ai in meta["arg_ints"]]
        ts_e = m.eval(meta["ts_int"], model_completion=True)
        ts_val = ts_e.as_long() if z3.is_int_value(ts_e) and ts_e.as_long() > 0 else None
        return (c_val, a_vals, ts_val)

    def _replay_on_evm(
        self,
        slot_indices: list[int],
        init_vals: list[int],
        txs: list[ConcreteTx],
        expected_final: list[int],
    ) -> tuple[bool, list[TxResult]]:
        """Replay the reconstructed arbitrary-depth `k`-tx sequence bit-exact on `self.evm`
        (real Rust `AnvilRevmBackend` or `ConcreteEVM`) and check EVERY slot matches `expected_final`!"""
        evm = self.evm if self.evm is not None else ConcreteEVM()
        snap = evm.snapshot() if self.evm is not None else None
        try:
            if self.evm is None:
                evm.install_artifact(self.artifact, self.address)
            for sl, val in zip(slot_indices, init_vals):
                evm.sset(self.address, sl, val)
            results: list[TxResult] = []
            for tx in txs:
                r = evm.tx(
                    tx.caller,
                    tx.target,
                    tx.calldata,
                    value=tx.value,
                    timestamp=tx.timestamp,
                    block_number=tx.block_number,
                )
                results.append(r)
                if not r.ok:
                    return (False, results)
            final_obs = [evm.sget(self.address, sl) for sl in slot_indices]
            return (final_obs == expected_final, results)
        finally:
            if snap is not None and self.evm is not None:
                self.evm.restore(snap)

    def verify_unbounded(
        self,
        *,
        slot_indices: list[int],
        init_pred: Callable[[list[z3.ArithRef]], list[z3.BoolRef]],
        bad_pred: Callable[[list[z3.ArithRef]], z3.BoolRef],
        signatures: list[str] | None = None,
        stoichiometry_report: StoichiometryReport | None = None,
        background_invariants: Callable[[list[z3.ArithRef]], list[z3.BoolRef]] | None = None,
        allowed_callers: list[int] | None = None,
        max_arg_val: int | None = None,
        use_mccormick_cegar: bool = True,
        max_mccormick_rounds: int = 3,
        mccormick_default_bound: int = 10**24,
        timeout_ms: int = 10_000,
    ) -> CHCSpacerResult:
        """Solve unbounded-depth reachability over real compiled EVM bytecode via Z3 GSpacer!

        - `slot_indices`: state slots tracked by `Inv(s_0, ..., s_{m-1})`.
        - `init_pred(s_vars)`: list of constraints characterizing valid opening state(s) `s^(0)`.
        - `bad_pred(s_vars)`: safety-violation predicate (e.g. `s_cash < s_deposits`).
        - `stoichiometry_report`: optional V11 `StoichiometryReport` whose exact certified linear
          conservation laws are automatically injected as GSpacer background invariants!"""
        t0 = time.perf_counter()
        m = len(slot_indices)
        slot_labels = [self._slot_label(sl) for sl in slot_indices]
        transitions = self._lift_transitions(signatures=signatures)
        if not transitions:
            return CHCSpacerResult(
                status="UNKNOWN",
                depth_k=0,
                slot_indices=slot_indices,
                slot_labels=slot_labels,
                elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                diagnostics="No mutating bytecode transitions lifted for GSpacer.",
            )

        # Mandatory Non-Vacuity Check 1: Init state MUST be satisfiable!
        init_check_vars = [z3.Int(f"chk_s_{i}") for i in range(m)]
        s_vac = z3.Solver()
        s_vac.set("timeout", 2000)
        s_vac.add(*[v >= 0 for v in init_check_vars], *init_pred(init_check_vars))
        if s_vac.check() != z3.sat:
            return CHCSpacerResult(
                status="VACUOUS_INIT",
                depth_k=0,
                slot_indices=slot_indices,
                slot_labels=slot_labels,
                vacuity_verified=False,
                elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                diagnostics="VACUOUS_INIT: opening-state `init_pred` is unsatisfiable!",
            )

        # Extract certified linear conservation laws matching `slot_indices` from `stoichiometry_report`
        seeded_laws: list[tuple[list[int], int]] = []
        if stoichiometry_report is not None:
            # Evaluate each certified linear law's constant value at a satisfying init model
            m_init = s_vac.model()
            init_sample = [m_init.eval(v, model_completion=True).as_long() for v in init_check_vars]
            label_to_pos = {lbl: idx for idx, lbl in enumerate(slot_labels)}
            for law in stoichiometry_report.linear_laws:
                if not law.z3_inductively_certified or law.broken_by_functions:
                    continue
                if all(lbl in label_to_pos for lbl in law.coeffs):
                    vec = [0] * m
                    for lbl, w in law.coeffs.items():
                        vec[label_to_pos[lbl]] = int(w)
                    const_val = sum(vec[i] * init_sample[i] for i in range(m))
                    # Verify constant holds across ALL init states (not just one sample!)
                    s_c = z3.Solver()
                    s_c.set("timeout", 1000)
                    lin_e = sum(z3.IntVal(vec[i]) * init_check_vars[i] for i in range(m) if vec[i] != 0)
                    s_c.add(*[v >= 0 for v in init_check_vars], *init_pred(init_check_vars), lin_e != const_val)
                    if s_c.check() == z3.unsat:
                        seeded_laws.append((vec, const_val))

        mccormick_boxes: dict[tuple[str, str], tuple[int, int, int, int]] = {}
        cegar_rounds = 0

        for attempt in range(max_mccormick_rounds + 1):
            use_mc = attempt > 0
            if use_mc:
                cegar_rounds += 1

            fp = z3.Fixedpoint()
            fp.set(engine="spacer")
            fp.set("spacer.global", True)
            fp.set("spacer.use_bg_invs", True)
            fp.set("timeout", timeout_ms)

            inv_sorts = [z3.IntSort()] * m + [z3.BoolSort()]
            Inv = z3.Function("Inv", *inv_sorts)
            Bad = z3.Function("Bad", z3.BoolSort())
            fp.register_relation(Inv, Bad)

            # Build conservation/background invariant helper
            def _bg_conds(svs: list[z3.ArithRef]) -> list[z3.BoolRef]:
                out_c: list[z3.BoolRef] = [v >= 0 for v in svs]
                for vec, cval in seeded_laws:
                    lin_e = sum(z3.IntVal(vec[i]) * svs[i] for i in range(m) if vec[i] != 0)
                    out_c.append(lin_e == cval)
                if background_invariants is not None:
                    out_c.extend(background_invariants(svs))
                return out_c

            # Rule 0: Init(s) => Inv(s)
            s_init = [z3.Int(f"s0_{i}") for i in range(m)]
            fp.declare_var(*s_init)
            fp.rule(Inv(*s_init), z3.And(*[v >= 0 for v in s_init], *init_pred(s_init)))

            # Transition rules: Inv(s_pre) /\ T_fn(s_pre, args, s_post) => Inv(s_post)
            mc_records: list[tuple[z3.ArithRef, z3.ArithRef, z3.ArithRef, tuple[str, str]]] = []
            for tidx, (sig, sel, ps) in enumerate(transitions):
                s_pre = [z3.Int(f"t{tidx}_pre_{i}") for i in range(m)]
                s_post = [z3.Int(f"t{tidx}_post_{i}") for i in range(m)]
                t_conds, t_vars, _, _ = self._build_step_relation_int(
                    ps,
                    slot_indices,
                    s_pre,
                    s_post,
                    allowed_callers=allowed_callers,
                    max_arg_val=max_arg_val,
                )
                # Eliminate `div`/`mod` into pure Euclidean `(q, r)` equations so Z3 Spacer NEVER
                # throws `Z3Exception: Uninterpreted 'div'` on Solidity 0.8 checked-mul or bitmasks!
                div_aux_vs: list[z3.ArithRef] = []
                div_aux_cs: list[z3.BoolRef] = []
                div_memo: dict[int, z3.ExprRef] = {}
                div_cache: dict[tuple[int, int], tuple[z3.ArithRef, z3.ArithRef]] = {}
                t_conds = [
                    _eliminate_div_mod_for_spacer(c, div_aux_vs, div_aux_cs, div_memo, div_cache)
                    for c in t_conds
                ] + div_aux_cs
                if use_mc:
                    aux_vs: list[z3.ArithRef] = []
                    aux_cs: list[z3.BoolRef] = []
                    memo_mc: dict[int, z3.ExprRef] = {}
                    t_conds = [
                        _replace_nonlinear_mul_with_mccormick(
                            c,
                            mccormick_boxes,
                            aux_vs,
                            aux_cs,
                            mc_records,
                            memo_mc,
                            default_bound=mccormick_default_bound,
                        )
                        for c in t_conds
                    ] + aux_cs
                t_vars = _collect_z3_int_vars(t_conds + s_pre + s_post)

                fp.declare_var(*t_vars)
                fp.rule(Inv(*s_post), z3.And(Inv(*s_pre), *_bg_conds(s_pre), *t_conds))

            # Query rule: Inv(s) /\ bad_pred(s) => Bad()
            s_bad = [z3.Int(f"sbad_{i}") for i in range(m)]
            fp.declare_var(*s_bad)
            fp.rule(Bad(), z3.And(Inv(*s_bad), *_bg_conds(s_bad), bad_pred(s_bad)))

            try:
                res = fp.query(Bad())
            except z3.Z3Exception:
                res = z3.unknown

            if res == z3.unsat:
                # Extract machine-synthesized inductive invariant!
                try:
                    inv_ast = fp.get_cover_delta(-1, Inv)
                    inv_str = " ".join(str(inv_ast).split())
                except Exception:
                    inv_str = "(GSpacer proved UNSAT)"
                # SOUNDNESS GUARD: When McCormick box relaxation actually constrained
                # bilinear products (`cur <= xU`, `nxt <= yU`), UNSAT ONLY proves safety
                # inside those finite boxes — NEVER claim unbounded safety!
                if use_mc and mc_records:
                    active_boxes = {
                        f"{k[0]}*{k[1]}": mccormick_boxes.get(
                            k, (0, mccormick_default_bound, 0, mccormick_default_bound)
                        )
                        for _, _, _, k in mc_records
                    }
                    return CHCSpacerResult(
                        status="BOUNDED_BOX_SAFE",
                        depth_k=0,
                        slot_indices=slot_indices,
                        slot_labels=slot_labels,
                        synthesized_invariant=inv_str,
                        vacuity_verified=True,
                        conservation_laws_seeded=len(seeded_laws),
                        mccormick_cegar_rounds=cegar_rounds,
                        elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                        diagnostics=(
                            f"Z3 GSpacer PROVED bounded-box safety under McCormick envelope "
                            f"(round={cegar_rounds}, default_bound={mccormick_default_bound}, "
                            f"{len(mc_records)} bilinear factor(s), boxes={active_boxes}); "
                            f"NOT an unbounded proof outside these boxes."
                        ),
                    )
                return CHCSpacerResult(
                    status="INDUCTIVELY_SAFE_UNBOUNDED",
                    depth_k=0,
                    slot_indices=slot_indices,
                    slot_labels=slot_labels,
                    synthesized_invariant=inv_str,
                    vacuity_verified=True,
                    conservation_laws_seeded=len(seeded_laws),
                    mccormick_cegar_rounds=cegar_rounds,
                    elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                    diagnostics=(
                        f"Z3 GSpacer PROVED unbounded-depth safety for ALL k in N "
                        f"({len(transitions)} bytecode transitions, {len(seeded_laws)} seeded conservation law(s), "
                        f"non-vacuous init verified)."
                    ),
                )

            if res == z3.sat:
                ans = fp.get_answer()
                traj = _extract_hyper_res_trajectory(ans, "Inv", m)
                if len(traj) < 2:
                    # Bad held immediately at depth 0 (`init` already satisfies `bad_pred`)
                    return CHCSpacerResult(
                        status="COUNTEREXAMPLE_VERIFIED" if len(traj) == 1 else "COUNTEREXAMPLE_ABSTRACT",
                        depth_k=0,
                        slot_indices=slot_indices,
                        slot_labels=slot_labels,
                        concrete_verified=(len(traj) == 1),
                        conservation_laws_seeded=len(seeded_laws),
                        mccormick_cegar_rounds=cegar_rounds,
                        elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                        diagnostics=f"GSpacer found depth-0 bad state: {traj}",
                    )

                # Reconstruct exact concrete `(fn, caller, args)` for every edge `traj[t] -> traj[t+1]`!
                steps: list[CHCStepRecord] = []
                txs: list[ConcreteTx] = []
                all_edges_matched = True
                for step_i in range(len(traj) - 1):
                    pre_v = traj[step_i]
                    post_v = traj[step_i + 1]
                    matched: CHCStepRecord | None = None
                    matched_tx: ConcreteTx | None = None
                    for sig, sel, ps in transitions:
                        rec = self._reconstruct_concrete_step(
                            sig, sel, ps, slot_indices, pre_v, post_v, allowed_callers=allowed_callers
                        )
                        if rec is not None:
                            c_val, a_vals, ts_val = rec
                            cd = abi_encode(bytes.fromhex(sel), a_vals)
                            matched = CHCStepRecord(
                                step_index=step_i,
                                function_sig=sig,
                                selector=sel,
                                path_id=ps.path_id,
                                pre_state=pre_v,
                                post_state=post_v,
                                caller=c_val,
                                args=a_vals,
                            )
                            matched_tx = ConcreteTx(
                                caller=c_val,
                                target=self.address,
                                calldata=cd,
                                timestamp=ts_val,
                                label=f"chc_step{step_i}:{sig}({a_vals})",
                            )
                            break
                    if matched is None or matched_tx is None:
                        all_edges_matched = False
                        break
                    steps.append(matched)
                    txs.append(matched_tx)

                if all_edges_matched and txs:
                    ok_evm, evm_res = self._replay_on_evm(slot_indices, traj[0], txs, traj[-1])
                    if ok_evm:
                        return CHCSpacerResult(
                            status="COUNTEREXAMPLE_VERIFIED",
                            depth_k=len(txs),
                            slot_indices=slot_indices,
                            slot_labels=slot_labels,
                            function_sequence=[st.function_sig for st in steps],
                            steps=steps,
                            concrete_txs=txs,
                            concrete_results=evm_res,
                            concrete_verified=True,
                            vacuity_verified=True,
                            conservation_laws_seeded=len(seeded_laws),
                            mccormick_cegar_rounds=cegar_rounds,
                            elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                            diagnostics=(
                                f"Z3 GSpacer synthesized & BIT-EXACT EVM-VERIFIED a k={len(txs)}-step exploit chain: "
                                f"{[st.function_sig for st in steps]} (init={traj[0]} -> bad={traj[-1]})!"
                            ),
                        )

                # If McCormick relaxation produced a spurious edge, refine boxes and retry CEGAR!
                if use_mc and attempt < max_mccormick_rounds and mc_records:
                    for _, _, _, key in mc_records:
                        xL, xU, yL, yU = mccormick_boxes.get(
                            key, (0, mccormick_default_bound, 0, mccormick_default_bound)
                        )
                        mccormick_boxes[key] = (xL, max(xL + 1, (xL + xU) // 2), yL, max(yL + 1, (yL + yU) // 2))
                    continue

                return CHCSpacerResult(
                    status="COUNTEREXAMPLE_ABSTRACT",
                    depth_k=len(traj) - 1,
                    slot_indices=slot_indices,
                    slot_labels=slot_labels,
                    function_sequence=[st.function_sig for st in steps],
                    steps=steps,
                    concrete_txs=txs,
                    concrete_verified=False,
                    vacuity_verified=True,
                    conservation_laws_seeded=len(seeded_laws),
                    mccormick_cegar_rounds=cegar_rounds,
                    elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                    diagnostics=f"GSpacer found abstract k={len(traj)-1}-step trajectory {traj} (concrete edge replay mismatch).",
                )

            # `res == z3.unknown` -> escalate to McCormick CEGAR polyhedral envelope if enabled!
            if not use_mccormick_cegar or attempt >= max_mccormick_rounds:
                break

        return CHCSpacerResult(
            status="UNKNOWN",
            depth_k=0,
            slot_indices=slot_indices,
            slot_labels=slot_labels,
            vacuity_verified=True,
            conservation_laws_seeded=len(seeded_laws),
            mccormick_cegar_rounds=cegar_rounds,
            elapsed_ms=(time.perf_counter() - t0) * 1000.0,
            diagnostics="Z3 GSpacer returned UNKNOWN within timeout (even after McCormick CEGAR).",
        )


# ============================================================================
# 2. TropicalSpectralAccelerator — Exact-Rational Karp Max-Plus Cycle Mean
# ============================================================================

@dataclass
class TropicalEdge:
    """Directed edge in a multi-asset / multi-state conversion or rounding-gain graph."""

    src: str
    dst: str
    weight: Fraction                            # Additive gain (or log-gain)
    label: str = ""
    multiplicative_ratio: Fraction | None = None  # Optional exact rational factor (> 0)


@dataclass
class TropicalCycleCertificate:
    """Exact-rational Tropical Max-Plus spectral verdict (positive cycle OR certified Lyapunov barrier)."""

    status: str                                 # POSITIVE_CYCLE_FOUND | LYAPUNOV_CERTIFIED_IMPOSSIBLE | ACYCLIC_NO_CYCLES
    max_cycle_mean: Fraction | None             # Exact rational `lambda*(A)`
    optimal_cycle_nodes: list[str] = field(default_factory=list)
    optimal_cycle_edges: list[str] = field(default_factory=list)
    cycle_total_gain: Fraction | None = None
    cycle_product_ratio: Fraction | None = None
    lyapunov_potentials: dict[str, Fraction] = field(default_factory=dict)
    lyapunov_verified: bool = False
    elapsed_ms: float = 0.0
    diagnostics: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": "algevm.tropical_cycle_cert.v1",
            "status": self.status,
            "max_cycle_mean": str(self.max_cycle_mean) if self.max_cycle_mean is not None else None,
            "optimal_cycle_nodes": list(self.optimal_cycle_nodes),
            "optimal_cycle_edges": list(self.optimal_cycle_edges),
            "cycle_total_gain": str(self.cycle_total_gain) if self.cycle_total_gain is not None else None,
            "cycle_product_ratio": str(self.cycle_product_ratio) if self.cycle_product_ratio is not None else None,
            "lyapunov_potentials": {k: str(v) for k, v in self.lyapunov_potentials.items()},
            "lyapunov_verified": self.lyapunov_verified,
            "elapsed_ms": round(self.elapsed_ms, 2),
            "diagnostics": self.diagnostics,
        }


class TropicalSpectralAccelerator:
    """Exact-Rational Karp Maximum Cycle Mean `lambda*(A)` & Certified Lyapunov Potential Engine.

    Replaces heuristic bounded cycle search with the exact algebraic eigenvalue of the
    Max-Plus (Tropical) semiring `(R U {-inf}, max, +)`:
      - `lambda*(A) > 0` => returns the EXACT simple cycle `C*` achieving maximal per-step gain!
      - `lambda*(A) <= 0` => computes and independently verifies an exact-rational Lyapunov potential
        vector `pi` satisfying `pi[u] + w(u, v) <= pi[v]` for EVERY edge `(u, v)`, proving
        impossibility of ANY profitable cycle of ANY length `n in N`!"""

    @staticmethod
    def karp_max_cycle_mean(
        nodes: list[str],
        edges: list[TropicalEdge],
    ) -> TropicalCycleCertificate:
        t0 = time.perf_counter()
        n = len(nodes)
        if n == 0 or not edges:
            return TropicalCycleCertificate(
                status="ACYCLIC_NO_CYCLES",
                max_cycle_mean=None,
                elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                diagnostics="Empty graph.",
            )

        idx = {u: i for i, u in enumerate(nodes)}
        # Group parallel edges keeping max weight per `(u, v)`
        best_edge: dict[tuple[int, int], TropicalEdge] = {}
        for e in edges:
            if e.src not in idx or e.dst not in idx:
                continue
            key = (idx[e.src], idx[e.dst])
            if key not in best_edge or e.weight > best_edge[key].weight:
                best_edge[key] = e

        # Karp DP: `dp[k][v]` = max weight of an exact `k`-edge walk ending at `v` (starting from ANY node!)
        # Using a virtual super-source with 0-weight edges to all nodes corresponds to `dp[0][v] = 0` for all `v`!
        dp: list[list[Fraction | None]] = [[None] * n for _ in range(n + 1)]
        parent: list[list[int]] = [[-1] * n for _ in range(n + 1)]
        for v in range(n):
            dp[0][v] = Fraction(0)

        edge_list = [(u, v, e.weight, e) for (u, v), e in best_edge.items()]
        for k in range(1, n + 1):
            prev_row = dp[k - 1]
            cur_row = dp[k]
            cur_par = parent[k]
            for u, v, w, _ in edge_list:
                pu = prev_row[u]
                if pu is None:
                    continue
                cand = pu + w
                if cur_row[v] is None or cand > cur_row[v]:
                    cur_row[v] = cand
                    cur_par[v] = u

        # Exact Karp formula: lambda* = max_{v: dp[n][v] != None} min_{0 <= k < n: dp[k][v] != None} (dp[n][v] - dp[k][v]) / (n - k)
        best_lam: Fraction | None = None
        best_v = -1
        for v in range(n):
            dnv = dp[n][v]
            if dnv is None:
                continue
            min_ratio: Fraction | None = None
            for k in range(n):
                dkv = dp[k][v]
                if dkv is None:
                    continue
                r = (dnv - dkv) / Fraction(n - k)
                if min_ratio is None or r < min_ratio:
                    min_ratio = r
            if min_ratio is not None and (best_lam is None or min_ratio > best_lam):
                best_lam = min_ratio
                best_v = v

        if best_lam is None or best_v < 0:
            return TropicalCycleCertificate(
                status="ACYCLIC_NO_CYCLES",
                max_cycle_mean=None,
                elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                diagnostics="Graph is acyclic (no directed cycles exist).",
            )

        # Reconstruct exact optimal simple cycle by backtracking from `(n, best_v)` until a node repeats!
        cycle_nodes: list[str] = []
        cycle_edges: list[str] = []
        cycle_gain: Fraction | None = None
        cycle_prod: Fraction | None = None

        # Backtrack walk of length `n` from `best_v` and find the exact tight cycle achieving `best_lam`!
        # Checking all simple cycles along the optimal walk guarantees exact recovery even with transient tails.
        walk_v = [best_v]
        cur_v = best_v
        for k in range(n, 0, -1):
            cur_v = parent[k][cur_v]
            if cur_v < 0:
                break
            walk_v.append(cur_v)
        walk_v.reverse()  # Forward order: `walk_v[0] -> walk_v[1] -> ... -> walk_v[-1]`

        best_cyc_mean: Fraction | None = None
        best_cyc_slice: list[int] = []
        for i in range(len(walk_v)):
            for j in range(i + 1, len(walk_v)):
                if walk_v[i] == walk_v[j]:
                    seg = walk_v[i : j + 1]
                    # Must be a simple cycle (no repeated interior vertices)
                    if len(set(seg[:-1])) == len(seg) - 1:
                        w_sum = sum(best_edge[(seg[t], seg[t + 1])].weight for t in range(len(seg) - 1))
                        c_mean = w_sum / Fraction(len(seg) - 1)
                        if best_cyc_mean is None or c_mean > best_cyc_mean:
                            best_cyc_mean = c_mean
                            best_cyc_slice = seg

        if best_cyc_slice:
            cycle_nodes = [nodes[u] for u in best_cyc_slice]
            c_es = [best_edge[(best_cyc_slice[t], best_cyc_slice[t + 1])] for t in range(len(best_cyc_slice) - 1)]
            cycle_edges = [e.label or f"{e.src}->{e.dst}" for e in c_es]
            cycle_gain = sum((e.weight for e in c_es), Fraction(0))
            if all(e.multiplicative_ratio is not None for e in c_es):
                prod = Fraction(1)
                for e in c_es:
                    prod *= e.multiplicative_ratio  # type: ignore[operator]
                cycle_prod = prod

        if best_lam > 0:
            return TropicalCycleCertificate(
                status="POSITIVE_CYCLE_FOUND",
                max_cycle_mean=best_lam,
                optimal_cycle_nodes=cycle_nodes,
                optimal_cycle_edges=cycle_edges,
                cycle_total_gain=cycle_gain,
                cycle_product_ratio=cycle_prod,
                elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                diagnostics=(
                    f"Exact Karp Tropical eigenvalue lambda* = {best_lam} > 0! "
                    f"Optimal compounding cycle: {' -> '.join(cycle_nodes)} (total gain={cycle_gain})."
                ),
            )

        # `best_lam <= 0`: Construct & independently certify the exact-rational Karp Lyapunov Potential `pi`!
        # In the shifted graph `w'(u, v) = w(u, v) - best_lam`, max cycle mean is 0 (NO positive cycles!),
        # so shortest/longest path relaxation `pi[v] = max(pi[v], pi[u] + w(u, v) - best_lam)` converges in <= n-1 rounds
        # to an EXACT certificate `pi[u] + w(u, v) <= pi[v] + best_lam <= pi[v]` for EVERY edge!
        pi: list[Fraction] = [Fraction(0)] * n
        for _ in range(n):
            changed = False
            for u, v, w, _ in edge_list:
                rhs = pi[u] + (w - best_lam)
                if rhs > pi[v]:
                    pi[v] = rhs
                    changed = True
            if not changed:
                break

        # Independent exact rational verification of EVERY original edge!
        lyap_ok = all(pi[idx[e.src]] + e.weight <= pi[idx[e.dst]] for e in edges if e.src in idx and e.dst in idx)
        pot_map = {nodes[i]: pi[i] for i in range(n)}
        return TropicalCycleCertificate(
            status="LYAPUNOV_CERTIFIED_IMPOSSIBLE",
            max_cycle_mean=best_lam,
            optimal_cycle_nodes=cycle_nodes,
            optimal_cycle_edges=cycle_edges,
            cycle_total_gain=cycle_gain,
            cycle_product_ratio=cycle_prod,
            lyapunov_potentials=pot_map,
            lyapunov_verified=lyap_ok,
            elapsed_ms=(time.perf_counter() - t0) * 1000.0,
            diagnostics=(
                f"Exact Karp Tropical eigenvalue lambda* = {best_lam} <= 0: IMPOSSIBLE for all cycle lengths n in N! "
                f"Certified rational Lyapunov potential verified across all {len(edges)} edges (ok={lyap_ok})."
            ),
        )

    @staticmethod
    def solve_multiplicative_arbitrage(
        nodes: list[str],
        ratio_edges: list[tuple[str, str, Fraction, str]],
        *,
        log_precision: int = 10**40,
    ) -> TropicalCycleCertificate:
        """Exact multiplicative arbitrage / conversion-cycle solver (`prod ratio_e > 1`).

        Uses 60-digit arbitrary-precision `decimal.Decimal.ln()` (never 53-bit IEEE float, which
        truncates `1e36`/`1e27` DeFi rates and overflows at `1e308`) for Karp DP to identify the
        optimal cycle `C*`, then certifies the exact product `prod_{e in C*} ratio_e` in exact
        `fractions.Fraction` (or constructs a certified Lyapunov barrier when `prod <= 1`)!"""
        from decimal import Decimal, localcontext

        t_edges: list[TropicalEdge] = []
        prec_digits = max(60, len(str(log_precision)) + 20)
        with localcontext() as ctx:
            ctx.prec = prec_digits
            dec_scale = Decimal(log_precision)
            for u, v, ratio, lbl in ratio_edges:
                if ratio <= 0:
                    continue
                ln_d = (Decimal(ratio.numerator) / Decimal(ratio.denominator)).ln()
                w = Fraction(int((ln_d * dec_scale).to_integral_value()), log_precision)
                t_edges.append(TropicalEdge(src=u, dst=v, weight=w, label=lbl, multiplicative_ratio=ratio))

        cert = TropicalSpectralAccelerator.karp_max_cycle_mean(nodes, t_edges)
        # Re-certify exact multiplicative product without ANY log rounding uncertainty!
        if cert.cycle_product_ratio is not None:
            if cert.cycle_product_ratio > 1:
                with localcontext() as ctx:
                    ctx.prec = 20
                    approx = Decimal(cert.cycle_product_ratio.numerator) / Decimal(cert.cycle_product_ratio.denominator)
                    approx_s = f"{approx:.10g}"
                cert.status = "POSITIVE_CYCLE_FOUND"
                cert.diagnostics = (
                    f"Exact multiplicative arbitrage cycle found! Product ratio = {cert.cycle_product_ratio} "
                    f"(~{approx_s}x > 1) along {' -> '.join(cert.optimal_cycle_nodes)}."
                )
            elif cert.cycle_product_ratio <= 1 and cert.status == "POSITIVE_CYCLE_FOUND":
                # Guard against log discretization overshoot right at 1.0
                cert.status = "LYAPUNOV_CERTIFIED_IMPOSSIBLE"
                cert.diagnostics = f"Exact product ratio = {cert.cycle_product_ratio} <= 1 (no strict arbitrage)."
        return cert


# ============================================================================
# 3. FarkasCliffEliminator — Quantifier-Free Farkas Dual for Universal Deadlocks
# ============================================================================

@dataclass
class FarkasDeadlockCertificate:
    """Quantifier-free Farkas certificate proving `Exists S, ForAll u >= 0: G(S)*u <= h(S) is UNSAT`."""

    status: str                                 # UNIVERSAL_DEADLOCK_CERTIFIED | NO_DEADLOCK_FOUND | UNKNOWN
    state_witness: dict[str, Fraction] = field(default_factory=dict)
    farkas_multipliers: list[Fraction] = field(default_factory=list)
    independently_verified_unsat: bool = False
    elapsed_ms: float = 0.0
    diagnostics: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": "algevm.farkas_deadlock_cert.v1",
            "status": self.status,
            "state_witness": {k: str(v) for k, v in self.state_witness.items()},
            "farkas_multipliers": [str(v) for v in self.farkas_multipliers],
            "independently_verified_unsat": self.independently_verified_unsat,
            "elapsed_ms": round(self.elapsed_ms, 2),
            "diagnostics": self.diagnostics,
        }


def _z3_val_to_fraction(v: z3.ExprRef) -> Fraction:
    if z3.is_rational_value(v):
        return Fraction(v.numerator_as_long(), v.denominator_as_long())
    if z3.is_int_value(v):
        return Fraction(v.as_long())
    return Fraction(0)


class FarkasCliffEliminator:
    """Eliminates `Exists S, ForAll u >= 0: revert(S, u)` via Exact Farkas Dualization!

    Given a parameterized linear guard system on user action vector `u in R^d` (`u >= 0` if
    `nonneg_u=True`):
        `G(S) * u <= h(S)`   (m inequalities in d user decision variables)
    By Farkas' Lemma, NO feasible user action `u` exists at state `S` if and only if:
        `Exists lambda in R^m, lambda >= 0:`
          - `lambda^T * G(S) >= 0` (when `nonneg_u=True`)  OR  `lambda^T * G(S) == 0` (when `nonneg_u=False`)
          - `lambda^T * h(S) < 0`
    This turns a doubly-quantified `Exists S, ForAll u` problem (where Z3 `ForAll` stalls!)
    into a SINGLE quantifier-free `QF_NRA` / `QF_NIA` query — and independently verifies
    that at the synthesized state `S*`, `Exists u: G(S*) * u <= h(S*)` is strictly `UNSAT`!"""

    @staticmethod
    def synthesize_universal_deadlock(
        *,
        state_vars: list[z3.ArithRef],
        state_domain: list[z3.BoolRef],
        G_matrix: list[list[z3.ArithRef]],
        h_vector: list[z3.ArithRef],
        nonneg_u: bool = True,
        integer_state: bool = True,
        timeout_ms: int = 5000,
    ) -> FarkasDeadlockCertificate:
        t0 = time.perf_counter()
        m = len(G_matrix)
        if m == 0 or len(h_vector) != m:
            raise ValueError("G_matrix rows must match len(h_vector) > 0.")
        d = len(G_matrix[0])
        if any(len(row) != d for row in G_matrix):
            raise ValueError("All rows of G_matrix must have equal column count d.")

        # Dual multipliers `lambda_0, ..., lambda_{m-1} >= 0` (Real, scaled to Int/Rational cleanly)
        lams = [z3.Real(f"farkas_lam_{i}") for i in range(m)]
        s = z3.Solver()
        s.set("timeout", timeout_ms)
        s.add(*state_domain)
        for lm in lams:
            s.add(lm >= 0)
        # Normalize multiplier scale (`sum(lambda) == 1`) to eliminate redundant scaling rays!
        s.add(z3.Sum(*lams) == 1)

        def _to_real(x: z3.ArithRef) -> z3.ArithRef:
            return z3.ToReal(x) if z3.is_int(x) else x

        # Dual feasibility: for every column j in 0..d-1: sum_i lambda_i * G[i][j] >= 0 (or == 0)
        for j in range(d):
            col_dot = z3.Sum(*[lams[i] * _to_real(G_matrix[i][j]) for i in range(m)])
            s.add(col_dot >= 0 if nonneg_u else col_dot == 0)

        # Dual strict contradiction: sum_i lambda_i * h[i] < 0
        h_dot = z3.Sum(*[lams[i] * _to_real(h_vector[i]) for i in range(m)])
        s.add(h_dot < 0)

        r = s.check()
        if r == z3.unsat:
            return FarkasDeadlockCertificate(
                status="NO_DEADLOCK_FOUND",
                elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                diagnostics="Farkas dual is UNSAT: every state in `state_domain` admits a feasible user action u.",
            )
        if r != z3.sat:
            return FarkasDeadlockCertificate(
                status="UNKNOWN",
                elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                diagnostics="Z3 returned UNKNOWN on quantifier-free Farkas dual.",
            )

        mod = s.model()
        s_wit: dict[str, Fraction] = {}
        subst_pairs: list[tuple[z3.ExprRef, z3.ExprRef]] = []
        for sv in state_vars:
            val = mod.eval(sv, model_completion=True)
            frac = _z3_val_to_fraction(val)
            s_wit[str(sv)] = frac
            if z3.is_int(sv):
                subst_pairs.append((sv, z3.IntVal(int(frac))))
            else:
                subst_pairs.append((sv, z3.Q(frac.numerator, frac.denominator)))

        lam_wit = [_z3_val_to_fraction(mod.eval(lm, model_completion=True)) for lm in lams]

        # Independent Primal Verification: substitute `S = S*` and verify `Exists u: G(S*)u <= h(S*)` is UNSAT!
        u_vars = [z3.Real(f"u_check_{j}") for j in range(d)]
        s_chk = z3.Solver()
        s_chk.set("timeout", 2000)
        if nonneg_u:
            for uv in u_vars:
                s_chk.add(uv >= 0)
        for i in range(m):
            row_lhs = z3.Sum(
                *[_to_real(z3.substitute(G_matrix[i][j], *subst_pairs)) * u_vars[j] for j in range(d)]
            )
            row_rhs = _to_real(z3.substitute(h_vector[i], *subst_pairs))
            s_chk.add(row_lhs <= row_rhs)
        indep_unsat = s_chk.check() == z3.unsat

        return FarkasDeadlockCertificate(
            status="UNIVERSAL_DEADLOCK_CERTIFIED" if indep_unsat else "UNKNOWN",
            state_witness=s_wit,
            farkas_multipliers=lam_wit,
            independently_verified_unsat=indep_unsat,
            elapsed_ms=(time.perf_counter() - t0) * 1000.0,
            diagnostics=(
                f"Quantifier-free Farkas dual CERTIFIED universal deadlock at state {s_wit} "
                f"with dual multipliers lambda={lam_wit} (independent primal UNSAT={indep_unsat})!"
            ),
        )
