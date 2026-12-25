"""Continuum V10 Cyborg Layer: Certified Modular Algebraic Math Summaries (`spec_summaries.py`).

Eliminates the #1 wall where Halmos / Certora / Mythril / naive symbolic executors die on
real mature DeFi contracts: nonlinear loops & 512-bit arithmetic (`sqrt`, `mulDiv512`, `rpow`,
Curve Newton `get_D`, custom pricing/interest curves).

AlphaProof-Style Workflow:
  1. The AI Mathematician writes a compact 2-line exact algebraic relation `R(inputs, outputs)`
     for an external library/contract function `(target_addr, selector)` OR an internal bytecode
     subroutine `(contract_name, entry_pc -> return_pc)` — e.g.:
       - `y = floor(sqrt(x))`  <=>  `y^2 <= x < (y + 1)^2`  (0 loop iterations, 100% exact!)
       - `q = floor(a*b / d)`  <=>  `q*d <= a*b < (q + 1)*d` (eliminates 512-bit limb bit-blasting!)
       - Curve invariant `D`   <=>  `F(D) <= 0 < F(D + 1)`
  2. `certify_spec_summary(...)` verifies `R(inputs, outputs)` locally against the REAL compiled
     bytecode once (bit-exact `ConcreteEVM` differential battery across boundary/random/adversarial
     inputs + optional Z3 CEGAR equivalence check when the subroutine is loop-free) and seals a
     SHA-256 `spec_summary` receipt on disk!
  3. `MultiContractStitcher` (and `SymbolicEVM` for internal PCs) automatically intercepts matching
     calls and substitutes fresh output symbols constrained by `R(inputs, outputs)` in O(1) —
     ZERO loop truncation, ZERO 64-iteration AST blowup, 100% bytecode-faithful `k`-step Z3!
"""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import time
from typing import Any, Callable

import z3

from algevm.compiler import abi_encode, keccak256
from algevm.concrete_evm import ConcreteEVM
from algevm.receipts import ReceiptLedger
from algevm.sym_evm import BV0, BV1, BV256, SymbolicEVM, as_int, bv, simp_bv
from algevm.types import ContractArtifact, GuardTag, MASK160, MASK256


# ============================================================================
# 1. Exact Built-in Algebraic Relation Builders (Reusable Mathematical Primitives)
# ============================================================================

def exact_sqrt_relation(
    inputs: list[z3.BitVecRef],
    outputs: list[z3.BitVecRef],
) -> list[z3.BoolRef]:
    """Exact 2-inequality characterization of integer floor square root `y = floor(sqrt(x))`:
        0 <= y < 2^128  ∧  y^2 <= x  ∧  x < (y + 1)^2
    Uses 512-bit ZeroExt so `(y + 1)^2` NEVER overflows BV256, and translates cleanly to
    exact QF_NIA Int `y * y <= x ∧ x < (y + 1) * (y + 1)` via `BVToIntCompiler`!"""
    x512 = z3.ZeroExt(256, inputs[0])
    y512 = z3.ZeroExt(256, outputs[0])
    one512 = z3.BitVecVal(1, 512)
    y_plus_1 = y512 + one512
    return [
        z3.ULT(outputs[0], bv(1 << 128)),
        z3.ULE(y512 * y512, x512),
        z3.ULT(x512, y_plus_1 * y_plus_1),
    ]


def exact_muldiv_relation(
    inputs: list[z3.BitVecRef],
    outputs: list[z3.BitVecRef],
    *,
    round_up: bool = False,
) -> list[z3.BoolRef]:
    """Exact 2-inequality characterization of 512-bit full-precision `mulDiv(a, b, d)`:
      - Floor (`round_up=False`): `d > 0 ∧ q * d <= a * b < (q + 1) * d`
      - Ceil  (`round_up=True`) : `d > 0 ∧ (q == 0 ∧ a * b == 0) ∨ ((q - 1) * d < a * b <= q * d)`
    Eliminates 512-bit limb assembly bit-blasting completely!"""
    a512 = z3.ZeroExt(256, inputs[0])
    b512 = z3.ZeroExt(256, inputs[1])
    d512 = z3.ZeroExt(256, inputs[2])
    q512 = z3.ZeroExt(256, outputs[0])
    prod = a512 * b512
    one512 = z3.BitVecVal(1, 512)
    if not round_up:
        return [
            z3.UGT(inputs[2], BV0),
            z3.ULE(q512 * d512, prod),
            z3.ULT(prod, (q512 + one512) * d512),
        ]
    return [
        z3.UGT(inputs[2], BV0),
        z3.Or(
            z3.And(outputs[0] == BV0, prod == z3.BitVecVal(0, 512)),
            z3.And(
                z3.UGT(outputs[0], BV0),
                z3.ULT((q512 - one512) * d512, prod),
                z3.ULE(prod, q512 * d512),
            ),
        ),
    ]


def exact_monotonic_bracket_relation(
    monotone_lhs_512: Callable[[list[z3.BitVecRef], z3.BitVecRef], z3.BitVecRef],
    monotone_rhs_512: Callable[[list[z3.BitVecRef], z3.BitVecRef], z3.BitVecRef],
    *,
    max_output_bound: int | None = None,
) -> Callable[[list[z3.BitVecRef], list[z3.BitVecRef]], list[z3.BoolRef]]:
    """General bracket relation builder for ANY monotone discrete root/invariant solver
    (Curve `get_D`, Balancer `calcOutGivenIn`, custom fixed-point Newton iteration):
        LHS(inputs, y) <= RHS(inputs, y)  ∧  LHS(inputs, y + 1) > RHS(inputs, y + 1)."""
    one512 = z3.BitVecVal(1, 512)

    def _rel(inputs: list[z3.BitVecRef], outputs: list[z3.BitVecRef]) -> list[z3.BoolRef]:
        y512 = z3.ZeroExt(256, outputs[0])
        conds = [
            z3.ULE(monotone_lhs_512(inputs, y512), monotone_rhs_512(inputs, y512)),
            z3.UGT(monotone_lhs_512(inputs, y512 + one512), monotone_rhs_512(inputs, y512 + one512)),
        ]
        if max_output_bound is not None:
            conds.append(z3.ULT(outputs[0], bv(max_output_bound)))
        return conds

    return _rel


# ============================================================================
# 2. SymbolicSpecSummary & SpecSummaryRegistry
# ============================================================================

@dataclass
class SymbolicSpecSummary:
    """Certified 2-line algebraic summary substituting a nonlinear external call or internal loop."""

    summary_id: str
    name: str
    arity: int
    relation_bv: Callable[[list[z3.BitVecRef], list[z3.BitVecRef]], list[z3.BoolRef]]
    ret_words_count: int = 1
    kind: str = "external_call"                 # external_call | internal_subroutine | yul_function
    # External call matching (`target_addr=None` or `0` acts as selector wildcard across addresses)
    target_addr: int | None = None
    selector: str = ""                          # 4-byte hex without 0x, or full signature auto-hashed
    # Internal bytecode subroutine matching (optional PC-level substitution inside SymbolicEVM!)
    contract_name: str = ""
    entry_pc: int | None = None
    return_pc: int | None = None
    stack_input_offsets: list[int] | None = None  # Positions from top of stack to read args (default [0..arity-1])
    stack_pops: int | None = None                 # Total stack items popped on entry (default arity)
    # Certification metadata
    description: str = ""
    certified: bool = False
    certification_method: str = ""
    samples_verified: int = 0
    cegar_proved: bool = False
    bytecode_sha256: str = ""

    def __post_init__(self) -> None:
        if self.target_addr is not None:
            self.target_addr &= MASK160
        if self.selector:
            if "(" in self.selector:
                self.selector = keccak256(self.selector.encode("utf-8"))[:4].hex()
            else:
                self.selector = self.selector.lower().removeprefix("0x")


@dataclass
class SpecSummaryCertification:
    """Outcome of certifying a `SymbolicSpecSummary` against real compiled EVM bytecode."""

    summary_id: str
    name: str
    status: str                                 # CERTIFIED_CEGAR_AND_CONCRETE | CERTIFIED_CONCRETE_BATTERY | REFUTED_COUNTEREXAMPLE
    samples_tested: int
    samples_passed: int
    cegar_checked: bool
    cegar_proved: bool
    counterexample: dict[str, Any] | None = None
    elapsed_ms: float = 0.0
    receipt_id: str | None = None
    diagnostics: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": "algevm.spec_summary_cert.v1",
            "summary_id": self.summary_id,
            "name": self.name,
            "status": self.status,
            "samples_tested": self.samples_tested,
            "samples_passed": self.samples_passed,
            "cegar_checked": self.cegar_checked,
            "cegar_proved": self.cegar_proved,
            "counterexample": self.counterexample,
            "elapsed_ms": round(self.elapsed_ms, 1),
            "diagnostics": self.diagnostics,
        }


def _default_test_vectors(arity: int) -> list[list[int]]:
    """Deterministic adversarial + boundary test battery (0, 1, 2, squares +/- 1, large 128-bit & 250-bit values)."""
    scalars = [
        0,
        1,
        2,
        3,
        4,
        5,
        8,
        9,
        10,
        15,
        16,
        17,
        99,
        100,
        101,
        10**6,
        10**18 - 1,
        10**18,
        10**18 + 1,
        (1 << 64) - 1,
        (1 << 64),
        (1 << 128) - 1,
        (1 << 128),
        (1 << 200) + 123456789,
        (1 << 255) - 1,
    ]
    if arity == 0:
        return [[]]
    if arity == 1:
        return [[v] for v in scalars]
    if arity == 2:
        pts = [0, 1, 2, 3, 7, 10**6, 10**18, (1 << 64) + 7, (1 << 120) + 13]
        out: list[list[int]] = []
        for i, a in enumerate(pts):
            for b in pts[(i % 3) :: 2]:
                out.append([a, b])
        return out[:28]
    if arity == 3:
        # Suitable for mulDiv(a, b, d) and 3-arg math helpers (avoiding trivial d=0 while still testing boundaries)
        triples = [
            [0, 0, 1],
            [0, 10**18, 1],
            [1, 1, 1],
            [1, 1, 2],
            [3, 5, 4],
            [7, 11, 3],
            [10**18, 10**18, 10**18],
            [10**18 + 1, 10**18 + 3, 10**18],
            [(1 << 128) - 1, (1 << 128) - 1, (1 << 128)],
            [(1 << 160) + 9, (1 << 140) + 7, (1 << 100) + 5],
            [(1 << 200) + 123, (1 << 100) + 456, (1 << 150) + 789],
            [(1 << 240), (1 << 200), (1 << 220)],
            [123456789012345678901234, 987654321098765432109876, 10**18 + 7],
            [10**30, 3, 7],
            [10**30 - 1, 10**18 + 1, 10**24 + 3],
        ]
        return triples
    # Generic arity >= 4
    out = []
    for k in range(16):
        out.append([(scalars[(k + j * 3) % len(scalars)] or (1 if j == arity - 1 else 0)) for j in range(arity)])
    return out


def certify_spec_summary(
    summary: SymbolicSpecSummary,
    artifact: ContractArtifact,
    sig_or_selector: str,
    *,
    evm: ConcreteEVM | None = None,
    target_addr: int | None = None,
    sample_inputs: list[list[int]] | None = None,
    try_cegar_proof: bool = True,
    ledger: ReceiptLedger | None = None,
    timeout_ms: int = 3000,
) -> SpecSummaryCertification:
    """Verify that `summary.relation_bv(inputs, outputs)` holds on the REAL compiled bytecode of
    `artifact.sig_or_selector`:
      1. Bit-exact `ConcreteEVM` differential battery across boundary/128-bit/250-bit inputs.
         For every non-reverting execution `(x -> y)`, verify `Z3.check(relation_bv(bv(x), bv(y))) == SAT`.
      2. Optional Z3 CEGAR universal proof when the subroutine lifts cleanly without loop truncation!
      3. On pass, marks `summary.certified = True` and seals a SHA-256 `spec_summary` receipt!"""
    t0 = time.perf_counter()
    sel_bytes = artifact.selector_bytes(sig_or_selector)
    sel_hex = sel_bytes.hex()
    if not summary.selector:
        summary.selector = sel_hex
    summary.bytecode_sha256 = hashlib.sha256(artifact.runtime_bytecode).hexdigest()

    # Ensure we have a local ConcreteEVM with the artifact installed
    local_evm = evm
    eff_addr = target_addr if target_addr is not None else (summary.target_addr or artifact.address or 0x77770001)
    eff_addr &= MASK160
    if local_evm is None:
        local_evm = ConcreteEVM()
        local_evm.install_artifact(artifact, eff_addr)
    elif eff_addr not in local_evm.code:
        snap_install = local_evm.snapshot()
        local_evm.install_artifact(artifact, eff_addr)
    else:
        snap_install = None

    vectors = list(sample_inputs) if sample_inputs is not None else _default_test_vectors(summary.arity)
    tested = 0
    passed = 0

    try:
        for vec in vectors:
            if len(vec) != summary.arity:
                continue
            cd = abi_encode(sel_bytes, vec)
            res = local_evm.tx(0xA11CE, eff_addr, cd, static=True)
            if not res.ok:
                continue
            tested += 1
            out_words: list[int] = []
            for wi in range(summary.ret_words_count):
                chunk = res.return_data[wi * 32 : (wi + 1) * 32].ljust(32, b"\x00")
                out_words.append(int.from_bytes(chunk, "big"))
            in_bvs = [bv(v) for v in vec]
            out_bvs = [bv(v) for v in out_words]
            conds = summary.relation_bv(in_bvs, out_bvs)
            s = z3.Solver()
            s.set("timeout", timeout_ms)
            s.add(*conds)
            if s.check() != z3.sat:
                cex = {
                    "inputs": vec,
                    "actual_bytecode_outputs": out_words,
                    "selector": "0x" + sel_hex,
                    "contract": artifact.name,
                }
                cert = SpecSummaryCertification(
                    summary_id=summary.summary_id,
                    name=summary.name,
                    status="REFUTED_COUNTEREXAMPLE",
                    samples_tested=tested,
                    samples_passed=passed,
                    cegar_checked=False,
                    cegar_proved=False,
                    counterexample=cex,
                    elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                    diagnostics=f"Spec summary `{summary.name}` REFUTED on real bytecode at inputs={vec} -> outputs={out_words}!",
                )
                if ledger is not None:
                    rec = ledger.emit("spec_summary", cert.to_dict())
                    cert.receipt_id = rec["receipt_id"]
                return cert
            passed += 1
    finally:
        if evm is not None and snap_install is not None:
            evm.restore(snap_install)

    if tested == 0:
        cert = SpecSummaryCertification(
            summary_id=summary.summary_id,
            name=summary.name,
            status="REFUTED_COUNTEREXAMPLE",
            samples_tested=0,
            samples_passed=0,
            cegar_checked=False,
            cegar_proved=False,
            counterexample={"reason": "Zero non-reverting sample inputs succeeded on ConcreteEVM."},
            elapsed_ms=(time.perf_counter() - t0) * 1000.0,
            diagnostics=f"Spec summary `{summary.name}` could not be verified: all {len(vectors)} sample calls reverted!",
        )
        if ledger is not None:
            rec = ledger.emit("spec_summary", cert.to_dict())
            cert.receipt_id = rec["receipt_id"]
        return cert

    # Optional full Z3 CEGAR proof when the subroutine is loop-free (not truncated)
    cegar_checked = False
    cegar_proved = False
    if try_cegar_proof:
        try:
            sym = SymbolicEVM(max_paths=16, max_loop_unroll=4, max_lift_ms=1500)
            fs = sym.lift_function(artifact, sel_hex, fixed_address=eff_addr)
            if fs.success_paths and fs.truncated_paths == 0 and all(not ps.loop_truncated for ps in fs.success_paths):
                cegar_checked = True
                all_paths_ok = True
                for ps in fs.success_paths:
                    if len(ps.arg_syms) < summary.arity or len(ps.return_words) < summary.ret_words_count:
                        all_paths_ok = False
                        break
                    rel = summary.relation_bv(ps.arg_syms[: summary.arity], ps.return_words[: summary.ret_words_count])
                    s_c = z3.Solver()
                    s_c.set("timeout", timeout_ms)
                    s_c.add(ps.path_cond, z3.Not(z3.And(*rel)))
                    r_c = s_c.check()
                    if r_c == z3.sat:
                        m = s_c.model()
                        in_cex = [m.eval(a, model_completion=True).as_long() for a in ps.arg_syms[: summary.arity]]
                        out_cex = [m.eval(w, model_completion=True).as_long() for w in ps.return_words[: summary.ret_words_count]]
                        cert = SpecSummaryCertification(
                            summary_id=summary.summary_id,
                            name=summary.name,
                            status="REFUTED_COUNTEREXAMPLE",
                            samples_tested=tested,
                            samples_passed=passed,
                            cegar_checked=True,
                            cegar_proved=False,
                            counterexample={"inputs": in_cex, "actual_bytecode_outputs": out_cex, "source": "z3_cegar"},
                            elapsed_ms=(time.perf_counter() - t0) * 1000.0,
                            diagnostics=f"Z3 CEGAR refuted spec summary `{summary.name}` at inputs={in_cex} -> outputs={out_cex}!",
                        )
                        if ledger is not None:
                            rec = ledger.emit("spec_summary", cert.to_dict())
                            cert.receipt_id = rec["receipt_id"]
                        return cert
                    if r_c != z3.unsat:
                        all_paths_ok = False
                        break
                cegar_proved = all_paths_ok
        except Exception:
            cegar_checked = False
            cegar_proved = False

    summary.certified = True
    summary.samples_verified = passed
    summary.cegar_proved = cegar_proved
    summary.certification_method = "cegar+concrete" if cegar_proved else "concrete_battery"
    status = "CERTIFIED_CEGAR_AND_CONCRETE" if cegar_proved else "CERTIFIED_CONCRETE_BATTERY"
    cert = SpecSummaryCertification(
        summary_id=summary.summary_id,
        name=summary.name,
        status=status,
        samples_tested=tested,
        samples_passed=passed,
        cegar_checked=cegar_checked,
        cegar_proved=cegar_proved,
        elapsed_ms=(time.perf_counter() - t0) * 1000.0,
        diagnostics=(
            f"Spec summary `{summary.name}` ({status}): {passed}/{tested} boundary/large-int ConcreteEVM vectors "
            f"verified bit-exact (cegar_proved={cegar_proved})."
        ),
    )
    if ledger is not None:
        rec = ledger.emit("spec_summary", cert.to_dict())
        cert.receipt_id = rec["receipt_id"]
    return cert


class SpecSummaryRegistry:
    """Registry of certified algebraic math summaries intercepted in O(1) by `MultiContractStitcher`
    and `SymbolicEVM` (eliminating nonlinear loop & 512-bit limb timeouts!)."""

    def __init__(self, summaries: list[SymbolicSpecSummary] | None = None) -> None:
        self.external: dict[tuple[int, str], SymbolicSpecSummary] = {}
        self.internal: dict[tuple[str, int], SymbolicSpecSummary] = {}
        self.yul_funcs: dict[str, SymbolicSpecSummary] = {}
        self.by_id: dict[str, SymbolicSpecSummary] = {}
        self._counter = 0
        for s in summaries or []:
            self.register(s)

    def register(self, summary: SymbolicSpecSummary) -> None:
        self.by_id[summary.summary_id] = summary
        if summary.kind == "external_call":
            key_addr = (summary.target_addr & MASK160) if summary.target_addr else 0
            self.external[(key_addr, summary.selector)] = summary
        elif summary.kind == "internal_subroutine" and summary.entry_pc is not None:
            self.internal[(summary.contract_name, summary.entry_pc)] = summary
        elif summary.kind == "yul_function" and summary.name:
            self.yul_funcs[summary.name] = summary

    def lookup_yul_function(self, yul_name: str) -> SymbolicSpecSummary | None:
        if yul_name in self.yul_funcs:
            return self.yul_funcs[yul_name]
        for pat, sp in self.yul_funcs.items():
            if pat in yul_name:
                return sp
        return None

    def lookup_external(self, target_addr: int, selector: str) -> SymbolicSpecSummary | None:
        sel = selector.lower().removeprefix("0x")
        addr = target_addr & MASK160
        hit = self.external.get((addr, sel))
        if hit is not None:
            return hit
        return self.external.get((0, sel))

    def lookup_internal(self, contract_name: str, pc: int) -> SymbolicSpecSummary | None:
        return self.internal.get((contract_name, pc))

    def registered_addresses(self) -> set[int]:
        return {addr for (addr, _sel) in self.external if addr != 0}

    def apply_external_call(
        self,
        st: Any,
        rec: Any,
        *,
        step_prefix: str,
        resolved_target: int | None = None,
    ) -> tuple[z3.BitVecRef, list[z3.BitVecRef], z3.BitVecRef] | None:
        """If `rec` matches a registered external `SymbolicSpecSummary`, allocate fresh output
        BitVec symbols, append the summary's exact 2-line algebraic constraints directly into
        `st.guards`, and return `(BV1, out_syms, bv(32 * n))` in O(1) — ZERO loop unrolling!"""
        if not isinstance(rec.selector, str):
            return None
        t_int = resolved_target if resolved_target is not None else as_int(rec.target)
        if t_int is None:
            return None
        spec = self.lookup_external(t_int, rec.selector)
        if spec is None or len(rec.args) < spec.arity:
            return None

        self._counter += 1
        in_bvs = list(rec.args[: spec.arity])
        out_bvs = [
            z3.BitVec(f"{step_prefix}_spec_{spec.summary_id}_{self._counter}_r{i}", 256)
            for i in range(spec.ret_words_count)
        ]
        rel_conds = spec.relation_bv(in_bvs, out_bvs)
        for idx, cond in enumerate(rel_conds):
            st.guards.append(
                GuardTag(
                    tag_id=f"{step_prefix}_spec_{spec.summary_id}_{self._counter}_c{idx}",
                    contract=spec.name,
                    selector=spec.selector,
                    pc=rec.pc,
                    kind="spec_summary",
                    branch_taken=True,
                    expr=cond,
                    source_loc=f"SpecSummary({spec.name})",
                    revert_hint="",
                )
            )
        return (BV1, out_bvs, bv(32 * len(out_bvs)))

    def apply_internal_subroutine(
        self,
        st: Any,
        *,
        contract_name: str,
        cur_pc: int,
        selector: str,
        pfx: str,
    ) -> bool:
        """If `(contract_name, cur_pc)` matches an internal `SymbolicSpecSummary`, pop its inputs,
        constrain fresh output BitVecs via `relation_bv`, push outputs, and jump directly to `return_pc`!"""
        spec = self.lookup_internal(contract_name, cur_pc)
        if spec is None or spec.return_pc is None:
            return False
        pops = spec.stack_pops if spec.stack_pops is not None else spec.arity
        if len(st.stack) < pops:
            return False
        offsets = spec.stack_input_offsets if spec.stack_input_offsets is not None else list(range(spec.arity))
        in_bvs = [st.stack[-(off + 1)] for off in offsets]
        for _ in range(pops):
            st.stack.pop()

        self._counter += 1
        out_bvs = [
            z3.BitVec(f"{pfx}_ispec_{spec.summary_id}_{self._counter}_r{i}", 256)
            for i in range(spec.ret_words_count)
        ]
        for idx, cond in enumerate(spec.relation_bv(in_bvs, out_bvs)):
            st.guards.append(
                GuardTag(
                    tag_id=f"{pfx}_ispec_{spec.summary_id}_{self._counter}_c{idx}",
                    contract=contract_name,
                    selector=selector,
                    pc=cur_pc,
                    kind="spec_summary",
                    branch_taken=True,
                    expr=cond,
                    source_loc=f"InternalSpecSummary({spec.name})",
                    revert_hint="",
                )
            )
        # Push outputs in reverse order so out_bvs[0] sits on top of stack
        for w in reversed(out_bvs):
            st.stack.append(w)
        st.pc = spec.return_pc
        return True
