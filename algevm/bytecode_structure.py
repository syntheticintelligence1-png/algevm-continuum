"""Static EVM bytecode structural analysis.

Derives the StructuralEvidence (for the MDL tag deriver) and GuardEvidence (for the Wall-3
privilege classifier) DIRECTLY from real runtime bytecode + storage layout, instead of a
human hand-filling boolean feature flags. Everything here is a real opcode-level signal:
disassemble the deployed/compiled runtime bytecode, slice each selector's reachable code
region from the dispatcher, and read off opcode patterns (caught CALL, RETURNDATASIZE==0
branch, GAS lower-bound guard, CALLER-vs-SLOAD access guard, CALL-before-SSTORE, DIV+MUL,
backward JUMP loop).

Pure static analysis is an over/under-approximation, not a proof; these features FEED the
gates, they do not replace the solver verification the gates already run.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

# Opcode constants we key on.
_STOP = 0x00
_MUL = 0x02
_DIV = 0x04
_SDIV = 0x05
_MOD = 0x06
_LT = 0x10
_GT = 0x11
_SLT = 0x12
_SGT = 0x13
_EQ = 0x14
_ISZERO = 0x15
_CALLER = 0x33
_JUMP = 0x56
_JUMPI = 0x57
_JUMPDEST = 0x5B
_GAS = 0x5A
_SLOAD = 0x54
_SSTORE = 0x55
_RETURNDATASIZE = 0x3D
_RETURNDATACOPY = 0x3E
_REVERT = 0xFD
_CALL = 0xF1
_CALLCODE = 0xF2
_DELEGATECALL = 0xF4
_STATICCALL = 0xFA
_CALL_OPS = (_CALL, _CALLCODE, _DELEGATECALL, _STATICCALL)
_CMP_OPS = (_LT, _GT, _SLT, _SGT, _EQ)


def _is_push(op: int) -> bool:
    return op == 0x5F or 0x60 <= op <= 0x7F


@dataclass(frozen=True)
class Instr:
    pc: int
    op: int
    push: int = 0        # immediate value for PUSH1..PUSH32, else 0
    push_len: int = 0


def disassemble(code: bytes) -> List[Instr]:
    """Linear-sweep disassembly into ordered instructions (PUSH immediates decoded)."""
    out: List[Instr] = []
    i, n = 0, len(code)
    while i < n:
        op = code[i]
        if op == 0x5F:  # PUSH0 -> pushes literal 0 (slot 0 getters depend on this!)
            out.append(Instr(i, op, 0, 0))
            i += 1
        elif 0x60 <= op <= 0x7F:
            plen = op - 0x5F
            val = int.from_bytes(code[i + 1 : i + 1 + plen], "big") if i + 1 + plen <= n else 0
            out.append(Instr(i, op, val, plen))
            i += 1 + plen
        else:
            out.append(Instr(i, op))
            i += 1
    return out


def _dispatch_target(instrs: List[Instr], selector_hex: str) -> Optional[int]:
    """Find the JUMPDEST a selector dispatches to: PUSH4 <sel> ... EQ ... PUSH2 <dest> JUMPI."""
    sel = int(selector_hex, 16)
    for idx, ins in enumerate(instrs):
        if ins.op == 0x63 and ins.push == sel:  # PUSH4 selector
            # look ahead a small window for the jump destination pushed before a JUMPI
            for j in range(idx + 1, min(idx + 12, len(instrs))):
                if instrs[j].op == _JUMPI:
                    # destination is the most recent PUSH before this JUMPI
                    for k in range(j - 1, idx, -1):
                        if _is_push(instrs[k].op):
                            return instrs[k].push
                    break
    return None


_TERMINATORS = (_STOP, 0xF3, _REVERT, 0xFE, 0xFF)


def _function_body_entry(instrs: List[Instr], dispatch_pc: int) -> int:
    """Resolve the pc where a function's BODY actually starts.

    solc (non-viaIR) does not inline the body at the dispatch label. The entry block instead
    pushes the body's return label, then jumps into a shared ABI-decoder helper which returns
    to it via a dynamic jump:
        JUMPDEST PUSH <body> PUSH4 .. PUSH <inner> .. PUSH <decoder> JUMP
    So the body is the FIRST jumpdest pushed in that block. Resolving it directly keeps the
    analysed region tight; chasing the dynamic return edge instead over-approximates so badly
    that every function's region absorbs every other function's storage reads.
    solar inlines the body at the dispatch label, where this returns `dispatch_pc` unchanged.
    """
    by_pc = {ins.pc: i for i, ins in enumerate(instrs)}
    jumpdests = {ins.pc for ins in instrs if ins.op == _JUMPDEST}
    i = by_pc.get(dispatch_pc)
    if i is None:
        return dispatch_pc
    pushed: List[int] = []
    while i < len(instrs):
        ins = instrs[i]
        if _is_push(ins.op) and ins.push in jumpdests:
            pushed.append(ins.push)
        if ins.op in (_JUMP, _JUMPI):
            if ins.op == _JUMP and len(pushed) >= 2 and pushed[-1] != pushed[0]:
                return pushed[0]
            return dispatch_pc
        if ins.op in _TERMINATORS:
            return dispatch_pc
        i += 1
    return dispatch_pc
  # STOP, RETURN, REVERT, INVALID, SELFDESTRUCT


def _region(instrs: List[Instr], start_pc: int, max_instrs: int = 6000) -> List[Instr]:
    """Control-flow reachable region for a function entry.

    Walks the CFG from the entry JUMPDEST following static `PUSH <dest> JUMP/JUMPI` targets and
    fallthrough, stopping a path at a terminator. This keeps OTHER functions' bodies out of the
    region (a linear slice bleeds into neighbours and yields garbage features).

    solc compiles helper calls (ABI decoders, internal functions) as a *dynamic* jump: the
    return label is PUSHed before jumping into the helper, and the helper ends with a bare
    `JUMP` that pops it. Following only static edges therefore walks INTO the decoder and never
    returns, so the real function body is missed entirely. To model the return edge, any
    JUMPDEST address pushed along the path is treated as a possible continuation when a
    dynamic jump is reached.
    """
    by_pc = {ins.pc: i for i, ins in enumerate(instrs)}
    if start_pc not in by_pc:
        return []
    jumpdests = {ins.pc for ins in instrs if ins.op == _JUMPDEST}
    seen: set = set()
    # (pc, pushed-return-labels reachable on this path)
    stack: List[Tuple[int, frozenset]] = [(start_pc, frozenset())]
    while stack and len(seen) < max_instrs:
        pc, labels = stack.pop()
        idx = by_pc.get(pc)
        if idx is None:
            continue
        pending = set(labels)
        while idx < len(instrs) and len(seen) < max_instrs:
            ins = instrs[idx]
            if ins.pc in seen:
                break
            seen.add(ins.pc)
            if _is_push(ins.op) and ins.push in jumpdests:
                pending.add(ins.push)       # candidate return label
            if ins.op in _TERMINATORS:
                break
            if ins.op in (_JUMP, _JUMPI):
                static_tgt = None
                if idx > 0 and _is_push(instrs[idx - 1].op) and instrs[idx - 1].push in jumpdests:
                    static_tgt = instrs[idx - 1].push
                if static_tgt is not None:
                    stack.append((static_tgt, frozenset(pending - {static_tgt})))
                if ins.op == _JUMP:
                    break  # unconditional: no fallthrough
            idx += 1
    return [ins for ins in instrs if ins.pc in seen]


@dataclass(frozen=True)
class GuardEvidenceStatic:
    """Raw per-function guard signals read off the bytecode region."""
    has_caller_opcode: bool = False
    caller_compared: bool = False                 # CALLER feeds an EQ/LT/GT
    compared_slots: Tuple[int, ...] = ()          # storage slots SLOAD'd near a CALLER compare
    writes_state: bool = False
    only_time_opcodes: bool = False               # TIMESTAMP/NUMBER present, no CALLER


def analyze_function_region(code: bytes, selector_hex: str) -> Dict[str, object]:
    """Return raw opcode features for ONE selector's reachable region."""
    instrs = disassemble(code)
    dest = _dispatch_target(instrs, selector_hex)
    if dest is not None:
        dest = _function_body_entry(instrs, dest)
    region = _region(instrs, dest) if dest is not None else instrs
    ops = [ins.op for ins in region]

    def has(o: int) -> bool:
        return o in ops

    first_call = next((ins.pc for ins in region if ins.op in _CALL_OPS), None)
    first_sstore = next((ins.pc for ins in region if ins.op == _SSTORE), None)

    # gasleft lower-bound guard protecting a call: GAS opcode whose result reaches a compare
    # that occurs before the first CALL.
    gas_guard = False
    if has(_GAS) and first_call is not None:
        for ins in region:
            if ins.pc >= first_call:
                break
            if ins.op == _GAS:
                # a comparison appears between this GAS and the call
                gas_guard = any(
                    r.op in _CMP_OPS for r in region if ins.pc < r.pc < first_call
                )
                if gas_guard:
                    break

    # Caught vs bubbling external call. For a call whose failure bubbles, solc emits:
    #     CALL PUSH <ok> JUMPI | RETURNDATASIZE PUSH0 PUSH0 RETURNDATACOPY RETURNDATASIZE PUSH0 REVERT
    # i.e. the FALLTHROUGH (failure) path copies return data and reverts. A try/catch instead
    # falls through straight to a JUMPDEST and keeps executing:
    #     CALL PUSH <ok> JUMPI | JUMPDEST ...
    # So the call is "caught" iff its failure fallthrough does NOT bubble.
    caught_call = False
    swallows_empty_revert = False
    if first_call is not None:
        call_idx = next(i for i, ins in enumerate(region) if ins.pc == first_call)
        jumpi_idx = next(
            (i for i in range(call_idx, min(call_idx + 24, len(region))) if region[i].op == _JUMPI),
            None,
        )
        if jumpi_idx is not None:
            fallthrough = region[jumpi_idx + 1 : jumpi_idx + 11]
            bubbles = any(ins.op == _REVERT for ins in fallthrough)
            caught_call = not bubbles
            # Revert data discarded entirely (no RETURNDATACOPY on the failure path) means an
            # empty/unexamined revert reason is swallowed - the ENZ-SEAM1 shape.
            swallows_empty_revert = caught_call and not any(
                ins.op == _RETURNDATACOPY for ins in fallthrough
            )

    # CALLER compared against SLOAD'd slot(s). solc can place the owner SLOAD ~10 instructions
    # away from the CALLER (abi/masking code in between), so a tight window around CALLER misses
    # it; collect every statically-addressed SLOAD in the region instead and let the storage
    # layout decide which of them names a privileged role.
    caller_compared = False
    caller_idx: Optional[int] = None
    for i, ins in enumerate(region):
        if ins.op == _CALLER:
            win = region[max(0, i - 12): i + 13]
            if any(w.op in _CMP_OPS for w in win):
                caller_compared = True
                caller_idx = i
                break
    # Bind the role to the SLOAD *nearest* the CALLER comparison. The reachable region is an
    # over-approximation (modelled helper-return edges can pull in other functions' slots), so
    # taking every SLOAD would let an unrelated `owner` read outrank the `borrower` slot the
    # check actually compares against.
    compared_slots: List[int] = []
    if caller_compared and caller_idx is not None:
        best: Optional[Tuple[int, int]] = None
        for i, ins in enumerate(region):
            if ins.op != _SLOAD:
                continue
            for b in range(i - 1, max(0, i - 5), -1):
                if _is_push(region[b].op):
                    dist = abs(i - caller_idx)
                    if best is None or dist < best[0]:
                        best = (dist, region[b].push)
                    break
        if best is not None:
            compared_slots.append(best[1])

    # NOTE: loop back-edges and DIV/MUL rounding are deliberately NOT derived here. Both are
    # contaminated by solc's shared helper routines (which land in the reachable region via the
    # modelled return edges) and disagree between solc and solar on identical sources, so a
    # static verdict would be compiler-dependent. Callers with a real trace can set those fields.

    return {
        "has_call": first_call is not None,
        "caught_call": caught_call,
        "swallows_empty_revert": swallows_empty_revert,
        "gas_guard": gas_guard,
        "call_before_sstore": (
            first_call is not None and first_sstore is not None and first_call < first_sstore
        ),
        "writes_state": first_sstore is not None,
        "has_caller": has(_CALLER),
        "caller_compared": caller_compared,
        "compared_slots": tuple(compared_slots),
        "rounding_divmul": False,
        "backward_jump": False,
    }


def _slot_role(slot: int, storage_by_name: Dict[str, object]) -> Optional[str]:
    """Map a compared storage slot to an access role by the field name at that slot."""
    for name, fld in storage_by_name.items():
        if getattr(fld, "slot", None) == slot:
            low = name.lower()
            if "owner" in low or "admin" in low:
                return "OWNER"
            if "gov" in low:
                return "GOVERNANCE"
            if "manager" in low or "operator" in low or "keeper" in low:
                return "MANAGER"
            if "borrower" in low or "counterparty" in low or "lender" in low:
                return "COUNTERPARTY"
    return None


def derive_structural_evidence(artifact, selector_hex: str):
    """Build a StructuralEvidence from one selector's real bytecode region.

    Imported lazily to avoid a circular import with mdl_novelty.
    """
    from algevm.mdl_novelty import StructuralEvidence

    f = analyze_function_region(artifact.runtime_bytecode, selector_hex)
    return StructuralEvidence(
        has_caught_call=bool(f["caught_call"]),
        swallows_empty_revert=bool(f["swallows_empty_revert"]),
        oog_in_subcall=False,  # requires a concrete trace; set by derive_from_trace below
        checks_gasleft_guard=bool(f["gas_guard"]),
        fee_or_settlement_rolled_back=bool(f["caught_call"]),  # a caught call that continues rolls back its sub-effects
        external_call_before_state_write=bool(f["call_before_sstore"]),
        missing_sender_guard=bool(f["writes_state"] and not f["caller_compared"]),
        uses_spot_reserves_as_price=False,
        rounding_divmul_on_path=False,
        unbounded_loop_on_path=False,
    )


def refine_evidence_with_trace(evidence, tx_result):
    """Refine oog_in_subcall / fee_or_settlement_rolled_back from a real ConcreteEVM TxResult:
    a sub-frame that is not ok while the top frame IS ok is a swallowed sub-call failure."""
    import dataclasses

    sub_failed = any(
        (not fr.ok) and fr.depth > 0 for fr in getattr(tx_result, "frames", [])
    )
    top_ok = getattr(tx_result, "ok", False)
    oog = any(
        (not fr.ok) and fr.depth > 0 and ("gas" in (fr.revert_reason or "").lower() or fr.revert_reason == "")
        for fr in getattr(tx_result, "frames", [])
    )
    return dataclasses.replace(
        evidence,
        oog_in_subcall=bool(oog) or evidence.oog_in_subcall,
        fee_or_settlement_rolled_back=bool(top_ok and sub_failed) or evidence.fee_or_settlement_rolled_back,
    )


def derive_guard_evidence(artifact, selector_hex: str):
    """Build a GuardEvidence (Wall-3) from one setup function's real bytecode + storage layout.

    Role comes from WHICH named storage slot the CALLER is compared against, so
    require(msg.sender == borrower) is classified COUNTERPARTY, not autonomous drift.
    """
    from algevm.wall3_oracle import GuardEvidence

    f = analyze_function_region(artifact.runtime_bytecode, selector_hex)
    sig = artifact.selectors_to_sig.get(selector_hex, selector_hex)
    storage_by_name = getattr(artifact, "storage_by_name", {}) or {}
    roles = {
        _slot_role(slot, storage_by_name) for slot in f["compared_slots"]
    }
    roles.discard(None)
    ev = GuardEvidence(
        function_sig=sig,
        contract=getattr(artifact, "name", ""),
        has_sender_eq_owner_require="OWNER" in roles,
        has_sender_eq_governance_require="GOVERNANCE" in roles,
        has_sender_eq_manager_require="MANAGER" in roles,
        has_sender_eq_counterparty_require="COUNTERPARTY" in roles,
        has_role_modifier=bool(f["caller_compared"] and not roles),
        any_eoa_callable=not f["caller_compared"],
    )
    return ev


# ============================================================================
# Lifter-grounded derivation (compiler-agnostic, preferred over opcode patterns)
# ============================================================================
#
# The static scans above read raw opcode shapes, which differ between solc and solar for the
# same source (dispatcher layout, ABI-decoder helper calls, where the success branch lands).
# The symbolic lifter already normalises all of that, so these derivations work off
# PathSummary/FunctionSummary semantics instead and agree across compilers:
#
#   caught call  : a SUCCEEDED path is still satisfiable with an external call's `ok_sym` False
#                  -> that call's failure does not abort the transaction, it is swallowed.
#   CEI window   : the path has external calls and real storage writes.
#   access gap   : the seam report's caller class says the selector is permissionless.
#   rounding/loop: taken from the lifter's own `div_ops` / `loop_bodies` records.

def derive_structural_evidence_from_summary(
    fn_summary,
    *,
    caller_class: str = "",
    solver_timeout_ms: int = 2000,
):
    """Derive StructuralEvidence from a lifted FunctionSummary (compiler-agnostic)."""
    import z3
    from algevm.mdl_novelty import StructuralEvidence

    caught = False
    swallows_empty = False
    has_ext = False
    has_writes = False
    rounding = False
    loops = False

    for ps in getattr(fn_summary, "success_paths", []) or []:
        if ps.ext_calls:
            has_ext = True
        if ps.written_slots:
            has_writes = True
        if ps.div_ops:
            rounding = True
        if getattr(ps, "loop_bodies", None) or getattr(ps, "loop_truncated", False):
            loops = True
        for ec in ps.ext_calls:
            ok = getattr(ec, "ok_sym", None)
            if ok is None:
                continue
            s = z3.Solver()
            s.set("timeout", solver_timeout_ms)
            try:
                s.add(ps.path_cond, z3.Not(ok))
            except Exception:
                continue
            if s.check() == z3.sat:
                # This path completes successfully even though the sub-call failed.
                caught = True
                # No return-data words consumed from the failed call -> revert reason discarded.
                if not getattr(ec, "ret_words", None):
                    swallows_empty = True

    return StructuralEvidence(
        has_caught_call=caught,
        swallows_empty_revert=swallows_empty,
        oog_in_subcall=False,              # needs a concrete trace; see refine_evidence_with_trace
        checks_gasleft_guard=False,        # set from a trace/guard analysis when available
        fee_or_settlement_rolled_back=caught,
        external_call_before_state_write=bool(has_ext and has_writes),
        missing_sender_guard=bool(has_writes and caller_class == "PERMISSIONLESS_EOA"),
        rounding_divmul_on_path=rounding,
        unbounded_loop_on_path=loops,
    )


def derive_guard_evidence_from_caller_class(
    signature: str,
    caller_class: str,
    *,
    contract: str = "",
    autonomous_drift: bool = False,
):
    """Build Wall-3 GuardEvidence from the seam report's own caller classification.

    `caller_classes` is produced by the lifter from symbolic guards, so it does not depend on
    which compiler emitted the bytecode. PRIVILEGED_ADMIN / OWNER_SCOPED_EOA both mean the
    setup path is gated and must not count as unprivileged reachability.
    """
    from algevm.wall3_oracle import GuardEvidence

    cc = (caller_class or "").upper()
    return GuardEvidence(
        function_sig=signature,
        contract=contract,
        has_sender_eq_owner_require=(cc == "OWNER_SCOPED_EOA"),
        has_role_modifier=(cc == "PRIVILEGED_ADMIN"),
        only_block_timestamp_or_number_drift=bool(autonomous_drift and cc == "PERMISSIONLESS_EOA"),
        any_eoa_callable=(cc == "PERMISSIONLESS_EOA"),
    )

