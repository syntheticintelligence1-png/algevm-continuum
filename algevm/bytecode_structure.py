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
from typing import Any, Dict, List, Optional, Tuple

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

def _instr_index(code: bytes) -> Tuple[List["Instr"], Dict[int, int]]:
    """Disassemble once and return (instrs, pc -> index)."""
    ins = disassemble(code)
    return ins, {ins[i].pc: i for i in range(len(ins))}


def gas_shape_at_call(
    code: bytes,
    call_pc: int,
    *,
    back_window: int = 16,
    selector_hex: Optional[str] = None,
) -> Tuple[bool, bool]:
    """Classify the gas shape of ONE external call site from runtime bytecode.

    Returns `(forwards_all_gas, has_gasleft_floor)`:
      - `forwards_all_gas`: a bare `GAS` opcode supplies the CALL's gas argument, i.e. the
        sub-frame receives 63/64 of the remaining gas and the caller keeps 1/64. This is the
        EIP-150 shape; the symbolic lifter cannot see it because it models GAS as a constant.
      - `has_gasleft_floor`: a `GAS` result is consumed by a comparison (LT/GT/SLT/SGT) that
        feeds a JUMPI before the call, i.e. a `require(gasleft() >= X)` style floor.
    """
    ins, idx = _instr_index(code)
    i = idx.get(call_pc)
    if i is None:
        return (False, False)

    def _gas_is_compared(j: int, stop_idx: int) -> bool:
        for k in range(j + 1, min(stop_idx + 1, j + 9)):
            o = ins[k].op
            if o in (_LT, _GT, _SLT, _SGT):
                # A compared GAS is only a floor if a JUMPI acts on the comparison.
                for m in range(k, min(len(ins), k + 14)):
                    if ins[m].op == _JUMPI:
                        return True
                return False
            if o in _CALL_OPS:
                return False
        return False

    # `forwards`: a bare GAS feeding the CALL's gas argument, read from the call site itself.
    forwards = False
    for j in range(max(0, i - back_window), i):
        if ins[j].op == _GAS and not _gas_is_compared(j, i):
            forwards = True

    # `floor`: a gasleft() lower-bound ANYWHERE earlier in this selector's own region. The
    # require() usually sits at the top of the function, far above the call site, so a short
    # backward window would miss it; a whole-bytecode scan would steal another function's guard.
    floor = False
    scan_idxs = range(max(0, i - back_window), i)
    if selector_hex:
        d = _dispatch_target(ins, selector_hex)
        if d is not None:
            region_pcs = {r.pc for r in _region(ins, _function_body_entry(ins, d))}
            scan_idxs = [j for j in range(0, i) if ins[j].pc in region_pcs]
    for j in scan_idxs:
        if ins[j].op == _GAS and _gas_is_compared(j, i):
            floor = True
            break
    return (forwards, floor)


def _ast_contains(expr, needles: List[Any]) -> bool:
    """True if any z3 AST in `needles` occurs inside `expr`."""
    if expr is None or not needles:
        return False
    import z3
    want = set()
    for n in needles:
        try:
            want.add(z3.simplify(n).get_id() if False else n.get_id())
        except Exception:
            continue
    if not want:
        return False
    seen: set = set()
    stack = [expr]
    while stack:
        e = stack.pop()
        try:
            eid = e.get_id()
        except Exception:
            continue
        if eid in seen:
            continue
        seen.add(eid)
        if eid in want:
            return True
        try:
            stack.extend(e.children())
        except Exception:
            pass
    return False


def caught_call_feeds_state(path_summary, ext_call) -> bool:
    """True when a written storage value on this path depends on the sub-call's success or
    return data, i.e. swallowing the failure actually changes settled accounting state.

    A swallowed call whose result feeds NOTHING written is a notification/hook, not a fee or
    settlement step, so the MDL tag deriver must not label it `fee_skip`.
    """
    import z3
    needles: List[Any] = []
    ok = getattr(ext_call, "ok_sym", None)
    if ok is not None:
        needles.append(ok)
    for rw in (getattr(ext_call, "ret_words", None) or []):
        needles.append(rw)
    if not needles:
        return False
    sout = getattr(path_summary, "storage_out", None)
    if sout is None:
        return False
    for key in (getattr(path_summary, "written_slots", None) or []):
        try:
            val = z3.simplify(z3.Select(sout, key))
        except Exception:
            continue
        if _ast_contains(val, needles):
            return True
    return False


def derive_structural_evidence_from_summary(
    fn_summary,
    *,
    caller_class: str = "",
    solver_timeout_ms: int = 2000,
    code: Optional[bytes] = None,
    callee_mutates_state=None,
    sender_gated_slots: Optional[set] = None,
):
    """Derive StructuralEvidence from a lifted FunctionSummary (compiler-agnostic).

    `code` is the deployed runtime bytecode of the same contract. When supplied, the gas
    shape of each swallowed call site is read off the opcodes (`gas_shape_at_call`), which
    is the only place the EIP-150 63/64 pattern is visible: the lifter models GAS as a
    constant, so no gas fact can come out of the symbolic path alone.

    `callee_mutates_state(target_int, selector_hex) -> bool | None` resolves whether the
    swallowed callee actually settles state. Without it a swallowed call is only known to
    be swallowed, not to be a fee/settlement skip, so `fee_or_settlement_rolled_back`
    stays False and the tag deriver emits the generic `swallowed_external_call`.
    """
    from algevm.sym_evm import as_int as _as_int
    import z3
    from algevm.mdl_novelty import StructuralEvidence

    caught = False
    swallows_empty = False
    has_ext = False
    has_writes = False
    rounding = False
    loops = False
    settles = False
    feeds_state = False
    gas_forwarded = False
    gas_floor = False

    written_slot_ints: set = set()
    for ps in getattr(fn_summary, "success_paths", []) or []:
        if ps.ext_calls:
            has_ext = True
        if ps.written_slots:
            has_writes = True
        for w in (ps.written_slots or []):
            wi = _as_int(w)
            if wi is not None:
                written_slot_ints.add(int(wi))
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
                # Does swallowing it actually change settled state? Either the caller's own
                # write depends on the call result, or the callee itself mutates state (so
                # its effects roll back), or the call carries value.
                is_static = str(getattr(ec, "opcode", "")).upper() == "STATICCALL"
                if is_static:
                    pass  # a read-only call settles nothing; it cannot be a fee/hook skip
                elif caught_call_feeds_state(ps, ec):
                    settles = feeds_state = True
                else:
                    val = _as_int(getattr(ec, "value", None))
                    if val:
                        settles = True
                    elif callee_mutates_state is not None:
                        tgt = _as_int(getattr(ec, "target", None))
                        sel = getattr(ec, "selector", None)
                        sel_hex = sel if isinstance(sel, str) else None
                        if sel_hex is None:
                            sv = _as_int(sel)
                            sel_hex = f"{sv:08x}" if sv is not None else None
                        if sel_hex:
                            try:
                                if callee_mutates_state(tgt if tgt is None else int(tgt), sel_hex) is True:
                                    settles = True
                            except Exception:
                                pass
                if code:
                    fwd, floor = gas_shape_at_call(
                        code, int(getattr(ec, "pc", -1)),
                        selector_hex=str(getattr(fn_summary, "selector", "") or "") or None,
                    )
                    gas_forwarded = gas_forwarded or fwd
                    gas_floor = gas_floor or floor

    return StructuralEvidence(
        has_caught_call=caught,
        swallows_empty_revert=swallows_empty,
        # EIP-150 shape: the sub-call gets all remaining gas and its failure is swallowed,
        # so the caller cannot tell OOG from a real revert. Refinable by a concrete trace.
        oog_in_subcall=bool(caught and gas_forwarded),
        checks_gasleft_guard=gas_floor,
        fee_or_settlement_rolled_back=bool(caught and settles),
        caught_call_result_feeds_state=feeds_state,
        external_call_before_state_write=bool(has_ext and has_writes),
        # An open entrypoint is only an access GAP when it writes a slot that some OTHER
        # function in the same protocol does gate on msg.sender. Without that asymmetry,
        # "permissionless and writes state" describes every deposit() ever written.
        missing_sender_guard=bool(
            caller_class == "PERMISSIONLESS_EOA"
            and sender_gated_slots
            and (written_slot_ints & set(sender_gated_slots))
        ),
        rounding_divmul_on_path=rounding,
        unbounded_loop_on_path=loops,
    )


_OWNER_WORDS = ("owner", "_owner")
_GOV_WORDS = ("governance", "governor", "timelock", "dao")
_MANAGER_WORDS = ("manager", "admin", "operator", "keeper", "guardian", "controller", "vaultproxy")
_COUNTERPARTY_WORDS = ("borrower", "lender", "counterparty", "beneficiary", "recipient", "maker", "taker", "payer", "payee")


def _caller_compared_slots(path_summary) -> Tuple[List[int], bool]:
    """Return (concrete storage slots `msg.sender` is required to EQUAL, saw_equality_gate).

    Only a positive equality (`caller == <storage word>`) is an access gate. A balance or
    allowance lookup keyed by the sender (`bal[msg.sender] >= x`) mentions the caller but
    gates nothing, and a negated equality (`caller != owner`) is the opposite of a gate, so
    both must leave an entrypoint classified as open.
    """
    import z3

    caller = getattr(path_summary, "caller_sym", None)
    if caller is None:
        return ([], False)

    slots: List[int] = []
    saw = False

    def _has_select(node) -> bool:
        stack = [node]
        seen: set = set()
        while stack:
            n = stack.pop()
            try:
                nid = n.get_id()
            except Exception:
                continue
            if nid in seen:
                continue
            seen.add(nid)
            try:
                if z3.is_select(n):
                    return True
                stack.extend(n.children())
            except Exception:
                continue
        return False

    def _slot_indices(node) -> List[int]:
        out: List[int] = []
        stack = [node]
        seen: set = set()
        while stack:
            n = stack.pop()
            try:
                nid = n.get_id()
            except Exception:
                continue
            if nid in seen:
                continue
            seen.add(nid)
            try:
                if z3.is_select(n):
                    idx = z3.simplify(n.arg(1))
                    if z3.is_bv_value(idx):
                        out.append(int(idx.as_long()))
                stack.extend(n.children())
            except Exception:
                continue
        return out

    def _walk(node, positive: bool) -> None:
        nonlocal saw
        try:
            if z3.is_not(node):
                _walk(node.arg(0), not positive)
                return
            if z3.is_eq(node):
                a, b = node.arg(0), node.arg(1)
                # solc compiles `!c` as ISZERO, which the lifter emits as `If(c, 1, 0) == 0`.
                # Descend through it with flipped polarity so a `require(sender != owner)`
                # is NOT read as an owner gate.
                for x, y in ((a, b), (b, a)):
                    if z3.is_bv_value(y) and z3.is_app(x) and x.decl().name() == "if" and x.num_args() == 3:
                        t, f = z3.simplify(x.arg(1)), z3.simplify(x.arg(2))
                        if z3.is_bv_value(t) and z3.is_bv_value(f) and t.as_long() == 1 and f.as_long() == 0:
                            _walk(x.arg(0), positive if y.as_long() == 1 else not positive)
                            return
            if z3.is_eq(node) and positive:
                a, b = node.arg(0), node.arg(1)
                other = None
                if _ast_contains(a, [caller]) and not _ast_contains(b, [caller]):
                    other = b
                elif _ast_contains(b, [caller]) and not _ast_contains(a, [caller]):
                    other = a
                if other is not None:
                    found = _slot_indices(other)
                    # Comparing the sender against a CONSTANT (the `== 0` of a solc
                    # ISZERO/ISZERO pair, or the zero-address check) gates nothing; only a
                    # comparison against a storage word is an access gate.
                    if found or _has_select(other):
                        saw = True
                        slots.extend(found)
                # keep descending: solc wraps the real `caller == owner` test inside
                # `If(If(.., 1, 0) == 0, 1, 0) == 0`, so the gate is BELOW this node.
            for ch in node.children():
                _walk(ch, positive)
        except Exception:
            return

    for g in (getattr(path_summary, "guards", None) or []):
        e = getattr(g, "expr", None)
        if e is None:
            continue
        if not _ast_contains(e, [caller]):
            continue
        _walk(e, True)

    return (sorted(set(slots)), saw)


def derive_guard_evidence_from_summary(
    fn_summary,
    *,
    artifact=None,
    caller_class: str = "",
    autonomous_drift: bool = False,
):
    """Derive Wall-3 GuardEvidence from the lifted paths plus the declared storage layout.

    The role is read off WHICH storage word `msg.sender` is compared against: the layout
    label of that slot separates owner from manager/governance from a per-position
    counterparty (ARB-01's `require(msg.sender == borrower)`), which the coarse
    caller-class mapping cannot do. Falls back to the caller class when no comparison
    resolves to a declared slot.
    """
    from algevm.wall3_oracle import GuardEvidence

    base = derive_guard_evidence_from_caller_class(
        getattr(fn_summary, "signature", ""),
        caller_class,
        contract=getattr(fn_summary, "contract", "") or "",
        autonomous_drift=autonomous_drift,
    )

    label_by_slot: Dict[int, str] = {}
    mapping_slots: set = set()
    for sf in (getattr(artifact, "storage_fields", None) or []):
        label_by_slot.setdefault(int(sf.slot), str(sf.label))
        if str(getattr(sf, "encoding", "")) == "mapping":
            mapping_slots.add(int(sf.slot))

    owner = gov = mgr = role_mod = counterparty = False
    any_eoa = base.any_eoa_callable
    saw_any_compare = False
    resolved = False

    for ps in (getattr(fn_summary, "success_paths", []) or []):
        slots, saw = _caller_compared_slots(ps)
        saw_any_compare = saw_any_compare or saw
        for sl in slots:
            lbl = label_by_slot.get(sl, "").lower()
            if not lbl:
                if sl in mapping_slots:
                    role_mod = True
                continue
            resolved = True
            if any(w in lbl for w in _COUNTERPARTY_WORDS):
                counterparty = True
            elif any(w in lbl for w in _OWNER_WORDS):
                owner = True
            elif any(w in lbl for w in _GOV_WORDS):
                gov = True
            elif any(w in lbl for w in _MANAGER_WORDS):
                mgr = True
            elif sl in mapping_slots:
                role_mod = True
        # A per-position counterparty lives in a mapping keyed by the position id, so the
        # compared word is a keccak slot with no concrete index. Resolve it through the
        # path's mapping roots: a sender compared against a counterparty-labelled mapping
        # is a counterparty gate, NOT an open entrypoint (this is the ARB-01 mislabel).
        if saw and not (owner or gov or mgr or counterparty or role_mod):
            for sl in slots:
                if sl in mapping_slots:
                    counterparty = True
            roots = (getattr(ps, "keccak_table", None) or {}).get("mapping_roots", []) or []
            for root in roots:
                try:
                    rslot = int(root)
                except Exception:
                    continue
                if rslot not in mapping_slots:
                    continue
                lbl = label_by_slot.get(rslot, "").lower()
                if any(w in lbl for w in _COUNTERPARTY_WORDS):
                    counterparty = True
                elif any(w in lbl for w in _OWNER_WORDS):
                    owner = True
                elif any(w in lbl for w in _MANAGER_WORDS):
                    role_mod = True

    if saw_any_compare:
        any_eoa = False
    if not resolved:
        # No slot resolved to a layout label: keep the coarse caller-class verdict so a
        # gated function is never downgraded to open.
        owner = owner or base.has_sender_eq_owner_require
        gov = gov or base.has_sender_eq_governance_require
        mgr = mgr or base.has_sender_eq_manager_require
        role_mod = role_mod or base.has_role_modifier
        counterparty = counterparty or base.has_sender_eq_counterparty_require

    return GuardEvidence(
        function_sig=base.function_sig,
        contract=base.contract,
        has_sender_eq_owner_require=owner,
        has_sender_eq_manager_require=mgr,
        has_sender_eq_governance_require=gov,
        has_role_modifier=role_mod,
        has_sender_eq_counterparty_require=counterparty,
        only_block_timestamp_or_number_drift=base.only_block_timestamp_or_number_drift and not saw_any_compare,
        any_eoa_callable=any_eoa,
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

