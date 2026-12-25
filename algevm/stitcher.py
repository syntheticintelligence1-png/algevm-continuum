"""Multi-Contract Symbolic Call-Graph Stitcher, Proxy Resolver, Tx Sequence Composer,
and Automatic Bytecode-Level Caller-Privilege Classifier."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import z3

from algevm.sym_evm import (
    BV0,
    BV1,
    BV256,
    ETH_BAL_WORLD_KEY,
    K64,
    KeccakTracker,
    STORAGE_SORT,
    SymbolicEVM,
    TSTORAGE_WORLD_KEY_BASE,
    _contains_heavy_nl,
    _resolve_storage_loaded_addr,
    as_int,
    bv,
    fold_concrete_keccak,
    is_tstorage_world_key,
    simp_bv,
    tstorage_world_key,
)

# V12 Safety Policy: Dynamic economic/reserve/oracle selectors must NEVER be frozen into
# `staticcall_cache` during multi-tx symbolic composition (prevents blinding Z3 to flash-loan
# reserve/price/share-price/utilization changes!).
DYNAMIC_STATE_SELECTORS: set[str] = {
    "0902f1ac",  # getReserves()
    "18160ddd",  # totalSupply()
    "01e1d114",  # totalAssets()
    "3850c7bd",  # slot0()
    "50d25bcd",  # latestAnswer()
    "feaf968c",  # latestRoundData()
    "a035b1fe",  # price()
    "70a08231",  # balanceOf(address)
    "ce96cb77",  # maxWithdraw(address)
    "07a2d13a",  # convertToAssets(uint256)
    "c6e6f592",  # convertToShares(uint256)
    "5f515226",  # checkBalance(address)
    "94db0595",  # feesAccrued()
    "af38d757",  # claimable()
    "5c975abb",  # paused()
    "bb7b8b80",  # get_virtual_price()
}
from algevm.kv_store import (
    KVDataStoreVirtualizer,
    RoleGuardVirtualizer,
    SymbolicOracleVirtualizer,
    is_kv_world_key,
)
from algevm.types import (
    ContractArtifact,
    ExtCallRecord,
    FunctionSummary,
    GuardTag,
    MASK160,
    PathSummary,
)


@dataclass
class StitchedStep:
    """One symbolic transaction step inside a multi-contract composed trace."""

    step_index: int
    contract: str
    address: int
    selector: str
    signature: str
    caller: z3.BitVecRef
    args: list[z3.BitVecRef]
    timestamp: z3.BitVecRef
    blocknum: z3.BitVecRef
    guards: list[GuardTag]
    path_cond: z3.BoolRef
    return_words: list[z3.BitVecRef]
    div_ops: list[dict[str, Any]]
    ext_calls: list[ExtCallRecord]
    storage_before: dict[int, z3.ArrayRef]
    storage_after: dict[int, z3.ArrayRef]
    keccak_axioms: list[z3.BoolRef]
    calldata_words: list[z3.BitVecRef] = field(default_factory=list)
    dynamic_array_elems: dict[int, list[z3.BitVecRef]] = field(default_factory=dict)
    callvalue: z3.BitVecRef = field(default_factory=lambda: BV0)
    kv_reads: list[dict[str, Any]] = field(default_factory=list)
    kv_writes: list[dict[str, Any]] = field(default_factory=list)
    required_roles: list[dict[str, Any]] = field(default_factory=list)
    read_slots: list[z3.BitVecRef] = field(default_factory=list)


@dataclass
class StitchedTrace:
    """Composed multi-tx symbolic execution across a multi-contract world."""

    steps: list[StitchedStep]
    initial_storage: dict[int, z3.ArrayRef]
    final_storage: dict[int, z3.ArrayRef]
    all_guards: list[GuardTag]
    keccak_axioms: list[z3.BoolRef]
    full_cond: z3.BoolRef

    def storage_at(self, addr: int, slot: int | z3.BitVecRef, *, initial: bool = False) -> z3.BitVecRef:
        arr = self.initial_storage[addr & MASK160] if initial else self.final_storage[addr & MASK160]
        sl = bv(slot) if isinstance(slot, int) else fold_concrete_keccak(slot)
        return z3.Select(arr, sl)


@dataclass
class SeamReport:
    """Bytecode-exact cross-contract coupling & permissionless-seam discovery report."""

    contracts: list[str]
    functions: dict[str, FunctionSummary]           # "Contract.sig" -> summary
    caller_classes: dict[str, str]                  # "Contract.sig" -> PERMISSIONLESS_EOA | OWNER_SCOPED_EOA | PRIVILEGED_ADMIN
    coupling_edges: list[dict[str, Any]]            # write->read & external-call edges
    permissionless_seams: list[dict[str, Any]]      # ranked high-dimensional non-monotone seams


class MultiContractStitcher:
    """Composes SymbolicEVM bytecode summaries across 2-6 interacting contracts & multi-tx traces."""

    def __init__(
        self,
        contracts: dict[int, ContractArtifact],
        *,
        proxies: dict[int, int] | None = None,
        initial_concrete_storage: dict[int, dict[int, int]] | None = None,
        default_zero_concrete: bool = True,
        sym_kwargs: dict[str, Any] | None = None,
        staticcall_cache: dict[tuple[int, str], bytes] | None = None,
        concrete_evm: Any = None,
        token_ledger: Any = None,
        spec_registry: Any = None,
        dynamic_targets: dict[tuple[int, int], int] | None = None,
        kv_store: KVDataStoreVirtualizer | None = None,
        role_guard: RoleGuardVirtualizer | None = None,
        oracle_virt: SymbolicOracleVirtualizer | None = None,
        auto_virtualize_kv: bool = True,
        auto_virtualize_roles: bool = True,
        auto_virtualize_oracles: bool = True,
    ) -> None:
        self.contracts: dict[int, ContractArtifact] = {a & MASK160: art for a, art in contracts.items()}
        for a, art in self.contracts.items():
            art.address = a
        self.by_name: dict[str, int] = {art.name: a for a, art in self.contracts.items()}
        self.proxies: dict[int, int] = {p & MASK160: i & MASK160 for p, i in (proxies or {}).items()}
        self.initial_concrete_storage: dict[int, dict[int, int]] = {
            a & MASK160: dict(s) for a, s in (initial_concrete_storage or {}).items()
        }
        self.default_zero_concrete = default_zero_concrete
        self.sym_kwargs = dict(sym_kwargs or {})
        self.concrete_evm = concrete_evm
        self.token_ledger = token_ledger
        self.spec_registry = spec_registry
        self.dynamic_targets: dict[tuple[int, int], int] = dict(dynamic_targets or {})
        if kv_store is not None:
            self.kv_store: KVDataStoreVirtualizer | None = kv_store
        elif auto_virtualize_kv:
            detected_kv = KVDataStoreVirtualizer.auto_detect(self.contracts)
            self.kv_store = detected_kv if detected_kv.stores else None
        else:
            self.kv_store = None
        if role_guard is not None:
            self.role_guard: RoleGuardVirtualizer | None = role_guard
        elif auto_virtualize_roles:
            detected_rg = RoleGuardVirtualizer.auto_detect(self.contracts, relax_for_lifting=True)
            self.role_guard = detected_rg if detected_rg.role_stores else None
        else:
            self.role_guard = None
        if oracle_virt is not None:
            self.oracle_virt: SymbolicOracleVirtualizer | None = oracle_virt
        elif auto_virtualize_oracles:
            detected_ov = SymbolicOracleVirtualizer.auto_detect(self.contracts)
            self.oracle_virt = detected_ov if detected_ov.oracles else None
        else:
            self.oracle_virt = None
        self.staticcall_cache: dict[tuple[int, str], bytes] = (
            {(a & MASK160 if a else 0, sel.lower().removeprefix("0x")): data for (a, sel), data in staticcall_cache.items()}
            if staticcall_cache
            else {}
        )
        self._summary_cache: dict[tuple[int, str], FunctionSummary] = {}

    def auto_hydrate_staticcalls(
        self,
        evm: Any = None,
        *,
        extra_selectors: list[str] | None = None,
        max_per_contract: int = 32,
        include_dynamic: bool = False,
    ) -> int:
        """Pre-populate `self.staticcall_cache` with IMMUTABLE config/metadata 0-arg getters locally on
        `ConcreteEVM` (`static=True`, strictly local Wall-2, <50ms total).

        V12 Fix: By default (`include_dynamic=False`), NEVER freezes dynamic economic views
        (`getReserves`, `totalSupply`, `totalAssets`, `slot0`, `latestRoundData`, `maxWithdraw`,
        `get_virtual_price`, `paused`) into `staticcall_cache` so Z3 is NEVER blinded to
        flash-loan reserve, price, or utilization changes across multi-tx compositions!"""
        target_evm = evm if evm is not None else self.concrete_evm
        if target_evm is None:
            return 0
        # Immutable / structural 0-arg config getters (safe to cache as constants)
        common_0arg = [
            "313ce567",  # decimals()
            "8da5cb5b",  # owner()
            "017e7e58",  # feeTo()
            "0dfe1681",  # token0()
            "d21220a7",  # token1()
            "c45a0155",  # factory()
            "38d52e0f",  # asset()
            "ddca3f43",  # fee()
        ]
        if include_dynamic:
            common_0arg.extend(["0902f1ac", "18160ddd", "5c975abb", "01e1d114", "a035b1fe", "50d25bcd", "feaf968c"])
        if extra_selectors:
            for s in extra_selectors:
                common_0arg.append(s.lower().removeprefix("0x"))

        hydrated = 0
        sel_hits: dict[str, list[bytes]] = {}
        skip_addrs: set[int] = set()
        if self.token_ledger is not None:
            skip_addrs.update(self.token_ledger.tokens.keys())
        if self.spec_registry is not None:
            skip_addrs.update(self.spec_registry.registered_addresses())
        for addr, art in self.contracts.items():
            if addr in skip_addrs or addr not in getattr(target_evm, "code", {}):
                continue
            sels: list[str] = []
            seen: set[str] = set()
            # 1. All 0-arg view/pure functions from ABI / method_identifiers (excluding dynamic economic views!)
            if art.abi:
                for item in art.abi:
                    if not isinstance(item, dict) or item.get("type") != "function":
                        continue
                    if item.get("stateMutability") not in ("view", "pure"):
                        continue
                    if item.get("inputs"):
                        continue
                    sig = f"{item.get('name', '')}()"
                    sh = art.method_identifiers.get(sig)
                    if sh and sh not in seen and (include_dynamic or sh not in DYNAMIC_STATE_SELECTORS):
                        seen.add(sh)
                        sels.append(sh)
            for sig, sh in art.method_identifiers.items():
                if sig.endswith("()") and not sig.startswith("fn_0x") and sh not in seen and (include_dynamic or sh not in DYNAMIC_STATE_SELECTORS):
                    seen.add(sh)
                    sels.append(sh)
            for sh in common_0arg:
                if sh not in seen and (include_dynamic or sh not in DYNAMIC_STATE_SELECTORS):
                    seen.add(sh)
                    sels.append(sh)

            ran = 0
            for sh in sels:
                if ran >= max_per_contract:
                    break
                if (addr, sh) in self.staticcall_cache:
                    sel_hits.setdefault(sh, []).append(self.staticcall_cache[(addr, sh)])
                    continue
                ran += 1
                try:
                    res = target_evm.tx(0xA11CE, addr, bytes.fromhex(sh), static=True)
                    if res.ok and len(res.return_data) > 0:
                        self.staticcall_cache[(addr, sh)] = res.return_data
                        sel_hits.setdefault(sh, []).append(res.return_data)
                        hydrated += 1
                except Exception:
                    continue
        # Register unambiguous wildcard `(0, sel)` for selectors that exist on a single contract
        for sh, rets in sel_hits.items():
            if len(rets) == 1 and (0, sh) not in self.staticcall_cache:
                self.staticcall_cache[(0, sh)] = rets[0]
        return hydrated

    def resolve_code_artifact(self, target_addr: int) -> ContractArtifact | None:
        a = target_addr & MASK160
        if a in self.proxies and self.proxies[a] in self.contracts:
            return self.contracts[self.proxies[a]]
        return self.contracts.get(a)

    def _lift_cached(self, code_art: ContractArtifact, sel_hex: str, *, prefix: str) -> FunctionSummary:
        # Lift standalone summary with symbolic storage/args/caller so it can be cleanly z3.substitute()'d!
        key = (code_art.address, sel_hex)
        if key not in self._summary_cache:
            sym = SymbolicEVM(**self.sym_kwargs)
            self._summary_cache[key] = sym.lift_function(
                code_art,
                sel_hex,
                fixed_address=code_art.address,
                staticcall_cache=self.staticcall_cache,
                sym_prefix=f"lib_{code_art.name}_{sel_hex}",
                concrete_evm=self.concrete_evm,
            )
        return self._summary_cache[key]

    def _substitute_path(
        self,
        ps: PathSummary,
        *,
        storage_arr: z3.ArrayRef,
        caller: z3.BitVecRef,
        address: z3.BitVecRef,
        callvalue: z3.BitVecRef,
        timestamp: z3.BitVecRef,
        blocknum: z3.BitVecRef,
        args: list[z3.BitVecRef],
        keccak_sink: KeccakTracker | None = None,
    ) -> tuple[z3.BoolRef, z3.ArrayRef, list[z3.BitVecRef], list[GuardTag], list[z3.BoolRef]]:
        """Instantiate a cached PathSummary with concrete/symbolic caller, args, storage, and env."""
        subs: list[tuple[Any, Any]] = [
            (ps.storage_in, storage_arr),
            (ps.caller_sym, caller),
            (ps.address_sym, address),
            (ps.callvalue_sym, callvalue),
            (ps.timestamp_sym, timestamp),
            (ps.blocknum_sym, blocknum),
        ]
        for a_sym, a_val in zip(ps.arg_syms, args):
            subs.append((a_sym, a_val))

        # Apply substitution cleanly across path_cond, storage_out, return_words, guards, and keccak_axioms
        new_storage = z3.substitute(ps.storage_out, *subs)
        new_rets = [z3.substitute(w, *subs) for w in ps.return_words]
        new_guards: list[GuardTag] = []
        for g in ps.guards:
            new_guards.append(
                GuardTag(
                    tag_id=g.tag_id,
                    contract=g.contract,
                    selector=g.selector,
                    pc=g.pc,
                    kind=g.kind,
                    branch_taken=g.branch_taken,
                    expr=z3.substitute(g.expr, *subs),
                    source_loc=g.source_loc,
                    revert_hint=g.revert_hint,
                )
            )
        new_axioms = [z3.substitute(ax, *subs) for ax in ps.keccak_axioms]
        if keccak_sink is not None:
            for ax in new_axioms:
                _register_k64_from_expr(ax, keccak_sink)
            _register_k64_from_expr(new_storage, keccak_sink)
        new_pcond = z3.And(*([g.expr for g in new_guards] + new_axioms)) if (new_guards or new_axioms) else z3.BoolVal(True)
        return new_pcond, new_storage, new_rets, new_guards, new_axioms

    def lift_stitched_call(
        self,
        target_addr: int,
        sig_or_selector: str,
        *,
        code_addr: int | None = None,
        world_storage: dict[int, z3.ArrayRef],
        caller: z3.BitVecRef,
        args: list[z3.BitVecRef] | None = None,
        callvalue: z3.BitVecRef = BV0,
        timestamp: z3.BitVecRef | None = None,
        blocknum: z3.BitVecRef | None = None,
        step_prefix: str = "tx0",
        max_inline_depth: int = 3,
        extra_constraints: list[z3.BoolRef] | None = None,
        path_index: int | None = None,
        callback_hooks: dict[int, dict[str, Any]] | None = None,
        concolic_branch_trace: list[dict[str, Any]] | None = None,
        concolic_flip_indices: set[int] | None = None,
        concolic_flip_pcs: set[int] | None = None,
        mutated_addrs: set[int] | None = None,
        raw_calldata_words: list[z3.BitVecRef] | None = None,
        raw_calldata_size: int | None = None,
    ) -> list[StitchedStep]:
        """Lift one root call with recursive cross-contract CALL/STATICCALL/DELEGATECALL inlining,
        strict per-branch world-storage isolation, and optional symbolic reentrancy/callback hooks."""
        target_addr &= MASK160
        eff_code_addr = (code_addr & MASK160) if code_addr is not None else target_addr
        art = self.resolve_code_artifact(eff_code_addr)
        if art is None:
            raise KeyError(f"No contract registered at 0x{eff_code_addr:x}")
        sel_bytes = art.selector_bytes(sig_or_selector)
        sel_hex = sel_bytes.hex()
        sig = art.selectors_to_sig.get(sel_hex, sig_or_selector)
        arg_types = art.arg_types(sig_or_selector)

        ts_sym = timestamp if timestamp is not None else z3.BitVec(f"{step_prefix}_ts", 256)
        bn_sym = blocknum if blocknum is not None else z3.BitVec(f"{step_prefix}_bn", 256)

        storage_before_all = dict(world_storage)
        inlined_axioms_by_call: dict[int, list[z3.BoolRef]] = {}
        norm_hooks: dict[int, dict[str, Any]] = {k & MASK160: v for k, v in (callback_hooks or {}).items()}

        def inline_handler(st: Any, rec: ExtCallRecord, _coo: Any, _cos: Any) -> tuple[z3.BitVecRef, list[z3.BitVecRef], z3.BitVecRef] | None:
            if max_inline_depth <= 0:
                return None

            # Note: SymbolicEVM already synced `st.world_storage[target_addr] = st.storage` before invoking us!
            # Resolve target address (supports concrete addresses, storage-loaded DELEGATECALL/CALL/STATICCALL
            # targets via `_resolve_storage_loaded_addr`, concolic dynamic_targets, AND symbolic callback hooks!)
            t_int = as_int(rec.target)
            if t_int is None and self.dynamic_targets:
                dt_hit = self.dynamic_targets.get((art.address & MASK160, rec.pc))
                if dt_hit is None:
                    dt_hit = self.dynamic_targets.get((target_addr & MASK160, rec.pc))
                if dt_hit is not None:
                    t_int = dt_hit & MASK160
            if t_int is None and self.concrete_evm is not None:
                # V10: Resolve storage-loaded targets for DELEGATECALL, CALL, AND STATICCALL!
                t_int = _resolve_storage_loaded_addr(rec.target, target_addr, self.concrete_evm)
            if t_int is None and norm_hooks:
                # If target is symbolic (e.g. `msg.sender.call{value: ...}("")`), check if caller matches a registered callback hook!
                caller_c = as_int(caller)
                if caller_c is not None and (caller_c & MASK160) in norm_hooks:
                    if rec.target.decl().name().endswith("_caller"):
                        t_int = caller_c & MASK160

            # --- V13.2 Symbolic-Target Virtualizers (MUST run even when `t_int is None`, e.g. Solidity
            # external libraries receiving `DataStore dataStore` or `IOracle oracle` as symbolic arg0!) ---
            if self.kv_store is not None:
                kv_res = self.kv_store.handle_external_call(
                    st, rec, step_prefix=step_prefix, resolved_target=t_int
                )
                if kv_res is not None:
                    return kv_res
            if self.role_guard is not None:
                rg_res = self.role_guard.handle_external_call(
                    st, rec, resolved_target=t_int
                )
                if rg_res is not None:
                    return rg_res
            if self.oracle_virt is not None:
                ov_res = self.oracle_virt.handle_external_call(
                    st, rec, step_prefix=step_prefix, resolved_target=t_int
                )
                if ov_res is not None:
                    return ov_res

            if t_int is None:
                return None
            t_int &= MASK160

            # --- V10 Priority 1: General EVM World-Physics SymbolicTokenLedger (O(1) ERC-20 conservation!) ---
            if self.token_ledger is not None:
                tok_res = self.token_ledger.handle_external_call(
                    st, rec, caller_addr=target_addr, step_prefix=step_prefix, resolved_target=t_int
                )
                if tok_res is not None:
                    return tok_res

            # --- V10 Priority 2: Certified Cyborg Modular Math Summaries (0 loop iterations!) ---
            if self.spec_registry is not None:
                spec_res = self.spec_registry.apply_external_call(
                    st, rec, step_prefix=step_prefix, resolved_target=t_int
                )
                if spec_res is not None:
                    return spec_res

            # --- UPGRADE A: Symbolic Reentrancy / Callback Hook ---
            # When an external CALL hits a registered attacker/ERC-777/ETH-receive hook address,
            # execute the configured reentrant call(s) against the LIVE mid-tx `st.world_storage`!
            if t_int in norm_hooks and rec.opcode == "CALL":
                hook = norm_hooks[t_int]
                # Pop hook for recursive depth so reentrancy depth stays bounded cleanly!
                rem_hooks = dict(norm_hooks)
                if hook.get("max_reentries", 1) <= 1:
                    rem_hooks.pop(t_int, None)
                else:
                    rem_hooks[t_int] = {**hook, "max_reentries": hook["max_reentries"] - 1}
                re_tgt = hook["target"]
                re_addr = self.by_name[re_tgt] if isinstance(re_tgt, str) else (re_tgt & MASK160)
                re_caller_raw = hook.get("caller", t_int)
                re_caller = bv(re_caller_raw & MASK160) if isinstance(re_caller_raw, int) else re_caller_raw
                re_args_raw = hook.get("args")
                re_args = [bv(a) if isinstance(a, int) else a for a in re_args_raw] if re_args_raw is not None else None
                re_steps = self.lift_stitched_call(
                    re_addr,
                    hook["sig"],
                    world_storage=dict(st.world_storage),
                    caller=re_caller,
                    args=re_args,
                    callvalue=bv(hook.get("value", 0)),
                    timestamp=ts_sym,
                    blocknum=bn_sym,
                    step_prefix=f"{step_prefix}_reent{rec.ordinal}",
                    max_inline_depth=max_inline_depth - 1,
                    callback_hooks=rem_hooks,
                )
                if not re_steps:
                    return (BV0, [], BV0)
                if len(re_steps) == 1:
                    cs = re_steps[0]
                    st.guards.extend(cs.guards)
                    inlined_axioms_by_call[rec.ordinal] = list(cs.keccak_axioms)
                    for a_k, s_arr in cs.storage_after.items():
                        st.world_storage[a_k] = s_arr
                    if target_addr in st.world_storage:
                        st.storage = st.world_storage[target_addr]
                    st.div_ops.extend(cs.div_ops)
                    rwords = hook.get("return_words") or [BV1]
                    return (BV1, rwords, bv(32 * len(rwords)))
                else:
                    # V12 Fix: Merge ALL feasible reentrant paths via z3.Or / z3.If (never silently drop re_steps[1:]!)
                    disj_re = z3.Or(*[cs.path_cond for cs in re_steps])
                    st.guards.append(
                        GuardTag(
                            tag_id=f"{step_prefix}_reent{rec.ordinal}_disj",
                            contract=str(re_tgt),
                            selector=hook["sig"],
                            pc=rec.pc,
                            kind="reent_disj",
                            branch_taken=True,
                            expr=disj_re,
                            source_loc=f"reenter({re_tgt}.{hook['sig']})",
                        )
                    )
                    all_re_ax: list[z3.BoolRef] = []
                    for cs in re_steps:
                        all_re_ax.extend(cs.keccak_axioms)
                        st.div_ops.extend(cs.div_ops)
                    inlined_axioms_by_call[rec.ordinal] = all_re_ax
                    touched_re = set().union(*(cs.storage_after.keys() for cs in re_steps))
                    for a_k in touched_re:
                        acc_s = re_steps[-1].storage_after.get(a_k, st.world_storage.get(a_k))
                        for cs in reversed(re_steps[:-1]):
                            s_i = cs.storage_after.get(a_k, st.world_storage.get(a_k))
                            acc_s = z3.If(cs.path_cond, s_i, acc_s)
                        st.world_storage[a_k] = acc_s
                    if target_addr in st.world_storage:
                        st.storage = st.world_storage[target_addr]
                    rwords = hook.get("return_words") or [BV1]
                    return (BV1, rwords, bv(32 * len(rwords)))

            callee_art = self.resolve_code_artifact(t_int)
            if callee_art is None or not isinstance(rec.selector, str):
                return None

            # If this 0-arg STATICCALL is hydrated in `staticcall_cache` and the callee contract has NOT
            # been mutated in any prior tx or in-flight, defer to `sym_evm`'s O(1) concrete constant fast-path!
            sel_clean = rec.selector.lower().removeprefix("0x")
            if (
                rec.opcode == "STATICCALL"
                and len(rec.args) == 0
                and (t_int, sel_clean) in self.staticcall_cache
                and (mutated_addrs is None or t_int not in mutated_addrs)
                and st.world_storage.get(t_int) is storage_before_all.get(t_int)
            ):
                return None

            is_delegate = rec.opcode == "DELEGATECALL"
            is_static = rec.opcode == "STATICCALL"
            storage_owner = target_addr if is_delegate else t_int
            callee_caller = caller if is_delegate else bv(target_addr)
            callee_S = st.storage if is_delegate else st.world_storage.get(storage_owner, z3.Array(f"S_0x{storage_owner:x}", BV256, BV256))

            # Build per-state child world containing parent's LIVE pre-call writes!
            child_world = dict(st.world_storage)
            child_world[storage_owner] = callee_S

            try:
                raw_cd_sz = rec.calldata_len if isinstance(rec.calldata_len, int) else None
                callee_steps = self.lift_stitched_call(
                    storage_owner,
                    rec.selector,
                    code_addr=t_int if is_delegate else None,
                    world_storage=child_world,
                    caller=callee_caller,
                    args=rec.args,
                    callvalue=callvalue if is_delegate else rec.value,
                    timestamp=ts_sym,
                    blocknum=bn_sym,
                    step_prefix=f"{step_prefix}_c{rec.ordinal}_{callee_art.name}",
                    max_inline_depth=max_inline_depth - 1,
                    callback_hooks=norm_hooks,
                    raw_calldata_words=rec.raw_calldata_words if rec.raw_calldata_words else None,
                    raw_calldata_size=raw_cd_sz,
                )
            except KeyError:
                return None
            if not callee_steps:
                return (BV0, [], BV0)

            for cs in callee_steps:
                for ax in cs.keccak_axioms:
                    _register_k64_from_expr(ax, st.keccak)
                for arr in cs.storage_after.values():
                    _register_k64_from_expr(arr, st.keccak)
                st.kv_reads.extend(cs.kv_reads)
                st.kv_writes.extend(cs.kv_writes)
                st.required_roles.extend(cs.required_roles)
                if storage_owner == target_addr:
                    st.read_slots.extend(cs.read_slots)

            if len(callee_steps) == 1:
                cs = callee_steps[0]
                st.guards.extend(cs.guards)
                inlined_axioms_by_call[rec.ordinal] = list(cs.keccak_axioms)
                if not is_static:
                    for a_k, s_arr in cs.storage_after.items():
                        st.world_storage[a_k] = s_arr
                    if is_delegate and storage_owner in cs.storage_after:
                        st.storage = cs.storage_after[storage_owner]
                        st.world_storage[target_addr] = st.storage
                    elif target_addr in st.world_storage:
                        st.storage = st.world_storage[target_addr]
                st.div_ops.extend(cs.div_ops)
                rwords = cs.return_words or [BV1]
                return (BV1, rwords, bv(32 * len(rwords)))
            else:
                disj_cond = z3.Or(*[cs.path_cond for cs in callee_steps])
                st.guards.append(
                    GuardTag(
                        tag_id=f"{step_prefix}_c{rec.ordinal}_disj",
                        contract=callee_art.name,
                        selector=rec.selector,
                        pc=rec.pc,
                        kind="callee_disj",
                        branch_taken=True,
                        expr=disj_cond,
                        source_loc=f"inline({callee_art.name}.{rec.selector})",
                    )
                )
                all_ax: list[z3.BoolRef] = []
                for cs in callee_steps:
                    all_ax.extend(cs.keccak_axioms)
                    st.div_ops.extend(cs.div_ops)
                inlined_axioms_by_call[rec.ordinal] = all_ax

                max_r = max((len(cs.return_words) for cs in callee_steps), default=1)
                merged_ret: list[z3.BitVecRef] = []
                for wi in range(max_r):
                    acc = callee_steps[-1].return_words[wi] if wi < len(callee_steps[-1].return_words) else BV0
                    for cs in reversed(callee_steps[:-1]):
                        w_i = cs.return_words[wi] if wi < len(cs.return_words) else BV0
                        acc = z3.If(cs.path_cond, w_i, acc)
                    merged_ret.append(acc)

                if not is_static:
                    touched_addrs = set().union(*(cs.storage_after.keys() for cs in callee_steps))
                    for a_k in touched_addrs:
                        acc_s = callee_steps[-1].storage_after.get(a_k, st.world_storage.get(a_k))
                        for cs in reversed(callee_steps[:-1]):
                            s_i = cs.storage_after.get(a_k, st.world_storage.get(a_k))
                            acc_s = z3.If(cs.path_cond, s_i, acc_s)
                        if is_delegate and a_k == storage_owner:
                            st.storage = acc_s
                            st.world_storage[target_addr] = acc_s
                        else:
                            st.world_storage[a_k] = acc_s
                            if a_k == target_addr:
                                st.storage = acc_s
                return (BV1, merged_ret, bv(32 * len(merged_ret)))

        # Lift parent contract with isolated per-state world_storage and concrete caller when known
        sym = SymbolicEVM(**self.sym_kwargs)
        parent_extra = list(extra_constraints or [])
        caller_c = as_int(caller)
        fs = sym.lift_function(
            art,
            sel_hex,
            arg_types=arg_types,
            fixed_caller=caller_c,
            fixed_address=target_addr,
            fixed_callvalue=as_int(callvalue),
            fixed_timestamp=as_int(ts_sym),
            fixed_blocknum=as_int(bn_sym),
            ext_call_handler=inline_handler,
            staticcall_cache=self.staticcall_cache,
            initial_world_storage=storage_before_all,
            sym_prefix=f"{step_prefix}_{art.name}_{sel_hex}",
            concrete_evm=self.concrete_evm,
            spec_registry=self.spec_registry,
            concolic_branch_trace=concolic_branch_trace,
            concolic_flip_indices=concolic_flip_indices,
            concolic_flip_pcs=concolic_flip_pcs,
            raw_calldata_words=raw_calldata_words,
            raw_calldata_size=raw_calldata_size,
            allow_library_delegate_context=(code_addr is None),
        )

        # Build StitchedStep per feasible parent path, substituting world_storage[target_addr] & caller & args
        steps_out: list[StitchedStep] = []
        paths = [fs.success_paths[path_index]] if (path_index is not None and path_index < len(fs.success_paths)) else fs.success_paths
        for ps in paths:
            call_args = args if args is not None else ps.arg_syms
            subs: list[tuple[Any, Any]] = [
                (ps.storage_in, world_storage[target_addr]),
            ]
            if not ps.caller_sym.eq(caller):
                subs.append((ps.caller_sym, caller))
            if not ps.timestamp_sym.eq(ts_sym):
                subs.append((ps.timestamp_sym, ts_sym))
            if not ps.blocknum_sym.eq(bn_sym):
                subs.append((ps.blocknum_sym, bn_sym))
            if as_int(callvalue) is None and not ps.callvalue_sym.eq(callvalue):
                subs.append((ps.callvalue_sym, callvalue))
            for a_s, a_v in zip(ps.arg_syms, call_args):
                if not a_s.eq(a_v):
                    subs.append((a_s, a_v))

            def sub(e: Any) -> Any:
                r = z3.substitute(e, *subs) if subs else e
                return fold_concrete_keccak(r)

            new_guards = [
                GuardTag(
                    tag_id=g.tag_id,
                    contract=g.contract,
                    selector=g.selector,
                    pc=g.pc,
                    kind=g.kind,
                    branch_taken=g.branch_taken,
                    expr=sub(g.expr),
                    source_loc=g.source_loc,
                    revert_hint=g.revert_hint,
                )
                for g in ps.guards
            ]
            for idx, ec in enumerate(parent_extra):
                new_guards.append(GuardTag(f"{step_prefix}_p{ps.path_id}_ec{idx}", art.name, sel_hex, 0, "premise", True, ec))

            all_ax = [sub(ax) for ax in ps.keccak_axioms]
            for rec in ps.ext_calls:
                for ax in inlined_axioms_by_call.get(rec.ordinal, []):
                    all_ax.append(sub(ax))

            # Assemble post-world storage directly from THIS path's isolated `ps.world_storage_out`!
            after_world = dict(storage_before_all)
            for a_k, s_arr in ps.world_storage_out.items():
                after_world[a_k] = sub(s_arr)
            after_world[target_addr] = sub(ps.storage_out)

            # Substitute div_ops too so reducers see exact composed expressions!
            sub_divs = [
                {**d, "num": sub(d["num"]), "den": sub(d["den"]), "res": sub(d["res"])}
                for d in ps.div_ops
            ]
            cond_terms = [g.expr for g in new_guards] + all_ax
            pcond = z3.And(*cond_terms) if cond_terms else z3.BoolVal(True)
            steps_out.append(
                StitchedStep(
                    step_index=0,
                    contract=art.name,
                    address=target_addr,
                    selector=sel_hex,
                    signature=sig,
                    caller=caller,
                    args=list(call_args),
                    timestamp=ts_sym,
                    blocknum=bn_sym,
                    guards=new_guards,
                    path_cond=pcond,
                    return_words=[sub(w) for w in ps.return_words],
                    div_ops=sub_divs,
                    ext_calls=list(ps.ext_calls),
                    storage_before=dict(storage_before_all),
                    storage_after=after_world,
                    keccak_axioms=all_ax,
                    calldata_words=[sub(w) for w in ps.calldata_words],
                    dynamic_array_elems={k: [sub(e) for e in v] for k, v in ps.dynamic_array_elems.items()},
                    callvalue=callvalue,
                    kv_reads=[{**kr, "key_expr": sub(kr["key_expr"])} for kr in ps.kv_reads],
                    kv_writes=[
                        {**kw, "key_expr": sub(kw["key_expr"]), "old_val": sub(kw["old_val"]), "new_val": sub(kw["new_val"])}
                        for kw in ps.kv_writes
                    ],
                    required_roles=list(ps.required_roles),
                    read_slots=[sub(sl) for sl in ps.read_slots],
                )
            )
        return steps_out

    def compose_sequence(
        self,
        tx_specs: list[dict[str, Any]],
        *,
        initial_storage_overrides: dict[int, dict[int, int | z3.BitVecRef]] | None = None,
        initial_token_balances: dict[int, dict[int, int | z3.BitVecRef]] | None = None,
        initial_timestamp: int | z3.BitVecRef | None = None,
        initial_blocknum: int | z3.BitVecRef | None = None,
    ) -> list[StitchedTrace]:
        """Compose a multi-tx sequence across contracts, threading storage arrays, ERC-20 token
        conservation balances (`SymbolicTokenLedger`), and timestamps.

        Each item in `tx_specs` is either:
          1. A contract call dict:
             `{"target": addr_or_name, "sig": "deposit(uint256)", "caller": ..., "args": ..., "dt": 0, ...}`
          2. A pure world-physics ERC-20 transfer step (`kind == "token_transfer"`):
             `{"kind": "token_transfer", "token": addr_or_sym, "caller": sender, "to": recipient, "amount": amt_or_None}`
        """
        init_world: dict[int, z3.ArrayRef] = {}
        for a, art in self.contracts.items():
            if a in self.initial_concrete_storage and self.default_zero_concrete:
                arr: z3.ArrayRef = z3.K(BV256, BV0)
            else:
                arr = z3.Array(f"S0_{art.name}", BV256, BV256)
            if a in self.initial_concrete_storage:
                for sl, val in self.initial_concrete_storage[a].items():
                    arr = z3.Store(arr, bv(sl), bv(val))
            if initial_storage_overrides and a in initial_storage_overrides:
                for sl, val in initial_storage_overrides[a].items():
                    arr = z3.Store(arr, bv(sl), bv(val) if isinstance(val, int) else val)
            init_world[a] = arr

        if self.token_ledger is not None:
            tok_entries = self.token_ledger.build_initial_world_entries(overrides=initial_token_balances)
            init_world.update(tok_entries)

        ts0 = bv(initial_timestamp) if isinstance(initial_timestamp, int) else (initial_timestamp if initial_timestamp is not None else z3.BitVec("ts0", 256))
        bn0 = bv(initial_blocknum) if isinstance(initial_blocknum, int) else (initial_blocknum if initial_blocknum is not None else z3.BitVec("bn0", 256))

        # Active partial traces: (steps_so_far, cur_world, cur_ts, cur_bn, mutated_addrs)
        partials: list[tuple[list[StitchedStep], dict[int, z3.ArrayRef], z3.BitVecRef, z3.BitVecRef, set[int]]] = [([], init_world, ts0, bn0, set())]

        for idx, spec in enumerate(tx_specs):
            caller_raw = spec["caller"]
            caller_bv = bv(caller_raw & MASK160) if isinstance(caller_raw, int) else caller_raw
            dt_raw = spec.get("dt", 0)
            dt_bv = bv(dt_raw) if isinstance(dt_raw, int) else dt_raw

            # V10 First-Class World-Physics ERC-20 transfer step (zero bug-class hardcoding!)
            if spec.get("kind") == "token_transfer":
                if self.token_ledger is None:
                    raise ValueError("`kind='token_transfer'` requires a SymbolicTokenLedger on MultiContractStitcher.")
                tok_ref = spec["token"]
                t_addr = self.token_ledger.by_symbol[tok_ref] if isinstance(tok_ref, str) else (tok_ref & MASK160)
                t_spec = self.token_ledger.tokens[t_addr]
                to_raw = spec["to"]
                to_bv = bv(to_raw & MASK160) if isinstance(to_raw, int) else to_raw
                amt_raw = spec.get("amount")
                amt_bv = (
                    bv(amt_raw)
                    if isinstance(amt_raw, int)
                    else (amt_raw if amt_raw is not None else z3.BitVec(f"tx{idx}_tok_{t_spec.symbol}_amt", 256))
                )
                extra_c = list(spec.get("constraints") or [])
                next_partials = []
                for prev_steps, w_cur, ts_cur, bn_cur, mut_cur in partials:
                    ts_next = simp_bv(ts_cur + dt_bv)
                    bn_next = simp_bv(bn_cur + (BV1 if as_int(dt_bv) != 0 else BV0))
                    w_after, t_guards = self.token_ledger.apply_direct_transfer_step(
                        w_cur,
                        token=t_addr,
                        sender=caller_bv,
                        recipient=to_bv,
                        amount=amt_bv,
                        step_prefix=f"tx{idx}",
                    )
                    for eci, ec in enumerate(extra_c):
                        t_guards.append(GuardTag(f"tx{idx}_tok_ec{eci}", f"ERC20:{t_spec.symbol}", "a9059cbb", 0, "premise", True, ec))
                    sb = StitchedStep(
                        step_index=idx,
                        contract=f"ERC20:{t_spec.symbol}",
                        address=t_addr,
                        selector="a9059cbb",
                        signature="transfer(address,uint256)",
                        caller=caller_bv,
                        args=[to_bv, amt_bv],
                        timestamp=ts_next,
                        blocknum=bn_next,
                        guards=t_guards,
                        path_cond=z3.And(*[g.expr for g in t_guards]) if t_guards else z3.BoolVal(True),
                        return_words=[BV1] if t_spec.returns_bool else [],
                        div_ops=[],
                        ext_calls=[],
                        storage_before=dict(w_cur),
                        storage_after=w_after,
                        keccak_axioms=[],
                        calldata_words=[to_bv, amt_bv],
                    )
                    next_partials.append((prev_steps + [sb], w_after, ts_next, bn_next, set(mut_cur) | {t_addr}))
                partials = next_partials
                continue

            tgt = spec["target"]
            t_addr = self.by_name[tgt] if isinstance(tgt, str) else (tgt & MASK160)
            args_raw = spec.get("args")
            args_bv = [bv(a) if isinstance(a, int) else a for a in args_raw] if args_raw is not None else None
            val_raw = spec.get("value", 0)
            val_bv = bv(val_raw) if isinstance(val_raw, int) else val_raw

            next_partials: list[tuple[list[StitchedStep], dict[int, z3.ArrayRef], z3.BitVecRef, z3.BitVecRef, set[int]]] = []
            for prev_steps, w_cur, ts_cur, bn_cur, mut_cur in partials:
                ts_next = simp_bv(ts_cur + dt_bv)
                bn_next = simp_bv(bn_cur + (BV1 if as_int(dt_bv) != 0 else BV0))
                step_branches = self.lift_stitched_call(
                    t_addr,
                    spec["sig"],
                    world_storage=w_cur,
                    caller=caller_bv,
                    args=args_bv,
                    callvalue=val_bv,
                    timestamp=ts_next,
                    blocknum=bn_next,
                    step_prefix=f"tx{idx}",
                    extra_constraints=spec.get("constraints"),
                    path_index=spec.get("path_index"),
                    callback_hooks=spec.get("callback_hooks"),
                    concolic_branch_trace=spec.get("concolic_branch_trace"),
                    concolic_flip_indices=spec.get("concolic_flip_indices"),
                    concolic_flip_pcs=spec.get("concolic_flip_pcs"),
                    mutated_addrs=mut_cur,
                )
                for sb in step_branches:
                    # Fast dead-branch pruning on linear/structural guards only (never simplify heavy BV mul/div!)
                    if any((not _contains_heavy_nl(g.expr)) and z3.is_false(z3.simplify(g.expr)) for g in sb.guards):
                        continue
                    sb.step_index = idx
                    # V12 Fix: Clear ONLY EIP-1153 transient storage keys (`<= -(1<<165)`) at top-level tx boundaries!
                    clean_after = {k: v for k, v in sb.storage_after.items() if not is_tstorage_world_key(k)}
                    new_mut = set(mut_cur)
                    for ak, arr_after in clean_after.items():
                        arr_before = w_cur.get(ak)
                        if arr_before is None or not arr_after.eq(arr_before):
                            new_mut.add(ak)
                    next_partials.append((prev_steps + [sb], clean_after, ts_next, bn_next, new_mut))
            partials = next_partials

        traces: list[StitchedTrace] = []
        for steps, final_world, _, _, _ in partials:
            all_guards: list[GuardTag] = []
            all_ax: list[z3.BoolRef] = []
            # Unified cross-tx Keccak injectivity axioms across ALL steps in the trace!
            kt = KeccakTracker()
            for stp in steps:
                all_guards.extend(stp.guards)
                all_ax.extend(stp.keccak_axioms)
                for g in stp.guards:
                    _register_k64_from_expr(g.expr, kt)
                for arr in stp.storage_after.values():
                    _register_k64_from_expr(arr, kt)
            cross_ax = kt.build_axioms()
            all_ax.extend(cross_ax)
            conds = [g.expr for g in all_guards] + all_ax
            traces.append(
                StitchedTrace(
                    steps=steps,
                    initial_storage=init_world,
                    final_storage=final_world,
                    all_guards=all_guards,
                    keccak_axioms=all_ax,
                    full_cond=z3.And(*conds) if conds else z3.BoolVal(True),
                )
            )
        return traces

    def classify_caller_access(
        self,
        artifact: ContractArtifact,
        fs: FunctionSummary,
        *,
        snapshot_storage: dict[int, int] | None = None,
        known_privileged_slots: set[int] | None = None,
    ) -> str:
        """Automatically classify a bytecode-lifted function as PERMISSIONLESS_EOA,
        OWNER_SCOPED_EOA, PRIVILEGED_ADMIN, or UNSAT directly from its symbolic guards!"""
        if not fs.success_paths:
            return "UNSAT"

        # Two arbitrary fresh EOA addresses (guaranteed not in snapshot admin/ward slots)
        eoa1 = bv(0x000000000000000000000000A11CE00000000000000000000000000000000001 & MASK160)
        eoa2 = bv(0x000000000000000000000000B0B0000000000000000000000000000000000002 & MASK160)

        # Check if any success path constrains `Select(S, K64(caller, root))` or `caller == Select(S, owner_slot)`
        # under a clean zero-initialized default storage (with snapshot concrete slots overlaid).
        default_S = z3.K(BV256, BV0)
        if snapshot_storage:
            for k, v in snapshot_storage.items():
                default_S = z3.Store(default_S, bv(k), bv(v))

        # Test 1: Check V13.2 virtualized RoleStore / AccessControl requirements first
        all_roles = [r for ps in fs.success_paths for r in (getattr(ps, "required_roles", None) or [])]
        if all_roles:
            # If every path demands an admin/config/controller/governance role -> PRIVILEGED_ADMIN
            if all(any(r.get("is_admin_role") for r in (getattr(ps, "required_roles", None) or [])) for ps in fs.success_paths):
                return "PRIVILEGED_ADMIN"
            # Keeper-gated async user executors (ORDER_KEEPER, LIQUIDATION_KEEPER, ADL_KEEPER, GLV_KEEPER, DONATION_KEEPER)
            return "KEEPER_USER_EXECUTOR"

        # Test 2: Can a fresh EOA with ZERO prior balance/wards satisfy the guards against default/snapshot storage
        # (keeping non-caller scalar state symbolic so e.g. `live == 1` or `totalSupply > 0` can hold)?
        for ps in fs.success_paths:
            # Check structural signature of auth/owner guards:
            # If caller appears inside `K64(caller, 0)` (Solidity wards/auth mapping at slot 0!) or compared to a fixed owner slot
            caller_guards = [g for g in ps.guards if g.kind != "abi" and _mentions_sym(g.expr, ps.caller_sym)]
            if not caller_guards:
                return "PERMISSIONLESS_EOA"

            # Check whether caller is restricted to a ward/admin/owner slot!
            # Test A: Check explicit revert hints / source locs on caller-dependent guards
            for cg in caller_guards:
                rh = (cg.revert_hint + " " + cg.source_loc).lower()
                if any(tok in rh for tok in ("not-authorized", "not-auth", "onlyowner", "unauthorized", "wards", "admin", "gov")):
                    return "PRIVILEGED_ADMIN"

            # Only feed caller-relevant linear/structural guards into BV256 caller-access checks!
            # Passing full 256-bit AMM MUL/DIV path_conds causes 250ms Z3 bit-blast timeouts on every selector.
            caller_exprs = [g.expr for g in caller_guards if not _contains_heavy_nl(g.expr)]
            if not caller_exprs:
                return "PERMISSIONLESS_EOA"
            caller_conj = z3.And(*caller_exprs)

            # Test B: Check if two distinct fresh EOAs cannot BOTH satisfy the caller guard (single-slot `owner == caller`)
            p1 = fold_concrete_keccak(z3.substitute(caller_conj, (ps.caller_sym, eoa1)))
            p2 = fold_concrete_keccak(z3.substitute(caller_conj, (ps.caller_sym, eoa2)))
            s_owner = z3.Solver()
            s_owner.set("timeout", 120)
            s_owner.add(p1, p2)
            if s_owner.check() == z3.unsat:
                return "PRIVILEGED_ADMIN"

            # Test C: Check Maker/Sky `wards[caller] == 1` pattern (mapping at slot 0 requiring exact value 1, rejecting 0 & 2)
            s_w0 = z3.Solver()
            s_w0.set("timeout", 120)
            s_w0.add(p1, z3.Select(ps.storage_in, fold_concrete_keccak(K64(eoa1, BV0))) == BV0)
            if s_w0.check() == z3.unsat:
                s_w2 = z3.Solver()
                s_w2.set("timeout", 120)
                s_w2.add(p1, z3.Select(ps.storage_in, fold_concrete_keccak(K64(eoa1, BV0))) == bv(2))
                if s_w2.check() == z3.unsat:
                    return "PRIVILEGED_ADMIN"

            # Test D: Fresh EOA with zero balances across all observed mapping roots
            zero_eoa_conds = []
            for r in ps.keccak_table.get("mapping_roots", []):
                zero_eoa_conds.append(z3.Select(ps.storage_in, fold_concrete_keccak(K64(eoa1, bv(r)))) == BV0)
                zero_eoa_conds.append(z3.Select(ps.storage_in, fold_concrete_keccak(K64(eoa2, bv(r)))) == BV0)
            if snapshot_storage:
                for sl, val in snapshot_storage.items():
                    if sl < 64:
                        zero_eoa_conds.append(z3.Select(ps.storage_in, bv(sl)) == bv(val))

            s_fresh = z3.Solver()
            s_fresh.set("timeout", 120)
            s_fresh.add(p1, p2, *zero_eoa_conds)
            if s_fresh.check() == z3.sat:
                return "PERMISSIONLESS_EOA"

        return "OWNER_SCOPED_EOA"

    def build_coupling_report(
        self,
        *,
        selectors_by_addr: dict[int, list[str]] | None = None,
        skip_abi_views: bool = False,
        inline_calls: bool = True,
        max_inline_depth: int = 2,
        max_wall_ms_per_contract: int = 8_000,
    ) -> SeamReport:
        """Lift all specified (or discovered) selectors across contracts and emit bytecode-exact coupling graph.

        V13.2 Upgrade: When `inline_calls=True` (default), lifts functions WITH `KVDataStoreVirtualizer`,
        `RoleGuardVirtualizer`, `SymbolicTokenLedger`, `SpecSummaryRegistry`, AND recursive `PUSH20`
        external Solidity `library` `DELEGATECALL`/`CALL` inlining active — so stateless handlers and
        external `DataStore` protocols expose their complete math, rounding sites, and KV-store
        read/write dependencies automatically during Stage-0!"""
        functions: dict[str, FunctionSummary] = {}
        caller_classes: dict[str, str] = {}
        writer_map: dict[tuple[int, str, Any], list[str]] = {}  # (addr, 'base'|'map'|'kv', slot_or_key) -> [fn_keys]
        reader_map: dict[tuple[int, str, Any], list[str]] = {}
        edges: list[dict[str, Any]] = []

        sym = SymbolicEVM(**self.sym_kwargs)
        base_world: dict[int, z3.ArrayRef] = {}
        for a, art_w in self.contracts.items():
            base_world[a] = z3.Array(f"S0_{art_w.name}", BV256, BV256)

        import time as _time
        for addr, art in self.contracts.items():
            t_art0 = _time.perf_counter()
            view_sigs: set[str] = set()
            if skip_abi_views and art.abi:
                for item in art.abi:
                    if item.get("type") == "function" and item.get("stateMutability") in ("view", "pure"):
                        from algevm.types import canonical_abi_type_str
                        itype = ",".join(canonical_abi_type_str(inp) for inp in (item.get("inputs") or []))
                        view_sigs.add(f"{item['name']}({itype})")
            sels = selectors_by_addr.get(addr, []) if selectors_by_addr is not None else list(art.method_identifiers.keys())
            for s in sels:
                if max_wall_ms_per_contract > 0 and (_time.perf_counter() - t_art0) * 1000.0 > max_wall_ms_per_contract:
                    break
                if skip_abi_views and s in view_sigs:
                    continue
                try:
                    sel_hex = art.selector_bytes(s).hex()
                except KeyError:
                    continue
                sig_resolved = art.selectors_to_sig.get(sel_hex, s)
                if inline_calls and (
                    self.kv_store is not None
                    or self.role_guard is not None
                    or self.oracle_virt is not None
                    or self.token_ledger is not None
                    or self.spec_registry is not None
                    or len(self.contracts) > 1
                ):
                    w_init = dict(base_world)
                    # V13.2 `onlySelf` try/catch inner executor support (`_executeOrder`, `_executeGlvDeposit`, etc.):
                    # When a contract exposes an internal `_execute*` entrypoint guarded by `msg.sender == address(this)`,
                    # lift it with `caller = bv(addr)` so its full post-try-catch accounting math lifts cleanly!
                    fn_base = sig_resolved.split("(")[0]
                    init_caller = bv(addr) if fn_base.startswith("_execute") else z3.BitVec(f"{art.name}_{sel_hex}_caller", 256)
                    inlined_steps = self.lift_stitched_call(
                        addr,
                        sel_hex,
                        world_storage=w_init,
                        caller=init_caller,
                        step_prefix=f"sr_{art.name}_{sel_hex}",
                        max_inline_depth=max_inline_depth,
                    )
                    # Convert StitchedSteps into a rich FunctionSummary carrying inlined KV/library semantics!
                    p_list: list[PathSummary] = []
                    read_base: set[int] = set()
                    write_base: set[int] = set()
                    read_maps: set[int] = set()
                    write_maps: set[int] = set()
                    for pi, stp in enumerate(inlined_steps):
                        # Extract local slot footprints from storage_after[addr]
                        from algevm.sym_evm import _collect_slot_roots, infer_packed_bitfields
                        loc_written: list[z3.BitVecRef] = []
                        arr_walk = stp.storage_after.get(addr)
                        while z3.is_app(arr_walk) and arr_walk.decl().kind() == z3.Z3_OP_STORE:
                            loc_written.append(arr_walk.arg(1))
                            _collect_slot_roots(arr_walk.arg(1), write_base, write_maps)
                            arr_walk = arr_walk.arg(0)
                        for sl in stp.read_slots:
                            _collect_slot_roots(sl, read_base, read_maps)
                        ps = PathSummary(
                            path_id=pi,
                            contract=art.name,
                            selector=sel_hex,
                            signature=sig_resolved,
                            succeeded=True,
                            pc_end=0,
                            guards=list(stp.guards),
                            path_cond=stp.path_cond,
                            storage_in=stp.storage_before[addr],
                            storage_out=stp.storage_after[addr],
                            tstorage_out=z3.K(BV256, BV0),
                            written_slots=loc_written,
                            read_slots=list(stp.read_slots),
                            return_words=list(stp.return_words),
                            return_size=32 * len(stp.return_words),
                            revert_reason="",
                            ext_calls=list(stp.ext_calls),
                            div_ops=list(stp.div_ops),
                            arg_syms=list(stp.args),
                            caller_sym=stp.caller,
                            address_sym=bv(addr),
                            callvalue_sym=stp.callvalue,
                            timestamp_sym=stp.timestamp,
                            blocknum_sym=stp.blocknum,
                            keccak_axioms=list(stp.keccak_axioms),
                            keccak_table={"k64_count": 0, "mapping_roots": sorted(write_maps | read_maps)},
                            world_storage_out=dict(stp.storage_after),
                            calldata_words=list(stp.calldata_words),
                            dynamic_array_elems=dict(stp.dynamic_array_elems),
                            kv_reads=list(stp.kv_reads),
                            kv_writes=list(stp.kv_writes),
                            required_roles=list(stp.required_roles),
                        )
                        p_list.append(ps)
                    from algevm.sym_evm import infer_packed_bitfields
                    fs = FunctionSummary(
                        contract=art.name,
                        selector=sel_hex,
                        signature=sig_resolved,
                        success_paths=p_list,
                        revert_paths=[],
                        read_base_slots=read_base,
                        write_base_slots=write_base,
                        read_mapping_roots=read_maps,
                        write_mapping_roots=write_maps,
                        packed_bitfields=infer_packed_bitfields(p_list),
                    )
                else:
                    fs = sym.lift_function(
                        art,
                        sel_hex,
                        fixed_address=addr,
                        staticcall_cache=self.staticcall_cache,
                        concrete_evm=self.concrete_evm,
                    )
                fkey = f"{art.name}.{fs.signature}"
                cc = self.classify_caller_access(art, fs, snapshot_storage=self.initial_concrete_storage.get(addr))
                fs.caller_class = cc
                functions[fkey] = fs
                caller_classes[fkey] = cc
                for sl in fs.write_base_slots:
                    writer_map.setdefault((addr, "base", sl), []).append(fkey)
                for sl in fs.write_mapping_roots:
                    writer_map.setdefault((addr, "map", sl), []).append(fkey)
                for sl in fs.read_base_slots:
                    reader_map.setdefault((addr, "base", sl), []).append(fkey)
                for sl in fs.read_mapping_roots:
                    reader_map.setdefault((addr, "map", sl), []).append(fkey)
                # External call edges + V13.2 KV-store read/write coupling edges!
                for ps in fs.success_paths:
                    for kw in (getattr(ps, "kv_writes", None) or []):
                        writer_map.setdefault((kw["store_addr"], "kv", (kw["namespace"], kw["key_label"])), []).append(fkey)
                    for kr in (getattr(ps, "kv_reads", None) or []):
                        reader_map.setdefault((kr["store_addr"], "kv", (kr["namespace"], kr["key_label"])), []).append(fkey)
                    for ec in ps.ext_calls:
                        t_int = as_int(ec.target)
                        t_name = self.contracts[t_int & MASK160].name if (t_int is not None and (t_int & MASK160) in self.contracts) else str(ec.target)
                        edges.append({"kind": "ext_call", "from": fkey, "to": f"{t_name}.0x{ec.selector}", "opcode": ec.opcode, "pc": hex(ec.pc)})

        # State-slot & KV-key write -> read edges
        for slot_key, writers in writer_map.items():
            readers = reader_map.get(slot_key, [])
            edge_kind = "kv_wr" if slot_key[1] == "kv" else "state_wr"
            for w in set(writers):
                for r in set(readers):
                    if w != r:
                        edges.append({"kind": edge_kind, "from": w, "to": r, "slot": slot_key})

        # Rank permissionless & keeper-executed seams by coupling density + div/mod rounding sites + KV writes
        seams: list[dict[str, Any]] = []
        for fkey, fs in functions.items():
            if caller_classes[fkey] == "PRIVILEGED_ADMIN":
                continue
            n_divs = sum(len(p.div_ops) for p in fs.success_paths)
            n_ext = sum(len(p.ext_calls) for p in fs.success_paths)
            n_kv = sum(len(getattr(p, "kv_writes", None) or []) for p in fs.success_paths)
            degree = sum(1 for e in edges if e["from"] == fkey or e["to"] == fkey)
            score = 3 * n_divs + 4 * n_ext + 4 * n_kv + degree + 2 * len(fs.write_base_slots | fs.write_mapping_roots)
            seams.append({
                "function": fkey,
                "caller_class": caller_classes[fkey],
                "score": score,
                "div_ops": n_divs,
                "ext_calls": n_ext,
                "kv_writes": n_kv,
                "coupling_degree": degree,
            })
        seams.sort(key=lambda x: x["score"], reverse=True)
        return SeamReport(
            contracts=[a.name for a in self.contracts.values()],
            functions=functions,
            caller_classes=caller_classes,
            coupling_edges=edges,
            permissionless_seams=seams,
        )


def _mentions_sym(expr: Any, sym: z3.BitVecRef, seen: set[int] | None = None) -> bool:
    if seen is None:
        seen = set()
    eid = expr.get_id()
    if eid in seen:
        return False
    seen.add(eid)
    if expr.eq(sym):
        return True
    if not z3.is_app(expr):
        return False
    for i in range(expr.num_args()):
        if _mentions_sym(expr.arg(i), sym, seen):
            return True
    return False


def _register_k64_from_expr(expr: Any, tracker: KeccakTracker, seen: set[int] | None = None) -> None:
    if seen is None:
        seen = set()
    eid = expr.get_id()
    if eid in seen:
        return
    seen.add(eid)
    if not z3.is_app(expr):
        return
    name = expr.decl().name()
    if name == "K64" and expr.num_args() == 2:
        tracker.hash64(expr.arg(0), expr.arg(1))
    elif name == "K32" and expr.num_args() == 1:
        tracker.hash32(expr.arg(0))
    for i in range(expr.num_args()):
        _register_k64_from_expr(expr.arg(i), tracker, seen)
