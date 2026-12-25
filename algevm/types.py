"""Core data structures for algevm: artifacts, symbolic summaries, reducers, and gates."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


MASK256 = (1 << 256) - 1
SIGN256 = 1 << 255
MASK160 = (1 << 160) - 1
WAD = 10**18
RAY = 10**27
RAD = 10**45

# Shared exact bijection registry mapping concrete 256-bit keccak256(w0 || w1) slots -> (w0, w1).
# Populated automatically by ConcreteEVM, compiler.mapping_slot, and SymbolicEVM so Z3's
# uninterpreted K64 / IK64 NEVER hallucinates preimage collisions with real storage slots!
CONCRETE_K64_PREIMAGES: dict[int, tuple[int, int]] = {}


def register_concrete_k64(w0: int, w1: int, digest_int: int) -> None:
    CONCRETE_K64_PREIMAGES[digest_int & MASK256] = (w0 & MASK256, w1 & MASK256)


@dataclass(frozen=True)
class StorageField:
    """One Solidity storage layout slot/packed-field descriptor."""

    label: str
    slot: int
    offset: int          # byte offset within 32-byte word (0..31)
    byte_size: int       # width in bytes (1..32)
    type_label: str
    encoding: str        # inplace | mapping | dynamic_array | bytes
    key_type: str = ""
    value_type: str = ""

    @property
    def bit_offset(self) -> int:
        return self.offset * 8

    @property
    def bit_width(self) -> int:
        return self.byte_size * 8


def split_abi_types(inner: str) -> list[str]:
    """Parenthesis-aware top-level comma splitter for Solidity ABI parameter strings.

    Handles arbitrarily nested tuples/structs such as
    `(address,(uint256,uint256)[],bytes32[]),uint256` without shattering tuple boundaries!"""
    s = inner.strip()
    if not s:
        return []
    out: list[str] = []
    depth = 0
    start = 0
    for idx, ch in enumerate(s):
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        elif ch == "," and depth == 0:
            part = s[start:idx].strip()
            if part:
                out.append(part)
            start = idx + 1
    tail = s[start:].strip()
    if tail:
        out.append(tail)
    return out


def canonical_abi_type_str(inp: dict[str, Any]) -> str:
    """Convert one Solidity ABI input dict into its canonical selector type string."""
    t = str(inp.get("type", "")).strip()
    if t.startswith("tuple"):
        comps = ",".join(canonical_abi_type_str(c) for c in (inp.get("components") or []))
        return f"({comps}){t[5:]}"
    if t.startswith("contract ") or t.startswith("interface ") or t.startswith("library "):
        return "address"
    return t


def _abi_keccak4(sig: str) -> str:
    from Crypto.Hash import keccak as _keccak

    h = _keccak.new(digest_bits=256)
    h.update(sig.encode("utf-8"))
    return h.digest()[:4].hex()


@dataclass
class ContractArtifact:
    """Compiled or deployed EVM contract artifact with optional source-map & storage layout."""

    name: str
    runtime_bytecode: bytes
    creation_bytecode: bytes = b""
    address: int = 0
    abi: list[dict[str, Any]] = field(default_factory=list)
    method_identifiers: dict[str, str] = field(default_factory=dict)  # sig -> 8-hex-char selector
    selectors_to_sig: dict[str, str] = field(default_factory=dict)    # 8-hex-char -> sig
    storage_fields: list[StorageField] = field(default_factory=list)
    storage_by_name: dict[str, StorageField] = field(default_factory=dict)
    pc_to_source: dict[int, tuple[str, int, str]] = field(default_factory=dict)  # pc -> (file, line, snippet)
    source_files: dict[str, str] = field(default_factory=dict)
    bytecode_sha256: str = ""
    yul_ir: str = ""             # V11: solc --ir-optimized Yul SSA IR text
    yul_ir_ast: dict[str, Any] | None = None  # V11: structured solc irOptimizedAst JSON (zero stack juggling!)

    def selector_bytes(self, sig_or_hex: str) -> bytes:
        s = sig_or_hex.strip()
        if s.startswith("0x") and len(s) == 10:
            return bytes.fromhex(s[2:])
        if len(s) == 8 and all(c in "0123456789abcdefABCDEF" for c in s):
            return bytes.fromhex(s)
        if s in self.method_identifiers:
            return bytes.fromhex(self.method_identifiers[s])
        # Match by function name prefix if unambiguous
        matches = [sel for sig, sel in self.method_identifiers.items() if sig.split("(")[0] == s]
        if len(matches) == 1:
            return bytes.fromhex(matches[0])
        raise KeyError(f"Unknown selector or signature {sig_or_hex!r} in {self.name}; known={list(self.method_identifiers)}")

    def arg_types(self, sig_or_hex: str) -> list[str]:
        sel_hex = self.selector_bytes(sig_or_hex).hex()
        sig = self.selectors_to_sig.get(sel_hex, "")
        if not sig or "(" not in sig:
            return []
        inner = sig[sig.index("(") + 1 : sig.rindex(")")].strip()
        if not inner:
            return []
        return split_abi_types(inner)

    def enrich_from_abi(self, abi: list[dict[str, Any]], *, replace_placeholders: bool = True) -> int:
        """Synchronize `abi`, `selectors_to_sig`, AND `method_identifiers` from a Solidity ABI JSON list.

        Also supports deployed external Solidity libraries whose ABI inputs use contract/struct names
        for selector calculation (matching exact PUSH4 selectors already discovered in bytecode!)."""
        added = 0
        existing_sels = set(self.selectors_to_sig.keys())
        seen_abi_keys = {
            (it.get("type"), it.get("name"), len(it.get("inputs") or []))
            for it in self.abi
            if isinstance(it, dict)
        }
        for item in abi:
            if not isinstance(item, dict):
                continue
            akey = (item.get("type"), item.get("name"), len(item.get("inputs") or []))
            if akey not in seen_abi_keys:
                self.abi.append(item)
                seen_abi_keys.add(akey)
            if item.get("type") != "function":
                continue
            inputs = item.get("inputs") or []
            canon_sig = f"{item.get('name', '')}({','.join(canonical_abi_type_str(x) for x in inputs)})"
            sel = _abi_keccak4(canon_sig)

            # For Solidity external libraries, `internalType` may govern the deployed PUSH4 selector
            # (e.g. `DataStore` instead of `address`, `GlvDeposit.Props` instead of tuple expansion).
            if existing_sels and sel not in existing_sels:
                def _lib_tstr(inp: dict[str, Any]) -> str:
                    itp = str(inp.get("internalType") or "").strip()
                    if itp.startswith("contract "):
                        return itp[len("contract "):].strip()
                    if itp.startswith("interface "):
                        return itp[len("interface "):].strip()
                    if itp.startswith("struct "):
                        return itp[len("struct "):].strip()
                    if itp.startswith("enum "):
                        return itp[len("enum "):].strip()
                    return canonical_abi_type_str(inp)

                lib_sig = f"{item.get('name', '')}({','.join(_lib_tstr(x) for x in inputs)})"
                lib_sel = _abi_keccak4(lib_sig)
                if lib_sel in existing_sels:
                    sel = lib_sel

            old_sig = self.selectors_to_sig.get(sel)
            if old_sig and old_sig != canon_sig and replace_placeholders and old_sig.startswith("fn_0x"):
                self.method_identifiers.pop(old_sig, None)
            self.selectors_to_sig[sel] = canon_sig
            self.method_identifiers[canon_sig] = sel
            added += 1
        return added

    def slot_of(self, label: str) -> StorageField:
        if label not in self.storage_by_name:
            raise KeyError(f"Storage field {label!r} not in {self.name}; known={list(self.storage_by_name)}")
        return self.storage_by_name[label]

    def describe_pc(self, pc: int) -> str:
        if pc in self.pc_to_source:
            fname, line, snippet = self.pc_to_source[pc]
            return f"{self.name}@{fname}:{line} [pc=0x{pc:x}] `{snippet.strip()}`"
        return f"{self.name}@pc=0x{pc:x}"


@dataclass
class GuardTag:
    """Provenance tag for every symbolic branch condition collected during bytecode lifting."""

    tag_id: str
    contract: str
    selector: str
    pc: int
    kind: str            # selector | require | overflow | div_zero | auth | branch | loop_exit
    branch_taken: bool
    expr: Any            # z3.BoolRef
    source_loc: str = ""
    revert_hint: str = ""


@dataclass
class ExtCallRecord:
    """Symbolic record of an external CALL / STATICCALL / DELEGATECALL emitted during lifting."""

    ordinal: int
    pc: int
    opcode: str          # CALL | STATICCALL | DELEGATECALL | CALLCODE
    target: Any          # z3.BitVecRef (256-bit)
    value: Any           # z3.BitVecRef (256-bit)
    selector: Any        # z3.BitVecRef (32-bit) or int | None
    args: list[Any]      # list[z3.BitVecRef]
    calldata_len: Any    # z3.BitVecRef or int
    ok_sym: Any          # z3.BoolRef representing child success
    ret_words: list[Any] # symbolic 256-bit return words read by caller
    storage_before: Any  # z3.ArrayRef before call
    ret_size_sym: Any = None
    raw_calldata_words: list[Any] = field(default_factory=list)  # V13.2 exact ABI memory words for struct/tuple inlining


@dataclass
class PathSummary:
    """Exact bytecode-lifted symbolic summary for one feasible execution path of a selector."""

    path_id: int
    contract: str
    selector: str
    signature: str
    succeeded: bool
    pc_end: int
    guards: list[GuardTag]
    path_cond: Any             # z3.BoolRef (conjunction of guards)
    storage_in: Any            # z3.ArrayRef (BV256 -> BV256)
    storage_out: Any           # z3.ArrayRef (BV256 -> BV256)
    tstorage_out: Any          # z3.ArrayRef transient storage
    written_slots: list[Any]   # list[z3.BitVecRef] written keys on this path
    read_slots: list[Any]      # list[z3.BitVecRef] read keys on this path
    return_words: list[Any]    # list[z3.BitVecRef] returned 32-byte words (if succeeded)
    return_size: int
    revert_reason: str
    ext_calls: list[ExtCallRecord]
    div_ops: list[dict[str, Any]]  # extracted DIV/SDIV/MOD expressions for rounding reducers
    arg_syms: list[Any]            # symbolic calldata word inputs
    caller_sym: Any                # z3.BitVecRef(256)
    address_sym: Any               # z3.BitVecRef(256)
    callvalue_sym: Any             # z3.BitVecRef(256)
    timestamp_sym: Any             # z3.BitVecRef(256)
    blocknum_sym: Any              # z3.BitVecRef(256)
    keccak_axioms: list[Any]       # structural injectivity axioms for K64/K32 keys
    keccak_table: dict[str, Any]   # key metadata (mapping base_slot, keys)
    loop_truncated: bool = False
    world_storage_out: dict[int, Any] = field(default_factory=dict)  # per-path post-call world storage
    loop_bodies: list[dict[str, Any]] = field(default_factory=list)  # 1-iteration symbolic loop deltas
    calldata_words: list[Any] = field(default_factory=list)          # full ABI calldata words (head + dynamic tails)
    dynamic_array_elems: dict[int, list[Any]] = field(default_factory=dict)  # arg_idx -> symbolic element list
    kv_reads: list[dict[str, Any]] = field(default_factory=list)     # V13.2 external KV-store (e.g. DataStore) reads
    kv_writes: list[dict[str, Any]] = field(default_factory=list)    # V13.2 external KV-store (e.g. DataStore) writes
    required_roles: list[dict[str, Any]] = field(default_factory=list)  # V13.2 RoleStore / AccessControl guard records


@dataclass
class FunctionSummary:
    """Complete symbolic summary of a contract selector across all feasible paths."""

    contract: str
    selector: str
    signature: str
    success_paths: list[PathSummary]
    revert_paths: list[PathSummary]
    read_base_slots: set[int] = field(default_factory=set)
    write_base_slots: set[int] = field(default_factory=set)
    read_mapping_roots: set[int] = field(default_factory=set)
    write_mapping_roots: set[int] = field(default_factory=set)
    caller_class: str = "UNKNOWN"  # PERMISSIONLESS_EOA | OWNER_SCOPED_EOA | PRIVILEGED_ADMIN | UNSAT
    elapsed_ms: float = 0.0
    truncated_paths: int = 0
    packed_bitfields: list[dict[str, Any]] = field(default_factory=list)
    missing_staticcalls: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class ConcreteTx:
    """One concrete transaction to replay on ConcreteEVM."""

    caller: int
    target: int
    calldata: bytes
    value: int = 0
    timestamp: int | None = None
    block_number: int | None = None
    label: str = ""


@dataclass
class PayabilityVerdict:
    """Structured output of the 5-Gate Immunefi Payability & Bit-Exact Differential Verifier."""

    passed: bool
    classification: str  # PAYABLE_CRITICAL | PAYABLE_HIGH | KILLED_PRIVILEGED | KILLED_SELF_BURN | KILLED_DUST | KILLED_REVERT_MISMATCH | KILLED_UNREACHABLE
    gates: dict[str, bool]
    attacker_net_delta: int
    victim_net_delta: int
    gas_used_total: int
    symbolic_concrete_exact: bool
    details: dict[str, Any] = field(default_factory=dict)
    kill_reason: str = ""
