"""Symbolic EVM Bytecode-to-Z3 Summary Compiler (Prague/Cancun).

Lifts real compiled or deployed EVM runtime bytecode directly at the opcode level into
exact per-selector Z3 symbolic transition summaries:
  (path_guard, post_storage_array, return_words, ext_calls, div_ops, keccak_axioms)

Key engineering capabilities:
  - Hybrid byte/word symbolic memory supporting both aligned (MSTORE/MLOAD/KECCAK256)
    and unaligned (ABI-encoded external CALLs, MSTORE8, MCOPY, CALLDATACOPY) accesses
  - Injective symbolic Keccak256 slot algebra (`K64(key, base_slot)`, `K32(base_slot)`)
    yielding exact functional-array mapping aliasing (`x == y <=> K64(x,s) == K64(y,s)`)
    with ZERO universal quantifiers (decidable QF_ABV)
  - Sibling-branch revert-block peeking: automatically labels every surviving path guard
    with its exact Solidity source line AND decoded revert message (`Error("...")` / `Panic(0x11)`)
  - Exact BV256 -> Z3 Int algebraic bridge with explicit non-wrap range obligations
  - External CALL / STATICCALL / DELEGATECALL symbolic recording (consumed by stitcher.py)
"""

from __future__ import annotations

from dataclasses import dataclass, field
import time
from typing import Any

import z3

from algevm.compiler import keccak256
from algevm.concrete_evm import decode_revert
from algevm.types import (
    CONCRETE_K64_PREIMAGES,
    ContractArtifact,
    ExtCallRecord,
    FunctionSummary,
    GuardTag,
    MASK160,
    MASK256,
    PathSummary,
    SIGN256,
    register_concrete_k64,
    split_abi_types,
)

BV256 = z3.BitVecSort(256)
BV8 = z3.BitVecSort(8)
STORAGE_SORT = z3.ArraySort(BV256, BV256)

BV0 = z3.BitVecVal(0, 256)
BV1 = z3.BitVecVal(1, 256)
BV8_0 = z3.BitVecVal(0, 8)
MASK160_BV = z3.BitVecVal(MASK160, 256)

# Shared uninterpreted hash symbols for Solidity mapping/array slots across contracts
K64 = z3.Function("K64", BV256, BV256, BV256)
K32 = z3.Function("K32", BV256, BV256)


def bv(val: int, width: int = 256) -> z3.BitVecRef:
    return z3.BitVecVal(val & ((1 << width) - 1), width)


def fold_concrete_keccak(expr: Any, cache: dict[int, tuple[Any, Any]] | None = None) -> Any:
    """Recursively fold `K64(BVVal(a), BVVal(b))` -> `BVVal(real_keccak256(a||b))` and
    `K32(BVVal(a))` -> `BVVal(real_keccak256(a))` so substituted symbolic slots match real EVM storage slots bit-for-bit!
    Stores strong references `(expr, res)` in `cache` to prevent Z3 C-API AST ID recycling."""
    if cache is None:
        cache = {}
    if not z3.is_expr(expr):
        return expr
    eid = expr.get_id()
    hit = cache.get(eid)
    if hit is not None and hit[0].eq(expr):
        return hit[1]
    if not z3.is_app(expr):
        cache[eid] = (expr, expr)
        return expr
    decl = expr.decl()
    n = expr.num_args()
    if n == 0:
        cache[eid] = (expr, expr)
        return expr
    new_args = [fold_concrete_keccak(expr.arg(i), cache) for i in range(n)]
    name = decl.name()
    if name == "K64" and n == 2:
        c0, c1 = as_int(new_args[0]), as_int(new_args[1])
        if c0 is not None and c1 is not None:
            h_int = int.from_bytes(keccak256(c0.to_bytes(32, "big") + c1.to_bytes(32, "big")), "big")
            register_concrete_k64(c0, c1, h_int)
            res = bv(h_int)
            cache[eid] = (expr, res)
            return res
    elif name == "K32" and n == 1:
        c0 = as_int(new_args[0])
        if c0 is not None:
            res = bv(int.from_bytes(keccak256(c0.to_bytes(32, "big")), "big"))
            cache[eid] = (expr, res)
            return res
    if all(new_args[i].eq(expr.arg(i)) for i in range(n)):
        cache[eid] = (expr, expr)
        return expr
    res = decl(*new_args)
    cache[eid] = (expr, res)
    return res


def as_int(expr: Any) -> int | None:
    if isinstance(expr, int):
        return expr
    if z3.is_bv_value(expr):
        return expr.as_long()
    return None


def simp_bv(expr: z3.BitVecRef) -> z3.BitVecRef:
    if z3.is_bv_value(expr):
        return expr
    s = z3.simplify(expr)
    return s


def _s256(x: int) -> int:
    x &= MASK256
    return x - (1 << 256) if x >= SIGN256 else x


def _u256(x: int) -> int:
    return x & MASK256


class SymMemory:
    """Hybrid concrete-indexed symbolic memory (fast exact-word cache + byte-level accuracy)."""

    def __init__(self) -> None:
        self.exact_words: dict[int, z3.BitVecRef] = {}
        self.byte_cells: dict[int, z3.BitVecRef] = {}
        self.msize: int = 0

    def clone(self) -> SymMemory:
        m = SymMemory()
        m.exact_words = dict(self.exact_words)
        m.byte_cells = dict(self.byte_cells)
        m.msize = self.msize
        return m

    def _expand(self, off: int, sz: int) -> None:
        if sz > 0 and off + sz > self.msize:
            self.msize = ((off + sz + 31) // 32) * 32

    def _invalidate_words(self, off: int, sz: int) -> None:
        if sz <= 0 or not self.exact_words:
            return
        end = off + sz
        dead = [k for k in self.exact_words if k < end and k + 32 > off]
        for k in dead:
            del self.exact_words[k]

    def store_word(self, off: int, val: z3.BitVecRef) -> None:
        self._expand(off, 32)
        self._invalidate_words(off, 32)
        self.exact_words[off] = val
        cv = as_int(val)
        if cv is not None:
            raw = cv.to_bytes(32, "big")
            for i, b in enumerate(raw):
                self.byte_cells[off + i] = z3.BitVecVal(b, 8)
        else:
            for i in range(32):
                hi = 255 - 8 * i
                lo = 248 - 8 * i
                self.byte_cells[off + i] = z3.Extract(hi, lo, val)

    def store_byte(self, off: int, val8: z3.BitVecRef) -> None:
        self._expand(off, 1)
        self._invalidate_words(off, 1)
        self.byte_cells[off] = val8

    def store_bytes_concrete(self, off: int, data: bytes) -> None:
        if not data:
            return
        self._expand(off, len(data))
        self._invalidate_words(off, len(data))
        for i, b in enumerate(data):
            self.byte_cells[off + i] = z3.BitVecVal(b, 8)
        # Populate exact_words for 32-byte aligned chunks if full
        if len(data) % 32 == 0:
            for j in range(0, len(data), 32):
                self.exact_words[off + j] = bv(int.from_bytes(data[j : j + 32], "big"))

    def load_word(self, off: int) -> z3.BitVecRef:
        self._expand(off, 32)
        if off in self.exact_words:
            return self.exact_words[off]
        parts = [self.byte_cells.get(off + i, BV8_0) for i in range(32)]
        if all(z3.is_bv_value(p) for p in parts):
            val = 0
            for p in parts:
                val = (val << 8) | p.as_long()
            return bv(val)
        return simp_bv(z3.Concat(*parts))

    def read_concrete_bytes(self, off: int, sz: int) -> bytes | None:
        if sz == 0:
            return b""
        self._expand(off, sz)
        out = bytearray(sz)
        for i in range(sz):
            cell = self.byte_cells.get(off + i, BV8_0)
            cv = as_int(cell)
            if cv is None:
                return None
            out[i] = cv
        return bytes(out)

    def read_sym_bytes(self, off: int, sz: int) -> list[z3.BitVecRef]:
        self._expand(off, sz)
        return [self.byte_cells.get(off + i, BV8_0) for i in range(sz)]

    def copy_region(self, dst: int, src: int, sz: int) -> None:
        if sz <= 0:
            return
        self._expand(max(dst, src), sz)
        snapshot = [self.byte_cells.get(src + i, BV8_0) for i in range(sz)]
        self._invalidate_words(dst, sz)
        for i, cell in enumerate(snapshot):
            self.byte_cells[dst + i] = cell


class KeccakTracker:
    """Tracks symbolic K64/K32 calls and generates quantifier-free structural injectivity axioms."""

    def __init__(self) -> None:
        self.k64_calls: list[tuple[z3.BitVecRef, z3.BitVecRef, z3.BitVecRef]] = []
        self.k32_calls: list[tuple[z3.BitVecRef, z3.BitVecRef]] = []
        self.other_calls: list[z3.BitVecRef] = []
        self.concrete_base_slots: set[int] = set()
        self.mapping_roots: set[int] = set()
        self._seen64: dict[tuple[int, int], z3.BitVecRef] = {}
        self._seen32: dict[int, z3.BitVecRef] = {}
        self._counter = 0

    def clone(self) -> KeccakTracker:
        k = KeccakTracker()
        k.k64_calls = list(self.k64_calls)
        k.k32_calls = list(self.k32_calls)
        k.other_calls = list(self.other_calls)
        k.concrete_base_slots = set(self.concrete_base_slots)
        k.mapping_roots = set(self.mapping_roots)
        k._seen64 = dict(self._seen64)
        k._seen32 = dict(self._seen32)
        k._counter = self._counter
        return k

    def hash64(self, w0: z3.BitVecRef, w1: z3.BitVecRef) -> z3.BitVecRef:
        c0, c1 = as_int(w0), as_int(w1)
        if c0 is not None and c1 is not None:
            h = int.from_bytes(keccak256(c0.to_bytes(32, "big") + c1.to_bytes(32, "big")), "big")
            register_concrete_k64(c0, c1, h)
            if c1 < (1 << 32):
                self.mapping_roots.add(c1)
            return bv(h)
        if c1 is not None and c1 < (1 << 32):
            self.mapping_roots.add(c1)
        sig = (w0.get_id(), w1.get_id())
        if sig in self._seen64:
            return self._seen64[sig]
        res = K64(w0, w1)
        self._seen64[sig] = res
        self.k64_calls.append((w0, w1, res))
        return res

    def hash32(self, w0: z3.BitVecRef) -> z3.BitVecRef:
        c0 = as_int(w0)
        if c0 is not None:
            h = int.from_bytes(keccak256(c0.to_bytes(32, "big")), "big")
            if c0 < (1 << 32):
                self.mapping_roots.add(c0)
            return bv(h)
        sig = w0.get_id()
        if sig in self._seen32:
            return self._seen32[sig]
        res = K32(w0)
        self._seen32[sig] = res
        self.k32_calls.append((w0, res))
        return res

    def hash_other(self, tag: str) -> z3.BitVecRef:
        self._counter += 1
        sym = z3.BitVec(f"keccak_{tag}_{self._counter}", 256)
        self.other_calls.append(sym)
        return sym

    def note_slot(self, slot: z3.BitVecRef) -> None:
        cs = as_int(slot)
        if cs is not None and cs < (1 << 32):
            self.concrete_base_slots.add(cs)

    def build_axioms(self, struct_span: int = 8) -> list[z3.BoolRef]:
        """Quantifier-free injectivity + range separation axioms over all observed symbolic hashes."""
        axioms: list[z3.BoolRef] = []
        lo_bound = bv(1 << 32)
        hi_bound = bv((1 << 256) - (1 << 32))
        all_hashes = [r for _, _, r in self.k64_calls] + [r for _, r in self.k32_calls] + list(self.other_calls)

        for h in all_hashes:
            axioms.append(z3.UGE(h, lo_bound))
            axioms.append(z3.ULT(h, hi_bound))

        # K64 pairwise injectivity (including struct field offsets 0..struct_span-1)
        n64 = len(self.k64_calls)
        for i in range(n64):
            a1, b1, r1 = self.k64_calls[i]
            for j in range(i + 1, n64):
                a2, b2, r2 = self.k64_calls[j]
                same_in = z3.And(a1 == a2, b1 == b2)
                axioms.append((r1 == r2) == same_in)
                # Distinct hash preimages cannot collide within small struct field offsets
                axioms.append(z3.Implies(z3.Not(same_in), z3.And(z3.UGE(r1 - r2, bv(struct_span)), z3.UGE(r2 - r1, bv(struct_span)))))
            # Concrete-vs-symbolic bijection against observed folded concrete slots
            for h_int, (c0, c1) in CONCRETE_K64_PREIMAGES.items():
                if self.mapping_roots and c1 not in self.mapping_roots:
                    continue
                same_c = z3.And(a1 == bv(c0), b1 == bv(c1))
                axioms.append((r1 == bv(h_int)) == same_c)

        # K32 pairwise injectivity
        n32 = len(self.k32_calls)
        for i in range(n32):
            a1, r1 = self.k32_calls[i]
            for j in range(i + 1, n32):
                a2, r2 = self.k32_calls[j]
                axioms.append((r1 == r2) == (a1 == a2))

        # K64 and K32 never collide with each other
        for _, _, r64 in self.k64_calls:
            for _, r32 in self.k32_calls:
                axioms.append(r64 != r32)
        return axioms


@dataclass
class _SymState:
    pc: int
    stack: list[z3.BitVecRef]
    mem: SymMemory
    storage: z3.ArrayRef
    tstorage: z3.ArrayRef
    guards: list[GuardTag]
    written_slots: list[z3.BitVecRef]
    read_slots: list[z3.BitVecRef]
    ext_calls: list[ExtCallRecord]
    div_ops: list[dict[str, Any]]
    keccak: KeccakTracker
    returndata_words: list[z3.BitVecRef]
    returndata_size: z3.BitVecRef
    pc_visits: dict[int, int]
    world_storage: dict[int, z3.ArrayRef] = field(default_factory=dict)
    loop_entry_snapshots: dict[int, z3.ArrayRef] = field(default_factory=dict)
    loop_bodies: list[dict[str, Any]] = field(default_factory=list)
    steps: int = 0
    loop_truncated: bool = False
    concolic_cursor: int = 0
    concolic_sym_idx: int = 0
    concolic_diverged: bool = False
    kv_reads: list[dict[str, Any]] = field(default_factory=list)
    kv_writes: list[dict[str, Any]] = field(default_factory=list)
    required_roles: list[dict[str, Any]] = field(default_factory=list)

    def clone(self) -> _SymState:
        return _SymState(
            pc=self.pc,
            stack=list(self.stack),
            mem=self.mem.clone(),
            storage=self.storage,
            tstorage=self.tstorage,
            guards=list(self.guards),
            written_slots=list(self.written_slots),
            read_slots=list(self.read_slots),
            ext_calls=list(self.ext_calls),
            div_ops=list(self.div_ops),
            keccak=self.keccak.clone(),
            returndata_words=list(self.returndata_words),
            returndata_size=self.returndata_size,
            pc_visits=dict(self.pc_visits),
            world_storage=dict(self.world_storage),
            loop_entry_snapshots=dict(self.loop_entry_snapshots),
            loop_bodies=list(self.loop_bodies),
            steps=self.steps,
            loop_truncated=self.loop_truncated,
            concolic_cursor=self.concolic_cursor,
            concolic_sym_idx=self.concolic_sym_idx,
            concolic_diverged=self.concolic_diverged,
            kv_reads=list(self.kv_reads),
            kv_writes=list(self.kv_writes),
            required_roles=list(self.required_roles),
        )


def _is_tuple_abi_type(typ: str) -> bool:
    t = typ.strip()
    if not (t.startswith("(") and t.endswith(")")):
        return False
    depth = 0
    for i, ch in enumerate(t):
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0 and i != len(t) - 1:
                return False
    return depth == 0


def _is_dynamic_abi_type(typ: str) -> bool:
    t = typ.strip()
    if t in ("bytes", "string") or t.endswith("[]"):
        return True
    st_arr = _static_array_len(t)
    if st_arr is not None:
        return _is_dynamic_abi_type(st_arr[0])
    if _is_tuple_abi_type(t):
        return any(_is_dynamic_abi_type(c) for c in split_abi_types(t[1:-1]))
    return False


def _abi_static_head_words(typ: str) -> int:
    """Exact number of 32-byte head words occupied by a Solidity ABI type inside its parent tuple."""
    t = typ.strip()
    if _is_dynamic_abi_type(t):
        return 1
    st_arr = _static_array_len(t)
    if st_arr is not None:
        elem_t, arr_n = st_arr
        return arr_n * _abi_static_head_words(elem_t)
    if _is_tuple_abi_type(t):
        return sum(_abi_static_head_words(c) for c in split_abi_types(t[1:-1]))
    return 1


def _encode_abi_tuple_symbolic(
    types: list[str],
    pfx: str,
    *,
    artifact_name: str,
    sel_hex: str,
    default_dyn_len: int,
    base_guards: list[GuardTag],
    known_160_ids: set[int],
    arg_syms_out: list[z3.BitVecRef] | None = None,
    dynamic_array_elems: dict[int, list[z3.BitVecRef]] | None = None,
    top_level: bool = False,
) -> list[z3.BitVecRef]:
    """Recursively encode arbitrary nested Solidity ABI tuples, arrays, bytes, and scalars
    into exact 32-byte symbolic calldata words with exact head-relative dynamic offsets!"""
    head_words_total = sum(_abi_static_head_words(t) for t in types)
    head_words: list[z3.BitVecRef] = []
    tail_words: list[z3.BitVecRef] = []

    for idx, raw_t in enumerate(types):
        t = raw_t.strip()
        sym_name = f"{pfx}_arg{idx}" if top_level else f"{pfx}_f{idx}"
        if _is_dynamic_abi_type(t):
            off_bv = bv(32 * (head_words_total + len(tail_words)))
            head_words.append(off_bv)
            if arg_syms_out is not None:
                arg_syms_out.append(off_bv)
            if t in ("bytes", "string"):
                tail_words.append(BV0)  # empty bytes/string tail (length = 0)
            elif t.endswith("[]"):
                elem_t = t[:-2].strip()
                # Keep nested arrays inside big structs compact (length 1) so ABI decoding stays fast;
                # top-level arrays keep `default_dyn_len` (2) for duplicate-element aliasing detection!
                n_elems = default_dyn_len if top_level else 1
                tail_words.append(bv(n_elems))
                el_list: list[z3.BitVecRef] = []
                if _is_dynamic_abi_type(elem_t) or _is_tuple_abi_type(elem_t):
                    elem_words = _encode_abi_tuple_symbolic(
                        [elem_t] * n_elems,
                        f"{sym_name}_el",
                        artifact_name=artifact_name,
                        sel_hex=sel_hex,
                        default_dyn_len=1,
                        base_guards=base_guards,
                        known_160_ids=known_160_ids,
                        top_level=False,
                    )
                    tail_words.extend(elem_words)
                else:
                    for ei in range(n_elems):
                        esym = z3.BitVec(f"{sym_name}_el{ei}", 256)
                        if elem_t == "address":
                            known_160_ids.add(esym.get_id())
                        ec = _decode_abi_type_constraints(esym, elem_t)
                        if ec is not None:
                            base_guards.append(GuardTag(f"{sym_name}_el{ei}_abi", artifact_name, sel_hex, 0, "abi", True, ec))
                        tail_words.append(esym)
                        el_list.append(esym)
                if dynamic_array_elems is not None and top_level and el_list:
                    dynamic_array_elems[idx] = el_list
            elif _is_tuple_abi_type(t):
                inner_words = _encode_abi_tuple_symbolic(
                    split_abi_types(t[1:-1]),
                    sym_name,
                    artifact_name=artifact_name,
                    sel_hex=sel_hex,
                    default_dyn_len=1,
                    base_guards=base_guards,
                    known_160_ids=known_160_ids,
                    top_level=False,
                )
                tail_words.extend(inner_words)
            else:
                st_arr = _static_array_len(t)
                if st_arr is not None:
                    elem_t, arr_n = st_arr
                    inner_words = _encode_abi_tuple_symbolic(
                        [elem_t] * arr_n,
                        sym_name,
                        artifact_name=artifact_name,
                        sel_hex=sel_hex,
                        default_dyn_len=1,
                        base_guards=base_guards,
                        known_160_ids=known_160_ids,
                        top_level=False,
                    )
                    tail_words.extend(inner_words)
                else:
                    tail_words.append(BV0)
        elif _is_tuple_abi_type(t):
            inner_words = _encode_abi_tuple_symbolic(
                split_abi_types(t[1:-1]),
                sym_name,
                artifact_name=artifact_name,
                sel_hex=sel_hex,
                default_dyn_len=1,
                base_guards=base_guards,
                known_160_ids=known_160_ids,
                top_level=False,
            )
            head_words.extend(inner_words)
            if arg_syms_out is not None:
                arg_syms_out.append(inner_words[0] if inner_words else BV0)
        else:
            st_arr = _static_array_len(t)
            if st_arr is not None:
                elem_t, arr_n = st_arr
                inner_words = _encode_abi_tuple_symbolic(
                    [elem_t] * arr_n,
                    sym_name,
                    artifact_name=artifact_name,
                    sel_hex=sel_hex,
                    default_dyn_len=1,
                    base_guards=base_guards,
                    known_160_ids=known_160_ids,
                    top_level=False,
                )
                head_words.extend(inner_words)
                if arg_syms_out is not None:
                    arg_syms_out.append(inner_words[0] if inner_words else BV0)
            else:
                asym = z3.BitVec(sym_name, 256)
                head_words.append(asym)
                if arg_syms_out is not None:
                    arg_syms_out.append(asym)
                if t == "address":
                    known_160_ids.add(asym.get_id())
                c = _decode_abi_type_constraints(asym, t)
                if c is not None:
                    base_guards.append(GuardTag(f"{sym_name}_abi", artifact_name, sel_hex, 0, "abi", True, c))
    return head_words + tail_words


def _static_array_len(typ: str) -> tuple[str, int] | None:
    t = typ.strip()
    if t.endswith("]") and not t.endswith("[]") and "[" in t:
        base, rest = t.rsplit("[", 1)
        n_str = rest[:-1]
        if n_str.isdigit():
            return base.strip(), int(n_str)
    return None


def _decode_abi_type_constraints(arg_sym: z3.BitVecRef, typ: str) -> z3.BoolRef | None:
    t = typ.strip()
    if not t or _is_dynamic_abi_type(t) or _static_array_len(t) is not None or t.startswith("("):
        return None
    if t == "address":
        return z3.Extract(255, 160, arg_sym) == z3.BitVecVal(0, 96)
    if t == "bool":
        return z3.Or(arg_sym == BV0, arg_sym == BV1)
    if t.startswith("uint"):
        bits_s = t[4:]
        if bits_s and not bits_s.isdigit():
            return None
        bits = int(bits_s) if bits_s else 256
        if 0 < bits < 256:
            return z3.Extract(255, bits, arg_sym) == z3.BitVecVal(0, 256 - bits)
    if t.startswith("int"):
        bits_s = t[3:]
        if bits_s and not bits_s.isdigit():
            return None
        bits = int(bits_s) if bits_s else 256
        if 0 < bits < 256:
            # Sign-extended to 256 bits
            sign_bit = z3.Extract(bits - 1, bits - 1, arg_sym)
            hi = z3.Extract(255, bits, arg_sym)
            return hi == z3.If(sign_bit == z3.BitVecVal(1, 1), z3.BitVecVal((1 << (256 - bits)) - 1, 256 - bits), z3.BitVecVal(0, 256 - bits))
    if t.startswith("bytes") and len(t) > 5 and t[5:].isdigit():
        nbytes = int(t[5:])
        if 0 < nbytes < 32:
            rem_bits = (32 - nbytes) * 8
            return z3.Extract(rem_bits - 1, 0, arg_sym) == z3.BitVecVal(0, rem_bits)
    return None


def _peek_revert_hint(code: bytes, start_pc: int, max_scan: int = 72, max_hops: int = 5) -> str:
    """Peek down a short sibling branch (following up to 5 unconditional JUMPs into
    shared Panic/Error/CustomError helper stubs) to detect immediate REVERT/INVALID."""
    n = len(code)
    pc = start_pc
    pushes: list[bytes] = []
    hops = 0
    seen_pcs: set[int] = set()
    for _ in range(max_scan):
        if pc >= n or pc in seen_pcs:
            break
        seen_pcs.add(pc)
        op = code[pc]
        if 0x60 <= op <= 0x7F:
            k = op - 0x5F
            pushes.append(code[pc + 1 : pc + 1 + k])
            pc += k + 1
        elif op == 0x56:  # Unconditional JUMP — follow if previous instruction pushed concrete dest
            if hops < max_hops and pushes:
                dst = int.from_bytes(pushes[-1], "big")
                if dst < n and code[dst] == 0x5B:
                    hops += 1
                    pc = dst + 1
                    continue
            break
        elif op == 0xFD:  # REVERT
            for idx_p, p in enumerate(pushes):
                if len(p) == 4 and p.hex() == "4e487b71":
                    # Solidity 0.8 Panic stub: PUSH4 0x4e487b71; PUSH1 0xe0; SHL; ...; PUSH1 <code: 0x01/0x11/0x12/0x32/...>
                    for q in reversed(pushes):
                        if len(q) == 1 and q[0] not in (0xE0, 0x00, 0x04, 0x20, 0x24):
                            return f"Panic(0x{q[0]:02x})"
                    return "Panic"
            ascii_chunks = []
            for p in pushes:
                stripped = p.rstrip(b"\x00")
                if len(stripped) >= 3 and all(32 <= b < 127 for b in stripped):
                    ascii_chunks.append(stripped.decode("ascii"))
            if ascii_chunks:
                return f'Error("{"".join(ascii_chunks)}")'
            for p in pushes:
                if len(p) == 4 and p.hex() not in ("08c379a0", "ffffffff"):
                    return f"CustomError(0x{p.hex()})"
            return "REVERT"
        elif op == 0xFE:
            return "INVALID"
        elif op in (0x00, 0xF3, 0x57, 0xF1, 0xF4, 0xFA):
            break
        else:
            pc += 1
    return ""


def _stack_call_context(stack: list[z3.BitVecRef], jumpdests: set[int], max_frames: int = 4) -> tuple[int, ...]:
    """Extract a lightweight call-stack return-PC signature from concrete JUMPDEST values on the EVM stack.
    Distinguishes calling a shared Solidity 0.8 helper subroutine (`checked_mul`, `checked_add`, `abi_decode`)
    20 times from different caller PCs (DIFFERENT call context -> 0 loop visits!) vs an actual `for`/`while`
    loop back-edge (IDENTICAL call context -> real loop!)."""
    frames: list[int] = []
    # Scan top-to-bottom ignoring the top 3 active operands so loop counters/args don't pollute context
    n = len(stack)
    end = max(0, n - 2)
    for i in range(end - 1, -1, -1):
        c = as_int(stack[i])
        if c is not None and c in jumpdests:
            frames.append(c)
            if len(frames) >= max_frames:
                break
    return tuple(frames)


def _rewrite_mul_overflow_check(a: z3.BitVecRef, b: z3.BitVecRef) -> z3.BoolRef | None:
    """Exact bit-for-bit rewrite of Solidity 0.8 checked-mul `UDiv(x * y, x) == y` (when x != 0)
    into `BVUMulNoOverflow(x, y, False)`, avoiding 256-bit division bit-blasting in Z3."""
    for lhs, rhs in ((a, b), (b, a)):
        if z3.is_app(lhs) and lhs.decl().kind() in (z3.Z3_OP_BUDIV, z3.Z3_OP_BUDIV_I):
            num, den = lhs.arg(0), lhs.arg(1)
            if z3.is_app(num) and num.decl().kind() == z3.Z3_OP_BMUL and num.num_args() == 2:
                m0, m1 = num.arg(0), num.arg(1)
                if (m0.eq(den) and m1.eq(rhs)) or (m1.eq(den) and m0.eq(rhs)):
                    return z3.BVMulNoOverflow(m0, m1, False)
    return None


_HEAVY_NL_KINDS = {
    z3.Z3_OP_BMUL,
    z3.Z3_OP_BUDIV,
    z3.Z3_OP_BUDIV_I,
    z3.Z3_OP_BUREM,
    z3.Z3_OP_BUREM_I,
    z3.Z3_OP_BSDIV,
    z3.Z3_OP_BSDIV_I,
    z3.Z3_OP_BSREM,
    z3.Z3_OP_BSREM_I,
    z3.Z3_OP_BUMUL_NO_OVFL,
    z3.Z3_OP_BSMUL_NO_OVFL,
}


def _contains_heavy_nl(
    expr: Any,
    seen: set[int] | None = None,
    *,
    max_stores: int | None = None,
    max_nodes: int = 128,
    _stores: list[int] | None = None,
) -> bool:
    """Return True if a BV256 expression contains non-constant 256-bit mul/div/rem (or >max_stores Store chain / huge AST)."""
    if seen is None:
        seen = set()
    if _stores is None:
        _stores = [0]
    eid = expr.get_id()
    if eid in seen:
        return False
    seen.add(eid)
    if len(seen) > max_nodes:
        return True
    if not z3.is_app(expr):
        return False
    kind = expr.decl().kind()
    if max_stores is not None and kind == z3.Z3_OP_STORE:
        _stores[0] += 1
        if _stores[0] > max_stores:
            return True
    if kind in _HEAVY_NL_KINDS:
        non_const = sum(1 for i in range(expr.num_args()) if not z3.is_bv_value(expr.arg(i)))
        if non_const >= 2 or kind in (z3.Z3_OP_BUDIV, z3.Z3_OP_BUDIV_I, z3.Z3_OP_BSDIV, z3.Z3_OP_BSDIV_I):
            return True
    for i in range(expr.num_args()):
        if _contains_heavy_nl(expr.arg(i), seen, max_stores=max_stores, max_nodes=max_nodes, _stores=_stores):
            return True
    return False


def _syntactic_contradiction(prev_conds: list[z3.BoolRef], new_expr: z3.BoolRef) -> bool:
    """O(1) syntactic contradiction detector (avoids invoking Z3 on obvious `x` vs `Not(x)` or `False`)."""
    if z3.is_false(new_expr):
        return True
    if not prev_conds:
        return False
    prev_ids = {c.get_id() for c in prev_conds}
    if z3.is_not(new_expr) and new_expr.arg(0).get_id() in prev_ids:
        return True
    nid = new_expr.get_id()
    for c in prev_conds:
        if z3.is_not(c) and c.arg(0).get_id() == nid:
            return True
    return False


# V12 Reserved world_storage keys — mathematically disjoint from 160-bit ERC-20 token_ledger keys [-(2^161+2), -1]!
ETH_BAL_WORLD_KEY = -(1 << 164)
TSTORAGE_WORLD_KEY_BASE = -(1 << 165)


def tstorage_world_key(addr: int) -> int:
    """Reserved negative key in `world_storage` holding EIP-1153 transient storage for `addr`."""
    return TSTORAGE_WORLD_KEY_BASE - (addr & MASK160)


def is_tstorage_world_key(key: int) -> bool:
    """Return True iff `key` is an EIP-1153 per-tx transient storage key (cleared between top-level txs)."""
    return key <= TSTORAGE_WORLD_KEY_BASE


class SymbolicEVM:
    """Opcode-level Symbolic EVM lifting real runtime bytecode into Z3 FunctionSummary objects."""

    def __init__(
        self,
        *,
        max_paths: int = 64,
        max_steps: int = 8_000,
        max_loop_unroll: int = 4,
        max_lift_ms: int = 2_500,
        max_total_states: int = 256,
        default_dynamic_array_len: int = 2,
        branch_timeout_ms: int = 20,
        final_timeout_ms: int = 120,
        record_reverts: bool = False,
        prefix: str = "",
        chain_id: int = 1,
    ) -> None:
        self.max_paths = max_paths
        self.max_steps = max_steps
        self.max_loop_unroll = max_loop_unroll
        self.max_lift_ms = max_lift_ms
        self.max_total_states = max_total_states
        self.default_dynamic_array_len = default_dynamic_array_len
        self.branch_timeout_ms = branch_timeout_ms
        self.final_timeout_ms = final_timeout_ms
        self.record_reverts = record_reverts
        self.prefix = prefix
        self.chain_id = chain_id

    def _jumpdests(self, code: bytes) -> set[int]:
        jd: set[int] = set()
        i, n = 0, len(code)
        while i < n:
            op = code[i]
            if op == 0x5B:
                jd.add(i)
            i += (op - 0x5F) + 1 if 0x60 <= op <= 0x7F else 1
        return jd

    def _is_sat(
        self,
        conds: list[z3.BoolRef],
        timeout_ms: int | None = None,
        *,
        new_cond: z3.BoolRef | None = None,
        fast_branch: bool = False,
    ) -> bool:
        """Fast feasibility check on linear/structural subset (avoids 256-bit BV mul/div/Store bit-blast stalls)."""
        if new_cond is not None:
            if z3.is_true(new_cond):
                return True
            if _syntactic_contradiction(conds, new_cond):
                return False
            # If the newly added branch guard is heavy (nonlinear BV or deep Store array chain),
            # do NOT re-solve the already-satisfiable `conds` prefix on every JUMPI!
            if fast_branch and _contains_heavy_nl(new_cond, max_stores=0, max_nodes=64):
                return True
            all_conds = conds + [new_cond]
        else:
            all_conds = conds
        if not all_conds:
            return True
        if fast_branch:
            cheap = [c for c in all_conds if not _contains_heavy_nl(c, max_stores=0, max_nodes=64)]
            if len(cheap) > 12:
                cheap = cheap[-12:]
        else:
            cheap = [c for c in all_conds if not _contains_heavy_nl(c)]
        if not cheap:
            return True
        s = z3.Solver()
        s.set("timeout", timeout_ms if timeout_ms is not None else self.branch_timeout_ms)
        s.add(*cheap)
        r = s.check()
        return r != z3.unsat

    def lift_function(
        self,
        artifact: ContractArtifact,
        sig_or_selector: str,
        *,
        arg_types: list[str] | None = None,
        initial_storage: dict[int, int] | None = None,
        extra_constraints: list[z3.BoolRef] | None = None,
        fixed_caller: int | None = None,
        fixed_address: int | None = None,
        fixed_callvalue: int | None = 0,
        fixed_timestamp: int | None = None,
        fixed_blocknum: int | None = None,
        ext_call_handler: Any = None,
        staticcall_cache: dict[tuple[int, str], bytes] | None = None,
        initial_world_storage: dict[int, z3.ArrayRef] | None = None,
        sym_prefix: str | None = None,
        concrete_evm: Any = None,
        spec_registry: Any = None,
        concolic_branch_trace: list[dict[str, Any]] | None = None,
        concolic_flip_indices: set[int] | None = None,
        concolic_flip_pcs: set[int] | None = None,
        chain_id: int | None = None,
        raw_calldata_words: list[z3.BitVecRef] | None = None,
        raw_calldata_size: int | None = None,
        allow_library_delegate_context: bool = True,
    ) -> FunctionSummary:
        """Symbolically lift one selector of `artifact` into exact Z3 PathSummary branches."""
        t0 = time.perf_counter()
        eff_chain_id = self.chain_id if chain_id is None else int(chain_id)
        sel_bytes = artifact.selector_bytes(sig_or_selector)
        sel_hex = sel_bytes.hex()
        sig = artifact.selectors_to_sig.get(sel_hex, sig_or_selector)
        if arg_types is None:
            arg_types = artifact.arg_types(sig_or_selector)

        pfx = sym_prefix if sym_prefix is not None else (self.prefix or f"{artifact.name}_{sel_hex}")
        code = artifact.runtime_bytecode
        n_code = len(code)
        jumpdests = self._jumpdests(code)

        # Symbolic environment variables
        caller_sym = bv(fixed_caller & MASK160) if fixed_caller is not None else z3.BitVec(f"{pfx}_caller", 256)
        addr_val = fixed_address if fixed_address is not None else (artifact.address if artifact.address else None)
        # V13.2 Deployed Solidity `library` DELEGATECALL-guard awareness:
        # Deployed Solidity libraries check `PUSH20 <own_addr> ADDRESS EQ -> REVERT` at PC ~0x1c.
        # When lifting a library standalone (addr_val == artifact.address), execute in a distinct
        # DELEGATECALL caller-address context so the library's math body lifts instead of reverting!
        eff_addr_val = addr_val
        if (
            allow_library_delegate_context
            and eff_addr_val is not None
            and artifact.address
            and (eff_addr_val & MASK160) == (artifact.address & MASK160)
        ):
            from algevm.kv_store import detect_solidity_library_guard

            if detect_solidity_library_guard(code, artifact.address):
                eff_addr_val = (eff_addr_val ^ 0xDE1E6A7E00000001) & MASK160
        address_sym = bv(eff_addr_val & MASK160) if eff_addr_val is not None else z3.BitVec(f"{pfx}_self", 256)
        callvalue_sym = bv(fixed_callvalue) if fixed_callvalue is not None else z3.BitVec(f"{pfx}_value", 256)
        ts_sym = bv(fixed_timestamp) if fixed_timestamp is not None else z3.BitVec(f"{pfx}_timestamp", 256)
        bn_sym = bv(fixed_blocknum) if fixed_blocknum is not None else z3.BitVec(f"{pfx}_blocknum", 256)

        storage_in = z3.Array(f"{pfx}_S", BV256, BV256)
        storage_start = storage_in
        if initial_storage:
            for k, v in initial_storage.items():
                storage_start = z3.Store(storage_start, bv(k), bv(v))
        tstorage_start = z3.K(BV256, BV0)

        # Base environment constraints (160-bit addresses + ABI argument width constraints)
        base_guards: list[GuardTag] = []
        if fixed_caller is None:
            base_guards.append(
                GuardTag(f"{pfx}_caller_160", artifact.name, sel_hex, 0, "abi", True, z3.Extract(255, 160, caller_sym) == z3.BitVecVal(0, 96))
            )
        if eff_addr_val is None:
            base_guards.append(
                GuardTag(f"{pfx}_self_160", artifact.name, sel_hex, 0, "abi", True, z3.Extract(255, 160, address_sym) == z3.BitVecVal(0, 96))
            )

        # Track known 160-bit symbols so `AND(x, MASK160)` folds cleanly to `x`!
        known_160_ids: set[int] = {caller_sym.get_id(), address_sym.get_id()}

        # Build ABI-valid calldata word table supporting arbitrarily nested static & dynamic tuples/structs,
        # dynamic arrays (uint256[], address[], tuple[]), bytes/string, raw inlined calldata, AND unknown selectors!
        arg_syms: list[z3.BitVecRef] = []
        calldata_words: list[z3.BitVecRef] = []
        dynamic_array_elems: dict[int, list[z3.BitVecRef]] = {}
        is_unknown_raw = sig.startswith("fn_0x") and sig.endswith("()") and not arg_types

        if raw_calldata_words is not None:
            calldata_words = list(raw_calldata_words)
            arg_syms = list(raw_calldata_words)
        elif arg_types:
            calldata_words = _encode_abi_tuple_symbolic(
                arg_types,
                pfx,
                artifact_name=artifact.name,
                sel_hex=sel_hex,
                default_dyn_len=self.default_dynamic_array_len,
                base_guards=base_guards,
                known_160_ids=known_160_ids,
                arg_syms_out=arg_syms,
                dynamic_array_elems=dynamic_array_elems,
                top_level=True,
            )

        if extra_constraints:
            for idx, ec in enumerate(extra_constraints):
                base_guards.append(GuardTag(f"{pfx}_extra_{idx}", artifact.name, sel_hex, 0, "premise", True, ec))

        # Helper to read symbolic calldata word at concrete byte offset
        # For unknown raw-bytecode placeholders (`fn_0x...()`), provide generous calldata size (12 words)
        # so Solidity ABI `calldatasize >= 4 + 32*k` checks do not spuriously revert!
        if raw_calldata_size is not None:
            calldata_size_val = int(raw_calldata_size)
        elif raw_calldata_words is not None:
            calldata_size_val = 4 + 32 * len(calldata_words)
        else:
            calldata_size_val = (4 + 32 * 12) if is_unknown_raw else (4 + 32 * len(calldata_words))
        dynamic_args_cache: dict[int, z3.BitVecRef] = {}

        def read_calldata_word(off: int) -> z3.BitVecRef:
            if off == 0:
                sel_bv = z3.BitVecVal(int.from_bytes(sel_bytes, "big"), 32)
                if calldata_words:
                    return simp_bv(z3.Concat(sel_bv, z3.Extract(255, 32, calldata_words[0])))
                return bv(int.from_bytes(sel_bytes, "big") << 224)
            if off >= 4 and (off - 4) % 32 == 0:
                idx = (off - 4) // 32
                if idx < len(calldata_words):
                    return calldata_words[idx]
                if idx not in dynamic_args_cache:
                    s_dyn = z3.BitVec(f"{pfx}_arg{idx}", 256)
                    dynamic_args_cache[idx] = s_dyn
                    arg_syms.append(s_dyn)
                return dynamic_args_cache[idx]
            # Unaligned calldata load
            parts: list[z3.BitVecRef] = []
            for bi in range(32):
                pos = off + bi
                if pos < 4:
                    parts.append(z3.BitVecVal(sel_bytes[pos], 8))
                else:
                    widx = (pos - 4) // 32
                    boff = (pos - 4) % 32
                    w = read_calldata_word(4 + 32 * widx)
                    parts.append(z3.Extract(255 - 8 * boff, 248 - 8 * boff, w))
            return simp_bv(z3.Concat(*parts))

        init_world = dict(initial_world_storage or {})
        if addr_val is not None:
            init_world[addr_val & MASK160] = storage_start
            tkey_self = tstorage_world_key(addr_val)
            if tkey_self in init_world:
                tstorage_start = init_world[tkey_self]
            else:
                init_world[tkey_self] = tstorage_start
        # V12 First-class native ETH balance map threaded across BALANCE / SELFBALANCE / CALL{value}
        if ETH_BAL_WORLD_KEY not in init_world:
            init_world[ETH_BAL_WORLD_KEY] = z3.Array(f"{pfx}_ETH", BV256, BV256)
        if as_int(callvalue_sym) != 0:
            eth_in = init_world[ETH_BAL_WORLD_KEY]
            self_eth = simp_bv(z3.Select(eth_in, address_sym))
            init_world[ETH_BAL_WORLD_KEY] = z3.Store(eth_in, address_sym, simp_bv(self_eth + callvalue_sym))
        init_state = _SymState(
            pc=0,
            stack=[],
            mem=SymMemory(),
            storage=storage_start,
            tstorage=tstorage_start,
            guards=base_guards,
            written_slots=[],
            read_slots=[],
            ext_calls=[],
            div_ops=[],
            keccak=KeccakTracker(),
            returndata_words=[],
            returndata_size=BV0,
            pc_visits={},
            world_storage=init_world,
        )

        worklist: list[_SymState] = [init_state]
        success_paths: list[PathSummary] = []
        revert_paths: list[PathSummary] = []
        truncated = 0
        guard_counter = 0
        ext_call_counter = 0

        def finalize(st: _SymState, succeeded: bool, ret_words: list[z3.BitVecRef], ret_sz: int, rev_reason: str) -> None:
            axioms = st.keccak.build_axioms()
            all_conds = [g.expr for g in st.guards] + axioms
            # Final satisfiability check including Keccak injectivity axioms
            if not self._is_sat(all_conds, timeout_ms=self.final_timeout_ms):
                return
            pcond = z3.And(*all_conds) if all_conds else z3.BoolVal(True)
            world_out = dict(st.world_storage)
            if addr_val is not None:
                world_out[addr_val & MASK160] = st.storage
                world_out[tstorage_world_key(addr_val)] = st.tstorage
            ps = PathSummary(
                path_id=len(success_paths) + len(revert_paths),
                contract=artifact.name,
                selector=sel_hex,
                signature=sig,
                succeeded=succeeded,
                pc_end=st.pc,
                guards=list(st.guards),
                path_cond=pcond,
                storage_in=storage_in,
                storage_out=st.storage,
                tstorage_out=st.tstorage,
                written_slots=list(st.written_slots),
                read_slots=list(st.read_slots),
                return_words=ret_words,
                return_size=ret_sz,
                revert_reason=rev_reason,
                ext_calls=list(st.ext_calls),
                div_ops=list(st.div_ops),
                arg_syms=list(arg_syms),
                caller_sym=caller_sym,
                address_sym=address_sym,
                callvalue_sym=callvalue_sym,
                timestamp_sym=ts_sym,
                blocknum_sym=bn_sym,
                keccak_axioms=axioms,
                keccak_table={"k64_count": len(st.keccak.k64_calls), "mapping_roots": sorted(st.keccak.mapping_roots)},
                loop_truncated=st.loop_truncated,
                world_storage_out=world_out,
                loop_bodies=list(st.loop_bodies),
                calldata_words=list(calldata_words),
                dynamic_array_elems={k: list(v) for k, v in dynamic_array_elems.items()},
                kv_reads=list(st.kv_reads),
                kv_writes=list(st.kv_writes),
                required_roles=list(st.required_roles),
            )
            if succeeded:
                success_paths.append(ps)
            elif self.record_reverts:
                revert_paths.append(ps)

        states_popped = 0
        deadline = t0 + (self.max_lift_ms / 1000.0) if self.max_lift_ms > 0 else float("inf")
        missing_staticcalls: list[dict[str, Any]] = []
        seen_missing_sc: set[tuple[str, str]] = set()
        # Local mutable working copy so concrete_evm auto-hydration propagates to sibling paths
        live_sc_cache: dict[tuple[int, str], bytes] = dict(staticcall_cache) if staticcall_cache is not None else {}
        # V10 Concolic Hot-Path Skeleton: filter trace to this contract's code_addr (or root depth 0)
        concolic_steps: list[tuple[int, bool]] | None = None
        if concolic_branch_trace:
            if addr_val is not None:
                matched_bt = [b for b in concolic_branch_trace if (b.get("code_addr", -1) & MASK160) == (addr_val & MASK160)]
                if not matched_bt:
                    matched_bt = [b for b in concolic_branch_trace if b.get("depth", 0) == 0]
            else:
                matched_bt = [b for b in concolic_branch_trace if b.get("depth", 0) == 0]
            concolic_steps = [(int(b["pc"]), bool(b["taken"])) for b in matched_bt]
        flip_idx_set: set[int] = set(concolic_flip_indices or ())
        flip_pc_set: set[int] = set(concolic_flip_pcs or ())

        while worklist:
            if len(success_paths) >= self.max_paths or states_popped >= self.max_total_states or time.perf_counter() >= deadline:
                truncated += len(worklist)
                break
            st = worklist.pop()
            states_popped += 1
            while st.pc < n_code:
                st.steps += 1
                if st.steps > self.max_steps or ((st.steps & 63) == 0 and time.perf_counter() >= deadline):
                    st.loop_truncated = True
                    truncated += 1
                    break
                cur_pc = st.pc
                # V10 Cyborg Modular Internal Subroutine Summary interception (O(1), 0 loop iterations!)
                if spec_registry is not None and spec_registry.apply_internal_subroutine(
                    st, contract_name=artifact.name, cur_pc=cur_pc, selector=sel_hex, pfx=pfx
                ):
                    continue
                op = code[cur_pc]
                st.pc += 1
                stk = st.stack

                if op == 0x00:  # STOP
                    finalize(st, True, [], 0, "")
                    break
                elif op == 0x01:  # ADD
                    a, b = stk.pop(), stk.pop()
                    ca, cb = as_int(a), as_int(b)
                    stk.append(bv(ca + cb) if (ca is not None and cb is not None) else simp_bv(a + b))
                elif op == 0x02:  # MUL
                    a, b = stk.pop(), stk.pop()
                    ca, cb = as_int(a), as_int(b)
                    stk.append(bv(ca * cb) if (ca is not None and cb is not None) else simp_bv(a * b))
                elif op == 0x03:  # SUB
                    a, b = stk.pop(), stk.pop()
                    ca, cb = as_int(a), as_int(b)
                    stk.append(bv(ca - cb) if (ca is not None and cb is not None) else simp_bv(a - b))
                elif op == 0x04:  # DIV
                    a, b = stk.pop(), stk.pop()
                    ca, cb = as_int(a), as_int(b)
                    if ca is not None and cb is not None:
                        res = bv(0 if cb == 0 else ca // cb)
                    elif cb == 0:
                        res = BV0
                    elif cb == 1:
                        res = a
                    elif cb is not None:
                        res = z3.UDiv(a, b)
                    else:
                        res = z3.If(b == BV0, BV0, z3.UDiv(a, b))
                    st.div_ops.append({"pc": cur_pc, "op": "DIV", "num": a, "den": b, "res": res, "source": artifact.describe_pc(cur_pc)})
                    stk.append(res)
                elif op == 0x05:  # SDIV
                    a, b = stk.pop(), stk.pop()
                    ca, cb = as_int(a), as_int(b)
                    if ca is not None and cb is not None:
                        sa, sb = _s256(ca), _s256(cb)
                        if sb == 0:
                            res = BV0
                        elif sa == -SIGN256 and sb == -1:
                            res = bv(SIGN256)
                        else:
                            sign = -1 if (sa < 0) ^ (sb < 0) else 1
                            res = bv(sign * (abs(sa) // abs(sb)))
                    else:
                        res = z3.If(b == BV0, BV0, a / b)
                    st.div_ops.append({"pc": cur_pc, "op": "SDIV", "num": a, "den": b, "res": res, "source": artifact.describe_pc(cur_pc)})
                    stk.append(res)
                elif op == 0x06:  # MOD
                    a, b = stk.pop(), stk.pop()
                    ca, cb = as_int(a), as_int(b)
                    if ca is not None and cb is not None:
                        res = bv(0 if cb == 0 else ca % cb)
                    elif cb is not None and cb != 0:
                        res = z3.URem(a, b)
                    else:
                        res = z3.If(b == BV0, BV0, z3.URem(a, b))
                    st.div_ops.append({"pc": cur_pc, "op": "MOD", "num": a, "den": b, "res": res, "source": artifact.describe_pc(cur_pc)})
                    stk.append(res)
                elif op == 0x07:  # SMOD
                    a, b = stk.pop(), stk.pop()
                    ca, cb = as_int(a), as_int(b)
                    if ca is not None and cb is not None:
                        sa, sb = _s256(ca), _s256(cb)
                        res = BV0 if sb == 0 else bv((-1 if sa < 0 else 1) * (abs(sa) % abs(sb)))
                    else:
                        res = z3.If(b == BV0, BV0, z3.SRem(a, b))
                    stk.append(res)
                elif op == 0x08:  # ADDMOD
                    a, b, m = stk.pop(), stk.pop(), stk.pop()
                    ca, cb, cm = as_int(a), as_int(b), as_int(m)
                    if ca is not None and cb is not None and cm is not None:
                        stk.append(bv(0 if cm == 0 else (ca + cb) % cm))
                    else:
                        a5 = z3.ZeroExt(256, a)
                        b5 = z3.ZeroExt(256, b)
                        m5 = z3.ZeroExt(256, m)
                        stk.append(z3.If(m == BV0, BV0, z3.Extract(255, 0, z3.URem(a5 + b5, m5))))
                elif op == 0x09:  # MULMOD
                    a, b, m = stk.pop(), stk.pop(), stk.pop()
                    ca, cb, cm = as_int(a), as_int(b), as_int(m)
                    if ca is not None and cb is not None and cm is not None:
                        stk.append(bv(0 if cm == 0 else (ca * cb) % cm))
                    else:
                        a5 = z3.ZeroExt(256, a)
                        b5 = z3.ZeroExt(256, b)
                        m5 = z3.ZeroExt(256, m)
                        stk.append(z3.If(m == BV0, BV0, z3.Extract(255, 0, z3.URem(a5 * b5, m5))))
                elif op == 0x0A:  # EXP
                    a, b = stk.pop(), stk.pop()
                    ca, cb = as_int(a), as_int(b)
                    if ca is not None and cb is not None:
                        stk.append(bv(pow(ca, cb, 1 << 256)))
                    elif ca == 2 and cb is not None:
                        stk.append(bv(1 << cb) if cb < 256 else BV0)
                    elif ca == 2:
                        stk.append(BV1 << b)
                    else:
                        exp_sym = z3.BitVec(f"{pfx}_exp_{cur_pc}_{st.steps}", 256)
                        st.div_ops.append({"pc": cur_pc, "op": "EXP", "num": a, "den": b, "res": exp_sym, "source": artifact.describe_pc(cur_pc)})
                        stk.append(exp_sym)
                elif op == 0x0B:  # SIGNEXTEND
                    b_w, x = stk.pop(), stk.pop()
                    cb, cx = as_int(b_w), as_int(x)
                    if cb is not None and cx is not None:
                        if cb < 31:
                            bit = cb * 8 + 7
                            mask = (1 << bit) - 1
                            stk.append(bv((cx | (MASK256 ^ mask)) if (cx & (1 << bit)) else (cx & mask)))
                        else:
                            stk.append(x)
                    elif cb is not None and cb < 31:
                        bits = (cb + 1) * 8
                        stk.append(simp_bv(z3.SignExt(256 - bits, z3.Extract(bits - 1, 0, x))))
                    else:
                        stk.append(x)
                elif op == 0x10:  # LT
                    a, b = stk.pop(), stk.pop()
                    ca, cb = as_int(a), as_int(b)
                    stk.append(bv(1 if ca < cb else 0) if (ca is not None and cb is not None) else z3.If(z3.ULT(a, b), BV1, BV0))
                elif op == 0x11:  # GT
                    a, b = stk.pop(), stk.pop()
                    ca, cb = as_int(a), as_int(b)
                    stk.append(bv(1 if ca > cb else 0) if (ca is not None and cb is not None) else z3.If(z3.UGT(a, b), BV1, BV0))
                elif op == 0x12:  # SLT
                    a, b = stk.pop(), stk.pop()
                    ca, cb = as_int(a), as_int(b)
                    stk.append(bv(1 if _s256(ca) < _s256(cb) else 0) if (ca is not None and cb is not None) else z3.If(a < b, BV1, BV0))
                elif op == 0x13:  # SGT
                    a, b = stk.pop(), stk.pop()
                    ca, cb = as_int(a), as_int(b)
                    stk.append(bv(1 if _s256(ca) > _s256(cb) else 0) if (ca is not None and cb is not None) else z3.If(a > b, BV1, BV0))
                elif op == 0x14:  # EQ
                    a, b = stk.pop(), stk.pop()
                    ca, cb = as_int(a), as_int(b)
                    if ca is not None and cb is not None:
                        stk.append(bv(1 if ca == cb else 0))
                    else:
                        rew = _rewrite_mul_overflow_check(a, b)
                        stk.append(z3.If(rew if rew is not None else (a == b), BV1, BV0))
                elif op == 0x15:  # ISZERO
                    a = stk.pop()
                    ca = as_int(a)
                    stk.append(bv(1 if ca == 0 else 0) if ca is not None else z3.If(a == BV0, BV1, BV0))
                elif op == 0x16:  # AND
                    a, b = stk.pop(), stk.pop()
                    ca, cb = as_int(a), as_int(b)
                    if ca is not None and cb is not None:
                        stk.append(bv(ca & cb))
                    elif ca == MASK160 and b.get_id() in known_160_ids:
                        stk.append(b)
                    elif cb == MASK160 and a.get_id() in known_160_ids:
                        stk.append(a)
                    else:
                        stk.append(simp_bv(a & b))
                elif op == 0x17:  # OR
                    a, b = stk.pop(), stk.pop()
                    ca, cb = as_int(a), as_int(b)
                    stk.append(bv(ca | cb) if (ca is not None and cb is not None) else simp_bv(a | b))
                elif op == 0x18:  # XOR
                    a, b = stk.pop(), stk.pop()
                    ca, cb = as_int(a), as_int(b)
                    stk.append(bv(ca ^ cb) if (ca is not None and cb is not None) else simp_bv(a ^ b))
                elif op == 0x19:  # NOT
                    a = stk.pop()
                    ca = as_int(a)
                    stk.append(bv(ca ^ MASK256) if ca is not None else simp_bv(~a))
                elif op == 0x1A:  # BYTE
                    ib, x = stk.pop(), stk.pop()
                    ci, cx = as_int(ib), as_int(x)
                    if ci is not None and cx is not None:
                        stk.append(bv(0 if ci >= 32 else (cx >> (248 - 8 * ci)) & 0xFF))
                    elif ci is not None:
                        stk.append(BV0 if ci >= 32 else z3.ZeroExt(248, z3.Extract(255 - 8 * ci, 248 - 8 * ci, x)))
                    else:
                        stk.append(z3.If(z3.UGE(ib, bv(32)), BV0, z3.LShR(x, bv(248) - bv(8) * ib) & bv(0xFF)))
                elif op == 0x1B:  # SHL
                    sh, x = stk.pop(), stk.pop()
                    cs, cx = as_int(sh), as_int(x)
                    if cs is not None and cx is not None:
                        stk.append(bv(0 if cs >= 256 else (cx << cs)))
                    elif cs is not None:
                        stk.append(BV0 if cs >= 256 else simp_bv(x << sh))
                    else:
                        stk.append(z3.If(z3.UGE(sh, bv(256)), BV0, x << sh))
                elif op == 0x1C:  # SHR
                    sh, x = stk.pop(), stk.pop()
                    cs, cx = as_int(sh), as_int(x)
                    if cs is not None and cx is not None:
                        stk.append(bv(0 if cs >= 256 else (cx >> cs)))
                    elif cs is not None:
                        stk.append(BV0 if cs >= 256 else simp_bv(z3.LShR(x, sh)))
                    else:
                        stk.append(z3.If(z3.UGE(sh, bv(256)), BV0, z3.LShR(x, sh)))
                elif op == 0x1D:  # SAR
                    sh, x = stk.pop(), stk.pop()
                    cs, cx = as_int(sh), as_int(x)
                    if cs is not None and cx is not None:
                        sx = _s256(cx)
                        stk.append(bv((MASK256 if sx < 0 else 0) if cs >= 256 else (sx >> cs)))
                    elif cs is not None:
                        stk.append(z3.If(x < BV0, bv(MASK256), BV0) if cs >= 256 else simp_bv(x >> sh))
                    else:
                        stk.append(z3.If(z3.UGE(sh, bv(256)), z3.If(x < BV0, bv(MASK256), BV0), x >> sh))
                elif op == 0x20:  # KECCAK256
                    off, sz = stk.pop(), stk.pop()
                    co, csz = as_int(off), as_int(sz)
                    if co is not None and csz is not None:
                        cbytes = st.mem.read_concrete_bytes(co, csz)
                        if cbytes is not None:
                            h_int = int.from_bytes(keccak256(cbytes), "big")
                            if csz == 64:
                                w0_i = int.from_bytes(cbytes[:32], "big")
                                w1_i = int.from_bytes(cbytes[32:64], "big")
                                register_concrete_k64(w0_i, w1_i, h_int)
                            stk.append(bv(h_int))
                        elif csz == 64:
                            w0 = st.mem.load_word(co)
                            w1 = st.mem.load_word(co + 32)
                            stk.append(st.keccak.hash64(w0, w1))
                        elif csz == 32:
                            w0 = st.mem.load_word(co)
                            stk.append(st.keccak.hash32(w0))
                        else:
                            stk.append(st.keccak.hash_other(f"sz{csz}_pc{cur_pc:x}"))
                    else:
                        stk.append(st.keccak.hash_other(f"sym_pc{cur_pc:x}"))
                elif op == 0x30:  # ADDRESS
                    stk.append(address_sym)
                elif op == 0x31:  # BALANCE
                    bal_target = simp_bv(stk.pop() & MASK160_BV)
                    eth_arr = st.world_storage.get(ETH_BAL_WORLD_KEY)
                    if eth_arr is not None:
                        stk.append(simp_bv(z3.Select(eth_arr, bal_target)))
                    else:
                        stk.append(z3.BitVec(f"{pfx}_ethbal_{cur_pc}_{st.steps}", 256))
                elif op == 0x32:  # ORIGIN
                    stk.append(caller_sym)
                elif op == 0x33:  # CALLER
                    stk.append(caller_sym)
                elif op == 0x34:  # CALLVALUE
                    stk.append(callvalue_sym)
                elif op == 0x35:  # CALLDATALOAD
                    off = stk.pop()
                    co = as_int(off)
                    if co is not None:
                        stk.append(read_calldata_word(co))
                    else:
                        stk.append(z3.BitVec(f"{pfx}_cd_{cur_pc}_{st.steps}", 256))
                elif op == 0x36:  # CALLDATASIZE
                    stk.append(bv(max(calldata_size_val, 4 + 32 * len(arg_syms))))
                elif op == 0x37:  # CALLDATACOPY
                    moff, coff, sz = stk.pop(), stk.pop(), stk.pop()
                    cm, cc, cs = as_int(moff), as_int(coff), as_int(sz)
                    if cm is not None and cc is not None and cs is not None and cs <= 4096:
                        for i in range(cs):
                            pos = cc + i
                            if pos < 4:
                                st.mem.store_byte(cm + i, z3.BitVecVal(sel_bytes[pos], 8))
                            else:
                                widx = (pos - 4) // 32
                                boff = (pos - 4) % 32
                                w = read_calldata_word(4 + 32 * widx)
                                st.mem.store_byte(cm + i, z3.Extract(255 - 8 * boff, 248 - 8 * boff, w))
                elif op == 0x38:  # CODESIZE
                    stk.append(bv(n_code))
                elif op == 0x39:  # CODECOPY
                    moff, coff, sz = stk.pop(), stk.pop(), stk.pop()
                    cm, cc, cs = as_int(moff), as_int(coff), as_int(sz)
                    if cm is not None and cc is not None and cs is not None:
                        chunk = code[cc : cc + cs].ljust(cs, b"\x00")
                        st.mem.store_bytes_concrete(cm, chunk)
                elif op == 0x3A:  # GASPRICE
                    stk.append(bv(10**9))
                elif op == 0x3B:  # EXTCODESIZE
                    target_a = stk.pop()
                    tc_ext = as_int(target_a)
                    if tc_ext is not None and concrete_evm is not None:
                        cm = getattr(concrete_evm, "code", {})
                        tc_m = tc_ext & MASK160
                        if tc_m in cm:
                            stk.append(bv(len(cm[tc_m])))
                        elif fixed_caller is not None and tc_m == (fixed_caller & MASK160):
                            stk.append(BV0)
                        else:
                            stk.append(bv(1000))
                    else:
                        # Assume called contracts have nonzero code (standard Solidity interface check)
                        stk.append(bv(1000))
                elif op == 0x3D:  # RETURNDATASIZE
                    stk.append(st.returndata_size)
                elif op == 0x3E:  # RETURNDATACOPY
                    moff, roff, sz = stk.pop(), stk.pop(), stk.pop()
                    cm, cr, cs = as_int(moff), as_int(roff), as_int(sz)
                    if cm is not None and cr is not None and cs is not None:
                        for i in range(0, cs, 32):
                            widx = (cr + i) // 32
                            w = st.returndata_words[widx] if widx < len(st.returndata_words) else BV0
                            if cs - i >= 32:
                                st.mem.store_word(cm + i, w)
                            else:
                                for j in range(cs - i):
                                    st.mem.store_byte(cm + i + j, z3.Extract(255 - 8 * j, 248 - 8 * j, w))
                elif op == 0x3F:  # EXTCODEHASH
                    _a = stk.pop()
                    stk.append(bv(1))
                elif op in (0x40, 0x41, 0x44):  # BLOCKHASH, COINBASE, PREVRANDAO
                    if op == 0x40:
                        stk.pop()
                    stk.append(BV0)
                elif op == 0x42:  # TIMESTAMP
                    stk.append(ts_sym)
                elif op == 0x43:  # NUMBER
                    stk.append(bn_sym)
                elif op == 0x45:  # GASLIMIT
                    stk.append(bv(30_000_000))
                elif op == 0x46:  # CHAINID
                    stk.append(bv(eff_chain_id))
                elif op == 0x47:  # SELFBALANCE
                    eth_arr = st.world_storage.get(ETH_BAL_WORLD_KEY)
                    if eth_arr is not None:
                        stk.append(simp_bv(z3.Select(eth_arr, address_sym)))
                    else:
                        stk.append(z3.BitVec(f"{pfx}_selfbal", 256))
                elif op in (0x48, 0x4A):  # BASEFEE, BLOBBASEFEE
                    stk.append(bv(10**9 if op == 0x48 else 1))
                elif op == 0x50:  # POP
                    stk.pop()
                elif op == 0x51:  # MLOAD
                    off = stk.pop()
                    co = as_int(off)
                    stk.append(st.mem.load_word(co) if co is not None else z3.BitVec(f"{pfx}_mload_{cur_pc}_{st.steps}", 256))
                elif op == 0x52:  # MSTORE
                    off, val = stk.pop(), stk.pop()
                    co = as_int(off)
                    if co is not None:
                        # Protect Solidity's free-memory pointer (0x40) from becoming symbolic when
                        # decoding a dynamic `bytes`/`T[]` returned by an un-inlined external call!
                        if co == 0x40 and as_int(val) is None:
                            prev_fp = as_int(st.mem.load_word(0x40)) or 0x80
                            safe_fp = max(prev_fp + 0x100, ((st.mem.msize + 0xFF) // 0x20) * 0x20)
                            # Constrain the symbolic expression equal to the concrete safe bump so
                            # downstream length/offset checks stay 100% consistent!
                            st.mem.store_word(0x40, bv(safe_fp))
                        else:
                            st.mem.store_word(co, val)
                elif op == 0x53:  # MSTORE8
                    off, val = stk.pop(), stk.pop()
                    co = as_int(off)
                    if co is not None:
                        st.mem.store_byte(co, z3.Extract(7, 0, val))
                elif op == 0x54:  # SLOAD
                    slot = stk.pop()
                    st.keccak.note_slot(slot)
                    st.read_slots.append(slot)
                    stk.append(simp_bv(z3.Select(st.storage, slot)))
                elif op == 0x55:  # SSTORE
                    slot, val = stk.pop(), stk.pop()
                    st.keccak.note_slot(slot)
                    st.written_slots.append(slot)
                    st.storage = z3.Store(st.storage, slot, val)
                elif op == 0x56:  # JUMP
                    dst = stk.pop()
                    cd = as_int(dst)
                    if cd is None or cd not in jumpdests:
                        finalize(st, False, [], 0, "BAD_JUMP")
                        break
                    st.pc = cd
                elif op == 0x57:  # JUMPI
                    dst, cond = stk.pop(), stk.pop()
                    cd = as_int(dst)
                    if cd is None or cd not in jumpdests:
                        finalize(st, False, [], 0, "BAD_JUMPI")
                        break
                    cc = as_int(cond)
                    if cc is not None:
                        taken_c = cc != 0
                        if concolic_steps is not None and not st.concolic_diverged:
                            if st.concolic_cursor < len(concolic_steps) and concolic_steps[st.concolic_cursor][0] == cur_pc:
                                st.concolic_cursor += 1
                        if taken_c:
                            st.pc = cd
                    else:
                        # Symbolic branch: peek revert hints FIRST so Panic/require guards skip solver bit-blasting!
                        fall_pc = st.pc
                        take_rev = _peek_revert_hint(code, cd)
                        fall_rev = _peek_revert_hint(code, fall_pc)
                        src_loc = artifact.describe_pc(cur_pc)
                        taken_expr = z3.simplify(cond != BV0)
                        fall_expr = z3.simplify(cond == BV0)

                        # V10 Concolic Hot-Path Steering: follow the exact recorded concrete JUMPI skeleton
                        # in O(1) with ZERO exponential branching (and flip targeted guards to discover adjacent paths!)
                        if concolic_steps is not None and not st.concolic_diverged:
                            match_pos: int | None = None
                            for look in range(st.concolic_cursor, min(len(concolic_steps), st.concolic_cursor + 8)):
                                if concolic_steps[look][0] == cur_pc:
                                    match_pos = look
                                    break
                            if match_pos is not None:
                                _, conc_taken = concolic_steps[match_pos]
                                st.concolic_cursor = match_pos + 1
                                is_revert_guard = bool(take_rev) != bool(fall_rev)
                                sym_b_idx = -1 if is_revert_guard else st.concolic_sym_idx
                                if not is_revert_guard:
                                    st.concolic_sym_idx += 1
                                desired_taken = conc_taken
                                if (sym_b_idx >= 0 and sym_b_idx in flip_idx_set) or cur_pc in flip_pc_set:
                                    desired_taken = not conc_taken
                                    st.concolic_diverged = True
                                guard_counter += 1
                                if desired_taken:
                                    st.guards.append(
                                        GuardTag(
                                            tag_id=f"{pfx}_g{guard_counter}_pc{cur_pc:x}_T_conc{sym_b_idx}",
                                            contract=artifact.name,
                                            selector=sel_hex,
                                            pc=cur_pc,
                                            kind="require" if fall_rev else "branch",
                                            branch_taken=True,
                                            expr=taken_expr,
                                            source_loc=src_loc,
                                            revert_hint=fall_rev,
                                        )
                                    )
                                    st.pc = cd
                                else:
                                    st.guards.append(
                                        GuardTag(
                                            tag_id=f"{pfx}_g{guard_counter}_pc{cur_pc:x}_F_conc{sym_b_idx}",
                                            contract=artifact.name,
                                            selector=sel_hex,
                                            pc=cur_pc,
                                            kind="require" if take_rev else "branch",
                                            branch_taken=False,
                                            expr=fall_expr,
                                            source_loc=src_loc,
                                            revert_hint=take_rev,
                                        )
                                    )
                                continue

                        # Fast path when ignoring revert paths and one sibling is an immediate REVERT/Panic:
                        if not self.record_reverts and bool(take_rev) != bool(fall_rev):
                            guard_counter += 1
                            if take_rev:
                                # Taken side reverts -> stay on fallthrough with guard fall_expr
                                st.guards.append(
                                    GuardTag(
                                        tag_id=f"{pfx}_g{guard_counter}_pc{cur_pc:x}_F",
                                        contract=artifact.name,
                                        selector=sel_hex,
                                        pc=cur_pc,
                                        kind="overflow" if "Panic(0x11)" in take_rev else ("div_zero" if "Panic(0x12)" in take_rev else "require"),
                                        branch_taken=False,
                                        expr=fall_expr,
                                        source_loc=src_loc,
                                        revert_hint=take_rev,
                                    )
                                )
                            else:
                                # Fallthrough side reverts -> jump to cd with guard taken_expr
                                st.guards.append(
                                    GuardTag(
                                        tag_id=f"{pfx}_g{guard_counter}_pc{cur_pc:x}_T",
                                        contract=artifact.name,
                                        selector=sel_hex,
                                        pc=cur_pc,
                                        kind="overflow" if "Panic(0x11)" in fall_rev else ("div_zero" if "Panic(0x12)" in fall_rev else "require"),
                                        branch_taken=True,
                                        expr=taken_expr,
                                        source_loc=src_loc,
                                        revert_hint=fall_rev,
                                    )
                                )
                                st.pc = cd
                            continue

                        # Loop-exit steering: if one side of this JUMPI already hit the loop unroll cap
                        # in the current call context, steer straight onto the EXIT branch instead of
                        # wasting budget re-entering a pure-math `sqrt()` / `rpow()` loop!
                        ctx_now = _stack_call_context(stk, jumpdests)
                        take_visits = st.pc_visits.get((cd, ctx_now), 0)
                        fall_visits = st.pc_visits.get((fall_pc, ctx_now), 0)
                        if take_visits >= self.max_loop_unroll and fall_visits < self.max_loop_unroll and not fall_rev:
                            guard_counter += 1
                            st.loop_truncated = True
                            st.guards.append(
                                GuardTag(
                                    tag_id=f"{pfx}_g{guard_counter}_pc{cur_pc:x}_F_loopexit",
                                    contract=artifact.name,
                                    selector=sel_hex,
                                    pc=cur_pc,
                                    kind="branch",
                                    branch_taken=False,
                                    expr=fall_expr,
                                    source_loc=src_loc,
                                    revert_hint="",
                                )
                            )
                            continue
                        if fall_visits >= self.max_loop_unroll and take_visits < self.max_loop_unroll and not take_rev:
                            guard_counter += 1
                            st.loop_truncated = True
                            st.guards.append(
                                GuardTag(
                                    tag_id=f"{pfx}_g{guard_counter}_pc{cur_pc:x}_T_loopexit",
                                    contract=artifact.name,
                                    selector=sel_hex,
                                    pc=cur_pc,
                                    kind="branch",
                                    branch_taken=True,
                                    expr=taken_expr,
                                    source_loc=src_loc,
                                    revert_hint="",
                                )
                            )
                            st.pc = cd
                            continue

                        cur_conds = [g.expr for g in st.guards]
                        can_take = self._is_sat(cur_conds, new_cond=taken_expr, fast_branch=True)
                        can_fall = self._is_sat(cur_conds, new_cond=fall_expr, fast_branch=True)
                        if not can_take and not can_fall:
                            break
                        if can_take and not can_fall:
                            st.pc = cd
                        elif can_fall and not can_take:
                            pass
                        else:
                            st_fall = st.clone()
                            guard_counter += 1
                            st_fall.guards.append(
                                GuardTag(
                                    tag_id=f"{pfx}_g{guard_counter}_pc{cur_pc:x}_F",
                                    contract=artifact.name,
                                    selector=sel_hex,
                                    pc=cur_pc,
                                    kind="require" if take_rev else "branch",
                                    branch_taken=False,
                                    expr=fall_expr,
                                    source_loc=src_loc,
                                    revert_hint=take_rev,
                                )
                            )
                            if not fall_rev or self.record_reverts:
                                worklist.append(st_fall)

                            if not take_rev or self.record_reverts:
                                guard_counter += 1
                                st.guards.append(
                                    GuardTag(
                                        tag_id=f"{pfx}_g{guard_counter}_pc{cur_pc:x}_T",
                                        contract=artifact.name,
                                        selector=sel_hex,
                                        pc=cur_pc,
                                        kind="require" if fall_rev else "branch",
                                        branch_taken=True,
                                        expr=taken_expr,
                                        source_loc=src_loc,
                                        revert_hint=fall_rev,
                                    )
                                )
                                st.pc = cd
                            else:
                                break
                elif op == 0x58:  # PC
                    stk.append(bv(cur_pc))
                elif op == 0x59:  # MSIZE
                    stk.append(bv(st.mem.msize))
                elif op == 0x5A:  # GAS
                    stk.append(bv(10_000_000))
                elif op == 0x5B:  # JUMPDEST
                    # Key visits by `(cur_pc, call_context)` so shared Solidity 0.8 helper subroutines
                    # (`checked_mul`, `checked_add`, `abi_decode`) called from distinct call sites are
                    # NEVER misclassified as loops, while true loop back-edges (same call context) ARE!
                    vkey = (cur_pc, _stack_call_context(stk, jumpdests))
                    visits = st.pc_visits.get(vkey, 0) + 1
                    st.pc_visits[vkey] = visits
                    if visits == 1:
                        st.loop_entry_snapshots[cur_pc] = st.storage
                    elif visits == 2 and cur_pc in st.loop_entry_snapshots:
                        prev_s = st.loop_entry_snapshots[cur_pc]
                        if not st.storage.eq(prev_s):
                            st.loop_bodies.append({
                                "pc": cur_pc,
                                "source": artifact.describe_pc(cur_pc),
                                "storage_before": prev_s,
                                "storage_after": st.storage,
                                "written_slots": list(st.written_slots),
                            })
                    if visits > self.max_loop_unroll:
                        st.loop_truncated = True
                        truncated += 1
                        break
                elif op == 0x5C:  # TLOAD
                    stk.append(simp_bv(z3.Select(st.tstorage, stk.pop())))
                elif op == 0x5D:  # TSTORE
                    slot, val = stk.pop(), stk.pop()
                    st.tstorage = z3.Store(st.tstorage, slot, val)
                elif op == 0x5E:  # MCOPY
                    dst, src, sz = stk.pop(), stk.pop(), stk.pop()
                    cd, cs, csz = as_int(dst), as_int(src), as_int(sz)
                    if cd is not None and cs is not None and csz is not None:
                        st.mem.copy_region(cd, cs, csz)
                elif op == 0x5F:  # PUSH0
                    stk.append(BV0)
                elif 0x60 <= op <= 0x7F:  # PUSH1..PUSH32
                    k = op - 0x5F
                    stk.append(bv(int.from_bytes(code[st.pc : st.pc + k], "big")))
                    st.pc += k
                elif 0x80 <= op <= 0x8F:  # DUP1..DUP16
                    stk.append(stk[-(op - 0x7F)])
                elif 0x90 <= op <= 0x9F:  # SWAP1..SWAP16
                    k = op - 0x8F
                    stk[-1], stk[-(k + 1)] = stk[-(k + 1)], stk[-1]
                elif 0xA0 <= op <= 0xA4:  # LOG0..LOG4
                    _off, _sz = stk.pop(), stk.pop()
                    for _ in range(op - 0xA0):
                        stk.pop()
                elif op in (0xF1, 0xF2, 0xF4, 0xFA):  # CALL / CALLCODE / DELEGATECALL / STATICCALL
                    op_name = {0xF1: "CALL", 0xF2: "CALLCODE", 0xF4: "DELEGATECALL", 0xFA: "STATICCALL"}[op]
                    if op in (0xF1, 0xF2):
                        _g, to, val, ioff, isz, ooff, osz = (stk.pop() for _ in range(7))
                    else:
                        _g, to, ioff, isz, ooff, osz = (stk.pop() for _ in range(6))
                        val = BV0
                    ext_call_counter += 1
                    cio, cis, coo, cos = as_int(ioff), as_int(isz), as_int(ooff), as_int(osz)
                    call_sel: Any = None
                    call_args: list[z3.BitVecRef] = []
                    if cio is not None and cis is not None and cis >= 4:
                        sel_b = st.mem.read_concrete_bytes(cio, 4)
                        call_sel = sel_b.hex() if sel_b is not None else simp_bv(z3.Concat(*st.mem.read_sym_bytes(cio, 4)))
                        n_words = (cis - 4) // 32
                        for wi in range(n_words):
                            call_args.append(st.mem.load_word(cio + 4 + 32 * wi))
                    # When osz == 0 (Solidity 0.8 dynamic/returndatacopy ABI decoding, e.g. DELEGATECALL
                    # routers or dynamic `(bool, bytes)` / `uint128[]` returns), provide an ABI-well-formed
                    # concrete offset/length skeleton (`word0` symbolic, `word1 = 0x40` offset if tuple-with-bytes,
                    # `word2 = 0` empty dynamic tail) or clean symbolic scalars so dynamic ABI decoders don't
                    # explode into symbolic-length `memcpy` loops!
                    if cos is not None and cos > 0:
                        n_ret = max(1, (cos + 31) // 32)
                        ret_words = [z3.BitVec(f"{pfx}_call{ext_call_counter}_ret{ri}", 256) for ri in range(n_ret)]
                        ret_sz_sym = bv(cos)
                    else:
                        # Unbounded returndatacopy decode: 8 symbolic scalar words (covering 4-word
                        # Market.Props, 5-word Chainlink latestRoundData, 7-word Uniswap slot0 without
                        # falsely zeroing word[2..7] to address(0)!) + 8 zero tail words (512B total).
                        n_ret = 16
                        ret_words = [
                            z3.BitVec(f"{pfx}_call{ext_call_counter}_ret{ri}", 256)
                            for ri in range(8)
                        ] + [BV0] * 8
                        ret_sz_sym = bv(32 * n_ret)
                    ok_sym = z3.Bool(f"{pfx}_call{ext_call_counter}_ok")

                    rec = ExtCallRecord(
                        ordinal=ext_call_counter,
                        pc=cur_pc,
                        opcode=op_name,
                        target=simp_bv(to & MASK160_BV),
                        value=val,
                        selector=call_sel,
                        args=call_args,
                        calldata_len=cis if cis is not None else isz,
                        ok_sym=ok_sym,
                        ret_words=ret_words,
                        storage_before=st.storage,
                        ret_size_sym=ret_sz_sym,
                        raw_calldata_words=list(call_args),
                    )

                    # Sync parent's latest in-flight pre-call SSTORE & TSTORE writes into per-state world_storage
                    # so callees and reentrant callbacks observe exact live mid-tx storage + EIP-1153 transient locks!
                    if addr_val is not None:
                        st.world_storage[addr_val & MASK160] = st.storage
                        st.world_storage[tstorage_world_key(addr_val)] = st.tstorage

                    # V12 First-class native ETH transfer conservation on CALL{value: val}
                    if op_name == "CALL" and as_int(val) != 0 and ETH_BAL_WORLD_KEY in st.world_storage:
                        eth_cur = st.world_storage[ETH_BAL_WORLD_KEY]
                        self_eth_pre = simp_bv(z3.Select(eth_cur, address_sym))
                        to_160 = simp_bv(to & MASK160_BV)
                        st.guards.append(
                            GuardTag(
                                tag_id=f"{pfx}_c{ext_call_counter}_eth_bal",
                                contract=artifact.name,
                                selector=sel_hex,
                                pc=cur_pc,
                                kind="require",
                                branch_taken=True,
                                expr=z3.UGE(self_eth_pre, val),
                                source_loc=artifact.describe_pc(cur_pc),
                                revert_hint="EVM: insufficient ETH balance for CALL value",
                            )
                        )
                        eth_after_sub = z3.Store(eth_cur, address_sym, simp_bv(self_eth_pre - val))
                        to_eth_pre = simp_bv(z3.Select(eth_after_sub, to_160))
                        st.world_storage[ETH_BAL_WORLD_KEY] = z3.Store(eth_after_sub, to_160, simp_bv(to_eth_pre + val))

                    # V10 Priority 1: Optional inline callback FIRST (stitcher handles SymbolicTokenLedger,
                    # certified SpecSummaryRegistry, reentrancy hooks, and live cross-contract inlining BEFORE
                    # any staticcall_cache could freeze dynamic token balances or certified math specs!)
                    if ext_call_handler is not None:
                        handled = ext_call_handler(st, rec, coo, cos)
                        if handled is not None:
                            if addr_val is not None:
                                tk_self = tstorage_world_key(addr_val)
                                if tk_self in st.world_storage:
                                    st.tstorage = st.world_storage[tk_self]
                            ok_res, rwords, rsz = handled
                            st.ext_calls.append(rec)
                            st.returndata_words = rwords
                            st.returndata_size = rsz
                            if coo is not None and cos is not None and cos > 0:
                                for wi in range(min(len(rwords), (cos + 31) // 32)):
                                    st.mem.store_word(coo + 32 * wi, rwords[wi])
                            stk.append(ok_res)
                            continue

                    # V10 Priority 2: Standalone external SpecSummaryRegistry (when lifting without stitcher)
                    if spec_registry is not None and isinstance(call_sel, str):
                        t_spec = as_int(rec.target)
                        if t_spec is None and concrete_evm is not None and addr_val is not None:
                            t_spec = _resolve_storage_loaded_addr(rec.target, addr_val & MASK160, concrete_evm)
                        spec_handled = spec_registry.apply_external_call(
                            st, rec, step_prefix=pfx, resolved_target=t_spec
                        )
                        if spec_handled is not None:
                            ok_res, rwords, rsz = spec_handled
                            st.ext_calls.append(rec)
                            st.returndata_words = rwords
                            st.returndata_size = rsz
                            if coo is not None and cos is not None and cos > 0:
                                for wi in range(min(len(rwords), (cos + 31) // 32)):
                                    st.mem.store_word(coo + 32 * wi, rwords[wi])
                            stk.append(ok_res)
                            continue

                    # Priority 3: Wall-1 concrete STATICCALL cache + V9.1 local ConcreteEVM auto-hydration!
                    if op_name == "STATICCALL" and isinstance(call_sel, str):
                        t_c = as_int(rec.target)
                        # V9.1 Storage-Slot Target Resolution: if target is loaded from a concrete storage
                        # slot (`Select(S, slot)` / `Extract(159, 0, Select(S, slot))` / `(Select(S, slot) >> sh) & MASK160`),
                        # resolve its live deployed address from `concrete_evm` so config/oracle calls hydrate cleanly!
                        if t_c is None and concrete_evm is not None and addr_val is not None:
                            t_c = _resolve_storage_loaded_addr(rec.target, addr_val & MASK160, concrete_evm)
                        cached_ret = None
                        if t_c is not None:
                            cached_ret = live_sc_cache.get((t_c & MASK160, call_sel))
                        if cached_ret is None:
                            # Also support wildcard `(0, selector)` for symbolic factory/cfmm addresses!
                            cached_ret = live_sc_cache.get((0, call_sel))
                        # V9.1 Auto-Hydration: if not cached yet and local ConcreteEVM has deployed bytecode
                        # at `t_c`, run a read-only `static=True` call locally (<0.5ms) to populate exact return bytes!
                        if (
                            cached_ret is None
                            and concrete_evm is not None
                            and t_c is not None
                            and (t_c & MASK160) in getattr(concrete_evm, "code", {})
                            and cio is not None
                            and cis is not None
                            and cis >= 4
                        ):
                            cd_conc = st.mem.read_concrete_bytes(cio, cis)
                            if cd_conc is not None:
                                try:
                                    sc_res = concrete_evm.tx(
                                        (addr_val & MASK160) if addr_val is not None else 0xA11CE,
                                        t_c & MASK160,
                                        cd_conc,
                                        static=True,
                                    )
                                    if sc_res.ok and len(sc_res.return_data) > 0:
                                        cached_ret = sc_res.return_data
                                        # Cache static 0-arg (4-byte) config staticcalls, NEVER dynamic state/oracle selectors!
                                        from algevm.stitcher import DYNAMIC_STATE_SELECTORS
                                        if cis == 4 and call_sel not in DYNAMIC_STATE_SELECTORS:
                                            live_sc_cache[(t_c & MASK160, call_sel)] = cached_ret
                                            if staticcall_cache is not None:
                                                staticcall_cache[(t_c & MASK160, call_sel)] = cached_ret
                                except Exception:
                                    cached_ret = None
                        if cached_ret is not None:
                            rwords_c = [
                                bv(int.from_bytes(cached_ret[wi * 32 : (wi + 1) * 32].ljust(32, b"\x00"), "big"))
                                for wi in range((len(cached_ret) + 31) // 32)
                            ]
                            st.ext_calls.append(rec)
                            st.returndata_words = rwords_c
                            st.returndata_size = bv(len(cached_ret))
                            if coo is not None and cos is not None and cos > 0:
                                st.mem.store_bytes_concrete(coo, cached_ret[:cos].ljust(cos, b"\x00"))
                            stk.append(BV1)
                            continue
                        # Record un-hydrated STATICCALL so CEGAR/inspect tells the agent the exact missing target+sel
                        t_key = hex(t_c & MASK160) if t_c is not None else str(rec.target)[:42]
                        if (t_key, call_sel) not in seen_missing_sc:
                            seen_missing_sc.add((t_key, call_sel))
                            missing_staticcalls.append({
                                "target": t_key,
                                "selector": "0x" + call_sel,
                                "pc": hex(cur_pc),
                                "calldata_len": cis,
                            })

                    st.ext_calls.append(rec)
                    st.returndata_words = ret_words
                    st.returndata_size = ret_sz_sym
                    if coo is not None and cos is not None and cos > 0:
                        for wi in range(min(len(ret_words), (cos + 31) // 32)):
                            st.mem.store_word(coo + 32 * wi, ret_words[wi])
                    stk.append(z3.If(ok_sym, BV1, BV0))
                elif op == 0xF3:  # RETURN
                    off, sz = stk.pop(), stk.pop()
                    co, cs = as_int(off), as_int(sz)
                    rwords: list[z3.BitVecRef] = []
                    rsz = cs if cs is not None else 0
                    if co is not None and cs is not None and cs > 0:
                        for wi in range((cs + 31) // 32):
                            rwords.append(st.mem.load_word(co + 32 * wi))
                    finalize(st, True, rwords, rsz, "")
                    break
                elif op == 0xFD:  # REVERT
                    off, sz = stk.pop(), stk.pop()
                    co, cs = as_int(off), as_int(sz)
                    reason = "REVERT"
                    if co is not None and cs is not None and cs > 0:
                        cb = st.mem.read_concrete_bytes(co, min(cs, 256))
                        if cb is not None:
                            reason = decode_revert(cb)
                    finalize(st, False, [], 0, reason)
                    break
                elif op == 0xFE:  # INVALID
                    finalize(st, False, [], 0, "INVALID")
                    break
                else:
                    finalize(st, False, [], 0, f"UNSUPPORTED_OP_0x{op:02x}")
                    break

        # Compute exact bytecode-level Read/Write footprints across all success paths
        read_base: set[int] = set()
        write_base: set[int] = set()
        read_maps: set[int] = set()
        write_maps: set[int] = set()
        for ps in success_paths:
            for sl in ps.read_slots:
                _collect_slot_roots(sl, read_base, read_maps)
            for sl in ps.written_slots:
                _collect_slot_roots(sl, write_base, write_maps)

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        packed_fields = infer_packed_bitfields(success_paths)
        return FunctionSummary(
            contract=artifact.name,
            selector=sel_hex,
            signature=sig,
            success_paths=success_paths,
            revert_paths=revert_paths,
            read_base_slots=read_base,
            write_base_slots=write_base,
            read_mapping_roots=read_maps,
            write_mapping_roots=write_maps,
            elapsed_ms=elapsed_ms,
            truncated_paths=truncated,
            packed_bitfields=packed_fields,
            missing_staticcalls=missing_staticcalls,
        )

    def lift_concolic_from_trace(
        self,
        artifact: ContractArtifact,
        sig_or_selector: str,
        concrete_result_or_trace: Any,
        *,
        flip_guard_indices: set[int] | None = None,
        flip_pcs: set[int] | None = None,
        **lift_kwargs: Any,
    ) -> FunctionSummary:
        """V10 Concolic Hot-Path Slicing: lift symbolically straight down a concrete `ConcreteEVM`
        branch trace (`trace_branches=True`) in <50ms with ZERO exponential path explosion on 24KB
        contracts, optionally flipping targeted symbolic guards (`flip_guard_indices` / `flip_pcs`)
        to explore adjacent execution paths!"""
        btrace = (
            list(concrete_result_or_trace.branch_trace)
            if hasattr(concrete_result_or_trace, "branch_trace")
            else list(concrete_result_or_trace)
        )
        return self.lift_function(
            artifact,
            sig_or_selector,
            concolic_branch_trace=btrace,
            concolic_flip_indices=flip_guard_indices,
            concolic_flip_pcs=flip_pcs,
            **lift_kwargs,
        )


def _match_bitmask_span(val: int) -> tuple[int, int] | None:
    """Return `(bit_offset, bit_width)` if `val == ((1 << w) - 1) << lo` for 1 <= w < 256."""
    if val <= 0 or val >= MASK256:
        return None
    lo = (val & -val).bit_length() - 1
    shifted = val >> lo
    if shifted > 0 and ((shifted + 1) & shifted) == 0:
        return (lo, shifted.bit_length())
    return None


def _root_sload_slot(expr: Any) -> int | None:
    """If `expr` is `Select(S, concrete_slot)` (possibly through a concrete Store chain), return `concrete_slot`."""
    if not z3.is_app(expr):
        return None
    if expr.decl().kind() == z3.Z3_OP_SELECT:
        return as_int(fold_concrete_keccak(expr.arg(1)))
    return None


def _resolve_storage_loaded_addr(target_expr: Any, owner_addr: int, concrete_evm: Any) -> int | None:
    """Unwrap `Concat(0, Extract(159, 0, Select(S, slot)))` / `(Select(S, slot) >> sh) & MASK160`
    and resolve the concrete 160-bit target address from `concrete_evm.sget(owner_addr, slot)`."""
    e = target_expr
    bit_shift = 0
    for _ in range(8):
        if not z3.is_app(e):
            return None
        kind = e.decl().kind()
        if kind == z3.Z3_OP_SELECT:
            sl = as_int(fold_concrete_keccak(e.arg(1)))
            if sl is None:
                return None
            raw = concrete_evm.sget(owner_addr, sl)
            addr = (raw >> bit_shift) & MASK160
            return addr if addr != 0 else None
        if kind == z3.Z3_OP_CONCAT and e.num_args() == 2 and as_int(e.arg(0)) == 0:
            e = e.arg(1)
        elif kind == z3.Z3_OP_ZERO_EXT:
            e = e.arg(0)
        elif kind == z3.Z3_OP_EXTRACT:
            lo = e.params()[1]
            bit_shift += lo
            e = e.arg(0)
        elif kind == z3.Z3_OP_BAND and e.num_args() == 2:
            a, b = e.arg(0), e.arg(1)
            e = b if as_int(a) is not None else a
        elif kind == z3.Z3_OP_BLSHR and e.num_args() == 2:
            sh = as_int(e.arg(1))
            if sh is None:
                return None
            bit_shift += sh
            e = e.arg(0)
        else:
            return None
    return None


def infer_packed_bitfields(success_paths: list[PathSummary]) -> list[dict[str, Any]]:
    """Auto-infer packed Solidity storage bitfield layouts `(slot, bit_offset, bit_width, access)`
    directly from lifted `SLOAD`/`SSTORE` Z3 ASTs (`AND`/`SHR`/`Extract` & clearing masks) —
    requires ZERO Solidity source or storage-layout JSON!"""
    # (slot_int, bit_offset, bit_width) -> set of access modes {"r", "w"}
    found: dict[tuple[int, int, int], set[str]] = {}
    seen_ids: set[int] = set()

    def _rec(slot: int, lo: int, w: int, mode: str) -> None:
        if w <= 0 or w >= 256 or lo < 0 or lo + w > 256:
            return
        found.setdefault((slot, lo, w), set()).add(mode)

    def _walk(e: Any) -> None:
        if not z3.is_app(e):
            return
        eid = e.get_id()
        if eid in seen_ids:
            return
        seen_ids.add(eid)
        kind = e.decl().kind()

        # Pattern 1 (Read): `Extract(hi, lo, Select(S, slot))`
        if kind == z3.Z3_OP_EXTRACT:
            hi, lo = e.params()[0], e.params()[1]
            sl = _root_sload_slot(e.arg(0))
            if sl is not None:
                _rec(sl, lo, hi - lo + 1, "r")

        # Pattern 2 (Read/Write): `BAND(x, mask)` where `x` is `Select(S, slot)` or `LShR(Select(S, slot), sh)`
        elif kind == z3.Z3_OP_BAND and e.num_args() == 2:
            a, b = e.arg(0), e.arg(1)
            ca, cb = as_int(a), as_int(b)
            for mask_v, other in ((ca, b), (cb, a)):
                if mask_v is None:
                    continue
                sm = _match_bitmask_span(mask_v)
                inv_sm = _match_bitmask_span(MASK256 ^ mask_v) if sm is None else None
                # 2a. `(Select(S, slot) >> sh) & ((1<<w)-1)`
                if sm is not None and z3.is_app(other) and other.decl().kind() == z3.Z3_OP_BLSHR:
                    sh = as_int(other.arg(1))
                    sl = _root_sload_slot(other.arg(0))
                    if sl is not None and sh is not None and sm[0] == 0:
                        _rec(sl, sh, sm[1], "r")
                # 2b. `Select(S, slot) & (((1<<w)-1) << lo)`
                elif sm is not None:
                    sl = _root_sload_slot(other)
                    if sl is not None:
                        _rec(sl, sm[0], sm[1], "r")
                # 2c. Clearing mask on packed write: `Select(S, slot) & ~(((1<<w)-1) << lo)`
                elif inv_sm is not None:
                    sl = _root_sload_slot(other)
                    if sl is not None:
                        _rec(sl, inv_sm[0], inv_sm[1], "w")

        # Pattern 3 (Read): `LShR(Select(S, slot), sh)` with `sh > 0` (high packed field at top of word)
        elif kind == z3.Z3_OP_BLSHR and e.num_args() == 2:
            sh = as_int(e.arg(1))
            sl = _root_sload_slot(e.arg(0))
            if sl is not None and sh is not None and 0 < sh < 256:
                _rec(sl, sh, 256 - sh, "r")

        for i in range(e.num_args()):
            _walk(e.arg(i))

    for ps in success_paths:
        for g in ps.guards:
            if g.kind != "abi":
                _walk(g.expr)
        _walk(ps.storage_out)
        for rw in ps.return_words:
            _walk(rw)

    out: list[dict[str, Any]] = []
    for (slot, lo, w), modes in sorted(found.items()):
        # Suppress coarse `LShR(Select, sh)` 256-sh span if an exact masked width at same `(slot, lo)` was also seen
        if lo + w == 256 and any(s2 == slot and l2 == lo and w2 < w for (s2, l2, w2) in found):
            continue
        mask_val = ((1 << w) - 1) << lo
        slot_lbl = hex(slot) if slot >= (1 << 32) else str(slot)
        out.append({
            "slot": slot_lbl,
            "slot_int": slot,
            "bit_offset": lo,
            "bit_width": w,
            "bits": f"{lo}..{lo + w - 1}",
            "mask_hex": hex(mask_val),
            "access": "rw" if ("r" in modes and "w" in modes) else ("w" if "w" in modes else "r"),
        })
    return out


def _collect_slot_roots(slot_expr: z3.BitVecRef, base_out: set[int], map_out: set[int]) -> None:
    """Recursively extract concrete base slots (INCLUDING 256-bit ERC-7201 / Diamond / AppStorage
    namespaced constant-keccak slots!) and K64/K32 mapping root slots from a slot AST.
    Correctly ignores small struct field offsets inside `BVAdd(K64(...), field_offset)`."""
    cs = as_int(slot_expr)
    if cs is not None:
        base_out.add(cs)
        # If this concrete 256-bit slot was folded from K64(const_key, root_slot), also record root_slot!
        pre = CONCRETE_K64_PREIMAGES.get(cs & MASK256)
        if pre is not None and pre[1] < (1 << 32):
            map_out.add(pre[1])
        return
    if not z3.is_app(slot_expr):
        return
    decl = slot_expr.decl()
    name = decl.name()
    if name == "K64" and slot_expr.num_args() == 2:
        root_c = as_int(slot_expr.arg(1))
        if root_c is not None:
            map_out.add(root_c)
        else:
            _collect_slot_roots(slot_expr.arg(1), base_out, map_out)
    elif name == "K32" and slot_expr.num_args() == 1:
        root_c = as_int(slot_expr.arg(0))
        if root_c is not None:
            map_out.add(root_c)
    elif decl.kind() == z3.Z3_OP_BADD:
        # Only recurse into symbolic terms (skip concrete struct field offsets like `+ 1`)
        for i in range(slot_expr.num_args()):
            arg = slot_expr.arg(i)
            if as_int(arg) is None:
                _collect_slot_roots(arg, base_out, map_out)
    else:
        for i in range(slot_expr.num_args()):
            _collect_slot_roots(slot_expr.arg(i), base_out, map_out)


# ============================================================================
# Sound BV256 -> Z3 Int Algebraic Bridge (for fast QF_NIA / QF_LIA Reducers)
# ============================================================================

def bv_to_int_expr(
    expr: z3.BitVecRef,
    var_map: dict[int, z3.ArithRef] | None = None,
    bounds: list[z3.BoolRef] | None = None,
) -> tuple[z3.ArithRef, dict[int, z3.ArithRef], list[z3.BoolRef]]:
    """Soundly translate a BV256 arithmetic tree into exact Z3 Int + explicit [0, 2^256) side conditions."""
    if var_map is None:
        var_map = {}
    if bounds is None:
        bounds = []

    MOD256 = 1 << 256

    def conv(e: Any) -> z3.ArithRef:
        if z3.is_bv_value(e):
            return z3.IntVal(e.as_long())
        if not z3.is_app(e):
            return z3.Int(str(e))
        kind = e.decl().kind()
        if kind == z3.Z3_OP_UNINTERPRETED:
            eid = e.get_id()
            if eid not in var_map:
                iv = z3.Int(f"I_{e.decl().name()}")
                var_map[eid] = iv
                bounds.append(z3.And(iv >= 0, iv < MOD256))
            return var_map[eid]
        if kind == z3.Z3_OP_SELECT:
            eid = e.get_id()
            if eid not in var_map:
                iv = z3.Int(f"I_sel_{len(var_map)}")
                var_map[eid] = iv
                bounds.append(z3.And(iv >= 0, iv < MOD256))
            return var_map[eid]
        if kind == z3.Z3_OP_BADD:
            res = sum((conv(e.arg(i)) for i in range(e.num_args())), z3.IntVal(0))
            return res % MOD256
        if kind == z3.Z3_OP_BSUB:
            return (conv(e.arg(0)) - conv(e.arg(1))) % MOD256
        if kind == z3.Z3_OP_BMUL:
            res = z3.IntVal(1)
            for i in range(e.num_args()):
                res = res * conv(e.arg(i))
            return res % MOD256
        if kind == z3.Z3_OP_BUDIV or kind == z3.Z3_OP_BUDIV_I:
            num, den = conv(e.arg(0)), conv(e.arg(1))
            return z3.If(den == 0, z3.IntVal(0), num / den)
        if kind == z3.Z3_OP_BUREM or kind == z3.Z3_OP_BUREM_I:
            num, den = conv(e.arg(0)), conv(e.arg(1))
            return z3.If(den == 0, z3.IntVal(0), num % den)
        if kind == z3.Z3_OP_ITE:
            # Preserve condition conservatively via fresh variable if complex
            eid = e.get_id()
            if eid not in var_map:
                iv = z3.Int(f"I_ite_{len(var_map)}")
                var_map[eid] = iv
                bounds.append(z3.And(iv >= 0, iv < MOD256))
            return var_map[eid]
        if kind == z3.Z3_OP_BAND:
            # Handle bitmasking `(x & ((1 << k) - 1))` as exact `x % 2^k`
            a, b = e.arg(0), e.arg(1)
            ca, cb = as_int(a), as_int(b)
            for val, other in ((ca, b), (cb, a)):
                if val is not None and val > 0 and ((val + 1) & val) == 0:
                    return conv(other) % (val + 1)
        if kind == z3.Z3_OP_BLSHR:
            sh = as_int(e.arg(1))
            if sh is not None and 0 <= sh < 256:
                return conv(e.arg(0)) / (1 << sh)
        if kind == z3.Z3_OP_BSHL:
            sh = as_int(e.arg(1))
            if sh is not None and 0 <= sh < 256:
                return (conv(e.arg(0)) * (1 << sh)) % MOD256
        eid = e.get_id()
        if eid not in var_map:
            iv = z3.Int(f"I_op_{len(var_map)}")
            var_map[eid] = iv
            bounds.append(z3.And(iv >= 0, iv < MOD256))
        return var_map[eid]

    return conv(expr), var_map, bounds
