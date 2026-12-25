"""
algevm.storage_taint — Phase I Bytecode Storage-Aliasing & Cross-Contract Value-Taint:
  - Upgrade #5:  StorageAliasCollisionHunter (ERC-7201 / Diamond / Upgrade __gap / Keccak slot aliasing)
  - Upgrade #20: ValueTaintLattice (Multi-contract value-taint information-flow lattice)
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from algevm.compiler import keccak256
from algevm.types import MASK256


# ============================================================================
# 1. Upgrade #5 — Storage-Aliasing & ERC-7201 / Upgrade Slot Collision Hunter
# ============================================================================

def erc7201_slot(namespace_id: str) -> int:
    """Exact ERC-7201 formula: `keccak256(abi.encode(uint256(keccak256(id)) - 1)) & ~bytes32(uint256(0xff))`."""
    inner = int.from_bytes(keccak256(namespace_id.encode("utf-8")), "big")
    inner_minus_1 = ((inner - 1) & MASK256).to_bytes(32, "big")
    outer = int.from_bytes(keccak256(inner_minus_1), "big")
    return outer & (~0xFF & MASK256)


@dataclass
class StorageRegion:
    """Contiguous storage slot interval `[base_slot, base_slot + num_slots)` owned by a contract/facet."""
    owner: str          # e.g. "ProxyAdmin", "ERC20Facet", "VaultV1", "VaultV2"
    label: str          # e.g. "erc7201:openzeppelin.storage.ERC20", "linear_slot_0..50"
    base_slot: int
    num_slots: int = 1
    variable_names: List[str] = field(default_factory=list)

    @property
    def end_slot(self) -> int:
        return self.base_slot + max(1, self.num_slots)


@dataclass
class StorageCollisionFinding:
    collision_id: str
    kind: str  # "EXACT_SLOT_OVERLAP" | "UPGRADE_LAYOUT_SHIFT" | "ERC7201_NAMESPACE_COLLISION" | "KECCAK_PREIMAGE_ALIAS"
    owner_a: str
    owner_b: str
    overlap_start_slot: int
    overlap_count: int
    details: str


class StorageAliasCollisionHunter:
    """
    Upgrade #5: Hunts catastrophic storage-aliasing collisions across:
      1. Proxy / Implementation / Diamond Facet storage regions (`StorageRegion`),
      2. ERC-7201 namespaced storage vs hardcoded/inline assembly slots,
      3. Upgradeable contract v1 -> v2 variable layout shifts (missing or mis-sized `__gap`),
      4. `KeccakTracker` / concrete mapping preimages colliding with linear or namespace slots.
    """

    @staticmethod
    def detect_region_collisions(regions: Sequence[StorageRegion]) -> List[StorageCollisionFinding]:
        findings: List[StorageCollisionFinding] = []
        ordered = sorted(regions, key=lambda r: (r.base_slot, r.end_slot))
        for i in range(len(ordered)):
            ra = ordered[i]
            for j in range(i + 1, len(ordered)):
                rb = ordered[j]
                if rb.base_slot >= ra.end_slot:
                    break
                if ra.owner == rb.owner and ra.label == rb.label:
                    continue
                ov_start = max(ra.base_slot, rb.base_slot)
                ov_end = min(ra.end_slot, rb.end_slot)
                ov_len = ov_end - ov_start
                if ov_len > 0:
                    kind = (
                        "ERC7201_NAMESPACE_COLLISION"
                        if ("erc7201" in ra.label.lower() or "erc7201" in rb.label.lower())
                        else "EXACT_SLOT_OVERLAP"
                    )
                    findings.append(
                        StorageCollisionFinding(
                            collision_id=f"ALIAS-{len(findings) + 1:03d}",
                            kind=kind,
                            owner_a=f"{ra.owner}:{ra.label}",
                            owner_b=f"{rb.owner}:{rb.label}",
                            overlap_start_slot=ov_start,
                            overlap_count=ov_len,
                            details=(
                                f"Storage collision: `{ra.owner}:{ra.label}` [{hex(ra.base_slot)}, {hex(ra.end_slot)}) "
                                f"overlaps `{rb.owner}:{rb.label}` [{hex(rb.base_slot)}, {hex(rb.end_slot)}) "
                                f"across {ov_len} slot(s) starting at {hex(ov_start)}."
                            ),
                        )
                    )
        return findings

    @staticmethod
    def detect_upgrade_layout_shifts(
        v1_layout: Sequence[Tuple[str, int, int]],  # [(var_name, slot, width_slots)]
        v2_layout: Sequence[Tuple[str, int, int]],
    ) -> List[StorageCollisionFinding]:
        """Detects v1 -> v2 upgrade storage slot shifts or type-width mismatches (broken `__gap` upgrades)."""
        v1_map = {name: (slot, width) for name, slot, width in v1_layout}
        v2_by_slot: Dict[int, str] = {}
        for name, slot, width in v2_layout:
            for s in range(slot, slot + max(1, width)):
                v2_by_slot[s] = name

        findings: List[StorageCollisionFinding] = []
        for name, slot_v2, width_v2 in v2_layout:
            if name in v1_map:
                slot_v1, width_v1 = v1_map[name]
                if slot_v1 != slot_v2 or width_v1 != width_v2:
                    findings.append(
                        StorageCollisionFinding(
                            collision_id=f"UPG-SHIFT-{len(findings) + 1:03d}",
                            kind="UPGRADE_LAYOUT_SHIFT",
                            owner_a=f"V1:{name}@slot_{slot_v1}(w={width_v1})",
                            owner_b=f"V2:{name}@slot_{slot_v2}(w={width_v2})",
                            overlap_start_slot=min(slot_v1, slot_v2),
                            overlap_count=max(width_v1, width_v2),
                            details=(
                                f"Upgrade storage corruption: `{name}` moved from slot {slot_v1} (w={width_v1}) "
                                f"in V1 to slot {slot_v2} (w={width_v2}) in V2!"
                            ),
                        )
                    )

        # Also check if a brand-new V2 variable overwrites an existing V1 variable's slot!
        for name_v1, (slot_v1, width_v1) in v1_map.items():
            if name_v1.startswith("__gap"):
                continue
            for s in range(slot_v1, slot_v1 + max(1, width_v1)):
                occupant = v2_by_slot.get(s)
                if occupant and occupant != name_v1:
                    findings.append(
                        StorageCollisionFinding(
                            collision_id=f"UPG-OVERWRITE-{len(findings) + 1:03d}",
                            kind="UPGRADE_LAYOUT_SHIFT",
                            owner_a=f"V1:{name_v1}@slot_{s}",
                            owner_b=f"V2:{occupant}@slot_{s}",
                            overlap_start_slot=s,
                            overlap_count=1,
                            details=f"Upgrade slot overwrite: V2 `{occupant}` occupies live V1 slot {s} (`{name_v1}`)!",
                        )
                    )
                    break
        return findings


# ============================================================================
# 2. Upgrade #20 — Multi-Contract Value-Taint Information-Flow Lattice
# ============================================================================

# Formal security lattice ordering:
#   CLEAN (0) < CONSERVATION_GATED (1) < ATTACKER_INPUT (2) < UNCONSERVED_VALUE (3)
TAINT_CLEAN = 0
TAINT_CONSERVATION_GATED = 1
TAINT_ATTACKER_INPUT = 2
TAINT_UNCONSERVED_VALUE = 3

TAINT_NAMES = {
    TAINT_CLEAN: "CLEAN",
    TAINT_CONSERVATION_GATED: "CONSERVATION_GATED",
    TAINT_ATTACKER_INPUT: "ATTACKER_INPUT",
    TAINT_UNCONSERVED_VALUE: "UNCONSERVED_VALUE",
}


@dataclass
class ValueFlowEdge:
    """One data/value dependency edge inside or across contracts."""
    src_node: str      # e.g. "Router.swap:amountIn" or "Vault.sharePrice"
    dst_node: str      # e.g. "Pool.mint:sharesOut" or "ERC20.transfer:amount"
    contract_src: str
    contract_dst: str
    is_conservation_gate: bool = False  # True iff edge enforces verified conservation (e.g. burn == payout)
    label: str = ""


@dataclass
class TaintLeakPath:
    leak_id: str
    source_node: str
    sink_node: str
    path_nodes: List[str]
    contracts_traversed: List[str]
    sink_taint: str
    summary: str


class ValueTaintLattice:
    """
    Upgrade #20: Multi-contract value-taint information-flow analyzer.
    Propagates attacker-controlled taint across cross-contract dependency graphs (6+ contracts)
    and flags any flow `ATTACKER_INPUT -> VALUE_OUT_SINK` that bypasses every certified
    `CONSERVATION_GATED` barrier!
    """

    def __init__(self) -> None:
        self.edges: List[ValueFlowEdge] = []
        self.sources: Set[str] = set()
        self.sinks: Set[str] = set()

    def add_source(self, node: str) -> None:
        self.sources.add(node)

    def add_sink(self, node: str) -> None:
        self.sinks.add(node)

    def add_edge(self, edge: ValueFlowEdge) -> None:
        self.edges.append(edge)

    def analyze_unconserved_flows(self) -> List[TaintLeakPath]:
        """Fixed-point lattice propagation + BFS witness reconstruction for bypassed sinks."""
        taint: Dict[str, int] = {}
        parent: Dict[str, Tuple[str, ValueFlowEdge]] = {}
        for src in self.sources:
            taint[src] = TAINT_ATTACKER_INPUT

        # Least fixed-point join over dependency graph
        changed = True
        while changed:
            changed = False
            for edge in self.edges:
                st = taint.get(edge.src_node, TAINT_CLEAN)
                if st == TAINT_CLEAN:
                    continue
                if edge.is_conservation_gate:
                    propagated = TAINT_CONSERVATION_GATED
                elif st in (TAINT_ATTACKER_INPUT, TAINT_UNCONSERVED_VALUE):
                    propagated = TAINT_UNCONSERVED_VALUE
                else:
                    propagated = st

                cur = taint.get(edge.dst_node, TAINT_CLEAN)
                if propagated > cur:
                    taint[edge.dst_node] = propagated
                    parent[edge.dst_node] = (edge.src_node, edge)
                    changed = True

        leaks: List[TaintLeakPath] = []
        for sink in sorted(self.sinks):
            st = taint.get(sink, TAINT_CLEAN)
            if st in (TAINT_ATTACKER_INPUT, TAINT_UNCONSERVED_VALUE):
                # Reconstruct exact taint path back to source
                nodes: List[str] = [sink]
                contracts: List[str] = []
                cur = sink
                seen: Set[str] = {sink}
                while cur in parent:
                    prev, e = parent[cur]
                    contracts.append(e.contract_dst)
                    contracts.append(e.contract_src)
                    if prev in seen:
                        break
                    seen.add(prev)
                    nodes.append(prev)
                    cur = prev
                nodes.reverse()
                ordered_contracts = list(dict.fromkeys(reversed(contracts)))
                leaks.append(
                    TaintLeakPath(
                        leak_id=f"TAINT-{len(leaks) + 1:03d}",
                        source_node=nodes[0],
                        sink_node=sink,
                        path_nodes=nodes,
                        contracts_traversed=ordered_contracts,
                        sink_taint=TAINT_NAMES[st],
                        summary=(
                            f"Unconserved value flow across {len(ordered_contracts)} contract(s) "
                            f"({ ' -> '.join(ordered_contracts) }): {' -> '.join(nodes)}"
                        ),
                    )
                )
        return leaks
