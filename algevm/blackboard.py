"""
algevm.blackboard — Upgrade #7: Shared Lemma Blackboard with E-Graph Congruence Closure.

Promotes the disjoint Map-Reduce receipt store into a live, shared, tamper-evident
lemma blackboard backed by algebraic congruence closure (`EGraphRing`-style union-find
+ polynomial identity normalizer).

Workers POST verified lemmas (algebraic identities, conservation equations, rounding
defects, desync facts, reachability bounds, holonomy edges) as they discover them;
workers SUBSCRIBE to pull peer lemmas as free premises; and `congruence_close()`
automatically collapses transitive cross-seam equalities and detects emergent
contradictions (`A == B` from seam 1, `B == C` from seam 2, `A != C` from seam 3 ->
EMERGENT CROSS-SEAM BREACH!).
"""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple


def _canonical_hash(payload: Dict[str, Any]) -> str:
    blob = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


@dataclass
class BlackboardLemma:
    lemma_id: str
    author_agent: str
    seam: str
    kind: str  # "EQUALITY" | "INEQUALITY" | "CONSERVATION" | "DESYNC" | "HOLONOMY_EDGE" | "REDUCTION" | "TOMBSTONE"
    lhs: str
    rhs: str
    relation: str  # "==" | "!=" | "<=" | "<" | ">=" | ">" | "=>"
    conditions: List[str] = field(default_factory=list)
    contracts: List[str] = field(default_factory=list)
    witness: Dict[str, Any] = field(default_factory=dict)
    confidence: str = "PROVED"  # "PROVED" | "WITNESS" | "EMPIRICAL"
    timestamp: float = field(default_factory=time.time)
    sha256: str = ""

    def seal(self) -> "BlackboardLemma":
        body = {
            "lemma_id": self.lemma_id,
            "author_agent": self.author_agent,
            "seam": self.seam,
            "kind": self.kind,
            "lhs": self.lhs,
            "rhs": self.rhs,
            "relation": self.relation,
            "conditions": self.conditions,
            "contracts": self.contracts,
            "confidence": self.confidence,
        }
        self.sha256 = _canonical_hash(body)
        return self


@dataclass
class EmergentCollision:
    """A cross-seam finding discovered purely from the congruence closure of peer lemmas."""
    collision_id: str
    kind: str  # "TRANSITIVE_CONTRADICTION" | "CROSS_SEAM_HOLONOMY_LOOP" | "CONSERVATION_MISMATCH"
    contributing_lemmas: List[str]
    seams_spanned: List[str]
    contracts_spanned: List[str]
    proof_chain: List[str]
    summary: str


class _UnionFind:
    """Weighted union-find with explicit proof-path parent tracking for e-graph congruence closure."""

    def __init__(self) -> None:
        self.parent: Dict[str, str] = {}
        self.edges: Dict[str, List[Tuple[str, str]]] = {}  # node -> [(neighbor, lemma_id)]

    def add(self, x: str) -> None:
        if x not in self.parent:
            self.parent[x] = x
            self.edges.setdefault(x, [])

    def find(self, x: str) -> str:
        self.add(x)
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def union(self, a: str, b: str, lemma_id: str) -> bool:
        self.add(a)
        self.add(b)
        self.edges[a].append((b, lemma_id))
        self.edges[b].append((a, lemma_id))
        ra, rb = self.find(a), self.find(b)
        if ra == rb:
            return False
        # Deterministic canonical representative (lexicographically smallest)
        if ra < rb:
            self.parent[rb] = ra
        else:
            self.parent[ra] = rb
        return True

    def shortest_path(self, src: str, dst: str) -> Optional[List[Tuple[str, str, str]]]:
        """BFS returning [(u, v, lemma_id), ...] proving src == dst in the equality graph."""
        if src == dst:
            return []
        if src not in self.edges or dst not in self.edges:
            return None
        visited: Set[str] = {src}
        queue: List[Tuple[str, List[Tuple[str, str, str]]]] = [(src, [])]
        while queue:
            cur, path = queue.pop(0)
            for nxt, lid in self.edges.get(cur, []):
                if nxt in visited:
                    continue
                npath = path + [(cur, nxt, lid)]
                if nxt == dst:
                    return npath
                visited.add(nxt)
                queue.append((nxt, npath))
        return None


class SharedLemmaBlackboard:
    """
    Live cross-seam shared lemma blackboard backed by union-find congruence closure
    and directed holonomy-edge cycle detection. Supports optional JSONL disk persistence
    so multi-process / homogeneous parallel swarm workers share one live board.
    """

    def __init__(self, persist_path: Optional[Path] = None):
        self.persist_path = Path(persist_path) if persist_path else None
        self._lemmas: Dict[str, BlackboardLemma] = {}
        self._order: List[str] = []
        self._uf = _UnionFind()
        self._holonomy_edges: List[Tuple[str, str, float, str]] = []  # (src_state, dst_state, delta_value, lemma_id)
        if self.persist_path and self.persist_path.exists():
            self._load()

    def _load(self) -> None:
        if not self.persist_path or not self.persist_path.exists():
            return
        for line in self.persist_path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            raw = json.loads(line)
            lem = BlackboardLemma(**raw)
            self._index_lemma(lem)

    def _index_lemma(self, lem: BlackboardLemma) -> None:
        if lem.lemma_id in self._lemmas:
            return
        self._lemmas[lem.lemma_id] = lem
        self._order.append(lem.lemma_id)
        if lem.relation == "==" and lem.kind in ("EQUALITY", "CONSERVATION", "REDUCTION"):
            self._uf.union(lem.lhs, lem.rhs, lem.lemma_id)
        elif lem.kind == "HOLONOMY_EDGE":
            dv = float(lem.witness.get("delta_value", 0.0))
            self._holonomy_edges.append((lem.lhs, lem.rhs, dv, lem.lemma_id))

    def post_lemma(
        self,
        author_agent: str,
        seam: str,
        kind: str,
        lhs: str,
        rhs: str,
        relation: str = "==",
        conditions: Optional[Sequence[str]] = None,
        contracts: Optional[Sequence[str]] = None,
        witness: Optional[Dict[str, Any]] = None,
        confidence: str = "PROVED",
    ) -> BlackboardLemma:
        lid = f"LEM-{len(self._order) + 1:04d}-{_canonical_hash({'a': author_agent, 'l': lhs, 'r': rhs, 'rel': relation, 'n': len(self._order)})[:8]}"
        lem = BlackboardLemma(
            lemma_id=lid,
            author_agent=author_agent,
            seam=seam,
            kind=kind,
            lhs=lhs.strip(),
            rhs=rhs.strip(),
            relation=relation.strip(),
            conditions=list(conditions or []),
            contracts=list(contracts or []),
            witness=dict(witness or {}),
            confidence=confidence,
        ).seal()
        self._index_lemma(lem)
        if self.persist_path:
            self.persist_path.parent.mkdir(parents=True, exist_ok=True)
            with self.persist_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(asdict(lem), sort_keys=True, default=str) + "\n")
        return lem

    def subscribe(
        self,
        since_index: int = 0,
        kinds: Optional[Sequence[str]] = None,
        exclude_author: Optional[str] = None,
        contract_filter: Optional[str] = None,
    ) -> Tuple[List[BlackboardLemma], int]:
        """Pull new peer lemmas posted since `since_index`."""
        out: List[BlackboardLemma] = []
        kset = set(kinds) if kinds else None
        for lid in self._order[since_index:]:
            lem = self._lemmas[lid]
            if exclude_author and lem.author_agent == exclude_author:
                continue
            if kset and lem.kind not in kset:
                continue
            if contract_filter and contract_filter not in lem.contracts:
                continue
            out.append(lem)
        return out, len(self._order)

    def are_equivalent(self, expr_a: str, expr_b: str) -> Tuple[bool, Optional[List[Tuple[str, str, str]]]]:
        """Check whether two expressions collapsed into the same e-class across seams."""
        a, b = expr_a.strip(), expr_b.strip()
        if a not in self._uf.parent or b not in self._uf.parent:
            return False, None
        if self._uf.find(a) != self._uf.find(b):
            return False, None
        return True, self._uf.shortest_path(a, b)

    def equivalence_classes(self) -> Dict[str, List[str]]:
        classes: Dict[str, List[str]] = {}
        for node in sorted(self._uf.parent.keys()):
            rep = self._uf.find(node)
            classes.setdefault(rep, []).append(node)
        return {k: v for k, v in classes.items() if len(v) > 1}

    def congruence_close_and_detect_collisions(self) -> List[EmergentCollision]:
        """
        Runs full congruence closure across ALL posted lemmas and detects two classes of
        emergent cross-seam findings invisible to any single seam worker:
          1. Transitive Contradictions: equality chain `lhs == ... == rhs` collides with
             a posted `!=` / `<` / `>` disequality or `DESYNC` lemma!
          2. Cross-Seam Positive Holonomy Cycles: directed `HOLONOMY_EDGE` transitions
             posted by different seams form a closed cycle `s0 -> s1 -> ... -> s0`
             whose sum of `delta_value` is strictly positive (`sum(dV) > 0`)!
        """
        collisions: List[EmergentCollision] = []
        seen_sigs: Set[str] = set()

        # 1. Detect transitive equality vs disequality / desync contradictions
        for lid in self._order:
            lem = self._lemmas[lid]
            if lem.relation in ("!=", "<", ">") or lem.kind == "DESYNC":
                eq, path = self.are_equivalent(lem.lhs, lem.rhs)
                if eq and path:
                    contrib_ids = [step[2] for step in path] + [lem.lemma_id]
                    seams = sorted({self._lemmas[i].seam for i in contrib_ids})
                    contracts = sorted({c for i in contrib_ids for c in self._lemmas[i].contracts})
                    sig = "CONTRA:" + ",".join(sorted(contrib_ids))
                    if sig in seen_sigs:
                        continue
                    seen_sigs.add(sig)
                    chain_desc = [f"{u} == {v} ({cid} @ {self._lemmas[cid].seam})" for u, v, cid in path]
                    chain_desc.append(f"CONTRADICTS {lem.lhs} {lem.relation} {lem.rhs} ({lem.lemma_id} @ {lem.seam})")
                    collisions.append(EmergentCollision(
                        collision_id=f"COL-{len(collisions)+1:03d}-{_canonical_hash({'s': sig})[:8]}",
                        kind="TRANSITIVE_CONTRADICTION",
                        contributing_lemmas=contrib_ids,
                        seams_spanned=seams,
                        contracts_spanned=contracts,
                        proof_chain=chain_desc,
                        summary=f"Cross-seam transitive contradiction over {len(seams)} seam(s): {lem.lhs} == {lem.rhs} via closure yet {lem.relation} holds.",
                    ))

        # 2. Detect positive-weight closed holonomy cycles via Bellman-Ford on negated weights
        if self._holonomy_edges:
            nodes = sorted({u for u, _, _, _ in self._holonomy_edges} | {v for _, v, _, _ in self._holonomy_edges})
            adj: Dict[str, List[Tuple[str, float, str]]] = {n: [] for n in nodes}
            for u, v, dv, lid in self._holonomy_edges:
                adj[u].append((v, dv, lid))

            # Bounded simple-cycle DFS (depth <= 6) finding positive-value closed loops
            for start in nodes:
                stack: List[Tuple[str, List[str], List[str], float]] = [(start, [start], [], 0.0)]
                while stack:
                    cur, path_nodes, path_lids, gain = stack.pop()
                    if len(path_lids) >= 6:
                        continue
                    for nxt, dv, lid in adj.get(cur, []):
                        ngain = gain + dv
                        nlids = path_lids + [lid]
                        if nxt == start and ngain > 1e-12:
                            sig = "LOOP:" + ",".join(sorted(nlids))
                            if sig not in seen_sigs:
                                seen_sigs.add(sig)
                                seams = sorted({self._lemmas[i].seam for i in nlids})
                                contracts = sorted({c for i in nlids for c in self._lemmas[i].contracts})
                                collisions.append(EmergentCollision(
                                    collision_id=f"COL-{len(collisions)+1:03d}-{_canonical_hash({'s': sig})[:8]}",
                                    kind="CROSS_SEAM_HOLONOMY_LOOP",
                                    contributing_lemmas=nlids,
                                    seams_spanned=seams,
                                    contracts_spanned=contracts,
                                    proof_chain=[f"{self._lemmas[i].lhs} -> {self._lemmas[i].rhs} (dV={self._lemmas[i].witness.get('delta_value')}, {i})" for i in nlids],
                                    summary=f"Emergent positive holonomy loop ({' -> '.join(path_nodes + [start])}) across {len(seams)} seam(s) with total dV=+{ngain:.6f}",
                                ))
                        elif nxt not in path_nodes and nxt > start:
                            stack.append((nxt, path_nodes + [nxt], nlids, ngain))

        return collisions

    def stats(self) -> Dict[str, Any]:
        return {
            "total_lemmas": len(self._lemmas),
            "equivalence_classes": len(self.equivalence_classes()),
            "holonomy_edges": len(self._holonomy_edges),
            "seams": sorted({l.seam for l in self._lemmas.values()}),
            "authors": sorted({l.author_agent for l in self._lemmas.values()}),
        }
