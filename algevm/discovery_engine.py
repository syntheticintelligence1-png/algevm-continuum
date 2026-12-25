"""Continuum V12.2 Engine-First Grounded Formal Discovery Pipeline (`discovery_engine.py`).

Flips the verification order from "LLM reads .sol -> writes toy Z3 confirmation" to
**Bottom-Up Deterministic Bytecode Discovery**:
  1. Runs directly on real compiled/deployed EVM bytecode (`ContractArtifact`s) and optional
     offline local `AnvilRevmBackend` (`fork_url=None`) hydrated from Wall-1 snapshots /
     `DependencyWorldBundle`.
  2. Executes four deterministic mathematical engines BEFORE any LLM worker reads Solidity:
       - **Stoichiometric Conservation Kernel** (`ker_Q(N^T)` + LLL + Leave-One-Out broken-symmetry
         rank-jumps + Veronese-2 quadratic rounding defects over real bytecode storage writes),
       - **Cross-Function Asymmetric Desync Miner** (permissionless paired-slot update asymmetries),
       - **2-Safety Bytecode Differential Calculus** (`D^2_f` superadditivity, `[A,B]` Lie commutator,
         and `Delta_1` discrete 1-wei cliffs over lifted bytecode + dual-world offline EVM replay),
       - **Structural Sink & CEI Dirty-Window Scanner** (skipping canonical OZ boilerplate).
  3. Produces a ranked `algevm_engine_anomalies.json` + `algevm_engine_anomalies.md` worklist
     plus a SHA-256-sealed `engine_discovery` receipt bound to real `grounded_bytecode_sha256s`!

Swarm specialists start FROM these bytecode-discovered mathematical anomalies — eliminating
generic source-code skimming and toy empty-contract Z3 theater.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import json
from pathlib import Path
import time
from typing import Any

import z3

from algevm.causal_compiler import CompiledDetectorLibrary
from algevm.concrete_evm import ConcreteEVM
from algevm.diff_calculus import BytecodeDifferentialCalculusEngine
from algevm.induction import CrossFunctionDesyncMiner
from algevm.kv_store import (
    KVDataStoreVirtualizer,
    RoleGuardVirtualizer,
    SymbolicOracleVirtualizer,
    detect_solidity_library_guard,
    extract_embedded_contract_refs,
)
from algevm.novelty_objective import MOAT_TIER_ORDER, NoveltyIrreducibilityEngine
from algevm.receipts import ReceiptLedger
from algevm.shock_engine import scan_high_impact_sinks
from algevm.coverage import AXES
from algevm.mdl_novelty import MDLNoveltyGate
from algevm.steering import qualified_function
from algevm.stitcher import MultiContractStitcher, SeamReport
from algevm.wall3_oracle import (
    DeployedInstanceState,
    Wall3LiveReachabilityOracle,
    classify_caller_role_from_guards,
)
from algevm.stoichiometry import StoichiometricKernelEngine
from algevm.types import ContractArtifact, MASK160


@dataclass
class EngineAnomaly:
    """One deterministic mathematical or structural anomaly discovered directly from EVM bytecode."""

    anomaly_id: str
    kind: str  # DIFF_SUPERADDITIVITY | DIFF_LIE_COMMUTATOR | DIFF_DISCRETE_CLIFF | STOICHIOMETRIC_BROKEN_SYMMETRY | VERONESE_ROUNDING_DEFECT | ASYMMETRIC_SLOT_DESYNC | CEI_DIRTY_WINDOW | HIGH_IMPACT_SINK
    priority: str  # CRITICAL_SIGNAL | HIGH_SIGNAL | MEDIUM_SIGNAL
    contract: str
    address: str
    bytecode_sha256: str
    functions: list[str] = field(default_factory=list)
    slots: list[str] = field(default_factory=list)
    concrete_verified: bool = False
    moat_score: float = 0.0
    novelty_tier: str = "MODERATE_NOVELTY"
    irreducible_depth: int = 1
    matched_crowd_attractors: list[str] = field(default_factory=list)
    math_summary: str = ""
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "anomaly_id": self.anomaly_id,
            "kind": self.kind,
            "priority": self.priority,
            "novelty_tier": self.novelty_tier,
            "moat_score": round(self.moat_score, 3),
            "irreducible_depth": self.irreducible_depth,
            "matched_crowd_attractors": list(self.matched_crowd_attractors),
            "contract": self.contract,
            "address": self.address,
            "bytecode_sha256": self.bytecode_sha256,
            "functions": list(self.functions),
            "slots": list(self.slots),
            "concrete_verified": self.concrete_verified,
            "math_summary": self.math_summary,
            "details": dict(self.details),
        }


@dataclass
class EngineDiscoveryReport:
    """Complete deterministic Engine-First formal discovery dossier for a protocol snapshot."""

    protocol: str
    contracts_analyzed: list[str]
    grounded_bytecode_sha256s: list[str]
    evm_backend: str
    anomalies: list[EngineAnomaly] = field(default_factory=list)
    discovered_conservation_laws: list[dict[str, Any]] = field(default_factory=list)
    skipped_boilerplate: list[str] = field(default_factory=list)
    compiled_detectors_fired: int = 0
    compiled_detector_hits: int = 0
    kv_stores_virtualized: list[str] = field(default_factory=list)
    linked_libraries_inlined: list[str] = field(default_factory=list)
    lifted_functions_count: int = 0
    economic_observables: list[dict[str, Any]] = field(default_factory=list)
    diagnostics: list[str] = field(default_factory=list)
    elapsed_ms: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        by_kind: dict[str, int] = {}
        for a in self.anomalies:
            by_kind[a.kind] = by_kind.get(a.kind, 0) + 1
        return {
            "schema": "algevm.engine_discovery.v13_2",
            "protocol": self.protocol,
            "contracts_analyzed": list(self.contracts_analyzed),
            "grounded_contract_count": len(self.grounded_bytecode_sha256s),
            "grounded_bytecode_sha256s": list(self.grounded_bytecode_sha256s),
            "evm_backend": self.evm_backend,
            "anomaly_count": len(self.anomalies),
            "anomalies_by_kind": by_kind,
            "conservation_law_count": len(self.discovered_conservation_laws),
            "compiled_detectors_fired": self.compiled_detectors_fired,
            "compiled_detector_hits": self.compiled_detector_hits,
            "kv_stores_virtualized": list(self.kv_stores_virtualized),
            "linked_libraries_inlined": list(self.linked_libraries_inlined),
            "lifted_functions_count": self.lifted_functions_count,
            "diagnostics": list(self.diagnostics),
            "skipped_boilerplate": list(self.skipped_boilerplate),
            "elapsed_ms": round(self.elapsed_ms, 1),
            "discovered_conservation_laws": list(self.discovered_conservation_laws),
            "economic_observables": list(self.economic_observables),
            "anomalies": [a.to_dict() for a in self.anomalies],
        }

    def render_markdown(self) -> str:
        lines = [
            f"# Continuum V13.2 Engine-First Formal Discovery Dossier — {self.protocol}",
            "",
            f"- **Contracts Analyzed (Real Bytecode):** `{len(self.contracts_analyzed)}` (`{', '.join(self.contracts_analyzed)}`)",
            f"- **Grounded Bytecode Hashes:** `{len(self.grounded_bytecode_sha256s)}` | **Offline EVM Backend:** `{self.evm_backend}` | **Elapsed:** `{self.elapsed_ms:.0f} ms`",
            f"- **Virtualized KV Stores:** `{self.kv_stores_virtualized or 'none'}` | **Linked Libraries Inlined:** `{len(self.linked_libraries_inlined)}` (`{', '.join(self.linked_libraries_inlined[:10])}`)",
            f"- **Lifted Functions (Feasible Paths):** `{self.lifted_functions_count}` | **Discovered Conservation Laws:** `{len(self.discovered_conservation_laws)}` | **Ranked Bytecode Anomalies:** `{len(self.anomalies)}`",
            f"- **Skipped Canonical Boilerplate:** `{self.skipped_boilerplate or 'none'}`",
            "",
        ]
        if self.diagnostics:
            lines.append("## Stage-0 Lifting Diagnostics")
            for d in self.diagnostics[:12]:
                lines.append(f"- {d}")
            lines.append("")
        if self.discovered_conservation_laws:
            lines.append("## Automatically Discovered Bytecode Conservation Laws (Seed for `ConservationSpec` & `GSpacer`)")
            for law in self.discovered_conservation_laws[:12]:
                lines.append(
                    f"- `{law.get('contract', '?')}`: `{law.get('equation_str', law.get('equation', law.get('coeffs')))}` "
                    f"(degree={law.get('degree', 1)}, certified={law.get('z3_inductively_certified', False)}, "
                    f"broken_by={law.get('broken_by_functions', [])})"
                )
            lines.append("")

        lines.append("## Ranked Bytecode-Discovered Mathematical Anomalies (Primary Specialist Worklist)")
        if not self.anomalies:
            lines.append("- Zero automated anomalies triggered within Stage-0 bounds (proceed to coupled multi-contract composition & algebraic reduction).")
        for a in self.anomalies[:40]:
            lines.append(
                f"### [{a.novelty_tier} | MoatScore={a.moat_score:.2f} | {a.priority}] {a.anomaly_id} — `{a.kind}` on `{a.contract}` (`concrete_verified={a.concrete_verified}`, `k_irred={a.irreducible_depth}`)"
            )
            if a.matched_crowd_attractors:
                lines.append(f"- **Crowd Attractors Matched (Dup Risk):** `{a.matched_crowd_attractors}` (file fast or skip; do NOT stop here)")
            lines.append(f"- **Functions:** `{a.functions}` | **Slots:** `{a.slots}`")
            lines.append(f"- **Math Summary:** {a.math_summary}")
            lines.append("")
        return "\n".join(lines)


_PRIORITY_ORDER = {"CRITICAL_SIGNAL": 0, "HIGH_SIGNAL": 1, "MEDIUM_SIGNAL": 2}


class EngineFirstDiscoveryPipeline:
    """Runs deterministic bytecode mathematical discovery BEFORE LLM workers inspect Solidity."""

    def __init__(
        self,
        contracts: dict[int, ContractArtifact],
        *,
        protocol: str = "target",
        live_storage: dict[int, dict[int, int]] | None = None,
        proxies: dict[int, int] | None = None,
        evm: Any = None,
        manifold_dir: str | Path | None = None,
        role: str = "stage0_compiler",
        agent_id: str = "engine-discovery-01",
        sym_kwargs: dict[str, Any] | None = None,
        mdl_gate: Any = None,
        live_tvl_usd: dict[int, float] | None = None,
        arming_predicates: dict[str, Any] | None = None,
        arming_cadence: dict[tuple[int, str], Any] | None = None,
        arming_time_dependent: set[str] | None = None,
        arming_coverage: dict[tuple[int, str], Any] | None = None,
    ) -> None:
        if not contracts:
            raise ValueError("EngineFirstDiscoveryPipeline requires non-empty real compiled/deployed `contracts`.")
        self.protocol = protocol
        self.contracts = {a & MASK160: art for a, art in contracts.items()}
        self.live_storage = live_storage or {}
        self.proxies = proxies or {}
        self.evm = evm
        self.manifold_dir = Path(manifold_dir) if manifold_dir is not None else None
        self.role = role
        self.agent_id = agent_id
        self.sym_kwargs = dict(sym_kwargs or {"max_paths": 8, "max_steps": 3500, "max_loop_unroll": 2})
        self.mdl_gate = mdl_gate
        self.live_tvl_usd = dict(live_tvl_usd or {})
        self.arming_predicates = dict(arming_predicates or {})
        # Temporal arming: a cadence reconstructed read-only from historical arming onsets
        # (keyed by (address, "<Contract>.<sig>"), since deployments sharing a name have separate
        # histories), plus the set of sigs whose arming depends on time so a
        # single-block snapshot is flagged UNDERSAMPLED instead of a false "latent" verdict.
        self.arming_cadence = dict(arming_cadence or {})
        self.arming_time_dependent = set(arming_time_dependent or set())
        self.arming_coverage = dict(arming_coverage or {})  # same keys as arming_cadence -> AxisCoverage rows

    def run(
        self,
        *,
        only_contracts: list[str] | None = None,
        max_contracts: int = 8,
        run_diff_calculus: bool = True,
        run_compiled_detectors: bool = True,
        detector_library: CompiledDetectorLibrary | None = None,
        max_diff_probes_per_contract: int = 4,
        diff_timeout_ms: int = 1200,
        max_stoich_wall_ms: int = 5000,
        max_wall_ms_per_contract: int = 12_000,
    ) -> EngineDiscoveryReport:
        """Execute deterministic Stoichiometry + Desync + 2-Safety DiffCalculus + Sink discovery on real bytecode."""
        t0 = time.perf_counter()
        only_set = set(only_contracts) if only_contracts else None

        # Step 1: Sink scan & canonical OZ boilerplate pruning
        active_addrs: list[int] = []
        skipped_boilerplate: list[str] = []
        sink_anomalies: list[EngineAnomaly] = []
        sha_by_addr: dict[int, str] = {}
        aid_counter = [0]

        def _next_id(prefix: str) -> str:
            aid_counter[0] += 1
            return f"{prefix}-{aid_counter[0]:03d}"

        scored_addrs: list[tuple[int, int]] = []
        for addr, art in self.contracts.items():
            if only_set is not None and art.name not in only_set:
                continue
            code = getattr(art, "runtime_bytecode", b"") or b""
            if len(code) < 64:
                continue
            bsha = hashlib.sha256(code).hexdigest()
            sha_by_addr[addr] = bsha
            sr = scan_high_impact_sinks(art, live_storage=self.live_storage.get(addr, {}))
            if sr.is_canonical_oz_boilerplate and not sr.high_impact_sinks:
                skipped_boilerplate.append(f"{art.name}({sr.oz_fingerprint})")
                continue
            score = len(code) // 512 + 10 * len(sr.high_impact_sinks)
            scored_addrs.append((score, addr))
            for sink in sr.high_impact_sinks:
                sev = "HIGH_SIGNAL" if sink.get("severity") in ("CRITICAL", "HIGH") else "MEDIUM_SIGNAL"
                sink_anomalies.append(
                    EngineAnomaly(
                        anomaly_id=_next_id("SINK"),
                        kind="HIGH_IMPACT_SINK",
                        priority=sev,
                        contract=art.name,
                        address=hex(addr),
                        bytecode_sha256=bsha,
                        math_summary=f"Bytecode sink `{sink.get('sink')}` at {sink.get('pc', '?')}: {sink.get('note', '')}",
                        details=dict(sink),
                    )
                )

        scored_addrs.sort(reverse=True)
        active_addrs = [addr for _, addr in scored_addrs[:max_contracts]]
        sub_contracts = {a: self.contracts[a] for a in active_addrs}
        sub_storage = {a: self.live_storage.get(a, {}) for a in active_addrs}

        # V13.2 Auto-Retain Referenced PUSH20 Libraries, KV DataStores, and RoleStores in the Stitcher World!
        # Even when `only_contracts` / `max_contracts` targets handlers, keep ALL referenced libraries &
        # DataStores available for DELEGATECALL inlining and KV virtualization!
        world_contracts: dict[int, ContractArtifact] = dict(sub_contracts)
        world_storage: dict[int, dict[int, int]] = dict(sub_storage)
        linked_libs: list[str] = []
        queue_refs = list(active_addrs)
        visited_refs = set(active_addrs)
        while queue_refs:
            cur_a = queue_refs.pop(0)
            for ref_a in extract_embedded_contract_refs(self.contracts[cur_a], self.contracts):
                if ref_a not in visited_refs:
                    visited_refs.add(ref_a)
                    world_contracts[ref_a] = self.contracts[ref_a]
                    world_storage[ref_a] = self.live_storage.get(ref_a, {})
                    if detect_solidity_library_guard(self.contracts[ref_a].runtime_bytecode, ref_a):
                        linked_libs.append(self.contracts[ref_a].name)
                    queue_refs.append(ref_a)
        # Also detect any DataStore / RoleStore / Oracle in the full contract universe even if accessed via storage slot
        auto_kv = KVDataStoreVirtualizer.auto_detect(self.contracts)
        auto_rg = RoleGuardVirtualizer.auto_detect(self.contracts, relax_for_lifting=True)
        auto_ov = SymbolicOracleVirtualizer.auto_detect(self.contracts)
        for kv_a in auto_kv.stores:
            world_contracts.setdefault(kv_a, self.contracts[kv_a])
            world_storage.setdefault(kv_a, self.live_storage.get(kv_a, {}))
        for rg_a in auto_rg.role_stores:
            world_contracts.setdefault(rg_a, self.contracts[rg_a])
            world_storage.setdefault(rg_a, self.live_storage.get(rg_a, {}))
        for ov_a in auto_ov.oracles:
            world_contracts.setdefault(ov_a, self.contracts[ov_a])
            world_storage.setdefault(ov_a, self.live_storage.get(ov_a, {}))

        # Ensure we have an offline ConcreteEVM fallback for concrete verification if caller passed none
        eff_evm = self.evm
        if eff_evm is None:
            eff_evm = ConcreteEVM()
            for a, art in world_contracts.items():
                eff_evm.install_artifact(art, a, storage=world_storage.get(a, {}))
        evm_backend = str(getattr(eff_evm, "runtime_backend", "concrete_evm"))

        stitcher = MultiContractStitcher(
            world_contracts,
            proxies={k: v for k, v in self.proxies.items() if k in world_contracts},
            initial_concrete_storage=world_storage,
            sym_kwargs=self.sym_kwargs,
            concrete_evm=eff_evm,
            kv_store=auto_kv if auto_kv.stores else None,
            role_guard=auto_rg if auto_rg.role_stores else None,
            oracle_virt=auto_ov if auto_ov.oracles else None,
        )

        mdl_gate = self.mdl_gate or MDLNoveltyGate()
        anomalies: list[EngineAnomaly] = []
        conservation_laws: list[dict[str, Any]] = []
        diagnostics: list[str] = []
        joint_functions: dict[str, Any] = {}
        struct_inputs: list[tuple[int, ContractArtifact, dict[str, Any], dict[str, str]]] = []
        joint_caller_classes: dict[str, str] = {}
        joint_edges: list[dict[str, Any]] = []
        joint_seams: list[dict[str, Any]] = []
        lifted_feasible_total = 0
        det_lib = (
            detector_library
            if detector_library is not None
            else (CompiledDetectorLibrary() if run_compiled_detectors else None)
        )
        compiled_det_hits_total = 0

        # Step 2: Build real bytecode coupling report (WITH KV + Library DELEGATECALL inlining!) + Stoichiometry + Desync + Compiled Detectors
        for addr in active_addrs:
            t_c0 = time.perf_counter()
            art = sub_contracts[addr]
            bsha = sha_by_addr[addr]
            stoich_rep = None
            # Prefer real named selectors over unknown `fn_0x...` placeholders, always using valid hex selectors!
            named_sels = [sel for sel, sig in art.selectors_to_sig.items() if not sig.startswith("fn_0x")]
            other_sels = [sel for sel, sig in art.selectors_to_sig.items() if sig.startswith("fn_0x")]
            sigs = (named_sels + other_sels)[:24] if art.selectors_to_sig else None
            try:
                sr = stitcher.build_coupling_report(
                    selectors_by_addr={addr: sigs} if sigs else None,
                    skip_abi_views=True,
                    inline_calls=True,
                    max_inline_depth=2,
                )
            except Exception as exc:
                diagnostics.append(f"{art.name}: build_coupling_report failed ({type(exc).__name__}: {exc})")
                continue
            feasible_here = sum(1 for fs in sr.functions.values() if fs.success_paths)
            lifted_feasible_total += feasible_here
            if feasible_here == 0 and sr.functions:
                diagnostics.append(f"{art.name}: 0/{len(sr.functions)} selectors yielded feasible paths within step budget")
            struct_inputs.append((addr, art, sr.functions, sr.caller_classes))
            joint_functions.update(sr.functions)
            joint_caller_classes.update(sr.caller_classes)
            joint_edges.extend(sr.coupling_edges)
            joint_seams.extend(sr.permissionless_seams)

            # 2a. Bytecode Stoichiometric Conservation Kernel + LOO Broken Symmetries + Veronese-2 Flips
            try:
                stoich = StoichiometricKernelEngine.discover_conservation_and_broken_symmetries(
                    sr,
                    contracts={addr: art},
                    max_wall_ms=max_stoich_wall_ms,
                )
                stoich_rep = stoich
                for law in stoich.linear_laws:
                    ld = law.to_dict()
                    ld["contract"] = art.name
                    conservation_laws.append(ld)
                for q_law in stoich.quadratic_laws:
                    qd = q_law.to_dict()
                    qd["contract"] = art.name
                    conservation_laws.append(qd)
                for bs in stoich.broken_symmetries:
                    is_veronese = "VERONESE" in str(bs.kind).upper()
                    anomalies.append(
                        EngineAnomaly(
                            anomaly_id=_next_id("VERONESE" if is_veronese else "STOICH"),
                            kind="VERONESE_ROUNDING_DEFECT" if is_veronese else "STOICHIOMETRIC_BROKEN_SYMMETRY",
                            priority="HIGH_SIGNAL",
                            contract=art.name,
                            address=hex(addr),
                            bytecode_sha256=bsha,
                            functions=[bs.breaker_function],
                            slots=list(bs.law.coeffs.keys()),
                            concrete_verified=False,
                            math_summary=(
                                f"LOO rank-jump (+{bs.rank_jump}): `{bs.breaker_function}` violates conservation law "
                                f"`{bs.law.equation_str}` preserved across {len(bs.law.preserved_functions)} sibling function(s): {bs.diagnostics}"
                            ),
                            details=bs.to_dict(),
                        )
                    )
            except Exception:
                pass

            # 2b. Cross-Function Asymmetric Slot Desync Mining (fast structural filter in Stage-0 sweep)
            try:
                alerts = CrossFunctionDesyncMiner.mine_asymmetric_slot_updates(
                    sr,
                    contracts={addr: art},
                    verify_z3=False,
                )
                for al in alerts[:6]:
                    ad = al.to_dict()
                    anomalies.append(
                        EngineAnomaly(
                            anomaly_id=_next_id("DESYNC"),
                            kind="ASYMMETRIC_SLOT_DESYNC",
                            priority="HIGH_SIGNAL" if al.z3_non_trivial_sat else "MEDIUM_SIGNAL",
                            contract=art.name,
                            address=hex(addr),
                            bytecode_sha256=bsha,
                            functions=[al.asymmetric_function],
                            slots=[al.slot_a_label, al.slot_b_label],
                            concrete_verified=False,
                            math_summary=(
                                f"`{al.asymmetric_function}` updates `{al.slot_a_label}` without `{al.slot_b_label}` "
                                f"(co-mutated by {al.co_mutating_functions}); suggested invariant: {al.suggested_invariant}"
                            ),
                            details=ad,
                        )
                    )
            except Exception:
                pass

            # 2c. CEI Dirty Windows (external call preceding real non-ReentrancyGuard SSTORE/KV-write in bytecode)
            from algevm.induction import _is_reentrancy_lock_noop
            from algevm.sym_evm import as_int as _as_int, fold_concrete_keccak as _fold_k
            for fn_key, fs in sr.functions.items():
                if sr.caller_classes.get(fn_key, "") == "PRIVILEGED_ADMIN":
                    continue
                for ps in fs.success_paths[:2]:
                    real_writes = [
                        ws for ws in (ps.written_slots or [])
                        if not ((_as_int(_fold_k(ws)) is not None) and _is_reentrancy_lock_noop(ps, _as_int(_fold_k(ws))))
                    ]
                    if ps.ext_calls and (real_writes or getattr(ps, "kv_writes", None)):
                        first_call_pc = min((ec.pc for ec in ps.ext_calls), default=0)
                        if first_call_pc > 0:
                            anomalies.append(
                                EngineAnomaly(
                                    anomaly_id=_next_id("CEI"),
                                    kind="CEI_DIRTY_WINDOW",
                                    priority="MEDIUM_SIGNAL",
                                    contract=art.name,
                                    address=hex(addr),
                                    bytecode_sha256=bsha,
                                    functions=[fs.signature],
                                    slots=[str(s)[:32] for s in real_writes[:4]] or [kw.get("key_label", "kv") for kw in (getattr(ps, "kv_writes", None) or [])[:4]],
                                    math_summary=(
                                        f"Permissionless `{fs.signature}` executes {len(ps.ext_calls)} external call(s) "
                                        f"alongside {len(real_writes)} SSTORE(s) & {len(getattr(ps, 'kv_writes', None) or [])} KV write(s) — check mid-callback view & reentrancy invariants."
                                    ),
                                    details={"selector": "0x" + fs.selector, "ext_calls": len(ps.ext_calls), "writes": len(real_writes), "kv_writes": len(getattr(ps, "kv_writes", None) or [])},
                                )
                            )
                            break

            # 2d. Automatic 2-Safety Bytecode Differential Calculus (`D^2_f` superadditivity & `Delta_1` cliffs)
            if (
                run_diff_calculus
                and max_diff_probes_per_contract > 0
                and ((time.perf_counter() - t_c0) * 1000.0) < max_wall_ms_per_contract
            ):
                dc = BytecodeDifferentialCalculusEngine(stitcher, evm=eff_evm, use_portfolio=False)
                candidates_diff = [
                    fs
                    for fn_key, fs in sr.functions.items()
                    if sr.caller_classes.get(fn_key, "") != "PRIVILEGED_ADMIN"
                    and fs.success_paths
                    and len(fs.success_paths[0].arg_syms) >= 1
                    and (sum(len(p.div_ops) for p in fs.success_paths) > 0 or len(fs.write_base_slots) > 0)
                ]
                # Prefer functions with division ops and concrete return words / base slot writes
                candidates_diff.sort(
                    key=lambda f: (
                        sum(len(p.div_ops) for p in f.success_paths),
                        len(f.write_base_slots),
                        len(f.success_paths[0].return_words),
                    ),
                    reverse=True,
                )
                probes_done = 0
                for fs in candidates_diff:
                    if probes_done >= max_diff_probes_per_contract:
                        break
                    if ((time.perf_counter() - t_c0) * 1000.0) >= max_wall_ms_per_contract:
                        break
                    p0 = fs.success_paths[0]
                    target_slot: int | None = min(fs.write_base_slots) if fs.write_base_slots else None
                    has_ret = len(p0.return_words) >= 1
                    if target_slot is None and not has_ret:
                        continue
                    probes_done += 1

                    def _obs_ret_or_slot(tr, comp, _slot=target_slot, _has_ret=has_ret):
                        if _has_ret and all(len(st.return_words) >= 1 for st in tr.steps):
                            acc = comp.to_int(tr.steps[0].return_words[0])
                            for st in tr.steps[1:]:
                                acc = acc + comp.to_int(st.return_words[0])
                            return acc
                        assert _slot is not None
                        return comp.to_int(tr.storage_at(addr, _slot))

                    try:
                        sup = dc.probe_superadditivity(
                            target=addr,
                            sig=fs.signature,
                            arg_index=0,
                            observable_int=_obs_ret_or_slot,
                            direction="world2_gt_world1",
                            min_delta=2,
                            max_traces=2,
                            timeout_ms=diff_timeout_ms,
                        )
                        if sup.status in ("ANOMALY_VERIFIED", "ANOMALY_SYMBOLIC_ONLY"):
                            anomalies.append(
                                EngineAnomaly(
                                    anomaly_id=_next_id("DIFF"),
                                    kind="DIFF_SUPERADDITIVITY",
                                    priority="CRITICAL_SIGNAL" if sup.dual_world_verified else "HIGH_SIGNAL",
                                    contract=art.name,
                                    address=hex(addr),
                                    bytecode_sha256=bsha,
                                    functions=[fs.signature],
                                    slots=[hex(target_slot)] if target_slot is not None else ["return[0]"],
                                    concrete_verified=sup.dual_world_verified,
                                    math_summary=(
                                        f"2-Safety Superadditivity `f(x)+f(y) > f(x+y)` on `{fs.signature}`: "
                                        f"delta={sup.delta_observable:+d} (dual_world_verified={sup.dual_world_verified})."
                                    ),
                                    details=sup.to_dict(),
                                )
                            )
                    except Exception:
                        pass

                    if ((time.perf_counter() - t_c0) * 1000.0) >= max_wall_ms_per_contract:
                        break
                    try:
                        cl = dc.probe_discrete_cliffs_and_monotonicity(
                            target=addr,
                            sig=fs.signature,
                            arg_index=0,
                            observable_int=_obs_ret_or_slot,
                            mode="cliff",
                            input_step=1,
                            cliff_threshold=1000,
                            max_traces=2,
                            timeout_ms=diff_timeout_ms,
                        )
                        if cl.status in ("ANOMALY_VERIFIED", "ANOMALY_SYMBOLIC_ONLY"):
                            anomalies.append(
                                EngineAnomaly(
                                    anomaly_id=_next_id("CLIFF"),
                                    kind="DIFF_DISCRETE_CLIFF",
                                    priority="CRITICAL_SIGNAL" if cl.dual_world_verified else "HIGH_SIGNAL",
                                    contract=art.name,
                                    address=hex(addr),
                                    bytecode_sha256=bsha,
                                    functions=[fs.signature],
                                    slots=[hex(target_slot)] if target_slot is not None else ["return[0]"],
                                    concrete_verified=cl.dual_world_verified,
                                    math_summary=(
                                        f"1-Wei Discrete Cliff `|f(u+1) - f(u)| >= 1000` on `{fs.signature}`: "
                                        f"delta={cl.delta_observable:+d} (dual_world_verified={cl.dual_world_verified})."
                                    ),
                                    details=cl.to_dict(),
                                )
                            )
                    except Exception:
                        pass

            # 2e. V13 Upgrade C: Fire Compiled Patch-Dual Causal Detectors (0 LLM tokens, compounding library!)
            if det_lib is not None:
                try:
                    dhits = det_lib.fire_on_seam(
                        sr,
                        contract_addr=addr,
                        artifact=art,
                        stoich_report=stoich_rep,
                    )
                    for dh in dhits:
                        compiled_det_hits_total += 1
                        anomalies.append(
                            EngineAnomaly(
                                anomaly_id=_next_id("CAUSAL"),
                                kind="CAUSAL_DETECTOR_HIT",
                                priority=dh.priority,
                                contract=art.name,
                                address=hex(addr),
                                bytecode_sha256=bsha,
                                functions=list(dh.functions),
                                slots=list(dh.slots),
                                concrete_verified=False,
                                math_summary=dh.math_summary,
                                details=dh.to_dict(),
                            )
                        )
                except Exception:
                    pass

        # 2b-struct (post-pass): derive the structural shape of every lifted selector from
        # the symbolic summaries, then run BOTH outward gates on it. This runs after all
        # contracts are lifted so a swallowed callee can be resolved across the protocol.
        # 2b-struct. Derive structural tags (caught-call / CEI / access-gap) for every lifted
        # selector straight from the symbolic summaries, so a swarm worker starts from the
        # structural shape too. Uses the lifter rather than opcode patterns: a "caught" call
        # is one where a SUCCEEDED path is still satisfiable with the call's `ok_sym` false,
        # which is a semantic test and therefore identical across solc and solar codegen.
        try:
            from algevm.bytecode_structure import (
                derive_guard_evidence_from_summary,
                derive_structural_evidence_from_summary,
            )
            from algevm.mdl_novelty import StructuralTagDeriver, evaluate_finding_from_structure
            from algevm.sym_evm import as_int as _as_int_g, fold_concrete_keccak as _fck_g

            def _slot_ints(sym_slots) -> set[int]:
                out: set[int] = set()
                for sl in (sym_slots or []):
                    v = _as_int_g(_fck_g(sl))
                    if v is not None and v < (1 << 32):
                        out.add(int(v))
                return out

            # Slots that SOME function in this contract gates on msg.sender. An open
            # entrypoint writing one of these is an access asymmetry; without the
            # comparison, "permissionless and writes" is every deposit() ever written.
            gated_by_addr: dict[int, set[int]] = {}
            for _a, _art, _fns, _ccs in struct_inputs:
                for _k, _fs in _fns.items():
                    if _fs.contract != _art.name or _ccs.get(_k, "") == "PERMISSIONLESS_EOA":
                        continue
                    for _ps in _fs.success_paths:
                        gated_by_addr.setdefault(_a, set()).update(_slot_ints(_ps.written_slots))

            # Resolve whether a swallowed callee actually mutates state, by target when
            # the address is concrete and by unique selector otherwise. Unresolved stays
            # None so the tag deriver does NOT claim a fee/settlement skip.
            _writes_by_addr_sel: dict[tuple[int, str], bool] = {}
            _writes_by_sel: dict[str, set[bool]] = {}
            for _a, _art, _fns, _ccs in struct_inputs:
                for _fs in _fns.values():
                    if _fs.contract != _art.name:
                        continue
                    _wr = bool(_fs.write_base_slots or _fs.write_mapping_roots)
                    _writes_by_addr_sel[(_a, _fs.selector)] = _wr
                    _writes_by_sel.setdefault(_fs.selector, set()).add(_wr)

            def _callee_mutates(tgt, sel_hex):
                if tgt is not None:
                    hit = _writes_by_addr_sel.get((int(tgt) & MASK160, sel_hex))
                    if hit is not None:
                        return hit
                opts = _writes_by_sel.get(sel_hex)
                if opts and len(opts) == 1:
                    return next(iter(opts))
                return None

            for addr, art, fn_key, fs, cc in [
                (_a, _art, _k, _fs, _ccs.get(_k, ""))
                for _a, _art, _fns, _ccs in struct_inputs
                for _k, _fs in _fns.items()
                if _fs.contract == _art.name
            ]:
                bsha = sha_by_addr[addr]
                ev = derive_structural_evidence_from_summary(
                    fs,
                    caller_class=cc,
                    code=art.runtime_bytecode,
                    callee_mutates_state=_callee_mutates,
                    sender_gated_slots=gated_by_addr.get(addr, set()),
                )
                if not (ev.has_caught_call or ev.external_call_before_state_write):
                    continue
                tags = StructuralTagDeriver.derive(ev)
                if not tags:
                    continue

                # Wall-3 needs a predicate saying which state makes THIS function exploitable.
                # Bytecode shape alone does not supply one, so without it arming is unknown.
                guard_ev = derive_guard_evidence_from_summary(
                    fs, artifact=art, caller_class=cc
                )
                setup_step = classify_caller_role_from_guards(guard_ev)
                live_slots = self.live_storage.get(addr, {})
                sig_key = f"{art.name}.{fs.signature}"
                armed_when = self.arming_predicates.get(sig_key)
                w3_verdict, w3_armed, w3_payable = "ARMING_NOT_EVALUATED", 0, False
                w3_unsampled = list(AXES)
                if armed_when is not None and live_slots:
                    cad = self.arming_cadence.get((addr, sig_key))
                    hist = {hex(addr): cad} if cad is not None else None
                    w3 = Wall3LiveReachabilityOracle.evaluate_all_instances(
                        finding_id=sig_key,
                        instances=[DeployedInstanceState(
                            instance_id=hex(addr), address=hex(addr), protocol=self.protocol,
                            tvl_usd=float(self.live_tvl_usd.get(addr, 0.0)), state=dict(live_slots),
                        )],
                        is_armed_fn=armed_when,
                        setup_steps=[setup_step],
                        arming_history=hist,
                        arming_is_time_dependent=(sig_key in self.arming_time_dependent),
                        coverage=self.arming_coverage.get((addr, sig_key), ()),
                    )
                    w3_unsampled = w3.coverage["unsampled_axes"]
                    w3_verdict = w3.verdict if w3.setup_path_unprivileged else "PRIVILEGED_SETUP_ONLY"
                    # A cadence-armed instance is a live, repeatedly-armed threat even when the
                    # single-block snapshot caught the trough, so count it toward armed instances.
                    w3_armed = w3.currently_armed_instances + w3.cadence_armed_instances
                    w3_payable = bool(w3.payable_live_eligible and w3.setup_path_unprivileged)

                mdl = evaluate_finding_from_structure(
                    mdl_gate,
                    finding_id=f"STRUCT:{art.name}.{fs.signature}",
                    description=(
                        f"{art.name}.{fs.signature}: lifter-derived structural shape "
                        f"{tags} (caller_class={cc or 'UNKNOWN'})"
                    ),
                    evidence=ev,
                    live_armed_instances=w3_armed,
                    setup_unprivileged=setup_step.is_unprivileged_or_autonomous,
                )
                anomalies.append(
                    EngineAnomaly(
                        anomaly_id=_next_id("STRUCT"),
                        kind="STRUCTURAL_CAUGHT_CALL" if ev.has_caught_call else "STRUCTURAL_CEI",
                        priority="HIGH_SIGNAL" if ev.has_caught_call else "MEDIUM_SIGNAL",
                        contract=art.name,
                        address=hex(addr),
                        bytecode_sha256=bsha,
                        functions=[fs.signature],
                        concrete_verified=False,
                        math_summary=(
                            f"Lifter-derived structural tags for `{fs.signature}`: {tags} "
                            f"(caller_class={cc or 'UNKNOWN'}, swallows_revert_data={ev.swallows_empty_revert})"
                        ),
                        details={
                            "selector": "0x" + fs.selector,
                            "structural_tags": tags,
                            "caller_class": cc,
                            "setup_role": setup_step.caller_role,
                            "mdl_tier": mdl.tier,
                            "mdl_bits": mdl.total_mdl_bits,
                            "mdl_sentence": mdl.compressed_sentence,
                            "mdl_rejection_reasons": list(mdl.rejection_reasons),
                            "wall3_verdict": w3_verdict,
                            "wall3_armed_instances": w3_armed,
                            "wall3_unsampled_axes": w3_unsampled,
                            "wall3_payable_live_eligible": w3_payable,
                        },
                    )
                )
        except Exception as exc:
            diagnostics.append(f"structural scan skipped ({type(exc).__name__}: {exc})")


        # Step 2f (V13.2): Joint Cross-Contract / Shared-DataStore Stoichiometry!
        # Discovers conservation laws & Leave-One-Out broken symmetries spanning MULTIPLE handlers
        # sharing a centralized `DataStore` KV store (e.g., DepositHandler vs WithdrawalHandler vs ShiftHandler)!
        if len(active_addrs) >= 2 and joint_functions and auto_kv.stores:
            try:
                joint_sr = SeamReport(
                    contracts=[sub_contracts[a].name for a in active_addrs],
                    functions=joint_functions,
                    caller_classes=joint_caller_classes,
                    coupling_edges=joint_edges,
                    permissionless_seams=joint_seams,
                )
                j_stoich = StoichiometricKernelEngine.discover_conservation_and_broken_symmetries(
                    joint_sr,
                    contracts=world_contracts,
                    max_wall_ms=max_stoich_wall_ms,
                )
                seen_eqs = {law.get("equation_str", law.get("equation")) for law in conservation_laws}
                for law in j_stoich.linear_laws:
                    ld = law.to_dict()
                    ld["contract"] = "CROSS_CONTRACT_DATASTORE"
                    if ld.get("equation_str") not in seen_eqs:
                        seen_eqs.add(ld.get("equation_str"))
                        conservation_laws.append(ld)
                for bs in j_stoich.broken_symmetries:
                    anomalies.append(
                        EngineAnomaly(
                            anomaly_id=_next_id("XSTOICH"),
                            kind="STOICHIOMETRIC_BROKEN_SYMMETRY",
                            priority="CRITICAL_SIGNAL",
                            contract="CROSS_CONTRACT_DATASTORE",
                            address=hex(next(iter(auto_kv.stores.keys()))),
                            bytecode_sha256=sha_by_addr.get(active_addrs[0], ""),
                            functions=[bs.breaker_function] + list(bs.law.preserved_functions)[:3],
                            slots=list(bs.law.coeffs.keys()),
                            concrete_verified=False,
                            math_summary=(
                                f"Cross-Contract DataStore LOO rank-jump (+{bs.rank_jump}): `{bs.breaker_function}` "
                                f"violates shared-KV conservation `{bs.law.equation_str}` preserved across "
                                f"{len(bs.law.preserved_functions)} sibling handler(s): {bs.diagnostics}"
                            ),
                            details=bs.to_dict(),
                        )
                    )
                # Cross-handler DataStore asymmetric key desync mining!
                j_alerts = CrossFunctionDesyncMiner.mine_asymmetric_slot_updates(
                    joint_sr,
                    contracts=world_contracts,
                    verify_z3=True,
                )
                for al in j_alerts[:8]:
                    anomalies.append(
                        EngineAnomaly(
                            anomaly_id=_next_id("XDESYNC"),
                            kind="ASYMMETRIC_SLOT_DESYNC",
                            priority="CRITICAL_SIGNAL" if al.z3_non_trivial_sat else "HIGH_SIGNAL",
                            contract="CROSS_CONTRACT_DATASTORE",
                            address=hex(next(iter(auto_kv.stores.keys()))),
                            bytecode_sha256=sha_by_addr.get(active_addrs[0], ""),
                            functions=[al.asymmetric_function] + list(al.co_mutating_functions)[:3],
                            slots=[al.slot_a_label, al.slot_b_label],
                            concrete_verified=False,
                            math_summary=(
                                f"Cross-Handler DataStore Desync: `{al.asymmetric_function}` mutates `{al.slot_a_label}` "
                                f"without `{al.slot_b_label}` (co-mutated by {al.co_mutating_functions}); "
                                f"suggested invariant: {al.suggested_invariant}"
                            ),
                            details=al.to_dict(),
                        )
                    )
            except Exception as exc:
                diagnostics.append(f"CROSS_CONTRACT_DATASTORE stoichiometry skipped ({type(exc).__name__}: {exc})")

        anomalies.extend(sink_anomalies)
        # V13.1 Anti-Attractor Re-Ranking: Score every anomaly by MoatScore = IrreducibleSpan * DualBoost * AttractorDistance
        # Pushes depth-1 crowd attractors to the bottom (`COMMODITY_HIGH_DUP_RISK`) and elevates multi-fragment/dual leads!
        for a in anomalies:
            nscore = NoveltyIrreducibilityEngine.score_engine_anomaly(a)
            a.moat_score = nscore.moat_score
            a.novelty_tier = nscore.tier
            a.irreducible_depth = nscore.irreducible_depth
            a.matched_crowd_attractors = list(nscore.matched_crowd_attractors)
            # The MDL gate BINDS: a structural anomaly that compresses into <=2 named
            # auditor primitives cannot sit above commodity, whatever the inward score says.
            mdl_tier = str(a.details.get("mdl_tier", ""))
            if mdl_tier == "CROWD_COMPRESSIBLE_HIGH_DUP_RISK":
                a.novelty_tier = "COMMODITY_HIGH_DUP_RISK"
                a.moat_score = round(min(a.moat_score, 0.25), 4)
            elif mdl_tier == "MODERATE_NOVELTY" and a.novelty_tier == "MOAT_UNIQUE_CANDIDATE":
                a.novelty_tier = "MODERATE_NOVELTY"

        anomalies.sort(
            key=lambda a: (
                MOAT_TIER_ORDER.get(a.novelty_tier, 9),
                -round(a.moat_score, 4),
                _PRIORITY_ORDER.get(a.priority, 9),
                0 if a.concrete_verified else 1,
                a.anomaly_id,
            )
        )

        economic_observables: list[dict[str, Any]] = []
        try:
            from algevm.observables import ObservableRegistry
            reg = ObservableRegistry()
            # Key by name@address, not name: two deployments of the same contract would
            # otherwise collide in the dict and one's unique getters would vanish.
            artifacts_by_label = {
                f"{sub_contracts[a].name}@{hex(a)}": sub_contracts[a] for a in active_addrs
            }
            # Storage dependencies come from the lifter's per-path read-set, never from
            # matching a getter's name against the storage layout.
            read_slots_by_label: dict[str, dict[str, list[int]]] = {}
            from algevm.sym_evm import as_int as _asi, fold_concrete_keccak as _fck
            for a in active_addrs:
                label = f"{sub_contracts[a].name}@{hex(a)}"
                per_sel: dict[str, list[int]] = {}
                for fs in joint_functions.values():
                    if fs.contract != sub_contracts[a].name:
                        continue
                    slots: set[int] = set()
                    for ps in fs.success_paths:
                        for rs in (ps.read_slots or []):
                            v = _asi(_fck(rs))
                            if v is not None and v < (1 << 32):
                                slots.add(v)
                    if slots:
                        per_sel[fs.signature] = sorted(slots)
                read_slots_by_label[label] = per_sel
            for o in reg.discover_from_artifacts(
                artifacts_by_label, verified_read_slots=read_slots_by_label
            ):
                economic_observables.append({
                    "name": o.name, "kind": o.kind, "unit": o.unit,
                    "source_selectors": list(o.source_selectors),
                    "source_slots": list(o.source_slots),
                    "is_composite": o.is_composite,
                })
        except Exception as exc:
            diagnostics.append(f"observable derivation skipped ({type(exc).__name__}: {exc})")

        report = EngineDiscoveryReport(
            protocol=self.protocol,
            contracts_analyzed=[sub_contracts[a].name for a in active_addrs],
            grounded_bytecode_sha256s=[sha_by_addr[a] for a in active_addrs],
            evm_backend=evm_backend,
            anomalies=anomalies,
            discovered_conservation_laws=conservation_laws,
            skipped_boilerplate=skipped_boilerplate,
            compiled_detectors_fired=len(det_lib.detectors) if det_lib is not None else 0,
            compiled_detector_hits=compiled_det_hits_total,
            kv_stores_virtualized=[s.name for s in auto_kv.stores.values()],
            linked_libraries_inlined=sorted(set(linked_libs)),
            lifted_functions_count=lifted_feasible_total,
            economic_observables=economic_observables,
            diagnostics=diagnostics,
            elapsed_ms=(time.perf_counter() - t0) * 1000.0,
        )

        if self.manifold_dir is not None:
            art_dir = self.manifold_dir / "artifacts"
            art_dir.mkdir(parents=True, exist_ok=True)
            (art_dir / "algevm_engine_anomalies.json").write_text(
                json.dumps(report.to_dict(), indent=2, default=str),
                encoding="utf-8",
            )
            (art_dir / "algevm_engine_anomalies.md").write_text(
                report.render_markdown(),
                encoding="utf-8",
            )
            ledger = ReceiptLedger(self.manifold_dir, role=self.role, agent_id=self.agent_id)
            ledger.emit(
                "engine_discovery",
                {
                    "protocol": self.protocol,
                    "contracts_analyzed": report.contracts_analyzed,
                    "grounded_contract_count": len(report.grounded_bytecode_sha256s),
                    "grounded_bytecode_sha256s": report.grounded_bytecode_sha256s[:8],
                    "evm_backend": evm_backend,
                    "anomaly_count": len(report.anomalies),
                    "anomaly_function_sets": [
                        [qualified_function(a.contract, f) for f in a.functions] for a in report.anomalies
                    ],
                    "verified_anomaly_count": sum(1 for a in report.anomalies if a.concrete_verified),
                    "conservation_law_count": len(report.discovered_conservation_laws),
                    "compiled_detectors_fired": report.compiled_detectors_fired,
                    "compiled_detector_hits": report.compiled_detector_hits,
                    "skipped_boilerplate": skipped_boilerplate,
                    "elapsed_ms": round(report.elapsed_ms, 1),
                },
            )
        return report
