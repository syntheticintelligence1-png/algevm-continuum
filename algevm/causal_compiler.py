"""Continuum V13 (`algevm` v3.0) Upgrade C: Proven Causes Compile Into Executable Stage-0 Detectors (`causal_compiler.py`).

Turns Continual Swarm Memory from a passive prose log into a **compounding generative detector compiler**:
  1. Given a confirmed breach (`Pre ∧ Transition ∧ Breach` is `SAT`) together with its verified
     remediation/guard set `P = {g_1, ..., g_r}` (`Pre ∧ Transition ∧ P ∧ Breach` is `UNSAT`),
     extracts the **Patch-Dual Minimal Unsatisfiable Core (MUS)** via Z3 `assert_and_track` +
     deletion-based shrinking.
  2. Proves **counterfactual minimality** for every core patch guard `g*`: removing `g*` alone
     flips the query strictly `UNSAT -> SAT`, proving `g*` is a true necessary causal root rather
     than an LLM prose hypothesis.
  3. Compiles that proven minimal core into a structured, VM-agnostic, machine-executable
     `CompiledDetectorIR` (pure algebraic/structural predicates over lifted `FunctionSummary`,
     `SeamReport`, and `StoichiometryReport` — ZERO regexes over prose!).
  4. Persists compiled detectors to `algevm/memory/compiled_detectors.json` with **structural
     subsumption & deduplication** so the library stays sharp and strictly accretive.
  5. Fires all compiled detectors automatically inside `EngineFirstDiscoveryPipeline` at Stage-0
     (0 LLM tokens) on the current protocol and every future target!
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import time
from typing import Any

import z3

from algevm.stitcher import SeamReport
from algevm.stoichiometry import StoichiometryReport
from algevm.types import ContractArtifact, FunctionSummary


DEFAULT_DETECTORS_PATH = Path(__file__).resolve().parent / "memory" / "compiled_detectors.json"

# Supported VM-agnostic structural detector templates compiled from proven Patch-Dual UNSAT cores
VALID_DETECTOR_PATTERNS = {
    "MONOTONE_GUARD_SIBLING_ROLLBACK",      # Guard trusts slot monotonicity/zero-ness; sibling rolls it back (ARCH-09)
    "PAIRED_SLOT_ASYMMETRIC_MUTATION",      # Coupled slots co-mutated by siblings; one path mutates alone (ARCH-03, ARCH-07)
    "UNCHECKED_DIVISION_OUTPUT_COUPLING",   # Division/modulo result feeds mul/storage without domain/sign post-guard (ARCH-02, ARCH-07, ARCH-08)
    "ATOMIC_EXTCALL_MUTATION_HOOK_GAP",     # Permissionless external call + state mutation lacking lock/exemption guard (ARCH-06, ARCH-10, ARCH-11)
    "TEMPORAL_SCALING_DIVISION_ASYMMETRY",  # Timestamp/block delta interacts with division/fee scaling (ARCH-05, ARCH-12)
    "GENERAL_STRUCTURAL_CONJUNCTION",       # Generic conjunction of proven structural bytecode atoms
}


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str)


@dataclass
class PatchDualCausalCore:
    """Machine-verified minimal causal core extracted via Patch-Dual UNSAT Core + counterfactual ablation."""

    status: str  # PROVEN_MINIMAL_CORE | UNPATCHED_NOT_SAT | PATCHED_NOT_UNSAT | UNKNOWN
    archetype_id: str
    pattern_kind: str
    unpatched_sat: bool
    patched_unsat: bool
    core_patch_guards: list[str] = field(default_factory=list)
    core_transition_atoms: list[str] = field(default_factory=list)
    counterfactual_verified: bool = False
    counterfactual_witnesses: dict[str, bool] = field(default_factory=dict)
    structural_atoms: dict[str, Any] = field(default_factory=dict)
    core_sha256: str = ""
    elapsed_ms: float = 0.0
    diagnostics: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": "algevm.patch_dual_causal_core.v13",
            "status": self.status,
            "archetype_id": self.archetype_id,
            "pattern_kind": self.pattern_kind,
            "unpatched_sat": self.unpatched_sat,
            "patched_unsat": self.patched_unsat,
            "core_patch_guards": list(self.core_patch_guards),
            "core_transition_atoms": list(self.core_transition_atoms),
            "counterfactual_verified": self.counterfactual_verified,
            "counterfactual_witnesses": dict(self.counterfactual_witnesses),
            "structural_atoms": dict(self.structural_atoms),
            "core_sha256": self.core_sha256,
            "elapsed_ms": round(self.elapsed_ms, 1),
            "diagnostics": self.diagnostics,
        }


@dataclass
class CompiledDetectorIR:
    """Executable, VM-agnostic Stage-0 detector compiled from a proven Patch-Dual UNSAT core."""

    detector_id: str
    source_archetype_id: str
    name: str
    pattern_kind: str
    core_patch_guards: list[str]
    core_transition_atoms: list[str]
    predicate_atoms: dict[str, Any]
    priority: str = "HIGH_SIGNAL"
    proven_core_sha256: str = ""
    source_protocol: str = ""
    created_utc: str = ""
    hit_count: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "detector_id": self.detector_id,
            "source_archetype_id": self.source_archetype_id,
            "name": self.name,
            "pattern_kind": self.pattern_kind,
            "core_patch_guards": list(self.core_patch_guards),
            "core_transition_atoms": list(self.core_transition_atoms),
            "predicate_atoms": dict(self.predicate_atoms),
            "priority": self.priority,
            "proven_core_sha256": self.proven_core_sha256,
            "source_protocol": self.source_protocol,
            "created_utc": self.created_utc,
            "hit_count": self.hit_count,
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "CompiledDetectorIR":
        return cls(
            detector_id=str(d["detector_id"]),
            source_archetype_id=str(d.get("source_archetype_id", "ARCH-CUSTOM")),
            name=str(d.get("name", d["detector_id"])),
            pattern_kind=str(d.get("pattern_kind", "GENERAL_STRUCTURAL_CONJUNCTION")),
            core_patch_guards=list(d.get("core_patch_guards") or []),
            core_transition_atoms=list(d.get("core_transition_atoms") or []),
            predicate_atoms=dict(d.get("predicate_atoms") or {}),
            priority=str(d.get("priority", "HIGH_SIGNAL")),
            proven_core_sha256=str(d.get("proven_core_sha256", "")),
            source_protocol=str(d.get("source_protocol", "")),
            created_utc=str(d.get("created_utc", "")),
            hit_count=int(d.get("hit_count", 0)),
        )


@dataclass
class DetectorHit:
    """One concrete Stage-0 match produced by firing a compiled causal detector on lifted bytecode."""

    detector_id: str
    source_archetype_id: str
    pattern_kind: str
    priority: str
    contract: str
    address: str
    functions: list[str]
    slots: list[str]
    matched_atoms: list[str]
    math_summary: str
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "detector_id": self.detector_id,
            "source_archetype_id": self.source_archetype_id,
            "pattern_kind": self.pattern_kind,
            "priority": self.priority,
            "contract": self.contract,
            "address": self.address,
            "functions": list(self.functions),
            "slots": list(self.slots),
            "matched_atoms": list(self.matched_atoms),
            "math_summary": self.math_summary,
            "details": dict(self.details),
        }


# ============================================================================
# 1. Patch-Dual UNSAT Core Extractor & Counterfactual Minimizer
# ============================================================================

def _infer_pattern_and_atoms(
    core_patch_guards: list[str],
    core_transition_atoms: list[str],
    explicit_pattern: str | None = None,
    explicit_atoms: dict[str, Any] | None = None,
) -> tuple[str, dict[str, Any]]:
    """Map proven minimal core tags into a canonical VM-agnostic pattern kind and structural predicate atoms."""
    atoms: dict[str, Any] = dict(explicit_atoms or {})
    joined = " ".join(core_patch_guards + core_transition_atoms).lower()

    if explicit_pattern and explicit_pattern in VALID_DETECTOR_PATTERNS:
        pattern = explicit_pattern
    elif any(k in joined for k in ("rollback", "nonce_reset", "monotone", "marker", "rebind")):
        pattern = "MONOTONE_GUARD_SIBLING_ROLLBACK"
    elif any(k in joined for k in ("coupled_slot", "pair_sync", "rq_out", "desync", "accumulator", "conservation")):
        pattern = "PAIRED_SLOT_ASYMMETRIC_MUTATION"
    elif any(k in joined for k in ("div", "floor", "ceil", "round", "sign_domain", "phantom_root", "inverse", "superadd")):
        pattern = "UNCHECKED_DIVISION_OUTPUT_COUPLING"
    elif any(k in joined for k in ("ext_call", "hook", "fuse", "fee_payer", "reentr", "flash_mint", "callback")):
        pattern = "ATOMIC_EXTCALL_MUTATION_HOOK_GAP"
    elif any(k in joined for k in ("block_delta", "timestamp", "time_scale", "block_fee", "decay", "dust_line")):
        pattern = "TEMPORAL_SCALING_DIVISION_ASYMMETRY"
    else:
        pattern = "GENERAL_STRUCTURAL_CONJUNCTION"

    # Populate canonical structural atoms from pattern semantics if not explicitly specified
    if pattern == "MONOTONE_GUARD_SIBLING_ROLLBACK":
        atoms.setdefault("requires_sibling_decrement", True)
        atoms.setdefault("requires_guard_on_written_slot", True)
        atoms.setdefault("min_permissionless_mutators", 2)
    elif pattern == "PAIRED_SLOT_ASYMMETRIC_MUTATION":
        atoms.setdefault("requires_slot_asymmetry", True)
        atoms.setdefault("min_written_slots", 1)
        atoms.setdefault("min_permissionless_mutators", 2)
    elif pattern == "UNCHECKED_DIVISION_OUTPUT_COUPLING":
        atoms.setdefault("requires_div_ops", True)
        atoms.setdefault("min_div_ops", 1)
    elif pattern == "ATOMIC_EXTCALL_MUTATION_HOOK_GAP":
        atoms.setdefault("requires_ext_calls", True)
        atoms.setdefault("min_written_slots", 1)
    elif pattern == "TEMPORAL_SCALING_DIVISION_ASYMMETRY":
        atoms.setdefault("requires_div_ops", True)
        atoms.setdefault("requires_temporal_dep", True)
    else:
        atoms.setdefault("min_permissionless_mutators", 1)

    return pattern, atoms


def extract_patch_dual_causal_core(
    *,
    archetype_id: str,
    premises: list[z3.BoolRef],
    transition_atoms: dict[str, z3.BoolRef],
    breach_predicate: z3.BoolRef,
    patch_guards: dict[str, z3.BoolRef],
    pattern_kind: str | None = None,
    structural_atoms: dict[str, Any] | None = None,
    timeout_ms: int = 5000,
) -> PatchDualCausalCore:
    """Extract the exact Patch-Dual Minimal Unsatisfiable Core (MUS) and verify counterfactual necessity.

    Formal proof obligations:
      1. Unpatched breach is feasible:  SAT(premises ∧ transition_atoms ∧ breach_predicate)
      2. Patched breach is impossible:  UNSAT(premises ∧ transition_atoms ∧ patch_guards ∧ breach_predicate)
      3. Shrink `core_patch_guards` to a true Minimal Unsatisfiable Subset (MUS) via deletion-based shrinking.
      4. Counterfactual minimality: for EVERY `g*` in `core_patch_guards`,
         dropping `g*` alone makes the query `SAT` again!
    """
    t0 = time.perf_counter()
    if not patch_guards:
        raise ValueError("`patch_guards` must contain at least one named remediation guard.")

    trans_list = list(transition_atoms.values())

    # Step 1: Non-vacuity check — unpatched breach MUST be SAT!
    s_unp = z3.Solver()
    s_unp.set("timeout", timeout_ms)
    s_unp.add(*premises, *trans_list, breach_predicate)
    r_unp = s_unp.check()
    if r_unp != z3.sat:
        return PatchDualCausalCore(
            status="UNPATCHED_NOT_SAT" if r_unp == z3.unsat else "UNKNOWN",
            archetype_id=archetype_id,
            pattern_kind=pattern_kind or "GENERAL_STRUCTURAL_CONJUNCTION",
            unpatched_sat=False,
            patched_unsat=False,
            elapsed_ms=(time.perf_counter() - t0) * 1000.0,
            diagnostics=f"Unpatched breach query returned {r_unp} (must be SAT before extracting causal core).",
        )

    # Step 2: Patched safety check with Z3 unsat_core tracking
    s_pat = z3.Solver()
    s_pat.set("timeout", timeout_ms)
    s_pat.set("unsat_core", True)
    for p in premises:
        s_pat.add(p)
    s_pat.add(breach_predicate)

    trans_trackers: dict[str, str] = {}
    for name, expr in transition_atoms.items():
        tk = f"__T__{name}"
        trans_trackers[tk] = name
        s_pat.assert_and_track(expr, tk)

    patch_trackers: dict[str, str] = {}
    for name, expr in patch_guards.items():
        tk = f"__P__{name}"
        patch_trackers[tk] = name
        s_pat.assert_and_track(expr, tk)

    r_pat = s_pat.check()
    if r_pat != z3.unsat:
        return PatchDualCausalCore(
            status="PATCHED_NOT_UNSAT" if r_pat == z3.sat else "UNKNOWN",
            archetype_id=archetype_id,
            pattern_kind=pattern_kind or "GENERAL_STRUCTURAL_CONJUNCTION",
            unpatched_sat=True,
            patched_unsat=False,
            elapsed_ms=(time.perf_counter() - t0) * 1000.0,
            diagnostics=f"Patched breach query returned {r_pat} (patch does not eliminate the breach!).",
        )

    raw_core_names = {str(c) for c in s_pat.unsat_core()}
    cand_patches = sorted(patch_trackers[tk] for tk in raw_core_names if tk in patch_trackers)
    cand_trans = sorted(trans_trackers[tk] for tk in raw_core_names if tk in trans_trackers)

    # Step 3: Deletion-based MUS shrinking over `cand_patches` to guarantee true minimality
    mus_patches = list(cand_patches)
    for gname in list(mus_patches):
        trial = [x for x in mus_patches if x != gname]
        s_tr = z3.Solver()
        s_tr.set("timeout", timeout_ms)
        s_tr.add(*premises, *trans_list, breach_predicate)
        for tn in trial:
            s_tr.add(patch_guards[tn])
        if s_tr.check() == z3.unsat:
            mus_patches = trial

    # Also shrink `cand_trans` while keeping `mus_patches` fixed
    mus_trans = list(cand_trans)
    for tname in list(mus_trans):
        trial = [x for x in mus_trans if x != tname]
        s_tr = z3.Solver()
        s_tr.set("timeout", timeout_ms)
        s_tr.add(*premises, breach_predicate)
        for tn in trial:
            s_tr.add(transition_atoms[tn])
        for pn in mus_patches:
            s_tr.add(patch_guards[pn])
        if s_tr.check() == z3.unsat:
            mus_trans = trial

    # Step 4: Counterfactual necessity verification for every guard g* in mus_patches
    cf_map: dict[str, bool] = {}
    all_cf_sat = bool(mus_patches)
    for gname in mus_patches:
        s_cf = z3.Solver()
        s_cf.set("timeout", timeout_ms)
        s_cf.add(*premises, *trans_list, breach_predicate)
        for other in mus_patches:
            if other != gname:
                s_cf.add(patch_guards[other])
        is_sat = s_cf.check() == z3.sat
        cf_map[gname] = is_sat
        if not is_sat:
            all_cf_sat = False

    eff_pattern, eff_atoms = _infer_pattern_and_atoms(
        mus_patches,
        mus_trans,
        explicit_pattern=pattern_kind,
        explicit_atoms=structural_atoms,
    )
    core_sha = hashlib.sha256(
        _canonical_json(
            {
                "archetype_id": archetype_id,
                "pattern_kind": eff_pattern,
                "core_patch_guards": mus_patches,
                "core_transition_atoms": mus_trans,
                "predicate_atoms": eff_atoms,
            }
        ).encode("utf-8")
    ).hexdigest()

    return PatchDualCausalCore(
        status="PROVEN_MINIMAL_CORE" if all_cf_sat else "UNKNOWN",
        archetype_id=archetype_id,
        pattern_kind=eff_pattern,
        unpatched_sat=True,
        patched_unsat=True,
        core_patch_guards=mus_patches,
        core_transition_atoms=mus_trans,
        counterfactual_verified=all_cf_sat,
        counterfactual_witnesses=cf_map,
        structural_atoms=eff_atoms,
        core_sha256=core_sha,
        elapsed_ms=(time.perf_counter() - t0) * 1000.0,
        diagnostics=(
            f"Proven minimal Patch-Dual MUS: {len(mus_patches)} necessary patch guard(s) {mus_patches}, "
            f"{len(mus_trans)} transition atom(s) {mus_trans}, counterfactual_verified={all_cf_sat}."
        ),
    )


# ============================================================================
# 2. Structural Subsumption & Persistent Compiled Detector Library
# ============================================================================

def _atom_implies(general_val: Any, specific_val: Any) -> bool:
    """Return True if a detector requirement `general_val` is strictly weaker-or-equal (more general)
    than `specific_val` (so `general` subsumes `specific`)."""
    if isinstance(general_val, bool) and isinstance(specific_val, bool):
        return (not general_val) or specific_val
    if isinstance(general_val, (int, float)) and isinstance(specific_val, (int, float)):
        return general_val <= specific_val
    return general_val == specific_val


def detector_subsumes(general: CompiledDetectorIR, specific: CompiledDetectorIR) -> bool:
    """Return True iff `general` matches every contract/function set matched by `specific`
    (same `pattern_kind` and every predicate requirement of `general` is implied by `specific`)."""
    if general.pattern_kind != specific.pattern_kind:
        return False
    for k, gv in general.predicate_atoms.items():
        if k not in specific.predicate_atoms:
            # `general` imposes a constraint that `specific` does NOT impose -> `general` is NOT more general
            if gv is False or gv == 0:
                continue
            return False
        if not _atom_implies(gv, specific.predicate_atoms[k]):
            return False
    return True


def _seed_compiled_detectors() -> list[dict[str, Any]]:
    """Seed library with canonical detectors compiled from our verified V9-V12.2 mathematical archetypes."""
    now = datetime.now(timezone.utc).isoformat()
    return [
        CompiledDetectorIR(
            detector_id="DET-ARCH03-PAIR-ASYM",
            source_archetype_id="ARCH-03",
            name="Paired-Slot Conservation Asymmetry Detector",
            pattern_kind="PAIRED_SLOT_ASYMMETRIC_MUTATION",
            core_patch_guards=["sync_coupled_slot_invariant"],
            core_transition_atoms=["mutates_slot_a_without_slot_b", "siblings_co_mutate_a_b"],
            predicate_atoms={
                "requires_slot_asymmetry": True,
                "min_written_slots": 1,
                "min_permissionless_mutators": 2,
            },
            priority="HIGH_SIGNAL",
            proven_core_sha256="seed_arch03_v13",
            source_protocol="GammaSwap/Hydration",
            created_utc=now,
        ).to_dict(),
        CompiledDetectorIR(
            detector_id="DET-ARCH07-DIV-SIGN",
            source_archetype_id="ARCH-07",
            name="Division-Coupled Inverse & Post-Invariant Asymmetry Detector",
            pattern_kind="UNCHECKED_DIVISION_OUTPUT_COUPLING",
            core_patch_guards=["domain_sign_guard_and_post_invariant"],
            core_transition_atoms=["division_output_writes_storage"],
            predicate_atoms={
                "requires_div_ops": True,
                "min_div_ops": 1,
                "min_written_slots": 1,
            },
            priority="HIGH_SIGNAL",
            proven_core_sha256="seed_arch07_v13",
            source_protocol="Hydration",
            created_utc=now,
        ).to_dict(),
        CompiledDetectorIR(
            detector_id="DET-ARCH09-MONO-ROLLBACK",
            source_archetype_id="ARCH-09",
            name="Monotone Guard vs. Sibling Slot Rollback Detector",
            pattern_kind="MONOTONE_GUARD_SIBLING_ROLLBACK",
            core_patch_guards=["check_irreversible_marker_not_resettable_slot"],
            core_transition_atoms=["guard_reads_slot_eq_const", "sibling_decrements_or_resets_slot"],
            predicate_atoms={
                "requires_sibling_decrement": True,
                "requires_guard_on_written_slot": True,
                "min_permissionless_mutators": 2,
            },
            priority="CRITICAL_SIGNAL",
            proven_core_sha256="seed_arch09_v13",
            source_protocol="Hydration",
            created_utc=now,
        ).to_dict(),
        CompiledDetectorIR(
            detector_id="DET-ARCH10-EXTCALL-MUT",
            source_archetype_id="ARCH-10",
            name="Unexempted External-Call + State Mutation Coupling Detector",
            pattern_kind="ATOMIC_EXTCALL_MUTATION_HOOK_GAP",
            core_patch_guards=["atomic_hook_exemption_or_cei_lock"],
            core_transition_atoms=["permissionless_ext_call", "mutates_coupled_storage"],
            predicate_atoms={
                "requires_ext_calls": True,
                "min_written_slots": 1,
            },
            priority="HIGH_SIGNAL",
            proven_core_sha256="seed_arch10_v13",
            source_protocol="Hydration/Origin",
            created_utc=now,
        ).to_dict(),
    ]


class CompiledDetectorLibrary:
    """Persistent, subsumption-deduplicated library of executable Stage-0 causal detectors."""

    def __init__(self, path: str | Path = DEFAULT_DETECTORS_PATH) -> None:
        self.path = Path(path)
        self.detectors: list[CompiledDetectorIR] = self._load_or_init()

    def _load_or_init(self) -> list[CompiledDetectorIR]:
        if self.path.is_file():
            try:
                raw = json.loads(self.path.read_text(encoding="utf-8"))
                if isinstance(raw, dict) and isinstance(raw.get("detectors"), list):
                    return [CompiledDetectorIR.from_dict(x) for x in raw["detectors"]]
            except Exception:
                pass
        seeded = [CompiledDetectorIR.from_dict(x) for x in _seed_compiled_detectors()]
        self.detectors = seeded
        self.save()
        return seeded

    def save(self) -> Path:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "schema": "algevm.compiled_detectors.v13",
            "updated_utc": datetime.now(timezone.utc).isoformat(),
            "detector_count": len(self.detectors),
            "detectors": [d.to_dict() for d in self.detectors],
        }
        self.path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        return self.path

    def register_detector(
        self,
        det: CompiledDetectorIR,
        *,
        allow_subsumed: bool = False,
        persist: bool = True,
    ) -> dict[str, Any]:
        """Insert `det` with structural subsumption & dedup so the detector library never bloats.

        Returns `{"status": "ADDED" | "SUPERSEDED_NARROWER" | "SUBSUMED_SKIPPED", ...}`.
        """
        for existing in self.detectors:
            if existing.proven_core_sha256 and existing.proven_core_sha256 == det.proven_core_sha256:
                return {"status": "SUBSUMED_SKIPPED", "subsumed_by": existing.detector_id, "reason": "exact_core_hash_duplicate"}
            if not allow_subsumed and detector_subsumes(existing, det):
                return {"status": "SUBSUMED_SKIPPED", "subsumed_by": existing.detector_id, "reason": "subsumed_by_more_general_detector"}

        # Prune any existing detectors strictly subsumed by the new more-general detector
        superseded: list[str] = []
        kept: list[CompiledDetectorIR] = []
        for existing in self.detectors:
            if detector_subsumes(det, existing) and existing.detector_id != det.detector_id:
                superseded.append(existing.detector_id)
            else:
                kept.append(existing)
        kept.append(det)
        self.detectors = kept
        if persist:
            self.save()
        return {
            "status": "SUPERSEDED_NARROWER" if superseded else "ADDED",
            "detector_id": det.detector_id,
            "superseded_ids": superseded,
            "total_detectors": len(self.detectors),
        }

    def compile_and_register(
        self,
        *,
        archetype_id: str,
        name: str,
        premises: list[z3.BoolRef],
        transition_atoms: dict[str, z3.BoolRef],
        breach_predicate: z3.BoolRef,
        patch_guards: dict[str, z3.BoolRef],
        pattern_kind: str | None = None,
        structural_atoms: dict[str, Any] | None = None,
        priority: str = "HIGH_SIGNAL",
        source_protocol: str = "",
        persist: bool = True,
        timeout_ms: int = 5000,
    ) -> tuple[PatchDualCausalCore, CompiledDetectorIR | None, dict[str, Any]]:
        """End-to-end Upgrade C compiler: extract Patch-Dual MUS -> prove counterfactual -> compile IR -> dedup/store."""
        core = extract_patch_dual_causal_core(
            archetype_id=archetype_id,
            premises=premises,
            transition_atoms=transition_atoms,
            breach_predicate=breach_predicate,
            patch_guards=patch_guards,
            pattern_kind=pattern_kind,
            structural_atoms=structural_atoms,
            timeout_ms=timeout_ms,
        )
        if core.status != "PROVEN_MINIMAL_CORE" or not core.counterfactual_verified:
            return core, None, {"status": "NOT_COMPILED", "reason": core.diagnostics}

        det_id = f"DET-{archetype_id}-{core.core_sha256[:8].upper()}"
        det = CompiledDetectorIR(
            detector_id=det_id,
            source_archetype_id=archetype_id,
            name=name,
            pattern_kind=core.pattern_kind,
            core_patch_guards=list(core.core_patch_guards),
            core_transition_atoms=list(core.core_transition_atoms),
            predicate_atoms=dict(core.structural_atoms),
            priority=priority,
            proven_core_sha256=core.core_sha256,
            source_protocol=source_protocol,
            created_utc=datetime.now(timezone.utc).isoformat(),
        )
        reg = self.register_detector(det, persist=persist)
        return core, det, reg

    # ========================================================================
    # 3. Deterministic Stage-0 Execution of Compiled Detectors Over Bytecode
    # ========================================================================

    def fire_on_seam(
        self,
        seam_report: SeamReport,
        *,
        contract_addr: int,
        artifact: ContractArtifact,
        stoich_report: StoichiometryReport | None = None,
    ) -> list[DetectorHit]:
        """Fire EVERY compiled causal detector deterministically over lifted bytecode summaries (0 LLM tokens)."""
        pub_fns: list[FunctionSummary] = [
            fs
            for fn_key, fs in seam_report.functions.items()
            if seam_report.caller_classes.get(fn_key, "") != "PRIVILEGED_ADMIN" and fs.success_paths
        ]
        if not pub_fns:
            return []

        # Precompute exact structural feature indexes directly from lifted Z3 ASTs (zero string matching!)
        slot_writers: dict[int, list[str]] = {}
        slot_readers_in_guards: dict[int, list[str]] = {}
        slot_decrementers: dict[int, list[str]] = {}
        slot_incrementers: dict[int, list[str]] = {}
        div_fns: list[tuple[FunctionSummary, int]] = []
        ext_mut_fns: list[FunctionSummary] = []
        temporal_div_fns: list[FunctionSummary] = []

        def _ast_contains_slot_select(expr: Any, target_slot: int) -> bool:
            stack = [expr]
            seen: set[int] = set()
            while stack:
                cur = stack.pop()
                if not z3.is_expr(cur):
                    continue
                cid = cur.get_id()
                if cid in seen:
                    continue
                seen.add(cid)
                if z3.is_app(cur):
                    if cur.decl().kind() == z3.Z3_OP_SELECT and cur.num_args() == 2:
                        idx = cur.arg(1)
                        if z3.is_bv_value(idx) and idx.as_long() == target_slot:
                            return True
                    for i in range(cur.num_args()):
                        stack.append(cur.arg(i))
            return False

        def _ast_contains_sym(expr: Any, target_sym: Any) -> bool:
            if target_sym is None or not z3.is_expr(target_sym):
                return False
            stack = [expr]
            seen: set[int] = set()
            while stack:
                cur = stack.pop()
                if not z3.is_expr(cur):
                    continue
                if cur.eq(target_sym):
                    return True
                cid = cur.get_id()
                if cid in seen:
                    continue
                seen.add(cid)
                if z3.is_app(cur):
                    for i in range(cur.num_args()):
                        stack.append(cur.arg(i))
            return False

        from algevm.induction import _is_reentrancy_lock_noop
        from algevm.sym_evm import as_int, fold_concrete_keccak

        def _non_lock_writes(p: Any) -> list[Any]:
            out = []
            for ws in (p.written_slots or []):
                wi = as_int(fold_concrete_keccak(ws))
                if wi is not None and _is_reentrancy_lock_noop(p, wi):
                    continue
                out.append(ws)
            return out

        for fs in pub_fns:
            div_cnt = sum(len(p.div_ops) for p in fs.success_paths)
            if div_cnt > 0:
                div_fns.append((fs, div_cnt))
            if any(p.ext_calls and (_non_lock_writes(p) or getattr(p, "kv_writes", None)) for p in fs.success_paths):
                ext_mut_fns.append(fs)
            if div_cnt > 0 and any(
                (
                    _ast_contains_sym(p.path_cond, p.timestamp_sym)
                    or _ast_contains_sym(p.path_cond, p.blocknum_sym)
                    or any(
                        _ast_contains_sym(z3.Select(p.storage_out, z3.BitVecVal(sl, 256)), p.timestamp_sym)
                        or _ast_contains_sym(z3.Select(p.storage_out, z3.BitVecVal(sl, 256)), p.blocknum_sym)
                        for sl in fs.write_base_slots
                    )
                )
                for p in fs.success_paths
            ):
                temporal_div_fns.append(fs)

            for sl in fs.write_base_slots:
                slot_writers.setdefault(sl, []).append(fs.signature)
            for p in fs.success_paths[:4]:
                non_abi_guards = [g.expr for g in p.guards if g.kind != "abi"]
                for sl in fs.read_base_slots:
                    if any(_ast_contains_slot_select(ge, sl) for ge in non_abi_guards):
                        slot_readers_in_guards.setdefault(sl, [])
                        if fs.signature not in slot_readers_in_guards[sl]:
                            slot_readers_in_guards[sl].append(fs.signature)
                for sl in fs.write_base_slots:
                    sl_bv = z3.BitVecVal(sl, 256)
                    pre_expr = z3.Select(p.storage_in, sl_bv)
                    post_expr = z3.simplify(z3.Select(p.storage_out, sl_bv))
                    # Exact Z3 rollback/decrement check: can this path decrease slot `sl` (including reset to 0)?
                    s_dec = z3.Solver()
                    s_dec.set("timeout", 400)
                    s_dec.add(p.path_cond, z3.ULT(post_expr, pre_expr))
                    if s_dec.check() == z3.sat:
                        slot_decrementers.setdefault(sl, [])
                        if fs.signature not in slot_decrementers[sl]:
                            slot_decrementers[sl].append(fs.signature)
                    s_inc = z3.Solver()
                    s_inc.set("timeout", 400)
                    s_inc.add(p.path_cond, z3.UGT(post_expr, pre_expr))
                    if s_inc.check() == z3.sat:
                        slot_incrementers.setdefault(sl, [])
                        if fs.signature not in slot_incrementers[sl]:
                            slot_incrementers[sl].append(fs.signature)

        # Pairwise co-mutation asymmetry index
        asymmetric_pairs: list[tuple[int, int, str, list[str]]] = []
        mut_slots = sorted(slot_writers.keys())
        for i in range(len(mut_slots)):
            for j in range(i + 1, len(mut_slots)):
                sa, sb = mut_slots[i], mut_slots[j]
                wa, wb = set(slot_writers[sa]), set(slot_writers[sb])
                both = sorted(wa & wb)
                if not both:
                    continue
                for only_a in sorted(wa - wb):
                    asymmetric_pairs.append((sa, sb, only_a, both))
                for only_b in sorted(wb - wa):
                    asymmetric_pairs.append((sb, sa, only_b, both))

        hits: list[DetectorHit] = []
        for det in self.detectors:
            atoms = det.predicate_atoms
            min_mut = int(atoms.get("min_permissionless_mutators", 1))
            if len(pub_fns) < min_mut:
                continue

            if det.pattern_kind == "MONOTONE_GUARD_SIBLING_ROLLBACK":
                for sl, dec_fns in slot_decrementers.items():
                    guard_fns = slot_readers_in_guards.get(sl, [])
                    inc_fns = slot_incrementers.get(sl, [])
                    # Sibling guard trusts slot while another permissionless path resets/decrements it!
                    cross_guards = [gf for gf in guard_fns if gf not in dec_fns]
                    if cross_guards or (inc_fns and any(df not in inc_fns for df in dec_fns)):
                        matched_fns = sorted(set(dec_fns + cross_guards + inc_fns))
                        det.hit_count += 1
                        hits.append(
                            DetectorHit(
                                detector_id=det.detector_id,
                                source_archetype_id=det.source_archetype_id,
                                pattern_kind=det.pattern_kind,
                                priority=det.priority,
                                contract=artifact.name,
                                address=hex(contract_addr),
                                functions=matched_fns,
                                slots=[f"slot[{sl}]"],
                                matched_atoms=["sibling_reset_or_decrement", "guarded_or_incremented_slot"],
                                math_summary=(
                                    f"[Compiled Detector {det.detector_id} <- {det.source_archetype_id}] "
                                    f"Slot[{sl}] is trusted/guarded by {cross_guards or inc_fns} while "
                                    f"permissionless sibling {dec_fns} resets or decrements it — test rollback bypass!"
                                ),
                                details={
                                    "slot": sl,
                                    "rollback_functions": dec_fns,
                                    "trusting_functions": cross_guards or inc_fns,
                                    "core_patch_guards": det.core_patch_guards,
                                },
                            )
                        )
                        break

            elif det.pattern_kind == "PAIRED_SLOT_ASYMMETRIC_MUTATION":
                # Fire on either explicit stoichiometric LOO broken symmetries or direct paired-slot asymmetry
                if stoich_report is not None and stoich_report.broken_symmetries:
                    bs = stoich_report.broken_symmetries[0]
                    det.hit_count += 1
                    hits.append(
                        DetectorHit(
                            detector_id=det.detector_id,
                            source_archetype_id=det.source_archetype_id,
                            pattern_kind=det.pattern_kind,
                            priority=det.priority,
                            contract=artifact.name,
                            address=hex(contract_addr),
                            functions=[bs.breaker_function],
                            slots=list(bs.law.coeffs.keys()),
                            matched_atoms=["stoich_loo_broken_symmetry", "paired_slot_asymmetry"],
                            math_summary=(
                                f"[Compiled Detector {det.detector_id} <- {det.source_archetype_id}] "
                                f"`{bs.breaker_function}` breaks coupled conservation law `{bs.law.equation_str}` "
                                f"(missing proven core guard: {det.core_patch_guards})."
                            ),
                            details={"breaker": bs.breaker_function, "core_patch_guards": det.core_patch_guards},
                        )
                    )
                elif asymmetric_pairs:
                    sa, sb, asym_fn, both = asymmetric_pairs[0]
                    det.hit_count += 1
                    hits.append(
                        DetectorHit(
                            detector_id=det.detector_id,
                            source_archetype_id=det.source_archetype_id,
                            pattern_kind=det.pattern_kind,
                            priority=det.priority,
                            contract=artifact.name,
                            address=hex(contract_addr),
                            functions=[asym_fn] + both[:2],
                            slots=[f"slot[{sa}]", f"slot[{sb}]"],
                            matched_atoms=["paired_slot_asymmetry"],
                            math_summary=(
                                f"[Compiled Detector {det.detector_id} <- {det.source_archetype_id}] "
                                f"`{asym_fn}` mutates slot[{sa}] without coupled slot[{sb}] (co-mutated by {both})."
                            ),
                            details={"asymmetric_fn": asym_fn, "co_mutators": both, "core_patch_guards": det.core_patch_guards},
                        )
                    )

            elif det.pattern_kind == "UNCHECKED_DIVISION_OUTPUT_COUPLING":
                min_divs = int(atoms.get("min_div_ops", 1))
                min_wr = int(atoms.get("min_written_slots", 0))
                matched = [
                    (fs, dc)
                    for fs, dc in div_fns
                    if dc >= min_divs
                    and (
                        len(fs.write_base_slots | fs.write_mapping_roots) >= min_wr
                        or any(len(getattr(p, "kv_writes", None) or []) >= min_wr for p in fs.success_paths)
                    )
                ]
                if matched:
                    matched.sort(key=lambda x: x[1], reverse=True)
                    top_fs, top_dc = matched[0]
                    det.hit_count += 1
                    hits.append(
                        DetectorHit(
                            detector_id=det.detector_id,
                            source_archetype_id=det.source_archetype_id,
                            pattern_kind=det.pattern_kind,
                            priority=det.priority,
                            contract=artifact.name,
                            address=hex(contract_addr),
                            functions=[fs.signature for fs, _ in matched[:3]],
                            slots=[f"slot[{s}]" for s in sorted(top_fs.write_base_slots)[:4]] or ["return[0]"],
                            matched_atoms=[f"div_ops>={min_divs}", "mutates_coupled_state"],
                            math_summary=(
                                f"[Compiled Detector {det.detector_id} <- {det.source_archetype_id}] "
                                f"`{top_fs.signature}` performs {top_dc} division/modulo op(s) coupled to state writes "
                                f"— run Spec-vs-Impl Differential Oracle & Compositional Leak Maximization."
                            ),
                            details={"top_fn": top_fs.signature, "div_ops": top_dc, "core_patch_guards": det.core_patch_guards},
                        )
                    )

            elif det.pattern_kind == "ATOMIC_EXTCALL_MUTATION_HOOK_GAP":
                if ext_mut_fns:
                    det.hit_count += 1
                    hits.append(
                        DetectorHit(
                            detector_id=det.detector_id,
                            source_archetype_id=det.source_archetype_id,
                            pattern_kind=det.pattern_kind,
                            priority=det.priority,
                            contract=artifact.name,
                            address=hex(contract_addr),
                            functions=[fs.signature for fs in ext_mut_fns[:3]],
                            slots=[f"slot[{s}]" for s in sorted(ext_mut_fns[0].write_base_slots)[:4]],
                            matched_atoms=["permissionless_ext_call", "state_mutation_alongside_call"],
                            math_summary=(
                                f"[Compiled Detector {det.detector_id} <- {det.source_archetype_id}] "
                                f"{[fs.signature for fs in ext_mut_fns[:3]]} mix external calls with storage writes "
                                f"— verify reentrancy, fee-payer scope, and stateful fuse exemptions."
                            ),
                            details={"functions": [fs.signature for fs in ext_mut_fns], "core_patch_guards": det.core_patch_guards},
                        )
                    )

            elif det.pattern_kind == "TEMPORAL_SCALING_DIVISION_ASYMMETRY":
                if temporal_div_fns:
                    det.hit_count += 1
                    hits.append(
                        DetectorHit(
                            detector_id=det.detector_id,
                            source_archetype_id=det.source_archetype_id,
                            pattern_kind=det.pattern_kind,
                            priority=det.priority,
                            contract=artifact.name,
                            address=hex(contract_addr),
                            functions=[fs.signature for fs in temporal_div_fns[:3]],
                            slots=[f"slot[{s}]" for s in sorted(temporal_div_fns[0].write_base_slots)[:4]],
                            matched_atoms=["temporal_guard_dep", "division_scaling"],
                            math_summary=(
                                f"[Compiled Detector {det.detector_id} <- {det.source_archetype_id}] "
                                f"{[fs.signature for fs in temporal_div_fns[:3]]} couple timestamp/block deltas with "
                                f"integer division — run Parametric Arming Search over (Delta_t, Delta_B)."
                            ),
                            details={"functions": [fs.signature for fs in temporal_div_fns], "core_patch_guards": det.core_patch_guards},
                        )
                    )

            else:
                # General conjunction over arbitrary predicate_atoms
                need_div = bool(atoms.get("requires_div_ops", False))
                need_ext = bool(atoms.get("requires_ext_calls", False))
                need_asym = bool(atoms.get("requires_slot_asymmetry", False))
                if (not need_div or div_fns) and (not need_ext or ext_mut_fns) and (not need_asym or asymmetric_pairs):
                    det.hit_count += 1
                    hits.append(
                        DetectorHit(
                            detector_id=det.detector_id,
                            source_archetype_id=det.source_archetype_id,
                            pattern_kind=det.pattern_kind,
                            priority=det.priority,
                            contract=artifact.name,
                            address=hex(contract_addr),
                            functions=[pub_fns[0].signature],
                            slots=[f"slot[{s}]" for s in sorted(pub_fns[0].write_base_slots)[:4]],
                            matched_atoms=sorted(atoms.keys()),
                            math_summary=(
                                f"[Compiled Detector {det.detector_id} <- {det.source_archetype_id}] "
                                f"Matched general proven causal atoms {sorted(atoms.keys())}."
                            ),
                            details={"core_patch_guards": det.core_patch_guards},
                        )
                    )

        return hits
