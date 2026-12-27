"""Continuum V9 x algevm Tamper-Evident Verification Receipt Ledger & Anti-Bypass Gate (`receipts.py`).

Mechanically enforces that NO agent, worker, or swarm can bypass real bytecode lifting,
Stage-0 Seam Triage, Cross-Function Desync Mining, CEGAR / Bytecode Induction (with 3-Check
Vacuity Guard), Proof-Judo UNSAT diagnosis, or independent Clean-Room Prosecutor gating.

Every verification primitive writes a canonical SHA-256-sealed JSON receipt into:
  `<manifold_dir>/artifacts/algevm_receipts/<receipt_id>.json`

Both `continuum audit-health --strict-v9` and the Antigravity `run_workflow` Swarm OS
mechanically verify every receipt file on disk (recomputing SHA-256 integrity hashes and
checking distinct Swarm role separation) before allowing any phase or audit to close.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
from typing import Any

from algevm.coverage import attach, coverage_violations, undersampled_receipts


VALID_RECEIPT_KINDS = {
    "preflight",
    "socratic",
    "spec_summary",
    "triage",
    "lift",
    "desync",
    "desync_chain",
    "cegar",
    "induction",
    "nstep",
    "judo",
    "composition",
    "self_verify",
    "prosecutor_gate",
    # Continuum V11 / algevm v1.0 Formal Breakthrough Receipts
    "stoichiometry",
    "egraph",
    "chc_spacer",
    "tropical_accel",
    "farkas_cliff",
    "diff_calculus",
    "forge_poc",
    # Continuum V12 / algevm v2.0 Attack-First Real-Dependency & Shock Receipts
    "dep_hydration",
    "shock_probe",
    "readonly_reentrancy",
    "sink_scan",
    # NOTE: `"fast_kill"` REMOVED — claiming a seam is clean is forbidden (`V14_CLEANLINESS_CLAIM_FORBIDDEN`).
    # Continuum V12.2 / algevm v2.2 Engine-First Grounded Formal Discovery Receipts
    "engine_discovery",
    # Continuum V13 / algevm v3.0 Capability-Rise Generator Receipts (C, A, B, D) + V13.1 Novelty Audit
    "causal_detector",
    "compositional_leak",
    "spec_diff_oracle",
    "parametric_arming",
    "novelty_audit",
    "known_issue_audit",
    # Continuum V14.2 Wave-2 Compositional Self-Play Receipts
    "patch_self_play",
    "wave2_composition",
    # Continuum V14.3 Economic-magnitude grounding (loss must be executed + conservation-bounded)
    "economic_grounding",
}

SWARM_ROLES = {
    "stage0_compiler",
    "seam_mathematician",
    "desync_inductor",
    "proof_judo_router",
    "nstep_escalator",
    "cross_seam_collider",
    "red_team_breaker",
    "clean_room_prosecutor",  # Legacy V9 alias for independent witness certification
}

CERTIFIER_ROLES = {"red_team_breaker", "clean_room_prosecutor"}


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str)


def compute_receipt_sha256(kind: str, role: str, agent_id: str, payload: dict[str, Any]) -> str:
    body = {
        "kind": kind,
        "role": role,
        "agent_id": agent_id,
        "payload": payload,
    }
    return hashlib.sha256(_canonical_json(body).encode("utf-8")).hexdigest()


def receipts_dir_for(manifold_dir: str | Path) -> Path:
    base = Path(manifold_dir)
    if base.name == "algevm_receipts":
        return base
    return base / "artifacts" / "algevm_receipts"


class ReceiptLedger:
    """Append-only, SHA-256-sealed receipt store for Continuum V9 x algevm runs."""

    def __init__(
        self,
        manifold_dir: str | Path,
        *,
        role: str = "seam_mathematician",
        agent_id: str = "worker-default",
    ) -> None:
        self.manifold_dir = Path(manifold_dir)
        self.dir = receipts_dir_for(self.manifold_dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.role = role
        self.agent_id = agent_id

    def _next_seq(self, kind: str) -> int:
        existing = list(self.dir.glob(f"{kind}_*.json"))
        return len(existing) + 1

    def emit(
        self,
        kind: str,
        payload: dict[str, Any],
        *,
        role: str | None = None,
        agent_id: str | None = None,
    ) -> dict[str, Any]:
        if kind not in VALID_RECEIPT_KINDS:
            raise ValueError(f"Unknown algevm receipt kind: {kind!r}")
        eff_role = role or self.role
        eff_agent = agent_id or self.agent_id
        # Normalize payload through JSON round-trip so hash is 100% reproducible on disk reload
        norm_payload = attach(json.loads(json.dumps(payload, default=str)))
        digest = compute_receipt_sha256(kind, eff_role, eff_agent, norm_payload)
        seq = self._next_seq(kind)
        receipt_id = f"{kind}_{seq:04d}_{digest[:10]}"
        record = {
            "schema": "algevm.receipt.v9",
            "receipt_id": receipt_id,
            "kind": kind,
            "role": eff_role,
            "agent_id": eff_agent,
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "payload": norm_payload,
            "payload_sha256": digest,
        }
        out_path = self.dir / f"{receipt_id}.json"
        tmp_path = self.dir / f".{receipt_id}.{os.getpid()}.tmp"
        tmp_path.write_text(json.dumps(record, indent=2, sort_keys=True), encoding="utf-8")
        os.replace(tmp_path, out_path)
        self._update_index(record, out_path.name)
        return record

    def _update_index(self, record: dict[str, Any], filename: str) -> None:
        idx_path = self.dir / "index.json"
        if idx_path.exists():
            try:
                idx = json.loads(idx_path.read_text(encoding="utf-8"))
            except Exception:
                idx = {"schema": "algevm.receipt_index.v9", "entries": []}
        else:
            idx = {"schema": "algevm.receipt_index.v9", "entries": []}
        idx.setdefault("entries", []).append(
            {
                "receipt_id": record["receipt_id"],
                "kind": record["kind"],
                "role": record["role"],
                "agent_id": record["agent_id"],
                "file": filename,
                "payload_sha256": record["payload_sha256"],
                "timestamp_utc": record["timestamp_utc"],
            }
        )
        tmp_idx = self.dir / f".index.{os.getpid()}.tmp"
        tmp_idx.write_text(json.dumps(idx, indent=2, sort_keys=True), encoding="utf-8")
        try:
            os.replace(tmp_idx, idx_path)
        except OSError:
            tmp_idx.unlink(missing_ok=True)


@dataclass
class V9GateReport:
    """Deterministic anti-bypass verification verdict across all on-disk algevm V9 receipts."""

    passed: bool
    receipts_dir: str
    total_receipts: int
    counts_by_kind: dict[str, int] = field(default_factory=dict)
    distinct_roles: list[str] = field(default_factory=list)
    distinct_agents: list[str] = field(default_factory=list)
    violations: list[dict[str, Any]] = field(default_factory=list)
    summary: str = ""
    undersampled_absences: dict[str, list[str]] = field(default_factory=dict)  # axis -> receipt ids
    known_duplicates: dict[str, list[str]] = field(default_factory=dict)  # finding receipt -> published issue ids

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": "algevm.v9_gate_report.v1",
            "passed": self.passed,
            "receipts_dir": self.receipts_dir,
            "total_receipts": self.total_receipts,
            "counts_by_kind": dict(self.counts_by_kind),
            "distinct_roles": list(self.distinct_roles),
            "distinct_agents": list(self.distinct_agents),
            "violations": list(self.violations),
            "summary": self.summary,
            "undersampled_absences": {k: list(v) for k, v in self.undersampled_absences.items()},
            "known_duplicates": {k: list(v) for k, v in self.known_duplicates.items()},
        }


def load_and_verify_receipts(manifold_dir: str | Path) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Load all receipt JSON files and verify every SHA-256 seal. Returns `(valid_receipts, tampered_errors)`."""
    rdir = receipts_dir_for(manifold_dir)
    if not rdir.exists():
        return [], []
    valid: list[dict[str, Any]] = []
    tampered: list[dict[str, Any]] = []
    for p in sorted(rdir.glob("*.json")):
        if p.name == "index.json":
            continue
        try:
            rec = json.loads(p.read_text(encoding="utf-8"))
        except Exception as exc:
            tampered.append({"code": "V9_TAMPERED_RECEIPT_HASH", "file": p.name, "reason": f"corrupt JSON: {exc}"})
            continue
        kind = str(rec.get("kind", ""))
        role = str(rec.get("role", ""))
        agent_id = str(rec.get("agent_id", ""))
        payload = rec.get("payload")
        claimed = str(rec.get("payload_sha256", ""))
        if kind not in VALID_RECEIPT_KINDS or not isinstance(payload, dict):
            tampered.append({"code": "V9_TAMPERED_RECEIPT_HASH", "file": p.name, "reason": "invalid kind or payload"})
            continue
        expected = compute_receipt_sha256(kind, role, agent_id, payload)
        if expected != claimed:
            tampered.append(
                {
                    "code": "V9_TAMPERED_RECEIPT_HASH",
                    "file": p.name,
                    "reason": f"SHA-256 mismatch (claimed={claimed[:12]}, expected={expected[:12]})",
                }
            )
            continue
        valid.append(rec)
    return valid, tampered


def verify_v9_receipt_gate(
    manifold_dir: str | Path,
    *,
    require_swarm_roles: bool = True,
    require_desync_mining: bool = True,
    require_cegar_or_induction: bool = True,
    require_judo_on_unsat: bool = True,
    require_socratic_dialectic: bool = False,
    require_v11_formal: bool = False,
    require_v12_attack_first: bool = False,
    require_v13_novelty: bool = False,
    require_v14_steering: bool = False,
    require_wave2_selfplay: bool = False,
    min_distinct_roles: int = 3,
    min_distinct_agents: int = 2,
) -> V9GateReport:
    """Mechanically enforce ALL Continuum V9 x algevm anti-bypass laws on disk receipts."""
    rdir = receipts_dir_for(manifold_dir)
    valid, tampered = load_and_verify_receipts(manifold_dir)
    violations: list[dict[str, Any]] = list(tampered)

    counts: dict[str, int] = {k: 0 for k in sorted(VALID_RECEIPT_KINDS)}
    roles: set[str] = set()
    agents: set[str] = set()
    for rec in valid:
        k = rec["kind"]
        counts[k] = counts.get(k, 0) + 1
        if rec.get("role"):
            roles.add(str(rec["role"]))
        if rec.get("agent_id"):
            agents.add(str(rec["agent_id"]))

    # Gate 1: Stage-0 Bytecode Triage MUST exist
    if counts.get("triage", 0) == 0:
        violations.append(
            {
                "code": "V9_ZERO_BYTECODE_TRIAGE",
                "severity": "critical",
                "reason": "Missing Stage-0 SeamTriage receipt: zero bytecode triage performed.",
            }
        )

    # Gate 2: Real Bytecode Lifting MUST exist with >= 1 concrete success path
    lift_recs = [r for r in valid if r["kind"] == "lift"]
    nonzero_lifts = [r for r in lift_recs if int(r["payload"].get("success_paths", 0)) > 0]
    if not nonzero_lifts:
        violations.append(
            {
                "code": "V9_ZERO_BYTECODE_LIFTS",
                "severity": "critical",
                "reason": "Zero real EVM bytecode functions lifted with success_paths > 0 (manual Solidity reading is NOT accepted).",
            }
        )

    # Gate 3: Cross-Function Asymmetric Desync Mining MUST run
    if require_desync_mining and counts.get("desync", 0) == 0:
        violations.append(
            {
                "code": "V9_ZERO_DESYNC_MINING",
                "severity": "high",
                "reason": "Missing CrossFunctionDesyncMiner bytecode slot-asymmetry receipt.",
            }
        )

    # Gate 4: CEGAR / Bytecode Induction / N-Step Acceleration with 3-Check Vacuity Guard MUST exist
    cegar_recs = [r for r in valid if r["kind"] == "cegar"]
    ind_recs = [r for r in valid if r["kind"] == "induction"]
    nstep_recs = [r for r in valid if r["kind"] == "nstep"]
    chain_recs = [r for r in valid if r["kind"] == "desync_chain"]
    v11_formal_recs = [
        r
        for r in valid
        if r["kind"] in (
            "stoichiometry",
            "egraph",
            "chc_spacer",
            "tropical_accel",
            "farkas_cliff",
            "diff_calculus",
            "forge_poc",
            "causal_detector",
            "compositional_leak",
            "spec_diff_oracle",
            "parametric_arming",
            "novelty_audit",
            "patch_self_play",
            "wave2_composition",
        )
    ]

    # Reject any vacuous full-proof certification claim.
    # NOTE (V9.1): `PARTIAL_PATH_PROVED` explicitly records partial path coverage (`paths_proved > 0`
    # with some infeasible/unreached sibling paths skipped) and is NOT a vacuity violation as long as
    # `paths_proved > 0`. Full `INDUCTIVELY_PROVED` and `BYTECODE_FAITHFUL` STILL strictly require
    # `vacuity_verified=True` across ALL checked paths!
    for r in cegar_recs:
        st = r["payload"].get("status")
        if st == "BYTECODE_FAITHFUL" and not r["payload"].get("vacuity_verified", False):
            violations.append(
                {
                    "code": "V9_VACUOUS_PROOF_BLOCKED",
                    "severity": "critical",
                    "reason": f"CEGAR receipt {r['receipt_id']} claimed BYTECODE_FAITHFUL without vacuity_verified=True.",
                }
            )
    for r in ind_recs:
        st = r["payload"].get("status")
        if st == "INDUCTIVELY_PROVED" and not r["payload"].get("vacuity_verified", False):
            violations.append(
                {
                    "code": "V9_VACUOUS_PROOF_BLOCKED",
                    "severity": "critical",
                    "reason": f"Induction receipt {r['receipt_id']} claimed INDUCTIVELY_PROVED without vacuity_verified=True.",
                }
            )
        if st == "PARTIAL_PATH_PROVED" and int(r["payload"].get("paths_proved", 0)) <= 0:
            violations.append(
                {
                    "code": "V9_VACUOUS_PROOF_BLOCKED",
                    "severity": "critical",
                    "reason": f"Induction receipt {r['receipt_id']} claimed PARTIAL_PATH_PROVED with paths_proved=0.",
                }
            )

    verified_math = [
        r
        for r in (cegar_recs + ind_recs + nstep_recs + chain_recs + v11_formal_recs)
        if r["payload"].get("vacuity_verified", False)
        or r["payload"].get("cegar_vacuity_verified", False)
        or r["payload"].get("dual_world_verified", False)
        or r["payload"].get("concrete_verified", False)
        or r["payload"].get("lyapunov_verified", False)
        or r["payload"].get("independently_verified_unsat", False)
        or r["payload"].get("passed", False)
        or (r["kind"] == "stoichiometry" and (int(r["payload"].get("linear_laws_count", 0)) > 0 or int(r["payload"].get("broken_symmetries_count", 0)) > 0))
        or (r["kind"] == "egraph" and r["payload"].get("proven_sign") in ("ZERO", "NON_POSITIVE", "NEGATIVE", "NON_NEGATIVE", "POSITIVE"))
        or (r["payload"].get("status") == "PARTIAL_PATH_PROVED" and int(r["payload"].get("paths_proved", 0)) > 0)
        or r["payload"].get("status") in (
            "DIVERGENCE_FOUND",
            "CTI_FOUND",
            "BASE_CASE_VIOLATED_LIVE",
            "CHAIN_SYNTHESIZED",
            "COUNTEREXAMPLE_VERIFIED",
            "INDUCTIVELY_SAFE_UNBOUNDED",
            "POSITIVE_CYCLE_FOUND",
            "UNIVERSAL_DEADLOCK_CERTIFIED",
            "ANOMALY_VERIFIED",
            "PROVEN_MINIMAL_CORE",
            "COMPOSITIONAL_LEAK_MAXIMIZED",
            "UNBOUNDED_LEAK_FOUND",
            "ZERO_LEAK_SELF_CORRECTED",
            "DIVERGENCES_HARVESTED",
            "SPEC_IMPL_EQUIVALENT",
            "ARMED_NOW_LIVE",
            "ARMED_NATURAL_REACHABLE",
            "UNARMED_ACROSS_REGION",
            "SELF_PLAY_CONVERGED",
            "SELF_PLAY_PATCH_BROKEN",
            "WAVE2_ESCALATED",
        )
        or (
            r["kind"] == "novelty_audit"
            and r["payload"].get("tier") in ("MOAT_UNIQUE", "MOAT_UNIQUE_CANDIDATE", "MODERATE_NOVELTY")
        )
    ]
    if require_cegar_or_induction and not verified_math:
        violations.append(
            {
                "code": "V9_ZERO_CEGAR_OR_INDUCTION",
                "severity": "critical",
                "reason": "Zero bytecode-verified CEGAR reductions, inductive proofs/CTIs, desync chains, or CEGAR-verified n-step escalations on disk.",
            }
        )

    # Gate 5: UNSAT probes MUST emit UnsatCoreProofJudo diagnosis (no lazy silent UNSAT!)
    if require_judo_on_unsat:
        unsat_comps = [
            r for r in valid if r["kind"] == "composition" and "UNSAT" in str(r["payload"].get("status", ""))
        ]
        judo_recs = [r for r in valid if r["kind"] == "judo"]
        if unsat_comps and not judo_recs:
            violations.append(
                {
                    "code": "V9_UNVERIFIED_UNSAT_NO_JUDO",
                    "severity": "high",
                    "reason": f"{len(unsat_comps)} composition probe(s) returned UNSAT with zero UnsatCoreProofJudo receipts.",
                }
            )

    # Gate 6: Multi-Agent Swarm Speciation (BLOCKS single-agent bypass!)
    if require_swarm_roles:
        if len(roles) < min_distinct_roles or len(agents) < min_distinct_agents:
            violations.append(
                {
                    "code": "V9_SINGLE_AGENT_BYPASS_BLOCKED",
                    "severity": "critical",
                    "reason": (
                        f"Swarm speciation violated: observed {len(roles)} role(s) {sorted(roles)} "
                        f"and {len(agents)} agent_id(s) {sorted(agents)}; require >= {min_distinct_roles} distinct roles "
                        f"and >= {min_distinct_agents} distinct agent IDs."
                    ),
                }
            )

    # Gate 7: Independent Offensive Red-Team Breaker / Clean-Room Certifier Gate for any surviving payable witness
    witness_comps = [
        r
        for r in valid
        if r["kind"] in ("composition", "desync_chain", "self_verify")
        and r["payload"].get("status") in ("WITNESS_VERIFIED", "CHAIN_SYNTHESIZED", "SELF_VERIFIED_PAYABLE")
        and bool(r["payload"].get("payability_passed", False))
    ]
    pros_recs = [r for r in valid if r["kind"] == "prosecutor_gate"]
    if witness_comps:
        passing_pros = [
            r
            for r in pros_recs
            if bool(r["payload"].get("passed", False))
            and str(r.get("role", "")) in CERTIFIER_ROLES
        ]
        if not passing_pros:
            violations.append(
                {
                    "code": "V9_PROSECUTOR_GATE_MISSING",
                    "severity": "critical",
                    "reason": (
                        f"{len(witness_comps)} payable witness(es) reported without an independent "
                        f"`red_team_breaker`/`clean_room_prosecutor` passing `prosecutor_gate` receipt."
                    ),
                }
            )
        else:
            # Verify certifier agent_id is distinct from the offensive agent that found the witness
            offense_agents = {str(r.get("agent_id", "")) for r in witness_comps}
            pros_agents = {str(r.get("agent_id", "")) for r in passing_pros}
            if require_swarm_roles and pros_agents.issubset(offense_agents):
                violations.append(
                    {
                        "code": "V9_SELF_PROSECUTION_BLOCKED",
                        "severity": "critical",
                        "reason": f"Certifier agent(s) {sorted(pros_agents)} overlap offensive witness agent(s) {sorted(offense_agents)}!",
                    }
                )

    # Gate 8 (V10 Cyborg Anti-Goodhart Gate): Require Socratic Conservation-First & Dialectic Rigor
    # Eliminates leaf-view CEGAR spam and unchallenged "safe because X" seam closures!
    if require_socratic_dialectic:
        soc_recs = [r for r in valid if r["kind"] == "socratic"]
        cons_specs = [r for r in soc_recs if r["payload"].get("kind") == "conservation_spec"]
        conj_recs = [r for r in soc_recs if r["payload"].get("kind") == "conjecture"]
        chal_recs = [r for r in soc_recs if r["payload"].get("kind") == "assumption_challenge"]

        if not cons_specs:
            violations.append(
                {
                    "code": "V10_MISSING_CONSERVATION_SPEC",
                    "severity": "critical",
                    "reason": (
                        "Zero Socratic ConservationSpec receipts on disk: V10 requires a coupled "
                        "balance-sheet / conservation abstraction over >=2 bytecode slots/tokens BEFORE solver closure."
                    ),
                }
            )

        # Latest state per conjecture_id (later receipts supersede earlier OPEN states)
        latest_conj: dict[str, dict[str, Any]] = {}
        for r in conj_recs:
            cid = str(r["payload"].get("conjecture_id", ""))
            if cid:
                latest_conj[cid] = r["payload"]

        coupled_conj = [
            c for c in latest_conj.values() if c.get("scope") in ("system_coupled", "cross_contract")
        ]
        multi_tx_comps = [
            r for r in valid if r["kind"] == "composition" and int(r["payload"].get("tx_count", 0)) >= 2
        ]
        if not coupled_conj and not chain_recs and not multi_tx_comps:
            violations.append(
                {
                    "code": "V10_LEAF_ONLY_CEGAR_BLOCKED",
                    "severity": "critical",
                    "reason": (
                        "Goodhart's Receipt Trap blocked: only leaf-helper checks observed with zero "
                        "system_coupled/cross_contract Socratic conjectures, desync chains, or multi-tx compositions."
                    ),
                }
            )

        # Unconditionally block any cleanliness/soundness claim ("PROVED_SOUND", "CLEAN", "SAFE", "fast_kill")
        forbidden_claims = [
            cid
            for cid, c in latest_conj.items()
            if str(c.get("status", "")).upper() in ("PROVED_SOUND", "CLEAN", "SAFE", "NO_BUGS", "FAST_KILL_CLEAN_SEAM")
        ]
        if forbidden_claims or any(
            r.get("kind") == "fast_kill" or str(r.get("payload", {}).get("verdict", "")).upper() == "FAST_KILL_CLEAN_SEAM"
            for r in valid
        ):
            violations.append(
                {
                    "code": "V14_CLEANLINESS_CLAIM_FORBIDDEN",
                    "severity": "critical",
                    "reason": (
                        f"Forbidden cleanliness/soundness claim detected (conjectures={sorted(forbidden_claims)}). "
                        f"Bounded UNSAT or surviving one shock never proves a protocol clean — remove `PROVED_SOUND` "
                        f"and `fast_kill` claims, challenge assumptions (`!A`), and pivot wider/deeper."
                    ),
                }
            )

        # Any conjecture closed without finding a breach must have >=1 AssumptionChallenge (!A)!
        challenged_ids = {str(r["payload"].get("conjecture_id", "")) for r in chal_recs}
        unprobed_closed = [
            cid
            for cid, c in latest_conj.items()
            if c.get("status") in ("HYPOTHESIS_UNSAT_IN_MODEL", "OBSTRUCTED_NEEDS_PIVOT", "UNRESOLVED_SEARCH_BOUNDARY")
            and cid not in challenged_ids
        ]
        if unprobed_closed:
            violations.append(
                {
                    "code": "V10_UNPROBED_SAFE_ASSUMPTION",
                    "severity": "high",
                    "reason": (
                        f"Conjecture(s) {sorted(unprobed_closed)} were closed without a breach "
                        f"and with zero AssumptionChallenge receipts testing their negated safe assumption (!A)."
                    ),
                }
            )

    # Gate 9 (V11 Formal Breakthrough Gate): Require >=1 V11 zero-template algebraic discovery receipt!
    if require_v11_formal and not v11_formal_recs:
        violations.append(
            {
                "code": "V11_MISSING_ALGEBRAIC_BREAKTHROUGH",
                "severity": "critical",
                "reason": (
                    "Zero Continuum V11 formal receipts (`stoichiometry`, `egraph`, `chc_spacer`, "
                    "`tropical_accel`, `farkas_cliff`, `diff_calculus`, `forge_poc`) on disk."
                ),
            }
        )

    # Gate 10 (V12 Attack-First & V12.2 Bytecode-Grounded Anti-Toy-Z3 Gate):
    # (a) Blocks audits that ONLY emit 1-tx local `PROVED_SOUND` receipts without running at least one
    #     real cross-protocol shock, read-only reentrancy probe, k>=2 desync chain, engine discovery,
    #     or multi-tx composition!
    # (b) V12.2: Blocks workers that bypass real bytecode lifting & offline EVM execution by passing
    #     `contracts={}` or hand-writing standalone toy Python Z3 scripts directly onto `ReceiptLedger`!
    if require_v12_attack_first:
        v12_attack_recs = [
            r
            for r in valid
            if r["kind"] in (
                "shock_probe",
                "readonly_reentrancy",
                "desync_chain",
                "engine_discovery",
                "compositional_leak",
                "spec_diff_oracle",
                "parametric_arming",
                "causal_detector",
                "novelty_audit",
                "patch_self_play",
                "wave2_composition",
            )
            or (r["kind"] == "composition" and int(r["payload"].get("tx_count", 0)) >= 2)
        ]
        if not v12_attack_recs:
            violations.append(
                {
                    "code": "V12_MISSING_ADVERSARIAL_SHOCK_OR_COMPOSITION",
                    "severity": "critical",
                    "reason": (
                        "V12 Grounded Verification Gate blocked: zero `shock_probe`, `readonly_reentrancy`, "
                        "`desync_chain`, `engine_discovery`, or multi-tx (`tx_count >= 2`) `composition` receipts on disk. "
                        "Proving isolated 1-tx local views safe is NOT a coupled multi-step audit!"
                    ),
                }
            )

        # V12.2 Anti-Toy-Z3 Grounding Check per analysis worker (`agent_id`)
        _BYTECODE_EXEC_KINDS = {
            "lift",
            "cegar",
            "induction",
            "desync",
            "desync_chain",
            "chc_spacer",
            "diff_calculus",
            "shock_probe",
            "readonly_reentrancy",
            "engine_discovery",
            "composition",
            "self_verify",
            "prosecutor_gate",
            "forge_poc",
            "sink_scan",
            "dep_hydration",
            "causal_detector",
            "compositional_leak",
            "spec_diff_oracle",
            "parametric_arming",
            "novelty_audit",
            "patch_self_play",
            "wave2_composition",
        }
        _WORKER_ANALYSIS_ROLES = {"seam_mathematician", "nstep_escalator", "cross_seam_collider", "red_team_breaker"}
        by_agent: dict[str, list[dict[str, Any]]] = {}
        for r in valid:
            if str(r.get("role", "")) in _WORKER_ANALYSIS_ROLES:
                by_agent.setdefault(str(r.get("agent_id", "")), []).append(r)

        ungrounded_agents: list[str] = []
        for aid, recs in sorted(by_agent.items()):
            # Check explicit empty-contracts cheat (`grounded_contract_count == 0` on ALL formal receipts)
            explicit_zero = [
                r for r in recs if "grounded_contract_count" in r["payload"] and int(r["payload"]["grounded_contract_count"]) == 0
            ]
            explicit_grounded = [
                r
                for r in recs
                if int(r["payload"].get("grounded_contract_count", 0)) > 0
                or bool(r["payload"].get("grounded_bytecode_sha256s"))
                or bool(r["payload"].get("bytecode_sha256"))
            ]
            has_bytecode_exec = any(r["kind"] in _BYTECODE_EXEC_KINDS for r in recs)
            if (explicit_zero and not explicit_grounded) or (not has_bytecode_exec and not explicit_grounded):
                ungrounded_agents.append(aid)

        if ungrounded_agents:
            violations.append(
                {
                    "code": "V12_2_UNGROUNDED_TOY_Z3_BLOCKED",
                    "severity": "critical",
                    "reason": (
                        f"Worker(s) {ungrounded_agents} emitted only source-level/toy-Z3 receipts (`contracts={{}}` or "
                        f"zero bytecode-grounded lifting/execution receipts). Continuum V12.2 requires real bytecode "
                        f"grounding (`grounded_contract_count > 0` or real `lift`/`chc_spacer`/`diff_calculus`/"
                        f"`shock_probe`/`engine_discovery` receipts) from every analysis worker!"
                    ),
                }
            )

    # Gate 11 (V13.1 Novelty & Irreducibility Anti-Attractor Moat Gate):
    # Prevents a swarm from declaring victory on depth-1 commodity attractors alone!
    # Requires >= 1 uncrowded dual/irreducible generator search (compositional_leak with k>=2,
    # spec_diff_oracle, parametric_arming, chc_spacer, tropical_accel, or non-commodity novelty_audit).
    if require_v13_novelty:
        v13_dual_recs = [
            r
            for r in valid
            if (
                r["kind"] in ("spec_diff_oracle", "parametric_arming", "chc_spacer", "tropical_accel", "wave2_composition")
                or (
                    r["kind"] == "patch_self_play"
                    and (
                        bool(r["payload"].get("naive_patch_broken", False))
                        or int(r["payload"].get("min_clean_guard_count", 1)) >= 2
                    )
                )
                or (
                    r["kind"] == "compositional_leak"
                    and len(r["payload"].get("function_sequence") or []) >= 2
                )
                or (
                    r["kind"] == "novelty_audit"
                    and r["payload"].get("tier") in ("MOAT_UNIQUE", "MOAT_UNIQUE_CANDIDATE", "MODERATE_NOVELTY")
                    and (
                        int(r["payload"].get("irreducible_depth", 1)) >= 2
                        or bool(r["payload"].get("all_fragments_individually_safe", False))
                        or bool(r["payload"].get("is_moat_unique", False))
                        or float(r["payload"].get("math_moat_bits", 0.0)) >= 5.5
                        or str(r["payload"].get("dual_origin", ""))
                        in (
                            "COMPOSITIONAL_INDIVIDUALLY_SAFE",
                            "SPEC_VS_IMPL_DIFF",
                            "GSPACER_UNBOUNDED_K4PLUS",
                            "TROPICAL_MULTI_POOL",
                            "CROSS_CONTRACT_LIE_COMMUTATOR",
                            "PARAMETRIC_NATURAL_ARMING",
                        )
                    )
                )
            )
        ]
        if not v13_dual_recs:
            violations.append(
                {
                    "code": "V13_COMMODITY_ATTRACTOR_ONLY_BLOCKED",
                    "severity": "critical",
                    "reason": (
                        "V13.1 Novelty & Irreducibility Moat Gate blocked: zero uncrowded dual-origin or "
                        "irreducible (k >= 2) formal searches recorded (`compositional_leak` with >=2 steps, "
                        "`spec_diff_oracle`, `parametric_arming`, `chc_spacer`, `tropical_accel`, or "
                        "non-commodity `novelty_audit`). Depth-1 commodity attractors alone do NOT satisfy the moat!"
                    ),
                }
            )

    known_duplicates: dict[str, list[str]] = {}
    if require_v14_steering or require_wave2_selfplay:
        from algevm.steering import steering_violations

        from algevm.known_issues import check_run

        violations.extend(steering_violations(valid, require_wave2_selfplay=require_wave2_selfplay))
        unchecked, known_duplicates = check_run(manifold_dir, valid, CERTIFIER_ROLES)
        violations.extend(unchecked)
        violations.extend(coverage_violations(valid))

        from algevm.economic_grounding import check_run as economic_check_run

        violations.extend(economic_check_run(valid))

    passed = len(violations) == 0
    summary = (
        f"V9 GATE PASSED ({len(valid)} sealed receipts, {len(roles)} roles, {len(agents)} agents)"
        if passed
        else f"V9 GATE BLOCKED ({len(violations)} violation(s): {[v['code'] for v in violations]})"
    )
    return V9GateReport(
        passed=passed,
        receipts_dir=str(rdir),
        total_receipts=len(valid),
        counts_by_kind=counts,
        distinct_roles=sorted(roles),
        distinct_agents=sorted(agents),
        violations=violations,
        summary=summary,
        undersampled_absences=undersampled_receipts(valid),
        known_duplicates=known_duplicates,
    )
