"""Continuum V13.2 Balanced Formal-Verification Swarm Brief Compiler (`swarm_briefs.py`).

Generates clean, clinical, high-rigor defensive formal-verification worker briefs automatically from:
  1. `ContinualSwarmMemory` (permanent institutional lessons, anti-patterns `AP-01..08`, abstract math archetypes),
  2. `algevm_engine_anomalies.json` (V13.2 KV-DataStore / DELEGATECALL-library / MoatScore-ranked anomalies FIRST!),
  3. `algevm_stage0_shards.json` + `dep_bundle_accesslist.json` + Instascope V2 / program scope rules.

Design Guarantee:
  - Clinical formal-verification & defensive remediation posture (zero sensationalist jargon).
  - 100% grounded offline formal verification: every worker loads verified source / compiled
    `ContractArtifact`s into `NeuroSymbolicSession` + offline `AnvilRevmBackend` (`fork_url=None`),
    applies V13.1 uncrowded dual generators, verifies invariant counterexamples mathematically,
    and recommends minimal defensive Solidity patches.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from algevm.continual_memory import ContinualSwarmMemory


def _load_json(path: str | Path | None) -> dict[str, Any]:
    if not path:
        return {}
    p = Path(path)
    if not p.is_file():
        return {}
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return {}


class SwarmBriefCompiler:
    """Compiles balanced, engine-first formal-verification briefs for every Continuum V12.2 worker."""

    def __init__(self, memory: ContinualSwarmMemory | None = None) -> None:
        self.memory = memory or ContinualSwarmMemory()

    def compile_specialist_brief(
        self,
        *,
        protocol_name: str,
        worker_name: str,
        role: str,
        seam_label: str,
        contracts: list[str],
        chain_id: int,
        manifold_dir_wsl: str,
        snapshot_path_wsl: str,
        dep_bundle_path_wsl: str | None = None,
        repos_dir_wsl: str | None = None,
        anomalies_path: str | Path | None = None,
        min_payable_severity: str = "High",
        scope_exclusions: str = "Exclude privileged admin/owner/bot/governance misconfigurations, third-party oracle spoofing without code/flash-loan manipulation, and zero-TVL or dust-only edge cases.",
        verifier_handle: str = "formal-certifier",
        extra_focus: str = "",
    ) -> str:
        """Build a balanced, self-contained formal-verification brief for one specialist worker."""
        anom_doc = _load_json(anomalies_path)
        cset = set(contracts)
        matching_anoms = [
            a
            for a in (anom_doc.get("anomalies") or [])
            if a.get("contract") in cset
        ][:10]
        matching_laws = [
            law
            for law in (anom_doc.get("discovered_conservation_laws") or [])
            if law.get("contract") in cset
        ][:6]

        anom_lines = (
            "\n".join(
                f"  - [{a.get('novelty_tier', 'MODERATE')} | Moat={a.get('moat_score', 0):.2f} | {a.get('priority')}] {a.get('anomaly_id')} `{a.get('kind')}` on `{a.get('contract')}` "
                f"(k_irred={a.get('irreducible_depth', 1)}, fns={a.get('functions')}, slots={a.get('slots')}, verified={a.get('concrete_verified')}): {a.get('math_summary')}"
                for a in matching_anoms
            )
            if matching_anoms
            else "  - (Run `EngineFirstDiscoveryPipeline` or `session.discover_stoichiometry()` on your seam contracts first to seed anomalies.)"
        )
        law_lines = (
            "\n".join(
                f"  - `{l.get('contract')}`: `{l.get('equation', l.get('coeffs'))}` (broken_by={l.get('broken_by_functions', [])})"
                for l in matching_laws
            )
            if matching_laws
            else "  - (Discover initial conservation laws directly from lifted bytecode via `session.discover_stoichiometry()`.)"
        )

        preamble = self.memory.render_brief_preamble()
        dep_line = (
            f"- Offline Multi-Protocol Dependency Bundle (`eth_createAccessList`): `{dep_bundle_path_wsl}` "
            f"(load via `DependencyWorldBundle.load(...).spawn_offline_revm()` — zero mock adapters!)"
            if dep_bundle_path_wsl
            else "- Hydrate offline external dependencies via `DependencyWorldBundle` into local `AnvilRevmBackend`."
        )
        repo_line = (
            f"- Local Open-Source Solidity Repos (for `compile_solidity(..., include_yul_ir=True)` & source cross-reference AFTER bytecode discovery): `{repos_dir_wsl}`"
            if repos_dir_wsl
            else ""
        )

        return (
            f"CONTINUUM V13.2 x ALGEVM v3.2 — OFFLINE FORMAL VERIFICATION SPECIALIST\n"
            f"Target Protocol: `{protocol_name}` | Chain ID: `{chain_id}` | Seam: `{seam_label}`\n"
            f"Worker Identity: `role='{role}'`, `agent_id='{worker_name}'` | Contracts: `{contracts}`\n"
            f"Scope Floor: `{min_payable_severity}+` unprivileged-caller invariant counterexamples & defensive patches. {scope_exclusions}\n"
            f"Execution Boundary: Strictly local offline defensive formal verification (`AnvilRevmBackend(chain_id={chain_id})`, `fork_url=None`, zero live-chain writes).\n\n"
            f"{preamble}\n\n"
            f"=== WORKSPACE ARTIFACTS ===\n"
            f"- Manifold & Receipt Ledger: `{manifold_dir_wsl}`\n"
            f"- Local Read-Only State & Contract Snapshot: `{snapshot_path_wsl}`\n"
            f"{dep_line}\n"
            f"{repo_line}\n"
            f"- Run Python verification scripts natively on Windows (`$env:PYTHONPATH = 'C:\\Users\\omara\\.gemini\\antigravity\\scratch\\algevm;C:\\Users\\omara\\.gemini\\antigravity\\scratch\\continuum-v6'; $env:PATH = 'C:\\Users\\omara\\.foundry\\bin;' + $env:PATH; python -u <script.py>`) under `{manifold_dir_wsl}/artifacts/work_{worker_name}_*.py`.\n\n"
            f"=== ENGINE-DISCOVERED ANOMALIES FOR YOUR SEAM (V13.1 MOAT-RANKED) ===\n"
            f"{anom_lines}\n\n"
            f"=== AUTOMATICALLY DISCOVERED CONSERVATION LAWS ===\n"
            f"{law_lines}\n\n"
            f"=== REQUIRED EXECUTION WORKFLOW (CHECKED BY `python -m algevm gate`) ===\n"
            f"1. **Load Verified Contracts & Offline Verification Session First:** Hydrate `{contracts}` from `{snapshot_path_wsl}` "
            f"(via `load_contracts_from_snapshot`) or compile from verified Instascope V2 / local Solidity source (`compile_solidity(..., include_yul_ir=True)`), "
            f"and attach a local offline `AnvilRevmBackend(chain_id={chain_id})` / `ConcreteEVM` (`fork_url=None`). "
            f"Instantiate `NeuroSymbolicSession(contracts=..., evm=evm, manifold_dir='{manifold_dir_wsl}', role='{role}', agent_id='{worker_name}')`.\n"
            f"2. **Pose your own question before running solvers:** Use the anomalies above as evidence, not as a task list. "
            f"Register a `ConservationSpec`, then call `propose_conjecture(...)` with `targets` (lifted `Contract.fn(args)` names that no single anomaly already covers), "
            f"a specific `prediction`, and a `kill_condition`. Open source files only after that.\n"
            f"3. **Run the engine call that could prove you wrong, then update:** Say why you chose it. Compare the result with your prediction, "
            f"call `record_conjecture_verdict(...)` citing the receipts, and let what surprised you shape the next conjecture. "
            f"Test your strongest assumption with `challenge_safe_assumption(...)`. Do not run modules just to collect receipts; `UNKNOWN` is unresolved, not safe.\n"
            f"4. **Strict Reality Filter & Defensive Verification:** For every candidate invariant violation, verify offline against "
            f"the exact live-hydrated configuration and active Arbitrum `RoleStore` `CONTROLLER` set that an **unprivileged user** (zero admin/bot/governance calls) triggers a material `{min_payable_severity}+` invariant divergence. "
            f"Discard any revoked-controller, admin-config, known-issue, Medium-only, or dust-only issue silently. Document exact mathematical witnesses and minimal defensive Solidity patches, seal `self_verify_finding(...)` + `score_and_record_novelty(...)`, compare it with published audits via `audit_known_issues(...)`, and notify `@{verifier_handle}`.\n"
            f"5. **Anti-Cleanliness & Pivot Law (NO CLEAN / `PROVED_SOUND` CLAIMS):** You are FORBIDDEN from declaring a seam "
            f"clean, safe, bug-free, or `PROVED_SOUND` (blocked by `V14_CLEANLINESS_CLAIM_FORBIDDEN`). A bounded `UNSAT` proves "
            f"ONLY that your narrow conjecture failed inside your simplified model — treat it as a modeling/search failure "
            f"(`HYPOTHESIS_UNSAT_IN_MODEL`), immediately negate the blocking assumption via `challenge_safe_assumption(!A)`, and "
            f"pivot wider/deeper (cross-contract holonomy, real external dependencies, depth k>=3 compositions, read-only reentrancy, "
            f"utilization shocks, Groebner/2-adic/spectral checks). Never fabricate weak leads either: if budget genuinely exhausts "
            f"without a verified break, record `UNRESOLVED_SEARCH_BOUNDARY` stating exact model bounds, unmodeled dependencies, and untested couplings.\n"
            + (f"\n=== SEAM-SPECIFIC MATHEMATICAL FOCUS ===\n{extra_focus}\n" if extra_focus else "")
            + "\nPost a concise mathematical summary with exact receipt IDs and verified findings (or exact `UNRESOLVED_SEARCH_BOUNDARY` blindspots — NEVER claim cleanliness) on the board, then park."
        )

    def compile_certifier_brief(
        self,
        *,
        protocol_name: str,
        worker_name: str = "formal-certifier",
        chain_id: int,
        manifold_dir_wsl: str,
        snapshot_path_wsl: str,
        dep_bundle_path_wsl: str | None = None,
        repos_dir_wsl: str | None = None,
        anomalies_path: str | Path | None = None,
        min_payable_severity: str = "High",
        scope_exclusions: str = "Exclude privileged admin/owner/bot/governance misconfigurations, third-party oracle spoofing, and zero-TVL dust.",
    ) -> str:
        """Build a balanced brief for the independent cross-seam verifier & `--strict-v12` certifier."""
        preamble = self.memory.render_brief_preamble()
        anom_doc = _load_json(anomalies_path)
        top_anoms = (anom_doc.get("anomalies") or [])[:12]
        anom_lines = (
            "\n".join(
                f"  - [{a.get('priority')}] {a.get('anomaly_id')} `{a.get('kind')}` on `{a.get('contract')}`: {a.get('math_summary')}"
                for a in top_anoms
            )
            if top_anoms
            else "  - (Read `algevm_engine_anomalies.json` as soon as Stage-0 discovery writes it.)"
        )

        return (
            f"CONTINUUM V13.2 x ALGEVM v3.2 — INDEPENDENT CROSS-SEAM FORMAL CERTIFIER\n"
            f"Target Protocol: `{protocol_name}` | Chain ID: `{chain_id}`\n"
            f"Worker Identity: `role='red_team_breaker'`, `agent_id='{worker_name}'` (independent verification role).\n"
            f"Scope Floor: `{min_payable_severity}+` unprivileged-caller invariant counterexamples & defensive patches. {scope_exclusions}\n"
            f"Execution Boundary: Strictly offline local defensive formal verification (`fork_url=None`, zero live-chain writes).\n\n"
            f"{preamble}\n\n"
            f"=== TOP ENGINE-DISCOVERED ANOMALIES ACROSS ALL SEAMS ===\n"
            f"{anom_lines}\n\n"
            f"=== WORKSPACE ARTIFACTS ===\n"
            f"- Manifold: `{manifold_dir_wsl}` | Snapshot: `{snapshot_path_wsl}`\n"
            f"- Offline Multi-Protocol Bundle: `{dep_bundle_path_wsl or 'N/A'}` | Local Sources: `{repos_dir_wsl or 'N/A'}`\n\n"
            f"=== INDEPENDENT VERIFICATION & CROSS-SEAM MANDATE ===\n"
            f"1. **Turn-1 Cross-Seam Formal Verification (Never Idle):** Load contracts from `{snapshot_path_wsl}` "
            f"and offline `AnvilRevmBackend(chain_id={chain_id})` / `ConcreteEVM` into `NeuroSymbolicSession(..., role='red_team_breaker', agent_id='{worker_name}')`. "
            f"Test cross-seam invariants across contracts using `UnsatCoreProofJudo` counterfactual guard routing, `DifferentialSpecOracle`, `CompositionalLeakSynthesizer`, and `ParametricArmingSynthesizer`.\n"
            f"2. **Challenge Sibling Closures & Certify Candidates Independently:** Read the board as specialist workers post findings or `HYPOTHESIS_UNSAT_IN_MODEL` / `UNRESOLVED_SEARCH_BOUNDARY` closures — NEVER accept any claim that a seam is clean or bug-free (`V14_CLEANLINESS_CLAIM_FORBIDDEN`). "
            f"For any blocked conjecture, test whether an alternate unprivileged path or multi-step sequence breaks the blocking guard via `UnsatCoreProofJudo`. "
            f"For every surviving `{min_payable_severity}+` candidate, independently re-verify mathematically & via offline Foundry property check, rule on every published issue it matches with `audit_known_issues(..., rulings=...)` (load missing audits with `python -m algevm known-issues`), cross-check live `RoleStore` active `CONTROLLER`s, compute `MoatScore` (`score_and_record_novelty`), compile a Stage-0 detector (`compile_causal_detector`) for every novel confirmed root cause, and seal `verify_and_gate(...)`.\n"
            f"3. **Strict-V13 Mechanical Gate Verification:** Once specialists finish, execute:\n"
            f"   `python -m continuum algevm-gate --manifold '{manifold_dir_wsl}' --strict --strict-v10 --strict-v11 --strict-v12 --strict-v13`\n"
            f"   `python -m algevm gate --manifold '{manifold_dir_wsl}'` (adds the V14 steering checks)\n"
            f"   Read each conjecture yourself: the gate checks order and links, not whether the reasoning is sound. Confirm exit code `0` for both and post the certified scoreboard with minimal defensive Solidity patches on the board."
        )
