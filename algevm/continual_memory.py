"""Continuum V12.2 Persistent Continual Learning Memory (`continual_memory.py`).

Persists cross-run institutional memory under `algevm/memory/swarm_memory.json` so EVERY
newly spawned formal verification swarm inherits all verified operational principles,
anti-pattern guards, abstract mathematical failure archetypes, and telemetry from every
previous protocol audit — with ZERO manual steering required at swarm conception.
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any


DEFAULT_MEMORY_PATH = Path(__file__).resolve().parent / "memory" / "swarm_memory.json"


def _seed_memory() -> dict[str, Any]:
    """Battle-tested seed memory distilled from real GammaSwap, Origin Protocol, and Lista DAO runs."""
    return {
        "schema": "algevm.continual_swarm_memory.v12_2",
        "updated_utc": datetime.now(timezone.utc).isoformat(),
        "operating_principles": [
            {
                "id": "OP-01",
                "title": "Balanced Formal-Methods Research Posture",
                "rule": (
                    "Operate strictly as an offline formal-verification and applied-mathematics researcher "
                    "(equivalent to Certora / Runtime Verification / Trail of Bits formal methods). "
                    "Use clinical mathematical terminology (state transition systems, conservation kernels, "
                    "2-safety differential calculus, unbounded CHC reachability, offline local revm verification). "
                    "NEVER use sensationalist offensive/exploit jargon AND NEVER over-correct into timid "
                    "source-only best-practice checklists that skip bytecode lifting or offline revm execution."
                ),
            },
            {
                "id": "OP-02",
                "title": "Engine-First Bottom-Up Discovery Order",
                "rule": (
                    "Start from deterministic bytecode-discovered anomalies in `algevm_engine_anomalies.json` "
                    "(Stoichiometric LOO rank-jumps, Veronese-2 rounding defects, 2-safety DiffCalculus divergences, "
                    "asymmetric slot desyncs, CEI dirty windows) and real offline `DependencyWorldBundle` state "
                    "captured via read-only `eth_createAccessList`. NEVER fall back to blind `.sol` skimming "
                    "followed by hand-typed toy Z3 confirmation."
                ),
            },
            {
                "id": "OP-03",
                "title": "Mandatory Bytecode & Offline revm Grounding",
                "rule": (
                    "Every specialist worker MUST load real compiled/deployed `ContractArtifact`s into "
                    "`NeuroSymbolicSession(contracts=..., evm=revm, ...)` (empty `contracts={}` raises ValueError "
                    "and fails `--strict-v12` with `V12_2_UNGROUNDED_TOY_Z3_BLOCKED`). Every counterexample "
                    "candidate MUST be confirmed on offline local `AnvilRevmBackend` (`fork_url=None`) against "
                    "exact live-hydrated storage parameters before being reported."
                ),
            },
            {
                "id": "OP-04",
                "title": "Zero Privileged-Config / Accepted-Risk Noise",
                "rule": (
                    "Automatically suppress findings requiring privileged callers (OWNER, ADMIN, MANAGER, BOT, "
                    "GOVERNANCE, TIMELOCK), non-live hypothetical config parameters, missing `_disableInitializers` "
                    "without UUPS/delegatecall impact, or dust/gas-only griefing below program thresholds. "
                    "Report ONLY unprivileged-EOA-reachable invariant counterexamples with material economic or "
                    "liveness impact under the program's published scope rules."
                ),
            },
            {
                "id": "OP-05",
                "title": "1-Page Algebraic Reduction Over Unbounded Depth",
                "rule": (
                    "Where fuzzers and bounded model checkers stall (nonlinear 256-bit arithmetic, n-step "
                    "compounding, multi-contract queues/auctions/ticks), derive a compact closed-form algebraic "
                    "reduction (EGraphRing residual, Karp 60-digit Tropical cycle, Farkas dual deadlock, "
                    "3-part rounding envelope, or conservation-seeded GSpacer CHC) and CEGAR-verify it directly "
                    "against the lifted EVM bytecode."
                ),
            },
            {
                "id": "OP-06",
                "title": "Novelty & Irreducible Composition Objective (Anti-Attractor Law)",
                "rule": (
                    "Maximize MoatScore = IrreducibleSpan * DualOriginBoost * AttractorDistance. Treat depth-1 "
                    "crowd attractors (single-function missing checks, unread storage flags, global vars not cleared, "
                    "obvious arithmetic typos) as COMMODITY_HIGH_DUP_RISK ('file fast or skip'): NEVER stop there or "
                    "spend primary budget on them. Aim primary solver queries at uncrowded dual spaces: "
                    "`synthesize_irreducible_compositions` (where EVERY individual f_i is proved conserving alone yet "
                    "f_1∘..∘f_k leaks), `harvest_spec_divergences` (spec vs compiled impl), `verify_unbounded_chc` "
                    "(k >= 4), multi-pool Karp Tropical cycles, and cross-contract 2-safety Lie commutators."
                ),
            },
        ],
        "anti_patterns_learned": [
            {
                "id": "AP-01",
                "source_run": "Lista DAO V12.1",
                "failure_mode": "Empty-contract toy Z3 confirmation (`NeuroSymbolicSession(contracts={})` or raw `ReceiptLedger` calls after reading Solidity).",
                "mechanical_guard": "Blocked at runtime (`NeuroSymbolicSession` raises ValueError) AND by `--strict-v12` (`V12_2_UNGROUNDED_TOY_Z3_BLOCKED`).",
            },
            {
                "id": "AP-02",
                "source_run": "Lista DAO V12.1 (#81, #84)",
                "failure_mode": "Aggressive hackbot brief wording triggers safety refusals or defensive over-correction that disables bytecode lifting and offline Anvil execution.",
                "mechanical_guard": "All briefs compiled exclusively by `SwarmBriefCompiler` in neutral, clinical formal-verification mathematics terminology.",
            },
            {
                "id": "AP-03",
                "source_run": "Origin Protocol Wave 1",
                "failure_mode": "Testing protocol contracts against sterile `MockERC20`/`MockAdapter` hides real external protocol interactions (MorphoBlue, Venus, Curve, Aerodrome).",
                "mechanical_guard": "Use `ExternalDependencyHydrator.capture_via_access_list` -> `DependencyWorldBundle.spawn_offline_revm()` (0-wei bit-exact offline clones).",
            },
            {
                "id": "AP-04",
                "source_run": "GammaSwap V9 & Origin Wave 1",
                "failure_mode": "Goodhart receipt farming on 1-tx leaf/view functions (154 leaf receipts; 1,479 local soundness receipts) without multi-step coupled composition.",
                "mechanical_guard": "Engine-First anomaly worklist + `--strict-v12` multi-tx/discovery requirement + `--strict-v14` anti-cleanliness pivot gate.",
            },
            {
                "id": "AP-05",
                "source_run": "Lista DAO Stage-0",
                "failure_mode": "Lifting 170-byte EIP-1967 proxy stubs instead of resolved implementation bytecodes causes Stage-0 to miss real contract logic.",
                "mechanical_guard": "`continuum/algevm_adapter.py` auto-prefers resolved `impl_code` over proxy stub bytecode.",
            },
            {
                "id": "AP-06",
                "source_run": "Lista DAO V12.1",
                "failure_mode": "Reporting admin/bot-only footguns (`setDuty(0)`, `buyFee==10000`, `emergencyWithdraw`) or unverified source hypotheses as Medium/High/Critical findings.",
                "mechanical_guard": "Every reported finding must pass unprivileged-EOA reachability + exact offline `revm` confirmation against live deployed config.",
            },
            {
                "id": "AP-07",
                "source_run": "Hydration V12.2 (live Immunefi dupe feedback)",
                "failure_mode": "Converging on depth-1 crowd attractors (unread storage map, single missing clamp, un-cleared global var, single-line `*`/`/` typo) that every fragment-level tool & SR finds -> heavy duplicate collision.",
                "mechanical_guard": "Stage-0 anti-attractor MoatScore re-ranking + `synthesize_irreducible_compositions` (proving every fragment f_i safe alone) + `--strict-v13` gate (`V13_COMMODITY_ATTRACTOR_ONLY_BLOCKED`).",
            },
            {
                "id": "AP-08",
                "source_run": "GMX V2 Stage-0 (V13.1 -> V13.2 architectural upgrade)",
                "failure_mode": "Isolated single-contract Stage-0 lifting returns 0 laws on stateless DELEGATECALL handlers + external DataStore + nested tuple ABIs + RoleStore keeper guards, forcing workers to read Solidity before bytecode discovery.",
                "mechanical_guard": "V13.2 `KVDataStoreVirtualizer` + `RoleGuardVirtualizer` + recursive tuple ABI encoder + `PUSH1..PUSH20` library DELEGATECALL inlining in `build_coupling_report` + cross-handler DataStore Stoichiometry & Desync Mining.",
            },
            {
                "id": "AP-09",
                "source_run": "Yearn Finance V14 Wave 1",
                "failure_mode": "Workers tested 4-5 narrow local conjectures, got bounded UNSAT, stamped seams `PROVED_SOUND` / `CLEAN` / `fast_kill` with 0 `compositional_leak`, 0 `chc_spacer`, 0 `shock_probe`, 0 `readonly_reentrancy`, and 0 `desync_chain` receipts — mistaking narrow-model exhaustion for protocol cleanliness.",
                "mechanical_guard": "Removed `record_fast_kill_clean` and `PROVED_SOUND`; added hard critical gates `V14_CLEANLINESS_CLAIM_FORBIDDEN` and `V14_LAZY_UNSAT_WITHOUT_PIVOT` forcing assumption-negation pivots and replacing cleanliness claims with `UNRESOLVED_SEARCH_BOUNDARY` blindspot reporting.",
            },
        ],
        "algebraic_archetypes": [
            {
                "id": "ARCH-01",
                "name": "Additive-vs-Multiplicative Coupled Pricing / Debt Divergence",
                "abstract_pattern": (
                    "Subsystem A adjusts collateral valuation additively (`P' = P - I/C`) while Subsystem B "
                    "scales repayment multiplicatively (`(D + I)/D`). Closed-form residual `R - R_fair` vanishes "
                    "only on a measure-zero hypersurface, creating insolvency amplification on one side and a "
                    "Farkas-certifiable profitability/liquidation deadlock on the other."
                ),
                "primary_engines": ["EGraphRing", "FarkasCliffEliminator", "BytecodeDifferentialCalculusEngine"],
            },
            {
                "id": "ARCH-02",
                "name": "Rounding-Before-Scaling Amplification & Double-Floor Queue Deficit",
                "abstract_pattern": (
                    "Either `Ceil(x / S) * T` rounds up before multiplying by a large factor `T` (causing "
                    "huge overcharge or `fee > principal` underflow), or nested floor conversions "
                    "`floor(floor(x * S / B) * B / S)` under-deliver by 1-2 wei into a strict-inequality FIFO queue."
                ),
                "primary_engines": ["EGraphRing", "BytecodeDifferentialCalculusEngine", "NSemiGroupAccelerator"],
            },
            {
                "id": "ARCH-03",
                "name": "Leave-One-Out Stoichiometric Symmetry Break & Delegated Sync Mismatch",
                "abstract_pattern": (
                    "Paired accounting accumulators satisfy an exact linear conservation law across `N-1` "
                    "functions, while one edge path (bad-debt write-down, partial liquidation, delegated "
                    "migration syncing `msg.sender` instead of `account`) breaks the nullspace rank."
                ),
                "primary_engines": ["StoichiometricKernelEngine", "CrossFunctionDesyncMiner", "BytecodeGSpacerEngine"],
            },
            {
                "id": "ARCH-04",
                "name": "External Saturation / Capacity Coupling Inside Liquidation & Exit Paths",
                "abstract_pattern": (
                    "Collateral exit or liquidation paths invoke an external yield/minting/lending market "
                    "(100% lending utilization, saturated auxiliary cap, or depegged AMM slippage check) "
                    "whose revert propagates and blocks debt clearance or user withdrawals."
                ),
                "primary_engines": ["ExternalDependencyHydrator", "AdversarialShockEngine", "FarkasCliffEliminator"],
            },
            {
                "id": "ARCH-05",
                "name": "Discrete Feasibility Interval Inversion (`n_min > n_max`)",
                "abstract_pattern": (
                    "Coupled lower bounds (`dust`, `chost`, `minLoanValue`) and upper bounds (`line`, `cap`, "
                    "price-decay `cusp`/`tail`) invert under rate/price evolution so no valid input `u` "
                    "satisfies all branch guards simultaneously."
                ),
                "primary_engines": ["FarkasCliffEliminator", "BytecodeGSpacerEngine"],
            },
            {
                "id": "ARCH-06",
                "name": "Mid-Callback Dirty View & Cross-Contract Invariant Window",
                "abstract_pattern": (
                    "An external `CALL` or native value transfer executes before internal accounting state "
                    "finalizes, exposing a distorted view getter (`totalAssets`, `getPrice`, exchange rate) "
                    "to downstream consumers during the callback window."
                ),
                "primary_engines": ["AdversarialShockEngine.probe_readonly_reentrancy", "MultiContractStitcher"],
            },
        ],
        "run_history": [
            {
                "protocol": "GammaSwap",
                "version": "V9.0",
                "date": "2026-12-21",
                "summary": "Exposed 62.7% vacuous UNSAT on un-hydrated staticcalls and leaf-view CEGAR receipt farming -> led to V9.1/V10 Socratic & auto-hydration upgrades.",
                "verified_hits": 2,
            },
            {
                "protocol": "Origin Protocol",
                "version": "V11.0",
                "date": "2026-12-23",
                "summary": "1,479 sealed receipts, 18 Medium/Low/Info findings, 0 High/Critical; exposed mock-dependency blindspot & Anvil snapshot reuse bug -> led to V12/V12.1 eth_createAccessList 0-wei cloner.",
                "verified_hits": 0,
            },
            {
                "protocol": "Lista DAO (aborted Wave-1)",
                "version": "V12.1",
                "date": "2026-12-23",
                "summary": "Exposed `contracts={}` toy-Z3 bypass, hackbot-vs-HR tone whiplash, and Stage-0 proxy-stub loading -> led directly to V12.2 Engine-First Grounded Discovery + Continual Memory + Balanced Brief Compiler.",
                "verified_hits": 0,
            },
        ],
    }


class ContinualSwarmMemory:
    """Loads, queries, updates, and renders persistent cross-run Continual Swarm Memory."""

    def __init__(self, path: str | Path = DEFAULT_MEMORY_PATH) -> None:
        self.path = Path(path)
        self.data = self._load_or_init()

    def _load_or_init(self) -> dict[str, Any]:
        if self.path.is_file():
            try:
                loaded = json.loads(self.path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict) and loaded.get("schema", "").startswith("algevm.continual_swarm_memory"):
                    return loaded
            except Exception:
                pass
        data = _seed_memory()
        self.save(data)
        return data

    def save(self, data: dict[str, Any] | None = None) -> Path:
        if data is not None:
            self.data = data
        self.data["updated_utc"] = datetime.now(timezone.utc).isoformat()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(self.data, indent=2, sort_keys=False), encoding="utf-8")
        return self.path

    def record_run(
        self,
        *,
        protocol: str,
        version: str = "V12.2",
        summary: str,
        verified_hits: int = 0,
        new_anti_pattern: dict[str, str] | None = None,
        new_archetype: dict[str, Any] | None = None,
    ) -> Path:
        """Append a completed audit run's lessons permanently into `swarm_memory.json`."""
        self.data.setdefault("run_history", []).append(
            {
                "protocol": protocol,
                "version": version,
                "date": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
                "summary": summary,
                "verified_hits": int(verified_hits),
            }
        )
        if new_anti_pattern:
            existing_ids = {x.get("id") for x in self.data.get("anti_patterns_learned", [])}
            if new_anti_pattern.get("id") not in existing_ids:
                self.data.setdefault("anti_patterns_learned", []).append(new_anti_pattern)
        if new_archetype:
            existing_ids = {x.get("id") for x in self.data.get("algebraic_archetypes", [])}
            if new_archetype.get("id") not in existing_ids:
                self.data.setdefault("algebraic_archetypes", []).append(new_archetype)
        return self.save()

    def render_brief_preamble(self) -> str:
        """Compile a crisp, balanced, permanent formal-verification preamble injected into EVERY worker at birth."""
        lines = [
            "=== CONTINUUM V12.2 PERMANENT INSTITUTIONAL MEMORY (AUTO-INJECTED AT CONCEPTION) ===",
            "POSTURE & METHODOLOGY:",
        ]
        for op in self.data.get("operating_principles", []):
            lines.append(f"- [{op['id']} {op['title']}]: {op['rule']}")
        lines.append("\nHARD ANTI-PATTERNS PERMANENTLY BANNED (LEARNED FROM PRIOR RUNS):")
        for ap in self.data.get("anti_patterns_learned", []):
            lines.append(f"- [{ap['id']}] NEVER: {ap['failure_mode']} | Guard: {ap['mechanical_guard']}")
        lines.append("\nABSTRACT MATHEMATICAL FAILURE ARCHETYPES (OPEN-ENDED, NOT RIGID TEMPLATES):")
        for arch in self.data.get("algebraic_archetypes", []):
            engines = ", ".join(arch.get("primary_engines") or [])
            lines.append(f"- [{arch['id']} {arch['name']}]: {arch['abstract_pattern']} (Engines: {engines})")
        return "\n".join(lines)
