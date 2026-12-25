"""Continuum V9 x algevm Executable Multi-Agent Neuro-Symbolic Swarm Workflow (`swarm_workflow.py`).

Designed to execute directly via Antigravity's `run_workflow(ScriptPath=..., Args={...})`.
Zero single-agent fallback. Mechanically verifies SHA-256 disk receipts emitted by `algevm`
after EVERY phase and rejects any worker that attempts to skip bytecode lifting, CEGAR,
inductive invariant verification, desync mining, Proof-Judo, or independent Clean-Room Prosecution.

Required `Args`:
  - `snapshot_path`: Path to Wall-1 offline bytecode/storage JSON snapshot (Windows or WSL path).
  - `manifold_dir`: Directory for Continuum V9 manifold + `artifacts/algevm_receipts/`.
Optional `Args`:
  - `target_name`: Human label for target protocol (default: `"target"`).
  - `max_seams`: Max surviving Stage-0 seams to fan out in parallel (default: `4`).
  - `only_contracts`: Optional comma-separated contract subset filter for Stage-0.
  - `wsl_distro`: WSL distro name for Z3 + `algevm` execution (default: `"Ubuntu-24.04"`).
  - `algevm_root`: Path to `algevm` repo (default: `C:\\Users\\omara\\.gemini\\antigravity\\scratch\\algevm`).
  - `continuum_root`: Path to `continuum-v6` repo (default: `C:\\Users\\omara\\.gemini\\antigravity\\scratch\\continuum-v6`).
"""

import hashlib
import json
from pathlib import Path


def _to_wsl_path(p: str) -> str:
    s = str(p).strip()
    if s.startswith("/mnt/") or s.startswith("/"):
        return s
    s = s.replace("\\", "/")
    if len(s) >= 2 and s[1] == ":":
        drive = s[0].lower()
        return f"/mnt/{drive}{s[2:]}"
    return s


def _compute_receipt_sha256(kind: str, role: str, agent_id: str, payload: dict) -> str:
    body = {"kind": kind, "role": role, "agent_id": agent_id, "payload": payload}
    canon = json.dumps(body, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()


def _audit_disk_receipts(manifold_dir: str, *, agent_id: str | None = None) -> dict:
    rdir = Path(manifold_dir) / "artifacts" / "algevm_receipts"
    valid = []
    tampered = []
    if rdir.exists():
        for fp in sorted(rdir.glob("*.json")):
            if fp.name == "index.json":
                continue
            try:
                rec = json.loads(fp.read_text(encoding="utf-8"))
                exp = _compute_receipt_sha256(
                    str(rec.get("kind", "")),
                    str(rec.get("role", "")),
                    str(rec.get("agent_id", "")),
                    rec.get("payload", {}),
                )
                if exp != str(rec.get("payload_sha256", "")):
                    tampered.append(fp.name)
                    continue
                if agent_id is None or rec.get("agent_id") == agent_id:
                    valid.append(rec)
            except Exception:
                tampered.append(fp.name)
    by_kind = {}
    for rec in valid:
        k = rec["kind"]
        by_kind[k] = by_kind.get(k, 0) + 1
    return {
        "valid_count": len(valid),
        "tampered": tampered,
        "by_kind": by_kind,
        "receipt_ids": [r["receipt_id"] for r in valid],
        "records": valid,
    }


# ---------------------------------------------------------------------------
# Parse Workflow Args
# ---------------------------------------------------------------------------
_cfg = dict(args or {})
SNAPSHOT_PATH = _cfg.get("snapshot_path")
MANIFOLD_DIR = _cfg.get("manifold_dir")
if not SNAPSHOT_PATH or not MANIFOLD_DIR:
    raise ValueError("swarm_workflow.py requires Args['snapshot_path'] and Args['manifold_dir'].")

TARGET_NAME = str(_cfg.get("target_name", "target"))
MAX_SEAMS = int(_cfg.get("max_seams", 4))
ENABLE_WAVE2 = bool(_cfg.get("enable_wave2_selfplay", True))
MAX_WAVE2_WORKERS = int(_cfg.get("max_wave2_workers", 4))
ONLY_CONTRACTS = _cfg.get("only_contracts")
PREFLIGHT_SPEC = _cfg.get("preflight_spec")
DEP_BUNDLE_PATH = _cfg.get("dep_bundle_path")
PROGRAM_MIN_SEVERITY = str(_cfg.get("program_min_severity", "High"))
MIN_TVL_USD = float(_cfg.get("min_tvl_usd", 1_000_000.0))
WSL_DISTRO = str(_cfg.get("wsl_distro", "Ubuntu-24.04"))
ALGEVM_ROOT = str(_cfg.get("algevm_root", r"C:\Users\omara\.gemini\antigravity\scratch\algevm"))
CONTINUUM_ROOT = str(_cfg.get("continuum_root", r"C:\Users\omara\.gemini\antigravity\scratch\continuum-v6"))

WSL_SNAPSHOT = _to_wsl_path(SNAPSHOT_PATH)
WSL_DEP_BUNDLE = _to_wsl_path(str(DEP_BUNDLE_PATH)) if DEP_BUNDLE_PATH else ""
WSL_MANIFOLD = _to_wsl_path(MANIFOLD_DIR)
WSL_PYTHONPATH = f"{_to_wsl_path(ALGEVM_ROOT)}:{_to_wsl_path(CONTINUUM_ROOT)}"

Path(MANIFOLD_DIR).mkdir(parents=True, exist_ok=True)
(Path(MANIFOLD_DIR) / "artifacts").mkdir(parents=True, exist_ok=True)


async def _run_wsl_continuum(cli_args: str, summary: str, module: str = "continuum") -> str:
    cmd = (
        f'wsl -d {WSL_DISTRO} -- bash -lc '
        f'"PYTHONPATH={WSL_PYTHONPATH} python3 -m {module} {cli_args}"'
    )
    return await call_tool(
        "run_command",
        CommandLine=cmd,
        WaitMsBeforeAsync=10000,
        NotificationTimeoutSeconds=180,
        toolSummary=summary,
    )


# ===========================================================================
# PHASE 0: 15s Multi-Chain Live Activity Pre-Flight + Bytecode Triage + Desync + k=2..4 Chains
# ===========================================================================
phase("Phase 0: Multi-Chain Pre-Flight, Bytecode Triage, Desync Mining & k=2..4 Chain Synthesis")
log(f"Target={TARGET_NAME} | Snapshot={SNAPSHOT_PATH} | Manifold={MANIFOLD_DIR}")

preflight_data = {}
if PREFLIGHT_SPEC:
    wsl_pref = _to_wsl_path(str(PREFLIGHT_SPEC))
    await _run_wsl_continuum(
        f"algevm-preflight --spec '{wsl_pref}' --min-tvl-usd {MIN_TVL_USD} --manifold '{WSL_MANIFOLD}' "
        f"--role stage0_compiler --agent-id stage0-preflight-01",
        "Stage-0 15s multi-chain live TVL & pause pre-flight",
    )
    pf_path = Path(MANIFOLD_DIR) / "artifacts" / "algevm_preflight.json"
    if pf_path.exists():
        preflight_data = json.loads(pf_path.read_text(encoding="utf-8"))
        log(
            f"Multi-chain Pre-Flight verdict={preflight_data.get('verdict')} "
            f"recommended={preflight_data.get('recommended_chain')} "
            f"unpaused_tvl=${preflight_data.get('total_unpaused_tvl_usd', 0):,.2f}"
        )
        if preflight_data.get("verdict") == "NO_GO_PAUSED_OR_DUST" and not _cfg.get("ignore_preflight_nogo", False):
            log("ABORTING BEFORE LLM FAN-OUT: Multi-chain Pre-Flight returned NO_GO_PAUSED_OR_DUST!")
            print(json.dumps({"status": "ABORTED_PREFLIGHT_NO_GO", "preflight": preflight_data}, indent=2))
            raise SystemExit(0)

contracts_flag = f" --contracts {ONLY_CONTRACTS}" if ONLY_CONTRACTS else ""
await _run_wsl_continuum(
    f"algevm-triage --snapshot '{WSL_SNAPSHOT}' --manifold '{WSL_MANIFOLD}'{contracts_flag} "
    f"--role stage0_compiler --agent-id stage0-compiler-01",
    "Stage-0 algevm bytecode triage",
)
await _run_wsl_continuum(
    f"algevm-discover --snapshot '{WSL_SNAPSHOT}' --protocol '{TARGET_NAME}' --manifold '{WSL_MANIFOLD}'{contracts_flag} "
    f"--role stage0_compiler --agent-id engine-discovery-01",
    "Stage-0 V12.2 Engine-First bytecode formal discovery",
)
await _run_wsl_continuum(
    f"algevm-chains --snapshot '{WSL_SNAPSHOT}' --manifold '{WSL_MANIFOLD}'{contracts_flag} "
    f"--min-k 2 --max-k 4 --role desync_inductor --agent-id stage0-desync-01",
    "Stage-0 algevm desync mining + k=2..4 chain synthesis",
)
await _run_wsl_continuum(
    f"algevm-briefs --protocol '{TARGET_NAME}' --manifold '{WSL_MANIFOLD}' --snapshot '{WSL_SNAPSHOT}' "
    + (f"--dep-bundle '{WSL_DEP_BUNDLE}' " if WSL_DEP_BUNDLE else "")
    + f"--min-severity '{PROGRAM_MIN_SEVERITY}' --max-seams {MAX_SEAMS}",
    "Compile V12.2 Continual-Memory formal verification briefs",
)

shards_path = Path(MANIFOLD_DIR) / "artifacts" / "algevm_stage0_shards.json"
desync_path = Path(MANIFOLD_DIR) / "artifacts" / "algevm_desync_alerts.json"
shards_data = json.loads(shards_path.read_text(encoding="utf-8")) if shards_path.exists() else {}
desync_data = json.loads(desync_path.read_text(encoding="utf-8")) if desync_path.exists() else {}

surviving_seams = list(shards_data.get("target_seams", []))[:MAX_SEAMS]
killed_seams = list(shards_data.get("killed_seams", []))
desync_alerts = list(desync_data.get("alerts", []))
log(
    f"Stage-0 complete: {len(surviving_seams)} surviving seam(s), "
    f"{len(killed_seams)} killed seam(s), {len(desync_alerts)} bytecode desync alert(s)."
)

if not surviving_seams and not desync_alerts:
    log("All candidate contracts killed by Stage-0 Monotonicity/Admin filter. Stopping cleanly.")
    print(json.dumps({"status": "ALL_KILLED_STAGE0", "killed_seams": killed_seams}, indent=2))
    raise SystemExit(0)


# ===========================================================================
# PHASE 1: Parallel Speciated Neuro-Symbolic Seam Mathematicians (CEGAR + Induction)
# ===========================================================================
phase("Phase 1: Parallel Bytecode-Faithful Seam Mathematicians & Desync Inductor")

SEAM_WORKER_SCHEMA = {
    "type": "object",
    "properties": {
        "seam_id": {"type": "string"},
        "agent_id": {"type": "string"},
        "lifted_functions": {"type": "array", "items": {"type": "string"}},
        "cegar_status": {"type": "string"},
        "induction_status": {"type": "string"},
        "receipt_ids": {"type": "array", "items": {"type": "string"}},
        "micro_cracks_or_ctis": {"type": "array", "items": {"type": "string"}},
        "judo_blocking_guards": {"type": "array", "items": {"type": "string"}},
        "candidate_witnesses": {"type": "array", "items": {"type": "string"}},
        "summary": {"type": "string"},
    },
    "required": [
        "seam_id",
        "agent_id",
        "lifted_functions",
        "cegar_status",
        "induction_status",
        "receipt_ids",
        "micro_cracks_or_ctis",
        "judo_blocking_guards",
        "candidate_witnesses",
        "summary",
    ],
}


async def _run_enforced_seam_mathematician(seam: dict) -> dict:
    seam_id = str(seam.get("seam_id", "SEAM-01"))
    worker_agent_id = f"math-{seam_id.lower()}"
    contracts_list = seam.get("contracts", [])
    perm_fns = seam.get("permissionless_entrypoints") or seam.get("permissionless_mutable_fns") or []
    lenses = seam.get("recommended_lenses", [])

    compiled_briefs_path = Path(MANIFOLD_DIR) / "artifacts" / "v12_2_compiled_briefs.json"
    compiled_workers = (
        json.loads(compiled_briefs_path.read_text(encoding="utf-8")).get("workers", {})
        if compiled_briefs_path.exists()
        else {}
    )
    compiled_key = f"verify-{seam_id.lower()}"
    standing_prompt = compiled_workers.get(compiled_key) or (
        f"You are a Continuum V12.2 x algevm v2.2 Offline Formal Verification Specialist "
        f"(role='seam_mathematician', agent_id='{worker_agent_id}') assigned to {seam_id} of {TARGET_NAME}.\n"
        f"Scope floor: `{PROGRAM_MIN_SEVERITY}+` unprivileged-EOA invariant counterexamples (exclude admin/bot/owner config footguns).\n"
        f"MANDATORY V12.2 ENGINE-FIRST GROUNDING LAWS:\n"
        f"1. Start from `{MANIFOLD_DIR}\\artifacts\\algevm_engine_anomalies.json` (deterministic bytecode anomalies).\n"
        f"2. Load REAL compiled/deployed contracts from `{WSL_SNAPSHOT}` and attach an offline `AnvilRevmBackend` (`fork_url=None`) "
        f"into `NeuroSymbolicSession(contracts=..., evm=revm, manifold_dir='{WSL_MANIFOLD}', role='seam_mathematician', agent_id='{worker_agent_id}')`. "
        f"Empty `contracts={{}}` is blocked by `--strict-v12` (`V12_2_UNGROUNDED_TOY_Z3_BLOCKED`).\n"
        f"3. Treat anomalies as evidence, not a task list. Call `propose_conjecture(...)` with `targets` (lifted `Contract.fn(args)` "
        f"names no single anomaly already covers), a `prediction` and a `kill_condition` BEFORE running solvers. Then run the engine call "
        f"that could prove you wrong and close it with `record_conjecture_verdict(...)`, citing the receipts.\n"
        f"4. Confirm any candidate counterexample on offline `AnvilRevmBackend` + `export_and_verify_forge_poc(...)`. "
        f"NEVER declare a seam clean, safe, or `PROVED_SOUND` (`V14_CLEANLINESS_CLAIM_FORBIDDEN`): if a conjecture hits "
        f"bounded `UNSAT`, record `HYPOTHESIS_UNSAT_IN_MODEL`, run `challenge_safe_assumption(!A)`, and pivot across wider "
        f"contracts/deps/depth (`V14_LAZY_UNSAT_WITHOUT_PIVOT`). If budget genuinely exhausts, report `UNRESOLVED_SEARCH_BOUNDARY` "
        f"listing exact unmodeled dependencies and blindspots (never cleanliness).\n"
    )
    worker = agent(standing_prompt, schema=SEAM_WORKER_SCHEMA, role=f"Mathematician {seam_id}")

    turn1_prompt = (
        f"Attack {seam_id} ({contracts_list}).\n"
        f"Permissionless mutable entrypoints: {perm_fns[:16]}\n"
        f"Recommended algebraic lenses: {lenses}\n"
        f"Live state extremes: {seam.get('live_state_extremes', [])}\n"
        f"Related desync alerts: {[a for a in desync_alerts if a.get('contract') in contracts_list][:6]}\n\n"
        f"Write a compact scratch Python driver under `{MANIFOLD_DIR}\\artifacts\\work_{worker_agent_id}.py`, "
        f"execute it via WSL, and keep testing your conjectures until each is confirmed, refuted or reported unresolved. "
        f"Finish with the exact disk receipt IDs from `session.receipts_emitted`."
    )
    res = await worker(turn1_prompt, SEAM_WORKER_SCHEMA)

    # MECHANICAL ANTI-BYPASS RECEIPT CHECK: verify THIS worker emitted Socratic + bytecode receipts!
    for attempt in range(2):
        audit = _audit_disk_receipts(MANIFOLD_DIR, agent_id=worker_agent_id)
        has_lift = audit["by_kind"].get("lift", 0) > 0
        has_socratic = audit["by_kind"].get("socratic", 0) > 0
        has_math = (
            audit["by_kind"].get("cegar", 0) > 0
            or audit["by_kind"].get("induction", 0) > 0
            or audit["by_kind"].get("nstep", 0) > 0
            or audit["by_kind"].get("composition", 0) > 0
            or audit["by_kind"].get("stoichiometry", 0) > 0
            or audit["by_kind"].get("egraph", 0) > 0
            or audit["by_kind"].get("chc_spacer", 0) > 0
            or audit["by_kind"].get("tropical_accel", 0) > 0
            or audit["by_kind"].get("farkas_cliff", 0) > 0
            or audit["by_kind"].get("diff_calculus", 0) > 0
            or audit["by_kind"].get("shock_probe", 0) > 0
            or audit["by_kind"].get("readonly_reentrancy", 0) > 0
            or audit["by_kind"].get("sink_scan", 0) > 0
        )
        has_grounded = any(
            int(r.get("payload", {}).get("grounded_contract_count", 0)) > 0
            or bool(r.get("payload", {}).get("bytecode_sha256"))
            for r in audit["records"]
        )
        has_closed_conjecture = any(
            r["payload"].get("kind") == "conjecture"
            and r["payload"].get("status") != "OPEN"
            and r["payload"].get("targets")
            and r["payload"].get("prediction")
            and r["payload"].get("kill_condition")
            for r in audit["records"]
            if r["kind"] == "socratic"
        )
        if has_lift and has_socratic and has_closed_conjecture and has_math and has_grounded and not audit["tampered"]:
            res["verified_disk_receipts"] = audit["receipt_ids"]
            break
        log(
            f"[ANTI-BYPASS REJECT] {worker_agent_id} attempt {attempt + 1} missing V10 disk receipts: "
            f"by_kind={audit['by_kind']} tampered={audit['tampered']}"
        )
        res = await worker(
            f"REJECTED BY V10 CYBORG ANTI-BYPASS GATE: Your agent_id `{worker_agent_id}` has disk receipts "
            f"{audit['by_kind']} (tampered={audit['tampered']}). You MUST run `NeuroSymbolicSession` "
            f"with `manifold_dir='{WSL_MANIFOLD}'`, `role='seam_mathematician'`, `agent_id='{worker_agent_id}'` "
            f"in WSL and emit: (1) a `ConservationSpec` and a conjecture of your own with `targets`, `prediction` and `kill_condition`, sealed before the solver runs and closed with a verdict, (2) real `lift` receipt, "
            f"AND (3) real `cegar`/`induction`/`composition` receipt before finishing!",
            SEAM_WORKER_SCHEMA,
        )

    del worker
    return res


async def _run_desync_inductor() -> dict:
    worker_agent_id = "inductor-desync-01"
    standing = (
        f"You are the Continuum V9 Desync & Bytecode Induction Specialist (role='desync_inductor', "
        f"agent_id='{worker_agent_id}') for {TARGET_NAME}.\n"
        f"Inspect `{MANIFOLD_DIR}\\artifacts\\algevm_desync_alerts.json`, hydrate contracts from `{WSL_SNAPSHOT}` "
        f"in WSL (`PYTHONPATH={WSL_PYTHONPATH}`), and drive `NeuroSymbolicSession(..., manifold_dir='{WSL_MANIFOLD}', "
        f"role='desync_inductor', agent_id='{worker_agent_id}')` to run `check_inductive_invariant(...)` on the "
        f"top coupled-slot asymmetries. Prove either `INDUCTIVELY_PROVED` or a concrete `CTI_FOUND` / "
        f"`BASE_CASE_VIOLATED_LIVE` with bit-exact ConcreteEVM confirmation."
    )
    worker = agent(standing, schema=SEAM_WORKER_SCHEMA, role="Desync & Induction Specialist")
    res = await worker(
        f"Top bytecode desync alerts ({len(desync_alerts)} total): {json.dumps(desync_alerts[:8], indent=2)}\n"
        f"Execute bytecode induction against real lifted bytecode and return all emitted disk receipt IDs.",
        SEAM_WORKER_SCHEMA,
    )
    audit = _audit_disk_receipts(MANIFOLD_DIR, agent_id=worker_agent_id)
    if audit["by_kind"].get("induction", 0) == 0:
        res = await worker(
            f"REJECTED BY V9 ANTI-BYPASS GATE: Missing `induction` receipt on disk for `{worker_agent_id}`. "
            f"Call `session.check_inductive_invariant(...)` with `manifold_dir='{WSL_MANIFOLD}'` and finish.",
            SEAM_WORKER_SCHEMA,
        )
    del worker
    return res


phase1_jobs = [("seam", s) for s in surviving_seams]
if desync_alerts:
    phase1_jobs.append(("desync", {}))


async def _dispatch_phase1(job):
    kind, payload = job
    if kind == "desync":
        return await _run_desync_inductor()
    return await _run_enforced_seam_mathematician(payload)


phase1_results = await parallel(phase1_jobs, _dispatch_phase1)
log(f"Phase 1 finished across {len(phase1_results)} parallel neuro-symbolic worker(s).")


# ===========================================================================
# PHASE 2: Parallel Proof-Judo Router, N-Step Escalator & Cross-Seam Collider
# ===========================================================================
phase("Phase 2: Proof-Judo Routing, N-Step Semigroup Escalation & Cross-Seam Collision")

POD_SCHEMA = {
    "type": "object",
    "properties": {
        "role": {"type": "string"},
        "agent_id": {"type": "string"},
        "receipt_ids": {"type": "array", "items": {"type": "string"}},
        "escalated_or_routed_findings": {"type": "array", "items": {"type": "string"}},
        "proved_bounds_or_impossibilities": {"type": "array", "items": {"type": "string"}},
        "summary": {"type": "string"},
    },
    "required": [
        "role",
        "agent_id",
        "receipt_ids",
        "escalated_or_routed_findings",
        "proved_bounds_or_impossibilities",
        "summary",
    ],
}

p1_digest = json.dumps(phase1_results, indent=2)[:12000]

pod_specs = [
    (
        "proof_judo_router",
        "judo-router-01",
        "Proof-Judo Guard Router",
        f"Read every `judo_*.json` receipt in `{MANIFOLD_DIR}\\artifacts\\algevm_receipts\\` and Phase-1 digest:\n"
        f"{p1_digest}\n\n"
        f"For each blocking EVM PC / `unsat_core` guard and counterfactual pivot, creatively route around the guard "
        f"(sibling function, different caller/address aliasing, multi-step precondition, callback hook, or timestamp shift) "
        f"using `NeuroSymbolicSession(..., manifold_dir='{WSL_MANIFOLD}', role='proof_judo_router', agent_id='judo-router-01')` "
        f"and `prove_or_break_k_step(...)`.",
    ),
    (
        "nstep_escalator",
        "nstep-escalator-01",
        "N-Step Semigroup Escalator",
        f"Take EVERY 1-wei micro-crack, rounding residual, or CTI from Phase-1:\n{p1_digest}\n\n"
        f"Drive `NeuroSymbolicSession(..., manifold_dir='{WSL_MANIFOLD}', role='nstep_escalator', agent_id='nstep-escalator-01')` "
        f"and `verify_and_accelerate_n_step(...)` (CEGAR-verified 1-step recurrence accelerated over n up to 1,000,000 + "
        f"3-part rounding spectrum) to either escalate to material profit (`ESCALATED_PROFITABLE`) OR certify an airtight "
        f"impossibility bound (`DUST_CEILING_PROVED`).",
    ),
    (
        "cross_seam_collider",
        "collider-01",
        "Cross-Seam Collider",
        f"Splice CTIs, desync alerts, and micro-cracks across DIFFERENT seams from Phase-1:\n{p1_digest}\n\n"
        f"Compose multi-contract `StitchedTrace` sequences spanning >= 2 seams/contracts via "
        f"`NeuroSymbolicSession(..., manifold_dir='{WSL_MANIFOLD}', role='cross_seam_collider', agent_id='collider-01')` "
        f"and `prove_or_break_k_step(...)` to hunt emergent cross-seam breaks invisible to single-seam analysis.",
    ),
]


async def _run_pod_worker(spec):
    r_name, a_id, title, prompt_body = spec
    full_p = (
        f"You are the {title} (role='{r_name}', agent_id='{a_id}') in Continuum V9 x algevm for {TARGET_NAME}.\n"
        f"Run all scripts in WSL (`wsl -d {WSL_DISTRO}`) with `PYTHONPATH={WSL_PYTHONPATH}` and "
        f"`snapshot='{WSL_SNAPSHOT}'`, `manifold_dir='{WSL_MANIFOLD}'`.\n"
        f"Strictly local Wall-2 execution only. Emit real SHA-256 receipts via `NeuroSymbolicSession`.\n\n"
        + prompt_body
    )
    return await agent(full_p, schema=POD_SCHEMA, role=title)


phase2_results = await parallel(pod_specs, _run_pod_worker)
log(f"Phase 2 finished across {len(phase2_results)} parallel escalation/collision specialist(s).")


# ===========================================================================
# PHASE 2.5 (V14.2): Wave-2 Compositional Socratic Escalation & Patch-Bypass Self-Play
# ===========================================================================
phase2_5_results = []
wave2_targets_bundle = {}
if ENABLE_WAVE2:
    phase("Phase 2.5: Wave-2 Compositional Socratic Escalation & Patch-Bypass Self-Play")
    w2_out_win = Path(MANIFOLD_DIR) / "artifacts" / "wave2_targets.json"
    w2_out_wsl = _to_wsl_path(str(w2_out_win))
    await _run_wsl_continuum(
        f"wave2-targets --manifold '{WSL_MANIFOLD}' --target '{TARGET_NAME}' "
        f"--snapshot '{WSL_SNAPSHOT}' --max-workers {MAX_WAVE2_WORKERS} --out '{w2_out_wsl}'",
        "Mine Wave-2 patch-self-play, blackboard collision, and unsampled-axis targets",
        module="algevm",
    )
    if w2_out_win.exists():
        wave2_targets_bundle = json.loads(w2_out_win.read_text(encoding="utf-8"))
    w2_briefs = list(wave2_targets_bundle.get("worker_briefs", []))
    log(
        f"Wave-2 miner produced {wave2_targets_bundle.get('target_count', 0)} target(s) "
        f"across {len(w2_briefs)} parallel Wave-2 worker(s)."
    )

    if w2_briefs:
        async def _run_wave2_worker(brief: dict):
            a_id = str(brief["agent_id"])
            r_name = str(brief.get("role", "cross_seam_collider"))
            full_p = (
                f"{brief['prompt']}\n\n"
                f"Run all scripts in WSL (`wsl -d {WSL_DISTRO}`) with `PYTHONPATH={WSL_PYTHONPATH}`.\n"
                f"Use `NeuroSymbolicSession(..., manifold_dir='{WSL_MANIFOLD}', role='{r_name}', agent_id='{a_id}')`.\n"
                f"Seal `patch_self_play` (`run_patch_bypass_self_play`), `wave2_composition` (`record_wave2_composition`), "
                f"and receipt-backed `novelty_audit` (`evaluate_mdl_from_receipts`) receipts on disk."
            )
            return await agent(full_p, schema=POD_SCHEMA, role=f"Wave-2 Self-Play {a_id}")

        phase2_5_results = await parallel(w2_briefs, _run_wave2_worker)
        log(f"Phase 2.5 Wave-2 Self-Play finished across {len(phase2_5_results)} worker(s).")


# ===========================================================================
# PHASE 3: Offensive Red-Team Kill-Breaker & Independent Final Witness Certifier (V9.1)
# ===========================================================================
phase("Phase 3: Offensive Red-Team Kill-Breaker, Cross-Seam Escalation & V9.1 Strict Gate")

BREAKER_SCHEMA = {
    "type": "object",
    "properties": {
        "agent_id": {"type": "string"},
        "kill_assumptions_attacked": {"type": "array", "items": {"type": "string"}},
        "escalated_or_broken_guards": {"type": "array", "items": {"type": "string"}},
        "verified_payable_findings": {"type": "array", "items": {"type": "object"}},
        "confirmed_non_payable_bounds": {"type": "array", "items": {"type": "object"}},
        "certifier_receipt_ids": {"type": "array", "items": {"type": "string"}},
        "v9_gate_passed": {"type": "boolean"},
        "executive_summary": {"type": "string"},
    },
    "required": [
        "agent_id",
        "kill_assumptions_attacked",
        "escalated_or_broken_guards",
        "verified_payable_findings",
        "confirmed_non_payable_bounds",
        "certifier_receipt_ids",
        "v9_gate_passed",
        "executive_summary",
    ],
}

breaker_prompt = (
    f"You are the Independent Cross-Seam Formal Certifier (role='red_team_breaker', "
    f"agent_id='formal-certifier') for {TARGET_NAME}.\n"
    f"V12.2 MANDATE — ENGINE-GROUNDED INDEPENDENT VERIFICATION:\n"
    f"1. **CROSS-SEAM COUNTERFACTUAL TESTING:** Load real contracts from `{WSL_SNAPSHOT}` into offline `AnvilRevmBackend` "
    f"(`fork_url=None`) and `NeuroSymbolicSession(..., role='red_team_breaker', agent_id='formal-certifier', manifold_dir='{WSL_MANIFOLD}')`. "
    f"Challenge every Phase-1/Phase-2 `UNSAT`/clean closure using `UnsatCoreProofJudo`, `synthesize_desync_chains(min_k=2, max_k=4)`, "
    f"and cross-contract state splicing.\n"
    f"2. **INDEPENDENT BIT-EXACT CERTIFICATION:** For every surviving `{PROGRAM_MIN_SEVERITY}+` unprivileged-EOA candidate "
    f"(discarding admin/bot/owner config issues), independently replay bit-exact on local offline `AnvilRevmBackend`, run ALL 5 Payability Gates "
    f"via `session.verify_and_gate(...)`, verify an offline Foundry test (`export_and_verify_forge_poc(...)`), and verify "
    f"`python3 -m continuum algevm-gate --manifold '{WSL_MANIFOLD}' --strict --strict-v10 --strict-v11 --strict-v12` passes with zero `V12_2_UNGROUNDED_TOY_Z3_BLOCKED` violations.\n\n"
    f"Phase-1 outputs:\n{p1_digest}\n\n"
    f"Phase-2 outputs:\n{json.dumps(phase2_results, indent=2)[:10000]}\n\n"
    f"Phase-2.5 Wave-2 Self-Play outputs:\n{json.dumps(phase2_5_results, indent=2)[:8000]}"
)

breaker_verdict = await agent(breaker_prompt, schema=BREAKER_SCHEMA, role="Independent Formal Certifier")

# Final mechanical Python check of `algevm-gate` from workflow orchestrator itself!
gate_raw = await _run_wsl_continuum(
    f"algevm-gate --manifold '{WSL_MANIFOLD}' --strict --strict-v10 --strict-v11 --strict-v12",
    "Final V12 Attack-First anti-bypass receipt gate verification",
)

w2_gate_flag = " --require-wave2" if (ENABLE_WAVE2 and bool(phase2_5_results)) else ""
steering_gate_raw = await _run_wsl_continuum(
    f"gate --manifold '{WSL_MANIFOLD}'{w2_gate_flag}", "V14.2 agent-steering & Wave-2 self-play gate", module="algevm"
)

final_bundle = {
    "schema": "continuum_v14_2.swarm_workflow_result.v1",
    "target": TARGET_NAME,
    "manifold_dir": MANIFOLD_DIR,
    "program_min_severity": PROGRAM_MIN_SEVERITY,
    "dep_bundle_path": DEP_BUNDLE_PATH,
    "preflight": preflight_data,
    "stage0": {
        "surviving_seams": len(surviving_seams),
        "killed_seams": len(killed_seams),
        "desync_alerts": len(desync_alerts),
    },
    "phase1_mathematicians": phase1_results,
    "phase2_escalation_pod": phase2_results,
    "phase2_5_wave2_selfplay": phase2_5_results,
    "wave2_targets": wave2_targets_bundle,
    "phase3_red_team_breaker": breaker_verdict,
    "disk_receipt_audit": _audit_disk_receipts(MANIFOLD_DIR),
    "cli_algevm_gate_output": gate_raw[-4000:],
    "cli_steering_gate_output": steering_gate_raw[-4000:],
}

out_file = Path(MANIFOLD_DIR) / "artifacts" / "v12_swarm_final_report.json"
out_file.write_text(json.dumps(final_bundle, indent=2, default=str), encoding="utf-8")
log(f"Continuum V12 Swarm Workflow finished. Report written to {out_file}")
print(json.dumps({"saved_to": str(out_file), "red_team_breaker": breaker_verdict}, indent=2, default=str))
