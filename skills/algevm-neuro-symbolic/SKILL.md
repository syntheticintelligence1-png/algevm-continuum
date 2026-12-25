---
name: algevm-neuro-symbolic
description: Drives the Continuum V9 x `algevm` 4-Layer AlphaProof-Style Multi-Agent Neuro-Symbolic EVM Verification Moat (9-Role Swarm OS / executable `run_workflow` x `algevm` Bytecode Co-Processor x Tamper-Evident SHA-256 Anti-Bypass Receipt Gates). Use whenever auditing a mature or coupled Solidity/EVM protocol, launching a V9 neuro-symbolic swarm (`swarm_workflow.py` or `/swarm`), running Stage-0 Seam Triage & Cross-Function Desync Mining on real deployed bytecodes, verifying custom 1-page algebraic reductions via CEGAR (`verify_reduction`), proving/breaking bytecode-faithful inductive invariants (`BytecodeInductionEngine`), escalating micro-cracks across n steps (`NSemiGroupAccelerator`), doing `unsat_core` Proof-Judo guard routing, or gating findings with 5 Payability Gates + Continuum V9 `--strict-v9`.
---

# Continuum V12.2 × `algevm` v2.2 — Engine-First Grounded Formal Discovery & Continual-Learning Verification Skill

Read [ARCHITECTURE.md](file:///C:/Users/omara/.gemini/antigravity/scratch/algevm/ARCHITECTURE.md) and [swarm_memory.json](file:///C:/Users/omara/.gemini/antigravity/scratch/algevm/algevm/memory/swarm_memory.json) for the complete system specification and persistent institutional memory.

## Permanent Operating Laws (Auto-Injected via `SwarmBriefCompiler` & Mechanically Enforced by `--strict-v12`)

1. **BALANCED FORMAL-METHODS POSTURE (NEVER HACKBOT, NEVER SCARED HR-INTERN):** Always compile swarm briefs via `continuum algevm-briefs` (`algevm/swarm_briefs.py` + `ContinualSwarmMemory`). Use calm, clinical formal-verification terminology (state transition systems, stoichiometric kernels, 2-safety differential calculus, unbounded CHC, offline local `revm`). NEVER use edgy offensive/exploit phrasing AND NEVER over-correct into source-only checklists that skip bytecode lifting or offline `AnvilRevmBackend`.
2. **ENGINE-FIRST BOTTOM-UP DISCOVERY (`continuum algevm-discover`):** Run deterministic bytecode discovery (`algevm/discovery_engine.py`) BEFORE spawning LLM specialists so every worker starts FROM real bytecode-discovered anomalies (`algevm_engine_anomalies.json`: Stoichiometric LOO rank-jumps, Veronese-2 rounding defects, 2-safety DiffCalculus divergences, asymmetric slot desyncs, CEI dirty windows) — never blind top-down Solidity skimming.
3. **ZERO `contracts={}` TOY-Z3 THEATER (`V12_2_UNGROUNDED_TOY_Z3_BLOCKED`):** `NeuroSymbolicSession` raises `ValueError` on empty `contracts={}` and stamps `grounded_contract_count` + `grounded_bytecode_sha256s` + `evm_backend` onto every SHA-256 receipt. Every worker MUST operate on real compiled/deployed bytecode and real offline `AnvilRevmBackend` (`fork_url=None`).
4. **EXACT MULTI-PROTOCOL OFFLINE STATE (`eth_createAccessList`, ZERO MOCKS):** Hydrate real external protocol dependencies via `ExternalDependencyHydrator.capture_via_access_list(...)` -> `DependencyWorldBundle.spawn_offline_revm()` (0-wei bit-exact offline clones on Ethereum, BSC, Base, Arbitrum — zero `MockERC20`/`MockAdapter` blinders).
5. **ZERO ADMIN/BOT/CONFIG NOISE & EXACT SCOPE CALIBRATION (`ProgramScopeRules`):** Automatically discard privileged-only (`OWNER`/`ADMIN`/`MANAGER`/`BOT`/`TIMELOCK`) misconfigurations, missing `_disableInitializers` without UUPS/`delegatecall`, and below-floor dust before posting. Report ONLY unprivileged-EOA-reachable invariant counterexamples confirmed bit-exact on offline `AnvilRevmBackend` against live parameters.
6. **CONTINUAL LEARNING LOOP (`continuum algevm-learn`):** After every audit run, call `continuum algevm-learn` to persist new operational lessons and abstract algebraic archetypes into `algevm/memory/swarm_memory.json` so every subsequent swarm improves automatically from Turn 0.
7. **STRICT TWO-WALL DEFENSIVE POLICY:** Wall-1 read-only observation (`eth_getCode`/`eth_getStorageAt`/`eth_call`/`eth_createAccessList`/`eth_getBlockByNumber`) only; Wall-2 strictly local non-forked `AnvilRevmBackend` (`fork_url=None`), zero live-chain writes or weaponized payloads.

---

## Turnkey Multi-Agent Launch Paths

### Path A — Executable Multi-Agent Workflow (`run_workflow` — Zero-Bypass Enforcement)
```python
run_workflow(
    ScriptPath=r"C:\Users\omara\.gemini\antigravity\scratch\algevm\algevm\swarm_workflow.py",
    Description="Continuum V9 x algevm Multi-Agent Neuro-Symbolic Swarm",
    Args={
        "snapshot_path": r"<PATH_TO_WALL1_SNAPSHOT_JSON>",
        "manifold_dir": r"<PATH_TO_MANIFOLD_DIR>",
        "target_name": "<PROTOCOL_NAME>",
        "max_seams": 4,
    },
)
```

### Path B — Continuum V12.2 CLI Pipeline (Pre-Flight -> Triage -> Engine-First Discover -> Briefs -> Gate -> Learn)
```bash
PYTHONPATH=/mnt/c/Users/omara/.gemini/antigravity/scratch/algevm:/mnt/c/Users/omara/.gemini/antigravity/scratch/continuum-v6 \
  python3 -m continuum algevm-preflight --spec <TARGET_SPEC.json> --min-tvl-usd 1000000 --manifold <MANIFOLD_DIR> --strict
python3 -m continuum algevm-triage --snapshot <SNAP.json> --manifold <MANIFOLD_DIR>
python3 -m continuum algevm-discover --snapshot <SNAP.json> --protocol <NAME> --manifold <MANIFOLD_DIR>
python3 -m continuum algevm-chains --snapshot <SNAP.json> --min-k 2 --max-k 4 --manifold <MANIFOLD_DIR>
python3 -m continuum algevm-briefs --protocol <NAME> --manifold <MANIFOLD_DIR> --snapshot <SNAP.json> --dep-bundle <DEP.json> --chain-id 1 --min-severity High
python3 -m continuum algevm-gate --manifold <MANIFOLD_DIR> --strict --strict-v10 --strict-v11 --strict-v12
python3 -m continuum algevm-learn --protocol <NAME> --summary "<concise lessons>" --verified-hits 0
```

---

## Core `NeuroSymbolicSession` V10 Cyborg API (Socratic Conservation-First + Pure World-Physics + Modular Specs)

```python
from continuum.algevm_adapter import load_contracts_from_snapshot
from algevm.cegar_reducer import NeuroSymbolicSession
from algevm.concrete_evm import ConcreteEVM
from algevm.socratic import ConservationSpec
from algevm.spec_summaries import SymbolicSpecSummary, exact_sqrt_relation, exact_muldiv_relation
from algevm.token_ledger import SymbolicTokenLedger, SymbolicTokenSpec

contracts, live_storage, proxies = load_contracts_from_snapshot("<SNAP.json>")
evm = ConcreteEVM()
for addr, art in contracts.items():
    evm.install(addr, art.runtime_bytecode, storage=live_storage.get(addr))

# Pure EVM multi-token conservation physics (ZERO canned bug templates!)
ledger = SymbolicTokenLedger([SymbolicTokenSpec(address=0xDEAD0001, symbol="ASSET", decimals=18, unit_weight=1)])

sess = NeuroSymbolicSession(
    contracts,
    evm=evm,
    proxies=proxies,
    token_ledger=ledger,                  # V10: first-class ERC-20 conservation + `kind="token_transfer"` steps
    auto_hydrate_staticcalls=True,        # V9.1: auto-hydrates local 0-arg & concrete STATICCALLs!
    manifold_dir="<WSL_MANIFOLD_DIR>",
    role="seam_mathematician",
    agent_id="math-seam-01",
)

# 0. Socratic Conservation-First (blocks leaf-only CEGAR Goodharting under `--strict-v10`)
sess.register_conservation_spec(ConservationSpec(...))
sess.propose_conjecture(conjecture_id="C1", spec_id="SPEC-1", scope="system_coupled", statement="...")

# 1. Certify 2-line algebraic spec summaries for nonlinear loops (sqrt/mulDiv512/AMM) -> 0 loop truncation!
sess.certify_and_register_spec_summary(
    SymbolicSpecSummary(summary_id="sqrt", name="MathLib.sqrt", arity=1, relation_bv=exact_sqrt_relation),
    "MathLib", "sqrt(uint256)",
)

# 2. Concolic hot-path slicing on branchy 24KB routers (`trace_branches=True` -> `<50ms`, 0 path explosion!)
res = evm.tx(0xA11CE, router_addr, calldata, trace_branches=True)
fs_hot = sess.lift_concolic("Router", "execute(uint256)", res, flip_guard_indices={1})

# 3. Dual Int+BV256 CEGAR, Bytecode Induction + Closed IC3/PDR Reachability Loop, & len=2 Duplicate Batch Prober
cegar = sess.check_reduction(trace, reduction_name="r1", ..., backend="dual")
ind = sess.check_inductive_invariant(...)
if ind.ctis:
    ic3 = sess.reach_or_strengthen_cti(cti=ind.ctis[0], seam_report=sr, target_addr=addr, invariant_int=..., watch_slots=...)
dup = sess.probe_batch_duplicates("BatchVault", "batchClaim(uint256[])")

# 4. Automatic k=2..4 Desync Chains, n-step Acceleration, Self-Verify, & Mandatory `!A` Assumption Challenge
chains = sess.synthesize_desync_chains(min_k=2, max_k=4)
cert = sess.verify_and_accelerate_n_step(...)
self_verdict = sess.self_verify_finding(...)
sess.challenge_safe_assumption(challenge_id="CH1", conjecture_id="C1", safe_assumption="...", negated_hypothesis="...", attempted_counter_route="...", assumption_broken=False)

# 5. Continuum V11 / algevm v1.0 Breakthrough Engines (Real Rust revm, Yul SSA IR, 4-Solver Portfolio, 4 Algebraic Discovery Engines, Auto Foundry PoC!)
from algevm.revm_backend import AnvilRevmBackend
with AnvilRevmBackend() as revm:          # Real Rust revm (Prague/Cancun + all precompiles, strictly offline!)
    revm.install_artifact(art, addr)
    sto = sess.discover_stoichiometry()   # Breakthrough #1: ker_Q(N^T) + LLL + Leave-One-Out + Veronese-2
    eg  = sess.extract_residual_egraph(lhs, rhs, positive_exprs=[...])   # Breakthrough #2: EMT Euclidean normalizer
    chc = sess.verify_unbounded_chc(addr, slot_indices=[...], init_pred=..., bad_pred=..., stoichiometry_report=sto)  # Breakthrough #3a: Unbounded-k GSpacer CHC
    trp = sess.solve_tropical_cycles(nodes, edges, multiplicative=True)  # Breakthrough #3b: Karp Tropical lambda* / Lyapunov barrier
    frk = sess.solve_farkas_deadlock(state_vars=..., state_domain=..., G_matrix=..., h_vector=...)  # Breakthrough #3c: Quantifier-free Farkas dual
    sup = sess.probe_superadditivity(target=addr, sig="...", observable_int=..., eval_concrete_obs=...)  # Breakthrough #4a: D^2_f splitting
    dos = sess.probe_lie_commutator(step_a=..., step_b=..., mode="feasibility_dos")                      # Breakthrough #4b: [T_A, T_B] value & front-run DoS
    clf = sess.probe_discrete_cliffs(target=addr, sig="...", observable_int=..., mode="cliff")           # Breakthrough #4c: 1-wei cross-branch cliffs
    poc = sess.export_and_verify_forge_poc(title="witness", txs=chc.concrete_txs, slot_assertions=[...]) # Offline compiling Foundry `.t.sol`!

    # 6. Continuum V12 / algevm v2.0 Attack-First Real-Dependency & Shock Engines
    from algevm.dep_hydrator import ExternalDependencyHydrator
    from algevm.gates import ProgramScopeRules
    sess.hydrate_external_dependencies("dep_world_bundle.json")                                          # Real external bytecodes + balanceOf slots (ZERO mocks!)
    sinks = sess.scan_high_impact_sinks("Vault", is_implementation=False)                                # Multicall msg.value / ecrecover / TLOAD / OZ boilerplate
    ro    = sess.probe_readonly_reentrancy(trigger_tx=..., observer_probes=[...])                        # Live Rust revm mid-callback dirty-view distortion detector
    util  = sess.probe_utilization_shock(protocol_addr=..., market_addr=..., market_slot_in_protocol=..., test_calls=[...]) # 100% Morpho/Aave maxWithdraw=0 shock!
    sw    = sess.probe_two_actor_sandwich(label=..., attacker=..., victim=..., value_reader=..., attacker_pre=..., victim_action=..., attacker_post=...)
    sess.record_fast_kill_clean(seam_id="SEAM-01", reason="Survived all V12 shocks + sinks")             # Fast-kill clean seams instead of farming 1,000 receipts!
```
