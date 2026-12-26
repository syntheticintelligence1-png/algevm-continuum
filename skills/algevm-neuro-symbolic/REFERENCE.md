# algevm launch paths and session API

Look calls up here once you know what question you are asking. This is not a checklist.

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
PYTHONPATH=<ALGEVM_ROOT> python3 -m algevm wave2-targets --manifold <MANIFOLD_DIR> --target <NAME> --out <MANIFOLD_DIR>/artifacts/wave2_targets.json
PYTHONPATH=<ALGEVM_ROOT> python3 -m algevm gate --manifold <MANIFOLD_DIR> --require-wave2   # all gates + V14.2 steering & Wave-2 self-play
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
sess.propose_conjecture(
    conjecture_id="C1", spec_id="SPEC-1", scope="system_coupled", statement="...",
    targets=["Vault.deposit(uint256)", "Vault.redeem(uint256)"],  # lifted "Contract.fn(args)" names
    prediction="...", kill_condition="...",
)
# ...run the engine, then:
sess.record_conjecture_verdict("C1", status="REFUTED_LATENT", algevm_receipt_ids=[...], obstruction_summary="...",
    coverage=[AxisCoverage("instance", sampled=3, total=22, basis="factory logs, receipt <id>")])  # stays UNDERSAMPLED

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
    # 7. Continuum V14.2 Wave-2 Compositional Self-Play & Receipt-Backed Dual-Axis MDL
    from algevm.compounding import CandidatePatch
    from algevm.mdl_novelty import TopologyEvidence
    from algevm.wave2_selfplay import BypassProbe
    sp = sess.run_patch_bypass_self_play(
        finding_id="F-01", var_domains=..., base_constraints_fn=..., original_breach_fn=...,
        candidate_patches=[CandidatePatch(...)], bypass_probes=[BypassProbe(...)],
        secondary_invariant_breaches={...}, prior_receipt_ids=[...],
    )
    mdl = sess.evaluate_mdl_from_receipts(
        finding_id="F-01", description="...",
        claimed_math_proofs=["patch_survival_self_play_bypass"],
        evidence_receipt_ids=[sp.receipt_id],
        topology=TopologyEvidence(external_unscoped_contracts=2, live_clones_enumerated=22, live_storage_or_cadence_required=True),
    )  # separates `math_moat_tier` from `topology_moat_tier` (`DUAL_MOAT` | `TRUE_MATH_MOAT` | `TOPOLOGY_MOAT_ONLY` | `CROWD_COMPRESSIBLE_HIGH_DUP_RISK`)
    # 8. Published-audit check. Load sources first:
    #   python -m algevm known-issues --manifold <DIR> --github <issue or PR URL> --report audit.txt --json issues.json
    ki = sess.audit_known_issues(finding_id="F-01", description="...", finding_receipt_ids=[witness_id, novelty_id])
    # Certifier session (another agent) rules on each id in ki["matches"]:
    certifier.audit_known_issues(
        finding_id="F-01", description="...", finding_receipt_ids=[witness_id, novelty_id],
        rulings={"TOB-ACME-7": ("DUPLICATE", "same stuck request, same revert")},
    )
    # Cleanliness / fast-kill claims are FORBIDDEN (`V14_CLEANLINESS_CLAIM_FORBIDDEN`):
    # on bounded UNSAT record `HYPOTHESIS_UNSAT_IN_MODEL`, run `challenge_safe_assumption(!A)`, and pivot!
```
