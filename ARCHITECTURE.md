# `algevm` v1.0 × Continuum V11 — Neuro-Algebraic Formal Verification Moat (`ARCHITECTURE.md`)

> **SINGLE SOURCE OF TRUTH.** Never drift from this architecture.
> Do **not** reduce this system to a push-button fuzzer, bounded model checker (Halmos/Mythril), dummy Python EVM interpreter, or canned bug-class templates.
> The moat is **AlphaProof-style Cyborg Neuro-Algebraic Verification** built on **real production EVM/IR/SMT engines** + **4 genuinely novel zero-template mathematical representations** nobody else combines:
> - **AI Swarm = The Socratic Mathematician** (first-principles coupled balance-sheet conservation $\mathcal{E}(S)$, open-ended novel conjectures, 2-line algebraic specs for nonlinear loops, Proof-Judo pivoting, mandatory assumption-negation `!A`)
> - **`algevm` v1.0 = Real Rust `revm` + `solc` Yul SSA IR + 4-Solver C++ SMT Portfolio + 4 Novel Mathematical Discovery Engines** (Stoichiometric Conservation Kernel, E-Graph Modulo Polynomial Rings EMT, Conservation-Seeded Unbounded-$k$ GSpacer CHC + Karp Tropical Max-Plus + Quantifier-Free Farkas Dual, and 2-Safety Product-Program Differential Calculus $\mathcal{D}^2_f, [T_A, T_B], \Delta_u f$).

---

## Strict Non-Negotiable Principles

1. **Zero Dummy-Python EVM Reliance for Ground Truth:** All concrete replay, precompile execution (`ecrecover`/`sha256`/Cancun/Prague), branch tracing, and final Immunefi PoCs run on **real Rust `revm`** via `AnvilRevmBackend` (`anvil 1.10.1 --no-mining --hardfork prague`, strictly offline) and auto-compiled `ForgePocExporter` (`forge test --offline -vvv`). Fast in-process `ConcreteEVM` remains available as a lightweight fallback.
2. **Dual-Track Formal IR (Yul SSA AST + Raw Bytecode):** When Solidity source is available, `YulSymbolicLifter` lifts directly from `solc --ir-optimized` structured JSON `irOptimizedAst` (ZERO stack-juggling, direct `YulSwitch` dispatch, named `kind="yul_function"` `SpecSummaryRegistry` interception, first-class `YulForLoop` capture). For deployed mainnet bytecode without source, `SymbolicEVM` + `lift_concolic_from_trace` lifts real runtime bytecode directly.
3. **Zero Bug-Class Templates — Pure Mathematical Discovery:** Never over-specify canned exploit classes. Discover invariants, broken symmetries, unbounded-$k$ multi-tx exploits, rounding leaks, and relational anomalies from first-principles algebra (`StoichiometricKernelEngine`, `EGraphRing`, `BytecodeGSpacerEngine`, `TropicalSpectralAccelerator`, `FarkasCliffEliminator`, `BytecodeDifferentialCalculusEngine`, `SymbolicTokenLedger`).
4. **Socratic Conservation-First (`--strict-v10`, `--strict-v11`):** Every Seam Mathematician MUST formulate a coupled `ConservationSpec` (auto-seeded from `StoichiometryReport`!), test open-ended conjectures, run `AssumptionChallenge` (`!A`) before closing any seam, and seal SHA-256 receipts on disk.
5. **Strict Two-Wall Defensive Policy:**
   - **Wall 1 (Read-Only / Offline Input):** Local `solar`/`solc` compilation or read-only/offline archived state & bytecode snapshots.
   - **Wall 2 (Strictly Local Execution):** Zero `--fork-url`, zero live-chain mutations. Every witness replays bit-for-bit on local offline `AnvilRevmBackend` / `forge test --offline` / `ConcreteEVM`.
6. **5 Hard Immunefi Payability Gates:** `G1_unprivileged_eoa_only`, `G2_economic_materiality` (killing self-burns), `G3_reachable_opening`, `G4_bit_exact_concrete_replay`, `G5_non_dust_amplified`.

---

## The 4-Layer Architecture (`algevm` v1.0 / Continuum V11)

### Layer 1 — Real Production EVM, Dual-Track Formal IR & 4-Solver SMT Substrate
- `algevm/revm_backend.py`: **`AnvilRevmBackend`** — Drop-in real Rust `revm` backend (native WSL `anvil 1.10.1`, Prague/Cancun, all precompiles, `prestateTracer`/`callTracer`/`structLogs` branch skeleton extraction, strictly offline `fork_url=None`).
- `algevm/poc_exporter.py`: **`ForgePocExporter`** — Auto-emits standalone zero-dependency EIP-55 checksummed Foundry `.t.sol` PoCs and executes `forge test --offline -vvv` on real Rust `revm`, sealing SHA-256 `forge_poc` receipts.
- `algevm/yul_lifter.py`: **`YulSymbolicLifter`** — Zero-stack-juggling symbolic lifter directly over `solc --ir-optimized` structured `irOptimizedAst` JSON with named `kind="yul_function"` `SpecSummaryRegistry` interception.
- `algevm/smt_portfolio.py`: **`solve_portfolio`** — Parallel native C++ 4-solver race (**Bitwuzla 0.11.1** for BV256/Arrays, **cvc5 1.5.0** for `QF_NIA` nonlinear math, **Z3 4.12.6**, **Yices 2.6.4** for `QF_LIA`) over sanitized SMT-LIB2.
- `algevm/compiler.py`, `algevm/concrete_evm.py`, `algevm/sym_evm.py`, `algevm/token_ledger.py`, `algevm/spec_summaries.py`, `algevm/stitcher.py`, `algevm/reducers.py`, `algevm/gates.py`: Full V10 bytecode lifting, concolic hot-path slicing, `SymbolicTokenLedger` pure world-physics, certified modular math specs, `len=2` duplicate batch prober, and 5 Payability Gates.

### Layer 2 — The 4 Novel Zero-Template Algebraic Breakthrough Engines
1. **Breakthrough #1 — `algevm/stoichiometry.py` (`StoichiometricKernelEngine`):**
   - Exact `Fraction` RREF left-nullspace $\ker_{\mathbb{Q}}(N^T)$ + LLL integer basis reduction over unpacked slots, bitfields, and mapping-sum deltas $\Delta\Sigma_r$.
   - **Leave-One-Function-Out Broken-Symmetry Rank-Jump Theorem** (both linear AND quadratic Veronese-2!) automatically pinpoints the exact function breaking a multi-variable conservation law!
   - **Veronese-2 $T^{\mathbb{Q}}$ vs $T^{\mathbb{Z}}$ Rounding-Defect Separation** discovers nonlinear invariants (e.g., $r_0 \cdot r_1 = k$) and isolates opposite-sign integer rounding flips with zero bug templates.
2. **Breakthrough #2 — `algevm/egraph_ring.py` (`EGraphRing`):**
   - E-Graph Modulo Polynomial Rings (EMT) over exact canonical `SparsePoly` + Euclidean quotient-remainder reduction $q \cdot D \mapsto A - r_q$ + automatic sign-preserving positive-denominator clearing + division-tower collapse + interval sign proofs.
   - Collapses raw degree-3 ERC-4626 roundtrips `redeem(deposit(a)) - a` into `-r_1 - r_2 <= 0` (`NON_POSITIVE`) or isolates exact positive rounding leaks in `< 20ms` before Z3 even runs!
3. **Breakthrough #3 — `algevm/chc_spacer.py` (`BytecodeGSpacerEngine`, `TropicalSpectralAccelerator`, `FarkasCliffEliminator`):**
   - **Conservation-Seeded Unbounded-$k$ CHC via Z3 GSpacer** (`spacer.global=True`, `spacer.use_bg_invs=True`) + Sound McCormick Polyhedral CEGAR + `hyper-res` DAG extraction: synthesizes arbitrary-depth exploits ($k = 6, 10, 20+$ past the $k \le 4$ cap!) verified bit-exact on real Rust `revm`, OR proves unbounded safety for all $k \in \mathbb{N}$ via `get_cover_delta(-1, Inv)`.
   - **Exact-Rational Karp Tropical Max-Plus Spectral Accelerator**: computes exact $\lambda^*(A)$ over `Fraction` -> either optimal compounding/arbitrage cycle $C^*$ OR certified rational Lyapunov barrier $\boldsymbol{\pi}$.
   - **Quantifier-Free Farkas Cliff Eliminator**: reduces $\exists S, \forall \mathbf{u} \ge 0: \text{revert}(S, \mathbf{u})$ into a single quantifier-free Z3 check with independent primal UNSAT verification.
4. **Breakthrough #4 — `algevm/diff_calculus.py` (`BytecodeDifferentialCalculusEngine`):**
   - 2-Safety Product-Program Differential Calculus over TWO copies of real bytecode sharing identical opening state $S_0$ + `EGraphRing` cancellation + dual-world `AnvilRevmBackend` replay:
     - `probe_superadditivity`: $\mathcal{D}^2_f(x, y; S_0)$ lump vs split / Sybil fee-bypass & share inflation.
     - `probe_lie_commutator`: $[T_A, T_B](S_0)$ value order-dependence AND front-run `feasibility_dos` asymmetry (`B` succeeds alone, `A; B` reverts `B`!).
     - `probe_discrete_cliffs_and_monotonicity`: $\Delta_1 f(u; S_0)$ 1-wei cross-branch discontinuity cliffs & monotonicity inversions.
5. Plus Layer 2 V10 Co-Processor (`algevm/socratic.py`, `algevm/cegar_reducer.py`, `algevm/induction.py`): Socratic Dialectic, Dual Int+BV256 CEGAR with automatic BV256 rescue, closed IC3/PDR `reach_or_strengthen_cti`, `DesyncChainSynthesizer`, and unified `NeuroSymbolicSession`.

### Layer 3 — 15-Second Multi-Chain Pre-Flight & Stage-0 Seam Triage (`algevm/preflight.py`, `algevm/triage.py`)
- `MultiChainActivityPreflight`: Wall-1 read-only parallel RPC TVL & pause-bitmask census -> `GO_HIGH_VALUE_LIVE` / `RETARGET_CHAIN` / `NO_GO_PAUSED_OR_DUST`.
- `SeamTriage`: Kills `KILL_ADMIN_ONLY` and `KILL_PURE_1D_MONOTONE` at 0 LLM tokens.

### Layer 4 — Continuum V11 Anti-Bypass Gate & 100%-Offensive Multi-Agent Swarm OS
- `algevm/receipts.py`: Seals 21 tamper-evident SHA-256 receipt kinds (`preflight`, `socratic`, `spec_summary`, `triage`, `lift`, `desync`, `desync_chain`, `cegar`, `induction`, `nstep`, `judo`, `composition`, `self_verify`, `prosecutor_gate`, plus V11 `stoichiometry`, `egraph`, `chc_spacer`, `tropical_accel`, `farkas_cliff`, `diff_calculus`, `forge_poc`).
- `continuum algevm-gate --strict --strict-v10 --strict-v11`: Mechanically enforces Swarm speciation, non-vacuous proofs, Proof-Judo on UNSAT, Socratic anti-Goodhart laws, V11 formal discovery receipts, and independent `red_team_breaker` confirmation.
- **Mode A (`run_workflow`):** `algevm/swarm_workflow.py`.
- **Mode B (Native `/swarm`):** `CONTINUUM_V9_ALGEVM_SWARM_OS.md` + `SWARM_V9_LAUNCH_PROMPT.md` + `algevm-console` live terminal UI.


---

## Continuum V12 × `algevm` v2.0 Attack-First & Real-Dependency Upgrade (Locked In)
- **Zero-Mock Real Dependency Hydration (`algevm/dep_hydrator.py`):** Wall-1 read-only BFS discovery of `PUSH20` + Solidity 0.8 12-zero-padded `PUSH32` immutables, storage-slot refs, EIP-1967/OZ proxies, and ERC-20 `balanceOf` mapping slots (0..9 + OZ v5 ERC-7201) -> offline `DependencyWorldBundle` hydrated directly into Wall-2 `AnvilRevmBackend` (`fork_url=None`).
- **Adversarial Composability Shock & Reentrancy Engine (`algevm/shock_engine.py`):**
  1. `probe_readonly_reentrancy` (offline Rust `revm` `ReadOnlyReentrancyObserver` detecting dirty mid-tx view distortions even under `nonReentrant`),
  2. `probe_utilization_shock` (`UtilizationShockOverlay` setting `maxWithdraw -> 0` while `convertToAssets` stays intact),
  3. `probe_two_actor_sandwich` (`[Attacker_pre -> Victim -> Attacker_post]` vs baseline unclaimed-yield/principal capture),
  4. `scan_high_impact_sinks` (`multicall`+`CALLVALUE`+`DELEGATECALL`, `ecrecover` without `CHAINID`, `TLOAD`/`TSTORE`, `SELFBALANCE`, uninitialized impls, canonical OZ `Timelock`/`Governor` boilerplate fingerprinting -> `KILL_OZ_BOILERPLATE`).
- **Core EVM Fidelity & Non-Hang Fixes:**
  - `AnvilRevmBackend`: fixed silent `block_number` advancement via real `anvil_mine`, synced live balances/head, added `advance_blocks`/`warp_time`/`set_balance`/`get_balance`/`get_code`.
  - `SymbolicEVM` & `MultiContractStitcher`: parameterized `CHAINID`, first-class native ETH balance array (`ETH_BAL_WORLD_KEY`), EIP-1153 `TLOAD`/`TSTORE` cross-call threading (cleared at top-level tx boundaries, disjoint key space `<= -(1<<165)`), fixed `auto_hydrate_staticcalls` to NEVER freeze dynamic economic views (`getReserves`, `totalAssets`, `slot0`, `maxWithdraw`, `latestRoundData`), fixed `callback_hooks` to merge ALL feasible reentrant paths (`re_steps[1:]`), fixed `callvalue` extraction in `gates.py`.
  - `StoichiometricKernelEngine`: eliminated $O(d^4)$ exact-Fraction LLL hang on high-dimensional Veronese-2 bases (`max_lll_dim=24`, mutated-coord filtering, `max_wall_ms`).
  - `gates.py` (`ProgramScopeRules`): fixed unreachable `PAYABLE_HIGH` branch, added Immunefi V2.3 High categories (`THEFT_UNCLAIMED_YIELD`, `PERMANENT_FREEZE_UNCLAIMED_YIELD`, `TEMPORARY_FREEZE_FUNDS`), zero-TVL-bar Critical `GOVERNANCE_MANIPULATION`, and `KILLED_BELOW_PROGRAM_FLOOR`.
  - `receipts.py` (`--strict-v12`): enforces `V12_MISSING_ADVERSARIAL_SHOCK_OR_COMPOSITION` (anti-receipt-farming) and supports disciplined `record_fast_kill_clean(...)` rotation.

---

## Continuum V12.2 × `algevm` v2.2 — Engine-First Grounded Formal Discovery & Persistent Continual Learning (Locked In)
- **Eliminates Top-Down Solidity Confirmation & Toy-Z3 Theater (`cegar_reducer.py`, `receipts.py`):**
  - `NeuroSymbolicSession.__init__` raises `ValueError` on empty `contracts={}` and cryptographically stamps `grounded_contract_count`, `grounded_bytecode_sha256s`, and `evm_backend` onto every emitted SHA-256 receipt.
  - `--strict-v12` enforces **`V12_2_UNGROUNDED_TOY_Z3_BLOCKED`** per worker (`agent_id`): any worker emitting only standalone/source-level toy Z3 receipts without real bytecode lifting/grounding fails the gate hard.
- **Deterministic Engine-First Formal Discovery Pipeline (`algevm/discovery_engine.py`, `continuum algevm-discover`):**
  - Runs **BEFORE** any LLM specialist opens Solidity: executes real bytecode `StoichiometricKernelEngine` (LOO broken-symmetry rank-jumps + Veronese-2 defects), `CrossFunctionDesyncMiner`, 2-safety `BytecodeDifferentialCalculusEngine(use_portfolio=True)` (`D^2_f` superadditivity & `Delta_1` 1-wei cliffs with dual-world offline EVM replay), and `scan_high_impact_sinks` (skipping OZ boilerplate).
  - Writes ranked `artifacts/algevm_engine_anomalies.json/.md` + seals an `engine_discovery` SHA-256 receipt so every worker starts FROM engine-discovered bytecode anomalies.
- **Persistent Continual Swarm Memory (`algevm/continual_memory.py`, `algevm/memory/swarm_memory.json`, `continuum algevm-learn`):**
  - Persists cross-run institutional memory (`operating_principles`, `anti_patterns_learned`, `algebraic_archetypes`, `run_history`) so every newly conceived swarm automatically knows the methodology, tone, anti-patterns, and abstract mathematical failure archetypes with zero manual steering.
- **Balanced Formal-Verification Brief Compiler (`algevm/swarm_briefs.py`, `continuum algevm-briefs`):**
  - Deterministically compiles clinical formal-methods worker briefs (zero hackbot/exploit jargon that causes safety refusals; zero scared corporate-HR disclaimers that skip bytecode lifting or offline `AnvilRevmBackend`; zero admin/bot-only config noise).
- **V12.1 Soundness & Exact Multi-Protocol Hydration (`dep_hydrator.py`, `chc_spacer.py`, `smt_portfolio.py`, `reducers.py`, `egraph_ring.py`, `revm_backend.py`, `yul_lifter.py`):**
  - `ExternalDependencyHydrator.capture_via_access_list(...)` (`eth_createAccessList` + `eth_getBlockByNumber`) + `DependencyWorldBundle.spawn_offline_revm()` produces 0-wei bit-exact offline Wall-2 multi-protocol clones (`fork_url=None`) across Ethereum & L2s (`AnvilRevmBackend` L2 hardfork auto-negotiation + reusable `_RevmSnapshot`).
  - Sound `BVToIntCompiler` (`SDIV`/`SMOD`/`BNEG`, disjoint `BOR`, ERC-7201 MSB=1 slots), sound `chc_spacer` (`BOUNDED_BOX_SAFE` McCormick + `_eliminate_div_mod_for_spacer` + 60-digit `Decimal.ln()` Karp), exact `EGraphRing.extract_z3_rational`, and non-blocking daemon-thread + isolated-subprocess `cvc5` SMT portfolio.

---

## Continuum V13 × `algevm` v3.0 — Capability-Rise Generator Upgrade (Locked In)
Reframes four core verification primitives from passive yes/no checkers into **optimization and synthesis generators** (where false-positive elimination falls out automatically as the zero-objective degenerate solution):
- **Upgrade C — Proven Causes Compile Into Executable Stage-0 Detectors (`algevm/causal_compiler.py`):**
  - Extracts **Patch-Dual Minimal Unsatisfiable Cores (MUS)** (`Pre ∧ T ∧ PatchGuards ∧ Breach => UNSAT` with counterfactual verification that dropping any single core guard flips `UNSAT -> SAT`), compiles the minimal core into VM-agnostic `CompiledDetectorIR` predicates (zero prose regexes), persists to `algevm/memory/compiled_detectors.json` with structural subsumption deduplication (`detector_subsumes`), and fires automatically inside `EngineFirstDiscoveryPipeline.run()` at 0 LLM tokens (`causal_detector` receipt).
- **Upgrade A — Compositional Leak Synthesis (`algevm/compositional_synthesizer.py`):**
  - Carries the terminal committed-state wealth/conservation observable `O(f_k ∘ ... ∘ f_1(S_0))` across full stitched call trees and maximizes `O` via `EGraphRing` main-term cancellation + Exponential-Bracket Binary-Search Maximization over the 4-solver SMT portfolio + bit-exact offline EVM replay (`compositional_leak` receipt). Self-corrected subroutine quirks prove `ZERO_LEAK_SELF_CORRECTED` automatically; cross-subroutine conservation leaks surface with their exact maximal committed-state witness.
- **Upgrade B — Spec-vs-Implementation Differential Oracle (`algevm/spec_diff_oracle.py`):**
  - Turns `mirror ≡ lift` equivalence checking into a boundary-straddling divergence harvester (`DifferentialSpecOracle`) sweeping `zero`, `unit_one`, `small_dust`, `large_scale`, `aliasing`, `bv256_truncation`, `global_both_signs`, and `revert_vs_succeed` regimes (`SPEC_FAVORS_USER_LEAK`, `SPEC_FAVORS_PROTOCOL_OVERCHARGE`, `NARROW_CAST_OR_WRAP_DIVERGENCE`, `ALIASING_SPEC_DIVERGENCE`, `REVERT_VS_SATURATE_MISMATCH`) across both lifted EVM bytecode and pure VM-agnostic Rust/Move/WASM mirrors (`spec_diff_oracle` receipt).
- **Upgrade D — Two-Tier Reachable-Region Parametric Arming Synthesizer (`algevm/parametric_arming.py`):**
  - Searches parametric reachable state regions `R(S_0)` with binary-search L1 arming-distance minimization `||theta* - theta_0||_1` while strictly enforcing `OP-04`: Tier 1 **`ARMED_NATURAL_REACHABLE`** (autonomous time/block/accrual/price/utilization drift, `payable_live_eligible=True`) vs. Tier 2 **`CONDITIONAL_GOVERNANCE_HYPOTHESIS`** (bounded governance setters, strictly `payable_live_eligible=False`), or certifies `UNARMED_ACROSS_REGION` across the entire parameter space (`parametric_arming` receipt).
- **Continuum V13.1 — Novelty & Irreducibility Anti-Attractor Search Objective (`algevm/novelty_objective.py`, `--strict-v13`):**
  - Reframes search around `MoatScore = IrreducibleSpan * DualOriginBoost * AttractorDistance`, scoring exact `irreducible_depth` (`k_irred`), `core_fn_span`, `core_contract_span`, uncrowded dual origin, and distance from `CROWD_COMMODITY_ATTRACTORS` (disjoint from private compiled cores).
  - `CompositionalLeakSynthesizer.synthesize_irreducible_compositions(...)` formally proves EVERY individual fragment `f_i` (and strict prefix `< k`) conserves alone (`ZERO_LEAK_SELF_CORRECTED`) while the full multi-call / multi-contract composition maximizes `O > 0` (`MOAT_UNIQUE_CANDIDATE`), demoting depth-1 single-guard bugs to `COMMODITY_HIGH_DUP_RISK`.
  - Stage-0 `EngineFirstDiscoveryPipeline` re-ranks all anomalies by `(novelty_tier, -moat_score)`; `--strict-v13` enforces `V13_COMMODITY_ATTRACTOR_ONLY_BLOCKED`; `OP-06` and `AP-07` are permanently encoded in `ContinualSwarmMemory`.
