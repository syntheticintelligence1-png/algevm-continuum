# `algevm-continuum` v4.0 (Continuum V14) — Moat Architecture Specification

## 1. Core Thesis & Two Non-Negotiable Invariants

The durable moat is **not** proof depth (`k_irred`), **not** report-similarity filtering, and **not** racing fresh deploys. It is the ability to **generate, prove, and ground vulnerabilities whose shortest faithful explanation is an irreducible quantitative or geometric relation with no short name in the human auditor's mechanism grammar**.

Every module in v4.0 enforces two empirical invariants derived directly from real triage feedback:

1. **Invariant #1 — Kill Deep-Proof / Shallow-Concept Duplicates (`ENZ-SEAM1` `#95982`):**
   - Nothing passes `MOAT_UNIQUE` on an inward signal (`k_irred`) alone.
   - Novelty is measured by **MDL-in-Auditor-Grammar (`MDLNoveltyGate`)**: two-channel structural grammar compression + Z3 patch-locality cap (`PatchSurvivalAnalyzer`) + Beta-Binomial empirical shrinkage (`CalibrationLedger`).
   - A finding that compresses to `gas-grief o hook-skip` (~6.8 bits) and is cleanly eliminated by 1 local guard (`require(gasleft() ...)`) is mechanically demoted to `CROWD_COMPRESSIBLE_HIGH_DUP_RISK` regardless of how deep its proof trace is.
2. **Invariant #2 — Kill Novel-But-Unreachable Findings (`ARB-01`):**
   - Nothing passes `payable_live_eligible` without a **live, unprivileged, profitable path**.
   - **Wall-3 Live Reachability Oracle (`Wall3LiveReachabilityOracle`)** enumerates EVERY deployed instance (read-only), audits **setup-path** privilege (not only attacker-call privilege), and pairs with **Live Liquidity Slippage (`LiveLiquidityOracle`)** + **Flash-Loan Closure (`FlashLoanClosureOracle`)** + **Joint Constrained Optimization (`JointAttackOptimizer`)**.

---

## 2. The 8-Layer Closed Loop (`L0 -> L7`)

| Layer | Role | Modules |
|---|---|---|
| **L0** | Bytecode-as-model (zero manual lift) | `sym_evm.py`, `revm_backend.py`, `concrete_evm.py`, `yul_lifter.py`, `shock_engine.py` (+ #31 CBOR stripper) |
| **L1** | Trace & guard mining | `induction.py`, `diff_calculus.py`, `stoichiometry.py`, `storage_taint.py` (#5, #20) |
| **L2** | Auto economic observables | **`observables.py`** (#30) |
| **L3** | Invariant synthesis & adversarial red-teaming | `stoichiometry.py`, `spec_summaries.py`, **`compounding.py`** (#12, #19) |
| **L4** | Incompressible counterexample generators | **`holonomy_engine.py`** (#1, #2, #4, #21, #22), **`deep_arithmetic.py`** (#3, #13, #14, #15, #25), `pfield/`, `chc_spacer.py`, `compositional_synthesizer.py` |
| **L5** | Grounding teeth (Wall-3 + live `$` + flash + gov map) | **`wall3_oracle.py`** (Wall-3, #9, #10, #17, #23, #24), `gates.py` (`evaluate_v14_grounded_payability`) |
| **L6** | Calibrated MDL novelty gate | **`mdl_novelty.py`** (#6, #27, #29), **`calibration_ledger.py`** (#26), `novelty_objective.py` |
| **L7** | Cross-seam & cross-time continuity | **`blackboard.py`** (#7, #32), **`compounding.py`** (#11, #16, #18), `continual_memory.py`, `causal_compiler.py` |

---

## 3. Complete Upgrade Implementation, Reshape & Drop Audit

### Implemented Directly (Executable Z3 / SymPy / NumPy / Keccak / Read-Only EVM)

| # | Upgrade | Module & Key Classes |
|---|---|---|
| **1** | Value Holonomy (Flagship) | `algevm/holonomy_engine.py` — `ValueHolonomyEngine`, `ProtocolManifold`, `SymbolicMorphism` |
| **2** | Cross-Protocol Composite Holonomy | `algevm/holonomy_engine.py` — `CompositeManifoldBuilder` |
| **3** | Spectral Instability (`|lambda| > 1` + N-step orbit) | `algevm/deep_arithmetic.py` — `SpectralInstabilityAnalyzer` (`numpy.linalg.eig`) |
| **4** | No-Recovery-Path Negative-Space Prover | `algevm/holonomy_engine.py` — `NoRecoveryPathProver` (`z3.ForAll`) |
| **5** | Storage-Aliasing & ERC-7201 Collision Hunter | `algevm/storage_taint.py` — `StorageAliasCollisionHunter`, `erc7201_slot` |
| **6 / 27** | MDL-in-Auditor-Grammar Novelty Gate & Compressor | `algevm/mdl_novelty.py` — `MDLNoveltyGate`, `AUDITOR_MECHANISM_GRAMMAR` |
| **7** | Shared Lemma Blackboard w/ Congruence Closure | `algevm/blackboard.py` — `SharedLemmaBlackboard`, `BlackboardLemma`, `EmergentCollision` |
| **9** | Attack as One Joint Constrained Optimization | `algevm/wall3_oracle.py` — `JointAttackOptimizer` |
| **10** | Measure-Weighted Rounding Leaks (`$/day`) | `algevm/wall3_oracle.py` — `MeasureWeightedLeakEstimator` |
| **12** | Adversarial Invariant Red-Teamer | `algevm/compounding.py` — `InvariantRedTeamer` |
| **13** | Groebner-Basis Ideal Membership Conservation | `algevm/deep_arithmetic.py` — `GroebnerConservationProver` (`sympy.groebner`) |
| **14** | p-adic / Modular Valuation (`Z/2^k -> 2^256`) | `algevm/deep_arithmetic.py` — `PAdicRoundingAnalyzer` |
| **15** | Symbolic Rational P&L Analytic Optimizer (KKT) | `algevm/deep_arithmetic.py` — `AnalyticPnLOptimizer` (`sympy.diff`/`solve`) |
| **16** | Standing Invariant & Armed-Region Drift Monitor | `algevm/compounding.py` — `StandingInvariantMonitor` |
| **17** | Governance / Parameter-Space Arming Map | `algevm/wall3_oracle.py` — `GovernanceParamArmingMap` (Z3 binary search) |
| **19** | Multi-Resolution Abstraction Ladder | `algevm/compounding.py` — `AbstractionLadder` |
| **20** | Multi-Contract Value-Taint Lattice | `algevm/storage_taint.py` — `ValueTaintLattice` |
| **21** | Redundant-Computation & Upgrade-Commutation Prover | `algevm/holonomy_engine.py` — `RedundantComputationProver` |
| **22** | Cross-User Temporal / Ordering Commutativity | `algevm/holonomy_engine.py` — `CrossUserCommutativityProver` |
| **23** | Live Liquidity-Aware Profitability Oracle | `algevm/wall3_oracle.py` — `LiveLiquidityOracle`, `LiquidityPool` (UniV2/V3/StableSwap) |
| **24** | Flash-Loan Closure Relaxation | `algevm/wall3_oracle.py` — `FlashLoanClosureOracle` |
| **25** | Gas / EIP-150 `63/64` Multi-Frame CSP Solver | `algevm/deep_arithmetic.py` — `GasFrameCSPSolver` (Z3 + `Optimize`) |
| **26** | Empirical Calibration Ledger | `algevm/calibration_ledger.py` — `CalibrationLedger` (Beta-Binomial + Brier score) |
| **Wall-3** | Live Instance Enumeration & Setup-Path Privilege | `algevm/wall3_oracle.py` — `Wall3LiveReachabilityOracle`, `gates.evaluate_v14_grounded_payability` |

### Explicitly Reshaped or Dropped (Anti-Vaporware Decisions)

- **DROPPED — #28 (Category-Theoretic Protocol Equivalence):** Abstract `Functor`/`NaturalTransformation` classes in Python add zero solver capability over concrete EVM state machines. Its **only concrete operational value** — proving whether protocol upgrades / migrations commute with operations (`obs(migrate(T_v1(S, u))) == obs(T_v2(migrate(S), u))`) — is implemented directly in `RedundantComputationProver.prove_upgrade_commutation` (**#21**).
- **RESHAPED — #11 (Prover vs. Patcher Co-Evolution):** Replaced fragile LLM Solidity code-editing loops with deterministic Z3 **`PatchSurvivalAnalyzer`** (`algevm/compounding.py`), which checks in milliseconds whether a 1-guard repair eliminates the breach AND whether it breaks secondary invariants (liveness/conservation), feeding exact `(patch_locality_guards, patch_opens_collateral_break)` straight into `MDLNoveltyGate`.
- **RESHAPED — #18 (AlphaZero Neural Seam Policy):** Replaced small-data-overfitting neural networks with persistent contextual **`UCB1SeamPolicy`** (`algevm/compounding.py`), driven by exact `MDLNoveltyGate.reward_signal` + cross-contract coupling priors.

### 4 Original Additions (#29–#32)

- **#29 Anti-Goodhart Two-Channel Structural MDL** (`algevm/mdl_novelty.py`): Combines grammar compression over structural AST/trace tags with the Z3 patch-locality cap so fancy prose cannot smuggle a 1-guard commodity bug past the MDL gate.
- **#30 Layer L2 Auto Economic Observable Synthesizer** (`algevm/observables.py`): Auto-discovers canonical DeFi value observables (`GAV`, `totalSupply`, `totalAssets`, `totalDebt`, `implied_nav_per_share`, `protocol_solvency`, multi-token USD `P&L`) and pairs redundant views directly for #21.
- **#31 Solidity CBOR Metadata Tail Stripper** (`algevm/shock_engine.py`): Strips non-executable trailing CBOR metadata before opcode scanning, eliminating false-positive `SELFBALANCE`/`CALL`/`DELEGATECALL` sink hits caused by IPFS hash bytes.
- **#32 Homogeneous Polymath Blackboard Swarm Coordination** (`algevm/blackboard.py`): JSONL-backed multi-process lemma sharing + e-graph congruence closure so parallel full-protocol workers synthesize cross-seam contradictions and holonomy loops collaboratively.
