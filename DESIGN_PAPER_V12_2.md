# Continuum V12.2 × `algevm` v2.2: Engine-First Neuro-Algebraic Formal Verification, Multi-Agent Epistemic Governance, and Persistent Continual Learning for Coupled Blockchain State Machines

**Architecture & Formal-Methods Systems Design Paper — Edition V12.2 (`algevm` v2.2)**  
**Date:** December 24, 2026  
**Codebase Reference:** `algevm` (`35` core Python modules, `24,728 LOC`; `10` regression verification suites, `5,563 LOC`; interactive Terminal TUI & MCP App Console) × Continuum CLI Orchestrator  
**Verification Posture:** Strictly Offline Defensive Formal Verification, Algebraic Invariant Discovery, and Machine-Checked Remediation

---

## Abstract

Formal security verification of mature, high-value decentralized finance (DeFi) protocols and heterogeneous blockchain runtimes faces a four-way structural bottleneck that defeats every conventional tool paradigm. Manual code audits cannot track coupled discrete-integer inequalities, piecewise fixed-point rounding, and cross-contract state invariants across three to six interacting contracts. Coverage-guided fuzzers (Foundry, Medusa, Echidna) fail on narrow arithmetic branch guards, multi-actor order asymmetries, and multi-block state setups with negligible sampling probability. Black-box bounded symbolic execution and model checking tools (Halmos, Mythril, HEVM, Certora) collide with nonlinear 256-bit arithmetic (`QF_NIA`) solver timeouts, bounded transaction-depth walls ($k \le 4$), and vacuous or unreachable counterexamples-to-induction (CTIs). Finally, naive multi-agent Large Language Model (LLM) auditing swarms suffer from severe epistemic pathologies: *top-down source-code confirmation bias*, *Goodhart receipt farming* on trivial 1-transaction view functions, *sterile mock-environment blindness* (`MockERC20`/`MockAdapter`), *ungrounded toy-SMT theater*, and *bimodal prompt-posture instability* (oscillating between overly aggressive phrasing that triggers refusals and overly cautious compliance checklists that abandon executable verification).

This paper presents the complete architectural, mathematical, and systems specification of **Continuum V12.2 × `algevm` v2.2**, an AlphaProof-inspired **Engine-First Neuro-Algebraic Formal Verification Platform and Multi-Agent Swarm Operating System**. Rather than relying on canned vulnerability templates or top-down source reading, Continuum V12.2 inverts the verification lifecycle: **four zero-template deterministic mathematical discovery engines** execute directly over compiled/deployed bytecode, structured `solc --ir-optimized` Yul SSA intermediate representations, and bit-exact offline multi-protocol clones (`eth_createAccessList` $\to$ local Rust `revm` with `fork_url=None`) *before* any LLM specialist opens source code. The platform couples:

1. **Layer 1 — Production Execution, Dual-Track Formal IR & 4-Solver SMT Substrate:** Real Rust `revm` (`AnvilRevmBackend` over local Prague/Cancun `anvil`), dual-track lifting (`YulIRSymbolicLifter` over `solc --ir-optimized` JSON ASTs + opcode-level `SymbolicEVM` with concolic hot-path slicing and injective `K64`/`K32` Keccak slot algebra), a sound `BVToIntCompiler` (preserving signed two's-complement division, bitfields, and ERC-7201 MSB-set slots), first-class `SymbolicTokenLedger` conservation physics, a 4-solver C++ SMT portfolio (**Bitwuzla 0.11.1**, **cvc5 1.5.0**, **Z3 4.12.6**, **Yices 2.6.4**), and offline compiling Foundry `.t.sol` verification export (`ForgePocExporter`).
2. **Layer 2 — Four Zero-Template Algebraic Breakthrough Engines & Cyborg Co-Processor:** (i) *Stoichiometric Conservation Kernel* ($\ker_{\mathbb{Q}}(N^T)$ + exact-rational LLL + Leave-One-Function-Out broken-symmetry rank-jump + Veronese degree-2 rational-vs-integer rounding-defect separation); (ii) *E-Graph Modulo Polynomial Rings (EMT)* with exact Euclidean quotient-remainder reduction $q \cdot D \mapsto A - r_q$; (iii) *Unbounded-Depth Verification Trio* combining conservation-seeded Z3 GSpacer CHC (with sound McCormick polyhedral CEGAR), exact-rational Karp Tropical max-plus spectral acceleration ($\lambda^*(A)$ and Lyapunov potentials $\boldsymbol{\pi}$), and quantifier-free Farkas cliff elimination; and (iv) *2-Safety Product-Program Differential Calculus* ($\mathcal{D}^2_f$ superadditivity, $[T_A, T_B]$ Lie/feasibility commutators, and $\Delta_\delta f$ cross-branch 1-wei cliff operators)—integrated with a Socratic Conservation-First CEGAR co-processor (`NeuroSymbolicSession`), certified 2-line modular math summaries (`SpecSummaryRegistry`), and closed IC3/PDR reachability loops.
3. **Layer 2.5 — Zero-Mock External Dependency Hydration & Composability Shock Engine:** Wall-1 read-only `eth_createAccessList` and bytecode/proxy BFS dependency hydration into strictly offline Wall-2 `revm` clones (`DependencyWorldBundle`), paired with mid-callback read-only reentrancy observers, 100% lending utilization overlays, two-actor differential value probes, and canonical boilerplate fingerprinting.
4. **Layer 3 — Multi-Chain Pre-Flight, Stage-0 Seam Triage & Engine-First Discovery:** 15-second live activity/pause-bitmask pre-flight, zero-token non-monotonicity triage, and `EngineFirstDiscoveryPipeline` producing cryptographically bound anomaly worklists (`algevm_engine_anomalies.json`).
5. **Layer 4 — Epistemically Governed Multi-Agent Swarm OS & Persistent Continual Learning:** A 7-role speciated swarm governed by `27` tamper-evident SHA-256 receipt kinds, `10` mechanical anti-bypass gates (`--strict`, `--strict-v10`, `--strict-v11`, `--strict-v12` including `V12_2_UNGROUNDED_TOY_Z3_BLOCKED`), a deterministic clinical `SwarmBriefCompiler`, and persistent cross-run institutional memory (`ContinualSwarmMemory`, encoding `5` operating principles, `6` mechanically guarded anti-patterns, and `12` abstract mathematical failure archetypes `ARCH-01`–`ARCH-12`).

We document the complete evolutionary trajectory across four live production campaigns—**GammaSwap (V9.0)**, **Origin Protocol (V11.0)**, **Lista DAO (V12.1)**, and **Hydration (V12.2)**—culminating in the Hydration verification benchmark (`70+` in-scope Substrate/Rust math and Frontier EVM precompile files), where Continuum V12.2 achieved `9.754s` Stage-0 algebraic discovery, `62/62` verified SHA-256 receipts (`0` tampered, `0` refusals), `12+` clean safety proofs, and **8 certified 100%-in-scope High/Critical novel invariant violations** (plus `3` scope-caveated High defects), all independently re-proved in Z3 and 100% novel against `23` prior audit reports and post-mortems.

---

## Global System Architecture Overview

```mermaid
flowchart TD
    subgraph W1["Wall 1: Read-Only Observation Boundary (Zero State Mutation)"]
        RPC["Read-Only RPC Allowlist (eth_getCode / eth_getStorageAt / eth_call / eth_createAccessList)"]
        PRE["MultiChainActivityPreflight (preflight.py - 15s TVL & Pause Census)"]
        DEP["ExternalDependencyHydrator (dep_hydrator.py - BFS + AccessList + Proxy/ERC7201)"]
        SRC["Local Open-Source Repos (solc --ir-optimized / solar / Rust Cargo Sources)"]
        RPC --> PRE
        RPC --> DEP
    end

    subgraph L3["Layer 3: Engine-First Bottom-Up Discovery (0 LLM Tokens)"]
        TRI["SeamTriage (triage.py - Kill Admin-Only & Pure 1D Monotone)"]
        ENG["EngineFirstDiscoveryPipeline (discovery_engine.py - Pre-LLM Anomaly Synthesis)"]
        ANOM["algevm_engine_anomalies.json + engine_discovery SHA-256 Receipt"]
        PRE --> TRI --> ENG --> ANOM
    end

    subgraph W2["Wall 2: Strictly Offline Execution & Formal Substrate (fork_url = None)"]
        subgraph L1["Layer 1: Production EVM, Dual-Track Formal IR & 4-Solver SMT"]
            REVM["AnvilRevmBackend (revm_backend.py - Real Rust revm Prague/Cancun)"]
            YUL["YulIRSymbolicLifter (yul_lifter.py - solc irOptimizedAst SSA)"]
            SYM["SymbolicEVM + Concolic Slicer (sym_evm.py - Opcode + K64/K32 + TSTORE)"]
            STITCH["MultiContractStitcher + SymbolicTokenLedger (stitcher.py / token_ledger.py)"]
            PORT["4-Solver C++ SMT Portfolio (Bitwuzla / cvc5 / Z3 / Yices)"]
            BVINT["Sound BVToIntCompiler (reducers.py - Signed Ops + Bitfields + ERC-7201)"]
            POC["ForgePocExporter (poc_exporter.py - forge test --offline)"]
        end

        subgraph L2["Layer 2: 4 Zero-Template Algebraic Engines & Cyborg Co-Processor"]
            STO["1. StoichiometricKernelEngine (ker N^T + LLL + LOO Rank-Jump + Veronese-2)"]
            EGR["2. EGraphRing EMT (SparsePoly + Euclidean q*D -> A - r_q + Sign Proofs)"]
            CHC["3. Unbounded Trio (GSpacer McCormick CHC + Karp Tropical + Farkas Dual)"]
            DIF["4. BytecodeDifferentialCalculus (D^2_f + Lie [A,B] + Delta_1 Cliffs)"]
            SHK["Layer 2.5: AdversarialShockEngine (RO-Reentrancy + Util Shock + 2-Actor + Sinks)"]
            CYB["NeuroSymbolicSession (CEGAR + SpecSummaries + Socratic !A + IC3/PDR + Judo)"]
        end
    end

    DEP --> REVM
    SRC --> YUL
    SRC --> SYM
    REVM --> ENG
    YUL --> STITCH
    SYM --> STITCH
    STITCH --> BVINT --> PORT
    STITCH --> STO
    STITCH --> EGR
    STITCH --> CHC
    STITCH --> DIF
    REVM --> SHK
    STO --> CYB
    EGR --> CYB
    CHC --> CYB
    DIF --> CYB
    SHK --> CYB
    CYB --> POC

    subgraph L4["Layer 4: Epistemically Governed Multi-Agent Swarm OS & Continual Learning"]
        MEM["ContinualSwarmMemory (swarm_memory.json - OP-01..05, AP-01..06, ARCH-01..12)"]
        BRF["SwarmBriefCompiler (swarm_briefs.py - Clinical Formal-Methods Briefs)"]
        SWM["7-Role Speciated Swarm (6 Specialists + Independent red_team_breaker Certifier)"]
        RCP["Tamper-Evident SHA-256 Receipt Ledger (27 Receipt Kinds)"]
        GAT["10 Mechanical Anti-Bypass Gates (--strict --strict-v10 --strict-v11 --strict-v12)"]
        LRN["continuum algevm-learn (Cross-Run Archetype Distillation)"]
        MEM --> BRF
        ANOM --> BRF
        BRF --> SWM
        SWM --> CYB
        CYB --> RCP --> GAT --> LRN --> MEM
    end
```

---

## 1. Motivation, Failure Walls, and Evolutionary Genealogy (`V6` $\to$ `V12.2`)

### 1.1 The Four Structural Walls of Conventional Protocol Verification

Mature blockchain protocols with tens or hundreds of millions of dollars in total value locked (TVL) rarely fail from single-function syntactic bugs (missing `onlyOwner`, unchecked ERC-20 return values, obvious integer overflows). Those classes are largely eliminated by Solidity 0.8 checked arithmetic, standard OpenZeppelin libraries, multiple human audits, and routine Foundry fuzzing. Instead, surviving high-impact defects in battle-tested protocols live in **high-dimensional coupled discrete state machines**—interacting AMM curves, drifting-peg dynamic fees, liquidity-mining multi-level accumulators, cross-VM identity bridges, atomic flash-mint liquidations coupled with stateful circuit breakers, and asynchronous withdrawal queues.

Across these coupled state machines, every incumbent verification paradigm hits a predictable structural wall:

| Verification Paradigm | Primary Mechanism | Exact Structural Failure Wall |
|---|---|---|
| **Manual / LLM Source Audits** | Line-by-line reading of `.sol`/`.rs` source + mental test cases ($x = 100$) | **Coupled Dimensionality Wall:** Cannot hold a 4-contract, 5-step discrete integer transition system with floor/ceil rounding, piecewise sign branches, and rate-limit fuses in working memory. Suffers from authority bias ("audited 5 times, live 3 years"). |
| **Coverage-Guided Fuzzing** (Foundry, Medusa, Echidna) | Randomized input & transaction sequence generation against EVM | **Narrow-Guard & Multi-Actor Wall:** Probability $\approx 10^{-18}$ of randomly sampling exact integer needles straddling cliff boundaries (e.g., $n_{\min} > n_{\max}$ feasibility inversions, piecewise quadratic phantom roots, or coordinated 3-account / multi-block sequences). |
| **Bounded Symbolic Execution** (Halmos, Mythril, HEVM) | Direct opcode-to-SMT translation up to fixed depth $k \le 3\text{–}4$ | **Nonlinear `QF_NIA` Timeout & Bounded Depth Wall:** Raw `x * y / z` stacked 256-bit arithmetic times out SMT solvers; blind to $k \ge 6$ or $n = 1{,}000$ compounding trajectories; suffers path explosion on 24 KB diamond/beacon routers. |
| **Monolithic Formal Provers** (Certora CVL / K-Framework) | Hand-authored specification rules + 1-step induction | **Specification & False-CTI Wall:** Requires weeks of manual specification engineering; 1-step induction hallucinates unreachable counterexamples-to-induction (CTIs); modular summaries are unverified unless separately proved; rarely models live multi-protocol external bytecode. |
| **Naive Multi-Agent LLM Swarms** | Prompted LLM agents running ad-hoc scripts | **Epistemic Collapse Wall:** Goodhart receipt farming on trivial view functions, `MockERC20` blinders, hand-typed toy Z3 scripts disconnected from real bytecode, privileged admin-config noise, and refusal/disclaimer instability. |

### 1.2 The Core Thesis: Adversarial Algebraic Reduction Before Solving

The architectural genesis of `algevm` emerged from analyzing a 253-page formal accounting monograph of the Sky Protocol (`Sky-Accounting-Record.pdf`, spanning 176 claims across 8 coupled balance-sheet books). Auditing that treatise revealed a sharp dichotomy: 95% of manual formalization effort goes into routine global conservation bookkeeping ($\Delta e = 0$ across 1D linear modules), whereas **every breakthrough capability that no human auditor, fuzzer, or bounded model checker can replicate** lives in **1-page algebraic reductions** that collapse unbounded depth or nonlinear fixed-point arithmetic *before* an SMT solver is ever invoked:

- Collapsing an arbitrary $n$-step sequence of accruals and operations into an associative $3 \times 3$ semigroup matrix and lower affine envelope.
- Collapsing an $n$-way Sybil transaction split $x_1 + \dots + x_n = X$ ($2^{256}$ search space) onto a 2D rounding-error lattice polygon where at most 3 distinct part sizes suffice—turning an intractable SMT search into an $O(\log m)$ exact decision procedure.
- Deriving closed-form feasibility interval inversions ($n_{\min} > n_{\max}$) via quantifier elimination (Farkas' Lemma) rather than guessing inputs until a revert occurs.

**Continuum V12.2 × `algevm` v2.2** operationalizes this thesis as an autonomous, cryptographically gated engineering platform: **deterministic algebraic discovery engines extract the protocol's hidden conservation laws, broken symmetries, rounding residuals, unbounded CHC transitions, tropical cycle spectral radii, and 2-safety relational anomalies directly from real bytecode/IR first**, and **speciated LLM mathematicians** then synthesize 1-page algebraic reductions, compose cross-seam counterexamples, and certify both breaches and formal impossibility proofs against bit-exact offline execution.

### 1.3 Empirical Evolutionary Genealogy (`V6` $\to$ `V12.2`)

Every major subsystem in Continuum V12.2 exists to close a concrete failure mode empirically observed during real protocol campaigns. Nothing in the architecture is speculative ornament:

| Generation | Triggering Empirical Event / Audit Campaign | Observed Failure Mode | Architectural Breakthrough Engineered |
|---|---|---|---|
| **V6 $\to$ V8** | Sky Protocol cross-layer treatise & early EVM auditing | Hand-transcribed Python models drifted silently from real EVM bytecode; ad-hoc Z3 runs produced vacuous `UNSAT` proofs; no separation between live RPC reads and execution. | **Two-Wall Defensive Policy** (Wall-1 read-only observation vs. Wall-2 non-forked local execution); **3-Check Vacuity Guard** (`VacuousUnsatError`); initial `algevm` symbolic bytecode lifter (`sym_evm.py`) and 5 Immunefi Payability Gates. |
| **V9.0** | **GammaSwap** live multi-agent campaign | First full 4-layer AlphaProof-style swarm with SHA-256 tamper-evident receipts and `BytecodeInductionEngine` + `CrossFunctionDesyncMiner`. **Exposed:** `62.7% VACUOUS_UNSAT` rate on un-hydrated `STATICCALL`s and packed bitfields; `154` CEGAR receipts spent mostly certifying 1-step leaf/view helpers (**Goodhart's Receipt Trap**); passive prosecutor role tuned for closing rather than verifying. | **V9.1:** Auto-inferred packed bitfield masks (`infer_packed_bitfields`), `auto_hydrate_staticcalls`, distinct `PARTIAL_PATH_PROVED` vs. `INDUCTIVELY_PROVED` status, automatic $k=2..4$ `DesyncChainSynthesizer`, 15-second `MultiChainActivityPreflight`, and upgraded offensive `red_team_breaker` certifier. |
| **V10 (Cyborg)** | Post-GammaSwap cognitive & technical root-cause audit | Agents still did shallow leaf passes before thinking top-down about balance-sheet economics; `staticcall_cache` froze `balanceOf(pool)` blinding Z3 to donations/flash loans; Babylonian `sqrt()` and `mulDiv512` loops caused `loop_truncated=True`; 24 KB routers caused DFS path explosion; `CTI_FOUND` stopped without checking reachability; dynamic arrays defaulted to length `1`. | **Socratic Conservation-First Protocol** (`socratic.py` + `--strict-v10` blocking leaf-only CEGAR and unchallenged `!A` closures); **General `SymbolicTokenLedger`** (`token_ledger.py`); **Cyborg Modular Math Summaries** (`spec_summaries.py`); **Concolic Hot-Path Slicing** (`lift_concolic_from_trace`); **Closed IC3/PDR `reach_or_strengthen_cti`**; and **`len=2` Duplicate-Element Batch/Multicall Prober**. |
| **V11 (`algevm` v1.0)** | Representation & engine ceiling analysis | Python concrete EVM lacked full Prague/Cancun precompiles (`ecrecover`/KZG); raw stack-machine bytecode lifting struggled on deeply optimized Solidity; single-solver Z3 timed out on `QF_ABV`/`QF_NIA`; depth cap $k \le 4$ missed deep multi-step loops; no automated discovery of multi-variable conservation laws or relational anomalies. | **Real Rust `revm` (`AnvilRevmBackend`)**; **`YulIRSymbolicLifter`** over `solc --ir-optimized`; **4-Solver C++ SMT Portfolio** (Bitwuzla + cvc5 + Z3 + Yices); **`ForgePocExporter`**; and the **4 Zero-Template Algebraic Breakthrough Engines** (`stoichiometry.py`, `egraph_ring.py`, `chc_spacer.py`, `diff_calculus.py`) + `--strict-v11`. |
| **V12 (`algevm` v2.0)** | **Origin Protocol** full campaign (`1,479` sealed receipts, `18` Med/Low/Info, `0` High/Critical) | Workers spent 85% of budget proving clean local invariants against sterile `MockERC20`/`MockAdapter` while blind to real MorphoBlue/Curve/Aerodrome composability shocks; `AnvilRevmBackend` had silent `block_number` drift; `auto_hydrate_staticcalls` froze dynamic economic views (`getReserves`/`totalAssets`); LLL exact-Fraction reduction hung ($O(d^4)$) on high-dimensional Veronese-2 bases; `ProgramScopeRules` lacked Immunefi V2.3 yield/governance categories. | **`ExternalDependencyHydrator`** (`dep_hydrator.py`); **`AdversarialShockEngine`** (`shock_engine.py`: read-only reentrancy observer, 100% utilization overlay, 2-actor sandwich, sink/OZ boilerplate scanner); `AnvilRevmBackend` real `anvil_mine`; `CHAINID` + `ETH_BAL_WORLD_KEY` + EIP-1153 `TLOAD`/`TSTORE`; LLL `max_lll_dim=24` guard; V2.3 `ProgramScopeRules`; and `--strict-v12` + `record_fast_kill_clean`. |
| **V12.1** | Deep internal soundness & live-replay audit | Single-use Anvil snapshot IDs failed on repeated `restore(snap)`; static BFS missed deeply nested external storage slots; `BVToIntCompiler` needed exact signed `SDIV`/`SMOD`/`BNEG` and ERC-7201 MSB=1 handling; McCormick box-bounds could mis-classify unbounded safety; Karp multiplicative rates needed high-precision `ln()`; `cvc5` crashes could hang portfolio threads. | **`eth_createAccessList` 0-wei bit-exact multi-protocol cloner** (`capture_via_access_list` $\to$ `spawn_offline_revm`); reusable `_RevmSnapshot`; L2 hardfork auto-negotiation; sound `BVToIntCompiler`; `BOUNDED_BOX_SAFE` McCormick + `_eliminate_div_mod_for_spacer`; 60-digit `Decimal.ln()` Karp; exact `EGraphRing.extract_z3_rational`; non-blocking daemon-thread + isolated subprocess `cvc5`. |
| **V12.2 (`algevm` v2.2)** | **Lista DAO** aborted Wave-1 campaign (`#81`, `#84`) | Exposed four fatal multi-agent failure modes: (1) workers bypassed real bytecode lifting by passing `contracts={}` and writing toy Z3 scripts after skimming Solidity; (2) aggressive brief phrasing triggered safety refusals or timid source-only HR-intern over-corrections; (3) Stage-0 lifted 170-byte EIP-1967 proxy stubs instead of resolved implementations; (4) workers reported admin-only config parameters as findings. | **Engine-First Bottom-Up Discovery (`discovery_engine.py`)**; hard runtime + gate **`V12_2_UNGROUNDED_TOY_Z3_BLOCKED`** (`contracts={}` raises `ValueError` + cryptographic bytecode SHA-256 stamping); **Persistent Continual Swarm Memory (`continual_memory.py`, `swarm_memory.json`)**; **Balanced `SwarmBriefCompiler`** (`swarm_briefs.py`); auto-resolved `impl_code` preference; validated on **Hydration** (`2` Critical + `6` 100%-in-scope High, `62/62` receipts, `0` refusals). |

---

## 2. Formal Threat Model, Security Boundary, and Epistemic Governance

### 2.1 State-Transition Formalism for Coupled Protocols

We model a target protocol (whether a multi-contract EVM system or a multi-pallet Substrate/Frontier runtime) as a deterministic discrete-time state-transition system:

$$\mathcal{M} = (\Sigma, \Sigma_0, \mathcal{A}, \mathcal{F}, \mathcal{T}, \mathcal{O}, \Phi)$$

where:
- $\Sigma = \Sigma_{\text{stor}} \times \Sigma_{\text{tok}} \times \Sigma_{\text{env}}$ is the coupled state space comprising contract/pallet storage arrays $\Sigma_{\text{stor}}$ (mapping 256-bit keys—including packed bitfields and cryptographic mapping slots $K_{64}(k, s)$—to 256-bit words, or typed Rust fixed-point storage items), cross-contract asset/token ledgers $\Sigma_{\text{tok}}$, and block environment $\Sigma_{\text{env}} = (\text{block\_number}, \text{timestamp}, \text{chain\_id}, \text{basefee})$.
- $\Sigma_0 \in \Sigma$ is a **live-grounded opening state**, hydrated either from a Wall-1 read-only snapshot at concrete block $B_0$ or from a valid post-deployment Genesis/configuration state matching live governance parameters.
- $\mathcal{A} = \mathcal{A}_{\text{EOA}} \sqcup \mathcal{A}_{\text{priv}}$ partitions actors into **unprivileged externally-owned accounts / signed origins** ($\mathcal{A}_{\text{EOA}}$) and **privileged governance / admin / keeper / timelock roles** ($\mathcal{A}_{\text{priv}}$).
- $\mathcal{F} = \mathcal{F}_{\text{pub}} \sqcup \mathcal{F}_{\text{priv}}$ partitions callable entrypoints (selectors or Substrate extrinsics) into permissionless entrypoints callable by $\mathcal{A}_{\text{EOA}}$ and role-gated entrypoints restricted to $\mathcal{A}_{\text{priv}}$.
- $\mathcal{T} \subseteq \Sigma \times (\mathcal{A}_{\text{EOA}} \times \mathcal{F}_{\text{pub}} \times \mathcal{U} \times \mathbb{Z}_{\ge 0}^2) \times (\Sigma \sqcup \{\bot_{\text{revert}}\})$ is the exact bit-level execution relation parameterized by caller $a \in \mathcal{A}_{\text{EOA}}$, entrypoint $f \in \mathcal{F}_{\text{pub}}$, input arguments $u \in \mathcal{U}$, callvalue $v$, and environment advances $(\Delta t, \Delta b)$.
- $\mathcal{O}: \Sigma \to \mathbb{Z}^d$ is a vector of **economic and liveness observables** (e.g., actor net token wealth across all relevant ERC-20/native assets, pool constant-product reserves $R \cdot Q$, backing minus liabilities $\mathcal{E}(S)$, exit feasibility predicates $\exists u : \mathcal{T}(S, f_{\text{exit}}, u) \ne \bot_{\text{revert}}$).
- $\Phi \subseteq \Sigma$ (for 1-safety) or $\Phi^{(2)} \subseteq \Sigma \times \Sigma$ (for 2-safety relational properties) is the global safety/liveness specification.

A **certified counterexample witness** is a finite unprivileged transaction sequence $\tau = (tx_1, \dots, tx_k)$ with every $\text{caller}(tx_i) \in \mathcal{A}_{\text{EOA}}$ such that:
1. **Reachability:** Starting from live-grounded $\Sigma_0$, $\Sigma_0 \xrightarrow{tx_1} \Sigma_1 \xrightarrow{tx_2} \dots \xrightarrow{tx_k} \Sigma_k$ executes bit-for-bit without unexpected revert on the concrete production runtime (`AnvilRevmBackend` / `forge test --offline` / exact runtime arithmetic).
2. **Invariant Violation:** Either $\Sigma_k \notin \Phi$ (1-safety breach: insolvency, value extraction, collateral duplication, permanent or prolonged liveness lock) or $(\Sigma_k^{(1)}, \Sigma_k^{(2)}) \notin \Phi^{(2)}$ (2-safety breach: superadditive splitting extraction, front-run feasibility DoS, 1-wei monotonicity/cliff violation).
3. **Materiality & Scope Alignment:** The witness satisfies all **5 Hard Payability Gates** (`G1`–`G5`) under the target program's exact `ProgramScopeRules`—eliminating self-burns, voluntary donations, admin misconfigurations, and sub-gas rounding dust.

### 2.2 The Strict Two-Wall Defensive Policy

Continuum V12.2 enforces an inviolable physical and software separation between passive state observation (**Wall 1**) and formal analysis/execution (**Wall 2**):

- **Wall 1 (Read-Only Observation Only):** External network interaction is strictly confined to a hardcoded 8-method JSON-RPC allowlist (`ALLOWED_WALL1_METHODS` in `algevm/dep_hydrator.py:64-73`):
  `eth_blockNumber`, `eth_chainId`, `eth_getBlockByNumber`, `eth_getCode`, `eth_getBalance`, `eth_getStorageAt`, `eth_call`, and `eth_createAccessList`.
  No transaction submission (`eth_sendRawTransaction`), state mutation, mempool interaction, or live-forking RPC streaming is ever permitted. All fetched bytecodes, storage slots, and block headers are serialized to immutable local JSON bundles (`snapshot.json`, `dep_world_bundle.json`) with SHA-256 provenance digests.
- **Wall 2 (Strictly Local Non-Forked Execution):** Every concrete replay, branch trace, shock probe, differential verification, and Foundry test executes strictly offline (`fork_url=None`, `--offline`) inside an ephemeral local `AnvilRevmBackend` process bound to `127.0.0.1:<ephemeral_port>` or in-process `ConcreteEVM`. All outputs consist strictly of mathematical derivations, Z3/SMT certificates, offline verification harnesses, and minimal defensive source patches.

### 2.3 The Five Hard Payability Gates & Immunefi V2.3 Severity Calibration (`gates.py`)

To prevent mathematically true but economically meaningless artifacts from consuming review bandwidth, `algevm/gates.py` (`356 LOC`) implements `evaluate_payability_gates(...)` and `ProgramScopeRules`, enforcing five mechanical gates:

| Gate | Identifier | Formal Requirement | What It Mechanically Kills |
|---|---|---|---|
| **G1** | `unprivileged_eoa_only` | $\forall i \in \{1,\dots,k\}: \text{caller}(tx_i) \in \mathcal{A}_{\text{EOA}} \setminus \mathcal{A}_{\text{priv}}$ and caller is not a spoofed protocol contract address. | Admin/Owner/Keeper/Governance footguns (`setDuty(0)`, `buyFee == 100%`, `emergencyWithdraw`, spoofed internal callbacks). |
| **G2** | `economic_materiality` | Either strict attacker net wealth gain $\Delta W_{\text{att}} > C_{\text{gas}}$, strict victim principal/yield loss $\Delta W_{\text{vic}} \le -\theta_{\text{floor}}$, governance control break, or low-cost permanent/prolonged freeze ($\ge \text{high\_temp\_freeze\_min\_seconds}$). | **Self-burns & voluntary donations** (where the caller loses more than they extract), accounting-only cosmetic divergences (`ACCOUNTING_ONLY`), and zero-impact griefs. |
| **G3** | `reachable_opening` | Execution begins from unmodified live snapshot $\Sigma_0$ or clean post-init state with real deployed parameters (not arbitrary unconstrained symbolic storage). | Unreachable 1-step induction CTIs and hypothetical non-live configuration parameters. |
| **G4** | `bit_exact_concrete_replay` | `replay_and_differential_check(...)` executes ABI-encoded `ConcreteTx`s on real bytecode (`AnvilRevmBackend` / `ConcreteEVM`) and asserts bit-for-bit equality on every watched storage slot against the Z3 model (`SymbolicConcreteMismatchError` on a 1-bit mismatch). | Symbolic over-approximations, integer-vs-BV256 wrap artifacts, un-modeled precompile reverts, and hand-transcription hallucinations. |
| **G5** | `non_dust_amplified` | Net impact (single-tx or $n$-step accelerated) strictly exceeds cumulative gas cost and the target program's `critical_floor_units` / `high_floor_units` under `ProgramScopeRules`. | Sub-cent rounding dust (`1-2 wei` non-compoundable leaks) and findings below the program's accepted severity floor (`KILLED_BELOW_PROGRAM_FLOOR`). |

`ProgramScopeRules` explicitly encodes Immunefi V2.3 impact taxonomy (`VALID_IMPACT_CATEGORIES`):
- **Critical-eligible:** `DIRECT_THEFT_PRINCIPAL`, `PERMANENT_FREEZE_PRINCIPAL`, `PROTOCOL_INSOLVENCY`, and **`GOVERNANCE_MANIPULATION`** (explicitly flagged with `allow_governance_zero_tvl_critical=True`—zero `\$50k` TVL bar).
- **High-eligible:** `THEFT_UNCLAIMED_YIELD`, `PERMANENT_FREEZE_UNCLAIMED_YIELD`, `TEMPORARY_FREEZE_FUNDS` (default duration threshold `3600s` = 1 hour).
- **Capped / Excluded:** `LOSS_SOCIALIZATION` (configurable `loss_socialization_max_severity="medium"` on strict programs) and `ACCOUNTING_ONLY`.

### 2.4 Balanced Epistemic Posture (`OP-01`–`OP-05`)

Empirical experience on Lista DAO (V12.1) revealed that prompt engineering for autonomous verification agents has a narrow stability corridor:
- **Failure Mode A (Aggressive / Offensive Framing):** Prompts saturated with sensationalist "exploit / hack / drain" terminology trigger safety-layer refusals or erratic behavior in frontier models.
- **Failure Mode B (Defensive Over-Correction):** Conversely, excessive compliance disclaimers cause agents to refuse to lift bytecode or run local offline `AnvilRevmBackend` simulations altogether—collapsing the entire formal-verification harness into useless static source-code checklists.

Continuum V12.2 locks in a **Balanced Formal-Methods Research Posture (`OP-01`)** permanently injected into every worker via `ContinualSwarmMemory` and `SwarmBriefCompiler`: agents operate identically to formal-methods researchers at Certora, Runtime Verification, or Trail of Bits—using clinical mathematical terminology (state-transition systems, stoichiometric conservation kernels, 2-safety differential calculus, unbounded CHC reachability, offline local `revm` confirmation) while mechanically requiring real bytecode grounding and offline execution on every seam.

---

## 3. Layer 1: Production EVM Substrate, Dual-Track Formal IR, and 4-Solver SMT Portfolio

Layer 1 (`~7,300 LOC` across `revm_backend.py`, `concrete_evm.py`, `yul_lifter.py`, `sym_evm.py`, `stitcher.py`, `token_ledger.py`, `compiler.py`, `smt_portfolio.py`, `poc_exporter.py`, and `BVToIntCompiler` in `reducers.py`) forms the trusted execution and symbolic compilation bedrock. Every higher-level algebraic engine in Layer 2 consumes the exact same `FunctionSummary` / `PathSummary` / `StitchedTrace` intermediate representation emitted by Layer 1.

### 3.1 Real Rust `revm` Execution Backend (`revm_backend.py`, 737 LOC)

Prior versions relied on a custom Python concrete EVM interpreter (`concrete_evm.py`, `820 LOC`), which remains available as a sub-5ms lightweight fallback, but cannot natively replicate every Ethereum precompile (`0x01` `ecrecover`, `0x02` `sha256`, `0x05` `modexp`, `0x06`–`0x08` BN254 pairing, `0x09` `blake2f`, `0x0a` KZG point evaluation) or every Prague/Cancun gas nuance.

`AnvilRevmBackend` (`algevm/revm_backend.py`) eliminates dummy-Python ground truth completely:
- **Persistent Ephemeral Subprocess:** Spawns Foundry's native Rust `anvil` (`1.10.1`, strictly local with `--no-mining --hardfork prague` and **zero `--fork-url`**) on a dynamically allocated localhost port over a persistent keep-alive HTTP/1.1 connection. For L2 chain IDs (`Base 8453`, `Arbitrum 42161`, `Optimism 10`, `BSC 56`), `AnvilRevmBackend` performs automatic hardfork/EIP-1559 compatibility negotiation.
- **Drop-In API & Reusable Snapshots (`_RevmSnapshot`):** Implements the exact `ConcreteEVM` interface (`install`, `install_artifact`, `deploy_artifact`, `sget`, `sset`, `snapshot`, `restore`, `tx(..., trace_branches=True)`, `advance_blocks`, `warp_time`, `set_balance`, `get_balance`, `get_code`). Crucially, V12.1 resolved an Anvil quirk where `evm_revert(sid)` consumes `sid` after a single use: `_RevmSnapshot` automatically invokes `evm_snapshot` immediately after every `evm_revert` and updates `self.sid` in-place, making snapshots safely reusable across hundreds of shock and differential probes while remaining 6-tuple-unpackable for backward compatibility.
- **Exact `block_number` & Environment Control:** `advance_blocks(n)` executes real `anvil_mine` calls (fixing a V11 silent block-number desync), while `warp_time(dt)` synchronizes `evm_setNextBlockTimestamp` cleanly with subsequent mined transactions.
- **Rust `debug_traceTransaction` Telemetry Extraction:** When `trace_branches=True` (for concolic hot-path slicing or dirty-storage reentrancy scanning), `AnvilRevmBackend` invokes `debug_traceTransaction` using `prestateTracer` (`diffMode: true`), `callTracer`, and filtered `structLogs` directly from Rust `revm`, returning:
  1. Exact per-address `storage_diffs` (`slot -> (pre, post)`),
  2. Hierarchical `CallFrameRecord` call trees,
  3. Exact `JUMPI` `branch_trace` skeletons `(pc, taken)` for concolic lifting,
  4. Dynamic `CALL`/`DELEGATECALL`/`STATICCALL` target addresses resolved at runtime, and
  5. Concrete 64-byte `KECCAK256` preimages automatically registered via `register_concrete_k64(key, base_slot, hash_int)` so downstream symbolic passes recognize mapping preimages identically.

### 3.2 Dual-Track Formal IR Lifting (`yul_lifter.py` + `sym_evm.py`)

A fundamental engineering divide in EVM formal verification is **source-available protocols** (where structured compiler IR exists) versus **deployed mainnet bytecodes / unverified dependencies** (where only raw EVM opcodes exist). Continuum V12.2 supports both seamlessly through a **Dual-Track Formal IR** emitting identical `FunctionSummary` / `PathSummary` Z3 ASTs:

#### Track A1 — Structured `solc --ir-optimized` Yul SSA JSON AST Lifter (`yul_lifter.py`, 1,243 LOC)
When Solidity source is available, `compile_solidity(..., include_yul_ir=True)` invokes `solc --standard-json` requesting `irOptimizedAst`. `YulIRSymbolicLifter` walks the structured JSON AST directly (`YulBlock`, `YulSwitch`, `YulIf`, `YulForLoop`, `YulFunctionDefinition`, `YulFunctionCall`, `YulVariableDeclaration`, `YulAssignment`):
- **Zero Stack-Machine Overhead:** Completely bypasses `PUSH`/`DUP`/`SWAP`/`JUMPDEST` and return-address stack reconstruction.
- **Direct Selector Dispatch:** Locates the runtime object's top-level `YulSwitch` on `shr(224, calldataload(0))` and jumps directly into `case 0x<selector>` with zero dispatch-chain path explosion.
- **100% Exact Solidity 0.8 Checked Semantics:** Because `solc --ir-optimized` lowers Solidity 0.8 checked arithmetic, ABI bounds checks, bitmask packing, and inline assembly into explicit Yul builtins (`add`, `sub`, `mul`, `div`, `sdiv`, `mod`, `smod`, `shl`, `shr`, `sar`, `sload`, `sstore`, `tload`, `tstore`, `keccak256`, `call`, `staticcall`, `delegatecall`), every overflow panic and bitfield mask is preserved verbatim.
- **Named Internal Subroutine Interception (`kind="yul_function"`):** Rather than matching fragile bytecode program counters (`PC`s), `YulIRSymbolicLifter` checks `SpecSummaryRegistry.lookup_yul_function(fn_name)` before entering any `YulFunctionCall`—cleanly intercepting `fun_sqrt_*`, `fun_mulDiv_*`, `fun_rpow_*`, or `fun_get_D_*` by name and substituting their CEGAR-certified 2-line algebraic specifications!
- **First-Class `YulForLoop` Capture:** Records exact structured loop pre-headers, guards, and 1-iteration symbolic transition deltas directly into `state.loop_bodies` for downstream algebraic accelerators.

#### Track A2 — Opcode-Level Prague/Cancun Symbolic Compiler & Concolic Slicer (`sym_evm.py`, 2,164 LOC)
For sourceless deployed mainnet bytecodes and external dependencies captured via Wall-1 RPC, `SymbolicEVM` compiles raw EVM runtime bytecode directly into Z3 summaries:
- **Hybrid Byte/Word `SymMemory`:** Supports aligned 32-byte word operations (`MSTORE`/`MLOAD`/`KECCAK256`) alongside unaligned byte-granular ABI packing (`MSTORE8`, `MCOPY`, `CALLDATACOPY`, `RETURNDATACOPY`) without collapsing symbolic offsets.
- **Injective Symbolic Keccak Slot Algebra (`KeccakTracker`):** Models 64-byte Solidity mapping hashes and 32-byte dynamic array hashes via two shared uninterpreted functions in decidable `QF_AUFBV`:
  $$K_{64}: \text{BV}_{256} \times \text{BV}_{256} \to \text{BV}_{256}, \qquad K_{32}: \text{BV}_{256} \to \text{BV}_{256}$$
  For every pair of distinct symbolic hash applications $h_1 = K_{64}(a_1, b_1)$ and $h_2 = K_{64}(a_2, b_2)$ appearing in a trace, `KeccakTracker.build_axioms()` emits finite **quantifier-free injectivity and base-slot disjointness axioms**:
  $$\bigl(h_1 = h_2 \iff (a_1 = a_2 \wedge b_1 = b_2)\bigr) \;\wedge\; \bigl(h_1 \notin \mathcal{S}_{\text{base}}\bigr)$$
  This yields exact functional-array address aliasing (`x == y <=> balances[x] aliases balances[y]`) with **zero universal quantifiers**. Concrete inputs are immediately folded via real `keccak256` (`fold_concrete_keccak`), and every Z3 AST cache stores strong Python references `(ast_key, result)` checked via `hit[0].eq(expr)`—eliminating a subtle Z3 C-API AST ID recycling hazard under Python garbage collection.
- **Complete Prague/Cancun World-State Fidelity:** Models parameterized `CHAINID`, a first-class native ETH balance array (`ETH_BAL_WORLD_KEY`), and EIP-1153 transient storage (`TLOAD`/`TSTORE`) mapped into a disjoint negative world-key space (`tstorage_world_key(addr) <= -(1<<165)`) that propagates across nested internal `CALL`/`DELEGATECALL` frames and resets cleanly at top-level transaction boundaries.
- **Sibling-Branch Revert Peeking & Packed Bitfield Auto-Inference:** Whenever a `JUMPI` bifurcates and one branch terminates in `REVERT`, `SymbolicEVM` peeks into the reverting block to decode `Error(string)` / `Panic(uint256)` selectors and maps the guard PC to exact Solidity source lines (`GuardTag`). Simultaneously, `infer_packed_bitfields` inspects `AND`/`SHR`/`SHL`/`OR` masks around every `SLOAD`/`SSTORE` to recover packed bitfield layouts `(slot, bit_offset, bit_width)` automatically—even on stripped bytecodes with zero ABI/storage layout JSON!
- **Concolic Hot-Path Slicing (`lift_concolic_from_trace`):** On 20–24 KB production Beacon/Diamond/Strategy contracts, 40+ routing branches precede the core DeFi arithmetic, exhausting DFS path budgets. `lift_concolic_from_trace` consumes one concrete `TxResult` (from `AnvilRevmBackend` or `ConcreteEVM` with `trace_branches=True`), follows its exact concrete `JUMPI` branch skeleton straight into the 24 KB core in `< 50ms` while symbolizing all inputs and storage slots, resolves storage-loaded `DELEGATECALL`/`CALL` targets dynamically from the trace, and selectively negates only caller-specified branch guards (`flip_guard_indices`) to probe adjacent revert/cliff regimes with zero path explosion.

### 3.3 Sound `BVToIntCompiler`: Bridging Bitvectors to Exact Integer Algebra (`reducers.py`)

While `QF_ABV` is ideal for bit-level packing and `uintN` truncation, nonlinear 256-bit multiplication and division (`a * b / c`) inside bitvectors causes exponential bit-blasting blowup. Conversely, naive `BV2Int` translations drop signedness, bitmasks, or ERC-7201 high-bit slots and become unsound.

`BVToIntCompiler` (`algevm/reducers.py:68+`) provides a **sound, bidirectional translation** from lifted `BV256` Z3 ASTs to unbounded `Z3 Int` (`100x–1000x` faster on `QF_NIA`) with exact reverse model extraction:
1. **Explicit Unsigned Domain Bounds:** Every symbolic 256-bit word $x$ acquires $0 \le I_x < 2^{256}$. Under `wrap_arith=False` (default for Solidity 0.8 checked math where explicit overflow guards already constrain sums/products), `BVAdd`/`BVMul` translate directly to polynomial integer arithmetic accompanied by explicit non-wrap range obligations; under `wrap_arith=True` (for `unchecked` blocks or Solidity `0.5.12`), modular `% 2^256` semantics are emitted verbatim.
2. **Exact Bitfield Mask Translation:** `_match_shifted_mask` detects arbitrary contiguous bitfield masks `((1 << width) - 1) << lo` and compiles bit-extractions via exact Euclidean quotients/remainders `_extract_bits_int(x, lo, width) = (x / 2^{lo}) \bmod 2^{width}` and bit-clearing via `_clear_bits_int`. Disjoint-mask `BVOR` operations compile cleanly to integer addition without bit-blasting.
3. **Sound Signed Two's-Complement Arithmetic (V12.1):** `SDIV`, `SMOD`, `BVNeg`, and signed comparisons (`SLT`, `SLE`, `SGT`, `SGE`) translate using exact two's-complement signed interpretation $\text{s256}(x) = \text{ite}(x < 2^{255}, x, x - 2^{256})$ with **truncation toward zero** (matching EVM `SDIV`/`SMOD`, NOT Python/Z3 Euclidean floor division on negatives!).
4. **Functional Storage Array Flattening & ERC-7201 Preservation:** Chains of `Select(Store(S, k_1, v_1), k_2)` flatten into exact `If(I_{k_1} == I_{k_2}, I_{v_1}, Select_I(S, I_{k_2}))` without array theory overhead. High-bit 256-bit storage roots (such as ERC-7201 slots with `MSB = 1`, e.g., `0x52c6...ce00` or `0x9016...`) are preserved strictly as unsigned positive integers in $[0, 2^{256})$, never sign-extended.
5. **Dual `Int + BV256` Mode with Automatic BV256 Rescue:** Whenever an `Int`-backend check encounters a suspected modular wrap or narrow-cast corner (or returns `unknown`), `NeuroSymbolicSession` automatically verifies/rescues in native `BV256` (routed through Bitwuzla in the 4-solver portfolio).

### 3.4 Multi-Contract Symbolic Stitcher & General Token World-Physics (`stitcher.py`, `token_ledger.py`)

- **`MultiContractStitcher` (`1,077 LOC`):** Composes arbitrary $k$-step sequences across multiple contracts, automatically resolving EIP-1967/Beacon proxy delegations (`resolve_code_artifact`), inlining symbolic `CALL`/`STATICCALL`/`DELEGATECALL` sub-summaries, merging **all** feasible reentrant callback paths (`re_steps[1:]`), and maintaining a single consistent symbolic `world_storage` + transient `tstorage` map across transactions.
- **Safe `auto_hydrate_staticcalls` (V12 Fix):** To prevent `VACUOUS_UNSAT` from unconstrained external view calls *without* blinding Z3 to price/reserve/donation manipulation, `auto_hydrate_staticcalls` auto-hydrates static immutable configuration views (`decimals()`, `asset()`, `factory()`, `token0()`) from local offline EVM state while **explicitly forbidding** the freezing of dynamic economic views (`balanceOf`, `totalSupply`, `getReserves`, `totalAssets`, `slot0`, `maxWithdraw`, `latestRoundData`, `convertToAssets`).
- **`SymbolicTokenLedger` (`325 LOC`):** Instead of encoding protocol-specific "flash-loan templates" or "donation templates", `SymbolicTokenLedger` adds **pure EVM multi-token conservation physics** directly into the symbolic world state:
  - Every registered ERC-20 token $T$ receives a symbolic balance array `bal_world_key(T)` and total supply slot `sup_world_key(T)` inside `world_storage`.
  - Interceptions of `ERC20.balanceOf`, `transfer`, `transferFrom`, `mint`, `burn` update those exact functional arrays symbolically.
  - Any multi-step trace can insert a generic `kind="token_transfer"` step (representing an unprivileged EOA direct transfer, flash-loan funding, or repayment), and the universal economic objective is expressed directly as $\Delta V_{\text{actor}} = \sum_T w_T \cdot (\text{bal}_T'(\text{actor}) - \text{bal}_T(\text{actor}))$ (`net_actor_value_delta_int`). Because the math is pure conservation physics, Z3 can synthesize completely novel multi-token extraction sequences without any hardcoded exploit pattern.

### 3.5 Four-Solver C++ SMT Portfolio & Offline Foundry Exporter (`smt_portfolio.py`, `poc_exporter.py`)

- **Parallel C++ Solver Race (`smt_portfolio.py`, `671 LOC`):** Different algebraic queries favor radically different decision procedures: **Bitwuzla 0.11.1** dominates `QF_ABV`/`QF_AUFBV` bitvector-array queries; **cvc5 1.5.0** dominates nonlinear integer/real arithmetic (`QF_NIA`/`QF_NRA`); **Yices 2.6.4** excels on `QF_LIA`/`QF_BV`; and **Z3 4.12.6** provides the broadest combined theory support and GSpacer CHC. `solve_portfolio` rewrites Z3-only intrinsics emitted by Solidity 0.8 (`bvumul_noovfl`, `bvuadd_noovfl`, `bvsadd_noovfl`, `bvsadd_noudfl`) into 100%-standard SMT-LIB2 (`ULE(ZeroExt(w, a) * ZeroExt(w, b), MASK_2w)`), then races all available solvers concurrently via non-blocking daemon threads (with `cvc5` isolated in a dedicated subprocess so C++ aborts or timeouts can never stall the main thread), returning the first definitive `sat`/`unsat` winner plus extracted variable assignments.
- **Automatic Offline Foundry Verification (`poc_exporter.py`, `259 LOC`):** Given any verified `ConcreteTx` sequence and slot/balance assertions, `ForgePocExporter` renders a self-contained, EIP-55 checksummed, zero-dependency `.t.sol` contract (hydrating exact bytecodes and storage via `vm.etch` and `vm.store`), executes `forge test --offline -vvv` against real Rust `revm`, and seals a tamper-evident `forge_poc` SHA-256 receipt.

---

## 4. Layer 2: The Four Zero-Template Algebraic Breakthrough Engines & Cyborg Co-Processor

Layer 2 (`~8,300 LOC` across `stoichiometry.py`, `egraph_ring.py`, `chc_spacer.py`, `diff_calculus.py`, `cegar_reducer.py`, `induction.py`, `spec_summaries.py`, `socratic.py`, and `reducers.py`) is the mathematical core of Continuum V12.2. Its defining design law is **Zero Bug-Class Templates (`OP-05`)**: instead of searching for syntactically hardcoded exploit patterns (which generalize poorly and miss novel defects), Layer 2 applies four foundational mathematical representations directly to Layer 1's lifted state-transition systems, coupled with a Cyborg Neuro-Symbolic Co-Processor that mediates between deterministic algebra and LLM mathematical reasoning.

### 4.1 Breakthrough #1 — Stoichiometric Conservation Kernel, Leave-One-Out Rank-Jump & Veronese-2 Defect Engine (`stoichiometry.py`, 1,073 LOC)

Drawing from **Chemical Reaction Network Theory (CRNT)**, **Petri-net P-invariants**, and **exact rational vanishing-ideal synthesis**, `StoichiometricKernelEngine` discovers multi-dimensional conservation laws, broken accounting symmetries, and quadratic integer-rounding defects with zero human hints.

#### 4.1.1 Unified Bytecode State-Coordinate Extraction
Given a set of lifted `FunctionSummary` objects across $C$ contracts, `extract_state_coordinates` constructs a unified $m$-dimensional coordinate vector $\mathbf{S} = (s_1, \dots, s_m)^T \in \mathbb{Z}^m$ comprising four coordinate species:
1. **Base & Custom 256-Bit Slots:** Standard sequential slots plus 256-bit ERC-7201 / Diamond / AppStorage constant-keccak slots recovered via `CONCRETE_K64_PREIMAGES`.
2. **Unpacked Bitfields:** Individual sub-word variables extracted from `fs.packed_bitfields` (e.g., `uint192 chi` and `uint64 rho` sharing one 256-bit slot are promoted to independent linear coordinates).
3. **Cross-Contract Token Balances:** Tracked `SymbolicTokenLedger` ERC-20 pool/protocol balances `Token[T][addr]`.
4. **Aggregate Mapping Sums ($\Sigma_r$):** For every Solidity mapping root $r$ (such as `balances[user]` or `sharesOf[user]`), rather than introducing undecidable quantified arrays, the engine introduces the exact scalar aggregate coordinate:
   $$\Sigma_r(\mathbf{S}) = \sum_{k \in \text{dom}(M_r)} M_r[k], \qquad \Delta\Sigma_r(f) = \sum_{k \in \text{written}(f, r)} \bigl(M_r'[k] - M_r[k]\bigr)$$
   Because every transaction modifies only finitely many keys of $M_r$, $\Delta\Sigma_r(f)$ is an exact finite symbolic sum—enabling automatic discovery of balance-sheet identities such as $\text{totalSupply} - \Sigma_{\text{balances}} = 0$ and $\text{totalAssets} - \text{Token}[\text{WETH}][\text{Vault}] = 0$ in pure linear algebra!

#### 4.1.2 Exact Rational Left-Nullspace $\ker_{\mathbb{Q}}(N^T)$ & Bounded-Dimension LLL Reduction
For each permissionless mutating function-path $p_j$ ($j = 1, \dots, K$), the engine evaluates its net state-change vector $\mathbf{n}_j = \Delta \mathbf{S}(p_j) \in \mathbb{Q}^m$ across exact rational witness samples (or symbolic affine coefficients), assembling the $m \times K$ **stoichiometric matrix** $N = [\mathbf{n}_1 \;\cdots\; \mathbf{n}_K]$. A linear conservation law $\mathbf{c}^T \mathbf{S} = \text{const}$ holds across all transitions iff:

$$\mathbf{c}^T N = \mathbf{0} \iff \mathbf{c} \in \ker_{\mathbb{Q}}(N^T)$$

`exact_left_nullspace` computes a primitive integer basis for $\ker_{\mathbb{Q}}(N^T)$ via exact `fractions.Fraction` Gauss-Jordan RREF (`exact_rref_nullspace`, **zero floating-point roundoff**). Because raw RREF bases are often dense and hard for downstream engines or mathematicians to interpret, `lll_reduce_basis` applies exact-rational **Lenstra–Lenstra–Lovász (LLL) lattice basis reduction** ($\delta = 3/4$) to yield the shortest, sparsest primitive integer conservation laws (e.g., `[1, -1, 0, 0]` rather than `[13, -13, 7, -7]`).

*Engineering Complexity Safeguard (V12 Fix):* On high-dimensional Veronese-2 spaces, unbounded exact-`Fraction` LLL exhibits $O(d^4)$ coefficient-growth stalls. `StoichiometricKernelEngine` filters out unmutated coordinates, enforces a hard `max_lll_dim = 24` gate (skipping LLL when $\dim \ker > 24$), and bounds reduction steps via `guard < 2000` and `max_wall_ms`.

#### 4.1.3 Theorem 4.1 — Leave-One-Function-Out Broken-Symmetry Rank-Jump
Real protocol defects rarely break an invariant everywhere; instead, $K - 1$ functions preserve an $m$-dimensional conservation law while a single edge path $f_j$ (e.g., bad-debt write-down, partial liquidation, delegated migration, emergency exit) forgets to update one coupled accumulator.

**Theorem 4.1 (LOO Rank-Jump Detection).** *Let $N_{-j}$ denote the stoichiometric matrix obtained by removing all columns generated by function $f_j$. If:*

$$\dim \ker_{\mathbb{Q}}(N_{-j}^T) \;>\; \dim \ker_{\mathbb{Q}}(N^T)$$

*then every vector $\mathbf{c} \in \ker_{\mathbb{Q}}(N_{-j}^T) \setminus \ker_{\mathbb{Q}}(N^T)$ defines a non-trivial multi-variable conservation law $\mathbf{c}^T \mathbf{S} = \text{const}$ preserved identically by every sibling function $f_i$ ($i \ne j$) and strictly violated by $f_j$ ($\mathbf{c}^T \mathbf{n}_j \ne 0$).*

Every discovered linear law and LOO broken-symmetry alert is immediately cross-checked inductively against the lifted Z3 bytecode (`z3_inductively_certified`) and auto-exported via `StoichiometryReport.to_conservation_spec()` to seed both the Socratic `ConservationSpec` and GSpacer's background invariants (`spacer.use_bg_invs=True`).

#### 4.1.4 Theorem 4.2 — Veronese Degree-2 Rational-Relaxed ($T^{\mathbb{Q}}$) vs. Integer ($T^{\mathbb{Z}}$) Rounding-Defect Separation
Constant-product AMMs ($R_0 \cdot R_1 = k$), ERC-4626 share-price invariants ($A \cdot s_i - S \cdot a_i = 0$), and leverage ratios are **quadratic**, invisible to degree-1 linear stoichiometry. `StoichiometricKernelEngine` lifts the coordinate vector via the degree-2 **Veronese embedding**:

$$\nu_2(\mathbf{S}) = \bigl(1,\; s_1, \dots, s_m,\; s_1^2, s_1 s_2, \dots, s_m^2\bigr)^T \in \mathbb{Q}^{\binom{m+2}{2}}$$

Crucially, because integer floor division (`UDIV`) introduces $O(1)$ rounding residuals that destroy exact polynomial equality in $\mathbb{Z}$, a direct nullspace over integer samples yields $\ker = \{0\}$. The engine solves this via **Rational-Relaxed Separation**:
1. Replace integer floor divisions `UDIV(a, b)` in the lifted AST with exact rational division $a / b \in \mathbb{Q}$ to obtain the idealized rational transition $T_f^{\mathbb{Q}}$.
2. Compute the vanishing ideal $\ker_{\mathbb{Q}}\bigl((\Delta \nu_2(T^{\mathbb{Q}}))^T\bigr)$ in exact `Fraction` arithmetic—automatically recovering exact nonlinear invariants $P(\mathbf{S}) = \mathbf{c}^T \nu_2(\mathbf{S})$ (e.g., $P = r_0 r_1$ or $P = A \cdot s_{\text{user}} - S \cdot a_{\text{user}}$) with **zero hints**.
3. Evaluate the exact **integer-vs-rational rounding defect** on every function $f$:
   $$\mathcal{R}_f(\mathbf{S}) \;=\; P\bigl(T_f^{\mathbb{Z}}(\mathbf{S})\bigr) - P\bigl(T_f^{\mathbb{Q}}(\mathbf{S})\bigr)$$
   If all sibling functions satisfy $\mathcal{R}_g(\mathbf{S}) \ge 0$ (rounding in favor of the protocol) while one function $f^*$ exhibits $\mathcal{R}_{f^*}(\mathbf{S}) < 0$ (an opposite-sign rounding flip—e.g., an AMM exact-out inverse or vault withdrawal rounding in the user's favor), `StoichiometricKernelEngine` emits a `VERONESE_ROUNDING_DEFECT` anomaly with the exact Z3-verified witness!

---

### 4.2 Breakthrough #2 — E-Graph Modulo Polynomial Rings (EMT) & Euclidean Quotient-Remainder Normalizer (`egraph_ring.py`, 834 LOC)

Raw SMT solvers (`Z3`, `cvc5`) choke on nested 256-bit fixed-point divisions such as ERC-4626 roundtrips $\text{redeem}(\text{deposit}(a)) - a$ or multi-hop AMM pricing differentials because expanding quotients across associative-commutative-distributive (AC/D) terms creates opaque degree-3/4 `QF_NIA` constraints. Meanwhile, standard syntactic e-graphs (like `egg`) suffer catastrophic combinatorial blowup under AC/D rewrite rules ($a(b+c) = ab + ac$).

`EGraphRing` (`algevm/egraph_ring.py`) implements **E-Graph Modulo Polynomial Rings (EMT)**—putting canonical multivariate polynomial algebra *inside* the e-class analysis itself:

1. **Hash-Consed Canonical `SparsePoly` in $\mathbb{Q}[\text{atoms}]$:** Every polynomial expression over symbolic atoms (variables, opaque terms, quotient atoms $q_i$, remainder atoms $r_i$) is stored canonically as a sparse map `dict[Monomial, Fraction]` where each `Monomial` is a sorted tuple `((atom_id, exponent), ...)`. AC/D equivalence collapses to **$O(1)$ structural hash equality** with zero AC/D rewrite saturation blowup!
2. **Exact Euclidean Quotient-Remainder Ring Reduction (`EuclideanLink`):** Whenever `EGraphRing` ingests an integer division $q = \lfloor A / D \rfloor$ with provably positive denominator $D > 0$, it registers a `EuclideanLink(q_atom, r_atom, A_poly, D_poly)` asserting:
   $$A = q \cdot D + r_q, \qquad 0 \le r_q \le D - 1$$
   Inside any higher-degree polynomial numerator, `SparsePoly.reduce_by_product_rule` applies Gröbner-style Euclidean reduction:
   $$q \cdot D \;\longmapsto\; A - r_q$$
   **Worked Algebraic Illustration (ERC-4626 Roundtrip):** Consider a vault with assets $A > 0$, shares $S > 0$, deposit $a > 0$:
   - Step 1 (`deposit`): $q_1 = \lfloor a \cdot S / A \rfloor \implies q_1 A = a S - r_1$ ($0 \le r_1 < A$).
   - Step 2 (`redeem`): $q_2 = \lfloor q_1 \cdot (A + a) / (S + q_1) \rfloor \implies q_2 (S + q_1) = q_1 A + q_1 a - r_2$.
   - Substituting $q_1 A \mapsto a S - r_1$ into the roundtrip profit residual $(q_2 - a)(S + q_1)$:
     $$(q_2 - a)(S + q_1) = (a S - r_1 + q_1 a - r_2) - a S - a q_1 = -r_1 - r_2$$
   In **$< 2\text{ ms}$**, `EGraphRing` collapses an opaque degree-3 nested division into the exact closed-form identity:
   $$\text{redeem}(\text{deposit}(a)) - a \;=\; \frac{-r_1 - r_2}{S + q_1} \;\le\; 0$$
   immediately certifying `NON_POSITIVE` via interval arithmetic without even invoking Z3—or, if either step rounds up (`ceil`), immediately exposing the exact positive leak residual $+r_1$ or $+r_2$ and handing Z3 a linear/low-degree constraint it solves in milliseconds!
3. **Exact Integer Division Laws & Positive-Denominator Clearing:**
   - *Division-tower collapse:* $\lfloor \lfloor A / D_1 \rfloor / D_2 \rfloor = \lfloor A / (D_1 D_2) \rfloor$ ($D_1, D_2 > 0$).
   - *Monomial GCD scale cancellation:* $\lfloor (A \cdot C) / (D \cdot C) \rfloor = \lfloor A / D \rfloor$ ($C, D > 0$, via `common_monomial_factor`).
   - *Additive quotient pull-out:* $\lfloor (A + k \cdot D) / D \rfloor = \lfloor A / D \rfloor + k$.
   - *Exact Rational Sign-Preserving Denominator Clearing (`extract_z3_rational`, V12.1):* Clears fractional denominators by exact `math.lcm` over `Fraction` denominators without truncating rational terms to integers, and multiplies by provably positive symbolic denominators (`positive_exprs`) to eliminate outer fractions before Z3 ingestion.
   - *Interval Sign Analysis (`prove_sign`):* Propagates exact sound lower/upper bounds $[L, U]$ across atoms and remainders ($r_q \in [0, D-1]$), returning certified verdicts `ZERO`, `NON_POSITIVE`, `NEGATIVE`, `NON_NEGATIVE`, `POSITIVE`, or `INDETERMINATE`.

---

### 4.3 Breakthrough #3 — The Unbounded-Depth Verification Trio (`chc_spacer.py`, 1,338 LOC)

Bounded model checkers (Halmos, Mythril, and Continuum V9/V10) hit a hard depth ceiling at $k \le 4$ transactions. Yet high-severity DeFi exploits routinely require $k = 6, 10, 50$, or $10^6$ iterative steps (e.g., gradual liquidity-mining accumulator drift, iterative auction/slip-fee compounding, or multi-step withdrawal queue saturation). `algevm/chc_spacer.py` breaks the bounded depth wall through three complementary unbounded-depth engines:

#### 4.3.1 Conservation-Seeded Unbounded-$k$ CHC via Z3 GSpacer + Sound McCormick Polyhedral CEGAR (`BytecodeGSpacerEngine`)
`BytecodeGSpacerEngine` automatically lifts permissionless mutating paths from real EVM bytecode (or Yul SSA IR) into a system of **Constrained Horn Clauses (CHCs)** over an uninterpreted reachability invariant predicate $\text{Inv}(\mathbf{x})$:

$$\begin{aligned}
\text{Init}(\mathbf{x}) &\;\Longrightarrow\; \text{Inv}(\mathbf{x}) \\
\text{Inv}(\mathbf{x}) \;\wedge\; \mathcal{B}_{\text{stoich}}(\mathbf{x}) \;\wedge\; T_{f,p}(\mathbf{x}, \mathbf{u}, \mathbf{x}') &\;\Longrightarrow\; \text{Inv}(\mathbf{x}') \qquad (\forall f \in \mathcal{F}_{\text{pub}},\; \forall \text{ path } p) \\
\text{Inv}(\mathbf{x}) \;\wedge\; \text{Bad}(\mathbf{x}) &\;\Longrightarrow\; \bot
\end{aligned}$$

Key architectural innovations that make Z3 GSpacer (`spacer.global=True`, `spacer.use_bg_invs=True`) succeed on real EVM bytecode:
1. **Background Conservation Seeding:** Linear conservation laws $\mathcal{B}_{\text{stoich}}(\mathbf{x})$ discovered automatically by `StoichiometricKernelEngine` are injected directly into every Horn rule body, dramatically shrinking Spacer's interpolation search space.
2. **UF and `div`/`mod` Elimination for Pure `LIA` Spacer:** `_eliminate_ufs_for_spacer` replaces tracked storage reads `Mem(slot_i)` with state coordinates `pre_vars[i]` and abstracts residual UFs into fresh existential integers, while `_eliminate_div_mod_for_spacer` (V12.1) replaces constant-divisor `div`/`mod` with exact linear Euclidean axioms ($a = d \cdot q + r \wedge 0 \le r < d$).
3. **Sound McCormick Polyhedral Envelopes with CEGAR Box-Splitting:** Whenever a transition contains a nonlinear bilinear term $w = x \cdot y$ over a bounded box $x \in [x_L, x_U], y \in [y_L, y_U]$, pure `QF_LIA` Spacer returns `unknown`. `BytecodeGSpacerEngine` relaxes $w = x \cdot y$ using the tightest convex/concave linear **McCormick envelope**:
   $$\begin{aligned}
   w &\ge x_L y + y_L x - x_L y_L, & w &\ge x_U y + y_U x - x_U y_U, \\
   w &\le x_U y + y_L x - x_U y_L, & w &\le x_L y + y_U x - x_L y_U.
   \end{aligned}$$
   - If Spacer returns `SAT` with a counterexample trace of length $k$ (parsed directly from `fp.get_answer()`'s `hyper-res` resolution DAG), the engine replays the exact $k$-tx trace on real Rust `revm` (`AnvilRevmBackend`). If concrete replay fails due to McCormick over-approximation ($w \ne x \cdot y$), CEGAR bisects the offending box $[x_L, x_U] \times [y_L, y_U]$ around the spurious witness and re-solves!
   - If Spacer returns `UNSAT`, a **Mandatory Non-Vacuity Check** verifies $\exists \mathbf{x} : \text{Init}(\mathbf{x})$ and extracts the machine-synthesized inductive invariant via `fp.get_cover_delta(-1, Inv)`. Importantly, V12.1 enforces soundness calibration: if McCormick box bounds were active, the status is explicitly reported as **`BOUNDED_BOX_SAFE`** (never falsely promoted to globally unbounded `INDUCTIVELY_SAFE_UNBOUNDED` unless the exact unrelaxed transition system was proven `UNSAT`).

#### 4.3.2 Exact-Rational Karp Tropical Max-Plus Spectral Accelerator (`TropicalSpectralAccelerator`)
Multi-asset arbitrage cycles, cross-pool AMM loops (e.g., Stableswap $\leftrightarrow$ Omnipool $\leftrightarrow$ XYK), and multi-stage staking/liquidation conversion graphs reduce to finding a directed cycle $C = (v_0 \to v_1 \to \dots \to v_\ell = v_0)$ with strictly positive additive log-gain (or multiplicative product $> 1$).

Working in the **Max-Plus Tropical Semiring** $(\mathbb{R} \cup \{-\infty\}, \oplus = \max, \otimes = +)$, `TropicalSpectralAccelerator` implements **Karp's Exact Maximum Cycle Mean Theorem** over exact `fractions.Fraction`:

$$\lambda^*(A) \;=\; \max_{v \in V} \min_{0 \le k < n} \frac{F_n(v) - F_k(v)}{n - k}$$

where $F_k(v)$ is the maximum weight of a $k$-edge walk ending at node $v$. For multiplicative conversion ratios $r_{ij} = p_{ij}/q_{ij} > 0$, V12.1 computes **60-decimal-digit `Decimal.ln()` directed brackets** (preserving exact rational upper/lower soundness without IEEE-754 53-bit float drift):
- **If $\lambda^*(A) > 0$ (`POSITIVE_CYCLE_FOUND`):** Extracts the exact optimal compounding cycle $C^*$ achieving the maximum asymptotic per-step growth rate $\lambda^*(A)$ and verifies exact rational product $\prod_{(i,j)\in C^*} r_{ij} > 1$.
- **If $\lambda^*(A) \le 0$ (`LYAPUNOV_CERTIFIED_IMPOSSIBLE`):** Constructs a **certified rational Karp Lyapunov potential vector** $\boldsymbol{\pi} \in \mathbb{Q}^{|V|}$ satisfying $\pi_j - \pi_i \ge w_{ij} - \lambda^*(A) \ge w_{ij}$ for every edge $(i, j) \in E$. Summing around *any* cycle $C$ of *any* length $n \in \mathbb{N}$ telescopes to $\sum_{(i,j)\in C} w_{ij} \le \sum (\pi_j - \pi_i) = 0$, delivering a 100% airtight, finite-time impossibility proof for unbounded transaction length! *(This exact engine certified equilibrium Stableswap $\times$ Omnipool cycles `LYAPUNOV_CERTIFIED_IMPOSSIBLE` during the Hydration V12.2 audit.)*

#### 4.3.3 Quantifier-Free Farkas Cliff Eliminator (`FarkasCliffEliminator`)
Universal exit/liquidation deadlock vulnerabilities—such as dust/line feasibility interval inversions ($n_{\min} > n_{\max}$) where *no* user input $\mathbf{u} \ge \mathbf{0}$ can satisfy all exit guards from some reachable state $S$—naturally have a $\exists\forall$ quantifier alternation:

$$\exists S \in \mathcal{D}_{\text{reach}},\;\; \forall \mathbf{u} \ge \mathbf{0}:\;\; \neg\bigl(G(S)\mathbf{u} \le \mathbf{h}(S)\bigr)$$

Standard SMT solvers struggle with nonlinear $\exists\forall$ quantifiers. `FarkasCliffEliminator` applies **Farkas' Lemma** to eliminate the universal quantifier $\forall \mathbf{u}$ completely, yielding a single **quantifier-free** existential query:

$$\exists S \in \mathcal{D}_{\text{reach}},\; \exists \boldsymbol{\lambda} \ge \mathbf{0}:\;\; \boldsymbol{\lambda}^T G(S) \ge \mathbf{0} \;\wedge\; \boldsymbol{\lambda}^T \mathbf{h}(S) < 0$$

Whenever Z3 finds $(S^*, \boldsymbol{\lambda}^*)$, `FarkasCliffEliminator` runs an **independent primal verification check** fixing $S = S^*$ and proving $\exists \mathbf{u} \ge \mathbf{0}: G(S^*)\mathbf{u} \le \mathbf{h}(S^*)$ is strictly `UNSAT` (`independently_verified_unsat = True`), emitting a `UNIVERSAL_DEADLOCK_CERTIFIED` certificate!

---

### 4.4 Breakthrough #4 — 2-Safety Product-Program Differential Calculus (`diff_calculus.py`, 812 LOC)

Many of the deepest smart-contract vulnerabilities are **not 1-safety state properties** (where a single post-state violates an invariant) at all—they are **2-safety hyperproperties** comparing *two executions* starting from the **exact same opening state $S_0$**! Classic examples include Sybil splitting to evade fees or caps, front-running a victim transaction to force a revert, order-dependent reward extraction, and 1-wei boundary discontinuities.

`BytecodeDifferentialCalculusEngine` constructs a **2-Safety Product Program** over two symbolically disjoint copies (`_fresh_spec` with non-colliding `w1_*` and `w2_*` BitVecs) of real lifted EVM bytecode sharing identical symbolic opening storage $S_0$, token ledger, and block environment, passes the observable difference through `EGraphRing` to cancel identical main terms, solves via the 4-solver SMT portfolio (`use_portfolio=True`), and replays **both worlds bit-for-bit** on local offline `AnvilRevmBackend`:

1. **Superadditivity / Splitting Operator $\mathcal{D}^2_f(x, y; S_0)$ (`probe_superadditivity`):**
   - *World 1 (Lump):* $S_1 = f(x + y)(S_0)$
   - *World 2 (Split):* $S_2 = f(y)\bigl(f(x)(S_0)\bigr)$ (supporting both single-actor splitting and Sybil splitting $a_2 \ne a_1$)
   - *Differential Defect:* $\mathcal{D}^2_f(x, y; S_0) = \mathcal{O}(S_2) - \mathcal{O}(S_1) \ne 0$.
   - Automatically discovers rounding-floor superadditivity ($\sum \lfloor v_i m \rfloor < \lfloor (\sum v_i) m \rfloor$), Sybil fee-tier evasion, cap/slip-fee bypasses, and dust-splitting share inflation with zero bug templates!
2. **Lie Bracket & Feasibility-Asymmetry Commutator $[T_A, T_B](S_0)$ (`probe_lie_commutator`):**
   - *Mode A (`VALUE_COMMUTATOR`):* Compares World 1 ($T_B \circ T_A(S_0)$) against World 2 ($T_A \circ T_B(S_0)$) for material observable divergence $\mathcal{O}(T_B \circ T_A(S_0)) \ne \mathcal{O}(T_A \circ T_B(S_0))$.
   - *Mode B (`FEASIBILITY_ASYMMETRY_DOS`):* Searches for an identical opening state $S_0$ where World 1 ($T_B(S_0)$ alone) **succeeds**, while in World 2 ($T_A$ then $T_B$), $T_A(S_0)$ **succeeds** and immediately causes $T_B$ to **revert**! Automatically uncovers front-running DoS, oracle-slot exhaustion, liquidity-snatch traps, and nonce/allowance griefing.
3. **Discrete Sensitivity & Cross-Branch Cliff Operator $\Delta_\delta f(u; S_0)$ (`probe_discrete_cliffs_and_monotonicity`):**
   - Compares World 1 ($f(u)(S_0)$) against World 2 ($f(u + \delta)(S_0)$, default $\delta = 1\text{ wei}$) across **all same-branch and cross-branch path pairs** $(p_i, p_j)$, synthesizing exact 1-wei **monotonicity inversions** ($\mathcal{O}(u + 1) < \mathcal{O}(u)$) or **discontinuous boundary cliffs** ($|\mathcal{O}(u + 1) - \mathcal{O}(u)| \ge \theta$), verified bit-exact across both worlds.

---

### 4.5 The Cyborg Neuro-Symbolic Co-Processor (`cegar_reducer.py`, `induction.py`, `spec_summaries.py`, `socratic.py`, `reducers.py`)

While the four engines above run deterministically, human-grade breakthroughs on complex protocols (like Hydration's quadratic slip-fee phantom root or cross-VM identity rebinding) emerge from **Cyborg Neuro-Symbolic Synergy**: the LLM mathematician inspects exact lifted transition algebra (`inspect_transition_algebra`), proposes compact 1-page algebraic reductions or nonlinear loop specs, and `NeuroSymbolicSession` (`cegar_reducer.py`, `1,389 LOC`) mechanically verifies, accelerates, or refutes them against real bytecode.

#### 4.5.1 AlphaProof-Style CEGAR Reduction Verification & The 3-Check Vacuity Guard
When an agent proposes a 1-page algebraic reduction or post-state equation $R(\mathbf{S}, \mathbf{u}, \mathbf{S}')$, `verify_reduction` tests whether the actual lifted bytecode obeys $R$ across all feasible paths using a **Mandatory 3-Check Vacuity Guard** (eliminating false `UNSAT` certifications):
- **Check 1 (Premise Satisfiability):** Verify $\exists \mathbf{S}, \mathbf{u}: \text{Premises}(\mathbf{S}, \mathbf{u})$ is `SAT`. If `UNSAT`, raise `VacuousUnsatError`.
- **Check 2 (Path Transition Feasibility):** Verify $\exists \mathbf{S}, \mathbf{u}: \text{Premises} \wedge \text{PathGuard}_p(\mathbf{S}, \mathbf{u})$ is `SAT`. If no path is feasible, raise `VacuousUnsatError`.
- **Check 3 (Divergence Refutation):** Check $\exists \mathbf{S}, \mathbf{u}: \text{Premises} \wedge \text{PathGuard}_p \wedge \neg R(\mathbf{S}, \mathbf{u}, \mathbf{S}')$:
  - `UNSAT` $\implies$ **`BYTECODE_FAITHFUL`** (zero model-vs-bytecode drift, `vacuity_verified=True`).
  - `SAT` $\implies$ **`DIVERGENCE_FOUND`** with a concrete `AnvilRevmBackend`-verified `CEGARDivergence` classified into `ALIASING_CORNER`, `NARROW_CAST_TRUNCATION`, `ROUNDING_DIRECTION_FLIP`, or `STATE_UPDATE_MISMATCH`, paired with an automated refinement prompt telling the mathematician exactly how to repair the reduction!

#### 4.5.2 Cyborg Modular Math Summaries (`spec_summaries.py`, 573 LOC)
To defeat loop truncation and 512-bit bit-blasting on Babylonian `sqrt()`, `mulDiv512()`, `rpow()`, or Curve Newton `get_D()`, `SpecSummaryRegistry` lets the mathematician register a **2-line exact algebraic characterization**—for example:
- `exact_sqrt_relation`: $y^2 \le x \;\wedge\; x < (y + 1)^2$ (`0` loop iterations, 100% bit-exact!).
- `exact_muldiv_relation`: $q \cdot d + r = a \cdot b \;\wedge\; 0 \le r < d$ (eliminates 512-bit limb arithmetic!).
- `exact_monotonic_bracket_relation`: $F(y) \le 0 < F(y + 1)$ for any strictly monotone implicit invariant (such as StableSwap $D$).

`certify_spec_summary` CEGAR-verifies the 2-line spec once against the isolated subroutine bytecode/Yul function (`spec_summary` SHA-256 receipt), after which `YulIRSymbolicLifter` (`kind="yul_function"`) and `SymbolicEVM` (`kind="external"` / `"internal"`) substitute the clean 2-inequality relation automatically into full multi-contract $k$-step compositions!

#### 4.5.3 Bytecode Induction, Closed IC3/PDR Loop, Desync Chains, $n$-Step Semigroups & Proof-Judo (`induction.py`, `reducers.py`)
- **`BytecodeInductionEngine` + Closed IC3/PDR Loop (`induction.py`, `1,614 LOC`):** Verifies the base case on the live Wall-1 snapshot $\Sigma_0$ and the inductive step across every lifted path, cleanly distinguishing **`INDUCTIVELY_PROVED`** (all paths non-vacuously proved) from **`PARTIAL_PATH_PROVED`** (`paths_proved > 0` with unreached/infeasible sibling paths explicitly logged—resolving the V9.0 GammaSwap false-gate failure). Whenever a Counterexample-To-Induction (`CTI_FOUND`) appears, `reach_or_strengthen_cti(k=1..3)` automatically closes the IC3/PDR loop: either reaching the CTI pre-state from live $\Sigma_0$ in $1\text{–}3$ transactions (confirming a real reachable exploit!) or proving local unreachability and prompting the mathematician for the exact missing IC3 strengthening lemma.
- **`CrossFunctionDesyncMiner` + `DesyncChainSynthesizer`:** Builds the exact bytecode slot co-mutation matrix across all functions (including 256-bit ERC-7201 / Diamond slots via `CONCRETE_K64_PREIMAGES`), flags asymmetric paired-slot updates, and automatically synthesizes $k=2..4$ symbolic cross-function compositions (`synthesize_desync_chains`) directly from the mined slot pairs.
- **`NSemiGroupAccelerator` & 3-Size Lattice Rounding Optimizer (`reducers.py`, `1,724 LOC`):** CEGAR-verifies a 1-step affine/rounding recurrence against bytecode (`verify_reduction`), then accelerates it analytically across $n \in [1, 10^6]$ steps via directed-rounded power brackets (`directed_pow_bracket`) and the 3-part-size rounding lattice (`optimize_sybil_split_3size`), returning either an exact multi-step amplification witness or a certified dust upper bound.
- **`AliasingAndStaleViewProber` + `len=2` Duplicate Batch Prober:** Exhaustively probes `arg_i == arg_j`, `arg == self`, `arg == peer` functional-array aliasing, pre/post-accrual stale-view arbitrage, and `len=2` duplicate-element dynamic arrays (`batchClaim([id, id])`, `multicall` duplicate aliasing).
- **`UnsatCoreProofJudo`:** Mechanically prevents "lazy silent UNSAT". Whenever a composition probe returns `UNSAT`, Proof-Judo runs with Z3 named guard tracking (`assert_and_track`), extracts the minimal `unsat_core`, maps every blocking guard back to its exact EVM PC, Solidity source line, and revert string, and executes **counterfactual single-guard drops**—telling the swarm precisely *which* single check blocked the path so the mathematician can route around it via a sibling function or cross-contract interaction!

#### 4.5.4 The Socratic Conservation-First Dialectic (`socratic.py`, 248 LOC)
To kill **Goodhart's Receipt Trap** (observed in GammaSwap V9.0 where >70% of 154 receipts certified isolated leaf view functions) without hardcoding bug templates, `SocraticDialecticLedger` enforces a three-stage mathematical discipline mechanically gated by `--strict-v10`:
1. **`ConservationSpec`:** Before closing any seam, the worker must register an explicit coupled balance-sheet abstraction $\mathcal{E}(S) = \text{Backing}(S) - \text{Claims}(S)$ spanning $\ge 2$ real bytecode slots/tokens (`validate()` rejects 1D leaf trivia).
2. **`SocraticConjecture`:** Open-ended refinement tree (`CONJECTURE -> algevm VERDICT -> PIVOT`) scoped explicitly as `system_coupled`, `cross_contract`, or `leaf_helper`. Under `--strict-v10`, `V10_LEAF_ONLY_CEGAR_BLOCKED` fails any run with zero `system_coupled`/`cross_contract` conjectures, desync chains, or multi-tx compositions.
3. **`AssumptionChallenge` (`!A`):** Whenever a conjecture is marked `PROVED_SOUND` or `OBSTRUCTED_NEEDS_PIVOT`, the worker is mechanically forced (`V10_UNPROBED_SAFE_ASSUMPTION`) to explicitly state the safety assumption $A$, formulate its negation $\neg A$, and test a concrete counter-route attempting to violate $A$!

---

## 5. Layer 2.5: Zero-Mock External Dependency Hydration & Adversarial Composability Shock Engine

The Origin Protocol V11.0 campaign (`1,479` sealed receipts, `18` Medium/Low/Info, `0` High/Critical) exposed an industry-wide blindspot in formal verification: testing target contracts against sterile `MockERC20` and `MockAdapter` contracts proves local arithmetic soundness while leaving the verification suite **completely blind to real external protocol interactions**—such as MorphoBlue/Aave 100% lending utilization, Curve/Aerodrome mid-callback read-only reentrancy, rebasing `stETH` 1–2 wei truncation, and live proxy upgrades. Layer 2.5 (`dep_hydrator.py` + `shock_engine.py`, `1,581 LOC`) eliminates mocks completely while maintaining strict Two-Wall compliance.

### 5.1 Zero-Mock Multi-Protocol Cloning (`dep_hydrator.py`, 917 LOC)

`ExternalDependencyHydrator` captures real deployed multi-protocol environments strictly through Wall-1 read-only RPCs (`ALLOWED_WALL1_METHODS`) and materializes them as portable offline `DependencyWorldBundle` JSON files that hydrate directly into Wall-2 `AnvilRevmBackend` (`fork_url=None`, zero live-chain writes):

#### Strategy 1 — Bytecode + Storage + Proxy BFS Discovery (`discover_and_capture`)
Starting from target contract addresses, the hydrator performs breadth-first dependency discovery:
1. **CBOR-Safe Immutable & Constant Address Extraction (`extract_push20_addresses`):** Strips the Solidity CBOR metadata tail (`_strip_solidity_metadata` inspecting the final 2-byte length prefix and `0xA1`/`0xA2`/`0xA3` map tag so IPFS hashes are never misread as opcodes), steps cleanly across `PUSH` immediates, and extracts **both** `PUSH20` addresses and Solidity `0.8+` 12-zero-padded `PUSH32` immutable contract addresses (filtering out precompiles $\le \text{0xFFFF}$, bitmasks, and sentinels like `0xeeee...`).
2. **Storage & Standard Getter Discovery:** Scans initial storage slots (`extract_storage_addresses`) and batches 19 standard read-only 0-arg `DEPENDENCY_GETTERS` (`asset()`, `liquidityAsset()`, `activeMarket()`, `pool()`, `gauge()`, `oracle()`, `priceFeed()`, `vault()`, `token0()`, `token1()`, `capManager()`, `feeCollector()`, `MORPHO()`, `stETH()`, `weth()`, `WETH()`, `rewardToken()`, `timelock()`, `implementation()`).
3. **Automatic Proxy Resolution:** Reads standard EIP-1967 implementation (`0x360894a1...bbc`), EIP-1967 beacon (`0xa3f0ad74...d50`), and OpenZeppelin legacy implementation (`0x7050c9e0...8c3`) slots, capturing both proxy and implementation bytecodes and preferring resolved `impl_code` over 170-byte proxy stubs during Stage-0 lifting (closing Anti-Pattern `AP-05`).
4. **Automatic ERC-20 `balanceOf` Slot Probing:** Resolves exact `balanceOf` mapping base slots across slots `0..9` AND OpenZeppelin v5 ERC-7201 storage (`0x52c63247e1f47db19d5ce0460030c497f067ca4cebf71ba98eeadabe20bace00`) so offline `revm` tests can mint/fund unprivileged test EOAs accurately on real deployed ERC-20 bytecode!

#### Strategy 2 — Exact Multi-Protocol Access-List Capture (`capture_via_access_list`, V12.1)
Static BFS can still miss dynamically computed nested mapping slots (e.g., MorphoBlue market IDs, Uniswap V3 tick bitmaps, or Curve pool indices). `capture_via_access_list` solves this with **0-wei bit-exact precision**:
1. Queries `eth_getBlockByNumber` to pin the exact block header `(block_number, timestamp, basefee, chain_id)`.
2. Calls read-only `eth_createAccessList` for representative target transactions (e.g., `deposit`, `redeem`, `borrow`, `liquidate`, `swap`) at that pinned block, returning the **exact transitive set of every external contract address and every 256-bit storage key** touched anywhere in the entire multi-protocol call tree!
3. Batches `eth_getCode`, `eth_getBalance`, and `eth_getStorageAt` for every touched `(address, slot)` pair and saves a self-contained `DependencyWorldBundle`.
4. `DependencyWorldBundle.spawn_offline_revm()` boots a strictly local Wall-2 `AnvilRevmBackend` (`fork_url=None`), etches every captured external contract and storage slot, pins the block timestamp/number, and yields a **100% bit-exact offline clone of Ethereum/BSC/Base/Arbitrum multi-protocol state**—verified in regression test `test_live_access_list_weth_arm_bit_exact_clone`!

### 5.2 Adversarial Composability Shock & Reentrancy Engine (`shock_engine.py`, 664 LOC)

Operating directly over the hydrated Wall-2 `AnvilRevmBackend`, `AdversarialShockEngine` executes four high-signal composability probes designed to find cross-protocol defects that 1-contract proofs never see:

1. **Mid-Callback Dirty-View & Read-Only Reentrancy Prober (`probe_readonly_reentrancy`):**
   - Traces real Rust `revm` `structLogs` + `callTracer` during a trigger transaction to detect every mid-transaction external `CALL` occurring while storage is **dirty** ($S_{\text{mid}} \ne S_{\text{pre}} \wedge S_{\text{mid}} \ne S_{\text{post}}$).
   - Deploys a compiled `ReadOnlyReentrancyObserver` contract (`receive()` / `fallback()` executing `probeTarget.staticcall(probeCalldata)`) onto the offline `AnvilRevmBackend` to capture exact mid-callback returns from every view getter (`totalAssets`, `convertToAssets`, `getVirtualPrice`, `slot0`, `getPrice`). Because `staticcall` does not enter a mutator, this detects **read-only reentrancy distortions even when every mutator carries `nonReentrant`**!
2. **100% Lending Utilization & External Capacity Shock (`probe_utilization_shock`):**
   - Wraps real hydrated ERC-4626/lending markets in an offline `UtilizationShockOverlay` delegating all calls transparently to the real market *except* `maxWithdraw(address)` (`0xce96cb77`) and `maxRedeem(address)` (`0xd905777e`), clamping available liquidity to `0` while keeping `convertToAssets` at full TVL—testing whether collateral liquidations, user exits, or rebalancers permanently brick under 100% MorphoBlue/Aave utilization (Archetype `ARCH-04`).
3. **Two-Actor Differential Extraction / Sandwich Prober (`probe_two_actor_sandwich`):**
   - Compares a clean baseline `[Victim]` execution against `[ActorA_pre -> Victim -> ActorA_post]` on real Rust `revm` (testing pre-harvest/pre-claim deposit sandwiches, donation-before-deposit dilution, and queue-ordering extraction), measuring exact actor net wealth delta, victim principal loss, and unclaimed yield capture.
4. **High-Impact Sink & Canonical Boilerplate Scanner (`scan_high_impact_sinks`):**
   - Fast static + concrete scan flagging `multicall` + `CALLVALUE` + `DELEGATECALL` reuse, `ecrecover` missing `CHAINID` replay guards, EIP-1153 `TLOAD`/`TSTORE` transient lock patterns, `SELFBALANCE` accounting assumptions, and uninitialized proxy implementations—while fingerprinting canonical OpenZeppelin `TimelockController`, `Governor`, `ERC20`, and `ProxyAdmin` bytecode to emit **`KILL_OZ_BOILERPLATE`** so the swarm never wastes budget re-auditing unmodified OpenZeppelin boilerplate.

---

## 6. Layer 3: Multi-Chain Pre-Flight, Stage-0 Triage & Engine-First Bottom-Up Discovery

Layer 3 (`preflight.py` `527 LOC`, `triage.py` `535 LOC`, `discovery_engine.py` `523 LOC`) executes **at zero LLM token cost** before any specialist worker is spawned, enforcing **Operating Principle `OP-02` (Engine-First Bottom-Up Discovery Order)**.

### 6.1 15-Second Multi-Chain Activity & Pause-Bitmask Pre-Flight (`preflight.py`)

Before committing compute to a target protocol deployed across Ethereum, Arbitrum, Base, Optimism, and BSC, `MultiChainActivityPreflight` runs parallel Wall-1 read-only RPC probes (`totalAssets()`, `totalSupply()`, `paused()`, `paused(bytes32)`, ERC-20 `balanceOf`) across every chain and classifies each deployment into:
- **`GO_HIGH_VALUE_LIVE`:** Active unpaused TVL exceeding `--min-tvl-usd` (default `\$1,000,000`).
- **`RETARGET_CHAIN`:** Target chain is paused or low-TVL while a sibling chain carries live material TVL.
- **`NO_GO_PAUSED_OR_DUST`:** All deployments paused or below economic threshold (aborts early, saving 100% of swarm cost).

### 6.2 Zero-Token Stage-0 Seam Triage (`triage.py`)

`SeamTriage` inspects lifted selector call graphs, caller access-control guards (`classify_caller_access`), slot co-mutation density, rounding opcodes (`DIV`/`SDIV`/`MOD`), and external call fan-out to:
- Mechanically eliminate **`KILL_ADMIN_ONLY`** contracts (zero permissionless state-mutating entrypoints) and **`KILL_PURE_1D_MONOTONE`** wrappers (single-variable monotone equations with zero cross-contract coupling, such as trivial ERC-20 wrappers), and
- Partition surviving coupled subsystems into prioritized specialist shards (`algevm_stage0_shards.json`).

### 6.3 Engine-First Bottom-Up Formal Discovery (`discovery_engine.py`, 523 LOC)

The decisive architectural break introduced in **Continuum V12.2** is **inverting the discovery arrow**:

```
Legacy LLM Audits (V9–V12.1):   LLM reads .sol -> guesses heuristic bug -> writes toy Z3 script to confirm
Continuum V12.2 Engine-First:   Deterministic Bytecode/IR Algebraic Engines -> Ranked Anomaly Worklist -> LLM Mathematicians reduce, compose & prove
```

`EngineFirstDiscoveryPipeline.run()` executes four deterministic formal engines **directly on real compiled/deployed `ContractArtifact`s and offline `AnvilRevmBackend`** before any LLM specialist touches source code:
1. **Stoichiometric Conservation Kernel:** Discovers exact multi-variable conservation laws $\mathbf{c}^T \mathbf{S} = \text{const}$ (`discovered_conservation_laws`), **LOO broken-symmetry rank-jumps** (`STOICHIOMETRIC_BROKEN_SYMMETRY`), and **Veronese-2 quadratic rounding defects** (`VERONESE_ROUNDING_DEFECT`).
2. **Cross-Function Asymmetric Desync Miner:** Mines paired-slot update asymmetries across permissionless entrypoints (`ASYMMETRIC_SLOT_DESYNC`).
3. **2-Safety Bytecode Differential Calculus (`use_portfolio=True`):** Runs $\mathcal{D}^2_f$ superadditivity (`DIFF_SUPERADDITIVITY`), $[T_A, T_B]$ Lie/feasibility commutators (`DIFF_LIE_COMMUTATOR`), and $\Delta_1 f$ 1-wei boundary cliffs (`DIFF_DISCRETE_CLIFF`) with dual-world offline EVM replay (`concrete_verified=True`).
4. **Structural Sink & CEI Dirty-Window Scanner:** Flags `CEI_DIRTY_WINDOW` and `HIGH_IMPACT_SINK` sites while pruning `skipped_boilerplate`.

The pipeline outputs:
- `artifacts/algevm_engine_anomalies.json` (schema `algevm.engine_discovery.v12_2`, recording `grounded_contract_count`, `grounded_bytecode_sha256s`, `evm_backend`, `discovered_conservation_laws`, and priority-ranked `EngineAnomaly` objects sorted by `CRITICAL_SIGNAL` > `HIGH_SIGNAL` > `MEDIUM_SIGNAL`),
- `artifacts/algevm_engine_anomalies.md` (human- and agent-readable mathematical dossier), and
- A cryptographically sealed `engine_discovery` SHA-256 receipt in `artifacts/algevm_receipts/`.

### 6.4 Generalization to Heterogeneous Non-EVM Runtimes (Substrate/Rust + Frontier EVM)

Crucially, because the Engine-First Stage-0 paradigm is defined over **abstract discrete transition algebras** (stoichiometric conservation matrices, quadratic inverse sign domains, two-level floor accumulators, dynamic-fee scaling ratios, atomic mint/burn rate-limit fuses, and cross-VM identity bijections) rather than Solidity syntax, it generalizes directly to non-EVM targets. In the **Hydration V12.2 benchmark** (Section 8.2), `stage0_hydration_discovery.py` encoded the exact Rust fixed-point (`u128`/`U256`/`FixedU128`/`Permill`/`U32F96`) transition algebra across 6 coupled Substrate pallets and Frontier EVM precompiles, discovering **12 high-signal algebraic anomalies in `9.754 seconds`** and sealing an `engine_discovery` receipt bound to the SHA-256 digests of the live Rust source files—driving all 6 specialists and the independent certifier from Turn 1 with zero blind code-skimming.

---

## 7. Layer 4: Multi-Agent Swarm OS, Cryptographic Anti-Bypass Gates, and Persistent Continual Learning

Layer 4 (`receipts.py` `624 LOC`, `swarm_workflow.py` `508 LOC`, `swarm_briefs.py` `195 LOC`, `continual_memory.py` `282 LOC`, `tui.py` `844 LOC`, plus `plugin_ui_src/` TypeScript/JS MCP App Console) turns individual formal-verification engines into a **self-governing, tamper-evident, continually-learning multi-agent verification organization**.

### 7.1 Speciated 7-Role Swarm OS & Execution Modes

Continuum V12.2 enforces cognitive separation of concerns across **7 formal swarm roles** (`SWARM_ROLES` in `receipts.py:59-68`):

| Role ID | Responsibility & Formal Mandate |
|---|---|
| `stage0_compiler` | Runs Wall-1 Pre-Flight, `SeamTriage`, `ExternalDependencyHydrator`, and `EngineFirstDiscoveryPipeline`; publishes `algevm_engine_anomalies.json` & `engine_discovery` receipt. |
| `seam_mathematician` | Owns a coupled protocol seam; starts from engine anomalies; formulates `ConservationSpec`, 1-page algebraic reductions, modular `SpecSummary` specs, CEGAR checks, and Socratic `!A` challenges. |
| `desync_inductor` | Specializes in multi-slot / cross-function stoichiometric broken symmetries, `BytecodeInductionEngine` base+inductive proofs, closed IC3/PDR reachability loops, and $k=2..4$ `DesyncChainSynthesizer`. |
| `proof_judo_router` | Intercepts `UNSAT` obstructions via `UnsatCoreProofJudo`, identifies exact blocking guards/PCs, and synthesizes alternative cross-function / cross-contract bypass routes. |
| `nstep_escalator` | Escalates 1-wei or micro-cracks across unbounded depth using `BytecodeGSpacerEngine`, `TropicalSpectralAccelerator`, `NSemiGroupAccelerator`, and 3-size lattice splitting. |
| `cross_seam_collider` | Composes interactions spanning two or more specialist seams (e.g., EVM fee-refund $\times$ CircuitBreaker, Liquidation $\times$ Lending Utilization, Cross-VM Binding $\times$ LockManager). |
| `red_team_breaker` *(alias `clean_room_prosecutor`)* | **Strictly Independent Cross-Seam Certifier (`CERTIFIER_ROLES`):** Must carry a distinct `agent_id` from every witness-producing worker (`V9_SELF_PROSECUTION_BLOCKED`). Independently re-verifies every candidate against live source/bytecode, block weights, runtime filters, Z3 pre/post-patch proofs, and prior-audit deduplication before sealing `prosecutor_gate`. Also actively probes cross-seam blindspots from Turn 1 (never idle). |

Two execution topologies are supported identically:
- **Mode A — Executable Python Workflow (`swarm_workflow.py`, `508 LOC`):** Runs inside Antigravity's `run_workflow` engine (`agent`, `parallel`, `pipeline`, `phase`), programmatically invoking Stage-0 discovery, fanning out specialist workers, running independent certification, and asserting `verify_v9_receipt_gate` in Python code.
- **Mode B — Native Shared-Board `/swarm` OS + Dual Telemetry UI:** Spawns persistent speciated workers on a sequenced message board (`post_message`/`read_board`/`swarm_wait`), orchestrated via `plan.json` Overview threads and monitored in real time via both the native Swarm UI sidecar (`sidecar://swarm/swarm_board/`) and the custom pure-ASCII Terminal Command Center (`algevm/tui.py`, `844 LOC`) / MCP App Console (`plugin_ui_src/`).

### 7.2 Balanced Brief Compilation & End-to-End Swarm Conception Flow

```mermaid
sequenceDiagram
    participant MEM as ContinualSwarmMemory (swarm_memory.json)
    participant S0 as Stage-0 Discovery (discovery_engine.py)
    participant BRF as SwarmBriefCompiler (swarm_briefs.py)
    participant SP as Specialist Worker (NeuroSymbolicSession)
    participant CRT as Independent Certifier (red_team_breaker)
    participant GAT as Anti-Bypass Gate (receipts.py --strict-v12)

    S0->>S0: Run Stoichiometry + Desync + 2-Safety DiffCalculus + Sinks on Real Bytecode
    S0->>GAT: Seal engine_discovery SHA-256 Receipt (grounded_bytecode_sha256s)
    MEM->>BRF: Auto-inject OP-01..05, AP-01..06, ARCH-01..12 Preamble
    S0->>BRF: Inject Ranked Seam Anomalies + Discovered Conservation Laws
    BRF->>SP: Emit Balanced Clinical Brief (0 Hackbot Jargon, 0 HR-Intern Disclaimers)
    SP->>SP: Hydrate Real Bytecode + DependencyWorldBundle -> AnvilRevmBackend (fork_url=None)
    SP->>SP: Derive 1-Page Algebraic Reduction + Socratic ConservationSpec + !A Challenge
    SP->>GAT: Seal Grounded SHA-256 Receipts (grounded_contract_count > 0)
    SP->>CRT: Submit Concrete Witness + Z3 Proof + Offline Foundry PoC
    CRT->>CRT: Independent Clean-Room Re-Verification + Prior-Audit Dedup + Weight/Filter Check
    CRT->>GAT: Seal prosecutor_gate SHA-256 Receipt (distinct agent_id)
    GAT->>GAT: Verify SHA-256 Seals + All 10 Mechanical Gates (PASS / BLOCK)
    GAT->>MEM: continuum algevm-learn (Distill New Archetypes & Run History)
```

`SwarmBriefCompiler` (`algevm/swarm_briefs.py`, `195 LOC`) compiles both specialist (`compile_specialist_brief`) and independent certifier (`compile_certifier_brief`) prompts deterministically from three artifacts (`ContinualSwarmMemory`, `algevm_engine_anomalies.json`, and `ProgramScopeRules`). By rendering the institutional preamble automatically at Turn 0, **every newly spawned swarm inherits all historical lessons and abstract mathematical archetypes at conception with zero manual steering**.

### 7.3 Tamper-Evident SHA-256 Receipt Ledger & The 10 Mechanical Anti-Bypass Gates (`receipts.py`, 624 LOC)

LLMs naturally take shortcuts when verification rules exist only in prose prompts. Continuum V12.2 enforces every methodological requirement **mechanically on disk** via `ReceiptLedger` and `verify_v9_receipt_gate`.

#### Cryptographic Receipt Format (`algevm.receipt.v9`)
Every formal operation emits an atomic JSON file (`os.replace` from per-PID temp file) into `<manifold_dir>/artifacts/algevm_receipts/<kind>_<seq>_<digest10>.json` containing:
- `kind` $\in$ `VALID_RECEIPT_KINDS` (**27 distinct receipt kinds**):
  - *Core V9 / V9.1 (14):* `preflight`, `socratic`, `spec_summary`, `triage`, `lift`, `desync`, `desync_chain`, `cegar`, `induction`, `nstep`, `judo`, `composition`, `self_verify`, `prosecutor_gate`.
  - *V11 Breakthroughs (7):* `stoichiometry`, `egraph`, `chc_spacer`, `tropical_accel`, `farkas_cliff`, `diff_calculus`, `forge_poc`.
  - *V12 Attack-First & Real Dependencies (5):* `dep_hydration`, `shock_probe`, `readonly_reentrancy`, `sink_scan`, `fast_kill`.
  - *V12.2 Engine-First Grounded Discovery (1):* `engine_discovery`.
- `role`, `agent_id`, `timestamp_utc`, canonicalized `payload` (including V12.2 cryptographic provenance fields `grounded_contract_count`, `grounded_bytecode_sha256s`, `evm_backend`), and
- `payload_sha256` = $\text{SHA-256}\bigl(\text{canonical\_json}(\{\text{"kind"}, \text{"role"}, \text{"agent\_id"}, \text{"payload"}\})\bigr)$ with `sort_keys=True, separators=(",",":")`.

#### The 10 Mechanical Anti-Bypass Gates (`verify_v9_receipt_gate`)

| Gate # | Flag Scope | Error Code(s) | Exact Mechanical Enforcement Predicate |
|---|---|---|---|
| **0** | Always | `V9_TAMPERED_RECEIPT_HASH` | Recomputes SHA-256 of every receipt on disk; rejects corrupt JSON, invalid kind, or any 1-byte modification. |
| **1** | `--strict` | `V9_ZERO_BYTECODE_TRIAGE` | Requires $\ge 1$ Stage-0 `triage` receipt. |
| **2** | `--strict` | `V9_ZERO_BYTECODE_LIFTS` | Requires $\ge 1$ `lift` receipt with `success_paths > 0`. |
| **3** | `--strict` | `V9_ZERO_DESYNC_MINING` | Requires $\ge 1$ `desync` slot-asymmetry receipt. |
| **4** | `--strict` | `V9_VACUOUS_PROOF_BLOCKED`, `V9_ZERO_CEGAR_OR_INDUCTION` | Rejects any `BYTECODE_FAITHFUL` or `INDUCTIVELY_PROVED` receipt lacking `vacuity_verified=True` (and rejects `PARTIAL_PATH_PROVED` with `paths_proved <= 0`); requires $\ge 1$ non-vacuously verified math/discovery receipt. |
| **5** | `--strict` | `V9_UNVERIFIED_UNSAT_NO_JUDO` | If any `composition` receipt returned `UNSAT`, requires $\ge 1$ `judo` (`UnsatCoreProofJudo`) diagnosis receipt. |
| **6** | `--strict` | `V9_SINGLE_AGENT_BYPASS_BLOCKED` | Requires $\ge 3$ distinct `role`s and $\ge 2$ distinct `agent_id`s across the ledger—blocking single-agent theater. |
| **7** | `--strict` | `V9_PROSECUTOR_GATE_MISSING`, `V9_SELF_PROSECUTION_BLOCKED` | Every surviving payable witness requires a passing `prosecutor_gate` receipt from `role in CERTIFIER_ROLES` whose `agent_id` is strictly disjoint from all witness-authoring `agent_id`s. |
| **8** | `--strict-v10` | `V10_MISSING_CONSERVATION_SPEC`, `V10_LEAF_ONLY_CEGAR_BLOCKED`, `V10_UNPROBED_SAFE_ASSUMPTION` | Blocks Goodhart's Receipt Trap: requires $\ge 1$ coupled `ConservationSpec`, $\ge 1$ `system_coupled`/`cross_contract` conjecture (or desync chain / `tx_count >= 2` composition), and $\ge 1$ `AssumptionChallenge` (`!A`) for every conjecture marked `PROVED_SOUND` or `OBSTRUCTED_NEEDS_PIVOT`. |
| **9** | `--strict-v11` | `V11_MISSING_ALGEBRAIC_BREAKTHROUGH` | Requires $\ge 1$ V11 zero-template algebraic receipt (`stoichiometry`, `egraph`, `chc_spacer`, `tropical_accel`, `farkas_cliff`, `diff_calculus`, `forge_poc`). |
| **10** | `--strict-v12` | `V12_MISSING_ADVERSARIAL_SHOCK_OR_COMPOSITION`, **`V12_2_UNGROUNDED_TOY_Z3_BLOCKED`** | (a) Requires $\ge 1$ `shock_probe`, `readonly_reentrancy`, `desync_chain`, `engine_discovery`, or `tx_count >= 2` `composition` receipt; (b) **Per-worker anti-toy-Z3 audit:** inspects every analysis worker (`agent_id`) and fails hard if any worker passed `contracts={}` (`grounded_contract_count == 0`) or emitted standalone source-level toy Z3 receipts without real bytecode grounding/execution! |

### 7.4 Persistent Continual Swarm Memory (`continual_memory.py` & `swarm_memory.json`)

`ContinualSwarmMemory` (`algevm/continual_memory.py`, `282 LOC`, persisted at `algevm/memory/swarm_memory.json`) implements a structured cross-audit learning loop (`continuum algevm-learn`) that distills every campaign into four permanent memory tables auto-injected into future swarms:

1. **Five Operating Principles (`OP-01`–`OP-05`):** Balanced Formal-Methods Research Posture (`OP-01`), Engine-First Bottom-Up Discovery Order (`OP-02`), Mandatory Bytecode & Offline `revm` Grounding (`OP-03`), Zero Privileged-Config / Accepted-Risk Noise (`OP-04`), and 1-Page Algebraic Reduction Over Unbounded Depth (`OP-05`).
2. **Six Mechanically Guarded Anti-Patterns (`AP-01`–`AP-06`):** Empty-contract toy Z3 (`AP-01`), hackbot-vs-HR tone whiplash (`AP-02`), sterile `MockERC20` blinders (`AP-03`), Goodhart leaf-view receipt farming (`AP-04`), lifting 170-byte proxy stubs instead of resolved implementations (`AP-05`), and reporting admin/bot-only config footguns (`AP-06`).
3. **Twelve Distilled Abstract Mathematical Failure Archetypes (`ARCH-01`–`ARCH-12`):** Crucial nuance—these are **open-ended mathematical structures**, NOT rigid syntactic templates! Every archetype describes a domain-independent algebraic obstruction paired with its primary discovery engines:

| Archetype ID | Abstract Mathematical Failure Structure | Primary Discovery Engines |
|---|---|---|
| **`ARCH-01`** | **Additive-vs-Multiplicative Coupled Pricing / Debt Divergence:** Subsystem A adjusts valuation additively ($P' = P - I/C$) while Subsystem B scales multiplicatively ($(D+I)/D$); residual $R - R_{\text{fair}}$ vanishes only on a measure-zero hypersurface. | `EGraphRing`, `FarkasCliffEliminator`, `BytecodeDifferentialCalculusEngine` |
| **`ARCH-02`** | **Rounding-Before-Scaling Amplification & Double-Floor Queue Deficit:** $\lceil x/S \rceil \cdot T$ rounds up before large scaling $T$, or nested floors $\lfloor \lfloor xS/B \rfloor B/S \rfloor$ under-deliver by 1–2 wei into a strict-inequality FIFO queue. | `EGraphRing`, `BytecodeDifferentialCalculusEngine`, `NSemiGroupAccelerator` |
| **`ARCH-03`** | **Leave-One-Out Stoichiometric Symmetry Break & Delegated Sync Mismatch:** Paired accumulators satisfy an exact conservation law across $N-1$ paths while one edge path breaks $\dim \ker(N^T)$. | `StoichiometricKernelEngine`, `CrossFunctionDesyncMiner`, `BytecodeGSpacerEngine` |
| **`ARCH-04`** | **External Saturation / Capacity Coupling Inside Liquidation & Exit Paths:** Exit/liquidation invokes an external lending/AMM market whose 100% utilization revert propagates to freeze debt clearance or withdrawals. | `ExternalDependencyHydrator`, `AdversarialShockEngine`, `FarkasCliffEliminator` |
| **`ARCH-05`** | **Discrete Feasibility Interval Inversion ($n_{\min} > n_{\max}$):** Coupled lower bounds (`dust`, `chost`) and upper bounds (`line`, `cap`, price decay) invert so no valid input $u$ satisfies all guards simultaneously. | `FarkasCliffEliminator`, `BytecodeGSpacerEngine` |
| **`ARCH-06`** | **Mid-Callback Dirty View & Cross-Contract Invariant Window:** External `CALL` executes before internal state finalizes, exposing distorted view getters (`totalAssets`, `getPrice`) to downstream readers behind `nonReentrant`. | `AdversarialShockEngine.probe_readonly_reentrancy`, `MultiContractStitcher` |
| **`ARCH-07`** | **Piecewise-Signed Quadratic Inverse Phantom Root & Asymmetric Post-Invariant Guard:** Exact-out AMM/fee inverse solves a quadratic across a sign boundary ($C - u$) without enforcing domain sign ($u \ge C$), returning an opposite-sign phantom root while post-checks omit $R_{\text{out}} Q_{\text{out}} \ge k$. *(Distilled from Hydration `HYD-OMNI-01-V12`.)* | `EGraphRing`, `Z3`, `BytecodeDifferentialCalculusEngine` |
| **`ARCH-08`** | **Per-Item vs. Aggregate Floor Superadditivity Across Two-Level Accumulators:** Deposits add per-item $\lfloor v_i m \rfloor$ while sync/shutdown computes aggregate $\lfloor (\sum v_i) m \rfloor$; floor superadditivity forces $Z_{\text{agg}} > Z_{\text{stored}}$ with $\ge 2$ deposits, triggering `checked_sub` underflow lockout and sibling-pool misallocation. *(Distilled from Hydration `HYD-LM-01-V12`.)* | `StoichiometricKernelEngine`, `EGraphRing`, `Z3` |
| **`ARCH-09`** | **Cross-VM Identity Rebinding via Nonce-Reset Marker Blindspot:** Unbound VM wrapper resets truncated-account nonce to `0` (relying on a separate marker map) while binding validates only `nonce == 0`, decoupling EVM token balances from native stake/lock/liquidation ledgers. *(Distilled from Hydration `HYD-EVM-03`.)* | `StoichiometricKernelEngine`, `Z3`, `MultiContractStitcher` |
| **`ARCH-10`** | **Unclamped Atomic Flash-Mint / Refund-Mint Coupling Into Stateful Rate-Limit Fuses:** Zero-net-issuance atomic mint-then-burn paths (unclamped liquidation flash-mint or EVM gas-limit burn-then-mint refund) omit exemption from `IssuanceIncreaseFuse` / `WithdrawLimitAccumulator` hooks, tripping 24h asset lockdowns. *(Distilled from Hydration `HYD-LIQ-CB-01`, `HYD-CB-FEE-01`.)* | `FarkasCliffEliminator`, `Z3`, `StoichiometricKernelEngine` |
| **`ARCH-11`** | **Ambient Thread-Local / Global Fee-Payer Scope Leak Across Nested VM Dispatch:** Sponsoring wrapper leaves a global `FEE_PAYER` slot active across inner user-controlled execution; nested precompile dispatch re-enters fee collection with arbitrary inner fee parameters. *(Distilled from Hydration `HYD-EVM-02`.)* | `Z3`, `AdversarialShockEngine` |
| **`ARCH-12`** | **Time-Scaled Step Bound vs. Time-Divided Dynamic Fee & Ephemeral Block-End Fee Wipeout:** Drifting-peg AMM scales allowed move linearly by idle blocks $B$ ($B \cdot \Delta_{\max}$) while dividing dynamic anti-arbitrage fee by $B$ ($1/B$ dilution) and wiping `BlockFee` in `on_finalize`. *(Distilled from Hydration `HYD-SS-04-V12`.)* | `TropicalSpectralAccelerator`, `Z3`, `NSemiGroupAccelerator` |

4. **Cross-Run Telemetry Ledger (`run_history`):** Permanently records protocol, version, date, architectural lessons, and verified High/Critical hit counts (`GammaSwap V9.0`, `Origin Protocol V11.0`, `Lista DAO V12.1`, `Hydration V12.2`).

---

## 8. Empirical Evaluation, Regression Benchmarks, and Live Protocol Case Studies

### 8.1 Automated Regression & Benchmark Verification Matrix (`10` Suites, `5,563 LOC`)

Every single mathematical engine, EVM lifting rule, soundness fix, and anti-bypass receipt gate in `algevm` v2.2 is continuously verified by **10 dedicated end-to-end test suites (`5,563 LOC`)** orchestrated by `tests/run_all_v12_regressions.py` over real compiled Solidity bytecode, real Rust `revm` (`AnvilRevmBackend`), live `eth_createAccessList` captures, and `forge test --offline`:

| Regression Suite | LOC | Core Verified Capabilities & Benchmarks |
|---|---|---|
| `test_algevm_beast_suite.py` | `1,132` | 12 real-bytecode benchmarks: ERC-4626 inflation (`B1`), rounding amplification (`B2`), feasibility cliff (`B3`), stale accrual (`B4`), aliasing & self-burn gate (`B5`), `uint96` truncation (`B6`), Proof-Judo (`B7`), live mainnet Sky Protocol (`B8`), read-only reentrancy (`B9`), multi-step loop & bytecode recurrence (`B10`), autonomous zero-hint `SeamAuditor` (`B11`), and 5-contract mainnet Sky proxy graph (`B12`). |
| `test_v10_cyborg_moat.py` | `802` | Socratic dialectic & `--strict-v10` anti-Goodhart gate (`V10_LEAF_ONLY_CEGAR_BLOCKED`, `V10_UNPROBED_SAFE_ASSUMPTION`), `SymbolicTokenLedger` conservation world-physics, certified 2-line `sqrt` modular spec summary (0 loop truncation), concolic hot-path slicing + storage-loaded `DELEGATECALL` resolution, closed IC3/PDR `reach_or_strengthen_cti` loop, and `len=2` duplicate batch prober. |
| `test_v9_induction_desync_swarm_moat.py` | `725` | `BytecodeInductionEngine` base+inductive proof & CTIs, `CrossFunctionDesyncMiner` on 256-bit ERC-7201 custom slots, 24 KB production bytecode benchmark, `NSemiGroupAccelerator` CEGAR rejection & $n$-step escalation, multi-step Proof-Judo, SHA-256 anti-bypass receipt gate, CLI smoke, and `swarm_workflow.py` AST compliance. |
| `test_v11_apex_breakthrough.py` | `612` | Real Rust `revm` (`ecrecover` precompile) + 4-solver SMT portfolio + offline compiling `ForgePocExporter`, `YulIRSymbolicLifter` + named `yul_function` spec interception, `EGraphRing` ERC-4626 roundtrip & division-tower collapse, `StoichiometricKernelEngine` LOO rank-jump & Veronese-2 AMM rounding defect, `BytecodeGSpacerEngine` unbounded $k=6$ counterexample + Karp Tropical + Farkas cliff, and 2-safety `BytecodeDifferentialCalculusEngine` + `--strict-v11`. |
| `test_v9_1_monstrosity_upgrades.py` | `523` | Packed bitfield mask auto-inference, `auto_hydrate_staticcalls` + BV256 rescue, `PARTIAL_PATH_PROVED` vs. `INDUCTIVELY_PROVED` gate semantics, $k=2..4$ desync-seeded `DesyncChainSynthesizer`, `MultiChainActivityPreflight`, and V9.1 offensive role upgrades. |
| `test_layers_2_3_4_moat.py` | `495` | Layer 2 CEGAR aliasing refinement, Dual Int+BV256 truncation rescue, Stage-0 `SeamTriage` kill-filter (`KILL_ADMIN_ONLY`, `KILL_PURE_1D_MONOTONE`), and Layer 4 Continuum CLI integration. |
| `test_v12_attack_first_moat.py` | `454` | `AnvilRevmBackend` real `anvil_mine` block advancement, `CHAINID` + `ETH_BAL_WORLD_KEY` + EIP-1153 `TLOAD`/`TSTORE`, Immunefi V2.3 `ProgramScopeRules` calibration, `probe_readonly_reentrancy`, `probe_utilization_shock`, `probe_two_actor_sandwich`, `scan_high_impact_sinks` (`KILL_OZ_BOILERPLATE`), `DependencyWorldBundle`, and `--strict-v12`. |
| `test_v12_1_soundness_and_accesslist.py` | `448` | Sound `BVToIntCompiler` (`SDIV`/`SMOD`/`BNEG`, disjoint `BOR`, ERC-7201 MSB=1), McCormick `BOUNDED_BOX_SAFE` + 60-digit `Decimal.ln()` Karp, exact `EGraphRing.extract_z3_rational`, non-blocking portfolio + isolated subprocess `cvc5`, reusable `_RevmSnapshot`, and **live `eth_createAccessList` bit-exact offline clone verification (`WETH` ARM)**. |
| `test_v12_2_engine_first_and_continual_memory.py` | `280` | Hard runtime + gate enforcement of `V12_2_UNGROUNDED_TOY_Z3_BLOCKED`, `EngineFirstDiscoveryPipeline` bottom-up anomaly discovery, `ContinualSwarmMemory` persistence & `SwarmBriefCompiler` rendering, and CLI `algevm-discover` / `algevm-briefs` on real deployed BSC bytecode. |
| `run_all_v12_regressions.py` | `92` | Unified top-level regression runner executing the full suite end-to-end. |

### 8.2 Cross-Protocol Empirical Trajectory (`GammaSwap` $\to$ `Origin` $\to$ `Lista DAO` $\to$ `Hydration`)

| Campaign | Version | Target Architecture | Stage-0 / Receipt Telemetry | Verified High/Critical Hits | Primary Structural Bottleneck Exposed or Resolved |
|---|---|---|---|---:|---|
| **GammaSwap** (Dec 21, 2026) | V9.0 | EVM AMM-based perpetuals / volatility pools | `154` CEGAR receipts (`62.7%` initial `VACUOUS_UNSAT`) | `2` | Exposed un-hydrated `STATICCALL` vacuity wall & leaf-view Goodharting $\to$ drove V9.1/V10 upgrades. |
| **Origin Protocol** (Dec 23, 2026) | V11.0 | Multi-strategy EVM yield vaults (`OETH`/`ARM`) | `1,479` sealed receipts, `18` Med/Low/Info | `0` | Exposed sterile `MockERC20` blindspot, Anvil single-use snapshots, and LLL $O(d^4)$ blowup $\to$ drove V12/V12.1 real-dependency hydration & shocks. |
| **Lista DAO** (Dec 23, 2026, aborted Wave-1) | V12.1 | Multi-collateral lending + liquid staking (BSC) | Aborted mid-Wave-1 | `0` | Exposed `contracts={}` toy-Z3 bypass, hackbot-vs-HR tone whiplash, proxy-stub lifting, and admin-config noise $\to$ drove V12.2 Engine-First Discovery, `V12_2_UNGROUNDED_TOY_Z3_BLOCKED`, Continual Memory, and `SwarmBriefCompiler`. |
| **Hydration** (Dec 24, 2026) | **V12.2** | **Heterogeneous Substrate/Rust Parachain (`70+` in-scope files) + Frontier EVM Precompiles** | **`9.754s` Stage-0 (`12` anomalies), `62/62` verified SHA-256 receipts (`0` tampered, `7` roles, `8` agents, `0` refusals)** | **`8`** *(2 Critical + 6 100%-in-scope High; plus 3 scope-caveated High & 5 Medium; 12+ cleanly proved safe)* | **Full V12.2 validation:** zero toy-Z3 theater, zero refusals, zero HR-intern disclaimers, 100% novel against `23` prior audit reports and post-mortems, and `6` brand-new archetypes (`ARCH-07`–`ARCH-12`) distilled back into `swarm_memory.json`. |

### 8.3 Deep-Dive Validation Case Study: Hydration (`hydration-node` `30e884a`, `spec_version = 465`)

The Hydration campaign served as the decisive validation stress-test of Continuum V12.2 because Hydration is a **mature, heavily audited (`23` security reports/post-mortems), high-dimensional hybrid runtime** combining custom Rust fixed-point AMM math (`Omnipool` with `SlipFee`, `Stableswap` with drifting pegs, `LBP`, `XYK`), multi-level `LiquidityMining` and `Staking` accumulators, stateful `CircuitBreaker` lockdown fuses, `EmaOracle`, Aave-coupled `Liquidation`, and Frontier EVM cross-VM account/precompile bridges (`EVMAccounts`, `WrapRunner`, `LockManagerPrecompile`, `TransferEvmFees`, `Dispatcher`).

#### Execution Profile
1. **Engine-First Stage-0 Discovery (`9.754s`):** `stage0_hydration_discovery.py` ran deterministic Z3 & exact-integer algebraic sweeps over the 6 coupled seams, immediately surfacing `12` high-signal algebraic anomalies (`algevm_engine_anomalies.json`) and sealing the opening `engine_discovery` SHA-256 receipt.
2. **Parallel Speciated Swarm (`6` Specialists + `1` Independent Certifier):**
   - `hydra-omnipool-math` (`seam_mathematician`), `hydra-stableswap-peg` (`nstep_escalator`), `hydra-evm-crossvm` (`cross_seam_collider`), `hydra-cb-ema-dca` (`proof_judo_router`), `hydra-staking-lm` (`desync_inductor`), `hydra-liq-otc-lbp` (`seam_mathematician`), and `hydra-certifier` (`red_team_breaker`).
   - All 7 workers completed with **zero safety refusals**, **zero source-only disclaimers**, and **62/62 valid SHA-256 receipts** (`20` independent `prosecutor_gate`, `9` `composition`, `7` `induction`, `6` `fast_kill`, `4` `socratic`, `3` `desync`, `3` `engine_discovery`, `2` `egraph`, `2` `nstep`, `2` `stoichiometry`, `1` `desync_chain`, `1` `judo`, `1` `self_verify`, `1` `tropical_accel`).
3. **Why Conventional Audits Missed All 8 Certified Tier 1–2 Invariant Violations:**
   - **`HYD-OMNI-01-V12` (Critical — `ARCH-07`):** A hidden sign-domain omission in the fallback quadratic root of `invert_sell_side_fees_uncapped` (`slip_fee.rs:317-351`) only activates when $C > (1 - \text{pf})L$ and $D_{\text{gross}} > (1 - \text{pf})C$, causing Case A's smaller root $u_1 < C$ to satisfy the opposite-sign slip equation ($D = u_1(k + s_{\text{rem}})$ vs. forward $D_{\text{fwd}} = u_1(k - s_{\text{rem}})$), escaping `ensure_trade_invariant` because the pallet post-check omits $R_{\text{out}} Q_{\text{out}}$. Requires simultaneous symbolic inversion + constant-product conservation checking across 3 files.
   - **`HYD-EVM-03` (Critical — `ARCH-09`):** A 4-subsystem cross-VM composition (`pallet_evm::Call::call` $\to$ `DISPATCH_ADDR` $\to$ `WrapRunner` nonce reset to `0` $\to$ `EVMAccounts::bind_evm_address` ignoring unread `MarkedEvmAccounts` $\to$ `LockManagerPrecompile` / `liquidate_gigahdx` / release-stripped `debug_assert!` in `on_seize`). Every single contract looks reasonable in isolation; the bijection only fractures across the Substrate $\leftrightarrow$ EVM identity boundary.
   - **`HYD-LM-01-V12` (High — `ARCH-08`):** Classic two-level floor superadditivity ($\sum \lfloor v_i m \rfloor < \lfloor (\sum v_i) m \rfloor$ for any non-integer $m \ge 0.001$ and $\ge 2$ deposits) causing `pending_rewards.checked_sub(yf_rewards)` underflow that locks LP withdrawals (`withdraw_lp_shares`) and `stop_yield_farm`.
   - **`HYD-LIQ-CB-01` & `HYD-CB-FEE-01` (High — `ARCH-10`):** Two independent zero-net-issuance atomic mint-then-burn paths (unclamped non-HOLLAR `do_liquidate` flash-mint, and `TransferEvmFees` unused-gas refund via `mint_into`) triggering stateful `IssuanceIncreaseFuse` 24-hour asset lockdowns and withdrawal-limit exhaustion. (`HYD-CB-FEE-01` was independently uncovered by `hydra-certifier` running Turn-1 cross-seam verification!)
   - **`HYD-CBEMA-01` (High):** Global `OracleWhitelist` ignoring `Source` coupled with permissionless `XYK::create_pool` ($\binom{10}{2} = 45 > \text{MaxUniqueEntries} = 40$) at `7.83%` Normal `ref_time` (`< 25%` `TargetBlockFullness`), reverting Omnipool/Stableswap operations in the same block.
   - **`HYD-EVM-02` (High — `ARCH-11`):** Ambient global `FEE_PAYER` remaining populated during inner EVM execution, allowing nested `DISPATCH_ADDR -> EVM::call` to re-enter fee settlement under the sponsor's account.
   - **`HYD-SS-04-V12` (High — `ARCH-12`):** Coupled `L1066` ($\times B$) vs. `L1088` ($\div B$) scaling mismatch diluting drifting-peg anti-arbitrage fees below $\Delta p$ for $B \ge 3$, combined with `on_finalize` clearing `BlockFee` and zero-initialized extrema saturating fees to `100%` on parallel drops.
   - **Equally Important — Clean Negative Proofs (Zero False Positives):** The swarm simultaneously proved `12+` candidate seams formally safe (including `LYAPUNOV_CERTIFIED_IMPOSSIBLE` for equilibrium Stableswap $\times$ Omnipool arbitrage cycles, Z3 `UNSAT` on 1-signature EVM permit self-replay via gas-bound contradiction $G + \text{cost} \le G - 21{,}000$, and bounded error $\le 8.6 \times 10^{-24}$ on `LBP` fixed-point exponentiation).

---

## 9. Soundness Boundaries, Trusted Computing Base, and Roadmap to Continuum V13

A rigorous formal-methods design paper must state explicitly what is *inside* its Trusted Computing Base (TCB) and where theoretical and engineering boundaries remain.

### 9.1 Trusted Computing Base & Soundness Boundaries

1. **Concrete Replay Eliminates False Positives (Zero-Drift Witness Soundness):** For every reported counterexample on EVM targets, **Gate G4 (`replay_and_differential_check`)** and `ForgePocExporter` execute the exact ABI calldata on real Rust `revm` (`anvil` / `forge test --offline`). Thus, symbolic lifting bugs, `BVToIntCompiler` abstractions, or McCormick relaxations **can never produce a false-positive EVM counterexample**—every witness is empirically ground-truthed bit-for-bit on production EVM semantics.
2. **Where Soundness Depends on the TCB (Universal Safety / `UNSAT` Proofs):** When Continuum V12.2 certifies a property *safe* (`INDUCTIVELY_PROVED`, `INDUCTIVELY_SAFE_UNBOUNDED`, `LYAPUNOV_CERTIFIED_IMPOSSIBLE`, `NON_POSITIVE`), soundness rests on:
   - Exact opcode/Yul semantics in `SymbolicEVM` / `YulIRSymbolicLifter` and `BVToIntCompiler`,
   - Soundness of the external C++ SMT solvers (`Z3`, `Bitwuzla`, `cvc5`, `Yices`),
   - Correctness of `SpecSummary` local CEGAR certification and McCormick box scoping (`BOUNDED_BOX_SAFE` explicitly distinguishes box-bounded safety from globally unbounded safety),
   - Completeness of lifted execution paths (explicitly tracked via `loop_truncated` and `PARTIAL_PATH_PROVED` vs. `INDUCTIVELY_PROVED`), and
   - On non-EVM runtimes (e.g., Substrate/Rust pallets in Hydration), equivalence between the exact Python/Z3 fixed-point mirrors and compiled Rust execution until native `cargo test` compilation is attached.

### 9.2 Five High-Leverage Frontiers for Continuum V13

1. **Native Multi-VM Symbolic IR Lifting (Rust MIR / Substrate WASM / Move / Solana SBF):** Extend Layer 1's Dual-Track Formal IR beyond Solidity/Yul/EVM to lift compiled **Rust MIR / WASM** (Substrate pallets, Stylus, CosmWasm) and **Move bytecode** (Aptos, Sui) directly into the exact same `FunctionSummary` / `PathSummary` algebraic representation—giving non-EVM protocols 100% zero-hand-transcription bytecode grounding and automated `cargo test` witness compilation (`CargoPocExporter`).
2. **Higher-Degree Gröbner Bases & Positivstellensatz / Sum-of-Squares (SOS) Certificates:** Generalize Breakthrough #1 (`StoichiometricKernelEngine`) beyond degree-2 Veronese embeddings ($\nu_2$) using modular sparse Gröbner bases and rational SOS certificates to discover degree-3/4 invariants automatically (e.g., 3-coin Curve StableSwap $D$, Balancer weighted invariants, and Uniswap V3/V4 tick-range equations).
3. **Lean 4 Proof-Term Kernel Export (Minimal-TCB Certification):** Export machine-checkable proof objects from `EGraphRing` (polynomial ring + Euclidean identities), `TropicalSpectralAccelerator` (exact rational Karp Lyapunov inequalities $\pi_j - \pi_i \ge w_{ij}$), `FarkasCliffEliminator` (exact rational dual vectors $\boldsymbol{\lambda}^* \ge \mathbf{0}$), and `BytecodeGSpacerEngine` (`Inv` inductive clauses) directly into **Lean 4**—shrinking the verification TCB for safety proofs down to the tiny Lean 4 type-checking kernel.
4. **Multi-Block Game-Theoretic & Adversarial MEV Ordering Solvers:** Couple `TropicalSpectralAccelerator` and `BytecodeDifferentialCalculusEngine` with parametric block-builder / oracle-update adversaries (simultaneously solving over transaction ordering, gas-price priority auctions, and bounded oracle-lag intervals).
5. **Retrieval-Augmented Continual Archetype Seeding & Distributed Portfolio Execution:** Upgrade `ContinualSwarmMemory` so Stage-0 automatically matches newly discovered bytecode structural fingerprints (stoichiometric graph topology, division-tree signature, proxy/cross-VM patterns) against historical `ARCH-*` embeddings and prioritizes the highest-yield algebraic engines first, backed by distributed multi-core SMT portfolio workers.

---

## Appendix A — Complete Codebase Module Reference Matrix (`algevm` v2.2)

### A.1 Core Package (`algevm/` — `35` Modules, `24,728 LOC`)

| Layer | Module | LOC | Primary Classes / Functions | Architectural Responsibility |
|---|---|---:|---|---|
| **L1** | `sym_evm.py` | `2,164` | `SymbolicEVM`, `SymMemory`, `KeccakTracker`, `fold_concrete_keccak`, `infer_packed_bitfields` | Prague/Cancun opcode-to-Z3 lifter, concolic hot-path slicing, `K64`/`K32` injectivity, `CHAINID`/`ETH`/`TSTORE`. |
| **L1** | `yul_lifter.py` | `1,243` | `YulIRSymbolicLifter`, `_YulState`, `_YulControlSignal` | Zero-stack-juggling `solc --ir-optimized` Yul SSA JSON AST lifter + named `yul_function` spec interception. |
| **L1** | `stitcher.py` | `1,077` | `MultiContractStitcher`, `StitchedTrace`, `StitchedStep`, `SeamReport` | Cross-contract `CALL`/`STATICCALL`/`DELEGATECALL` inliner, proxy resolver, safe `auto_hydrate_staticcalls`. |
| **L1** | `concrete_evm.py` | `820` | `ConcreteEVM`, `TxResult`, `CallFrameRecord`, `decode_revert` | Fast (`<5ms`) in-process Prague/Cancun concrete EVM fallback with full slot diffs & call tracing. |
| **L1** | `revm_backend.py` | `737` | `AnvilRevmBackend`, `_RevmSnapshot`, `_RevmStorageView` | Real Rust `revm` backend (`anvil 1.10.1`, `fork_url=None`, Prague/Cancun/L2, `debug_traceTransaction`, reusable snapshots). |
| **L1** | `smt_portfolio.py` | `671` | `solve_portfolio`, `available_solvers`, `PortfolioResult` | Parallel 4-solver C++ SMT race (Bitwuzla, cvc5 subprocess, Z3, Yices) + SMT-LIB2 intrinsic sanitizer. |
| **L1** | `compiler.py` | `427` | `compile_solidity`, `compile_files`, `keccak256`, `abi_encode`, `mapping_slot` | `solar`/`solc` compilation, source-map PC-to-line mapping, storageLayout & selector extraction. |
| **L1** | `gates.py` | `356` | `ProgramScopeRules`, `evaluate_payability_gates`, `replay_and_differential_check` | Bit-exact symbolic $\leftrightarrow$ concrete differential verifier + 5 Hard Payability Gates & Immunefi V2.3 rules. |
| **L1** | `token_ledger.py` | `325` | `SymbolicTokenLedger`, `SymbolicTokenSpec` | General multi-token ERC-20 conservation world-physics + `kind="token_transfer"` steps. |
| **L1** | `poc_exporter.py` | `259` | `ForgePocExporter`, `ForgePocResult` | Auto-emits EIP-55 checksummed Foundry `.t.sol` PoCs & verifies via `forge test --offline -vvv`. |
| **L1** | `types.py` | `218` | `ContractArtifact`, `FunctionSummary`, `PathSummary`, `GuardTag`, `ConcreteTx`, `PayabilityVerdict` | Shared IR dataclasses & `CONCRETE_K64_PREIMAGES` registry. |
| **L2** | `reducers.py` | `1,724` | `BVToIntCompiler`, `RoundingAmplificationReducer`, `FeasibilityCliffInverter`, `AliasingAndStaleViewProber`, `CommutatorAndMultiActorSolver`, `BoundaryRegimeStraddler`, `ReentrancyProber`, `UnsatCoreProofJudo` | Sound `BV256 -> Int` compiler, 6 composable algebraic reduction operators, 3-size lattice splitting, Proof-Judo, `VacuousUnsatError`. |
| **L2** | `induction.py` | `1,614` | `BytecodeInductionEngine`, `CrossFunctionDesyncMiner`, `NSemiGroupAccelerator`, `MultiStepCompositionEngine`, `DesyncChainSynthesizer` | Bytecode base+inductive proofs, closed IC3/PDR loop, slot-desync mining, $k=2..4$ chain synthesis, $n$-step semigroup escalation. |
| **L2** | `cegar_reducer.py` | `1,389` | `NeuroSymbolicSession`, `verify_reduction`, `inspect_transition_algebra`, `CEGARResult` | Unified Cyborg co-processor session, 3-check vacuity-guarded CEGAR, V12.2 cryptographic bytecode grounding enforcement. |
| **L2** | `chc_spacer.py` | `1,338` | `BytecodeGSpacerEngine`, `TropicalSpectralAccelerator`, `FarkasCliffEliminator` | Breakthrough #3: Unbounded-$k$ GSpacer CHC (McCormick CEGAR), exact-rational Karp Tropical $\lambda^*$, Farkas cliff dual. |
| **L2** | `stoichiometry.py` | `1,073` | `StoichiometricKernelEngine`, `exact_rref_nullspace`, `exact_left_nullspace`, `lll_reduce_basis` | Breakthrough #1: $\ker_{\mathbb{Q}}(N^T)$ + LLL + LOO broken-symmetry rank-jump + Veronese-2 rounding-defect separation. |
| **L2** | `egraph_ring.py` | `834` | `EGraphRing`, `SparsePoly`, `EuclideanLink`, `ResidualReport` | Breakthrough #2: E-Graph Modulo Polynomial Rings (EMT) + Euclidean $q \cdot D \mapsto A - r_q$ + division-tower collapse + sign proofs. |
| **L2** | `diff_calculus.py` | `812` | `BytecodeDifferentialCalculusEngine`, `DifferentialAnomaly` | Breakthrough #4: 2-safety product-program $\mathcal{D}^2_f$, Lie/feasibility $[T_A, T_B]$, and 1-wei $\Delta_\delta f$ cliffs. |
| **L2** | `spec_summaries.py` | `573` | `SpecSummaryRegistry`, `SymbolicSpecSummary`, `certify_spec_summary`, `exact_sqrt_relation`, `exact_muldiv_relation` | Cyborg 2-line certified modular algebraic summaries for nonlinear subroutines (`yul_function`, `external`, `internal`). |
| **L2** | `auditor.py` | `527` | `SeamAuditor`, `AuditBundle`, `AuditFinding` | Autonomous zero-hint single-seam bytecode auditor. |
| **L2** | `socratic.py` | `248` | `SocraticDialecticLedger`, `ConservationSpec`, `SocraticConjecture`, `AssumptionChallenge` | Socratic Conservation-First & negated-assumption `!A` dialectic ledger (`--strict-v10`). |
| **L2.5** | `dep_hydrator.py` | `917` | `ExternalDependencyHydrator`, `DependencyWorldBundle`, `HydratedDependency` | Wall-1 BFS + `eth_createAccessList` 0-wei multi-protocol hydrator $\to$ offline Wall-2 `revm` clone. |
| **L2.5** | `shock_engine.py` | `664` | `AdversarialShockEngine`, `scan_high_impact_sinks`, `ShockFinding`, `SinkScanReport` | Read-only reentrancy observer, 100% utilization overlay, 2-actor sandwich, sink & OZ boilerplate fingerprinting. |
| **L3** | `triage.py` | `535` | `SeamTriage`, `TriageReport`, `SeamScore` | Zero-token bytecode triage eliminating `KILL_ADMIN_ONLY` & `KILL_PURE_1D_MONOTONE`. |
| **L3** | `preflight.py` | `527` | `MultiChainActivityPreflight`, `MultiChainPreflightReport` | 15-second Wall-1 multi-chain TVL & pause-bitmask pre-flight census. |
| **L3** | `discovery_engine.py` | `523` | `EngineFirstDiscoveryPipeline`, `EngineDiscoveryReport`, `EngineAnomaly` | V12.2 Engine-First pre-LLM bytecode anomaly discovery pipeline & `engine_discovery` receipt emitter. |
| **L4** | `tui.py` | `844` | `AlgevmTUI`, `load_live_state`, `launch_tui` | Pure-ASCII terminal command center monitoring live swarm boards, receipts, and anomalies. |
| **L4** | `receipts.py` | `624` | `ReceiptLedger`, `verify_v9_receipt_gate`, `load_and_verify_receipts`, `V9GateReport` | 27-kind tamper-evident SHA-256 receipt store & 10 mechanical anti-bypass gates (`--strict` through `--strict-v12`). |
| **L4** | `swarm_workflow.py` | `508` | Executable `run_workflow` multi-agent DAG | Zero-bypass Python multi-agent orchestration script. |
| **L4** | `continual_memory.py` | `282` | `ContinualSwarmMemory` | Cross-run persistent memory (`swarm_memory.json`: `OP-01..05`, `AP-01..06`, `ARCH-01..12`, `run_history`). |
| **L4** | `cli.py` | `252` | `build_parser`, `main`, `cmd_*` | Standalone `python3 -m algevm` CLI entrypoint. |
| **L4** | `swarm_briefs.py` | `195` | `SwarmBriefCompiler` | Deterministic balanced clinical brief compiler seeded from Continual Memory & Stage-0 anomalies. |
| **L4** | `continuum_bridge.py` | `144` | `write_continuum_bundle`, `export_*` | Thin zero-coupling bridge into Continuum CLI & War-Room schemas. |
| **Pkg** | `__init__.py` / `__main__.py` | `284` | Public exports & module entrypoint | Package API surface. |

*(Plus interactive MCP App UI in `plugin_ui_src/`: `main.ts` `671 LOC`, `app_ui.js` `760 LOC`, `build_app.py` `489 LOC`, `build.mjs` `140 LOC`.)*

---

## Appendix B — Canonical Receipt Schema, Gate Catalog, and Turnkey Execution Recipes

### B.1 Canonical Tamper-Evident Receipt Schema (`algevm.receipt.v9`)

```json
{
  "schema": "algevm.receipt.v9",
  "receipt_id": "engine_discovery_0001_a4f9c210e3",
  "kind": "engine_discovery",
  "role": "stage0_compiler",
  "agent_id": "engine-discovery-01",
  "timestamp_utc": "2026-12-24T05:12:08.412000+00:00",
  "payload": {
    "protocol": "ExampleProtocol",
    "grounded_contract_count": 6,
    "grounded_bytecode_sha256s": ["9f86d081884c7d65..."],
    "evm_backend": "revm_anvil",
    "anomaly_count": 12,
    "conservation_law_count": 4
  },
  "payload_sha256": "a4f9c210e3..."
}
```

Verification recomputes `SHA-256(json.dumps({"kind": kind, "role": role, "agent_id": agent_id, "payload": payload}, sort_keys=True, separators=(",", ":")))` and asserts exact bit-for-bit equality with `payload_sha256`.

### B.2 Turnkey Continuum V12.2 End-to-End CLI Pipeline

```bash
# 0. Wall-1 15-Second Multi-Chain Live Activity & Pause Census
python3 -m continuum algevm-preflight --spec target_spec.json --min-tvl-usd 1000000 --manifold ./manifold --strict

# 1. Stage-0 Zero-Token Bytecode Triage
python3 -m continuum algevm-triage --snapshot ./manifold/snapshot.json --manifold ./manifold

# 2. V12.2 Engine-First Bottom-Up Formal Discovery (BEFORE any LLM opens Solidity)
python3 -m continuum algevm-discover --snapshot ./manifold/snapshot.json --protocol TargetProtocol --manifold ./manifold

# 3. Automated k=2..4 Symbolic Cross-Function Desync Chain Synthesis
python3 -m continuum algevm-chains --snapshot ./manifold/snapshot.json --min-k 2 --max-k 4 --manifold ./manifold

# 4. Deterministic Balanced Formal-Verification Swarm Brief Compilation (Auto-Injects Continual Memory)
python3 -m continuum algevm-briefs \
  --protocol TargetProtocol --manifold ./manifold --snapshot ./manifold/snapshot.json \
  --dep-bundle ./manifold/dep_world_bundle.json --chain-id 1 --min-severity High

# 5. Mechanical Verification of All 10 Anti-Bypass Gates (SHA-256 Seals + V9/V10/V11/V12/V12.2)
python3 -m continuum algevm-gate --manifold ./manifold --strict --strict-v10 --strict-v11 --strict-v12

# 6. Persist Newly Discovered Lessons & Abstract Archetypes into Continual Swarm Memory
python3 -m continuum algevm-learn --protocol TargetProtocol --summary "Distilled findings & archetypes" --verified-hits 8
```

### B.3 Reference References & Internal Artifact Map

- Core Architecture Specification: [ARCHITECTURE.md](file:///C:/Users/omara/.gemini/antigravity/scratch/algevm/ARCHITECTURE.md)
- Persistent Institutional Memory (`OP-01..05`, `AP-01..06`, `ARCH-01..12`): [swarm_memory.json](file:///C:/Users/omara/.gemini/antigravity/scratch/algevm/algevm/memory/swarm_memory.json)
- Continuum V12.2 Operational Skill: [SKILL.md](file:///C:/Users/omara/.gemini/config/skills/algevm-neuro-symbolic/SKILL.md)
- Hydration V12.2 Certified Verification Benchmark: [report_hydra-certifier_final_scoreboard.md](file:///C:/Users/omara/.gemini/antigravity/scratch/hydration-v12/artifacts/report_hydra-certifier_final_scoreboard.md)

---

## Appendix C — Formal Algorithms & Pseudocode Specifications

This appendix provides exact algorithmic specifications for the five flagship computational pipelines in Continuum V12.2 × `algevm` v2.2 so an independent formal-methods engineer can audit or re-implement every soundness-critical detail.

### Algorithm 1 — Stoichiometric Kernel, LOO Broken-Symmetry Rank-Jump & Veronese-2 Defect (`stoichiometry.py`)

```text
Algorithm 1: StoichiometricDiscovery(FunctionSummaries F = {f_1, ..., f_K}, Ledger L)
Input : Lifted FunctionSummaries F across C contracts; optional SymbolicTokenLedger L
Output: Linear conservation laws C_lin, LOO broken symmetries B_sym, Veronese-2 defects V_def

1.  // Step 1: Extract unified coordinate space S = (s_1, ..., s_m)
    S <- BaseSlots(F) ∪ ERC7201Slots(CONCRETE_K64_PREIMAGES)
           ∪ UnpackedBitfields(F) ∪ TokenBalances(L)
           ∪ AggregateMappingSums({Sigma_r : r in MappingRoots(F)})
    m <- |S|

2.  // Step 2: Construct exact-rational stoichiometric matrix N in Q^(m x K')
    N <- []
    for each permissionless function f_j in F and feasible path p in f_j.success_paths:
        Sample exact rational net-change column n_{j,p} = Delta_S(f_j, p) in Q^m
        Append n_{j,p} to N (tagged with function_id = j)

3.  // Step 3: Exact rational left nullspace + bounded LLL lattice reduction
    Basis_all <- ExactRREFNullspace(N^T)                  // Exact fractions.Fraction, 0 float error
    if |Basis_all| <= 24:
        Basis_all <- LLLReduceExactQ(Basis_all, delta=3/4, max_iter=2000)
    C_lin <- [CertifyInductiveZ3(c^T * S == const, F) for c in Basis_all]

4.  // Step 4: Leave-One-Function-Out Broken-Symmetry Rank-Jump Theorem
    B_sym <- []
    for each function f_j in F:
        N_{-j} <- columns of N whose function_id != j
        Basis_{-j} <- ExactRREFNullspace((N_{-j})^T)
        if dim(Basis_{-j}) > dim(Basis_all):
            for each c in Basis_{-j} \ span_Q(Basis_all):
                if c^T * n_{j,p} != 0 for some feasible path p of f_j:
                    Append BrokenSymmetryAlert(law=c, breaker=f_j, certified=CertifyOnSiblings(c, F \ {f_j})) to B_sym

5.  // Step 5: Veronese-2 Rational-Relaxed (T^Q) vs. Integer (T^Z) Rounding-Defect Separation
    S_mut <- {s in S : s is mutated by at least one f in F}   // Prune unmutated coordinates
    nu_2(S_mut) <- (1, s_i, s_i * s_k)_{1 <= i <= k <= |S_mut|}
    N_Q <- [Delta_{nu_2}(T^Q_{f,p}) in Q^D for each (f, p)]   // Replace UDIV(a,b) by exact Fraction(a,b)
    V_laws <- ExactRREFNullspace((N_Q)^T)
    if |V_laws| <= 24:
        V_laws <- LLLReduceExactQ(V_laws, delta=3/4)
    V_def <- []
    for each quadratic invariant P(S) = v^T * nu_2(S) in V_laws:
        for each function f_j in F:
            R_j(S) <- P(T^Z_{f_j}(S)) - P(T^Q_{f_j}(S))        // Exact integer-vs-rational residual
        if exists f* with sign(R_{f*}) opposite to majority sibling sign (verified SAT in Z3):
            Append VeroneseRoundingDefect(P, breaker=f*, witness=Z3Model) to V_def

6.  return (C_lin, B_sym, V_def)
```

### Algorithm 2 — E-Graph Modulo Polynomial Rings & Euclidean Quotient-Remainder Normalizer (`egraph_ring.py`)

```text
Algorithm 2: EGraphRing_NormalizeAndCertify(Z3Expr E, PositiveExprs P_pos, Bounds B)
Input : Target Z3 Int residual expression E (e.g. redeem(deposit(a)) - a), positive assumptions P_pos
Output: Simplified canonical residual R_canon, exact rational Z3 expression R_z3, certified sign sigma

1.  Initialize EGraphRing G with atom table A, union-find UF, Euclidean link list L_euc, bounds map B
2.  Register all e in P_pos with lower bound L[e] >= 1

3.  // Step 1: Recursive bottom-up ingestion with exact integer division laws
    function Ingest(expr) -> SparsePoly in Q[atoms]:
        if expr is IntConst(c): return SparsePoly.const(c)
        if expr is Add/Sub/Mul/Neg: return ring operation directly on Ingest(children)   // O(1) AC/D!
        if expr is Div(num, den):
            A_p <- Ingest(num); D_p <- Ingest(den)
            Require G.is_provably_positive(D_p)
            // Law 1: Division-tower collapse floor(floor(X/D1)/D2) -> floor(X/(D1*D2))
            if A_p == single_atom(q_inner) and exists link(q_inner = floor(X / D1)):
                return IngestDiv(X, D1 * D_p)
            // Law 2: Exact monomial GCD scale-factor cancellation floor((A*C)/(D*C)) -> floor(A/D)
            C_gcd <- CommonMonomialFactor(A_p, D_p)
            if C_gcd != 1 and G.is_provably_positive(C_gcd):
                A_p <- A_p / C_gcd; D_p <- D_p / C_gcd
            // Law 3: Additive quotient pull-out floor((A' + k*D)/D) -> floor(A'/D) + k
            (k_poly, A_rem) <- ExtractExactMultiples(A_p, D_p)
            Register fresh quotient atom q and remainder atom r_q with 0 <= r_q <= D_p - 1
            Append EuclideanLink(q, r_q, A_rem, D_p) to L_euc
            return k_poly + SparsePoly.atom(q)

4.  P_raw <- Ingest(E)

5.  // Step 2: Fixed-point Gröbner-style Euclidean product reduction (q * D -> A - r_q)
    P_cur <- P_raw
    repeat until fixpoint or step_limit:
        for each link (q, r_q, A_p, D_p) in L_euc:
            // Whenever P_cur contains M * q * D_p (or after clearing positive denominator D_p),
            // replace q * D_p with A_p - r_q inside SparsePoly
            P_cur <- P_cur.reduce_by_product_rule(q, D_p, A_p - SparsePoly.atom(r_q))
        If outer expression has positive symbolic denominator D_out:
            P_scaled <- P_cur * D_out   // Sign-preserving denominator clearing!
            Apply reduce_by_product_rule across all links in L_euc

6.  // Step 3: Exact rational extraction (V12.1) & interval sign proof
    R_z3 <- ExtractZ3Rational(P_cur)    // Multiply by exact lcm of Fraction denominators; zero truncation
    [lo, hi] <- PropagateIntervalBounds(P_cur, B, L_euc)
    sigma <- ClassifySign(lo, hi)       // ZERO | NEGATIVE | NON_POSITIVE | POSITIVE | NON_NEGATIVE | INDETERMINATE
    return (P_cur, R_z3, sigma)
```

### Algorithm 3 — Conservation-Seeded Unbounded-$k$ GSpacer CHC with Sound McCormick CEGAR (`chc_spacer.py`)

```text
Algorithm 3: BytecodeGSpacer_McCormick_CEGAR(Contract C, TrackedSlots S, Init, Bad, StoichLaws B_stoich)
Input : Lifted Contract C, tracked storage slots S = (s_1..s_m), Init(x), Bad(x), conservation laws B_stoich
Output: (COUNTEREXAMPLE_VERIFIED, k-tx trace) | (INDUCTIVELY_SAFE_UNBOUNDED, Inv) | (BOUNDED_BOX_SAFE, Inv)

1.  Lift all permissionless mutators F_pub of C; compile paths via BVToIntCompiler
2.  Identify any nonlinear bilinear products w_i = u_i * v_i in transitions T_{f,p}
3.  Initialize McCormick boxes Box_i = ([u_L, u_U], [v_L, v_U]) if nonlinear terms exist; active_box <- (|Box| > 0)
4.  for round = 1 to max_cegar_rounds:
        fp <- Z3.Fixedpoint(engine='spacer', global=True, use_bg_invs=True)
        Declare relation Inv(Int^m)
        Add rule: Init(x) => Inv(x)
        for each (f, p) in F_pub:
            Body <- EliminateUFs(EliminateDivMod(T_{f,p}(x, args, x')))
            if active_box:
                Replace each w_i = u_i * v_i with 4 linear McCormick inequalities over Box_i
            Add rule: Inv(x) ∧ B_stoich(x) ∧ Body => Inv(x')
        Query: Inv(x) ∧ Bad(x)

        if result == UNSAT:
            Check NonVacuity: assert Z3.check(Init(x)) == SAT else return VACUOUS_INIT
            Inv_formula <- fp.get_cover_delta(-1, Inv)
            if active_box:
                return (BOUNDED_BOX_SAFE, Inv_formula)        // Soundness: never claim global safety if boxed!
            else:
                return (INDUCTIVELY_SAFE_UNBOUNDED, Inv_formula)

        if result == SAT:
            ProofDAG <- fp.get_answer()                       // Parse Z3 hyper-res DAG
            Trace <- ReconstructKStepSequence(ProofDAG)       // Arbitrary depth k = 1, 2, ..., 20+
            ConcreteRes <- ReplayBitExactOnAnvilRevm(Trace)
            if ConcreteRes.all_succeeded and Bad(ConcreteRes.post_state):
                return (COUNTEREXAMPLE_VERIFIED, Trace, ConcreteRes)
            if active_box:
                Locate first step where McCormick w_i != u_i * v_i
                Bisect Box_i around spurious witness point (u_i*, v_i*) and continue CEGAR
            else:
                return (COUNTEREXAMPLE_ABSTRACT, Trace)
    return UNKNOWN
```

### Algorithm 4 — 2-Safety Product-Program Differential Calculus (`diff_calculus.py`)

```text
Algorithm 4: TwoSafety_DifferentialProbe(Stitcher M, Operator op in {SUPERADD, LIE_VAL, LIE_DOS, CLIFF}, Spec)
Input : MultiContractStitcher M, operator op, opening state S_0 (symbolic or live-grounded), observable O
Output: DifferentialAnomaly (ANOMALY_VERIFIED with bit-exact dual-world revm replay | SOUND_NO_ANOMALY)

1.  Allocate shared symbolic opening state S_0 (world_storage, token_ledger, block_env)
2.  Construct two variable-disjoint trace specifications via _fresh_spec (prefix "w1_" vs "w2_"):
      - SUPERADD: World1 = [f(x + y)],        World2 = [f(x), f(y)]         (optional Sybil actor_b != actor_a)
      - LIE_VAL : World1 = [A, B],            World2 = [B, A]
      - LIE_DOS : World1 = [B],               World2 = [A, B_revert]
      - CLIFF   : World1 = [f(u)],            World2 = [f(u + delta)]       (default delta = 1 wei)
3.  Stitch World1 and World2 from the IDENTICAL symbolic opening state S_0
4.  for each compatible path pair (p1, p2) in World1.paths x World2.paths:
        Compile guards & post-observables (O_1, O_2) via sound BVToIntCompiler
        if op != LIE_DOS:
            (R_canon, R_z3, sigma) <- EGraphRing.extract_closed_form_residual(O_2 - O_1)
            if sigma provably excludes target anomaly sign (e.g., NON_POSITIVE when seeking > 0):
                continue   // Eliminated in < 2ms without calling SMT!
        Query 4-Solver SMT Portfolio (Bitwuzla || cvc5 || Z3 || Yices):
            World1.guards ∧ World2.guards ∧ DomainConstraints(S_0) ∧ AnomalyPredicate(R_z3)
        if portfolio returns SAT(model):
            (txs_1, txs_2, patch_0) <- ExtractDualConcreteWorlds(model)
            // Bit-exact dual-world offline AnvilRevmBackend confirmation
            snap <- revm.snapshot()
            Apply patch_0; res_1 <- Execute(revm, txs_1); obs_1 <- EvalConcrete(revm, O)
            revm.restore(snap)                                 // Reusable _RevmSnapshot!
            Apply patch_0; res_2 <- Execute(revm, txs_2); obs_2 <- EvalConcrete(revm, O)
            if DualWorldAnomalyHolds(op, res_1, obs_1, res_2, obs_2):
                return DifferentialAnomaly(status="ANOMALY_VERIFIED", dual_world_verified=True, ...)
5.  return DifferentialAnomaly(status="SOUND_NO_ANOMALY")
```

### Algorithm 5 — Continuum V12.2 Engine-First Verification Lifecycle

```text
Algorithm 5: Continuum_V12_2_Lifecycle(Protocol P, TargetSpec, ScopeRules)
1.  [Wall-1] Run MultiChainActivityPreflight -> abort if NO_GO_PAUSED_OR_DUST
2.  [Wall-1] Capture Snapshot + ExternalDependencyHydrator.capture_via_access_list -> dep_world_bundle.json
3.  [Wall-2] Boot local offline AnvilRevmBackend via dep_world_bundle.spawn_offline_revm() (fork_url = None)
4.  [L3 - 0 LLM Tokens] Run SeamTriage + EngineFirstDiscoveryPipeline(contracts, evm=revm):
        Executes Stoichiometry + DesyncMiner + 2-Safety DiffCalculus + SinkScan
        Writes algevm_engine_anomalies.json/.md + seals `engine_discovery` SHA-256 receipt
5.  [L4] SwarmBriefCompiler merges ContinualSwarmMemory (OP-01..05, AP-01..06, ARCH-01..12)
        + ranked seam anomalies + ProgramScopeRules -> compiles clinical specialist & certifier briefs
6.  [L4] Spawn 6 speciated specialists + 1 independent red_team_breaker certifier in parallel:
        - Every specialist instantiates NeuroSymbolicSession(contracts=real_nonempty, evm=revm)
        - Starts from engine anomalies -> derives 1-page algebraic reductions + ConservationSpec + !A
        - Executes GSpacer / Karp / Farkas / EGraph / Shock probes -> seals grounded SHA-256 receipts
        - Clean seams seal `fast_kill` (anti-receipt-farming); confirmed witnesses emit offline Foundry PoCs
        - Independent certifier re-verifies every witness (distinct agent_id), deduplicates prior audits,
          checks weights/filters/gates, and seals `prosecutor_gate` receipts
7.  [L4] Run verify_v9_receipt_gate(--strict --strict-v10 --strict-v11 --strict-v12):
        Enforces SHA-256 integrity + all 10 mechanical anti-bypass gates incl. V12_2_UNGROUNDED_TOY_Z3_BLOCKED
8.  [L4] Run continuum algevm-learn:
        Distills newly discovered abstract algebraic archetypes & run telemetry into swarm_memory.json
```

---

## Appendix D — Five Complete Worked Mathematical Derivations

To demonstrate concretely how Continuum V12.2's higher-abstraction engines solve problems where raw fuzzers and bounded SMT solvers fail, we present five exact integer/algebraic derivations straight from the platform's verification benchmarks and the Hydration V12.2 campaign.

### D.1 Exact ERC-4626 Degree-3 Roundtrip Collapse (`EGraphRing`)

Let an ERC-4626 vault hold assets $A > 0$ and total shares $S > 0$. An actor deposits $a > 0$ assets and immediately redeems the received shares.

- **Case 1 (Standard Safe Floor-Floor):**
  $$q_1 = \left\lfloor \frac{a S}{A} \right\rfloor \implies q_1 A = a S - r_1 \quad (0 \le r_1 < A)$$
  $$q_2 = \left\lfloor \frac{q_1 (A + a)}{S + q_1} \right\rfloor \implies q_2 (S + q_1) = q_1 A + q_1 a - r_2 \quad (0 \le r_2 < S + q_1)$$
  Clearing the provably positive denominator $S + q_1 > 0$ and applying `EGraphRing`'s Euclidean rule $q_1 A \mapsto a S - r_1$:
  $$(q_2 - a)(S + q_1) = (a S - r_1 + q_1 a - r_2) - a S - a q_1 = -r_1 - r_2 \le 0$$
  Interval sign analysis immediately certifies `NON_POSITIVE` (`0` Z3 calls, `< 2 ms`).

- **Case 2 (Defective Ceil-on-Mint Vault):** Suppose `deposit` rounds up:
  $$q_1 = \left\lceil \frac{a S}{A} \right\rceil = \left\lfloor \frac{a S + A - 1}{A} \right\rfloor \implies q_1 A = a S + (A - 1) - r_1 \quad (0 \le r_1 < A)$$
  Applying `EGraphRing` yields the exact closed-form positive residual:
  $$(q_2 - a)(S + q_1) = (A - 1) - r_1 - r_2$$
  Setting $a = 1$, $r_1 = 0$, $r_2 = 0$ makes $q_2 - a > 0$ whenever $A - 1 \ge S + q_1$—exposing the exact 1-step rounding extraction inequality in `< 2 ms` instead of timing out in `QF_NIA`!

### D.2 Piecewise-Signed Quadratic Inverse Phantom Root (`HYD-OMNI-01-V12` / `ARCH-07`)

In Hydration's Omnipool `invert_sell_side_fees_uncapped` (`math/src/omnipool/slip_fee.rs:317-351`), let $L > 0$ be the asset's slip-fee liquidity scale, $C > 0$ be the accumulated net block delta, $\text{pf} \in (0, 1)$ be the protocol fee, $k = 1 - \text{pf}$, and $D > 0$ be the desired net hub-asset amount delivered to `asset_out`. The piecewise forward function maps input hub amount $u > 0$ to net output:

$$D_{\text{fwd}}(u) = \begin{cases} u \cdot \Bigl(k - \dfrac{u - C}{L + u - C}\Bigr) & \text{if } u \ge C \quad \text{(Case A: positive net slip)} \\[8pt] u \cdot k & \text{if } u \le C \quad \text{(Case B: zero net slip)} \end{cases}$$

When $C > k L$ and $D > k C$, Case B has no solution in $u \le C$ and falls through to Case A's quadratic:

$$P_A(u) = (k + 1) u^2 - \bigl(k(L + C) + C + D\bigr) u + D (L + C) = 0$$

Evaluating $P_A(u)$ at the boundary $D = k C$ factors identically as:

$$P_A(u)\Big|_{D = k C} \;=\; (u - C)\Bigl((k + 1) u - k(L + C)\Bigr)$$

Notice the critical structural inversion: whenever $C > k L$, we have:

$$\frac{k(L + C)}{k + 1} \;<\; \frac{C + k C}{k + 1} \;=\; C$$

Therefore, the smaller root $u_1$ selected by `invert_sell_side_fees_uncapped` satisfies **$u_1 < C$**! Because the implementation never checks the Case A sign-domain guard $u_1 \ge C$, $u_1$ lies strictly inside Case B ($u_1 - C < 0$), where $P_A(u_1) = 0$ solves the **opposite-sign equation**:

$$D \;=\; u_1 \cdot \Bigl(k + \underbrace{\frac{C - u_1}{L - (C - u_1)}}_{s_{\text{rem}} > 0}\Bigr)$$

adding slip instead of subtracting it—while forward `calculate_buy_state_changes` evaluates $D_{\text{fwd}} = u_1 (k - s_{\text{rem}})$ (up to a **$3.0\times$** shortfall at a `50%` slip cap) yet transfers 100% of the requested output asset and passes `ensure_trade_invariant` because `R_out * Q_out` is unchecked. Enforcing the three-line guard (`if c_is_positive && u < abs_c { return None; }`, `d_net_forward >= d_net`, and `out_rq_after >= out_rq_before`) makes the Z3 violation query strictly **`UNSAT`**.

### D.3 Two-Level Floor Superadditivity Across Shared Reward Accumulators (`HYD-LM-01-V12` / `ARCH-08`)

Let a liquidity-mining global farm aggregate $n \ge 2$ deposits with valued shares $v_1, \dots, v_n \in \mathbb{Z}_{> 0}$ under fixed-point multiplier $m = M / W \notin \mathbb{Z}$ (with scale $W = 10^{18}$). On each individual deposit $i$, the global accumulator increments by:

$$\Delta Z_i = \left\lfloor \frac{v_i M}{W} \right\rfloor \implies Z_{\text{stored}} = \sum_{i=1}^n \left\lfloor \frac{v_i M}{W} \right\rfloor$$

During periodic `sync_yield_farm` or `stop_yield_farm`, the yield farm recomputes its aggregate share weight from $V = \sum_{i=1}^n v_i$:

$$Z_{\text{agg}} = \left\lfloor \frac{\bigl(\sum_{i=1}^n v_i\bigr) M}{W} \right\rfloor$$

Writing $v_i M = q_i W + r_i$ with $0 \le r_i < W$, the exact superadditivity gap is:

$$Z_{\text{agg}} - Z_{\text{stored}} \;=\; \left\lfloor \frac{\sum_{i=1}^n r_i}{W} \right\rfloor \;\in\; \{0, 1, \dots, n - 1\}$$

For *any* non-integer multiplier $m \notin \mathbb{Z}$, choosing $n = 2$ with $r_1 + r_2 \ge W$ (e.g., $m = 1.5$, $v_1 = v_2 = 10^{12} + 1$) yields $Z_{\text{agg}} = Z_{\text{stored}} + 1$. Multiplying by accrued reward-per-share $\Delta \text{rpz} > 0$ gives `yf_rewards > pending_rewards`, causing `pending_rewards.checked_sub(yf_rewards)` to revert with `ArithmeticError::Overflow`—permanently blocking `withdraw_lp_shares` (which unconditionally calls `claim_rewards -> sync_yield_farm`) and `stop_yield_farm`. Replacing per-deposit increments with the telescoping aggregate delta $\lfloor V_{\text{new}} M / W \rfloor - \lfloor V_{\text{old}} M / W \rfloor$ restores $Z_{\text{stored}} \equiv Z_{\text{agg}}$ identically (post-patch Z3: **`UNSAT`**).

### D.4 Exact Farkas Dual Certificate for Feasibility Interval Inversion (`FarkasCliffEliminator` / `ARCH-05`)

Consider a collateralized debt position with positive debt units $u \in \mathbb{R}_{\ge 0}$ constrained simultaneously by a minimum dust floor $r \cdot u \ge \ell$ ($-r u \le -\ell$) and a maximum debt ceiling $r \cdot u \le L$ ($r u \le L$), where rate $r > 0$. In matrix form $G(S) u \le \mathbf{h}(S)$:

$$G(S) = \begin{pmatrix} -r \\ r \end{pmatrix}, \qquad \mathbf{h}(S) = \begin{pmatrix} -\ell \\ L \end{pmatrix}$$

Seeking a state $S = (r, \ell, L)$ where **no** $u \ge 0$ is feasible ($\exists S, \forall u \ge 0: G(S) u \not\le \mathbf{h}(S)$), `FarkasCliffEliminator` constructs the quantifier-free dual with $\boldsymbol{\lambda} = (\lambda_1, \lambda_2)^T \ge \mathbf{0}$:

$$\lambda_1 (-r) + \lambda_2 (r) \ge 0 \;\wedge\; \lambda_1 (-\ell) + \lambda_2 (L) < 0$$

Setting $\lambda_1 = \lambda_2 = 1$ immediately reduces both inequalities to $0 \ge 0$ and $L - \ell < 0 \iff \ell > L$—and in integer arithmetic with discrete bounds $n_{\min} = \lceil \ell / r \rceil$, $n_{\max} = \lfloor L / r \rfloor$, exposes the discrete interval inversion $n_{\min} > n_{\max}$ even when $\ell \le L$ (whenever $(L \bmod r) + (\ell - 1 \bmod r) < r - 1$ inside a single rate quantum)!

### D.5 Exact Karp Tropical Potential Proof of Unbounded Arbitrage Impossibility (`TropicalSpectralAccelerator`)

Let a directed pool conversion graph have $n$ asset nodes and exact rational exchange rates $r_{ij} > 0$ along each edge $(i, j) \in E$. Define additive log-weights $w_{ij} = \ln_{\text{60-digit}}(r_{ij})$ with exact rational upper brackets $\overline{w}_{ij} \in \mathbb{Q}$ satisfying $\ln(r_{ij}) \le \overline{w}_{ij}$. Compute Karp's maximum cycle mean over exact `Fraction`:

$$\overline{\lambda}^* = \max_{v \in V} \min_{0 \le k < n} \frac{F_n(v) - F_k(v)}{n - k}$$

If $\overline{\lambda}^* \le 0$, Bellman–Ford / shortest-path relaxation on edge weights $\overline{w}_{ij} - \overline{\lambda}^*$ produces a finite rational potential vector $\boldsymbol{\pi} \in \mathbb{Q}^n$ satisfying $\pi_j - \pi_i \ge \overline{w}_{ij} \ge \ln(r_{ij})$ for every edge $(i, j) \in E$. Then for **every** closed trading cycle $C = (v_0 \to v_1 \to \dots \to v_L = v_0)$ of **arbitrary length $L \in \mathbb{N}$**:

$$\ln\!\left(\prod_{t=0}^{L-1} r_{v_t, v_{t+1}}\right) \;=\; \sum_{t=0}^{L-1} \ln(r_{v_t, v_{t+1}}) \;\le\; \sum_{t=0}^{L-1} (\pi_{v_{t+1}} - \pi_{v_t}) \;=\; \pi_{v_L} - \pi_{v_0} \;=\; 0 \;\implies\; \prod_{t=0}^{L-1} r_{v_t, v_{t+1}} \le 1$$

Zero depth bound, zero float approximation risk, and $O(|V||E|)$ exact proof time.

---

## Appendix E — Observability Architecture & End-to-End Swarm State Machine

To make multi-agent neuro-symbolic verification inspectable in real time without hiding solver telemetry behind opaque LLM chat logs, Continuum V12.2 provides a **three-surface observability stack** reading directly from the immutable disk artifacts (`algevm_receipts/`, `algevm_engine_anomalies.json`, and `plan.json`):

1. **Pure-ASCII Terminal Command Center (`algevm/tui.py`, `844 LOC`):** Zero-bloat terminal dashboard (`python3 -m algevm tui`) rendering live receipt counts by kind/role, SHA-256 verification status, ranked Stage-0 bytecode anomalies, active Socratic conjectures, and certified findings in real time.
2. **Interactive MCP App Console (`plugin_ui_src/src/main.ts` `671 LOC` + `app_ui.js` `760 LOC`):** Sidecar interactive UI pane rendering live verification telemetry, anomaly worklists, and receipt audit status directly inside Antigravity.
3. **Native Swarm Board Overview (`plan.json` + `sidecar://swarm/swarm_board/`):** Organizes specialist workers into thematic verification threads (`t-amm-math`, `t-crossvm-guards`, `t-incentives-cert`) over an append-only sequenced message board (`post_message` / `read_board` / `swarm_wait`) with zero idle token burn once workers park.

### Continuum V12.2 Swarm & Anti-Bypass Gate Lifecycle State Machine

```mermaid
stateDiagram-v2
    [*] --> Wall1_Preflight : Target Spec + ScopeRules
    Wall1_Preflight --> Aborted_LowTVL : NO_GO_PAUSED_OR_DUST
    Wall1_Preflight --> Wall1_Hydration : GO_HIGH_VALUE_LIVE / RETARGET_CHAIN
    Wall1_Hydration --> Stage0_Triage : eth_createAccessList -> dep_world_bundle.json
    Stage0_Triage --> EngineFirst_Discovery : Non-Monotone Coupled Seams
    EngineFirst_Discovery --> Brief_Compilation : algevm_engine_anomalies.json + engine_discovery receipt
    Brief_Compilation --> Parallel_Specialists : ContinualSwarmMemory + Clinical Briefs

    state Parallel_Specialists {
        [*] --> Grounded_Lift : Load Real Bytecode + Offline AnvilRevmBackend
        Grounded_Lift --> Algebraic_Reduction : Stoich / EGraph / GSpacer / Karp / Farkas / DiffCalc
        Algebraic_Reduction --> Socratic_Gate : ConservationSpec + !A AssumptionChallenge
        Socratic_Gate --> Clean_FastKill : Survived All Shocks & Proofs (record_fast_kill_clean)
        Socratic_Gate --> Witness_SelfVerify : Concrete Replay + ForgePocExporter
    }

    Parallel_Specialists --> Independent_Certifier : Candidate Witnesses & Cross-Seam Sweeps
    Independent_Certifier --> Receipt_Gate_Audit : Seal prosecutor_gate (distinct agent_id)
    Receipt_Gate_Audit --> Blocked_Retry : Any of 10 Anti-Bypass Gates Fail (e.g. V12_2_UNGROUNDED_TOY_Z3_BLOCKED)
    Blocked_Retry --> Parallel_Specialists : Remediate Missing Grounding / Proof-Judo / !A
    Receipt_Gate_Audit --> Continual_Memory_Update : 10/10 Gates PASS & 0 Tampered SHA-256 Seals
    Continual_Memory_Update --> [*] : swarm_memory.json Updated (continuum algevm-learn)
```

---

## Summary Conclusion

**Continuum V12.2 × `algevm` v2.2** demonstrates that a genuine, durable formal-verification moat over mature, heavily audited blockchain protocols does not come from larger prompts, faster fuzzing loops, or thicker prose monographs. It comes from combining **four zero-template mathematical representations** (Stoichiometric Conservation Kernels + Veronese-2 rounding defects, E-Graph Modulo Polynomial Rings, Unbounded GSpacer/Karp/Farkas acceleration, and 2-Safety Differential Calculus) directly over **production EVM/IR/multi-protocol clones** (`AnvilRevmBackend` + `YulIRSymbolicLifter` + `eth_createAccessList`), inverting execution to **Engine-First Bottom-Up Discovery**, enforcing methodological integrity through **27 tamper-evident SHA-256 receipt kinds and 10 mechanical anti-bypass gates**, and closing the institutional learning loop permanently via **Continual Swarm Memory**.
