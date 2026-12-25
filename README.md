# `algevm` v4.0 — Neuro-Symbolic EVM Verification, Value Holonomy & Calibrated MDL Moat

> See [MOAT_SPEC_V14.md](MOAT_SPEC_V14.md) for the **Continuum V14 (`algevm` v4.0)** 8-layer Moat Architecture Spec (Value Holonomy, Groebner/2-adic/KKT/Spectral/Gas-CSP Arithmetic, Wall-3 Live Reachability + Liquidity Grounding, Shared Lemma Blackboard, and Calibrated Anti-Goodhart MDL Novelty Gate) and [ARCHITECTURE.md](ARCHITECTURE.md) for the core bytecode substrate contract.

`algevm` is the **exact bytecode co-processor** half of a 4-layer Neuro-Symbolic architecture (**AI / Swarm = The Mathematician**, **`algevm` = The Exact Bytecode Co-Processor**). It eliminates manual Solidity-to-Z3 transcription and model-vs-bytecode drift while letting models/swarms perform 100% of creative algebraic reduction, economic modeling, and `unsat_core` Proof-Judo pivoting.

## 4-Layer Moat Stack

1. **Layer 1 — Exact Bytecode Substrate (`algevm` core):** `compiler.py`, `concrete_evm.py`, `sym_evm.py`, `stitcher.py`, `reducers.py` (7 algebraic operators), `gates.py` (bit-exact differential check + 5 Payability Gates).
2. **Layer 2 — CEGAR `verify_reduction` Co-Processor (`algevm/cegar_reducer.py`):** Renders 1-page named bytecode transition algebra (`inspect_transition_algebra`) and verifies any AI-proposed reduction/lemma against real lifted EVM bytecode (`verify_reduction` in `int`/`bv256`/`dual` with mandatory 3-check vacuity guard), returning concrete EVM-verified `CEGARDivergence` counterexamples until `BYTECODE_FAITHFUL`. Stateful `NeuroSymbolicSession` integrates CEGAR, needle solving, 1-wei escalation, and automatic `UnsatCoreProofJudo` guard routing.
3. **Layer 3 — Stage-0 Seam Triage & Non-Monotonicity Kill-Filter (`algevm/triage.py`):** Ruthlessly kills `KILL_ADMIN_ONLY`, `KILL_ZERO_STATE_MUTATION`, and `KILL_PURE_1D_MONOTONE` contracts directly from bytecode + live Wall-1 state, promoting coupled high-dimensional seams (`HUNT_PRIORITY_1`) with exact algebraic lenses.
4. **Layer 4 — Continuum V8 & Swarm Skill Wiring:** `continuum-v6/continuum/algevm_adapter.py` (bytecode-exact replacement for regex `z3_lifter.py`, War-Room v4 bytecode shard compiler, live `evaluate_prosecutor_gate` integration) + `algevm-neuro-symbolic` agent/swarm skill.

*(Optional baseline radar: `algevm/auditor.py` provides cheap warm-up heat signals for Layer 4 agents — never a replacement for Layer 2 CEGAR mathematical reasoning.)*

## Strict Defensive Two-Wall Policy

- **Wall 1 (Read-Only / Offline Input):** Local Solidity compilation (`solar.exe` / `solc`) or strictly offline archived storage/bytecode snapshots.
- **Wall 2 (Strictly Local Verification):** Zero live RPC forking, zero live-chain execution; all concrete witness replays run inside the local in-process `ConcreteEVM`.

## Module Map

1. **`algevm/types.py`** — `ContractArtifact`, `StorageField`, `GuardTag`, `ExtCallRecord`, `PathSummary`, `FunctionSummary`, `ConcreteTx`, `PayabilityVerdict`.
2. **`algevm/compiler.py`** — `solar.exe`/`solc` `--standard-json` compiler with content-addressed disk cache (`.algevm_cache/`), `storageLayout` parser, compressed `sourceMap` PC→`(file, line, snippet)` decoder, raw-bytecode `PUSH4` selector discovery, and offline Wall-1 snapshot loader.
3. **`algevm/concrete_evm.py`** — Fast in-process Prague/Cancun EVM (`< 5ms`/trace; supports `PUSH0`, `TLOAD`/`TSTORE`, `MCOPY`, `CREATE`/`CREATE2`, `CALL`/`DELEGATECALL`/`STATICCALL`, precompiles `0x02`/`0x04`/`0x05`, gas metering, `Error(string)`/`Panic(uint256)` decoding, exact `storage_diffs` & hierarchical call frames).
4. **`algevm/sym_evm.py`** — Opcode-level `SymbolicEVM` bytecode→Z3 lifter with hybrid word/byte `SymMemory`, quantifier-free injective `KeccakTracker` (`K64`/`K32` + `fold_concrete_keccak`), per-state `world_storage` isolation, 2-hop sibling-branch revert peeking, and `JUMPDEST` back-edge 1-iteration symbolic `loop_bodies` capture.
5. **`algevm/stitcher.py`** — `MultiContractStitcher` with recursive `CALL`/`STATICCALL`/`DELEGATECALL` inlining (single-path + `ITE`-merged multi-path), proxy→impl resolution, symbolic `callback_hooks` for CEI & read-only reentrancy, multi-tx sequence composition, and automatic bytecode-level caller classification (`PERMISSIONLESS_EOA` / `OWNER_SCOPED_EOA` / `PRIVILEGED_ADMIN`).
6. **`algevm/reducers.py`** — Sound `BVToIntCompiler` (GC-safe strong-referenced Z3 AST caches) + **7 Adversarial Algebraic Reduction Operators**:
   - `RoundingAmplificationReducer` (roundtrip residual extraction, `N ≤ 10^6` `directed_pow_bracket` compounding & dust upper-bound certifier, `A11`–`A16` 3-size Sybil split extremizer, and `extract_and_accelerate_loop` over bytecode `loop_bodies`)
   - `FeasibilityCliffInverter` (`∃s, ∀u: ¬guard_exit(s, u)` via `ForAll` + CEGIS fallback)
   - `AliasingAndStaleViewProber` (exhaustive address-aliasing differential checks + pre/post-accrual stale-view arbitrage)
   - `CommutatorAndMultiActorSolver` (multi-EOA attacker/victim extraction & `[A, B]` order arbitrage)
   - `BoundaryRegimeStraddler` (exact `BV256` packed-slot/truncation/wraparound solver + **Zero-Hint `BV256` vs. Unbounded-Int Differential Oracle**)
   - `UnsatCoreProofJudo` (mandatory 3-check vacuity guard rejecting `VacuousUnsatError`, minimal `unsat_core` mapped to EVM PC / Solidity line / revert string, and automated single-guard counterfactual pivot)
   - `ReentrancyProber` (bytecode CEI & dirty mid-tx read-only reentrancy scanner + symbolic `callback_hooks` synthesizer)
7. **`algevm/gates.py`** — Bit-exact symbolic↔concrete differential verifier (`SymbolicConcreteMismatchError` on 1-bit storage drift) + 5 hard Payability Gates (`G1_unprivileged_eoa_only`, `G2_economic_materiality` killing self-burns, `G3_reachable_opening`, `G4_bit_exact_concrete_replay`, `G5_non_dust_amplified`).
8. **`algevm/auditor.py`** — Autonomous zero-hint `SeamAuditor` orchestrating coupling discovery, admin filtering, aliasing, `BV256 != Int` truncation, CEI reentrancy, stale accrual, and roundtrip rounding sweeps with automatic concrete EVM confirmation.
9. **`algevm/continuum_bridge.py` + `algevm/cli.py`** — Clean Continuum V6/V8 & War-Room v4 schema exporters and `python3 -m algevm` CLI.

## Zero-Interop Windows + WSL Workflow

Because Windows hosts `solar.exe` natively while WSL (`Ubuntu-24.04`) hosts Z3 4.12.6 + `pycryptodome`, pre-populate `.algevm_cache/` natively on Windows and execute Z3 verification purely inside Linux:

```powershell
# 1. Compile Solidity natively on Windows (~20ms/contract, zero WSL interop)
python -m algevm precompile path/to/Contracts.sol

# 2. Lift, audit, or benchmark purely in WSL Python + Z3
wsl -d Ubuntu-24.04 -- python3 -m algevm audit path/to/Contracts.sol --out-dir ./audit_out
wsl -d Ubuntu-24.04 -- python3 -m algevm benchmark
```
