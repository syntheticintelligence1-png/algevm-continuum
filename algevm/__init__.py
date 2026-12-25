"""algevm — Bytecode-to-Z3 Neuro-Algebraic Formal Verification & Engine-First Discovery Engine."""

__version__ = "4.0.0"

from algevm.types import (
    ConcreteTx,
    ContractArtifact,
    ExtCallRecord,
    FunctionSummary,
    GuardTag,
    MASK160,
    MASK256,
    PathSummary,
    PayabilityVerdict,
    RAD,
    RAY,
    StorageField,
    WAD,
    canonical_abi_type_str,
    split_abi_types,
)
from algevm.compiler import (
    abi_encode,
    artifact_from_raw_bytecode,
    compile_solidity,
    discover_selectors_from_bytecode,
    keccak256,
    load_instascope_v2,
    load_offline_sky_m2_snapshot,
    mapping2_slot,
    mapping_slot,
    pad_bytes32,
    selector_of,
)
from algevm.concrete_evm import CallFrameRecord, ConcreteEVM, TxResult, decode_revert
from algevm.receipts import (
    CERTIFIER_ROLES,
    ReceiptLedger,
    V9GateReport,
    compute_receipt_sha256,
    load_and_verify_receipts,
    receipts_dir_for,
    verify_v9_receipt_gate,
)
from algevm.preflight import (
    ChainPreflightReport,
    ContractActivityReport,
    MultiChainActivityPreflight,
    MultiChainPreflightReport,
)
from algevm.socratic import (
    AssumptionChallenge,
    ConservationSpec,
    SocraticConjecture,
    SocraticDialecticLedger,
)

__all__ = [
    "__version__",
    "MASK160",
    "MASK256",
    "WAD",
    "RAY",
    "RAD",
    "StorageField",
    "ContractArtifact",
    "GuardTag",
    "ExtCallRecord",
    "PathSummary",
    "FunctionSummary",
    "ConcreteTx",
    "PayabilityVerdict",
    "keccak256",
    "selector_of",
    "mapping_slot",
    "mapping2_slot",
    "pad_bytes32",
    "abi_encode",
    "compile_solidity",
    "discover_selectors_from_bytecode",
    "artifact_from_raw_bytecode",
    "load_offline_sky_m2_snapshot",
    "ConcreteEVM",
    "TxResult",
    "CallFrameRecord",
    "decode_revert",
    "ReceiptLedger",
    "V9GateReport",
    "compute_receipt_sha256",
    "load_and_verify_receipts",
    "receipts_dir_for",
    "verify_v9_receipt_gate",
    "ConservationSpec",
    "SocraticConjecture",
    "AssumptionChallenge",
    "SocraticDialecticLedger",
]


def __getattr__(name: str):
    """Lazy-export Z3-backed modules so native Windows `compile_solidity` / `precompile` works without libz3.dll."""
    _sym = {"SymbolicEVM", "K64", "K32", "KeccakTracker", "bv", "as_int", "simp_bv", "fold_concrete_keccak", "infer_packed_bitfields"}
    _stitch = {"MultiContractStitcher", "StitchedStep", "StitchedTrace", "SeamReport"}
    _red = {
        "BVToIntCompiler",
        "VacuousUnsatError",
        "directed_pow_bracket",
        "AmplificationResult",
        "RoundingAmplificationReducer",
        "FeasibilityCliffInverter",
        "AliasingAndStaleViewProber",
        "CommutatorAndMultiActorSolver",
        "BoundaryRegimeStraddler",
        "ReentrancyProber",
        "ProofJudoReport",
        "UnsatCoreProofJudo",
        "diagnose_vacuous_guards",
    }
    _gates = {
        "ProgramScopeRules",
        "SymbolicConcreteMismatchError",
        "extract_concrete_txs_from_model",
        "replay_and_differential_check",
        "evaluate_payability_gates",
        "evaluate_v14_grounded_payability",
    }
    _aud = {"AuditFinding", "AuditBundle", "SeamAuditor"}
    _cegar = {"inspect_transition_algebra", "CEGARDivergence", "CEGARResult", "verify_reduction", "NeuroSymbolicSession"}
    _ind = {
        "InductionCTI",
        "InductionReport",
        "CTIReachabilityReport",
        "BytecodeInductionEngine",
        "SlotDesyncAlert",
        "CrossFunctionDesyncMiner",
        "NStepAccelerationCertificate",
        "NSemiGroupAccelerator",
        "CompositionProbeResult",
        "MultiStepCompositionEngine",
        "DesyncChainResult",
        "DesyncChainSynthesizer",
    }
    _tok = {"SymbolicTokenSpec", "SymbolicTokenLedger"}
    _spec = {
        "SymbolicSpecSummary",
        "SpecSummaryCertification",
        "SpecSummaryRegistry",
        "certify_spec_summary",
        "exact_sqrt_relation",
        "exact_muldiv_relation",
        "exact_monotonic_bracket_relation",
    }
    _triage = {"SeamScore", "TriageReport", "SeamTriage"}
    _br = {
        "export_payability_to_prosecutor_record",
        "export_to_continuum_prosecutor_screen",
        "export_seam_report_to_war_room_v4",
        "export_proof_judo_certificate",
        "write_continuum_bundle",
    }
    # Continuum V11 / algevm v1.0 Breakthrough Exports
    _revm = {"AnvilRevmBackend"}
    _poc = {"ForgePocExporter", "ForgePocResult"}
    _yul = {"YulIRSymbolicLifter", "YulSymbolicLifter"}
    _port = {"PortfolioResult", "solve_portfolio"}
    _eg = {"SparsePoly", "EuclideanLink", "ResidualReport", "EGraphRing"}
    _sto = {
        "StateCoordinate",
        "ConservationLaw",
        "BrokenSymmetryAlert",
        "StoichiometryReport",
        "StoichiometricKernelEngine",
        "exact_left_nullspace",
        "lll_reduce_basis",
    }
    _chc = {
        "CHCStepRecord",
        "CHCSpacerResult",
        "BytecodeGSpacerEngine",
        "TropicalEdge",
        "TropicalCycleCertificate",
        "TropicalSpectralAccelerator",
        "FarkasDeadlockCertificate",
        "FarkasCliffEliminator",
    }
    _diff = {"DifferentialAnomaly", "BytecodeDifferentialCalculusEngine"}
    # Continuum V12 / algevm v2.0 Attack-First Exports
    _dep = {
        "HydratedDependency",
        "DependencyWorldBundle",
        "ExternalDependencyHydrator",
        "extract_push20_addresses",
        "extract_storage_addresses",
    }
    _shock = {
        "ShockFinding",
        "SinkScanReport",
        "strip_solidity_cbor_metadata",
        "scan_high_impact_sinks",
        "AdversarialShockEngine",
    }
    # Continuum V12.2 / algevm v2.2 Engine-First Grounded Discovery & Continual Memory Exports
    _disc = {
        "EngineAnomaly",
        "EngineDiscoveryReport",
        "EngineFirstDiscoveryPipeline",
    }
    _mem = {"ContinualSwarmMemory", "DEFAULT_MEMORY_PATH"}
    _briefs = {"SwarmBriefCompiler"}
    # Continuum V13 / algevm v3.0 Capability-Rise Generator Exports (C, A, B, D)
    _causal = {
        "PatchDualCausalCore",
        "CompiledDetectorIR",
        "DetectorHit",
        "CompiledDetectorLibrary",
        "extract_patch_dual_causal_core",
        "detector_subsumes",
        "DEFAULT_DETECTORS_PATH",
    }
    _comp = {"CompositionalLeakResult", "CompositionalLeakSynthesizer"}
    _sdiff = {"SpecDivergenceWitness", "DifferentialOracleReport", "DifferentialSpecOracle"}
    _arm = {"ParametricAxis", "ArmingBoundaryReport", "ParametricArmingSynthesizer"}
    _nov = {
        "CROWD_COMMODITY_ATTRACTORS",
        "DUAL_ORIGIN_WEIGHTS",
        "MOAT_TIER_ORDER",
        "NoveltyIrreducibilityScore",
        "NoveltyIrreducibilityEngine",
        "compute_crowd_attractor_distance",
    }
    _kv = {
        "KV_WORLD_KEY_BASE",
        "KVStoreSpec",
        "KVDataStoreVirtualizer",
        "RoleGuardVirtualizer",
        "SymbolicOracleVirtualizer",
        "kv_world_key",
        "is_kv_world_key",
        "detect_solidity_library_guard",
        "extract_embedded_contract_refs",
        "extract_push20_addresses",
        "STANDARD_KV_SELECTORS",
        "STANDARD_ROLE_SELECTORS",
        "STANDARD_ORACLE_SELECTORS",
    }
    # Perturbation-Field & Holonomy Engine (pfield)
    _pfield = {
        "DualField",
        "DualProgram",
        "DefectSignFlipResult",
        "MicroSplitResult",
        "FieldTensorEngine",
        "JacobianAnomaly",
        "HysteresisRatchet",
        "CommutatorBreak",
        "PhaseCliffResult",
        "HolonomyCycle",
        "AnvilManifold",
        "StateDiff",
        "ObservableSpec",
        "ReachabilityTunneler",
        "TunnelResult",
    }
    # Continuum V14 / algevm v4.0 Moat Architecture Exports (28 Upgrades + #29-#32)
    _obs = {
        "EconomicObservable",
        "ObservableEvalResult",
        "ObservableRegistry",
        "STANDARD_VIEW_PROBES",
        "AbiEntry",
        "abi_entries_from_artifact",
    }
    _bcs = {
        "disassemble",
        "analyze_function_region",
        "derive_structural_evidence",
        "derive_guard_evidence",
        "derive_structural_evidence_from_summary",
        "derive_guard_evidence_from_caller_class",
        "refine_evidence_with_trace",
    }
    _bb = {
        "BlackboardLemma",
        "EmergentCollision",
        "SharedLemmaBlackboard",
    }
    _cal = {
        "CalibrationEntry",
        "BucketCalibration",
        "CalibrationLedger",
        "DEFAULT_CALIBRATION_PATH",
    }
    _mdl = {
        "GrammarPrimitive",
        "AUDITOR_MECHANISM_GRAMMAR",
        "IRREDUCIBLE_MATH_COMPONENTS",
        "POSITIVE_MATH_EVIDENCE_STATUSES",
        "MATH_PROOF_RECEIPT_RULES",
        "derive_irreducible_math_from_receipts",
        "TopologyEvidence",
        "score_topology_moat",
        "MDLNoveltyVerdict",
        "MDLNoveltyGate",
        "StructuralEvidence",
        "StructuralTagDeriver",
        "evaluate_finding_from_structure",
    }
    _w2 = {
        "BypassProbe",
        "SelfPlayRoundOutcome",
        "SelfPlayPatchReport",
        "Wave2CompositionTarget",
        "CompositionalSelfPlayEngine",
    }
    _w3 = {
        "DeployedInstanceState",
        "SetupStep",
        "InstanceArmingStatus",
        "ArmingCadenceReport",
        "reconstruct_arming_cadence",
        "Wall3ReachabilityReport",
        "Wall3LiveReachabilityOracle",
        "GuardEvidence",
        "classify_caller_role_from_guards",
        "enumerate_live_instances_via_logs",
        "mine_arming_onsets_via_logs",
        "cadence_from_logs",
        "LiquidityPool",
        "LiquidityProfitReport",
        "LiveLiquidityOracle",
        "FlashLoanProvider",
        "FlashLoanClosureReport",
        "FlashLoanClosureOracle",
        "JointOptimizationResult",
        "JointAttackOptimizer",
        "MeasureWeightedLeakReport",
        "MeasureWeightedLeakEstimator",
        "GovernanceParamAxis",
        "ParamArmingBoundary",
        "GovernanceArmingMapReport",
        "GovernanceParamArmingMap",
    }
    _hol = {
        "SymbolicMorphism",
        "ProtocolManifold",
        "CurvatureWitness",
        "HolonomyLoopWitness",
        "ValueHolonomyEngine",
        "CompositeManifoldBuilder",
        "EquivalenceProofReport",
        "RedundantComputationProver",
        "NoRecoveryReport",
        "NoRecoveryPathProver",
        "CrossUserOrderReport",
        "CrossUserCommutativityProver",
    }
    _cmp = {
        "CandidatePatch",
        "PatchTestOutcome",
        "PatchSurvivalReport",
        "PatchSurvivalAnalyzer",
        "InvariantRedTeamVerdict",
        "InvariantRedTeamer",
        "MonitorSnapshotAlert",
        "StandingInvariantMonitor",
        "SeamArmStats",
        "UCB1SeamPolicy",
        "LadderLevelResult",
        "AbstractionLadderReport",
        "AbstractionLadder",
    }
    _arith = {
        "GroebnerConservationReport",
        "GroebnerConservationProver",
        "PAdicRoundingReport",
        "PAdicRoundingAnalyzer",
        "AnalyticOptimumReport",
        "AnalyticPnLOptimizer",
        "GasFrameCSPReport",
        "GasFrameCSPSolver",
        "SpectralInstabilityReport",
        "SpectralInstabilityAnalyzer",
    }
    _st = {
        "erc7201_slot",
        "StorageRegion",
        "StorageCollisionFinding",
        "StorageAliasCollisionHunter",
        "TAINT_CLEAN",
        "TAINT_CONSERVATION_GATED",
        "TAINT_ATTACKER_INPUT",
        "TAINT_UNCONSERVED_VALUE",
        "ValueFlowEdge",
        "TaintLeakPath",
        "ValueTaintLattice",
    }

    if name in _sym:
        from algevm import sym_evm
        return getattr(sym_evm, name)
    if name in _stitch:
        from algevm import stitcher
        return getattr(stitcher, name)
    if name in _red:
        from algevm import reducers
        return getattr(reducers, name)
    if name in _gates:
        from algevm import gates
        return getattr(gates, name)
    if name in _aud:
        from algevm import auditor
        return getattr(auditor, name)
    if name in _cegar:
        from algevm import cegar_reducer
        return getattr(cegar_reducer, name)
    if name in _ind:
        from algevm import induction
        return getattr(induction, name)
    if name in _triage:
        from algevm import triage
        return getattr(triage, name)
    if name in _br:
        from algevm import continuum_bridge
        return getattr(continuum_bridge, name)
    if name in _tok:
        from algevm import token_ledger
        return getattr(token_ledger, name)
    if name in _spec:
        from algevm import spec_summaries
        return getattr(spec_summaries, name)
    if name in _revm:
        from algevm import revm_backend
        return getattr(revm_backend, name)
    if name in _poc:
        from algevm import poc_exporter
        return getattr(poc_exporter, name)
    if name in _yul:
        from algevm import yul_lifter
        return getattr(yul_lifter, name)
    if name in _port:
        from algevm import smt_portfolio
        return getattr(smt_portfolio, name)
    if name in _eg:
        from algevm import egraph_ring
        return getattr(egraph_ring, name)
    if name in _sto:
        from algevm import stoichiometry
        return getattr(stoichiometry, name)
    if name in _chc:
        from algevm import chc_spacer
        return getattr(chc_spacer, name)
    if name in _diff:
        from algevm import diff_calculus
        return getattr(diff_calculus, name)
    if name in _dep:
        from algevm import dep_hydrator
        return getattr(dep_hydrator, name)
    if name in _shock:
        from algevm import shock_engine
        return getattr(shock_engine, name)
    if name in _disc:
        from algevm import discovery_engine
        return getattr(discovery_engine, name)
    if name in _mem:
        from algevm import continual_memory
        return getattr(continual_memory, name)
    if name in _briefs:
        from algevm import swarm_briefs
        return getattr(swarm_briefs, name)
    if name in _causal:
        from algevm import causal_compiler
        return getattr(causal_compiler, name)
    if name in _comp:
        from algevm import compositional_synthesizer
        return getattr(compositional_synthesizer, name)
    if name in _sdiff:
        from algevm import spec_diff_oracle
        return getattr(spec_diff_oracle, name)
    if name in _arm:
        from algevm import parametric_arming
        return getattr(parametric_arming, name)
    if name in _nov:
        from algevm import novelty_objective
        return getattr(novelty_objective, name)
    if name in _kv:
        from algevm import kv_store
        return getattr(kv_store, name)
    if name in _pfield:
        from algevm import pfield
        return getattr(pfield, name)
    if name in _obs:
        from algevm import observables
        return getattr(observables, name)
    if name in _bcs:
        from algevm import bytecode_structure
        return getattr(bytecode_structure, name)
    if name in _bb:
        from algevm import blackboard
        return getattr(blackboard, name)
    if name in _cal:
        from algevm import calibration_ledger
        return getattr(calibration_ledger, name)
    if name in _mdl:
        from algevm import mdl_novelty
        return getattr(mdl_novelty, name)
    if name in _w2:
        from algevm import wave2_selfplay
        return getattr(wave2_selfplay, name)
    if name in {"AxisCoverage", "register_axis"}:
        from algevm import coverage
        return getattr(coverage, name)
    if name in _w3:
        from algevm import wall3_oracle
        return getattr(wall3_oracle, name)
    if name in _hol:
        from algevm import holonomy_engine
        return getattr(holonomy_engine, name)
    if name in _cmp:
        from algevm import compounding
        return getattr(compounding, name)
    if name in _arith:
        from algevm import deep_arithmetic
        return getattr(deep_arithmetic, name)
    if name in _st:
        from algevm import storage_taint
        return getattr(storage_taint, name)
    raise AttributeError(f"module 'algevm' has no attribute {name!r}")
