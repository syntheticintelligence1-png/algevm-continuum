"""
pfield — Global Micro-Perturbation Field & Holonomy Engine for Coupled DeFi Protocols.

Core Philosophy:
  1. Never emulate 24KB EVM bytecode in slow Python; use real Rust `anvil`/`forge`
     (`prestateTracer(diffMode=true)`) for live mainnet execution & bit-exact calibration.
  2. Never hunt code smells (`try/catch`, missing modifiers, unread maps).
  3. Extract the protocol's coupled multi-contract transition system into a Dual Field
     (Exact Rational Q, Exact EVM Integer Z, Native Z3 Symbolic AST) calibrated 0-wei
     against live mainnet EVM, then compute 5 global mathematical field operators:
       - Defect Tensor Field D(S, u) = T_Z(S, u) - T_Q(S, u)  [Sign-flip & Small-Denom Cliffs]
       - Multi-Scale Jacobian / Elasticity Matrix E_ij(S; d)  [Super-unit leverage & 1-wei cliffs]
       - Full-State Hysteresis & Ratchet Tensor H_a(S; d)     [Non-conservative drift + n-step blowup]
       - Cross-Contract/Actor/Time Lie-Bracket [T_a, T_b](S)  [Order-dependence & gauge holonomy]
       - Super-Additive Micro-Split Sigma_a & Phase-Cliffs    [3-part-size lattice & chamber bounds]
  4. Tunnel discovered singularities backward from REAL LIVE MAINNET STATE and verify
     100% permissionlessly on a local Rust `anvil` / `forge` mainnet fork.
"""

from .dual_field import DualField, DualProgram, DefectSignFlipResult, MicroSplitResult
from .field_tensors import (
    FieldTensorEngine,
    JacobianAnomaly,
    HysteresisRatchet,
    CommutatorBreak,
    PhaseCliffResult,
    HolonomyCycle,
)
from .evm_manifold import AnvilManifold, StateDiff, ObservableSpec
from .tunneling import ReachabilityTunneler, TunnelResult

__version__ = "1.0.0"

__all__ = [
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
]
