"""
algevm.calibration_ledger — Upgrade #26: Empirical Calibration Ledger.

Logs every `MOAT_UNIQUE` / `payable` prediction made by the engine alongside
real-world bounty outcomes (`PAID`, `DUP_CLOSED`, `UNARMED_LIVE`, `INVALID`, `PENDING`)
and continuously recalibrates decision probabilities via empirical Beta-Binomial
shrinkage over structural feature buckets.

Prevents the score from lying: if "deep-proof / short-name" findings (`k_irred >= 3`
yet `grammar_tokens <= 2`, e.g. ENZ-SEAM1) or "unarmed live" findings (ARB-01) keep
closing as duplicates or non-live, the ledger mechanically shrinks their calibrated
payability probability and raises the required MDL threshold.
"""

from __future__ import annotations

import json
import math
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple


DEFAULT_CALIBRATION_PATH = Path(__file__).resolve().parent / "memory" / "calibration_ledger.json"

VALID_OUTCOMES = ("PENDING", "PAID", "DUP_CLOSED", "UNARMED_LIVE", "INVALID", "INFO_ONLY")


@dataclass
class CalibrationEntry:
    finding_id: str
    protocol: str
    predicted_tier: str  # "MOAT_UNIQUE" | "MODERATE" | "CROWD_COMPRESSIBLE"
    predicted_payable: bool
    mdl_bits: float
    grammar_tokens: int
    k_irred: int
    live_armed_instances: int
    setup_unprivileged: bool
    patch_locality_guards: int
    outcome: str = "PENDING"  # one of VALID_OUTCOMES
    payout_usd: float = 0.0
    notes: str = ""
    timestamp: float = field(default_factory=time.time)

    def bucket_key(self) -> str:
        """
        Coarse structural bucket separating the exact failure modes observed in reality:
          - short_grammar_deep_proof : grammar_tokens <= 2 & k_irred >= 2 (ENZ-SEAM1 class!)
          - short_grammar_shallow    : grammar_tokens <= 2 & k_irred <= 1 (Hydration class!)
          - long_mdl_unarmed         : grammar_tokens >= 3 & (live_armed == 0 or not setup_unpriv) (ARB-01 class!)
          - long_mdl_live_unpriv     : grammar_tokens >= 3 & live_armed > 0 & setup_unpriv (true paid moat!)
        """
        if self.grammar_tokens <= 2:
            return "short_grammar_deep_proof" if self.k_irred >= 2 else "short_grammar_shallow"
        if self.live_armed_instances <= 0 or not self.setup_unprivileged:
            return "long_mdl_unarmed"
        return "long_mdl_live_unpriv"


@dataclass
class BucketCalibration:
    bucket: str
    resolved_count: int
    paid_count: int
    dup_count: int
    unarmed_count: int
    invalid_count: int
    calibrated_p_paid: float
    calibrated_p_unique: float
    recommended_mdl_floor_bits: float


# Real empirical priors seeded from observed historical runs so cold-start NEVER repeats ENZ/ARB/HYD errors!
_REAL_EMPIRICAL_SEED: List[Dict[str, Any]] = [
    {
        "finding_id": "HYD-EVM-03",
        "protocol": "hydration",
        "predicted_tier": "MOAT_UNIQUE",
        "predicted_payable": True,
        "mdl_bits": 3.3,
        "grammar_tokens": 1,
        "k_irred": 1,
        "live_armed_instances": 1,
        "setup_unprivileged": True,
        "patch_locality_guards": 1,
        "outcome": "DUP_CLOSED",
        "payout_usd": 0.0,
        "notes": "Single unread storage map MarkedEvmAccounts; depth-1 crowd attractor.",
    },
    {
        "finding_id": "HYD-SS-04-V12",
        "protocol": "hydration",
        "predicted_tier": "MOAT_UNIQUE",
        "predicted_payable": True,
        "mdl_bits": 3.3,
        "grammar_tokens": 1,
        "k_irred": 1,
        "live_armed_instances": 1,
        "setup_unprivileged": True,
        "patch_locality_guards": 1,
        "outcome": "DUP_CLOSED",
        "payout_usd": 0.0,
        "notes": "Single-line arithmetic typo (* B vs / B).",
    },
    {
        "finding_id": "ENZ-SEAM1-H1",
        "protocol": "enzymefinance",
        "predicted_tier": "MOAT_UNIQUE",
        "predicted_payable": True,
        "mdl_bits": 6.6,
        "grammar_tokens": 2,
        "k_irred": 3,
        "live_armed_instances": 1,
        "setup_unprivileged": True,
        "patch_locality_guards": 1,
        "outcome": "DUP_CLOSED",
        "payout_usd": 0.0,
        "notes": "Immunefi duplicate #95982: deep-proof (k_irred=3) yet shallow-concept (gas-grief o fee-skip) fixed by 1 gasleft() guard.",
    },
    {
        "finding_id": "ENZ-ARB-01",
        "protocol": "enzymefinance",
        "predicted_tier": "MOAT_UNIQUE",
        "predicted_payable": True,
        "mdl_bits": 14.5,
        "grammar_tokens": 4,
        "k_irred": 3,
        "live_armed_instances": 0,
        "setup_unprivileged": False,
        "patch_locality_guards": 2,
        "outcome": "UNARMED_LIVE",
        "payout_usd": 0.0,
        "notes": "Genuine algebraic non-commutativity, but 0 live-armed instances on mainnet (26 ArbitraryLoan positions, 0 armed) and privileged tranche reload.",
    },
]


class CalibrationLedger:
    """
    Persistent empirical calibration ledger (Upgrade #26).
    Tracks predictions vs outcomes and computes Beta-Binomial calibrated probabilities
    + Brier calibration error + dynamic MDL floor adjustments.
    """

    def __init__(self, path: Optional[Path] = None, seed_empirical_history: bool = True):
        self.path = Path(path) if path else DEFAULT_CALIBRATION_PATH
        self._entries: Dict[str, CalibrationEntry] = {}
        if self.path.exists():
            self._load()
        elif seed_empirical_history:
            for item in _REAL_EMPIRICAL_SEED:
                ent = CalibrationEntry(**item)
                self._entries[ent.finding_id] = ent
            self._save()

    def _load(self) -> None:
        raw = json.loads(self.path.read_text(encoding="utf-8"))
        for item in raw.get("entries", []):
            ent = CalibrationEntry(**item)
            self._entries[ent.finding_id] = ent

    def _save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "schema": "algevm.calibration_ledger.v14",
            "updated_at": time.time(),
            "entries": [asdict(e) for e in self._entries.values()],
        }
        self.path.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")

    def log_prediction(self, entry: CalibrationEntry) -> CalibrationEntry:
        self._entries[entry.finding_id] = entry
        self._save()
        return entry

    def record_outcome(
        self,
        finding_id: str,
        outcome: str,
        payout_usd: float = 0.0,
        notes: str = "",
    ) -> CalibrationEntry:
        if outcome not in VALID_OUTCOMES:
            raise ValueError(f"Invalid outcome {outcome!r}; must be in {VALID_OUTCOMES}")
        if finding_id not in self._entries:
            raise KeyError(f"Finding {finding_id!r} not in calibration ledger")
        ent = self._entries[finding_id]
        ent.outcome = outcome
        ent.payout_usd = float(payout_usd)
        if notes:
            ent.notes = notes
        self._save()
        return ent

    def entries(self) -> List[CalibrationEntry]:
        return list(self._entries.values())

    def bucket_stats(self, bucket: str) -> BucketCalibration:
        """
        Beta-Binomial posterior calibrated probabilities:
          - Prior Beta(alpha=1, beta=2) (conservative 33% prior before seeing paid wins).
          - Every DUP_CLOSED / UNARMED_LIVE / INVALID shrinks P(paid) sharply.
          - Every PAID raises P(paid).
        """
        resolved = [e for e in self._entries.values() if e.bucket_key() == bucket and e.outcome != "PENDING"]
        paid = sum(1 for e in resolved if e.outcome == "PAID")
        dup = sum(1 for e in resolved if e.outcome == "DUP_CLOSED")
        unarmed = sum(1 for e in resolved if e.outcome == "UNARMED_LIVE")
        invalid = sum(1 for e in resolved if e.outcome in ("INVALID", "INFO_ONLY"))
        n = len(resolved)

        # Prior differs only slightly: unarmed/short_grammar start skeptical once failures accumulate
        alpha_p, beta_p = (1.0, 2.0) if bucket != "long_mdl_live_unpriv" else (1.5, 1.5)
        p_paid = (paid + alpha_p) / (n + alpha_p + beta_p)

        # Uniqueness excludes UNARMED_LIVE (ARB-01 was unique, just not live-armed!)
        non_dup = sum(1 for e in resolved if e.outcome in ("PAID", "UNARMED_LIVE"))
        alpha_u, beta_u = 1.0, 1.5
        p_unique = (non_dup + alpha_u) / (n + alpha_u + beta_u)

        # Adaptive MDL floor: every DUP_CLOSED in this bucket raises the MDL floor by +2.5 bits
        base_floor = 10.0
        dup_penalty = 2.5 * dup
        recommended_floor = min(24.0, base_floor + dup_penalty)

        return BucketCalibration(
            bucket=bucket,
            resolved_count=n,
            paid_count=paid,
            dup_count=dup,
            unarmed_count=unarmed,
            invalid_count=invalid,
            calibrated_p_paid=round(p_paid, 4),
            calibrated_p_unique=round(p_unique, 4),
            recommended_mdl_floor_bits=round(recommended_floor, 2),
        )

    def calibrate_candidate(
        self,
        mdl_bits: float,
        grammar_tokens: int,
        k_irred: int,
        live_armed_instances: int,
        setup_unprivileged: bool,
        patch_locality_guards: int = 1,
    ) -> Tuple[float, float, BucketCalibration]:
        """Returns (calibrated_p_paid, calibrated_p_unique, bucket_stats)."""
        probe = CalibrationEntry(
            finding_id="_probe",
            protocol="_probe",
            predicted_tier="MOAT_UNIQUE",
            predicted_payable=True,
            mdl_bits=mdl_bits,
            grammar_tokens=grammar_tokens,
            k_irred=k_irred,
            live_armed_instances=live_armed_instances,
            setup_unprivileged=setup_unprivileged,
            patch_locality_guards=patch_locality_guards,
        )
        bstat = self.bucket_stats(probe.bucket_key())

        # Smooth logistic boost for high MDL bits above bucket floor
        mdl_margin = mdl_bits - bstat.recommended_mdl_floor_bits
        sig = 1.0 / (1.0 + math.exp(-0.35 * mdl_margin))
        # Single-guard local patch cap: if a 1-line guard fixes it, cap uniqueness probability
        patch_mult = 0.65 if patch_locality_guards <= 1 else 1.0

        cal_unique = round(min(0.99, bstat.calibrated_p_unique * (0.5 + 0.5 * sig) * patch_mult), 4)
        cal_paid = round(min(0.99, bstat.calibrated_p_paid * (0.5 + 0.5 * sig) * patch_mult), 4)
        if live_armed_instances <= 0 or not setup_unprivileged:
            cal_paid = round(min(cal_paid, 0.15), 4)
        return cal_paid, cal_unique, bstat

    def brier_score(self) -> Optional[float]:
        """Measures how honest past `predicted_payable` claims were (0.0 = perfect, 1.0 = total lie)."""
        resolved = [e for e in self._entries.values() if e.outcome != "PENDING"]
        if not resolved:
            return None
        errs = []
        for e in resolved:
            p = 0.9 if e.predicted_payable else 0.1
            y = 1.0 if e.outcome == "PAID" else 0.0
            errs.append((p - y) ** 2)
        return round(sum(errs) / len(errs), 4)
