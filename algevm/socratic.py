"""Continuum V10 Cyborg Layer: Socratic Conservation-First & Dialectic Engine (`socratic.py`).

Eliminates Goodhart's Receipt Trap (where agents spam easy 1-function leaf CEGAR proofs
instead of reasoning deeply about coupled system conservation & novel attacks) WITHOUT
over-specifying or hard-coding canned bug classes!

Enforces a pure first-principles mathematical workflow BEFORE and AROUND `algevm`:
  1. `ConservationSpec` — Explicit 1-page coupled balance-sheet / conservation abstraction
     `E(S) = Backing(S) - Claims(S)` (or arbitrary multi-contract state invariant) grounded
     in real bytecode storage slots & `SymbolicTokenLedger` balances across coupled contracts.
  2. `SocraticConjecture` — Open-ended mathematical conjecture over the coupled state space
     (zero fixed bug-class menu: accepts ANY novel hypothesis — algebraic, economic, temporal,
     order-dependent, boundary, fixed-point, or cross-contract!), linked to actual `algevm`
     receipts (`cegar`, `induction`, `desync_chain`, `composition`, `nstep`, `judo`).
  3. `AssumptionChallenge` — Mandatory Socratic falsification whenever an agent claims a seam
     is "safe / closed because assumption A". Forces explicit negation of A (`!A`) and an
     attempted counter-route verified by `algevm` before any seam closure is accepted!
  4. `SocraticDialecticLedger` — Emits SHA-256-sealed `socratic` receipts into
     `<manifold_dir>/artifacts/algevm_receipts/` checked mechanically by `verify_v9_receipt_gate`
     (blocking leaf-only CEGAR Goodharting and unchallenged "safe because X" closures!).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from algevm.receipts import ReceiptLedger


VALID_SCOPES = {"system_coupled", "cross_contract", "leaf_helper"}
# Cleanliness / "no bugs" verdicts ("PROVED_SOUND", "CLEAN", "SAFE") are FORBIDDEN:
# a bounded UNSAT proves only that ONE narrow hypothesis inside ONE simplified model
# did not fire — never that a protocol or seam is clean.
FORBIDDEN_CLEANLINESS_STATUSES = {
    "PROVED_SOUND",
    "CLEAN",
    "SAFE",
    "NO_BUGS",
    "FAST_KILL_CLEAN_SEAM",
}
VALID_CONJECTURE_STATUS = {
    "OPEN",
    "REFUTED_EXPLOIT",
    "REFUTED_LATENT",
    "HYPOTHESIS_UNSAT_IN_MODEL",
    "OBSTRUCTED_NEEDS_PIVOT",
    "SUPERSEDED_BY_PIVOT",
    "UNRESOLVED_SEARCH_BOUNDARY",
}


@dataclass
class ConservationSpec:
    """1-Page Socratic Economic & State Conservation Abstraction over real bytecode slots & tokens."""

    spec_id: str
    seam_id: str
    contracts: list[str]
    backing_terms: list[str]            # Real bytecode/token backing quantities (e.g. "Token[WETH][Vault]", "slot[0](reserves)")
    liability_terms: list[str]          # Real bytecode/token claim quantities (e.g. "slot[1](totalShares)*price", "slot[2](pendingWithdrawals)")
    conservation_equation: str          # Exact mathematical relation E(S) expected to hold globally
    coupled_slots: list[str]            # Concrete slot/token coordinates across >=2 variables or contracts
    value_objective: str                # Exact adversarial extraction or freeze objective (e.g. "ΔV_att(S_0 -> S_k) > 0")
    open_stress_questions: list[str] = field(default_factory=list)  # Free-form Socratic questions (zero canned bug list!)

    def validate(self) -> list[str]:
        errs: list[str] = []
        if not self.contracts:
            errs.append("ConservationSpec must name >=1 target contract.")
        if not self.backing_terms or not self.liability_terms:
            errs.append("ConservationSpec must explicitly specify both backing_terms and liability_terms.")
        if not self.conservation_equation.strip():
            errs.append("ConservationSpec requires a non-empty conservation_equation.")
        if len(self.coupled_slots) < 2:
            errs.append("ConservationSpec must couple >=2 distinct state/token coordinates (avoid 1D leaf trivia).")
        if not self.value_objective.strip():
            errs.append("ConservationSpec requires an explicit economic/liveness value_objective.")
        if not self.open_stress_questions:
            errs.append("ConservationSpec must pose >=1 first-principles Socratic stress question before invoking solvers.")
        return errs

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": "conservation_spec",
            "spec_id": self.spec_id,
            "seam_id": self.seam_id,
            "contracts": list(self.contracts),
            "backing_terms": list(self.backing_terms),
            "liability_terms": list(self.liability_terms),
            "conservation_equation": self.conservation_equation,
            "coupled_slots": list(self.coupled_slots),
            "value_objective": self.value_objective,
            "open_stress_questions": list(self.open_stress_questions),
        }


@dataclass
class SocraticConjecture:
    """One node in an open-ended Conjecture -> algevm Verdict -> Socratic Pivot refinement tree."""

    conjecture_id: str
    spec_id: str
    scope: str                          # system_coupled | cross_contract | leaf_helper
    statement: str                      # Pure mathematical/economic conjecture (completely novel / open-ended!)
    parent_conjecture_id: str | None = None
    pivot_reason: str = ""              # If spawned from a prior UNSAT/CTI/DUST obstruction, the generalized principle
    status: str = "OPEN"
    algevm_receipt_ids: list[str] = field(default_factory=list)
    obstruction_summary: str = ""       # Exact algebraic or unsat_core obstruction observed
    targets: list[str] = field(default_factory=list)  # "Contract.fn(args)" this conjecture is about
    prediction: str = ""                # What the engine is expected to return, sealed before running it
    kill_condition: str = ""            # The result that would make the agent abandon the conjecture
    coverage: list[Any] = field(default_factory=list)  # AxisCoverage rows behind a negative verdict

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": "conjecture",
            "conjecture_id": self.conjecture_id,
            "spec_id": self.spec_id,
            "scope": self.scope,
            "statement": self.statement,
            "parent_conjecture_id": self.parent_conjecture_id,
            "pivot_reason": self.pivot_reason,
            "status": self.status,
            "algevm_receipt_ids": list(self.algevm_receipt_ids),
            "obstruction_summary": self.obstruction_summary,
            "targets": list(self.targets),
            "prediction": self.prediction,
            "kill_condition": self.kill_condition,
            "coverage": [c.to_dict() if hasattr(c, "to_dict") else dict(c) for c in self.coverage],
        }


@dataclass
class AssumptionChallenge:
    """Mandatory Socratic challenge negating any 'safe because X' claim before closing a seam."""

    challenge_id: str
    conjecture_id: str
    safe_assumption: str                # e.g. "Safe because updateIndex() calls cfmm.sync() which reverts LOCKED"
    negated_hypothesis: str             # e.g. "Does ANY external contract read unguarded view totalAssets() mid-callback?"
    attempted_counter_route: str        # Exact alternative path / multi-actor / cross-contract probe attempted
    assumption_broken: bool
    algevm_receipt_ids: list[str] = field(default_factory=list)
    verdict_notes: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": "assumption_challenge",
            "challenge_id": self.challenge_id,
            "conjecture_id": self.conjecture_id,
            "safe_assumption": self.safe_assumption,
            "negated_hypothesis": self.negated_hypothesis,
            "attempted_counter_route": self.attempted_counter_route,
            "assumption_broken": self.assumption_broken,
            "algevm_receipt_ids": list(self.algevm_receipt_ids),
            "verdict_notes": self.verdict_notes,
        }


class SocraticDialecticLedger:
    """Manages Socratic Conservation Specs, Conjecture Trees, and Assumption-Negation Challenges,
    sealing tamper-evident `socratic` receipts into the V10 manifold."""

    def __init__(self, ledger: ReceiptLedger | None = None) -> None:
        self.ledger = ledger
        self.specs: dict[str, ConservationSpec] = {}
        self.conjectures: dict[str, SocraticConjecture] = {}
        self.challenges: dict[str, AssumptionChallenge] = {}
        self.emitted_receipt_ids: list[str] = []

    def _seal(self, payload: dict[str, Any]) -> str | None:
        if self.ledger is None:
            return None
        rec = self.ledger.emit("socratic", payload)
        self.emitted_receipt_ids.append(rec["receipt_id"])
        return rec["receipt_id"]

    def register_conservation_spec(self, spec: ConservationSpec) -> str | None:
        errs = spec.validate()
        if errs:
            raise ValueError(f"Invalid Socratic ConservationSpec `{spec.spec_id}`: {'; '.join(errs)}")
        self.specs[spec.spec_id] = spec
        return self._seal(spec.to_dict())

    def propose_conjecture(
        self,
        *,
        conjecture_id: str,
        spec_id: str,
        statement: str,
        scope: str = "system_coupled",
        parent_conjecture_id: str | None = None,
        pivot_reason: str = "",
        targets: list[str] | None = None,
        prediction: str = "",
        kill_condition: str = "",
    ) -> SocraticConjecture:
        if spec_id not in self.specs:
            raise KeyError(
                f"Socratic Law violation: register ConservationSpec `{spec_id}` BEFORE proposing conjecture `{conjecture_id}`!"
            )
        if scope not in VALID_SCOPES:
            raise ValueError(f"Invalid conjecture scope {scope!r}; expected one of {sorted(VALID_SCOPES)}")
        if parent_conjecture_id is not None and parent_conjecture_id in self.conjectures:
            parent = self.conjectures[parent_conjecture_id]
            if parent.status in ("OBSTRUCTED_NEEDS_PIVOT", "HYPOTHESIS_UNSAT_IN_MODEL"):
                parent.status = "SUPERSEDED_BY_PIVOT"
        conj = SocraticConjecture(
            conjecture_id=conjecture_id,
            spec_id=spec_id,
            scope=scope,
            statement=statement,
            parent_conjecture_id=parent_conjecture_id,
            pivot_reason=pivot_reason,
            status="OPEN",
            targets=sorted(set(targets or [])),
            prediction=prediction.strip(),
            kill_condition=kill_condition.strip(),
        )
        self.conjectures[conjecture_id] = conj
        self._seal(conj.to_dict())
        return conj

    def record_conjecture_verdict(
        self,
        conjecture_id: str,
        *,
        status: str,
        algevm_receipt_ids: list[str],
        obstruction_summary: str = "",
        coverage: list[Any] | None = None,
    ) -> str | None:
        if conjecture_id not in self.conjectures:
            raise KeyError(f"Unknown conjecture_id {conjecture_id!r}")
        if status.upper() in FORBIDDEN_CLEANLINESS_STATUSES:
            raise ValueError(
                f"Cleanliness status {status!r} is FORBIDDEN: bounded UNSAT is a model/search limit, "
                f"NOT proof that a protocol or seam has no bugs. Use 'HYPOTHESIS_UNSAT_IN_MODEL' "
                f"(and immediately pivot via challenge_safe_assumption + child conjecture) or "
                f"'UNRESOLVED_SEARCH_BOUNDARY' with explicit unmodeled blindspots."
            )
        if status not in VALID_CONJECTURE_STATUS:
            raise ValueError(f"Invalid conjecture status {status!r}; expected one of {sorted(VALID_CONJECTURE_STATUS)}")
        if status == "UNRESOLVED_SEARCH_BOUNDARY" and not obstruction_summary.strip():
            raise ValueError(
                "UNRESOLVED_SEARCH_BOUNDARY requires a non-empty `obstruction_summary` stating the exact "
                "model bounds, unmodeled external dependencies, and untested couplings."
            )
        conj = self.conjectures[conjecture_id]
        conj.status = status
        conj.coverage = list(coverage or [])
        for rid in algevm_receipt_ids:
            if rid and rid not in conj.algevm_receipt_ids:
                conj.algevm_receipt_ids.append(rid)
        if obstruction_summary:
            conj.obstruction_summary = obstruction_summary
        return self._seal(conj.to_dict())

    def challenge_safe_assumption(
        self,
        *,
        challenge_id: str,
        conjecture_id: str,
        safe_assumption: str,
        negated_hypothesis: str,
        attempted_counter_route: str,
        assumption_broken: bool,
        algevm_receipt_ids: list[str] | None = None,
        verdict_notes: str = "",
    ) -> AssumptionChallenge:
        if conjecture_id not in self.conjectures:
            raise KeyError(f"Unknown conjecture_id {conjecture_id!r}")
        ch = AssumptionChallenge(
            challenge_id=challenge_id,
            conjecture_id=conjecture_id,
            safe_assumption=safe_assumption,
            negated_hypothesis=negated_hypothesis,
            attempted_counter_route=attempted_counter_route,
            assumption_broken=assumption_broken,
            algevm_receipt_ids=list(algevm_receipt_ids or []),
            verdict_notes=verdict_notes,
        )
        self.challenges[challenge_id] = ch
        self._seal(ch.to_dict())
        return ch
