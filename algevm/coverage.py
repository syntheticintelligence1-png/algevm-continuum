"""What a negative verdict actually looked at (`coverage.py`).

"Not armed", "UNSAT" and "no trigger" only hold for the states that were sampled. Every absence
therefore carries a row per registered axis. An axis nobody varied is named, and downgrades the
absence to `UNDERSAMPLED`. Even full coverage means `ABSENT_IN_SAMPLED_SCOPE`, never "safe": the
registry holds the axes we know about, not every axis that exists.

Limit: sample counts and `total` can be declared by the caller. `basis` records where they came
from, but nothing here re-derives them.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable, Optional

UNDERSAMPLED = "UNDERSAMPLED"
ABSENT_IN_SCOPE = "ABSENT_IN_SAMPLED_SCOPE"

AXES: dict[str, str] = {
    "time": "Was the condition checked over history, not at one block?",
    "instance": "Was every deployed instance read?",
    "item": "Was every token, market or position inside each instance read?",
    "caller": "Was every caller role and account state tried, including after permissionless setup?",
    "market": "Were price and liquidity moved across their reachable range?",
    "ordering": "Were transaction order, callbacks and same-block sequences varied?",
    "chain": "Was every chain with a deployment read?",
}

BUILTIN_AXES = frozenset(AXES)

# Verdicts that report something was not found, not reachable, or not worth pursuing.
NEGATIVE_VERDICTS = frozenset({
    "ACYCLIC_NO_CYCLES", "ALL_KILLED_STAGE0", "ARMING_UNDERSAMPLED", "BATTLE_TESTED_INDUCTIVE",
    "BOUNDED_BOX_SAFE", "BOUNDED_DUST", "BYTECODE_FAITHFUL", "DUST", "DUST_CEILING_PROVED",
    "EQUIVALENT_PROVED", "HYPOTHESIS_UNSAT_IN_MODEL", "INDUCTIVELY_PROVED",
    "INDUCTIVELY_SAFE_UNBOUNDED", "INFEASIBLE_REGION", "INFEASIBLE_TRACE", "INVARIANT_UNBREAKABLE",
    "KILL_ADMIN_ONLY", "KILL_OZ_BOILERPLATE", "KILL_PURE_1D_MONOTONE", "KILL_ZERO_STATE_MUTATION",
    "LYAPUNOV_CERTIFIED_IMPOSSIBLE", "NOT_LIVE", "NO_CANDIDATE_CHAIN", "NO_DEADLOCK_FOUND",
    "NO_GO_PAUSED_OR_DUST", "NO_TRIGGER_IN_TESTED_SHOCK", "OBSTRUCTED_NEEDS_PIVOT",
    "PARTIAL_PATH_PROVED", "PRIVILEGED_SETUP_ONLY", "PROVED_SAFE_ZERO_LEAK", "RECOVERY_EXISTS",
    "REFUTED_LATENT", "SOUND_NO_ANOMALY", "SPEC_IMPL_EQUIVALENT", "SPURIOUS_BENIGN_VIOLATION",
    "STABLE", "UNARMABLE_IN_BOX", "UNARMED_ACROSS_REGION", "UNPATCHED_NOT_SAT",
    "UNREACHABLE_AT_K_STRENGTHEN_LEMMA", "UNRESOLVED_SEARCH_BOUNDARY", "UNSAT_CERTIFIED",
    "UNSAT_PROOF_JUDO", "WAVE2_BOUNDED_EXHAUSTED", "ZERO_LEAK", "ZERO_LEAK_SELF_CORRECTED",
    "ZERO_LIVE_ARMED_LATENT",
})


# Payability gates build these names dynamically.
NEGATIVE_PREFIXES = ("KILLED_", "HELD_")


def is_negative(verdict: Any) -> bool:
    return isinstance(verdict, str) and (
        verdict.upper() in NEGATIVE_VERDICTS or verdict.upper().startswith(NEGATIVE_PREFIXES)
    )


def register_axis(name: str, question: str) -> None:
    """Add a way the exploit condition can vary. Later negative verdicts must account for it."""
    if not name.strip() or not question.strip():
        raise ValueError("an axis needs a name and a question")
    AXES[name] = question


@dataclass(frozen=True)
class AxisCoverage:
    """How far one axis was varied. An axis that does not apply is `sampled=1, total=1` with a basis."""

    axis: str
    sampled: int
    total: Optional[int] = None  # population size; None means nobody established it
    exhaustive: bool = False     # quantified symbolically, or swept over its full reachable range
    basis: str = ""              # receipt id, log query or reason the numbers are right

    @property
    def covered(self) -> bool:
        if not self.basis.strip() or self.sampled < 1:
            return False
        return self.exhaustive or (self.total is not None and self.total >= 1 and self.sampled >= self.total)

    def to_dict(self) -> dict[str, Any]:
        return {"axis": self.axis, "sampled": self.sampled, "total": self.total,
                "exhaustive": self.exhaustive, "basis": self.basis, "covered": self.covered}


def _row(raw: AxisCoverage | dict[str, Any]) -> AxisCoverage:
    if isinstance(raw, AxisCoverage):
        return raw
    total = raw.get("total")
    return AxisCoverage(str(raw["axis"]), int(raw.get("sampled", 0)), None if total is None else int(total),
                        raw.get("exhaustive") is True, str(raw.get("basis") or ""))


def describe(rows: Iterable[AxisCoverage | dict[str, Any]] = ()) -> dict[str, Any]:
    """Scope of an absence over every registered axis. Undeclared axes count as unsampled."""
    by_axis = {name: AxisCoverage(name, 0) for name in AXES}
    for raw in rows:
        row = _row(raw)
        if row.axis not in AXES:
            raise ValueError(f"unknown axis {row.axis!r}; call register_axis first")
        by_axis[row.axis] = row
    unsampled = [name for name, row in by_axis.items() if not row.covered]
    return {
        "scope": UNDERSAMPLED if unsampled else ABSENT_IN_SCOPE,
        "unsampled_axes": unsampled,
        "axes": [row.to_dict() for row in by_axis.values()],
    }


def negative_verdicts(payload: Any) -> set[str]:
    """Every negative status or verdict in a payload, including nested ones."""
    found: set[str] = set()
    stack = [payload]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            for key, val in node.items():
                if key in ("status", "verdict", "classification") and is_negative(val):
                    found.add(val.upper())
                elif isinstance(val, (dict, list)):
                    stack.append(val)
        elif isinstance(node, list):
            stack.extend(node)
    return found


def attach(payload: dict[str, Any]) -> dict[str, Any]:
    """Scope a payload that reports an absence; leave any other payload alone."""
    if not negative_verdicts(payload):
        return payload
    declared = payload.get("coverage") or []
    rows = declared.get("axes", []) if isinstance(declared, dict) else declared
    return {**payload, "coverage": describe(rows)}


def coverage_violations(receipts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Absences whose recorded scope is missing or claims more than its own rows support."""
    bad: list[str] = []
    for rec in receipts:
        payload = rec["payload"]
        if not negative_verdicts(payload):
            continue
        cov = payload.get("coverage")
        try:
            # Only built-in axes are required: receipts cannot be resealed when an axis is registered later.
            rows = [_row(raw) for raw in cov["axes"]]
            missing = (BUILTIN_AXES - {r.axis for r in rows}) | {r.axis for r in rows if not r.covered}
            ok = missing <= set(cov["unsampled_axes"]) and (not missing or cov["scope"] == UNDERSAMPLED)
        except (KeyError, TypeError, ValueError):
            ok = False
        if not ok:
            bad.append(rec["receipt_id"])
    if not bad:
        return []
    return [{
        "code": "V14_UNSCOPED_ABSENCE",
        "severity": "critical",
        "reason": f"Negative verdict(s) {sorted(bad)} do not state which axes they left unsampled.",
    }]


def undersampled_receipts(receipts: list[dict[str, Any]]) -> dict[str, list[str]]:
    """Unsampled axis -> receipts whose absence claim does not cover it."""
    out: dict[str, list[str]] = {}
    for rec in receipts:
        cov = rec["payload"].get("coverage")
        if negative_verdicts(rec["payload"]) and isinstance(cov, dict):
            named = {row.get("axis") for row in cov.get("axes") or [] if isinstance(row, dict)}
            for axis in [*(cov.get("unsampled_axes") or []), *(a for a in AXES if a not in named | BUILTIN_AXES)]:
                out.setdefault(axis, []).append(rec["receipt_id"])
    return out
