"""Ground a payable finding's dollar figure in an executed exploit and the protocol's books.

Payability is decided by how much money is at risk, but a formula or a parametric search can
produce any number. Three rules, checked by the gate on every payable witness:

  - Executed: the claimed loss must be at most the loss measured by replaying the exploit's own
    transactions on `ConcreteEVM` (`symbolic_concrete_exact`). A number from a formula is not a loss.
  - Bounded: the claimed loss must be at most the proven conservation deficit (tracked claims minus
    assets held). Users' fully backed balances are not at risk just because they are exposed.
  - Live: an exploit that takes longer than `live_horizon_seconds` to arm (waiting for yield, a
    keeper window, a long lock) is latent, whatever its size.

A payable finding whose own receipt recorded a bit-exact replay is grounded at the loss that replay
measured, so ordinary pipeline findings need nothing extra. An agent that wants to claim any other
number must seal an `economic_grounding` receipt that points at the replay it came from.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any, Iterable, Optional

CONCRETE_REPLAY = "CONCRETE_REPLAY"
FORMULA = "FORMULA"
PARAMETRIC = "PARAMETRIC"
SOURCES = {CONCRETE_REPLAY, FORMULA, PARAMETRIC}

DEFAULT_LIVE_HORIZON_SECONDS = 3600
DEFAULT_TOLERANCE_BPS = 100

REPLAY_KINDS = {"self_verify", "prosecutor_gate", "composition", "desync_chain"}


@dataclass
class EconomicGrounding:
    """One claimed loss, in raw units of `unit`, and where the number came from."""

    finding_id: str
    finding_receipt_ids: list[str]
    claimed_loss: int
    unit: str
    source: str
    replay_receipt_id: Optional[str] = None
    conservation_deficit: Optional[int] = None
    deficit_evidence: str = ""
    arming_seconds: int = 0
    live_horizon_seconds: int = DEFAULT_LIVE_HORIZON_SECONDS
    reported_live: bool = True
    reported_severity: str = ""
    severity_floor_units: int = 0
    tolerance_bps: int = DEFAULT_TOLERANCE_BPS
    notes: str = ""

    def __post_init__(self) -> None:
        if self.source not in SOURCES:
            raise ValueError(f"source must be one of {sorted(SOURCES)}, got {self.source!r}")
        if self.claimed_loss < 0:
            raise ValueError("claimed_loss is a magnitude and cannot be negative")
        if not self.finding_receipt_ids:
            raise ValueError("an economic grounding must name the finding receipts it covers")
        if self.source == CONCRETE_REPLAY and not self.replay_receipt_id:
            raise ValueError("a CONCRETE_REPLAY grounding must name the replay receipt that measured the loss")

    def to_dict(self) -> dict[str, Any]:
        return {"schema": "algevm.economic_grounding.v1", **asdict(self)}


def measured_loss(rec: dict[str, Any]) -> Optional[int]:
    """Largest loss a receipt's bit-exact replay measured, or None if it measured nothing.

    `symbolic_concrete_exact` alone is not enough: it says the transactions replayed exactly, not that
    the reported deltas were read out of that replay. A receipt must also set `pnl_measured_from_replay`,
    which only the code that computed the deltas from the concrete EVM (or a hunter explicitly vouching
    for that) may do."""
    p = rec.get("payload") or {}
    if (
        rec.get("kind") not in REPLAY_KINDS
        or not p.get("symbolic_concrete_exact")
        or not p.get("pnl_measured_from_replay")
    ):
        return None
    deltas = [p.get("attacker_net_delta"), p.get("victim_net_delta")]
    if all(d is None for d in deltas):
        return None
    attacker, victim = (int(d or 0) for d in deltas)
    return max(attacker, -victim, 0)


def _exceeds(claimed: int, bound: int, tolerance_bps: int) -> bool:
    return claimed * 10_000 > bound * (10_000 + tolerance_bps)


def grounding_violations(
    grounding: dict[str, Any], finding: dict[str, Any], by_id: dict[str, dict[str, Any]]
) -> list[tuple[str, str]]:
    """`(code, reason)` for each rule one grounding receipt breaks for one finding."""
    fid = finding["receipt_id"]
    claimed = int(grounding.get("claimed_loss", 0))
    unit = grounding.get("unit", "")
    tol = int(grounding.get("tolerance_bps", DEFAULT_TOLERANCE_BPS))
    out: list[tuple[str, str]] = []

    if grounding.get("source") != CONCRETE_REPLAY:
        out.append((
            "V14_UNGROUNDED_IMPACT",
            f"{fid} claims a loss of {claimed} {unit} from a {grounding.get('source')} source. Replay the exploit "
            "on ConcreteEVM and claim what the replay measured.",
        ))
    else:
        replay = by_id.get(str(grounding.get("replay_receipt_id")))
        measured = measured_loss(replay) if replay is not None else None
        if measured is None:
            out.append((
                "V14_UNGROUNDED_IMPACT",
                f"{fid} points its {claimed} {unit} loss at replay {grounding.get('replay_receipt_id')!r}, which is "
                "missing or recorded no bit-exact measured loss.",
            ))
        elif _exceeds(claimed, measured, tol):
            out.append((
                "V14_UNGROUNDED_IMPACT",
                f"{fid} claims {claimed} {unit} but its replay measured {measured} {unit}.",
            ))

    deficit = grounding.get("conservation_deficit")
    if deficit is not None and _exceeds(claimed, int(deficit), tol):
        out.append((
            "V14_LOSS_EXCEEDS_DEFICIT",
            f"{fid} claims {claimed} {unit} at risk, but the proven conservation deficit is {int(deficit)} {unit}. "
            "Backed balances are not at risk.",
        ))

    floor = int(grounding.get("severity_floor_units", 0))
    if floor and claimed < floor:
        out.append((
            "V14_LOSS_BELOW_REPORTED_SEVERITY",
            f"{fid} is reported {grounding.get('reported_severity') or 'at this severity'} but its grounded loss "
            f"{claimed} {unit} is below that severity's floor of {floor} {unit}. Recalibrate the severity to the "
            "grounded loss.",
        ))

    arming = int(grounding.get("arming_seconds", 0))
    horizon = int(grounding.get("live_horizon_seconds", DEFAULT_LIVE_HORIZON_SECONDS))
    if grounding.get("reported_live", True) and arming > horizon:
        out.append((
            "V14_LATENT_REPORTED_LIVE",
            f"{fid} takes {arming} s to arm (live means {horizon} s or less) but is reported as live now.",
        ))
    return out


def check_run(valid: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Gate violations for payable findings whose dollar figure is not grounded."""
    from algevm.steering import is_payable_witness

    by_id = {r["receipt_id"]: r for r in valid}
    groundings = [r for r in valid if r["kind"] == "economic_grounding"]
    broken: dict[str, list[str]] = {}
    for finding in valid:
        if not is_payable_witness(finding):
            continue
        fid = finding["receipt_id"]
        own = [g for g in groundings if fid in (g["payload"].get("finding_receipt_ids") or [])]
        if not own and measured_loss(finding) is None:
            broken.setdefault("V14_UNGROUNDED_IMPACT", []).append(
                f"{fid} is payable but no bit-exact replay measured its loss. Seal `ground_economics(...)` against the "
                "replay that did."
            )
        for g in own:
            for code, reason in grounding_violations(g["payload"], finding, by_id):
                broken.setdefault(code, []).append(reason)
    return [{"code": code, "severity": "critical", "reason": " ".join(reasons)} for code, reasons in broken.items()]
