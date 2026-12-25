"""Agent-steering gate: checks that a worker directed the search instead of only running it.

The other receipt gates check that the machinery ran. This one compares receipts with each
other to check the order and links of the reasoning trajectory:

  1. discovery ran before the first conjecture;
  2. each seam mathematician sealed a conjecture whose target functions were really lifted and
     are not all contained in one engine anomaly;
  3. that conjecture carried a prediction and kill condition, was not edited afterwards, and was
     closed with solver/EVM evidence produced after it was posed;
  4. every payable witness is cited by a conjecture that predates it.

Limits: this cannot tell whether a statement is insightful, whether an agent read Solidity
first, or whether cited evidence is relevant to the statement. Receipts are hashed, not signed,
so an agent that writes receipt files by hand can forge them.
"""

from __future__ import annotations

from typing import Any

EVIDENCE_KINDS = {
    "cegar", "induction", "nstep", "judo", "composition", "desync_chain", "self_verify",
    "stoichiometry", "egraph", "chc_spacer", "tropical_accel", "farkas_cliff", "diff_calculus",
    "forge_poc", "shock_probe", "readonly_reentrancy", "compositional_leak", "spec_diff_oracle",
    "parametric_arming", "patch_self_play", "wave2_composition",
}
CLOSED_STATUSES = {
    "REFUTED_EXPLOIT",
    "REFUTED_LATENT",
    "HYPOTHESIS_UNSAT_IN_MODEL",
    "OBSTRUCTED_NEEDS_PIVOT",
    "SUPERSEDED_BY_PIVOT",
    "UNRESOLVED_SEARCH_BOUNDARY",
}
BREACH_STATUSES = {"REFUTED_EXPLOIT", "REFUTED_LATENT"}
NON_BREACH_CLOSED_STATUSES = {
    "HYPOTHESIS_UNSAT_IN_MODEL",
    "OBSTRUCTED_NEEDS_PIVOT",
    "SUPERSEDED_BY_PIVOT",
    "UNRESOLVED_SEARCH_BOUNDARY",
}
FORBIDDEN_CLEAN_STATUSES = {"PROVED_SOUND", "CLEAN", "SAFE", "NO_BUGS", "FAST_KILL_CLEAN_SEAM"}
_COMMITTED_FIELDS = ("statement", "targets", "prediction", "kill_condition")


def qualified_function(contract: str, signature: str) -> str:
    return signature if signature.split("(", 1)[0].count(".") else f"{contract}.{signature}"


def is_payable_witness(rec: dict[str, Any]) -> bool:
    return (
        rec["kind"] in ("composition", "desync_chain", "self_verify")
        and rec["payload"].get("status") in ("WITNESS_VERIFIED", "CHAIN_SYNTHESIZED", "SELF_VERIFIED_PAYABLE")
        and bool(rec["payload"].get("payability_passed", False))
    )


def steering_violations(
    valid: list[dict[str, Any]],
    *,
    require_wave2_selfplay: bool = False,
) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []

    def block(code: str, reason: str) -> None:
        out.append({"code": code, "severity": "critical", "reason": reason})

    by_id = {r["receipt_id"]: r for r in valid}
    discoveries = [r for r in valid if r["kind"] == "engine_discovery"]
    anomaly_sets = [set(fns) for r in discoveries for fns in r["payload"].get("anomaly_function_sets") or []]
    lifted = {
        qualified_function(r["payload"].get("contract", ""), r["payload"].get("signature", ""))
        for r in valid
        if r["kind"] == "lift" and int(r["payload"].get("success_paths", 0)) > 0
    }

    # Conjecture ids are only unique within one agent's ledger.
    history: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for r in sorted(valid, key=lambda r: r["timestamp_utc"]):
        if r["kind"] == "socratic" and r["payload"].get("kind") == "conjecture":
            history.setdefault((r["agent_id"], str(r["payload"].get("conjecture_id", ""))), []).append(r)

    if not discoveries:
        block("V14_NO_ENGINE_DISCOVERY", "No engine_discovery receipt: the run did not start from the engine.")
    elif history:
        started = min(r["timestamp_utc"] for r in discoveries)
        early = sorted(cid for (_, cid), h in history.items() if h[0]["timestamp_utc"] < started)
        if early:
            block("V14_CONJECTURE_BEFORE_ENGINE", f"Conjecture(s) {early} were posed before discovery ran.")

    # Block any cleanliness / "no bugs" / PROVED_SOUND / fast_kill receipts outright
    bad_clean_receipts = sorted(
        r["receipt_id"]
        for r in valid
        if r.get("kind") == "fast_kill"
        or str(r.get("payload", {}).get("verdict", "")).upper() == "FAST_KILL_CLEAN_SEAM"
        or (
            r.get("kind") == "socratic"
            and r.get("payload", {}).get("kind") == "conjecture"
            and str(r.get("payload", {}).get("status", "")).upper() in FORBIDDEN_CLEAN_STATUSES
        )
    )
    if bad_clean_receipts:
        block(
            "V14_CLEANLINESS_CLAIM_FORBIDDEN",
            f"Cleanliness/soundness claim(s) {bad_clean_receipts} are forbidden. "
            "Bounded UNSAT proves only a limit of your model/hypothesis, never that a protocol is clean.",
        )

    steering_agents: set[str] = set()
    breaching_agents: set[str] = set()
    steered_conj_by_agent: dict[str, list[dict[str, Any]]] = {}
    challenged_by_agent: dict[str, set[str]] = {}
    for r in valid:
        if r.get("kind") == "socratic" and r.get("payload", {}).get("kind") == "assumption_challenge":
            challenged_by_agent.setdefault(r["agent_id"], set()).add(str(r["payload"].get("conjecture_id", "")))

    cited_before: set[str] = set()
    for (agent, cid), h in history.items():
        born, first, last = h[0]["timestamp_utc"], h[0]["payload"], h[-1]["payload"]
        if any(r["payload"].get(f) != first.get(f) for r in h[1:] for f in _COMMITTED_FIELDS):
            block("V14_CONJECTURE_REWRITTEN", f"Conjecture {cid} ({agent}) changed after it was sealed.")
            continue
        cited = [by_id[i] for i in last.get("algevm_receipt_ids") or [] if i in by_id]
        later = [r for r in cited if r["kind"] in EVIDENCE_KINDS and r["timestamp_utc"] > born]
        cited_before |= {r["receipt_id"] for r in later}
        targets = set(first.get("targets") or [])
        if (
            targets
            and targets <= lifted
            and not any(targets <= s for s in anomaly_sets)
            and first.get("prediction")
            and first.get("kill_condition")
            and last.get("status") in CLOSED_STATUSES
            and any(r["agent_id"] == agent for r in later)
        ):
            steering_agents.add(agent)
            steered_conj_by_agent.setdefault(agent, []).append(last)
            if last.get("status") in BREACH_STATUSES:
                breaching_agents.add(agent)

    workers = {r["agent_id"] for r in valid if r["role"] == "seam_mathematician"}
    idle = sorted(workers - steering_agents)
    if idle or not steering_agents:
        block(
            "V14_NO_STEERING",
            f"Worker(s) {idle or ['<none>']} closed no conjecture of their own. Each needs one with lifted "
            "`targets` not contained in a single engine anomaly, a `prediction`, a `kill_condition`, and a "
            "verdict citing evidence produced after it was posed.",
        )

    # Anti-laziness pivot check: a worker that finds 0 breaches cannot stop after a single
    # bounded UNSAT — it MUST challenge its safe assumption (!A) AND pivot to a follow-up conjecture!
    lazy_unsat_workers: list[str] = []
    for agent in sorted(steering_agents - breaching_agents):
        conjs = steered_conj_by_agent.get(agent, [])
        has_pivot = any(c.get("parent_conjecture_id") for c in conjs) or len(
            {tuple(sorted(c.get("targets") or [])) for c in conjs}
        ) >= 2
        has_challenge = bool(challenged_by_agent.get(agent))
        if not (has_pivot and has_challenge):
            lazy_unsat_workers.append(agent)
    if lazy_unsat_workers:
        block(
            "V14_LAZY_UNSAT_WITHOUT_PIVOT",
            f"Worker(s) {lazy_unsat_workers} exited with 0 breaches after bounded UNSAT without both "
            "negating their blocking assumption (`challenge_safe_assumption`) AND pivoting to a wider/deeper "
            "follow-up conjecture. Bounded UNSAT is a model/search failure, not protocol cleanliness.",
        )

    orphans = sorted(r["receipt_id"] for r in valid if is_payable_witness(r) and r["receipt_id"] not in cited_before)
    if orphans:
        block("V14_FINDING_WITHOUT_CONJECTURE", f"Payable witness(es) {orphans} are not cited by a conjecture posed before them.")

    # V14.2 Receipt-Backed MDL check: NO `novelty_audit` receipt may claim `MOAT_UNIQUE`
    # on unbacked math string claims or missing/unverified solver receipts!
    unbacked_mdl: list[str] = []
    for r in valid:
        if r.get("kind") != "novelty_audit":
            continue
        p = r.get("payload") or {}
        claims_moat = (str(p.get("tier", "")) == "MOAT_UNIQUE") or bool(p.get("is_moat_unique", False))
        if not claims_moat:
            continue
        is_mdl_v14 = (p.get("mdl_schema") == "algevm.mdl_novelty.v14_2") or ("receipt_backed" in p) or ("unbacked_math_claims" in p)
        if not is_mdl_v14:
            continue
        unbacked_list = list(p.get("unbacked_math_claims") or [])
        verified_map = p.get("verified_math_receipts") if isinstance(p.get("verified_math_receipts"), dict) else {}
        missing_refs = [rid for rid in verified_map.values() if str(rid) not in by_id]
        if unbacked_list or (not bool(p.get("receipt_backed", False))) or (not verified_map) or missing_refs:
            unbacked_mdl.append(
                f"{r['receipt_id']} (receipt_backed={p.get('receipt_backed')}, "
                f"unbacked={unbacked_list}, verified={len(verified_map)}, missing_refs={missing_refs})"
            )
    if unbacked_mdl:
        block(
            "V14_UNBACKED_MDL_MATH_CLAIM",
            f"MDL novelty receipt(s) {unbacked_mdl} claimed `MOAT_UNIQUE` without valid SHA-256 solver receipts "
            "backing every claimed mathematical component. Use `MDLNoveltyGate.evaluate_from_receipts(...)`.",
        )

    # V14.2 Optional Wave-2 Compositional Self-Play Gate
    if require_wave2_selfplay:
        w2_recs = [
            r
            for r in valid
            if (
                r.get("kind") == "patch_self_play"
                and bool((r.get("payload") or {}).get("vacuity_checked", False))
            )
            or (
                r.get("kind") == "wave2_composition"
                and bool(
                    (r.get("payload") or {}).get("prior_receipt_ids")
                    or (r.get("payload") or {}).get("contributing_lemmas")
                )
            )
        ]
        if not w2_recs:
            block(
                "V14_WAVE2_SELFPLAY_MISSING",
                "Wave-2 Compositional Self-Play gate enabled (`--require-wave2`) but zero verified "
                "`patch_self_play` (vacuity_checked=True) or `wave2_composition` (citing prior Wave-1 receipts/lemmas) "
                "receipts exist on disk.",
            )
    return out
