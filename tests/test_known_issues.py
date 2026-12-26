"""Regression: a tBTC finding was stamped MOAT_UNIQUE although an auditor had already published it."""

import json

import pytest

from algevm.cegar_reducer import NeuroSymbolicSession
from algevm.cli import main
from algevm.known_issues import KnownIssue, add_source, audit, fetch_github, load_corpus, match, parse_report
from algevm.receipts import ReceiptLedger, load_and_verify_receipts, verify_v9_receipt_gate

PR = "https://github.com/threshold-network/tbtc-v2/pull/1003"
# Condensed from the public commit messages of that PR.
COMMITS = {
    "TOB-TBTCACEXT-60": "Moved-funds sweep target wallets are validated as Live only when the commitment is submitted, "
        "not when the moved-funds sweep request is registered. If a target wallet enters Closing or Closed before its "
        "sweep completes, the request became stuck: the sweep path accepts only Live or MovingFunds, and "
        "notifyWalletMovedFundsSweepTimeout rejected Closing and Closed.",
    "TOB-TBTCACEXT-37": "finalizeWalletClosing transitioned a wallet from Closing to Closed without checking for "
        "unresolved fraud challenges. notifyWalletClosingPeriodElapsed and submitFraudChallenge are permissionless, "
        "so the challenger's ETH deposit is stranded.",
    "TOB-TBTCACEXT-23": "The Sui TBTC mint function accepted any MinterCap and never checked the minters list. "
        "remove_minter cannot destroy a MinterCap that was already issued, so a removed minter could keep minting.",
    "TOB-TBTCACEXT-30": "setVaultStatus and rotateMigrationDebtVault only rejected vaults with outstanding migration "
        "debt, not optimistic minting debt, so a vault could be untrusted while depositors still owed it.",
}
FINDING = (
    "A pending moved-funds sweep is frozen when its target wallet enters Closing. finalizeWalletClosing deletes the "
    "keys once notifyWalletClosingPeriodElapsed runs, and notifyWalletMovedFundsSweepTimeout reverts for a wallet in "
    "Closing or Closed. Disjoint from TOB-TBTCACEXT-23 and TOB-TBTCACEXT-30."
)
IN_OTHER_WORDS = (
    "BTC sent to a wallet that has started closing can never be swept: the sweep request needs a live wallet, "
    "and its timeout is rejected once the target wallet is closed, so the request is stuck."
)
UNRELATED = "Kicking an auction with one wei blocks the keeper's kick for a day because the auction has no minimum lot size."
ISSUES = [KnownIssue(k, v, PR) for k, v in COMMITS.items()]


def ids(rows):
    return [m["issue_id"] for m in rows]


def test_finds_the_published_issue_the_report_missed():
    assert ids(match([FINDING], ISSUES)) == ["TOB-TBTCACEXT-60", "TOB-TBTCACEXT-37"]
    assert ids(match([IN_OTHER_WORDS], ISSUES)) == ["TOB-TBTCACEXT-60"]
    assert match([UNRELATED], ISSUES) == []


def test_wording_split_over_several_pieces_adds_up():
    pieces = [w for w in COMMITS["TOB-TBTCACEXT-60"].split() if w.islower() and match([w], ISSUES) == []]
    assert ids(match(pieces, ISSUES)) == ["TOB-TBTCACEXT-60"]


def test_naming_an_issue_does_not_exempt_it_from_matching():
    assert "TOB-TBTCACEXT-60" in ids(match([IN_OTHER_WORDS + " Disjoint from TOB-TBTCACEXT-60."], ISSUES))


def witness(tmp_path, kind="self_verify", agent="m1", **extra):
    payload = {"status": "SELF_VERIFIED_PAYABLE", "payability_passed": True} if kind == "self_verify" else {"tier": "MOAT_UNIQUE"}
    return ReceiptLedger(tmp_path, agent_id=agent).emit(kind, {**payload, **extra})["receipt_id"]


def check(tmp_path, receipt_id, *, description=FINDING, role="seam_mathematician", agent="m1", rulings=None):
    valid, _ = load_and_verify_receipts(tmp_path)
    payload = audit(tmp_path, valid, finding_id="F", description=description, finding_receipt_ids=[receipt_id], rulings=rulings)
    ReceiptLedger(tmp_path, role=role, agent_id=agent).emit("known_issue_audit", payload)
    return payload


def gate(tmp_path):
    rep = verify_v9_receipt_gate(tmp_path, require_v14_steering=True)
    return {v["code"] for v in rep.violations if v["code"].startswith("V14_KNOWN")}, rep.known_duplicates


@pytest.mark.parametrize("kind", ["self_verify", "novelty_audit"])
def test_finding_needs_a_corpus_and_an_audit(tmp_path, kind):
    rid = witness(tmp_path, kind)
    assert gate(tmp_path)[0] == {"V14_KNOWN_ISSUES_NOT_CHECKED"}
    with pytest.raises(ValueError):
        check(tmp_path, rid)
    add_source(tmp_path, PR, ISSUES)
    assert gate(tmp_path)[0] == {"V14_KNOWN_ISSUES_NOT_CHECKED"}
    check(tmp_path, rid, description=UNRELATED)
    assert gate(tmp_path) == (set(), {})


BOTH = ("TOB-TBTCACEXT-60", "TOB-TBTCACEXT-37")


@pytest.mark.parametrize("role,agent,outcome,codes,dups", [
    ("red_team_breaker", "c1", "DUPLICATE", set(), sorted(BOTH)),
    ("red_team_breaker", "c1", "DISTINCT", set(), None),
    ("red_team_breaker", "m1", "DISTINCT", {"V14_KNOWN_ISSUE_UNRESOLVED"}, None),    # certifies its own finding
    ("seam_mathematician", "c1", "DISTINCT", {"V14_KNOWN_ISSUE_UNRESOLVED"}, None),  # not a certifier
])
def test_only_an_independent_certifier_can_rule(tmp_path, role, agent, outcome, codes, dups):
    add_source(tmp_path, PR, ISSUES)
    rid = witness(tmp_path)
    check(tmp_path, rid)
    assert gate(tmp_path)[0] == {"V14_KNOWN_ISSUE_UNRESOLVED"}
    check(tmp_path, rid, role=role, agent=agent, rulings={i: (outcome, "read both") for i in BOTH})
    assert gate(tmp_path) == (codes, {rid: dups} if dups else {})


def test_one_distinct_ruling_does_not_clear_the_other_match(tmp_path):
    add_source(tmp_path, PR, ISSUES)
    rid = witness(tmp_path)
    check(tmp_path, rid, role="red_team_breaker", agent="c1", rulings={BOTH[1]: ("DISTINCT", "fraud only")})
    assert gate(tmp_path)[0] == {"V14_KNOWN_ISSUE_UNRESOLVED"}


def test_vague_description_cannot_hide_what_the_run_sealed(tmp_path):
    add_source(tmp_path, PR, ISSUES)
    rid = witness(tmp_path, note=FINDING)
    check(tmp_path, rid, description="accounting bug")
    assert gate(tmp_path)[0] == {"V14_KNOWN_ISSUE_UNRESOLVED"}


def test_gate_keeps_evidence_from_every_cited_receipt(tmp_path):
    add_source(tmp_path, PR, ISSUES)
    rid, other = witness(tmp_path), witness(tmp_path, note=FINDING)
    valid, _ = load_and_verify_receipts(tmp_path)
    led = ReceiptLedger(tmp_path, agent_id="m1")
    led.emit("known_issue_audit", audit(
        tmp_path, valid, finding_id="F", description="accounting bug", finding_receipt_ids=[rid, other]))
    check(tmp_path, rid, description=UNRELATED * 50)
    rep = verify_v9_receipt_gate(tmp_path, require_v14_steering=True)
    reason = next(v["reason"] for v in rep.violations if v["code"] == "V14_KNOWN_ISSUE_UNRESOLVED")
    assert rid in reason and other in reason


def test_long_receipt_cannot_drown_out_a_wording_match(tmp_path):
    add_source(tmp_path, PR, ISSUES)
    padding = " ".join(f"{a}{b}{c}{d}word" for a in "bcdf" for b in "aeio" for c in "klmn" for d in "prst")
    rid, novelty = witness(tmp_path, note=IN_OTHER_WORDS), witness(tmp_path, "novelty_audit", note=padding)
    assert match(["\n".join([IN_OTHER_WORDS, padding])], ISSUES) == []
    valid, _ = load_and_verify_receipts(tmp_path)
    payload = audit(tmp_path, valid, finding_id="F", description="accounting bug", finding_receipt_ids=[rid, novelty])
    assert ids(payload["matches"]) == ["TOB-TBTCACEXT-60"]
    ReceiptLedger(tmp_path, agent_id="m1").emit("known_issue_audit", payload)
    assert gate(tmp_path)[0] == {"V14_KNOWN_ISSUE_UNRESOLVED"}


def test_source_loaded_after_the_audit_reopens_it(tmp_path):
    add_source(tmp_path, "empty list", [])
    rid = witness(tmp_path)
    assert check(tmp_path, rid)["result"] == "NO_MATCH_IN_CORPUS"
    assert gate(tmp_path)[0] == set()
    add_source(tmp_path, PR, ISSUES)
    assert gate(tmp_path)[0] == {"V14_KNOWN_ISSUE_UNRESOLVED"}


@pytest.mark.parametrize("source", [PR, "another audit"])  # the source is reloaded, or a second one reuses the ID
@pytest.mark.parametrize("outcome", ["DISTINCT", "DUPLICATE"])
def test_ruling_covers_only_the_text_that_was_read(tmp_path, source, outcome):
    add_source(tmp_path, PR, ISSUES[:1])
    rid = witness(tmp_path)
    check(tmp_path, rid, role="red_team_breaker", agent="c1", rulings={BOTH[0]: (outcome, "read it")})
    assert gate(tmp_path)[0] == set()
    add_source(tmp_path, source, [KnownIssue(BOTH[0], COMMITS[BOTH[1]], source)])
    codes, dups = gate(tmp_path)
    still_ruled = outcome == "DUPLICATE" and source != PR
    assert codes == (set() if still_ruled else {"V14_KNOWN_ISSUE_UNRESOLVED"})
    assert dups == ({rid: [BOTH[0]]} if still_ruled else {})


def test_bad_rulings_are_rejected(tmp_path):
    add_source(tmp_path, PR, ISSUES)
    rid = witness(tmp_path)
    for rulings in ({BOTH[0]: ("DISTINCT", " ")}, {BOTH[0]: ("SAFE", "x")}, {"TOB-TBTCACEXT-23": ("DISTINCT", "x")}):
        with pytest.raises(ValueError):
            check(tmp_path, rid, rulings=rulings)


def test_reads_tagged_commits_and_falls_back_to_the_body():
    commits = [{"commit": {"message": f"fix(bridge): {k} — title\n\n{v}"}} for k, v in COMMITS.items()]
    commits += [commits[0], {"commit": {"message": "chore: format"}}]
    got = fetch_github(PR, get=lambda url: commits)
    assert [i.issue_id for i in got] == list(COMMITS)
    plain = fetch_github("https://github.com/o/r/issues/9", get=lambda url: {"title": "Bug", "body": None})
    assert plain == [KnownIssue("o/r#9", "Bug\n", "https://github.com/o/r/issues/9")]
    with pytest.raises(ValueError):
        fetch_github("https://example.com/o/r/issues/9")


def test_report_splits_on_headers_not_cross_references():
    text = "intro\n## TOB-ACME-1 — Stuck funds\nSee TOB-ACME-2 for the fix.\nFinding ID: TOB-ACME-2\nOther bug\n"
    got = parse_report(text, "a.txt")
    assert [i.issue_id for i in got] == ["TOB-ACME-1", "TOB-ACME-2"]
    assert "See TOB-ACME-2" in got[0].text
    with pytest.raises(ValueError):
        parse_report("no ids here", "b.txt")


@pytest.mark.parametrize("head", [
    "**Finding ID:** TOB-ACME-2", "**Finding ID**: `TOB-ACME-2`", "| Finding ID | TOB-ACME-2 |", "Finding ID\nTOB-ACME-2",
    "### [TOB-ACME-2] Other bug", "- **TOB-ACME-2**", "## tob-acme-2 Other bug",
])
def test_report_accepts_formatted_labels(head):
    got = parse_report(f"# TOB-ACME-1 First\nbody\n{head}\nsecond body\n", "a.md")
    assert [i.issue_id for i in got] == ["TOB-ACME-1", "TOB-ACME-2"]


def test_numbered_file_name_does_not_start_an_issue():
    got = parse_report("# TOB-ACME-1 First\n- proof-of-concept-1.py\nrest of the finding\n", "a.md")
    assert [i.issue_id for i in got] == ["TOB-ACME-1"]
    assert "rest of the finding" in got[0].text


def test_cli_loads_sources_and_replaces_reloads(tmp_path):
    src = tmp_path / "issues.json"
    src.write_text(json.dumps([{"issue_id": "A-1", "text": "x"}]))
    args = ["known-issues", "--manifold", str(tmp_path), "--json", str(src)]
    assert main(args) == 0 and main(args) == 0
    assert [i.issue_id for i in load_corpus(tmp_path)["issues"]] == ["A-1"]
    assert main(["known-issues", "--manifold", str(tmp_path / "none")]) == 2


def test_session_audits_and_certifier_rules(tmp_path):
    add_source(tmp_path, PR, ISSUES)
    rid = witness(tmp_path)
    kw = dict(finding_id="F", description=FINDING, finding_receipt_ids=[rid])
    worker = NeuroSymbolicSession({}, manifold_dir=tmp_path, agent_id="m1", allow_empty_contracts=True)
    matches = worker.audit_known_issues(**kw)["matches"]
    assert gate(tmp_path)[0] == {"V14_KNOWN_ISSUE_UNRESOLVED"}
    certifier = NeuroSymbolicSession(
        {}, manifold_dir=tmp_path, role="red_team_breaker", agent_id="c1", allow_empty_contracts=True)
    certifier.audit_known_issues(**kw, rulings={m["issue_id"]: ("DUPLICATE", "same stuck sweep") for m in matches})
    assert gate(tmp_path) == (set(), {rid: sorted(BOTH)})
