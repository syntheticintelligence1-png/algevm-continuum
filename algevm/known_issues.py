"""Compare findings with what auditors have already published (`known_issues.py`).

A bounty rejects a duplicate however novel its maths is, and the MDL novelty score never reads
prior audits. The run therefore keeps a corpus at `<manifold>/known_issues.json`, and every
payable witness or `MOAT_UNIQUE` claim needs a `known_issue_audit` receipt computed against it.

A match means "a reviewer must read these two side by side", not "duplicate". Matching is
lexical: it compares contract and function names, then wording. It misses an issue described
with no shared names or terms, and it only knows the sources that were loaded. No match is
therefore never proof that a finding is new.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import urllib.request
from collections import Counter
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Iterable, Mapping, Optional

CORPUS_FILE = "known_issues.json"
NO_MATCH = "NO_MATCH_IN_CORPUS"
REVIEW_REQUIRED = "KNOWN_ISSUE_REVIEW_REQUIRED"

MIN_SHARED_NAMES = 2
MIN_WORDING_SIMILARITY = 0.25

_ISSUE_ID = re.compile(r"\b[A-Z][A-Z0-9]*(?:-[A-Z][A-Z0-9]*)+-\d+\b")
_NAME = re.compile(r"\b(?:[a-z]+[a-z0-9]*[A-Z]\w*|[A-Z][a-z0-9]+[A-Z]\w*|[a-z][a-z0-9]*_[a-z0-9_]+)\b")
_WORD = re.compile(r"[a-z]{4,}")


@dataclass(frozen=True)
class KnownIssue:
    issue_id: str
    text: str
    source: str

    @property
    def sha256(self) -> str:
        return hashlib.sha256(json.dumps(asdict(self), sort_keys=True).encode()).hexdigest()


def _names(text: str) -> set[str]:
    return {n.lower() for n in _NAME.findall(text)}


def _words(text: str) -> Counter[str]:
    split = re.sub(r"([a-z])([A-Z])", r"\1 \2", text).lower()
    return Counter(w[:6] for w in _WORD.findall(split))


def match(evidence: Iterable[str], issues: Iterable[KnownIssue]) -> list[dict[str, Any]]:
    """Issues a reviewer must compare with a finding, closest first.

    Names are pooled over all the evidence. Wording is scored for each piece and for all of them
    together, and the best score counts: unrelated text cannot dilute a match, and a description
    split over several pieces still adds up.
    """
    evidence = list(evidence)
    issues = list(issues)
    names = [_names(i.text) for i in issues]
    words = [_words(i.text) for i in issues]
    df = Counter(w for doc in words for w in doc)

    def vector(doc: Counter[str]) -> dict[str, float]:
        return {w: (1 + math.log(c)) * math.log(1 + (len(issues) + 1) / (df[w] + 1)) for w, c in doc.items()}

    def cosine(a: dict[str, float], b: dict[str, float]) -> float:
        norm = math.sqrt(sum(v * v for v in a.values()) * sum(v * v for v in b.values()))
        return sum(v * b.get(w, 0.0) for w, v in a.items()) / norm if norm else 0.0

    combined = "\n".join(evidence)
    target_names = _names(combined)
    targets = [vector(_words(text)) for text in [*evidence, combined]]
    out = []
    for issue, own_names, own_words in zip(issues, names, words):
        shared = sorted(own_names & target_names)
        vec = vector(own_words)
        wording = max((cosine(vec, t) for t in targets), default=0.0)
        if len(shared) >= MIN_SHARED_NAMES or wording >= MIN_WORDING_SIMILARITY:
            out.append({
                "issue_id": issue.issue_id,
                "issue_sha256": issue.sha256,
                "source": issue.source,
                "shared_names": shared,
                "name_overlap": round(len(shared) / len(own_names), 3) if own_names else 0.0,
                "wording_similarity": round(wording, 3),
            })
    return sorted(out, key=lambda m: (-m["name_overlap"] - m["wording_similarity"], m["issue_id"]))


# ---- corpus ----

def corpus_path(manifold_dir: str | Path) -> Path:
    base = Path(manifold_dir)
    return (base.parent.parent if base.name == "algevm_receipts" else base) / CORPUS_FILE


def load_corpus(manifold_dir: str | Path) -> Optional[dict[str, Any]]:
    """`{"sources": [...], "issues": [KnownIssue, ...]}`, or None if nobody loaded a source."""
    path = corpus_path(manifold_dir)
    if not path.exists():
        return None
    raw = json.loads(path.read_text(encoding="utf-8"))
    return {"sources": list(raw["sources"]), "issues": [KnownIssue(**i) for i in raw["issues"]]}


def add_source(manifold_dir: str | Path, source: str, issues: Iterable[KnownIssue]) -> dict[str, Any]:
    """Add one source to the run's corpus, replacing an earlier load of the same source.

    A source that lists no issues is recorded too: it was read, and it was empty.
    """
    if not source.strip():
        raise ValueError("a corpus source needs a URL or file name")
    old = load_corpus(manifold_dir) or {"sources": [], "issues": []}
    corpus = {
        "sources": sorted({*old["sources"], source}),
        "issues": [i for i in old["issues"] if i.source != source] + list(issues),
    }
    path = corpus_path(manifold_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    tmp.write_text(
        json.dumps({"sources": corpus["sources"], "issues": [asdict(i) for i in corpus["issues"]]}, indent=2),
        encoding="utf-8",
    )
    os.replace(tmp, path)
    return corpus


def parse_report(text: str, source: str) -> list[KnownIssue]:
    """Split audit text into issues at each line that begins with an ID such as `TOB-ACME-7`.

    Leading Markdown and a `Finding ID:` label are allowed. IDs inside a sentence are cross
    references and stay in the issue that mentions them. A lowercase ID counts only if the report
    also uses its prefix in uppercase, so `proof-of-concept-1.py` does not start an issue.
    """
    header = re.compile(
        r"^[\s#*|>\-]*(?:finding\s+id[\s:*|`]*)?[`*\[]*(" + _ISSUE_ID.pattern + ")", re.IGNORECASE | re.MULTILINE
    )
    found = list(header.finditer(text))
    prefixes = {h.group(1).rpartition("-")[0] for h in found if h.group(1).isupper()}
    heads = [h for h in found if h.group(1).upper().rpartition("-")[0] in prefixes]
    if not heads:
        raise ValueError(f"no issue IDs start a line in {source}; load it as JSON records instead")
    by_id: dict[str, str] = {}
    for head, nxt in zip(heads, [*heads[1:], None]):
        body = text[head.start(1): nxt.start() if nxt else len(text)].strip()
        key = head.group(1).upper()
        by_id[key] = f"{by_id[key]}\n{body}" if key in by_id else body
    return [KnownIssue(k, v, source) for k, v in by_id.items()]


def _get_json(url: str) -> Any:
    headers = {"Accept": "application/vnd.github+json"}
    if os.environ.get("GITHUB_TOKEN"):
        headers["Authorization"] = f"Bearer {os.environ['GITHUB_TOKEN']}"
    with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=30) as resp:
        return json.load(resp)


def fetch_github(url: str, get: Any = _get_json) -> list[KnownIssue]:
    """Read one public GitHub issue or pull request.

    A remediation PR usually tags each commit title with the finding it fixes, so those commits
    become one issue per ID. Anything else becomes a single issue from its title and body.
    """
    m = re.fullmatch(r"https://github\.com/([\w.-]+/[\w.-]+)/(issues|pull)/(\d+)/?", url.strip())
    if not m:
        raise ValueError(f"not a GitHub issue or pull request URL: {url}")
    repo, kind, number = m.groups()
    api = f"https://api.github.com/repos/{repo}"
    by_id: dict[str, str] = {}
    if kind == "pull":
        page, total = 1, 0
        while True:
            commits = get(f"{api}/pulls/{number}/commits?per_page=100&page={page}")
            total += len(commits)
            for c in commits:
                message = c["commit"]["message"]
                for key in dict.fromkeys(_ISSUE_ID.findall(message.split("\n", 1)[0])):
                    by_id[key] = f"{by_id[key]}\n{message}" if key in by_id else message
            if len(commits) < 100:
                break
            page += 1
        if total >= 250:
            raise ValueError(f"{url}: GitHub lists at most 250 commits per PR; load the audit report instead")
    if by_id:
        return [KnownIssue(k, v, url) for k, v in by_id.items()]
    item = get(f"{api}/issues/{number}")
    return [KnownIssue(f"{repo}#{number}", f"{item['title']}\n{item.get('body') or ''}", url)]


# ---- audit and gate ----

def _strings(node: Any) -> Iterable[str]:
    if isinstance(node, str):
        yield node
    elif isinstance(node, dict):
        for v in node.values():
            yield from _strings(v)
    elif isinstance(node, list):
        for v in node:
            yield from _strings(v)


def finding_evidence(
    description: str, receipt_ids: Iterable[str], receipts: Iterable[Mapping[str, Any]]
) -> list[str]:
    """The description plus what the run already sealed about the finding.

    A vague description would hide a match, so the cited receipts and the conjectures that led to
    them are compared as well.
    """
    ids, parts = set(receipt_ids), [description]
    for r in receipts:
        p = r["payload"]
        if r["receipt_id"] in ids:
            parts.append("\n".join(_strings(p)))
        elif r["kind"] == "socratic" and ids & set(p.get("algevm_receipt_ids") or []):
            parts.append("\n".join(s for f in ("statement", "targets", "prediction") for s in _strings(p.get(f))))
    return parts


def audit(
    manifold_dir: str | Path,
    receipts: list[dict[str, Any]],
    *,
    finding_id: str,
    description: str,
    finding_receipt_ids: Iterable[str],
    rulings: Optional[Mapping[str, tuple[str, str]]] = None,
) -> dict[str, Any]:
    """Payload of a `known_issue_audit` receipt.

    `rulings` maps an issue ID to `("DUPLICATE" | "DISTINCT", reason)`. The gate only accepts
    rulings from a certifier who did not produce the finding.
    """
    corpus = load_corpus(manifold_dir)
    if corpus is None:
        raise ValueError("no known-issue corpus; run `python -m algevm known-issues` first")
    ids = list(finding_receipt_ids)
    if not description.strip() or not ids:
        raise ValueError("an audit needs a description and the receipts of the finding")
    unknown = set(ids) - {r["receipt_id"] for r in receipts}
    if unknown:
        raise ValueError(f"unknown finding receipts {sorted(unknown)}")
    matches = match(finding_evidence(description, ids, receipts), corpus["issues"])
    ruled = {}
    for issue_id, (outcome, reason) in (rulings or {}).items():
        if issue_id not in {m["issue_id"] for m in matches}:
            raise ValueError(f"{issue_id} did not match this finding")
        if outcome not in ("DUPLICATE", "DISTINCT") or not reason.strip():
            raise ValueError("a ruling is ('DUPLICATE' | 'DISTINCT', reason)")
        # Pinned to the text that was read: an ID can recur in another source, or change on reload.
        read = [m["issue_sha256"] for m in matches if m["issue_id"] == issue_id]
        ruled[issue_id] = {"outcome": outcome, "reason": reason, "issue_sha256s": read}
    digest = json.dumps([asdict(i) for i in corpus["issues"]], sort_keys=True)
    return {
        "finding_id": finding_id,
        "description": description,
        "finding_receipt_ids": ids,
        "result": REVIEW_REQUIRED if matches else NO_MATCH,
        "matches": matches,
        "rulings": ruled,
        "sources": corpus["sources"],
        "issues_compared": len(corpus["issues"]),
        "corpus_sha256": hashlib.sha256(digest.encode()).hexdigest(),
    }


def claims_novelty(rec: Mapping[str, Any]) -> bool:
    p = rec["payload"]
    return rec["kind"] == "novelty_audit" and (p.get("tier") == "MOAT_UNIQUE" or p.get("is_moat_unique") is True)


def check_run(
    manifold_dir: str | Path, valid: list[dict[str, Any]], certifier_roles: Iterable[str]
) -> tuple[list[dict[str, Any]], dict[str, list[str]]]:
    """Gate violations, and the findings ruled duplicates as `receipt id -> issue ids`.

    Matches are recomputed against the current corpus, so editing an audit receipt or loading a
    new source after the audit cannot leave a stale "no match" standing.
    """
    from algevm.steering import is_payable_witness

    findings = [r for r in valid if is_payable_witness(r) or claims_novelty(r)]
    if not findings:
        return [], {}
    corpus = load_corpus(manifold_dir)
    audits = [r for r in valid if r["kind"] == "known_issue_audit"]
    roles = set(certifier_roles)
    unchecked: list[str] = []
    unresolved: dict[str, list[str]] = {}
    duplicates: dict[str, list[str]] = {}
    for f in findings:
        fid = f["receipt_id"]
        own = [a for a in audits if fid in (a["payload"].get("finding_receipt_ids") or [])]
        if corpus is None or not own:
            unchecked.append(fid)
            continue
        matched = {
            m["issue_sha256"]
            for a in own
            for m in match(
                finding_evidence(str(a["payload"].get("description", "")), a["payload"]["finding_receipt_ids"], valid),
                corpus["issues"],
            )
        }
        ruled: dict[str, set[str]] = {}
        for a in own:
            if a["role"] in roles and a["agent_id"] != f["agent_id"]:
                for ruling in (a["payload"].get("rulings") or {}).values():
                    for sha in ruling.get("issue_sha256s") or []:
                        ruled.setdefault(sha, set()).add(ruling["outcome"])
        dup = {i.issue_id for i in corpus["issues"] if "DUPLICATE" in ruled.get(i.sha256, ())}
        still_open = {i.issue_id for i in corpus["issues"] if i.sha256 in matched - set(ruled)}
        if dup:
            duplicates[fid] = sorted(dup)
        elif still_open:
            unresolved[fid] = sorted(still_open)
    out = []
    if unchecked:
        out.append({
            "code": "V14_KNOWN_ISSUES_NOT_CHECKED",
            "severity": "critical",
            "reason": f"Finding(s) {sorted(unchecked)} were never compared with published audits. Load the "
                      "program's known issues with `python -m algevm known-issues`, then call `audit_known_issues`.",
        })
    if unresolved:
        out.append({
            "code": "V14_KNOWN_ISSUE_UNRESOLVED",
            "severity": "critical",
            "reason": f"Finding(s) resemble published issues nobody independent has ruled on: {unresolved}.",
        })
    return out, duplicates
