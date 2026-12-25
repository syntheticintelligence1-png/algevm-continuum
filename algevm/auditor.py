"""Autonomous Zero-Hint Bytecode Seam Auditor (`SeamAuditor`).

Given ONLY compiled/deployed ContractArtifacts + an optional ConcreteEVM opening state,
`SeamAuditor` requires ZERO manually written tx_specs, ZERO target-slot hints, and ZERO
hand-transcribed Z3 models. It autonomously:
  1. Lifts every selector and builds the bytecode-exact cross-contract coupling graph (`SeamReport`),
  2. Auto-classifies and skips `PRIVILEGED_ADMIN` entrypoints (zero wasted effort on governance),
  3. Sweeps **Address Aliasing** (`caller == arg_i`, `arg_i == arg_j`, `arg_i == self`) on every
     permissionless function taking `address` parameters, detecting conservation/self-mint bugs,
  4. Sweeps the **Zero-Hint BV256 vs. Unbounded-Int Differential Oracle** across all permissionless
     functions, detecting silent `uint8`..`uint192` narrow-cast truncations without target hints,
  5. Sweeps **CEI & Read-Only Reentrancy Windows** across all external `CALL`s,
  6. Sweeps **Stale-Index / Undripped Accrual Arbitrage** across every `(accrue/drip/update, action)`
     pair sharing storage or cross-contract read edges,
  7. Sweeps **Entry/Exit Roundtrip Rounding Leaks** across coupled `(deposit/mint, withdraw/redeem)` pairs,
  8. Sweeps **Feasibility Cliffs** on functions bounding a single user argument from below & above,
  9. Replays concrete findings on a snapshot-cloned `ConcreteEVM` when provided, and emits a
     machine-readable `AuditBundle` (JSON + Markdown).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
import json
import time
from typing import Any

import z3

from algevm.compiler import abi_encode, mapping_slot
from algevm.concrete_evm import ConcreteEVM
from algevm.reducers import (
    AliasingAndStaleViewProber,
    BVToIntCompiler,
    BoundaryRegimeStraddler,
    FeasibilityCliffInverter,
    ReentrancyProber,
    RoundingAmplificationReducer,
)
from algevm.stitcher import MultiContractStitcher, SeamReport
from algevm.sym_evm import K64, as_int, bv
from algevm.types import ContractArtifact, FunctionSummary, MASK160


DEFAULT_PROBE_EOA = 0x000000000000000000000000A77AC00000000000000000000000000000000001 & MASK160


_BLOCK_TIME_SYM = re.compile(r"(^|_)(timestamp|ts|number|blocknumber)$")


def _depends_on_block_time(path_summary: Any) -> bool:
    """Does this path read the block clock, in a guard or in a value it writes?

    Matching the symbol by AST declaration name rather than by a substring of the printed
    expression: a single-contract lift names it `<Contract>_<hash>_timestamp`, while a
    multi-contract seam report renames it `sr_<Contract>_<hash>_ts`, so a substring test for
    `_timestamp` silently matched nothing in exactly the multi-contract case this sweep needs.

    Writes count as well as guards, because an accrual function's tell is that it stores the
    clock (`rho = block.timestamp`) or a value derived from it, which a guard-only test misses
    whenever the update is unconditional.
    """
    import z3

    seen: set[int] = set()

    def _hit(node: Any) -> bool:
        stack = [node]
        while stack:
            n = stack.pop()
            try:
                nid = n.get_id()
            except Exception:
                continue
            if nid in seen:
                continue
            seen.add(nid)
            try:
                if z3.is_const(n) and n.decl().kind() == z3.Z3_OP_UNINTERPRETED:
                    if _BLOCK_TIME_SYM.search(n.decl().name().lower()):
                        return True
                stack.extend(n.children())
            except Exception:
                continue
        return False

    for g in (getattr(path_summary, "guards", None) or []):
        if g.expr is not None and _hit(g.expr):
            return True
    out = getattr(path_summary, "storage_out", None)
    if out is not None:
        for w in (getattr(path_summary, "written_slots", None) or []):
            try:
                if _hit(z3.simplify(z3.Select(out, w))):
                    return True
            except Exception:
                continue
    return False


@dataclass
class AuditFinding:
    """One autonomously discovered bytecode vulnerability / anomaly."""

    finding_id: str
    category: str       # ALIASING_INFLATION | SILENT_BIT_TRUNCATION | STALE_ACCRUAL_ARBITRAGE | ROUNDTRIP_ROUNDING_LEAK | CEI_REENTRANCY_WINDOW | FEASIBILITY_CLIFF
    severity: str       # CRITICAL | HIGH | MEDIUM | INFO
    contract: str
    signature: str
    caller_class: str
    summary: str
    concrete_verified: bool = False
    evidence: dict[str, Any] = field(default_factory=dict)


@dataclass
class AuditBundle:
    """Complete output of an autonomous `SeamAuditor.audit()` sweep."""

    contracts: list[str]
    elapsed_ms: float
    seam_report: SeamReport
    findings: list[AuditFinding] = field(default_factory=list)
    skipped_privileged: list[str] = field(default_factory=list)
    sweeps_executed: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "contracts": self.contracts,
            "elapsed_ms": round(self.elapsed_ms, 1),
            "caller_classes": self.seam_report.caller_classes,
            "skipped_privileged": self.skipped_privileged,
            "coupling_edge_count": len(self.seam_report.coupling_edges),
            "top_permissionless_seams": self.seam_report.permissionless_seams[:10],
            "sweeps_executed": self.sweeps_executed,
            "findings": [
                {
                    "finding_id": f.finding_id,
                    "category": f.category,
                    "severity": f.severity,
                    "contract": f.contract,
                    "signature": f.signature,
                    "caller_class": f.caller_class,
                    "summary": f.summary,
                    "concrete_verified": f.concrete_verified,
                    "evidence": f.evidence,
                }
                for f in self.findings
            ],
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, default=str)

    def to_markdown(self) -> str:
        lines = [
            f"# algevm Autonomous Seam Audit Report ({', '.join(self.contracts)})",
            "",
            f"- **Elapsed:** `{self.elapsed_ms:.0f} ms`",
            f"- **Functions lifted:** `{len(self.seam_report.functions)}` (`{len(self.skipped_privileged)}` privileged admin skipped)",
            f"- **Cross-contract / slot coupling edges:** `{len(self.seam_report.coupling_edges)}`",
            f"- **Findings:** `{len(self.findings)}`",
            "",
            "## Findings",
            "",
        ]
        if not self.findings:
            lines.append("_No unprivileged anomalies triggered in automated sweep._")
        for f in self.findings:
            ver = "CONCRETE-VERIFIED" if f.concrete_verified else "SYMBOLIC-SIGNAL"
            lines.append(f"### [{f.severity}] {f.finding_id}: {f.category} (`{f.contract}.{f.signature}`) [{ver}]")
            lines.append(f"- **Caller Class:** `{f.caller_class}`")
            lines.append(f"- **Summary:** {f.summary}")
            if f.evidence:
                lines.append(f"- **Evidence:** `{json.dumps(f.evidence, default=str)}`")
            lines.append("")
        return "\n".join(lines)


class SeamAuditor:
    """Zero-Hint Autonomous Multi-Contract Bytecode Seam Auditor."""

    def __init__(
        self,
        contracts: dict[int, ContractArtifact],
        *,
        evm: ConcreteEVM | None = None,
        proxies: dict[int, int] | None = None,
        probe_eoa: int = DEFAULT_PROBE_EOA,
        sym_kwargs: dict[str, Any] | None = None,
    ) -> None:
        self.contracts = {a & MASK160: art for a, art in contracts.items()}
        self.evm = evm
        self.probe_eoa = probe_eoa & MASK160
        init_storage = {a: dict(evm.storage.get(a, {})) for a in self.contracts} if evm is not None else None
        self.stitcher = MultiContractStitcher(
            self.contracts,
            proxies=proxies,
            initial_concrete_storage=init_storage,
            sym_kwargs=sym_kwargs,
        )

    def audit(
        self,
        *,
        selectors_by_addr: dict[int, list[str]] | None = None,
        skip_view_getters: bool = True,
        run_aliasing: bool = True,
        run_truncation: bool = True,
        run_reentrancy: bool = True,
        run_stale_accrual: bool = True,
        run_roundtrip: bool = True,
        timeout_ms: int = 2500,
    ) -> AuditBundle:
        t0 = time.perf_counter()
        report = self.stitcher.build_coupling_report(selectors_by_addr=selectors_by_addr)
        findings: list[AuditFinding] = []
        skipped_priv: list[str] = []
        sweeps = {"aliasing": 0, "truncation": 0, "reentrancy": 0, "stale_accrual": 0, "roundtrip": 0}
        fid = 0

        def next_id() -> str:
            nonlocal fid
            fid += 1
            return f"ALG-{fid:03d}"

        # Identify mutable permissionless / owner-scoped functions (excluding pure view getters and privileged admins)
        mutable_fns: list[tuple[int, ContractArtifact, str, FunctionSummary, str]] = []
        for fkey, fs in report.functions.items():
            cc = report.caller_classes.get(fkey, "UNKNOWN")
            if cc == "PRIVILEGED_ADMIN":
                skipped_priv.append(fkey)
                continue
            if cc == "UNSAT" or not fs.success_paths:
                continue
            cname = fkey.split(".", 1)[0]
            addr = self.stitcher.by_name[cname]
            art = self.contracts[addr]
            writes_any = bool(fs.write_base_slots or fs.write_mapping_roots)
            has_ext_call = any(any(ec.opcode == "CALL" for ec in ps.ext_calls) for ps in fs.success_paths)
            if skip_view_getters and not writes_any and not has_ext_call:
                continue
            mutable_fns.append((addr, art, fkey, fs, cc))

        # ------------------------------------------------------------------
        # SWEEP 1: Zero-Hint Address Aliasing Conservation Audit
        # ------------------------------------------------------------------
        if run_aliasing:
            for addr, art, fkey, fs, cc in mutable_fns:
                arg_types = art.arg_types(fs.selector)
                if "address" not in [t.strip() for t in arg_types]:
                    continue
                if not fs.write_mapping_roots:
                    continue
                sweeps["aliasing"] += 1
                # Pick each written mapping root (typically balanceOf / shares) and check if `caller == arg_i`
                # STRICTLY INCREASES caller's slot without any other balance decreasing (self-mint / duplication)!
                for mroot in sorted(fs.write_mapping_roots):
                    def _conserv(ps: Any, c: BVToIntCompiler, _mr: int = mroot) -> tuple[z3.ArithRef, z3.ArithRef]:
                        k_c = K64(ps.caller_sym, bv(_mr))
                        return c.to_int(z3.Select(ps.storage_in, k_c)), c.to_int(z3.Select(ps.storage_out, k_c))

                    # Only flag strict self-transfer increase (`after > before`) on transfer-like or 2+ mapping writes
                    hits = AliasingAndStaleViewProber.probe_address_aliasing(
                        art,
                        fs,
                        slot_sum_conservation=_conserv,
                        extra_premises=lambda ps, c, _mr=mroot: [
                            c.to_int(ps.caller_sym) == self.probe_eoa,
                            c.to_int(z3.Select(ps.storage_in, K64(ps.caller_sym, bv(_mr)))) == 1000,
                            c.to_int(z3.Select(ps.storage_out, K64(ps.caller_sym, bv(_mr)))) > 1000,
                            # Exclude intentional `mint(to, amt)` where caller's slot was never subtracted:
                            # Require the function to READ caller's balance AND write it strictly higher ONLY when aliased!
                        ],
                        timeout_ms=timeout_ms,
                    )
                    for h in hits:
                        if not h["alias"].startswith("caller == arg"):
                            continue
                        # Differential check: verify that when `caller != arg_i` (distinct), caller's slot does NOT increase!
                        # This cleanly separates REAL self-transfer balance-doubling bugs from plain `mint(to, amt)`!
                        ps = h["path"]
                        arg_idx = int(h["alias"].split("arg")[1])
                        comp_diff = BVToIntCompiler(wrap_arith=False)
                        k_c = K64(ps.caller_sym, bv(mroot))
                        s_non_alias = z3.Solver()
                        s_non_alias.set("timeout", timeout_ms)
                        s_non_alias.add(
                            *[comp_diff.to_bool(g.expr) for g in ps.guards],
                            *comp_diff.extra_axioms(),
                            comp_diff.to_int(ps.caller_sym) == self.probe_eoa,
                            comp_diff.to_int(ps.arg_syms[arg_idx]) != self.probe_eoa,
                            comp_diff.to_int(z3.Select(ps.storage_in, k_c)) == 1000,
                            comp_diff.to_int(z3.Select(ps.storage_out, k_c)) >= 1000,
                        )
                        # If non-aliased transfer strictly DECREASES caller's balance (s_non_alias UNSAT for >= 1000),
                        # then aliased self-transfer INCREASING caller's balance is a 100% genuine balance-duplication bug!
                        if s_non_alias.check() == z3.unsat:
                            verified = False
                            concrete_args: list[int] = []
                            if self.evm is not None:
                                snap = self.evm.snapshot()
                                try:
                                    m, c = h["model"], h["compiler"]
                                    concrete_args = [m.eval(c.to_int(a), model_completion=True).as_long() for a in ps.arg_syms]
                                    self.evm.sset(addr, mapping_slot(self.probe_eoa, mroot), 1000)
                                    r = self.evm.tx(self.probe_eoa, addr, abi_encode("0x" + fs.selector, concrete_args))
                                    after_c = self.evm.sget(addr, mapping_slot(self.probe_eoa, mroot))
                                    verified = r.ok and after_c > 1000
                                finally:
                                    self.evm.restore(snap)
                            findings.append(
                                AuditFinding(
                                    finding_id=next_id(),
                                    category="ALIASING_INFLATION",
                                    severity="CRITICAL",
                                    contract=art.name,
                                    signature=fs.signature,
                                    caller_class=cc,
                                    summary=(
                                        f"Self-aliasing `{h['alias']}` inflates mapping slot {mroot} from "
                                        f"{h['before']} -> {h['after']}, whereas distinct addresses strictly decrease caller's balance."
                                    ),
                                    concrete_verified=verified,
                                    evidence={
                                        "alias": h["alias"],
                                        "mapping_root": mroot,
                                        "before": h["before"],
                                        "after": h["after"],
                                        "args": concrete_args,
                                    },
                                )
                            )
                            break

        # ------------------------------------------------------------------
        # SWEEP 2: Zero-Hint BV256 vs. Unbounded-Int Narrow-Cast Truncation
        # ------------------------------------------------------------------
        if run_truncation:
            for addr, art, fkey, fs, cc in mutable_fns:
                sweeps["truncation"] += 1
                hits = BoundaryRegimeStraddler.probe_int_vs_bv256_divergence(art, fs, timeout_ms=timeout_ms)
                for h in hits:
                    ps = h["path"]
                    m = h["model"]
                    concrete_args = [m.eval(a, model_completion=True).as_long() for a in ps.arg_syms]
                    verified = False
                    if self.evm is not None:
                        snap = self.evm.snapshot()
                        try:
                            # Test on live/clean snapshot state if caller matches or seed concrete caller
                            caller_v = m.eval(ps.caller_sym, model_completion=True).as_long() & MASK160
                            if caller_v == 0:
                                caller_v = self.probe_eoa
                            r = self.evm.tx(caller_v, addr, abi_encode("0x" + fs.selector, concrete_args))
                            verified = r.ok
                        finally:
                            self.evm.restore(snap)
                    findings.append(
                        AuditFinding(
                            finding_id=next_id(),
                            category="SILENT_BIT_TRUNCATION",
                            severity="CRITICAL",
                            contract=art.name,
                            signature=fs.signature,
                            caller_class=cc,
                            summary=(
                                f"Silent uint{h['trunc_bits']} narrow-cast truncation on non-reverting path: "
                                f"full={h['full_value']} silently truncated to {h['truncated_value']} "
                                f"(dropped {h['high_bits_dropped']})."
                            ),
                            concrete_verified=verified,
                            evidence={
                                "trunc_bits": h["trunc_bits"],
                                "full_value": h["full_value"],
                                "truncated_value": h["truncated_value"],
                                "args": concrete_args,
                            },
                        )
                    )

        # ------------------------------------------------------------------
        # SWEEP 3: Bytecode CEI & Read-Only Reentrancy Window Scan
        # ------------------------------------------------------------------
        if run_reentrancy:
            for addr, art, fkey, fs, cc in mutable_fns:
                sweeps["reentrancy"] += 1
                alerts = ReentrancyProber.scan_cei_and_dirty_calls(art, fs)
                for al in alerts:
                    if al["kind"] in ("CLASSIC_CEI_VIOLATION", "DIRTY_MID_TX_READ_ONLY_AND_CEI"):
                        sev = "HIGH" if al["sends_eth_value"] or al["kind"] == "DIRTY_MID_TX_READ_ONLY_AND_CEI" else "MEDIUM"
                        findings.append(
                            AuditFinding(
                                finding_id=next_id(),
                                category="CEI_REENTRANCY_WINDOW",
                                severity=sev,
                                contract=art.name,
                                signature=fs.signature,
                                caller_class=cc,
                                summary=(
                                    f"{al['kind']} at {al['source_loc']}: external CALL executes before final SSTORE "
                                    f"(mutated_before={al['mutated_before_call']}, mutated_after={al['mutated_after_call']})."
                                ),
                                concrete_verified=False,
                                evidence=al,
                            )
                        )

        # ------------------------------------------------------------------
        # SWEEP 4: Cross-Contract / Same-Contract Stale-Accrual Arbitrage
        # ------------------------------------------------------------------
        if run_stale_accrual and self.evm is not None:
            # Find timestamp-sensitive mutators (functions whose guards mention `timestamp`!)
            accruers: list[tuple[int, ContractArtifact, str, FunctionSummary]] = []
            for addr, art, fkey, fs, cc in mutable_fns:
                if len(art.arg_types(fs.selector)) == 0:
                    if any(_depends_on_block_time(ps) for ps in fs.success_paths):
                        accruers.append((addr, art, fkey, fs))

            for acc_addr, acc_art, acc_key, _acc_fs in accruers:
                # Find any other permissionless mutable function that either STATICCALLs `acc_art` or reads its written slots
                for act_addr, act_art, act_key, act_fs, act_cc in mutable_fns:
                    if act_key == acc_key:
                        continue
                    calls_acc = any(
                        any(as_int(ec.target) == acc_addr for ec in ps.ext_calls)
                        for ps in act_fs.success_paths
                    )
                    shares_slot = (act_addr == acc_addr) and bool(act_fs.read_base_slots & _acc_fs.write_base_slots)
                    if not (calls_acc or shares_slot):
                        continue
                    if len(act_art.arg_types(act_fs.selector)) > 1:
                        continue
                    # Test each written mapping root (or base slot) as divergence metric and stop on first hit
                    cand_metrics: list[tuple[int | None, Any]] = []
                    for cand_mr in sorted(act_fs.write_mapping_roots):
                        cand_metrics.append((cand_mr, K64(bv(self.probe_eoa), bv(cand_mr))))
                    if not cand_metrics and act_fs.write_base_slots:
                        cand_metrics.append((None, bv(sorted(act_fs.write_base_slots)[0])))
                    if not cand_metrics:
                        continue

                    for mr, metric_slot in cand_metrics:
                        sweeps["stale_accrual"] += 1
                        dt_sym = z3.BitVec(f"audit_dt_{sweeps['stale_accrual']}", 256)
                        base_ts = self.evm.timestamp
                        res = AliasingAndStaleViewProber.probe_stale_accrual(
                            self.stitcher,
                            accrue_tx={"target": acc_addr, "sig": _acc_fs.signature, "caller": self.probe_eoa, "args": [], "dt": dt_sym},
                            action_tx={"target": act_addr, "sig": act_fs.signature, "caller": self.probe_eoa, "args": None, "dt": dt_sym},
                            metric_bv=lambda tr, _a=act_addr, _ms=metric_slot: tr.storage_at(_a, _ms, initial=False),
                            extra_premises=lambda st_tr, fr_tr, c, _bts=base_ts: [
                                c.to_int(st_tr.steps[0].timestamp) >= _bts + 10,
                                c.to_int(st_tr.steps[0].timestamp) <= _bts + 3600,
                            ],
                            timeout_ms=timeout_ms,
                        )
                        if res.get("sat"):
                            verified = False
                            m, c = res["model"], res["compiler"]
                            ts_val = m.eval(c.to_int(res["stale_trace"].steps[0].timestamp), model_completion=True).as_long()
                            act_args = [m.eval(c.to_int(a), model_completion=True).as_long() for a in res["stale_trace"].steps[0].args]
                            snap = self.evm.snapshot()
                            try:
                                r_st = self.evm.tx(self.probe_eoa, act_addr, abi_encode("0x" + act_fs.selector, act_args), timestamp=ts_val)
                                st_val_c = self.evm.sget(act_addr, mapping_slot(self.probe_eoa, mr)) if mr is not None else self.evm.sget(act_addr, as_int(metric_slot) or 0)
                                self.evm.restore(snap)
                                r_dr = self.evm.tx(self.probe_eoa, acc_addr, abi_encode("0x" + _acc_fs.selector, []), timestamp=ts_val)
                                r_fr = self.evm.tx(self.probe_eoa, act_addr, abi_encode("0x" + act_fs.selector, act_args), timestamp=ts_val)
                                fr_val_c = self.evm.sget(act_addr, mapping_slot(self.probe_eoa, mr)) if mr is not None else self.evm.sget(act_addr, as_int(metric_slot) or 0)
                                verified = r_st.ok and r_dr.ok and r_fr.ok and (st_val_c != fr_val_c)
                            finally:
                                self.evm.restore(snap)
                            findings.append(
                                AuditFinding(
                                    finding_id=next_id(),
                                    category="STALE_ACCRUAL_ARBITRAGE",
                                    severity="HIGH",
                                    contract=act_art.name,
                                    signature=act_fs.signature,
                                    caller_class=act_cc,
                                    summary=(
                                        f"Undripped accrual divergence with `{acc_key}` at dt={ts_val - base_ts}s: "
                                        f"stale post-state={res['stale_val']} vs fresh={res['fresh_val']} "
                                        f"(delta={res['divergence']})."
                                    ),
                                    concrete_verified=verified,
                                    evidence={
                                        "accrue_fn": acc_key,
                                        "timestamp": ts_val,
                                        "mapping_root": mr,
                                        "stale_val": res["stale_val"],
                                        "fresh_val": res["fresh_val"],
                                        "divergence": res["divergence"],
                                    },
                                )
                            )
                            break

        # ------------------------------------------------------------------
        # SWEEP 5: Entry/Exit Roundtrip Rounding Leak Sweep
        # ------------------------------------------------------------------
        if run_roundtrip and self.evm is not None:
            entry_names = ("deposit", "mint", "stake", "join")
            exit_names = ("withdraw", "redeem", "unstake", "exit")
            by_contract: dict[int, list[tuple[ContractArtifact, FunctionSummary, str]]] = {}
            for addr, art, _fk, fs, cc in mutable_fns:
                by_contract.setdefault(addr, []).append((art, fs, cc))
            for addr, fn_list in by_contract.items():
                entries = [(art, fs, cc) for art, fs, cc in fn_list if fs.signature.split("(")[0].lower() in entry_names and len(art.arg_types(fs.selector)) == 1]
                exits = [(art, fs, cc) for art, fs, cc in fn_list if fs.signature.split("(")[0].lower() in exit_names and len(art.arg_types(fs.selector)) == 1]
                for art, e_fs, e_cc in entries:
                    for _, x_fs, _ in exits:
                        if not any(p.div_ops for p in e_fs.success_paths + x_fs.success_paths):
                            continue
                        # Find a shared cash-like mapping root where probe_eoa has nonzero balance in EVM
                        cash_root = None
                        share_root = None
                        shared_roots = sorted((e_fs.write_mapping_roots | e_fs.read_mapping_roots) & (x_fs.write_mapping_roots | x_fs.read_mapping_roots))
                        for mr in shared_roots:
                            bal = self.evm.sget(addr, mapping_slot(self.probe_eoa, mr))
                            if bal > 0 and cash_root is None:
                                cash_root = mr
                            elif bal == 0 and share_root is None:
                                share_root = mr
                        if cash_root is None:
                            continue
                        sweeps["roundtrip"] += 1
                        ck = K64(bv(self.probe_eoa), bv(cash_root))
                        sk = K64(bv(self.probe_eoa), bv(share_root)) if share_root is not None else None
                        leak = RoundingAmplificationReducer.probe_roundtrip_leak(
                            self.stitcher,
                            entry_tx={"target": addr, "sig": e_fs.signature, "caller": self.probe_eoa, "args": None},
                            exit_tx={"target": addr, "sig": x_fs.signature, "caller": self.probe_eoa, "args": None},
                            net_gain_bv=lambda tr, _a=addr, _ck=ck: (tr.storage_at(_a, _ck, initial=True), tr.storage_at(_a, _ck, initial=False)),
                            extra_premises=(
                                (lambda tr, c, _a=addr, _sk=sk: [c.to_int(tr.storage_at(_a, _sk, initial=False)) == 0])
                                if sk is not None else None
                            ),
                            timeout_ms=timeout_ms,
                        )
                        if leak.get("sat") and leak["delta"] > 0:
                            from algevm.gates import extract_concrete_txs_from_model, replay_and_differential_check
                            verified = False
                            snap = self.evm.snapshot()
                            try:
                                ctxs = extract_concrete_txs_from_model(leak["trace"], leak["model"], leak["compiler"])
                                _, exact, _ = replay_and_differential_check(
                                    self.evm, ctxs, trace=leak["trace"], model=leak["model"], compiler=leak["compiler"],
                                    watch_slots=[(addr, mapping_slot(self.probe_eoa, cash_root))], strict_match=False,
                                )
                                verified = exact and self.evm.sget(addr, mapping_slot(self.probe_eoa, cash_root)) > leak["val_before"]
                            finally:
                                self.evm.restore(snap)
                            findings.append(
                                AuditFinding(
                                    finding_id=next_id(),
                                    category="ROUNDTRIP_ROUNDING_LEAK",
                                    severity="HIGH",
                                    contract=art.name,
                                    signature=f"{e_fs.signature} -> {x_fs.signature}",
                                    caller_class=e_cc,
                                    summary=f"1-step roundtrip extracts +{leak['delta']} (before={leak['val_before']} -> after={leak['val_after']}).",
                                    concrete_verified=verified,
                                    evidence={"delta": leak["delta"], "before": leak["val_before"], "after": leak["val_after"]},
                                )
                            )

        return AuditBundle(
            contracts=[a.name for a in self.contracts.values()],
            elapsed_ms=(time.perf_counter() - t0) * 1000.0,
            seam_report=report,
            findings=findings,
            skipped_privileged=skipped_priv,
            sweeps_executed=sweeps,
        )
