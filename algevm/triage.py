"""Layer 3: Stage-0 Seam Triage & Non-Monotonicity Kill-Filter (`triage.py`).

Implements Stage 0 of `ARCHITECTURE.md`:
  Before an AI mathematician or swarm spends a single turn modeling a protocol,
  `SeamTriage` inspects the real compiled/deployed bytecode + optional Wall-1 live
  storage snapshot across all candidate contracts and:
    1. Auto-classifies every selector (`PERMISSIONLESS_EOA`, `OWNER_SCOPED_EOA`, `PRIVILEGED_ADMIN`),
    2. Clusters contracts into coupled connected components (external calls, proxies, shared slots),
    3. Ruthlessly KILLS dry targets (`KILL_ADMIN_ONLY`, `KILL_ZERO_STATE_MUTATION`,
       `KILL_PURE_1D_MONOTONE`) so zero cognitive budget is wasted on 1D wrappers or governance,
    4. Promotes high-dimensional non-monotone coupled seams (`HUNT_PRIORITY_1` / `HUNT_PRIORITY_2`)
       with exact dimensionality telemetry, live Wall-1 state extremes, and recommended
       Layer-2/Layer-4 algebraic attack lenses.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import time
from typing import Any

from algevm.concrete_evm import ConcreteEVM
from algevm.dep_hydrator import extract_push20_addresses
from algevm.reducers import ReentrancyProber
from algevm.shock_engine import scan_high_impact_sinks
from algevm.stitcher import MultiContractStitcher, SeamReport
from algevm.sym_evm import as_int
from algevm.types import ContractArtifact, FunctionSummary, MASK160


@dataclass
class SeamScore:
    """Quantitative dimensionality & kill/promote verdict for one coupled contract seam."""

    seam_id: str
    contracts: list[str]
    verdict: str                      # HUNT_PRIORITY_1 | HUNT_PRIORITY_2 | KILL_ADMIN_ONLY | KILL_PURE_1D_MONOTONE | KILL_ZERO_STATE_MUTATION
    dimensionality_score: int
    kill_reason: str = ""
    permissionless_mutable_fns: list[str] = field(default_factory=list)
    privileged_admin_fns: list[str] = field(default_factory=list)
    metrics: dict[str, Any] = field(default_factory=dict)
    recommended_lenses: list[str] = field(default_factory=list)
    live_state_extremes: list[str] = field(default_factory=list)


@dataclass
class TriageReport:
    """Output of Stage-0 Seam Triage separating high-moat target seams from killed dry contracts."""

    elapsed_ms: float
    total_contracts: int
    target_seams: list[SeamScore] = field(default_factory=list)
    killed_seams: list[SeamScore] = field(default_factory=list)
    seam_report: SeamReport | None = None

    def to_dict(self) -> dict[str, Any]:
        def _ser(s: SeamScore) -> dict[str, Any]:
            return {
                "seam_id": s.seam_id,
                "contracts": s.contracts,
                "verdict": s.verdict,
                "dimensionality_score": s.dimensionality_score,
                "kill_reason": s.kill_reason,
                "permissionless_mutable_fns": s.permissionless_mutable_fns,
                "privileged_admin_fns": s.privileged_admin_fns,
                "metrics": s.metrics,
                "recommended_lenses": s.recommended_lenses,
                "live_state_extremes": s.live_state_extremes,
            }

        return {
            "elapsed_ms": round(self.elapsed_ms, 1),
            "total_contracts": self.total_contracts,
            "target_count": len(self.target_seams),
            "killed_count": len(self.killed_seams),
            "target_seams": [_ser(s) for s in self.target_seams],
            "killed_seams": [_ser(s) for s in self.killed_seams],
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, default=str)

    def to_markdown(self) -> str:
        lines = [
            "# Stage-0 Seam Triage & Non-Monotonicity Kill-Filter Report",
            "",
            f"- **Elapsed:** `{self.elapsed_ms:.0f} ms` | **Contracts:** `{self.total_contracts}` "
            f"| **Surviving Target Seams:** `{len(self.target_seams)}` | **Killed:** `{len(self.killed_seams)}`",
            "",
            "## Surviving Target Seams (Feed to Layer-2 CEGAR & AI Mathematician)",
            "",
        ]
        if not self.target_seams:
            lines.append("_All contracts killed by Stage-0 filter._")
        for s in self.target_seams:
            lines.append(
                f"### [{s.verdict}] {s.seam_id} ({', '.join(s.contracts)}) — Score `{s.dimensionality_score}`"
            )
            lines.append(f"- **Permissionless mutable fns:** `{s.permissionless_mutable_fns}`")
            lines.append(f"- **Recommended algebraic lenses:** `{s.recommended_lenses}`")
            lines.append(f"- **Metrics:** `{json.dumps(s.metrics)}`")
            if s.live_state_extremes:
                lines.append(f"- **Live state extremes:** `{s.live_state_extremes}`")
            lines.append("")
        lines.append("## Killed Seams (Excluded from Hunting Budget)")
        lines.append("")
        for k in self.killed_seams:
            lines.append(f"- **[{k.verdict}]** `{', '.join(k.contracts)}` — {k.kill_reason}")
        return "\n".join(lines)


def _has_narrow_mask_ast(expr: Any, seen: set[int] | None = None) -> bool:
    import z3

    if seen is None:
        seen = set()
    if not z3.is_app(expr):
        return False
    eid = expr.get_id()
    if eid in seen:
        return False
    seen.add(eid)
    kind = expr.decl().kind()
    if kind == z3.Z3_OP_BAND and expr.num_args() == 2:
        for i in (0, 1):
            c = as_int(expr.arg(i))
            if c is not None and c > 0 and ((c + 1) & c) == 0:
                bits = c.bit_length()
                if 16 <= bits <= 192 and bits != 160:
                    return True
    for i in range(expr.num_args()):
        if _has_narrow_mask_ast(expr.arg(i), seen):
            return True
    return False


class SeamTriage:
    """Stage-0 Bytecode + Wall-1 Live-State Seam Scorer & Monotonicity Kill-Filter."""

    def __init__(
        self,
        contracts: dict[int, ContractArtifact],
        *,
        evm: ConcreteEVM | None = None,
        proxies: dict[int, int] | None = None,
        live_storage: dict[int, dict[int, int]] | None = None,
        sym_kwargs: dict[str, Any] | None = None,
        staticcall_cache: dict[tuple[int, str], bytes] | None = None,
    ) -> None:
        self.contracts = {a & MASK160: art for a, art in contracts.items()}
        self.proxies = {p & MASK160: i & MASK160 for p, i in (proxies or {}).items()}
        if live_storage is not None:
            self.live_storage = {a & MASK160: dict(s) for a, s in live_storage.items()}
        elif evm is not None:
            self.live_storage = {a: dict(evm.storage.get(a, {})) for a in self.contracts}
        else:
            self.live_storage = {}
        triage_sym_kwargs = {
            "max_paths": 12,
            "max_steps": 2500,
            "max_loop_unroll": 3,
            "max_lift_ms": 350,
            "max_total_states": 64,
        }
        if sym_kwargs:
            triage_sym_kwargs.update(sym_kwargs)
        self.stitcher = MultiContractStitcher(
            self.contracts,
            proxies=self.proxies,
            initial_concrete_storage=self.live_storage or None,
            sym_kwargs=triage_sym_kwargs,
            staticcall_cache=staticcall_cache,
        )

    def _cluster_components(self, report: SeamReport) -> list[list[int]]:
        """Union-Find connected components across contracts linked by ext_call or proxy edges."""
        addrs = list(self.contracts.keys())
        parent = {a: a for a in addrs}

        def find(x: int) -> int:
            while parent[x] != x:
                parent[x] = parent[parent[x]]
                x = parent[x]
            return x

        def union(x: int, y: int) -> None:
            rx, ry = find(x), find(y)
            if rx != ry:
                parent[rx] = ry

        for p, i in self.proxies.items():
            if p in parent and i in parent:
                union(p, i)

        for e in report.coupling_edges:
            if e["kind"] == "ext_call":
                src_name = e["from"].split(".", 1)[0]
                dst_name = e["to"].split(".", 1)[0]
                if src_name in self.stitcher.by_name and dst_name in self.stitcher.by_name:
                    union(self.stitcher.by_name[src_name], self.stitcher.by_name[dst_name])

        # Also link contracts whose runtime bytecode embeds another registered contract's
        # exact 20-byte address via PUSH20 (immutable strategy / diamond / router wiring!)
        addr_bytes_map = {a.to_bytes(20, "big"): a for a in addrs if a != 0}
        for a in addrs:
            code = self.contracts[a].runtime_bytecode
            if not code:
                continue
            for abytes, target_a in addr_bytes_map.items():
                if target_a != a and abytes in code:
                    union(a, target_a)

        groups: dict[int, list[int]] = {}
        for a in addrs:
            groups.setdefault(find(a), []).append(a)
        return list(groups.values())

    def _inspect_live_extremes(self, comp_addrs: list[int]) -> list[str]:
        extremes: list[str] = []
        for a in comp_addrs:
            st = self.live_storage.get(a)
            if not st:
                continue
            art = self.contracts[a]
            # Check small scalar base slots (0..15) for non-integer share ratios or near-empty pools
            scalars = [(sl, val) for sl, val in sorted(st.items()) if sl < 16 and val > 0]
            if len(scalars) >= 2:
                # Check if first two nonzero scalar accumulators (e.g., totalAssets / totalSupply) are non-divisible
                (s0, v0), (s1, v1) = scalars[0], scalars[1]
                if v0 != v1 and min(v0, v1) > 1 and (max(v0, v1) % min(v0, v1)) != 0:
                    extremes.append(f"{art.name}: non-integer scalar ratio slot[{s0}]={v0} vs slot[{s1}]={v1}")
            for sl, val in scalars:
                if 0 < val < 10_000:
                    extremes.append(f"{art.name}: low-magnitude live scalar slot[{sl}]={val} (dust/cliff regime)")
        return extremes

    def run(
        self,
        *,
        selectors_by_addr: dict[int, list[str]] | None = None,
    ) -> TriageReport:
        t0 = time.perf_counter()
        report = self.stitcher.build_coupling_report(selectors_by_addr=selectors_by_addr)
        components = self._cluster_components(report)

        targets: list[SeamScore] = []
        killed: list[SeamScore] = []

        for idx, comp_addrs in enumerate(components, 1):
            comp_names = [self.contracts[a].name for a in comp_addrs]
            comp_name_set = set(comp_names)
            perm_mut: list[str] = []
            priv_adm: list[str] = []
            all_mut_count = 0

            div_sites = 0
            div_fns = 0
            ext_call_edges = 0
            ts_mutators = 0
            loop_backedges = 0
            cei_windows = 0
            packed_or_narrow = 0
            aliasing_candidates = 0
            multi_bound_fns = 0
            written_slots_total = 0

            for fkey, fs in report.functions.items():
                cname = fkey.split(".", 1)[0]
                if cname not in comp_name_set:
                    continue
                addr = self.stitcher.by_name[cname]
                art = self.contracts[addr]
                cc = report.caller_classes.get(fkey, "UNKNOWN")
                writes_any = bool(fs.write_base_slots or fs.write_mapping_roots)
                has_call = any(any(ec.opcode in ("CALL", "DELEGATECALL") for ec in ps.ext_calls) for ps in fs.success_paths)
                is_mutable = writes_any or has_call
                if not is_mutable:
                    continue
                all_mut_count += 1
                if cc == "PRIVILEGED_ADMIN":
                    priv_adm.append(fkey)
                    continue
                if cc == "UNSAT" or not fs.success_paths:
                    continue

                perm_mut.append(fkey)
                written_slots_total += len(fs.write_base_slots) + len(fs.write_mapping_roots)

                # Rounding sites
                fn_divs = sum(len(p.div_ops) for p in fs.success_paths)
                div_sites += fn_divs
                if fn_divs > 0:
                    div_fns += 1

                # External calls
                fn_ext = sum(len(p.ext_calls) for p in fs.success_paths)
                ext_call_edges += fn_ext

                # Time dependence & loops
                if any(any("_timestamp" in str(g.expr) for g in ps.guards) for ps in fs.success_paths):
                    ts_mutators += 1
                loop_backedges += sum(len(ps.loop_bodies) for ps in fs.success_paths)

                # CEI & dirty mid-tx read-only reentrancy windows
                alerts = ReentrancyProber.scan_cei_and_dirty_calls(art, fs)
                cei_windows += sum(
                    1 for al in alerts if al["kind"] in ("CLASSIC_CEI_VIOLATION", "DIRTY_MID_TX_READ_ONLY_AND_CEI")
                )

                # Packed numeric fields or narrow non-address/non-bool bitmasks
                has_packed = any(
                    1 < sf.byte_size < 32 and not sf.type_label.startswith(("address", "bool"))
                    for sf in art.storage_fields
                )
                has_narrow = any(
                    _has_narrow_mask_ast(ps.storage_out) or any(_has_narrow_mask_ast(g.expr) for g in ps.guards if g.kind != "abi")
                    for ps in fs.success_paths
                )
                if has_packed or has_narrow:
                    packed_or_narrow += 1

                # Aliasing candidate (address parameter + mapping write)
                atypes = [t.strip() for t in art.arg_types(fs.selector)]
                if "address" in atypes and fs.write_mapping_roots:
                    aliasing_candidates += 1

                # Multi-bound feasibility-cliff candidate (>= 3 non-Panic business-logic guards on a single uint arg,
                # e.g. `u > 0`, `u * rate >= dust`, `u * rate <= ink * spot` — never counting Solidity 0.8 Panic(0x11)!)
                if len(atypes) == 1 and atypes[0].startswith("uint"):
                    biz_guards = sum(
                        1
                        for g in fs.success_paths[0].guards
                        if g.kind != "abi" and not g.revert_hint.startswith("Panic")
                    )
                    if biz_guards >= 3:
                        multi_bound_fns += 1

            # Cross-contract state edges inside this component
            comp_state_edges = sum(
                1
                for e in report.coupling_edges
                if e["kind"] == "state_wr"
                and e["from"].split(".", 1)[0] in comp_name_set
                and e["to"].split(".", 1)[0] in comp_name_set
            )
            live_extremes = self._inspect_live_extremes(comp_addrs)

            # V12 High-Impact Sink & External Dependency Density + Canonical OZ Boilerplate Filter
            sink_reports = [
                scan_high_impact_sinks(
                    self.contracts[a],
                    live_storage=self.live_storage.get(a),
                    is_implementation=(a in self.proxies.values()),
                )
                for a in comp_addrs
            ]
            crit_sinks = sum(sum(1 for sk in sr.high_impact_sinks if sk["severity"] == "critical") for sr in sink_reports)
            high_sinks = sum(sum(1 for sk in sr.high_impact_sinks if sk["severity"] == "high") for sr in sink_reports)
            ext_dep_addrs: set[int] = set()
            comp_addr_set = set(comp_addrs)
            for a in comp_addrs:
                for p_addr in extract_push20_addresses(self.contracts[a].runtime_bytecode):
                    if p_addr not in comp_addr_set:
                        ext_dep_addrs.add(p_addr)
            all_oz_boilerplate = all(sr.is_canonical_oz_boilerplate and not sr.high_impact_sinks for sr in sink_reports)

            metrics = {
                "contract_count": len(comp_addrs),
                "permissionless_mutable": len(perm_mut),
                "privileged_admin": len(priv_adm),
                "ext_calls": ext_call_edges,
                "ext_dep_addresses": len(ext_dep_addrs),
                "critical_sinks": crit_sinks,
                "high_sinks": high_sinks,
                "canonical_oz_boilerplate": all_oz_boilerplate,
                "state_wr_edges": comp_state_edges,
                "div_sites": div_sites,
                "div_fns": div_fns,
                "timestamp_mutators": ts_mutators,
                "loop_backedges": loop_backedges,
                "cei_dirty_windows": cei_windows,
                "packed_or_narrow": packed_or_narrow,
                "aliasing_candidates": aliasing_candidates,
                "multi_bound_fns": multi_bound_fns,
            }

            seam_id = f"SEAM-{idx:02d}"

            # --- HARD KILL SWITCHES (Stage 0) ---
            if all_oz_boilerplate:
                killed.append(
                    SeamScore(
                        seam_id=seam_id,
                        contracts=comp_names,
                        verdict="KILL_OZ_BOILERPLATE",
                        dimensionality_score=0,
                        kill_reason=(
                            f"Canonical unmodified OpenZeppelin boilerplate ({[sr.oz_fingerprint for sr in sink_reports]}) "
                            f"with 0 custom high-impact sinks — excluded from worker budget."
                        ),
                        permissionless_mutable_fns=perm_mut,
                        privileged_admin_fns=priv_adm,
                        metrics=metrics,
                    )
                )
                continue

            if all_mut_count == 0:
                killed.append(
                    SeamScore(
                        seam_id=seam_id,
                        contracts=comp_names,
                        verdict="KILL_ZERO_STATE_MUTATION",
                        dimensionality_score=0,
                        kill_reason="Zero state-mutating functions (pure view/library periphery).",
                        metrics=metrics,
                    )
                )
                continue

            if len(perm_mut) == 0 and len(priv_adm) > 0:
                killed.append(
                    SeamScore(
                        seam_id=seam_id,
                        contracts=comp_names,
                        verdict="KILL_ADMIN_ONLY",
                        dimensionality_score=0,
                        kill_reason=f"100% of mutable entrypoints ({len(priv_adm)}) are PRIVILEGED_ADMIN; zero EOA attack surface.",
                        privileged_admin_fns=priv_adm,
                        metrics=metrics,
                    )
                )
                continue

            # Pure 1D monotone kill: isolated single contract, zero ext calls, zero loops/time,
            # zero CEI windows, zero narrow/packed casts, zero multi-bound cliffs, and <= 1 rounding site
            # without multi-mapping aliasing risk (e.g. UsdsJoin / 1-to-1 linear wrapper).
            # Treat DELEGATECALL / CALL targets and bytecode-embedded immutable targets as real coupling!
            is_1d_monotone = (
                len(comp_addrs) == 1
                and ext_call_edges == 0
                and ts_mutators == 0
                and loop_backedges == 0
                and cei_windows == 0
                and packed_or_narrow == 0
                and div_sites == 0
                and multi_bound_fns == 0
                and aliasing_candidates == 0
            )
            if is_1d_monotone:
                killed.append(
                    SeamScore(
                        seam_id=seam_id,
                        contracts=comp_names,
                        verdict="KILL_PURE_1D_MONOTONE",
                        dimensionality_score=1,
                        kill_reason=(
                            "Isolated 1D linear/monotone contract: zero cross-contract calls, zero DIV/MOD rounding, "
                            "zero time/loop/packed/aliasing/cliff complexity."
                        ),
                        permissionless_mutable_fns=perm_mut,
                        privileged_admin_fns=priv_adm,
                        metrics=metrics,
                    )
                )
                continue

            # --- DIMENSIONALITY & HIGH-ROI BUG-DENSITY SCORING (V12) ---
            score = (
                25 * crit_sinks
                + 12 * high_sinks
                + 12 * (len(comp_addrs) - 1)
                + 8 * min(len(ext_dep_addrs), 8)
                + 8 * cei_windows
                + 6 * ext_call_edges
                + 6 * ts_mutators
                + 6 * loop_backedges
                + 5 * packed_or_narrow
                + 4 * div_sites
                + 4 * multi_bound_fns
                + 3 * aliasing_candidates
                + comp_state_edges
                + 3 * len(live_extremes)
            )
            lenses: list[str] = []
            if len(ext_dep_addrs) > 0 or ext_call_edges > 0:
                lenses.append("EXTERNAL_DEPENDENCY_SHOCK_MATRIX")
            if cei_windows > 0:
                lenses.append("READ_ONLY_OR_CEI_REENTRANCY")
            if ext_call_edges > 0:
                lenses.append("READONLY_REENTRANCY_OBSERVER")
            if crit_sinks > 0 or high_sinks > 0:
                lenses.append("HIGH_IMPACT_SINK_DEEP_PROBE")
            if len(comp_addrs) >= 2 and ext_call_edges > 0:
                lenses.append("CROSS_CONTRACT_MULTI_ACTOR_INFLATION")
            if ts_mutators > 0:
                lenses.append("STALE_ACCRUAL_ARBITRAGE")
            if div_sites > 0:
                lenses.append("CEGAR_ROUNDING_ENVELOPE_AND_N_STEP_ACCEL")
            if loop_backedges > 0:
                lenses.append("BYTECODE_LOOP_RECURRENCE_ACCEL")
            if packed_or_narrow > 0:
                lenses.append("BV256_NARROW_TRUNCATION_ORACLE")
            if multi_bound_fns > 0:
                lenses.append("FEASIBILITY_CLIFF_FORALL_INVERSION")
            if aliasing_candidates > 0:
                lenses.append("FUNCTIONAL_ARRAY_ALIASING_PROBE")
            if not lenses:
                lenses.append("GENERAL_CEGAR_REDUCTION")

            verdict = "HUNT_PRIORITY_1" if (score >= 12 or len(comp_addrs) >= 2 or cei_windows > 0 or ts_mutators > 0) else "HUNT_PRIORITY_2"
            targets.append(
                SeamScore(
                    seam_id=seam_id,
                    contracts=comp_names,
                    verdict=verdict,
                    dimensionality_score=score,
                    permissionless_mutable_fns=perm_mut,
                    privileged_admin_fns=priv_adm,
                    metrics=metrics,
                    recommended_lenses=lenses,
                    live_state_extremes=live_extremes,
                )
            )

        targets.sort(key=lambda s: s.dimensionality_score, reverse=True)
        return TriageReport(
            elapsed_ms=(time.perf_counter() - t0) * 1000.0,
            total_contracts=len(self.contracts),
            target_seams=targets,
            killed_seams=killed,
            seam_report=report,
        )
