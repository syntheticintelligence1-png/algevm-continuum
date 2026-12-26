"""Command-line interface for `algevm` (`python3 -m algevm <subcommand>`).

Subcommands:
  precompile <files...>   Compile Solidity files via solar.exe/solc into `.algevm_cache/`
                          (run natively on Windows for zero-interop WSL Z3 execution!)
  inspect <sol_or_hex>    Inspect selectors, storage layout, bytecode size & caller classes
  lift <file.sol> <Contract> <sig>
                          Symbolically lift one function and print paths, guards, div_ops, loops
  audit <files...>        Run zero-hint autonomous `SeamAuditor` sweep and export JSON/Markdown
  benchmark               Run the full real-bytecode verification benchmark suite
"""

from __future__ import annotations

import argparse
import json
import pathlib
import sys
from typing import Any


def _load_sol_files(paths: list[str]) -> dict[str, str]:
    sources: dict[str, str] = {}
    for raw in paths:
        p = pathlib.Path(raw)
        if p.is_dir():
            for sf in sorted(p.rglob("*.sol")):
                sources[sf.name] = sf.read_text(encoding="utf-8")
        elif p.is_file():
            sources[p.name] = p.read_text(encoding="utf-8")
        else:
            raise FileNotFoundError(f"Source path not found: {raw}")
    if not sources:
        raise ValueError("No .sol files found.")
    return sources


def cmd_precompile(args: argparse.Namespace) -> int:
    from algevm.compiler import compile_solidity

    sources = _load_sol_files(args.paths)
    arts = compile_solidity(sources, evm_version=args.evm_version, optimizer=not args.no_opt)
    print(f"Compiled & cached {len(arts)} contract(s): {sorted(arts.keys())}")
    for name, art in sorted(arts.items()):
        print(f"  - {name}: runtime={len(art.runtime_bytecode)}B, methods={len(art.method_identifiers)}, storage_fields={len(art.storage_fields)}")
    return 0


def cmd_inspect(args: argparse.Namespace) -> int:
    from algevm.compiler import artifact_from_raw_bytecode, compile_solidity

    p = pathlib.Path(args.target)
    if p.suffix == ".sol":
        arts = compile_solidity({p.name: p.read_text(encoding="utf-8")})
        for name, art in sorted(arts.items()):
            print(f"=== {name} ({len(art.runtime_bytecode)}B runtime) ===")
            print("  Storage layout:")
            for sf in art.storage_fields:
                print(f"    slot={sf.slot} off={sf.offset} ({sf.byte_size}B) {sf.label}: {sf.type_label}")
            print("  Selectors:")
            for sig, sel in sorted(art.method_identifiers.items()):
                print(f"    0x{sel}  {sig}")
        return 0
    raw = p.read_text(encoding="utf-8").strip() if p.is_file() else args.target
    art = artifact_from_raw_bytecode("RawContract", raw)
    print(f"=== RawContract ({len(art.runtime_bytecode)}B runtime) ===")
    print(f"  Discovered {len(art.method_identifiers)} PUSH4 selectors: {sorted(art.method_identifiers.values())}")
    return 0


def cmd_lift(args: argparse.Namespace) -> int:
    from algevm.compiler import compile_solidity
    from algevm.sym_evm import SymbolicEVM

    sources = _load_sol_files([args.file])
    arts = compile_solidity(sources)
    if args.contract not in arts:
        raise KeyError(f"Contract {args.contract!r} not in {sorted(arts.keys())}")
    art = arts[args.contract]
    sym = SymbolicEVM(max_paths=args.max_paths)
    fs = sym.lift_function(art, args.sig)
    print(f"Lifted {art.name}.{fs.signature} (0x{fs.selector}) in {fs.elapsed_ms:.1f}ms")
    print(f"  success_paths={len(fs.success_paths)}, truncated={fs.truncated_paths}")
    print(f"  read_base={sorted(fs.read_base_slots)}, write_base={sorted(fs.write_base_slots)}")
    print(f"  read_maps={sorted(fs.read_mapping_roots)}, write_maps={sorted(fs.write_mapping_roots)}")
    for ps in fs.success_paths:
        print(f"  [Path {ps.path_id}] guards={len(ps.guards)} divs={len(ps.div_ops)} ext_calls={len(ps.ext_calls)} loops={len(ps.loop_bodies)}")
        for g in ps.guards:
            if g.kind != "abi":
                print(f"    guard {g.tag_id} ({g.kind}) @ {g.source_loc} hint={g.revert_hint}")
    return 0


def cmd_audit(args: argparse.Namespace) -> int:
    from algevm.auditor import DEFAULT_PROBE_EOA, SeamAuditor
    from algevm.compiler import compile_solidity
    from algevm.concrete_evm import ConcreteEVM
    from algevm.continuum_bridge import write_continuum_bundle

    sources = _load_sol_files(args.paths)
    arts = compile_solidity(sources)
    evm = ConcreteEVM()
    deployer = 0xDEDE000000000000000000000000000000000003
    deployed: dict[int, Any] = {}
    for name, art in arts.items():
        if args.contracts and name not in args.contracts:
            continue
        try:
            addr = evm.deploy_artifact(art, deployer)
        except Exception:
            # Fallback for contracts requiring constructor args: install raw runtime bytecode at synthetic address
            addr = (0xCAFE0000 + len(deployed) + 1)
            evm.install_artifact(art, addr)
        deployed[addr] = art

    auditor = SeamAuditor(deployed, evm=evm, probe_eoa=DEFAULT_PROBE_EOA)
    bundle = auditor.audit(timeout_ms=args.timeout_ms)
    if args.out_dir:
        paths = write_continuum_bundle(bundle, args.out_dir)
        print(f"Wrote Continuum/War-Room bundle to {args.out_dir}: {[str(p) for p in paths.values()]}")
    if args.json:
        print(bundle.to_json(indent=2))
    else:
        print(bundle.to_markdown())
    return 0


def cmd_triage(args: argparse.Namespace) -> int:
    from algevm.compiler import compile_solidity
    from algevm.concrete_evm import ConcreteEVM
    from algevm.triage import SeamTriage

    sources = _load_sol_files(args.paths)
    arts = compile_solidity(sources)
    evm = ConcreteEVM()
    deployer = 0xDEDE000000000000000000000000000000000003
    deployed: dict[int, Any] = {}
    for name, art in arts.items():
        try:
            addr = evm.deploy_artifact(art, deployer)
        except Exception:
            addr = 0xCAFE0000 + len(deployed) + 1
            evm.install_artifact(art, addr)
        deployed[addr] = art

    tri = SeamTriage(deployed, evm=evm).run()
    if args.out_dir:
        outp = pathlib.Path(args.out_dir)
        outp.mkdir(parents=True, exist_ok=True)
        (outp / "TRIAGE_REPORT.json").write_text(tri.to_json(indent=2), encoding="utf-8")
        (outp / "TRIAGE_REPORT.md").write_text(tri.to_markdown(), encoding="utf-8")
    print(tri.to_json(indent=2) if args.json else tri.to_markdown())
    return 0


def cmd_benchmark(args: argparse.Namespace) -> int:
    import subprocess
    suite = pathlib.Path(__file__).resolve().parent.parent / "tests" / "test_algevm_beast_suite.py"
    return subprocess.call([sys.executable, "-u", str(suite)])


def cmd_preflight(args: argparse.Namespace) -> int:
    from algevm.preflight import MultiChainActivityPreflight

    spec = json.loads(pathlib.Path(args.spec).read_text(encoding="utf-8-sig"))
    rep = MultiChainActivityPreflight(timeout_s=args.timeout_s).run(
        spec,
        min_tvl_usd=args.min_tvl_usd,
        manifold_dir=args.manifold or None,
    )
    print(json.dumps(rep.to_dict(), indent=2))
    return 0 if (rep.verdict != "NO_GO_PAUSED_OR_DUST" or not args.strict) else 2


def cmd_tui(args: argparse.Namespace) -> int:
    from algevm.tui import launch_tui

    return launch_tui(
        manifold_dir=args.manifold or None,
        snapshot_path=args.snapshot or None,
        demo=bool(args.demo or not args.manifold),
        watch=bool(args.watch),
        once=bool(args.once),
        tab=int(args.tab),
    )


def cmd_gate(args: argparse.Namespace) -> int:
    from algevm.receipts import verify_v9_receipt_gate

    rep = verify_v9_receipt_gate(
        args.manifold,
        require_socratic_dialectic=True,
        require_v11_formal=True,
        require_v12_attack_first=True,
        require_v13_novelty=True,
        require_v14_steering=True,
        require_wave2_selfplay=bool(getattr(args, "require_wave2", False)),
    )
    print(json.dumps(rep.to_dict(), indent=2))
    return 0 if rep.passed else 2


def cmd_known_issues(args: argparse.Namespace) -> int:
    from algevm.known_issues import KnownIssue, add_source, fetch_github, load_corpus, parse_report

    for url in args.github:
        add_source(args.manifold, url, fetch_github(url))
    for name in args.report:
        add_source(args.manifold, name, parse_report(pathlib.Path(name).read_text(encoding="utf-8"), name))
    for name in args.json:
        rows = json.loads(pathlib.Path(name).read_text(encoding="utf-8"))
        add_source(args.manifold, name, [KnownIssue(str(r["issue_id"]), str(r["text"]), name) for r in rows])
    corpus = load_corpus(args.manifold)
    if corpus is None:
        print("No sources loaded. Pass --github, --report or --json.", file=sys.stderr)
        return 2
    print(json.dumps({"sources": corpus["sources"], "issues": [i.issue_id for i in corpus["issues"]]}, indent=2))
    return 0


def cmd_wave2_targets(args: argparse.Namespace) -> int:
    from algevm.wave2_selfplay import CompositionalSelfPlayEngine

    targets = CompositionalSelfPlayEngine.mine_wave2_targets(
        args.manifold,
        max_cross_pairs=int(args.max_cross_pairs),
    )
    briefs = CompositionalSelfPlayEngine.render_wave2_briefs(
        targets,
        target_name=str(args.target),
        manifold_dir=str(args.manifold),
        snapshot_path=str(args.snapshot or ""),
        max_workers=int(args.max_workers),
    )
    bundle = {
        "schema": "algevm.wave2_targets.v14_2",
        "manifold_dir": str(args.manifold),
        "target_name": str(args.target),
        "target_count": len(targets),
        "targets": [t.to_dict() for t in targets],
        "worker_briefs": briefs,
    }
    if args.out:
        outp = pathlib.Path(args.out)
        outp.parent.mkdir(parents=True, exist_ok=True)
        outp.write_text(json.dumps(bundle, indent=2), encoding="utf-8")
    print(json.dumps(bundle, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="algevm", description="Bytecode-to-Z3 Neuro-Symbolic Adversarial Algebraic Verification Engine")
    sub = p.add_subparsers(dest="cmd", required=True)

    sp = sub.add_parser("precompile", help="Compile Solidity sources into .algevm_cache/ (native Windows safe)")
    sp.add_argument("paths", nargs="+")
    sp.add_argument("--evm-version", default="prague")
    sp.add_argument("--no-opt", action="store_true")
    sp.set_defaults(func=cmd_precompile)

    si = sub.add_parser("inspect", help="Inspect Solidity artifacts or raw hex bytecode selectors")
    si.add_argument("target")
    si.set_defaults(func=cmd_inspect)

    sl = sub.add_parser("lift", help="Lift one Solidity function into exact Z3 PathSummary ASTs")
    sl.add_argument("file")
    sl.add_argument("contract")
    sl.add_argument("sig")
    sl.add_argument("--max-paths", type=int, default=32)
    sl.set_defaults(func=cmd_lift)

    sa = sub.add_parser("audit", help="Run autonomous zero-hint SeamAuditor sweep")
    sa.add_argument("paths", nargs="+")
    sa.add_argument("--contracts", nargs="*")
    sa.add_argument("--timeout-ms", type=int, default=2500)
    sa.add_argument("--out-dir", default="")
    sa.add_argument("--json", action="store_true")
    sa.set_defaults(func=cmd_audit)

    st = sub.add_parser("triage", help="Run Stage-0 Seam Triage & Non-Monotonicity Kill-Filter")
    st.add_argument("paths", nargs="+")
    st.add_argument("--out-dir", default="")
    st.add_argument("--json", action="store_true")
    st.set_defaults(func=cmd_triage)

    sb = sub.add_parser("benchmark", help="Run full real-bytecode verification benchmark suite")
    sb.set_defaults(func=cmd_benchmark)

    spref = sub.add_parser("preflight", help="Run 15s Wall-1 read-only multi-chain TVL & pause pre-flight gate")
    spref.add_argument("--spec", required=True, help="JSON spec listing chains, contracts, tokens, and pause probes")
    spref.add_argument("--min-tvl-usd", type=float, default=1_000_000.0)
    spref.add_argument("--timeout-s", type=float, default=4.0)
    spref.add_argument("--manifold", default="")
    spref.add_argument("--strict", action="store_true", help="Exit code 2 on NO_GO_PAUSED_OR_DUST")
    spref.set_defaults(func=cmd_preflight)

    sg = sub.add_parser("gate", help="Run every receipt gate, including the V14 agent-steering gate")
    sg.add_argument("--manifold", required=True)
    sg.add_argument("--require-wave2", action="store_true", help="Also enforce V14.2 Wave-2 self-play receipt gate")
    sg.set_defaults(func=cmd_gate)

    ski = sub.add_parser("known-issues", help="Load published audits and known issues that findings are compared with")
    ski.add_argument("--manifold", required=True)
    ski.add_argument("--github", action="append", default=[], metavar="URL", help="Public issue or PR; commits tagged with issue IDs are split")
    ski.add_argument("--report", action="append", default=[], metavar="FILE", help="Audit report as text; a line starting with an ID starts an issue")
    ski.add_argument("--json", action="append", default=[], metavar="FILE", help="List of {issue_id, text}; an empty list records a source with no issues")
    ski.set_defaults(func=cmd_known_issues)

    sw2 = sub.add_parser("wave2-targets", help="Deterministically mine Wave-2 patch-self-play & compositional escalation targets from Wave-1 receipts/blackboard")
    sw2.add_argument("--manifold", required=True)
    sw2.add_argument("--target", default="target")
    sw2.add_argument("--snapshot", default="")
    sw2.add_argument("--max-cross-pairs", type=int, default=8)
    sw2.add_argument("--max-workers", type=int, default=4)
    sw2.add_argument("--out", default="", help="Optional JSON file path to save mined Wave-2 targets and worker briefs")
    sw2.set_defaults(func=cmd_wave2_targets)

    stui = sub.add_parser("tui", help="Launch Continuum V9 x algevm pure-ASCII Terminal Command Center")
    stui.add_argument("--manifold", default="", help="Continuum V9 manifold directory to watch live")
    stui.add_argument("--snapshot", default="", help="Optional Wall-1 bytecode/storage snapshot JSON")
    stui.add_argument("--demo", action="store_true", help="Render rich demo preview state")
    stui.add_argument("--watch", action="store_true", help="Start with 2s live auto-watch enabled")
    stui.add_argument("--once", action="store_true", help="Print a single static frame and exit")
    stui.add_argument("--tab", type=int, default=1, choices=[1, 2, 3, 4, 5], help="Initial view tab (1-5)")
    stui.set_defaults(func=cmd_tui)
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
