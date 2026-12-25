"""Run ALL Continuum V12 x algevm v2.0 + V7..V11 test suites + live V12 dep-hydrator & OZ-filter smoke check."""

from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path

TESTS_DIR = Path("/mnt/c/Users/omara/.gemini/antigravity/scratch/algevm/tests")
SUITES = [
    "test_v13_1_novelty_irreducibility.py",
    "test_v13_generator_moat.py",
    "test_v12_2_engine_first_and_continual_memory.py",
    "test_v12_1_soundness_and_accesslist.py",
    "test_v12_attack_first_moat.py",
    "test_v11_apex_breakthrough.py",
    "test_v10_cyborg_moat.py",
    "test_v9_1_monstrosity_upgrades.py",
    "test_v9_induction_desync_swarm_moat.py",
    "test_layers_2_3_4_moat.py",
    "test_algevm_beast_suite.py",
]

t_all = time.perf_counter()
failed = []
for s in SUITES:
    p = TESTS_DIR / s
    if not p.exists():
        print(f"[SKIP] {s} missing")
        continue
    t0 = time.perf_counter()
    r = subprocess.run([sys.executable, "-u", str(p)], capture_output=True, text=True)
    dt = time.perf_counter() - t0
    if r.returncode == 0:
        last_line = [ln for ln in r.stdout.strip().splitlines() if ln.strip()][-1] if r.stdout.strip() else "OK"
        print(f"[PASS] {s:42s} ({dt:5.1f}s) | {last_line[:90]}")
    else:
        print(f"[FAIL] {s:42s} ({dt:5.1f}s) rc={r.returncode}")
        print(r.stdout[-1000:])
        print(r.stderr[-1000:])
        failed.append(s)

# Also verify real Wall-1 DependencyHydrator & SinkScanner on Origin Protocol's deployed contracts!
print("\n=== V12 LIVE SMOKE CHECK: SINK SCAN + REAL PUSH20/DEP HYDRATION ON ORIGIN ===")
from algevm.compiler import artifact_from_raw_bytecode
from algevm.dep_hydrator import ExternalDependencyHydrator, extract_push20_addresses
from algevm.shock_engine import scan_high_impact_sinks

eth_snap = json.loads(Path("/mnt/c/Users/omara/.gemini/antigravity/scratch/origin-v11/wall1_wave2_eth_snapshot.json").read_text())
for cname in ["Origin_Timelock", "Origin_Governance", "WETH_ARM_live", "xOGN_Staking", "OETH_BeaconProofs"]:
    c = eth_snap["contracts"][cname]
    code_hex = c.get("impl_code") or c["code"]
    addr = int(c.get("impl_address") or c["address"], 16)
    art = artifact_from_raw_bytecode(cname, bytes.fromhex(code_hex[2:]), address=addr)
    sr = scan_high_impact_sinks(art, is_implementation=bool(c.get("impl_address")))
    p20 = extract_push20_addresses(art.runtime_bytecode)
    print(f"  {cname:22s} | roi={sr.roi_priority:16s} | oz={sr.is_canonical_oz_boilerplate!s:5s}({sr.oz_fingerprint or '-'}) | ext_deps(PUSH20)={len(p20):2d} | sinks={[x['sink'] for x in sr.high_impact_sinks]}")

# Hydrate REAL external dependencies of live WETH_ARM (strictly Wall-1 read-only!)
weth_arm = eth_snap["contracts"]["WETH_ARM_live"]
weth_arm_addr = int(weth_arm["address"], 16)
weth_arm_code = bytes.fromhex((weth_arm.get("impl_code") or weth_arm["code"])[2:])
hydrator = ExternalDependencyHydrator(
    ["https://ethereum-rpc.publicnode.com", "https://eth.drpc.org", "https://1rpc.io/eth"],
    chain_id=1,
)
bundle = hydrator.discover_and_capture(
    {weth_arm_addr: weth_arm_code},
    block_number=None,
    max_deps=10,
    base_slots_per_dep=12,
    max_depth=1,
)
print(f"  [DEP-HYDRATOR] Discovered & captured {len(bundle.dependencies)} REAL external deps of WETH_ARM in {bundle.elapsed_ms:.0f}ms:")
for a, dep in sorted(bundle.dependencies.items()):
    print(f"    - 0x{a:040x} role={dep.role_hint:18s} code={len(dep.code_bytes):5d}B impl={len(dep.impl_code_bytes):5d}B slots={len(dep.storage):2d} bal_slot={dep.balance_of_slot}")

# Verify CLI --strict-v12 gate works cleanly on Origin's manifold!
r_cli = subprocess.run(
    [
        sys.executable, "-m", "continuum", "algevm-gate",
        "--manifold", "/mnt/c/Users/omara/.gemini/antigravity/scratch/origin-v11/v11_manifold",
        "--strict", "--strict-v10", "--strict-v11", "--strict-v12",
    ],
    capture_output=True, text=True,
)
print(f"\n[CLI --strict-v12] rc={r_cli.returncode} | {json.loads(r_cli.stdout)['summary'] if r_cli.stdout.strip().startswith('{') else r_cli.stdout[-200:]}")
if r_cli.returncode != 0:
    failed.append("cli_strict_v12")

print(f"\nTOTAL ELAPSED: {time.perf_counter() - t_all:.1f}s | FAILED: {failed}")
sys.exit(1 if failed else 0)
