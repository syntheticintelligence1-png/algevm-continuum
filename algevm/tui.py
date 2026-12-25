"""Continuum V9 x algevm — Pure-ASCII Terminal Command Center (`tui.py`).

Zero-dependency (Python stdlib only), true-color ANSI + ASCII-art terminal UI that runs
natively in its own standalone Windows Terminal / PowerShell / WSL window.

Features:
  - 5 interactive views (`[1] DECK`, `[2] SEAMS/DESYNC`, `[3] CEGAR/JUDO`, `[4] LEDGER`, `[5] OPS`)
  - Live `[W]` Auto-Watch mode (2s refresh) observing real `<manifold>/artifacts/algevm_receipts/`
    while an Antigravity `/swarm` or `run_workflow` executes in parallel!
  - Live SHA-256 tamper verification on every receipt file on disk
  - Interactive single-key execution of Continuum V9 CLI commands (`[T]`, `[D]`, `[G]`, `[H]`, `[B]`)
  - `--demo` preview mode & `--once` single-frame snapshot mode
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time
from typing import Any

from algevm.receipts import (
    load_and_verify_receipts,
    receipts_dir_for,
    verify_v9_receipt_gate,
)

# ============================================================================
# ANSI TrueColor Phosphor-Terminal Palette (Pure Terminal Vibes)
# ============================================================================
ESC = "\x1b"
RESET = f"{ESC}[0m"
BOLD = f"{ESC}[1m"
DIM = f"{ESC}[2m"

FG_PHOSPHOR = f"{ESC}[38;2;57;255;136m"   # #39ff88 primary phosphor green
FG_MINT     = f"{ESC}[38;2;152;255;198m"  # #98ffc6 bright accent
FG_CYAN     = f"{ESC}[38;2;76;232;255m"   # #4ce8ff bytecode / Z3 telemetry
FG_AMBER    = f"{ESC}[38;2;255;184;77m"   # #ffb84d warnings / heat / desync
FG_CRIMSON  = f"{ESC}[38;2;255;77;109m"   # #ff4d6d blocked / CTI / tamper
FG_SLATE    = f"{ESC}[38;2;108;128;118m"  # #6c8076 muted borders / dim labels
FG_WHITE    = f"{ESC}[38;2;226;238;232m"  # #e2eee8 crisp body text
BG_PANEL    = f"{ESC}[48;2;12;18;16m"     # subtle dark status bar
BG_ACTIVE   = f"{ESC}[48;2;22;58;38m"     # active tab highlight

ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")

ALGEVM_ROOT = Path(__file__).resolve().parent.parent
CONTINUUM_ROOT = ALGEVM_ROOT.parent / "continuum-v6"

ROSTER_SPEC = [
    ("01", "stage0-compiler", "stage0_compiler",      "Triage + Cluster"),
    ("02", "desync-inductor", "desync_inductor",      "256b Desync+Ind"),
    ("03", "seam-math-1..3",  "seam_mathematician",   "Algebra + CEGAR"),
    ("04", "judo-router",     "proof_judo_router",    "PC Guard Route"),
    ("05", "nstep-escalator", "nstep_escalator",      "Semigrp n<=1e6"),
    ("06", "cross-collider",  "cross_seam_collider",  "Multi-Book Splc"),
    ("07", "prosecutor",      "clean_room_prosecutor","5-Gate+V9 Seal"),
]

ASCII_LOGO = [
    r"    ___    __    ______ _______    ____  ___    //  CONTINUUM V9.0",
    r"   /   |  / /   / ____// ____/ |  / /  |/  /   //   NEURO-SYMBOLIC EVM MOAT",
    r"  / /| | / /   / / __ / __/  | | / / /|_/ /   //    EVM -> Z3 -> CEGAR -> INDUCT -> JUDO",
    r" / ___ |/ /___/ /_/ // /___  | |/ / /  / /   //     [WALL-1: READ-ONLY] [WALL-2: LOCAL EVM]",
    r"/_/  |_/_____/\____//_____/  |___/_/  /_/   //      SHA-256 ANTI-BYPASS SWARM COMMAND DECK",
]


def _enable_windows_ansi() -> None:
    if os.name != "nt":
        return
    try:
        import ctypes
        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
        mode = ctypes.c_uint32()
        if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            kernel32.SetConsoleMode(handle, mode.value | 0x0004)  # ENABLE_VIRTUAL_TERMINAL_PROCESSING
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
    except Exception:
        pass


def _strip_ansi(s: str) -> str:
    return ANSI_RE.sub("", s)


def _vis_len(s: str) -> int:
    return len(_strip_ansi(s))


def _pad(s: str, width: int, align: str = "left") -> str:
    vl = _vis_len(s)
    if vl > width:
        # Truncate cleanly preserving RESET
        raw = _strip_ansi(s)
        cut = raw[: max(0, width - 1)] + ("~" if width >= 2 else "")
        return cut + RESET
    gap = width - vl
    if align == "right":
        return (" " * gap) + s
    if align == "center":
        left = gap // 2
        return (" " * left) + s + (" " * (gap - left))
    return s + (" " * gap)


def _box(title: str, lines: list[str], width: int, *, border_color: str = FG_SLATE, title_color: str = FG_PHOSPHOR) -> list[str]:
    inner = max(10, width - 4)
    clean_title = f" {title} "
    rem = max(0, width - 2 - len(clean_title) - 2)
    top = f"{border_color}+--{title_color}{BOLD}{clean_title}{RESET}{border_color}{'-' * rem}+{RESET}"
    out = [top]
    for ln in lines:
        out.append(f"{border_color}| {RESET}{_pad(ln, inner)}{border_color} |{RESET}")
    out.append(f"{border_color}+{'-' * (width - 2)}+{RESET}")
    return out


def _hstack(left_lines: list[str], right_lines: list[str], left_w: int, right_w: int, gap: int = 2) -> list[str]:
    h = max(len(left_lines), len(right_lines))
    pad_l = " " * left_w
    pad_r = " " * right_w
    sp = " " * gap
    out: list[str] = []
    for i in range(h):
        l = left_lines[i] if i < len(left_lines) else pad_l
        r = right_lines[i] if i < len(right_lines) else pad_r
        out.append(f"{l}{sp}{r}")
    return out


def _bar(val: int, max_val: int, width: int = 16, *, color: str = FG_PHOSPHOR) -> str:
    if max_val <= 0:
        filled = 0
    else:
        filled = max(0, min(width, round((val / max_val) * width)))
    return f"{color}{'#' * filled}{FG_SLATE}{'.' * (width - filled)}{RESET}"


def _to_wsl_path(p: str) -> str:
    s = str(p).strip().replace("\\", "/")
    if s.startswith("/mnt/") or s.startswith("/"):
        return s
    if len(s) >= 2 and s[1] == ":":
        return f"/mnt/{s[0].lower()}{s[2:]}"
    return s


# ============================================================================
# Live State Loader (Reads Real Manifold Artifacts + Optional Demo Showcase)
# ============================================================================

def _build_demo_state() -> dict[str, Any]:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {
        "mode": "DEMO_PREVIEW",
        "manifold": "<DEMO: pass --manifold PATH to monitor a live Swarm>",
        "snapshot": "<DEMO: 24KB Production Benchmark Profile>",
        "gate": {
            "passed": True,
            "total_receipts": 11,
            "counts_by_kind": {
                "triage": 1, "lift": 4, "desync": 1, "cegar": 2,
                "induction": 1, "nstep": 1, "judo": 1, "composition": 1, "prosecutor_gate": 1,
            },
            "distinct_roles": [
                "stage0_compiler", "desync_inductor", "seam_mathematician",
                "proof_judo_router", "nstep_escalator", "clean_room_prosecutor",
            ],
            "distinct_agents": [
                "stage0-01", "desync-01", "math-seam01", "judo-01", "nstep-01", "prosecutor-09",
            ],
            "violations": [],
            "summary": "V9 GATE PASSED (11 sealed receipts, 6 roles, 6 agents)",
        },
        "shards": {
            "elapsed_ms": 8877.0,
            "total_contracts": 7,
            "target_seams": [
                {
                    "seam_id": "SEAM-01",
                    "contracts": ["VaultGammaPool", "VaultShortStrategy", "VaultRepayStrategy", "CPMMMath"],
                    "verdict": "HUNT_PRIORITY_1",
                    "dimensionality_score": 400,
                    "recommended_lenses": ["CROSS_FUNCTION_DESYNC_256B", "CEGAR_ROUNDING_ENVELOPE", "PROOF_JUDO_ROUTING"],
                    "permissionless_mutable_fns": ["VaultShortStrategy._withdraw", "VaultShortStrategy._redeem", "VaultRepayStrategy._repayLiquidityWithLP"],
                },
                {
                    "seam_id": "SEAM-02",
                    "contracts": ["DeltaSwapPair"],
                    "verdict": "HUNT_PRIORITY_2",
                    "dimensionality_score": 168,
                    "recommended_lenses": ["CEGAR_ROUNDING_ENVELOPE_AND_N_STEP_ACCEL", "FEASIBILITY_CLIFF_FORALL_INVERSION"],
                    "permissionless_mutable_fns": ["DeltaSwapPair.swap", "DeltaSwapPair.mint", "DeltaSwapPair.burn"],
                },
            ],
            "killed_seams": [
                {"seam_id": "KILL-01", "contracts": ["GovAdminVault"], "verdict": "KILL_ADMIN_ONLY", "kill_reason": "All mutable selectors PRIVILEGED_ADMIN"},
                {"seam_id": "KILL-02", "contracts": ["Simple1DWrapper"], "verdict": "KILL_PURE_1D_MONOTONE", "kill_reason": "1D monotone scalar wrapper (0 cross-contract coupling)"},
            ],
        },
        "desyncs": {
            "functions_scanned": 23,
            "alert_count": 2,
            "alerts": [
                {
                    "alert_id": "DESYNC-001",
                    "severity_hint": "HIGH_PRIORITY_COUPLED_DESYNC",
                    "contract": "ERC7201CoupledVault",
                    "asymmetric_function": "ERC7201CoupledVault.badDebtWriteDown(uint256)",
                    "slot_a_label": "slot[0](borrowedInvariant)",
                    "slot_b_label": "custom_slot(0xbb8a6a4669ba3b05...)",
                    "co_mutating_functions": ["borrow(uint256)", "repay(uint256)"],
                    "z3_non_trivial_sat": True,
                },
                {
                    "alert_id": "DESYNC-002",
                    "severity_hint": "HIGH_PRIORITY_COUPLED_DESYNC",
                    "contract": "VaultRepayStrategy",
                    "asymmetric_function": "VaultRepayStrategy._repayLiquidityWithLP(uint256,uint256,address)",
                    "slot_a_label": "slot[3]",
                    "slot_b_label": "slot[10]",
                    "co_mutating_functions": ["VaultShortStrategy._withdraw", "VaultShortStrategy._redeem"],
                    "z3_non_trivial_sat": True,
                },
            ],
        },
        "receipts": [
            {"receipt_id": "triage_0001_a4f91e02bc", "kind": "triage", "role": "stage0_compiler", "agent_id": "stage0-01", "timestamp_utc": now, "payload_sha256": "a4f91e02bc771d0a81ef44c9", "payload": {"target_count": 2, "killed_count": 2}},
            {"receipt_id": "lift_0001_91c03d8e1a", "kind": "lift", "role": "stage0_compiler", "agent_id": "stage0-01", "timestamp_utc": now, "payload_sha256": "91c03d8e1a5f023b7c1189d4", "payload": {"contract": "VaultShortStrategy", "signature": "_withdraw(uint256,address,address)", "selector": "0x2e1a7d4d", "caller_class": "PERMISSIONLESS_EOA", "success_paths": 3, "div_ops": 150, "write_base_slots": [0, 1, 3, 4, 6, 7, 10, 18, "0xbb8a6a4669ba3b05..."]}},
            {"receipt_id": "lift_0002_62bb10ef49", "kind": "lift", "role": "seam_mathematician", "agent_id": "math-seam01", "timestamp_utc": now, "payload_sha256": "62bb10ef4920a18f3d9e4102", "payload": {"contract": "DeltaSwapPair", "signature": "swap(uint256,uint256,address,bytes)", "selector": "0x022c0d9f", "caller_class": "PERMISSIONLESS_EOA", "success_paths": 2, "div_ops": 33, "write_base_slots": [9, 10, 11, 15]}},
            {"receipt_id": "desync_0001_f30c87ab11", "kind": "desync", "role": "desync_inductor", "agent_id": "desync-01", "timestamp_utc": now, "payload_sha256": "f30c87ab11c891e24088a12f", "payload": {"functions_scanned": 23, "alert_count": 2}},
            {"receipt_id": "cegar_0001_77e12d4490", "kind": "cegar", "role": "seam_mathematician", "agent_id": "math-seam01", "timestamp_utc": now, "payload_sha256": "77e12d4490b33e10cc7a2f15", "payload": {"reduction_name": "r1_aliasing_check", "status": "DIVERGENCE_FOUND", "backend_checked": "int+bv256", "vacuity_verified": True, "divergence_class": "ALIASING_CORNER", "summary": "proposed=999 vs actual_bytecode=1001 (concrete_verified=True)"}},
            {"receipt_id": "cegar_0002_58aa19cc04", "kind": "cegar", "role": "seam_mathematician", "agent_id": "math-seam01", "timestamp_utc": now, "payload_sha256": "58aa19cc0481bf329a1e550d", "payload": {"reduction_name": "r2_patched_model", "status": "BYTECODE_FAITHFUL", "backend_checked": "int+bv256", "vacuity_verified": True, "summary": "CERTIFIED BYTECODE_FAITHFUL (3-check vacuity verified)"}},
            {"receipt_id": "induction_0001_c18d4029ab", "kind": "induction", "role": "desync_inductor", "agent_id": "desync-01", "timestamp_utc": now, "payload_sha256": "c18d4029ab31f009e84c112a", "payload": {"invariant_name": "reserved_le_totalDebt", "status": "CTI_FOUND", "vacuity_verified": True, "paths_checked": 4, "paths_proved": 3, "ctis": [{"function": "writeDown(uint256)", "concrete_verified": True, "pre_slots": {"0": 1, "1": 1}, "post_slots": {"0": 0, "1": 1}}]}},
            {"receipt_id": "judo_0001_3e91a04f22", "kind": "judo", "role": "proof_judo_router", "agent_id": "judo-01", "timestamp_utc": now, "payload_sha256": "3e91a04f22940bd771ee28c4", "payload": {"probe_name": "direct_drain_blocked", "status": "UNSAT_CERTIFIED", "vacuity_verified": True, "blocking_guards": [{"pc": "0x18a", "revert_hint": 'Error("CAP")', "source_loc": "GuardedVault.sol:12"}], "counterfactual_pivots": [{"pivot_advice": 'Bypassing ONLY GuardedVault.sol:12 (Error("CAP")) makes drain SAT!'}]}},
            {"receipt_id": "nstep_0001_8d02fb15ee", "kind": "nstep", "role": "nstep_escalator", "agent_id": "nstep-01", "timestamp_utc": now, "payload_sha256": "8d02fb15ee420a18bc7731a9", "payload": {"name": "geom_skim_cycle", "status": "ESCALATED_PROFITABLE", "cegar_status": "BYTECODE_FAITHFUL", "max_n_checked": 100000, "summary": "CEGAR BYTECODE_FAITHFUL -> ESCALATED_PROFITABLE (n=50)"}},
            {"receipt_id": "prosecutor_gate_0001_19fa84cc02", "kind": "prosecutor_gate", "role": "clean_room_prosecutor", "agent_id": "prosecutor-09", "timestamp_utc": now, "payload_sha256": "19fa84cc02e1087fa39c441b", "payload": {"passed": True, "classification": "PAYABLE_CRITICAL", "symbolic_concrete_exact": True}},
        ],
        "tampered": [],
    }


def load_live_state(manifold_dir: str | None, snapshot_path: str | None, *, demo: bool = False) -> dict[str, Any]:
    if demo and not manifold_dir:
        return _build_demo_state()
    if not manifold_dir:
        return {
            "mode": "STANDBY",
            "manifold": "(none set — press [M] or pass --manifold <DIR> or --demo)",
            "snapshot": snapshot_path or "(none set)",
            "gate": {
                "passed": False, "total_receipts": 0, "counts_by_kind": {},
                "distinct_roles": [], "distinct_agents": [], "violations": [],
                "summary": "STANDBY — No manifold selected",
            },
            "shards": {},
            "desyncs": {},
            "receipts": [],
            "tampered": [],
        }

    mpath = Path(manifold_dir)
    art_dir = mpath / "artifacts"
    valid, tampered = load_and_verify_receipts(mpath)
    gate_rep = verify_v9_receipt_gate(mpath, require_swarm_roles=True).to_dict()

    shards: dict[str, Any] = {}
    sp = art_dir / "algevm_stage0_shards.json"
    if sp.is_file():
        try:
            shards = json.loads(sp.read_text(encoding="utf-8"))
        except Exception:
            shards = {}

    desyncs: dict[str, Any] = {}
    dp = art_dir / "algevm_desync_alerts.json"
    if dp.is_file():
        try:
            desyncs = json.loads(dp.read_text(encoding="utf-8"))
        except Exception:
            desyncs = {}

    return {
        "mode": "LIVE_MANIFOLD",
        "manifold": str(mpath),
        "snapshot": snapshot_path or "(not bound)",
        "gate": gate_rep,
        "shards": shards,
        "desyncs": desyncs,
        "receipts": valid,
        "tampered": tampered,
    }


# ============================================================================
# Pure-ASCII Frame Renderer
# ============================================================================

class AlgevmTUI:
    """Interactive pure-ASCII terminal command center for Continuum V9 x algevm."""

    def __init__(
        self,
        *,
        manifold_dir: str | None = None,
        snapshot_path: str | None = None,
        demo: bool = False,
        watch: bool = False,
        wsl_distro: str = "Ubuntu-24.04",
    ) -> None:
        self.manifold_dir = manifold_dir
        self.snapshot_path = snapshot_path
        self.demo = demo
        self.watch = watch
        self.wsl_distro = wsl_distro
        self.tab = 1
        self.scroll = 0
        self.last_op_log: list[str] = [
            "READY :: Press [1-5] switch view | [W] toggle 2s live-watch | [R] reload | [Q] quit"
        ]
        self.state = load_live_state(self.manifold_dir, self.snapshot_path, demo=self.demo)

    def refresh(self) -> None:
        self.state = load_live_state(self.manifold_dir, self.snapshot_path, demo=self.demo)

    def _term_width(self) -> int:
        cols = shutil.get_terminal_size((116, 36)).columns
        return max(92, min(cols, 136))

    def _render_header(self, w: int) -> list[str]:
        out: list[str] = []
        out.append(f"{FG_SLATE}{'=' * w}{RESET}")
        for i, ln in enumerate(ASCII_LOGO):
            col = FG_PHOSPHOR if i < 3 else (FG_MINT if i == 3 else FG_CYAN)
            out.append(f"{col}{BOLD}{_pad(ln, w)}{RESET}")
        out.append(f"{FG_SLATE}{'=' * w}{RESET}")

        tabs = [
            (1, "1:DECK"),
            (2, "2:SEAMS+DESYNC"),
            (3, "3:CEGAR+JUDO"),
            (4, "4:LEDGER"),
            (5, "5:OPS"),
        ]
        tab_str = " ".join(
            f"{BG_ACTIVE}{FG_PHOSPHOR}{BOLD}[{lbl}]{RESET}" if tid == self.tab else f"{FG_SLATE}[{lbl}]{RESET}"
            for tid, lbl in tabs
        )
        watch_badge = f"{FG_PHOSPHOR}{BOLD}[WATCH:ON 2s]{RESET}" if self.watch else f"{FG_SLATE}[WATCH:OFF]{RESET}"
        mode_col = FG_AMBER if self.state["mode"] == "DEMO_PREVIEW" else (FG_PHOSPHOR if self.state["mode"] == "LIVE_MANIFOLD" else FG_SLATE)
        clk = datetime.now().strftime("%H:%M:%S")
        bar_left = f" {tab_str}  {watch_badge}"
        bar_right = f"{mode_col}{BOLD}{self.state['mode']}{RESET} {FG_SLATE}| {FG_WHITE}{clk} {RESET}"
        gap = max(1, w - _vis_len(bar_left) - _vis_len(bar_right))
        out.append(f"{BG_PANEL}{bar_left}{' ' * gap}{bar_right}{RESET}")

        m_line = f" {FG_SLATE}MANIFOLD:{RESET} {FG_WHITE}{self.state['manifold']}{RESET}   {FG_SLATE}SNAPSHOT:{RESET} {FG_CYAN}{self.state['snapshot']}{RESET}"
        out.append(_pad(m_line, w))
        out.append(f"{FG_SLATE}{'-' * w}{RESET}")
        return out

    def _render_tab_deck(self, w: int) -> list[str]:
        gate = self.state["gate"]
        receipts = self.state["receipts"]
        shards = self.state["shards"]
        desyncs = self.state["desyncs"]
        counts = gate.get("counts_by_kind", {})
        active_roles = set(gate.get("distinct_roles", []))
        viol_codes = {v.get("code", "") for v in gate.get("violations", [])}

        # Left panel: 9-Role Speciated Swarm Roster
        left_w = (w - 2) // 2
        right_w = w - 2 - left_w

        role_counts: dict[str, int] = {}
        for r in receipts:
            rl = str(r.get("role", ""))
            role_counts[rl] = role_counts.get(rl, 0) + 1

        roster_lines = [
            f"{FG_SLATE}ID ROLE             STATE     CNT MISSION{RESET}",
        ]
        for rid, rname, rtag, desc in ROSTER_SPEC:
            cnt = role_counts.get(rtag, 0)
            if rtag in active_roles or cnt > 0:
                st = f"{FG_PHOSPHOR}{BOLD}[ONLINE ]{RESET}"
                c_txt = f"{FG_MINT}{cnt:>3d}{RESET}"
            else:
                st = f"{FG_SLATE}[IDLE   ]{RESET}"
                c_txt = f"{FG_SLATE}  0{RESET}"
            roster_lines.append(f"{FG_CYAN}{rid}{RESET} {FG_WHITE}{rname:<16s}{RESET} {st} {c_txt}  {FG_SLATE}{desc}{RESET}")
        roster_lines.append("")
        roster_lines.append(
            f"{FG_SLATE}ROLES:{RESET} {FG_MINT}{len(active_roles)}/7{RESET}  "
            f"{FG_SLATE}AGENTS:{RESET} {FG_MINT}{len(gate.get('distinct_agents', []))}{RESET}  "
            f"{FG_SLATE}TOTAL RECEIPTS:{RESET} {FG_PHOSPHOR}{gate.get('total_receipts', 0)}{RESET}"
        )
        left_box = _box("SPECIATED SWARM ROSTER (V9)", roster_lines, left_w)

        # Right panel: SHA-256 Anti-Bypass Gate Matrix
        passed = bool(gate.get("passed", False))
        banner = (
            f"{FG_PHOSPHOR}{BOLD}>>> V9 ANTI-BYPASS GATE: PASSED (READY TO CLOSE) <<<{RESET}"
            if passed
            else f"{FG_CRIMSON}{BOLD}>>> V9 ANTI-BYPASS GATE: BLOCKED ({len(viol_codes)} VIOLATION) <<<{RESET}"
        )
        checks = [
            ("G1 Stage-0 Bytecode Triage",    "V9_ZERO_BYTECODE_TRIAGE",       counts.get("triage", 0)),
            ("G2 Real EVM Bytecode Lifts",    "V9_ZERO_BYTECODE_LIFTS",        counts.get("lift", 0)),
            ("G3 256b Cross-Fn Desync Mine",  "V9_ZERO_DESYNC_MINING",         counts.get("desync", 0)),
            ("G4 CEGAR / Induction / N-Step", "V9_ZERO_CEGAR_OR_INDUCTION",    counts.get("cegar", 0) + counts.get("induction", 0) + counts.get("nstep", 0)),
            ("G5 Proof-Judo on UNSAT",        "V9_UNVERIFIED_UNSAT_NO_JUDO",   counts.get("judo", 0)),
            ("G6 Multi-Agent Swarm Spec.",    "V9_SINGLE_AGENT_BYPASS_BLOCKED", len(active_roles)),
            ("G7 Clean-Room Prosecutor Seal", "V9_PROSECUTOR_GATE_MISSING",    counts.get("prosecutor_gate", 0)),
            ("G8 SHA-256 Tamper Integrity",   "V9_TAMPERED_RECEIPT_HASH",      len(self.state["tampered"])),
        ]
        gate_lines = [banner, ""]
        for label, vcode, metric in checks:
            bad = (vcode in viol_codes) or (vcode == "V9_PROSECUTOR_GATE_MISSING" and "V9_SELF_PROSECUTION_BLOCKED" in viol_codes)
            if vcode == "V9_TAMPERED_RECEIPT_HASH":
                ok_flag = (metric == 0) and (not bad)
                m_str = f"tampered={metric}"
            else:
                ok_flag = (not bad) and (passed or metric > 0 or vcode in ("V9_UNVERIFIED_UNSAT_NO_JUDO", "V9_PROSECUTOR_GATE_MISSING"))
                m_str = f"n={metric}"
            icon = f"{FG_PHOSPHOR}[PASS]{RESET}" if ok_flag else f"{FG_CRIMSON}[FAIL]{RESET}"
            gate_lines.append(f"{icon} {FG_WHITE}{label:<29s}{RESET} {FG_CYAN}{m_str}{RESET}")
        right_box = _box("SHA-256 ANTI-BYPASS GATE (--strict-v9)", gate_lines, right_w, title_color=(FG_PHOSPHOR if passed else FG_CRIMSON))

        out = _hstack(left_box, right_box, left_w, right_w, gap=2)
        out.append("")

        # Bottom panel: Stage-0 Seam Radar & Live Signal Feed
        t_seams = shards.get("target_seams", [])
        k_seams = shards.get("killed_seams", [])
        radar_lines: list[str] = []
        if t_seams:
            max_sc = max(int(s.get("dimensionality_score", 1)) for s in t_seams) or 1
            for s in t_seams[:4]:
                sc = int(s.get("dimensionality_score", 0))
                cname = ",".join(s.get("contracts", []))[:34]
                verd = str(s.get("verdict", ""))
                vcol = FG_PHOSPHOR if "PRIORITY_1" in verd else FG_AMBER
                radar_lines.append(
                    f"{vcol}[{verd:<15s}]{RESET} {FG_CYAN}{s.get('seam_id','?'):<7s}{RESET} "
                    f"{_bar(sc, max_sc, 18, color=vcol)} {FG_WHITE}{sc:>4d}{RESET}  {FG_WHITE}{cname}{RESET}"
                )
        else:
            radar_lines.append(f"{FG_SLATE}No Stage-0 shards yet. Press [5] -> [T] to run `continuum algevm-triage`.{RESET}")
        if k_seams:
            killed_summary = ", ".join(f"{','.join(k.get('contracts', []))}({k.get('verdict')})" for k in k_seams[:4])
            radar_lines.append(f"{FG_SLATE}KILLED AT 0 TOKENS ({len(k_seams)}): {killed_summary}{RESET}")

        alerts = desyncs.get("alerts", [])
        if alerts:
            top_a = alerts[0]
            radar_lines.append(
                f"{FG_AMBER}[TOP DESYNC]{RESET} {FG_WHITE}{top_a.get('asymmetric_function')}{RESET} "
                f"{FG_SLATE}mutates{RESET} {FG_CYAN}{top_a.get('slot_a_label')}{RESET} "
                f"{FG_CRIMSON}WITHOUT{RESET} {FG_AMBER}{top_a.get('slot_b_label')}{RESET}"
            )
        out.extend(_box("STAGE-0 SEAM DIMENSIONALITY RADAR & DESYNC PULSE", radar_lines, w))
        return out

    def _render_tab_seams(self, w: int) -> list[str]:
        receipts = self.state["receipts"]
        desyncs = self.state["desyncs"]
        lifts = [r for r in receipts if r.get("kind") == "lift"]

        lift_lines = [
            f"{FG_SLATE}{'CONTRACT.FUNCTION':<44s} {'SEL':<10s} {'CALLER':<16s} {'PATHS':>5s} {'DIVS':>5s}  SLOTS{RESET}"
        ]
        if lifts:
            for r in lifts[self.scroll : self.scroll + 9]:
                p = r["payload"]
                fn = f"{p.get('contract','?')}.{str(p.get('signature','?')).split('(')[0]}"[:43]
                sel = str(p.get("selector", "0x?"))[:10]
                cc = str(p.get("caller_class", "?"))[:16]
                cc_col = FG_PHOSPHOR if "PERMISSIONLESS" in cc else (FG_CRIMSON if "ADMIN" in cc else FG_AMBER)
                slots = p.get("write_base_slots", [])
                sl_s = ",".join(str(x)[:14] for x in slots[:5])
                if len(slots) > 5:
                    sl_s += f" (+{len(slots)-5})"
                lift_lines.append(
                    f"{FG_WHITE}{fn:<44s}{RESET} {FG_CYAN}{sel:<10s}{RESET} {cc_col}{cc:<16s}{RESET} "
                    f"{FG_MINT}{int(p.get('success_paths',0)):>5d}{RESET} {FG_AMBER}{int(p.get('div_ops',0)):>5d}{RESET}  {FG_SLATE}{sl_s}{RESET}"
                )
        else:
            lift_lines.append(f"{FG_SLATE}No sealed `lift` receipts found on disk yet.{RESET}")

        alerts = desyncs.get("alerts", [])
        des_lines = [f"{FG_SLATE}ID          SEVERITY                     ASYMMETRIC FUNCTION -> MISSING COUPLED SLOT{RESET}"]
        if alerts:
            for a in alerts[:8]:
                sev = str(a.get("severity_hint", ""))
                scol = FG_CRIMSON if "HIGH" in sev else FG_AMBER
                z3b = f"{FG_PHOSPHOR}[Z3:SAT]{RESET}" if a.get("z3_non_trivial_sat") else f"{FG_SLATE}[SSTORE]{RESET}"
                des_lines.append(
                    f"{FG_CYAN}{a.get('alert_id','?'):<10s}{RESET} {scol}{sev[:26]:<26s}{RESET} {z3b} "
                    f"{FG_WHITE}{str(a.get('asymmetric_function',''))[:32]}{RESET} "
                    f"{FG_SLATE}({a.get('slot_a_label')} !-> {str(a.get('slot_b_label'))[:22]}){RESET}"
                )
        else:
            des_lines.append(f"{FG_SLATE}No bytecode desync alerts recorded yet. Press [5] -> [D] to run CrossFunctionDesyncMiner.{RESET}")

        out = _box(f"REAL EVM BYTECODE LIFTS ({len(lifts)} SEALED)", lift_lines, w)
        out.append("")
        out.extend(_box(f"CROSS-FUNCTION 256-BIT SLOT DESYNC ALERTS ({len(alerts)})", des_lines, w, title_color=FG_AMBER))
        return out

    def _render_tab_cegar(self, w: int) -> list[str]:
        receipts = self.state["receipts"]
        cegars = [r for r in receipts if r.get("kind") == "cegar"]
        inducts = [r for r in receipts if r.get("kind") == "induction"]
        nsteps = [r for r in receipts if r.get("kind") == "nstep"]
        judos = [r for r in receipts if r.get("kind") == "judo"]

        math_lines: list[str] = []
        for r in cegars:
            p = r["payload"]
            st = str(p.get("status", "?"))
            col = FG_PHOSPHOR if st == "BYTECODE_FAITHFUL" else FG_AMBER
            vac = f"{FG_PHOSPHOR}VAC:OK{RESET}" if p.get("vacuity_verified") else f"{FG_CRIMSON}VAC:NO{RESET}"
            math_lines.append(
                f"{FG_CYAN}[CEGAR    ]{RESET} {col}{st:<19s}{RESET} {vac}  "
                f"{FG_WHITE}{p.get('reduction_name','?')}{RESET} {FG_SLATE}({p.get('backend_checked','?')}) :: {str(p.get('summary',''))[:44]}{RESET}"
            )
        for r in inducts:
            p = r["payload"]
            st = str(p.get("status", "?"))
            col = FG_PHOSPHOR if st == "INDUCTIVELY_PROVED" else FG_CRIMSON
            math_lines.append(
                f"{FG_CYAN}[INDUCTION]{RESET} {col}{st:<19s}{RESET} "
                f"{FG_WHITE}{p.get('invariant_name','?')}{RESET} "
                f"{FG_SLATE}proved={p.get('paths_proved',0)}/{p.get('paths_checked',0)} ctis={len(p.get('ctis',[]))}{RESET}"
            )
        for r in nsteps:
            p = r["payload"]
            st = str(p.get("status", "?"))
            col = FG_CRIMSON if st == "ESCALATED_PROFITABLE" else (FG_PHOSPHOR if st == "DUST_CEILING_PROVED" else FG_AMBER)
            math_lines.append(
                f"{FG_CYAN}[N-STEP   ]{RESET} {col}{st:<19s}{RESET} "
                f"{FG_WHITE}{p.get('name','?')}{RESET} {FG_SLATE}max_n={p.get('max_n_checked',0)} :: {str(p.get('summary',''))[:44]}{RESET}"
            )
        if not math_lines:
            math_lines.append(f"{FG_SLATE}No CEGAR / Bytecode Induction / N-Step receipts on disk yet.{RESET}")

        judo_lines: list[str] = []
        for r in judos:
            p = r["payload"]
            bgs = p.get("blocking_guards", [])
            pvs = p.get("counterfactual_pivots", [])
            judo_lines.append(
                f"{FG_AMBER}[PROOF-JUDO]{RESET} {FG_WHITE}{p.get('probe_name','?')}{RESET} "
                f"{FG_CYAN}status={p.get('status')}{RESET} vacuity={p.get('vacuity_verified')} "
                f"blocking={len(bgs)} pivots={len(pvs)}"
            )
            for bg in bgs[:2]:
                judo_lines.append(
                    f"   {FG_CRIMSON}BLOCK PC={bg.get('pc','?')}{RESET} @ {FG_WHITE}{bg.get('source_loc','?')}{RESET} "
                    f"{FG_SLATE}hint={bg.get('revert_hint','')}{RESET}"
                )
            for pv in pvs[:2]:
                judo_lines.append(f"   {FG_PHOSPHOR}PIVOT ->{RESET} {FG_MINT}{pv.get('pivot_advice','')}{RESET}")
        if not judo_lines:
            judo_lines.append(f"{FG_SLATE}No UnsatCoreProofJudo receipts recorded yet.{RESET}")

        out = _box("CEGAR BYTECODE-FAITHFULNESS, INDUCTION & N-STEP SEMIGROUP CERTIFICATES", math_lines, w)
        out.append("")
        out.extend(_box("UNSAT_CORE PROOF-JUDO GUARD ROUTING PIVOTS", judo_lines, w, title_color=FG_AMBER))
        return out

    def _render_tab_ledger(self, w: int) -> list[str]:
        receipts = self.state["receipts"]
        tampered = self.state["tampered"]
        lines = [
            f"{FG_SLATE}{'RECEIPT ID':<30s} {'KIND':<15s} {'ROLE':<21s} {'AGENT ID':<16s} {'SHA-256[:12]':<13s} SEAL{RESET}"
        ]
        view = receipts[self.scroll : self.scroll + 15]
        for r in view:
            rid = str(r.get("receipt_id", ""))[:29]
            k = str(r.get("kind", ""))[:14]
            rl = str(r.get("role", ""))[:20]
            ag = str(r.get("agent_id", ""))[:15]
            sh = str(r.get("payload_sha256", ""))[:12]
            lines.append(
                f"{FG_CYAN}{rid:<30s}{RESET} {FG_WHITE}{k:<15s}{RESET} {FG_MINT}{rl:<21s}{RESET} "
                f"{FG_SLATE}{ag:<16s}{RESET} {FG_AMBER}{sh:<13s}{RESET} {FG_PHOSPHOR}[OK]{RESET}"
            )
        for t in tampered:
            lines.append(f"{FG_CRIMSON}[TAMPERED!!] {t.get('file')} :: {t.get('reason')}{RESET}")
        if not receipts and not tampered:
            lines.append(f"{FG_SLATE}Receipt ledger is empty. Use [5:OPS] or launch Continuum V9 Swarm.{RESET}")
        lines.append("")
        lines.append(f"{FG_SLATE}Scroll: [J/Down] next | [K/Up] prev | showing {self.scroll+1}-{min(len(receipts), self.scroll+15)} of {len(receipts)}{RESET}")
        return _box("TAMPER-EVIDENT SHA-256 RECEIPT LEDGER", lines, w)

    def _render_tab_ops(self, w: int) -> list[str]:
        ops_lines = [
            f"{FG_PHOSPHOR}[T]{RESET} {FG_WHITE}Run Stage-0 Bytecode Triage{RESET}        {FG_SLATE}-> python3 -m continuum algevm-triage (WSL){RESET}",
            f"{FG_PHOSPHOR}[D]{RESET} {FG_WHITE}Run 256-Bit Slot Desync Miner{RESET}      {FG_SLATE}-> python3 -m continuum algevm-desync (WSL){RESET}",
            f"{FG_PHOSPHOR}[G]{RESET} {FG_WHITE}Run V9 Anti-Bypass Gate (--strict){RESET} {FG_SLATE}-> python3 -m continuum algevm-gate --strict{RESET}",
            f"{FG_PHOSPHOR}[H]{RESET} {FG_WHITE}Run Audit Health (--strict-v9){RESET}     {FG_SLATE}-> python3 -m continuum audit-health --strict-v9{RESET}",
            f"{FG_PHOSPHOR}[B]{RESET} {FG_WHITE}Run Full V9 Self-Test Suite (8/8){RESET}  {FG_SLATE}-> tests/test_v9_induction_desync_swarm_moat.py{RESET}",
            f"{FG_AMBER}[M]{RESET} {FG_WHITE}Bind Manifold & Snapshot Paths{RESET}     {FG_SLATE}-> interactive path prompt (switches from DEMO -> LIVE){RESET}",
            f"{FG_CYAN}[W]{RESET} {FG_WHITE}Toggle Live 2s Auto-Watch Mode{RESET}     {FG_SLATE}-> monitors Swarm receipts live in separate terminal{RESET}",
        ]
        log_lines = [f"{FG_MINT}> {ln}{RESET}" for ln in self.last_op_log[-8:]]
        out = _box("CONTINUUM V9 x ALGEVM OPERATIONS DECK (WALL-1 READ-ONLY / WALL-2 LOCAL)", ops_lines, w)
        out.append("")
        out.extend(_box("COMMAND EXECUTION TELEMETRY", log_lines, w, title_color=FG_CYAN))
        return out

    def render_frame(self) -> str:
        w = self._term_width()
        lines = self._render_header(w)
        if self.tab == 1:
            lines.extend(self._render_tab_deck(w))
        elif self.tab == 2:
            lines.extend(self._render_tab_seams(w))
        elif self.tab == 3:
            lines.extend(self._render_tab_cegar(w))
        elif self.tab == 4:
            lines.extend(self._render_tab_ledger(w))
        else:
            lines.extend(self._render_tab_ops(w))

        lines.append(f"{FG_SLATE}{'-' * w}{RESET}")
        footer = (
            f" {FG_PHOSPHOR}[1-5]{RESET}{FG_SLATE} View  "
            f"{FG_PHOSPHOR}[T]{RESET}{FG_SLATE} Triage  "
            f"{FG_PHOSPHOR}[D]{RESET}{FG_SLATE} Desync  "
            f"{FG_PHOSPHOR}[G]{RESET}{FG_SLATE} Gate  "
            f"{FG_PHOSPHOR}[W]{RESET}{FG_SLATE} Watch  "
            f"{FG_PHOSPHOR}[R]{RESET}{FG_SLATE} Reload  "
            f"{FG_PHOSPHOR}[M]{RESET}{FG_SLATE} Bind  "
            f"{FG_CRIMSON}[Q]{RESET}{FG_SLATE} Quit{RESET}"
        )
        lines.append(f"{BG_PANEL}{_pad(footer, w)}{RESET}")
        return "\n".join(lines)

    def _exec_wsl(self, label: str, bash_cmd: str) -> None:
        self.last_op_log.append(f"RUNNING {label} ...")
        sys.stdout.write(f"{ESC}[2J{ESC}[H" + self.render_frame() + "\n")
        sys.stdout.flush()
        pypath = f"{_to_wsl_path(str(ALGEVM_ROOT))}:{_to_wsl_path(str(CONTINUUM_ROOT))}"
        full_bash = f"export PYTHONPATH='{pypath}'; {bash_cmd}"
        cmd = ["wsl", "-d", self.wsl_distro, "--", "bash", "-lc", full_bash] if os.name == "nt" else ["bash", "-lc", full_bash]
        t0 = time.perf_counter()
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
            ms = (time.perf_counter() - t0) * 1000.0
            tail = [ln.strip() for ln in (proc.stdout + "\n" + proc.stderr).splitlines() if ln.strip()][-4:]
            self.last_op_log.append(f"DONE {label}: rc={proc.returncode} ({ms:.0f}ms)")
            for ln in tail:
                self.last_op_log.append("  " + ln[:104])
        except Exception as exc:
            self.last_op_log.append(f"ERROR {label}: {exc}")
        self.refresh()

    def _handle_action(self, ch: str) -> bool:
        c = ch.lower()
        if c == "q":
            return False
        if c in ("1", "2", "3", "4", "5"):
            self.tab = int(c)
            self.scroll = 0
        elif c == "r":
            self.refresh()
            self.last_op_log.append(f"Reloaded state @ {datetime.now().strftime('%H:%M:%S')}")
        elif c == "w":
            self.watch = not self.watch
            self.last_op_log.append(f"Live 2s auto-watch -> {'ON' if self.watch else 'OFF'}")
        elif c == "j":
            self.scroll += 1
        elif c == "k":
            self.scroll = max(0, self.scroll - 1)
        elif c == "m":
            sys.stdout.write(f"\n{FG_PHOSPHOR}Manifold dir (blank keeps current): {RESET}")
            sys.stdout.flush()
            nm = input().strip()
            if nm:
                self.manifold_dir = nm
                self.demo = False
            sys.stdout.write(f"{FG_CYAN}Wall-1 snapshot JSON (blank keeps current): {RESET}")
            sys.stdout.flush()
            ns = input().strip()
            if ns:
                self.snapshot_path = ns
            self.refresh()
            self.last_op_log.append(f"Bound manifold={self.manifold_dir} snapshot={self.snapshot_path}")
        elif c == "t":
            if not self.snapshot_path or not self.manifold_dir:
                self.last_op_log.append("Press [M] first to bind both --manifold and --snapshot!")
                self.tab = 5
            else:
                self.tab = 5
                self._exec_wsl(
                    "algevm-triage",
                    f"python3 -m continuum algevm-triage --snapshot '{_to_wsl_path(self.snapshot_path)}' --manifold '{_to_wsl_path(self.manifold_dir)}'",
                )
        elif c == "d":
            if not self.snapshot_path or not self.manifold_dir:
                self.last_op_log.append("Press [M] first to bind both --manifold and --snapshot!")
                self.tab = 5
            else:
                self.tab = 5
                self._exec_wsl(
                    "algevm-desync",
                    f"python3 -m continuum algevm-desync --snapshot '{_to_wsl_path(self.snapshot_path)}' --manifold '{_to_wsl_path(self.manifold_dir)}'",
                )
        elif c == "g":
            if not self.manifold_dir:
                self.last_op_log.append("Press [M] first to bind --manifold!")
                self.tab = 5
            else:
                self.tab = 5
                self._exec_wsl(
                    "algevm-gate --strict",
                    f"python3 -m continuum algevm-gate --manifold '{_to_wsl_path(self.manifold_dir)}' --strict",
                )
        elif c == "h":
            if not self.manifold_dir:
                self.last_op_log.append("Press [M] first to bind --manifold!")
                self.tab = 5
            else:
                self.tab = 5
                self._exec_wsl(
                    "audit-health --strict-v9",
                    f"python3 -m continuum audit-health --manifold '{_to_wsl_path(self.manifold_dir)}' --offline-prelaunch --min-worker-nodes 0 --strict-v9",
                )
        elif c == "b":
            self.tab = 5
            self._exec_wsl(
                "V9 8-Test Verification Suite",
                f"python3 -u '{_to_wsl_path(str(ALGEVM_ROOT / 'tests' / 'test_v9_induction_desync_swarm_moat.py'))}'",
            )
        return True

    def _read_key_nonblocking(self, timeout_s: float = 0.25) -> str | None:
        if os.name == "nt":
            import msvcrt
            deadline = time.perf_counter() + timeout_s
            while time.perf_counter() < deadline:
                if msvcrt.kbhit():  # type: ignore[attr-defined]
                    ch = msvcrt.getwch()  # type: ignore[attr-defined]
                    if ch in ("\x00", "\xe0") and msvcrt.kbhit():  # arrow keys
                        code = msvcrt.getwch()  # type: ignore[attr-defined]
                        return "j" if code == "P" else ("k" if code == "H" else None)
                    return ch
                time.sleep(0.04)
            return None
        import select
        import termios
        import tty
        fd = sys.stdin.fileno()
        old = termios.tcgetattr(fd)
        try:
            tty.setcbreak(fd)
            rlist, _, _ = select.select([sys.stdin], [], [], timeout_s)
            if rlist:
                return sys.stdin.read(1)
            return None
        finally:
            termios.tcsetattr(fd, termios.TCSADRAIN, old)

    def run(self, *, once: bool = False) -> int:
        _enable_windows_ansi()
        if once:
            print(self.render_frame())
            return 0

        last_poll = time.perf_counter()
        dirty = True
        try:
            while True:
                now = time.perf_counter()
                if self.watch and (now - last_poll) >= 2.0:
                    self.refresh()
                    last_poll = now
                    dirty = True
                if dirty:
                    sys.stdout.write(f"{ESC}[2J{ESC}[H" + self.render_frame() + "\n")
                    sys.stdout.flush()
                    dirty = False
                key = self._read_key_nonblocking(0.25)
                if key is not None:
                    if not self._handle_action(key):
                        break
                    dirty = True
        except KeyboardInterrupt:
            pass
        sys.stdout.write(RESET + "\n")
        return 0


def launch_tui(
    *,
    manifold_dir: str | None = None,
    snapshot_path: str | None = None,
    demo: bool = False,
    watch: bool = False,
    once: bool = False,
    tab: int = 1,
) -> int:
    app = AlgevmTUI(
        manifold_dir=manifold_dir,
        snapshot_path=snapshot_path,
        demo=demo,
        watch=watch,
    )
    app.tab = max(1, min(5, tab))
    return app.run(once=once)


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser(description="Continuum V9 x algevm Pure-ASCII Terminal Command Center")
    ap.add_argument("--manifold", default=None)
    ap.add_argument("--snapshot", default=None)
    ap.add_argument("--demo", action="store_true")
    ap.add_argument("--watch", action="store_true")
    ap.add_argument("--once", action="store_true")
    ap.add_argument("--tab", type=int, default=1)
    ns = ap.parse_args()
    raise SystemExit(
        launch_tui(
            manifold_dir=ns.manifold,
            snapshot_path=ns.snapshot,
            demo=ns.demo or (not ns.manifold),
            watch=ns.watch,
            once=ns.once,
            tab=ns.tab,
        )
    )
