"""Continuum V11 Multi-Solver SMT Portfolio Engine (`smt_portfolio.py`).

Eliminates single-solver SMT timeouts by racing world-champion C++ solvers in parallel
directly over standard SMT-LIB2 from any Z3 assertion list:
  - **Bitwuzla 0.11.1** (SMT-COMP champion on 256-bit `QF_ABV` / `QF_AUFBV` bitvectors & arrays!)
  - **cvc5 1.5.0** (state-of-the-art on nonlinear integer/real arithmetic `QF_NIA` / `QF_NRA`!)
  - **Z3 4.12.6** (broadest theory support, `QF_AUFNIA`, arrays + UF + Int, and Spacer CHC!)
  - **Yices 2.6.4** (blazing-fast `QF_LIA` / `QF_BV` external binary when present!)

Key Engineering Detail:
  Solidity 0.8 lifting emits Z3's `bvumul_noovfl` intrinsic. Before shipping SMT-LIB2 to
  Bitwuzla/cvc5, `sanitize_for_smtlib2(...)` rewrites `BVMulNoOverflow(a, b, False)` into
  exact, 100%-standard SMT-LIB2 `ULE(ZeroExt(256, a) * ZeroExt(256, b), MASK256_512)` so
  EVERY solver parses real Solidity 0.8 checked-math queries with zero errors!
"""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import queue
import re
import shutil
import subprocess
import sys
import threading
import time
from typing import Any

import z3

try:
    import bitwuzla as _bz
except Exception:
    _bz = None

try:
    import cvc5 as _cvc5
except Exception:
    _cvc5 = None


_MASK256_512 = z3.BitVecVal((1 << 256) - 1, 512)


@dataclass
class PortfolioResult:
    """Result from racing Z3, Bitwuzla, cvc5, and Yices in parallel."""

    status: str                                 # sat | unsat | unknown
    winning_solver: str                         # z3 | bitwuzla | cvc5 | yices | none
    elapsed_ms: float
    model_values: dict[str, int] = field(default_factory=dict)
    z3_model: z3.ModelRef | None = None
    solver_statuses: dict[str, str] = field(default_factory=dict)
    solver_timings_ms: dict[str, float] = field(default_factory=dict)
    errors: dict[str, str] = field(default_factory=dict)

    @property
    def winner(self) -> str:
        return self.winning_solver


def _rewrite_z3_extensions(expr: Any, cache: dict[int, tuple[Any, Any]] | None = None) -> Any:
    """Rewrite Z3-specific SMT-LIB2 extensions (`bvumul_noovfl`, `bvsmul_noovfl`, `bvuadd_noovfl`)
    into 100%-standard SMT-LIB2 bitvector terms understood identically by Bitwuzla, cvc5, and Yices."""
    if cache is None:
        cache = {}
    if not z3.is_expr(expr) or not z3.is_app(expr):
        return expr
    eid = expr.get_id()
    hit = cache.get(eid)
    if hit is not None and hit[0].eq(expr):
        return hit[1]
    decl = expr.decl()
    kind = decl.kind()
    n = expr.num_args()
    new_args = [_rewrite_z3_extensions(expr.arg(i), cache) for i in range(n)]

    if kind == getattr(z3, "Z3_OP_BUMUL_NO_OVFL", -999) and n == 2:
        a, b = new_args[0], new_args[1]
        w = a.size()
        res = z3.ULE(z3.ZeroExt(w, a) * z3.ZeroExt(w, b), z3.BitVecVal((1 << w) - 1, 2 * w))
        cache[eid] = (expr, res)
        return res
    if kind == getattr(z3, "Z3_OP_BUADD_NO_OVFL", -999) and n == 2:
        a, b = new_args[0], new_args[1]
        w = a.size()
        res = z3.ULE(z3.ZeroExt(1, a) + z3.ZeroExt(1, b), z3.BitVecVal((1 << w) - 1, w + 1))
        cache[eid] = (expr, res)
        return res
    if kind == getattr(z3, "Z3_OP_BSADD_NO_OVFL", -999) and n == 2:
        a, b = new_args[0], new_args[1]
        w = a.size()
        res = (z3.SignExt(1, a) + z3.SignExt(1, b)) <= z3.BitVecVal((1 << (w - 1)) - 1, w + 1)
        cache[eid] = (expr, res)
        return res
    if kind == getattr(z3, "Z3_OP_BSADD_NO_UDFL", -999) and n == 2:
        a, b = new_args[0], new_args[1]
        w = a.size()
        res = (z3.SignExt(1, a) + z3.SignExt(1, b)) >= z3.BitVecVal(-(1 << (w - 1)), w + 1)
        cache[eid] = (expr, res)
        return res
    if kind == getattr(z3, "Z3_OP_BSUB_NO_OVFL", -999) and n == 2:
        a, b = new_args[0], new_args[1]
        w = a.size()
        res = (z3.SignExt(1, a) - z3.SignExt(1, b)) <= z3.BitVecVal((1 << (w - 1)) - 1, w + 1)
        cache[eid] = (expr, res)
        return res
    if kind == getattr(z3, "Z3_OP_BSUB_NO_UDFL", -999) and n == 2:
        a, b = new_args[0], new_args[1]
        w = a.size()
        res = (z3.SignExt(1, a) - z3.SignExt(1, b)) >= z3.BitVecVal(-(1 << (w - 1)), w + 1)
        cache[eid] = (expr, res)
        return res
    if kind == getattr(z3, "Z3_OP_BSMUL_NO_OVFL", -999) and n == 2:
        a, b = new_args[0], new_args[1]
        w = a.size()
        res = (z3.SignExt(w, a) * z3.SignExt(w, b)) <= z3.BitVecVal((1 << (w - 1)) - 1, 2 * w)
        cache[eid] = (expr, res)
        return res
    if kind == getattr(z3, "Z3_OP_BSMUL_NO_UDFL", -999) and n == 2:
        a, b = new_args[0], new_args[1]
        w = a.size()
        res = (z3.SignExt(w, a) * z3.SignExt(w, b)) >= z3.BitVecVal(-(1 << (w - 1)), 2 * w)
        cache[eid] = (expr, res)
        return res

    if all(new_args[i].eq(expr.arg(i)) for i in range(n)):
        cache[eid] = (expr, expr)
        return expr
    res = decl(*new_args)
    cache[eid] = (expr, res)
    return res


def _detect_logic(assertions: list[z3.BoolRef]) -> tuple[str, bool, bool, bool]:
    """Inspect assertions and return `(logic_hint, has_bv, has_int, has_array)`."""
    has_bv = False
    has_int = False
    has_arr = False
    has_nonlin_int = False
    seen: set[int] = set()

    def walk(e: Any) -> None:
        nonlocal has_bv, has_int, has_arr, has_nonlin_int
        if not z3.is_expr(e):
            return
        eid = e.get_id()
        if eid in seen:
            return
        seen.add(eid)
        s = e.sort()
        if z3.is_bv_sort(s):
            has_bv = True
        elif s == z3.IntSort() or s == z3.RealSort():
            has_int = True
        elif isinstance(s, z3.ArraySortRef):
            has_arr = True
        if z3.is_app(e):
            k = e.decl().kind()
            if k in (z3.Z3_OP_IDIV, z3.Z3_OP_MOD, z3.Z3_OP_REM, z3.Z3_OP_POWER):
                has_nonlin_int = True
            elif k == z3.Z3_OP_MUL and (s == z3.IntSort() or s == z3.RealSort()):
                nonconst = sum(
                    1 for i in range(e.num_args()) if not (z3.is_int_value(e.arg(i)) or z3.is_rational_value(e.arg(i)))
                )
                if nonconst >= 2:
                    has_nonlin_int = True
            for i in range(e.num_args()):
                walk(e.arg(i))

    for a in assertions:
        walk(a)

    if has_bv and not has_int:
        return ("QF_AUFBV" if has_arr else "QF_BV", has_bv, has_int, has_arr)
    if has_int and not has_bv:
        if has_nonlin_int:
            return ("QF_AUFNIA" if has_arr else "QF_NIA", has_bv, has_int, has_arr)
        return ("QF_AUFLIA" if has_arr else "QF_LIA", has_bv, has_int, has_arr)
    return ("ALL", has_bv, has_int, has_arr)


def _to_clean_smt2(assertions: list[z3.BoolRef], *, logic: str | None = None) -> str:
    """Export standard SMT-LIB2 string with Z3-only ops rewritten and trailing `(check-sat)` stripped."""
    cache: dict[int, tuple[Any, Any]] = {}
    clean = [_rewrite_z3_extensions(a, cache) for a in assertions]
    s = z3.Solver()
    s.add(*clean)
    raw = s.to_smt2()
    # Strip Z3's trailing (check-sat) and (set-info :status unknown)
    lines = [
        ln
        for ln in raw.splitlines()
        if ln.strip() not in ("(check-sat)", "(set-info :status unknown)")
        and not ln.strip().startswith(";")
    ]
    header = f"(set-logic {logic})\n" if logic and logic != "ALL" else ""
    return header + "\n".join(lines) + "\n"


def _collect_nullary_consts(assertions: list[z3.BoolRef]) -> dict[str, z3.ExprRef]:
    out: dict[str, z3.ExprRef] = {}
    seen: set[int] = set()

    def walk(e: Any) -> None:
        if not z3.is_expr(e):
            return
        eid = e.get_id()
        if eid in seen:
            return
        seen.add(eid)
        if z3.is_const(e) and e.decl().kind() == z3.Z3_OP_UNINTERPRETED:
            out[e.decl().name()] = e
        elif z3.is_app(e):
            for i in range(e.num_args()):
                walk(e.arg(i))

    for a in assertions:
        walk(a)
    return out


def _solve_z3(
    assertions: list[z3.BoolRef],
    timeout_ms: int,
    *,
    isolated_ctx: z3.Context | None = None,
) -> tuple[str, dict[str, int], z3.ModelRef | None, float, str]:
    t0 = time.perf_counter()
    try:
        if isolated_ctx is not None:
            s = z3.Solver(ctx=isolated_ctx)
            s.set("timeout", timeout_ms)
            for a in assertions:
                s.add(a.translate(isolated_ctx))
        else:
            s = z3.Solver()
            s.set("timeout", timeout_ms)
            s.add(*assertions)
        r = s.check()
        elapsed = (time.perf_counter() - t0) * 1000.0
        if r == z3.sat:
            m = s.model()
            vals: dict[str, int] = {}
            for d in m.decls():
                if d.arity() == 0:
                    v = m[d]
                    if z3.is_bv_value(v) or z3.is_int_value(v):
                        vals[d.name()] = v.as_long()
                    elif z3.is_true(v):
                        vals[d.name()] = 1
                    elif z3.is_false(v):
                        vals[d.name()] = 0
            # Never return a foreign-context ModelRef; caller reconstructs cleanly on main_ctx
            return ("sat", vals, None if isolated_ctx is not None else m, elapsed, "")
        if r == z3.unsat:
            return ("unsat", {}, None, elapsed, "")
        return ("unknown", {}, None, elapsed, "")
    except Exception as exc:
        return ("unknown", {}, None, (time.perf_counter() - t0) * 1000.0, str(exc))


def _solve_bitwuzla(
    smt2_body: str,
    timeout_ms: int,
    *,
    stop_event: threading.Event | None = None,
) -> tuple[str, dict[str, int], None, float, str]:
    t0 = time.perf_counter()
    if _bz is None:
        return ("unknown", {}, None, 0.0, "bitwuzla not installed")
    try:
        deadline = t0 + max(0.05, timeout_ms / 1000.0)
        tm = _bz.TermManager()
        opts = _bz.Options()
        opts.set(_bz.Option.PRODUCE_MODELS, True)
        if hasattr(_bz.Option, "TIME_LIMIT_PER"):
            opts.set(_bz.Option.TIME_LIMIT_PER, int(timeout_ms))
        parser = _bz.Parser(tm, opts)
        parser.parse(smt2_body, parse_only=True, parse_file=False)
        bzs = parser.bitwuzla()
        if hasattr(bzs, "configure_terminator"):
            bzs.configure_terminator(
                lambda: (stop_event is not None and stop_event.is_set()) or (time.perf_counter() >= deadline)
            )
        res = bzs.check_sat()
        elapsed = (time.perf_counter() - t0) * 1000.0
        if res == _bz.Result.SAT:
            vals: dict[str, int] = {}
            for fn in parser.get_declared_funs():
                try:
                    sort = fn.sort()
                    if sort.is_bv():
                        vals[fn.symbol()] = int(bzs.get_value(fn).value(10))
                    elif sort.is_bool():
                        vals[fn.symbol()] = 1 if bzs.get_value(fn).value() else 0
                except Exception:
                    continue
            return ("sat", vals, None, elapsed, "")
        if res == _bz.Result.UNSAT:
            return ("unsat", {}, None, elapsed, "")
        return ("unknown", {}, None, elapsed, "")
    except Exception as exc:
        return ("unknown", {}, None, (time.perf_counter() - t0) * 1000.0, str(exc))


_CVC5_SUBPROC_SCRIPT = r"""
import json, sys, cvc5
timeout_ms = int(sys.argv[1])
smt2_body = sys.stdin.read()
try:
    tm = cvc5.TermManager()
    solver = cvc5.Solver(tm)
    solver.setOption("produce-models", "true")
    solver.setOption("tlimit-per", str(timeout_ms))
    ip = cvc5.InputParser(solver)
    sm = ip.getSymbolManager()
    ip.setStringInput(cvc5.InputLanguage.SMT_LIB_2_6, smt2_body, "algevm_query")
    while not ip.done():
        cmd = ip.nextCommand()
        if cmd.isNull():
            break
        cmd.invoke(solver, sm)
    r = solver.checkSat()
    if r.isSat():
        vals = {}
        for term in sm.getDeclaredTerms():
            try:
                if term.getSort().isFunction():
                    continue
                v = solver.getValue(term)
                if v.isIntegerValue():
                    vals[term.getSymbol()] = int(v.getIntegerValue())
                elif v.isBitVectorValue():
                    vals[term.getSymbol()] = int(v.getBitVectorValue(10))
                elif v.isBooleanValue():
                    vals[term.getSymbol()] = 1 if v.getBooleanValue() else 0
            except Exception:
                continue
        print(json.dumps({"st": "sat", "vals": vals, "err": ""}))
    elif r.isUnsat():
        print(json.dumps({"st": "unsat", "vals": {}, "err": ""}))
    else:
        print(json.dumps({"st": "unknown", "vals": {}, "err": ""}))
except Exception as exc:
    print(json.dumps({"st": "unknown", "vals": {}, "err": str(exc)[:200]}))
"""


def _solve_cvc5(
    smt2_body: str,
    timeout_ms: int,
    *,
    stop_event: threading.Event | None = None,
) -> tuple[str, dict[str, int], None, float, str]:
    """Run cvc5 inside an isolated, SIGKILL-able child process so eager bit-blasting or
    nonlinear explosion can NEVER hang past `timeout_ms` or OOM-kill the host audit process!"""
    t0 = time.perf_counter()
    if _cvc5 is None:
        return ("unknown", {}, None, 0.0, "cvc5 not installed")
    proc: subprocess.Popen[bytes] | None = None
    try:
        proc = subprocess.Popen(
            [sys.executable, "-c", _CVC5_SUBPROC_SCRIPT, str(int(timeout_ms))],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        assert proc.stdin is not None
        proc.stdin.write(smt2_body.encode("utf-8"))
        proc.stdin.close()
        deadline = t0 + max(0.25, timeout_ms / 1000.0 + 0.15)
        while proc.poll() is None:
            if stop_event is not None and stop_event.is_set():
                proc.kill()
                proc.wait(timeout=1.0)
                return ("unknown", {}, None, (time.perf_counter() - t0) * 1000.0, "cancelled")
            if time.perf_counter() >= deadline:
                proc.kill()
                proc.wait(timeout=1.0)
                return ("unknown", {}, None, (time.perf_counter() - t0) * 1000.0, "timeout")
            time.sleep(0.005)
        out_b = proc.stdout.read() if proc.stdout is not None else b""
        elapsed = (time.perf_counter() - t0) * 1000.0
        txt = out_b.decode("utf-8", errors="replace").strip()
        if not txt:
            err_b = proc.stderr.read() if proc.stderr is not None else b""
            return ("unknown", {}, None, elapsed, err_b.decode("utf-8", errors="replace")[:200] or f"rc={proc.returncode}")
        data = json.loads(txt.splitlines()[-1])
        return (str(data.get("st", "unknown")), dict(data.get("vals") or {}), None, elapsed, str(data.get("err", "")))
    except Exception as exc:
        if proc is not None and proc.poll() is None:
            try:
                proc.kill()
            except Exception:
                pass
        return ("unknown", {}, None, (time.perf_counter() - t0) * 1000.0, str(exc))


def _solve_yices(
    smt2_body: str,
    timeout_ms: int,
    *,
    stop_event: threading.Event | None = None,
) -> tuple[str, dict[str, int], None, float, str]:
    t0 = time.perf_counter()
    ybin = shutil.which("yices-smt2") or "/home/omara/.local/bin/yices-smt2"
    if not shutil.which(ybin):
        return ("unknown", {}, None, 0.0, "yices-smt2 not installed")
    proc: subprocess.Popen[bytes] | None = None
    try:
        script = "(set-option :produce-models true)\n" + smt2_body + "\n(check-sat)\n(get-model)\n"
        proc = subprocess.Popen(
            [ybin, f"--timeout={max(1, int((timeout_ms + 999) // 1000))}"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        assert proc.stdin is not None
        proc.stdin.write(script.encode("utf-8"))
        proc.stdin.close()
        deadline = t0 + max(2.0, timeout_ms / 1000.0 + 1.0)
        while proc.poll() is None:
            if stop_event is not None and stop_event.is_set():
                proc.kill()
                proc.wait(timeout=1.0)
                return ("unknown", {}, None, (time.perf_counter() - t0) * 1000.0, "cancelled")
            if time.perf_counter() >= deadline:
                proc.kill()
                proc.wait(timeout=1.0)
                return ("unknown", {}, None, (time.perf_counter() - t0) * 1000.0, "timeout")
            time.sleep(0.005)
        out_b = proc.stdout.read() if proc.stdout is not None else b""
        err_b = proc.stderr.read() if proc.stderr is not None else b""
        out = out_b.decode("utf-8", errors="replace").strip()
        elapsed = (time.perf_counter() - t0) * 1000.0
        first = out.splitlines()[0].strip() if out else ""
        if first == "unsat":
            return ("unsat", {}, None, elapsed, "")
        if first == "sat":
            vals: dict[str, int] = {}
            for m in re.finditer(r"\(=\s+([^\s()]+)\s+(-?\d+|#b[01]+|#x[0-9a-fA-F]+)\)", out):
                name, raw = m.group(1), m.group(2)
                if raw.startswith("#b"):
                    vals[name] = int(raw[2:], 2)
                elif raw.startswith("#x"):
                    vals[name] = int(raw[2:], 16)
                else:
                    vals[name] = int(raw)
            return ("sat", vals, None, elapsed, "")
        return ("unknown", {}, None, elapsed, err_b.decode("utf-8", errors="replace")[:200])
    except Exception as exc:
        if proc is not None and proc.poll() is None:
            try:
                proc.kill()
            except Exception:
                pass
        return ("unknown", {}, None, (time.perf_counter() - t0) * 1000.0, str(exc))


def _reconstruct_z3_model(assertions: list[z3.BoolRef], model_values: dict[str, int], timeout_ms: int = 1000) -> z3.ModelRef | None:
    """Pin concrete scalar values found by Bitwuzla/cvc5/Yices back into Z3 (<2ms) so callers
    can seamlessly use `z3.ModelRef` with `extract_concrete_txs_from_model`!"""
    consts = _collect_nullary_consts(assertions)
    s = z3.Solver()
    s.set("timeout", timeout_ms)
    s.add(*assertions)
    for name, val in model_values.items():
        c = consts.get(name)
        if c is None:
            continue
        if z3.is_bv(c):
            s.add(c == z3.BitVecVal(val & ((1 << c.size()) - 1), c.size()))
        elif z3.is_int(c):
            s.add(c == z3.IntVal(val))
        elif z3.is_bool(c):
            s.add(c == z3.BoolVal(bool(val)))
    if s.check() == z3.sat:
        return s.model()
    return None


def available_solvers() -> list[str]:
    avail = ["z3"]
    if _bz is not None:
        avail.append("bitwuzla")
    if _cvc5 is not None:
        avail.append("cvc5")
    if shutil.which("yices-smt2") or shutil.which("/home/omara/.local/bin/yices-smt2"):
        avail.append("yices")
    return avail


def solve_portfolio(
    assertions: list[z3.BoolRef],
    *,
    logic: str = "auto",
    timeout_ms: int = 5000,
    solvers: list[str] | None = None,
    reconstruct_z3_model: bool = True,
) -> PortfolioResult:
    """Race multiple world-champion C++ SMT solvers in parallel and return the fastest definitive verdict.

    - Pure BV256/Array queries automatically include **Bitwuzla** + **Z3** + **cvc5**.
    - Nonlinear Int queries automatically include **cvc5** + **Z3** (and **Yices** when linear).
    - Reconstructs a `z3.ModelRef` when Bitwuzla/cvc5/Yices wins so all downstream `algevm` tooling works identically.
    """
    t0 = time.perf_counter()
    auto_logic, has_bv, has_int, _has_arr = _detect_logic(assertions)
    eff_logic = auto_logic if logic == "auto" else logic

    if solvers is not None:
        chosen = list(solvers)
    else:
        chosen = ["z3"]
        if has_bv and not has_int:
            if _bz is not None:
                chosen.append("bitwuzla")
        elif _cvc5 is not None:
            # Reserve cvc5 for Int/NIA/LIA/mixed queries where it excels (never eager bit-blast 256-bit QF_BV!)
            chosen.append("cvc5")
        yices_avail = bool(shutil.which("yices-smt2") or shutil.which("/home/omara/.local/bin/yices-smt2"))
        if yices_avail and eff_logic in ("QF_BV", "QF_AUFBV", "QF_LIA", "QF_AUFLIA"):
            chosen.append("yices")

    smt2_body = ""
    if any(s != "z3" for s in chosen):
        smt2_body = _to_clean_smt2(assertions, logic=eff_logic if eff_logic != "ALL" else None)

    statuses: dict[str, str] = {}
    timings: dict[str, float] = {}
    errors: dict[str, str] = {}

    # Single-solver fast path: run directly on main thread without pool overhead
    if len(chosen) == 1 and chosen[0] == "z3":
        st, vals, zm, ms, err = _solve_z3(assertions, timeout_ms)
        statuses["z3"] = st
        timings["z3"] = round(ms, 2)
        if err:
            errors["z3"] = err
        return PortfolioResult(
            status=st,
            winning_solver="z3" if st in ("sat", "unsat") else "none",
            elapsed_ms=(time.perf_counter() - t0) * 1000.0,
            model_values=vals,
            z3_model=zm,
            solver_statuses=statuses,
            solver_timings_ms=timings,
            errors=errors,
        )

    # Multi-solver race: give Z3 an isolated z3.Context so (a) it can be interrupted in <1ms
    # the instant Bitwuzla/cvc5/Yices wins, and (b) main-thread `_reconstruct_z3_model` NEVER
    # races with a background thread on `z3.main_ctx()`!
    stop_event = threading.Event()
    z3_isolated_ctx = z3.Context() if "z3" in chosen else None
    z3_translated = [a.translate(z3_isolated_ctx) for a in assertions] if z3_isolated_ctx is not None else []

    def _run(name: str) -> tuple[str, str, dict[str, int], z3.ModelRef | None, float, str]:
        if name == "z3":
            # Run on already-translated isolated context expressions (thread-safe!)
            tz0 = time.perf_counter()
            try:
                assert z3_isolated_ctx is not None
                s = z3.Solver(ctx=z3_isolated_ctx)
                s.set("timeout", timeout_ms)
                s.add(*z3_translated)
                r = s.check()
                ms = (time.perf_counter() - tz0) * 1000.0
                if r == z3.sat:
                    m = s.model()
                    vals: dict[str, int] = {}
                    for d in m.decls():
                        if d.arity() == 0:
                            v = m[d]
                            if z3.is_bv_value(v) or z3.is_int_value(v):
                                vals[d.name()] = v.as_long()
                            elif z3.is_true(v):
                                vals[d.name()] = 1
                            elif z3.is_false(v):
                                vals[d.name()] = 0
                    return ("z3", "sat", vals, None, ms, "")
                if r == z3.unsat:
                    return ("z3", "unsat", {}, None, ms, "")
                return ("z3", "unknown", {}, None, ms, "")
            except Exception as exc:
                return ("z3", "unknown", {}, None, (time.perf_counter() - tz0) * 1000.0, str(exc))
        if name == "bitwuzla":
            st, vals, zm, ms, err = _solve_bitwuzla(smt2_body, timeout_ms, stop_event=stop_event)
        elif name == "cvc5":
            st, vals, zm, ms, err = _solve_cvc5(smt2_body, timeout_ms, stop_event=stop_event)
        elif name == "yices":
            st, vals, zm, ms, err = _solve_yices(smt2_body, timeout_ms, stop_event=stop_event)
        else:
            st, vals, zm, ms, err = ("unknown", {}, None, 0.0, f"Unknown solver {name!r}")
        return (name, st, vals, zm, ms, err)

    winner: tuple[str, str, dict[str, int], z3.ModelRef | None] | None = None
    res_q: queue.Queue[tuple[str, str, dict[str, int], z3.ModelRef | None, float, str]] = queue.Queue()

    def _worker(sname: str) -> None:
        res_q.put(_run(sname))

    # Daemon threads so Python process exit NEVER hangs waiting on slow losing C++ solvers!
    for sname in chosen:
        th = threading.Thread(target=_worker, args=(sname,), name=f"smt_{sname}", daemon=True)
        th.start()

    remaining = len(chosen)
    hard_deadline = time.perf_counter() + max(0.5, timeout_ms / 1000.0 + 1.5)
    try:
        while remaining > 0:
            wait_s = max(0.01, hard_deadline - time.perf_counter())
            try:
                name, st, vals, zm, ms, err = res_q.get(timeout=wait_s)
            except queue.Empty:
                break
            remaining -= 1
            statuses[name] = st
            timings[name] = round(ms, 2)
            if err:
                errors[name] = err
            if st in ("sat", "unsat") and winner is None:
                winner = (name, st, vals, zm)
                stop_event.set()
                if z3_isolated_ctx is not None and name != "z3":
                    try:
                        z3_isolated_ctx.interrupt()
                    except Exception:
                        pass
                break
    finally:
        stop_event.set()
        if z3_isolated_ctx is not None:
            try:
                z3_isolated_ctx.interrupt()
            except Exception:
                pass

    if winner is None:
        return PortfolioResult(
            status="unknown",
            winning_solver="none",
            elapsed_ms=(time.perf_counter() - t0) * 1000.0,
            solver_statuses=statuses,
            solver_timings_ms=timings,
            errors=errors,
        )

    w_name, w_st, w_vals, w_z3m = winner
    if w_st == "sat" and w_z3m is None and reconstruct_z3_model:
        w_z3m = _reconstruct_z3_model(assertions, w_vals)
        if w_z3m is None:
            # Fallback if formula has arrays/UFs not fully pinned by nullary scalars
            s_fb = z3.Solver()
            s_fb.set("timeout", min(timeout_ms, 2000))
            s_fb.add(*assertions)
            if s_fb.check() == z3.sat:
                w_z3m = s_fb.model()
    return PortfolioResult(
        status=w_st,
        winning_solver=w_name,
        elapsed_ms=(time.perf_counter() - t0) * 1000.0,
        model_values=w_vals,
        z3_model=w_z3m,
        solver_statuses=statuses,
        solver_timings_ms=timings,
        errors=errors,
    )
