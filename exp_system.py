"""Experiments that touch the system: the test suite and tc netem link emulation."""

from __future__ import annotations

import atexit
import os
import re
import shutil
import signal
import subprocess
import sys
import time

from bench.harness import MODES, pair, tcp_handshakes_ms
from bench.stats import summarize
from pqsacp import SUITES

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NETEM = os.path.join(ROOT, "scripts", "netem.sh")


class TestsFailed(RuntimeError):
    pass


# ------------------------------------------------------------------- tests


def exp_tests(P, ctx):
    """Run the test suite. Data from a broken implementation would be
    meaningless, so failures abort the run (unless overridden)."""
    cmd = [sys.executable, "-m", "pytest", "-o", "addopts=", "-q", "-p", "no:cacheprovider"]
    if not P.slow_tests:
        cmd += ["-m", "not slow"]
    t0 = time.time()
    proc = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
    summary = [ln for ln in proc.stdout.splitlines() if re.search(r"\d+ (passed|failed)", ln)]
    tail = summary[-1].strip("= ") if summary else (proc.stdout.strip().splitlines() or [""])[-1]
    counts = {
        k: int(v) for v, k in re.findall(r"(\d+) (passed|failed|errors?|deselected|skipped)", tail)
    }
    data = {
        "command": " ".join(cmd[2:]),
        "returncode": proc.returncode,
        "summary": tail,
        "counts": counts,
        "seconds": time.time() - t0,
    }
    ctx["log"](f"tests: {tail}")
    if proc.returncode != 0:
        data["output_tail"] = proc.stdout[-4000:]
        if not ctx.get("ignore_test_failures"):
            raise TestsFailed(f"test suite failed: {tail}\n{proc.stdout[-2000:]}")
    return data


# ------------------------------------------------------------------- netem


def netem_permission() -> tuple[bool, list[str], str]:
    """(allowed, command prefix, reason)."""
    if sys.platform != "linux":
        return False, [], "tc netem is Linux-only"
    if not shutil.which("tc") or not shutil.which("ip"):
        return False, [], "iproute2 (tc, ip) is not installed"
    if os.geteuid() == 0:
        return True, [], "running as root"
    if shutil.which("sudo"):
        ok = subprocess.run(["sudo", "-n", "true"], capture_output=True).returncode == 0
        if ok:
            return True, ["sudo", "-n"], "passwordless sudo"
    return (
        False,
        [],
        (
            "needs root: run `sudo -v` just before starting (sudo caches the password)"
            " or run the netem step later with "
            "`python -m bench.run --resume --out <dir> --only netem`"
        ),
    )


def _netem(prefix, *args) -> str:
    out = subprocess.run([*prefix, "bash", NETEM, *args], capture_output=True, text=True)
    if out.returncode != 0:
        raise RuntimeError(f"netem.sh {' '.join(args)} failed: {out.stderr.strip()}")
    return out.stdout.strip()


def exp_netem(P, ctx):
    if P.netem == "off":
        return {"skipped": True, "reason": "netem disabled for this preset (--netem on to enable)"}
    allowed, prefix, reason = netem_permission()
    if not allowed:
        if P.netem == "on":
            raise RuntimeError(f"netem requested but not permitted: {reason}")
        return {"skipped": True, "reason": reason}

    def clear(*_):
        subprocess.run([*prefix, "bash", NETEM, "clear"], capture_output=True)

    atexit.register(clear)
    old = {s: signal.getsignal(s) for s in (signal.SIGINT, signal.SIGTERM)}
    for s in old:
        signal.signal(s, lambda signum, frame: (clear(), sys.exit(128 + signum)))
    rows = []
    try:
        for name, delay, rate, loss in P.netem_profiles:
            state = _netem(prefix, "custom", delay, rate, loss)
            ctx["log"](f"netem {name}: {state.splitlines()[0]}")
            for sid in P.netem_suites:
                if sid not in SUITES or (P.suites is not None and sid not in P.suites):
                    continue
                for mode in P.netem_modes:
                    if P.modes is not None and mode not in P.modes:
                        continue
                    mk_i, mk_r, psk = MODES[mode]
                    a, b = pair(SUITES[sid], psk)
                    xs = tcp_handshakes_ms(mk_i, mk_r, a, b, P.netem_n, warm=1)
                    rows.append(
                        {
                            "profile": name,
                            "delay_one_way": delay,
                            "rate": rate,
                            "loss": loss,
                            "suite": sid,
                            "mode": mode,
                            "latency_ms": summarize([xs], "ms", P.seed),
                        }
                    )
                    ctx["log"](
                        f"netem {name} {sid}/{mode}: median "
                        f"{rows[-1]['latency_ms']['median']:.0f} ms"
                    )
    finally:
        clear()
        for s, h in old.items():
            signal.signal(s, h)
    return {"rows": rows, "permission": reason}
