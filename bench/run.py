"""Run the PQ-SACP experiment suite.

    python -m bench.run --preset final            # the run for the paper (~1 hour)
    python -m bench.run --preset quick            # same experiments, ~7 minutes
    python -m bench.run --preset smoke            # ~2 minutes, checks the pipeline

    --out DIR            output directory (default results/<preset>-<host>-<date>)
    --resume             keep experiments already completed in DIR, run the rest
    --only a,b / --skip a,b   choose experiments (see list below)
    --suites C,PQ,...    restrict suites;  --modes full,resume+KEM  restrict forms
    --netem auto|on|off  real link emulation (needs root or passwordless sudo)
    --no-report          do not generate the report at the end

Every experiment is saved to DIR/raw/<name>.json as soon as it finishes, so an
interrupted run continues with --resume. DIR/results.json merges them with the
environment, and DIR/report/ holds tables, figures and FINDINGS.md.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import platform
import socket
import subprocess
import sys
import threading
import time
import traceback
from dataclasses import replace

from bench.config import EXPERIMENTS, PRESETS, RESEARCH_QUESTIONS
from bench.harness import usable_cpus

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCHEMA = 3
DEPENDS = {
    "tcp": ("handshake",),
    "attribution": ("records", "primitives"),
    "links": ("handshake",),
    "netem": ("handshake",),
    "availability": ("handshake", "links"),
    "throughput": ("handshake",),
    "baseline": ("primitives", "handshake", "tcp", "verdicts"),
}


def _functions():
    from bench.exp_availability import exp_availability
    from bench.exp_derived import exp_attribution
    from bench.exp_measured import exp_handshake, exp_primitives, exp_records, exp_tcp
    from bench.exp_provenance import exp_baseline, exp_cap, exp_verdicts
    from bench.exp_system import exp_netem, exp_tests
    from bench.exp_throughput import exp_throughput
    from bench.linkmodel import exp_links

    return {
        "tests": exp_tests,
        "primitives": exp_primitives,
        "handshake": exp_handshake,
        "tcp": exp_tcp,
        "records": exp_records,
        "attribution": exp_attribution,
        "links": exp_links,
        "netem": exp_netem,
        "availability": exp_availability,
        "throughput": exp_throughput,
        "verdicts": exp_verdicts,
        "cap": exp_cap,
        "baseline": exp_baseline,
    }


# ------------------------------------------------------------- environment


def _cmd(*args) -> str | None:
    try:
        return (
            subprocess.run(
                args, capture_output=True, text=True, timeout=10, check=True
            ).stdout.strip()
            or None
        )
    except (OSError, subprocess.SubprocessError):
        return None


def _loadavg() -> list[float] | None:
    try:
        return [round(x, 2) for x in os.getloadavg()]
    except OSError:
        return None


def _liboqs_commit() -> str | None:
    """Commit of the liboqs build in use (scripts/build_liboqs.sh records it)."""
    if os.environ.get("PQSACP_LIBOQS_COMMIT"):
        return os.environ["PQSACP_LIBOQS_COMMIT"]
    for base in (os.path.join(ROOT, ".deps"), os.path.join(ROOT, "..", "deps")):
        rec = _read(os.path.join(base, "oqs", "COMMIT"))
        if rec:
            return rec[:12]
        rev = _cmd("git", "-C", os.path.join(base, "liboqs"), "rev-parse", "--short=12", "HEAD")
        if rev:
            return rev
    return None


def _read(path) -> str | None:
    try:
        with open(path) as f:
            return f.read().strip()
    except OSError:
        return None


def environment(P) -> dict:
    import cryptography
    import numpy

    from pqsacp import SUITES, oqs

    try:
        from cryptography.hazmat.backends.openssl.backend import backend

        openssl = backend.openssl_version_text()
    except Exception:  # pragma: no cover
        openssl = None
    try:
        import matplotlib

        mpl = matplotlib.__version__
    except ImportError:
        mpl = None
    cpu = None
    for line in (_read("/proc/cpuinfo") or "").splitlines():
        if line.startswith("model name"):
            cpu = line.split(":", 1)[1].strip()
            break
    gpu = _cmd("nvidia-smi", "--query-gpu=name", "--format=csv,noheader")
    return {
        "schema": SCHEMA,
        "started_utc": dt.datetime.now(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "host": socket.gethostname(),
        "pq_sacp_commit": _cmd("git", "-C", ROOT, "rev-parse", "--short", "HEAD"),
        "pq_sacp_dirty": bool(
            _cmd("git", "-C", ROOT, "status", "--porcelain", "--untracked-files=no")
        ),
        "python": sys.version.split()[0],
        "cryptography": cryptography.__version__,
        "openssl": openssl,
        "liboqs": oqs.version(),
        "liboqs_path": oqs.library_path(),
        "liboqs_commit": _liboqs_commit(),
        "numpy": numpy.__version__,
        "matplotlib": mpl,
        "os": f"{platform.system()} {platform.release()}",
        "machine": platform.machine(),
        "cpu": cpu or platform.processor(),
        "cpus": os.cpu_count(),
        "cpus_usable": usable_cpus(),
        "loadavg_start": _loadavg(),
        "cpu_governor": _read("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor"),
        "gpu": (gpu + " (not used: all cryptography runs on the CPU)") if gpu else None,
        "suites": list(SUITES),
        "preset": P.as_dict(),
    }


# --------------------------------------------------------------------- run


class Logger:
    def __init__(self, path):
        self.path, self.t0 = path, time.time()

    def __call__(self, msg):
        stamp = dt.datetime.now().strftime("%H:%M:%S")
        line = f"[{stamp} +{(time.time() - self.t0) / 60:5.1f}m] {msg}"
        print(line, file=sys.stderr, flush=True)
        with open(self.path, "a") as f:
            f.write(line + "\n")


def _split(v):
    return [x.strip() for x in v.split(",") if x.strip()] if v else None


def _sudo_keepalive(period_s: float = 60.0) -> None:
    """Refresh sudo's cached credentials until netem runs, which can be half an hour or more
    after `sudo -v` (sudo forgets them after about 15 minutes)."""

    def loop():
        while True:
            time.sleep(period_s)
            subprocess.run(["sudo", "-n", "-v"], capture_output=True)

    threading.Thread(target=loop, daemon=True).start()


def main(argv=None) -> str:
    ap = argparse.ArgumentParser(
        description=__doc__
        + "\nExperiments:\n"
        + "\n".join(
            f"  {k:13s} {', '.join(v[0]) or '-':12s} {v[1]}" for k, v in EXPERIMENTS.items()
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument("--preset", choices=list(PRESETS), default="final")
    ap.add_argument("--out")
    ap.add_argument("--resume", action="store_true")
    ap.add_argument("--only")
    ap.add_argument("--skip")
    ap.add_argument("--suites")
    ap.add_argument("--modes")
    ap.add_argument("--netem", choices=["auto", "on", "off"])
    ap.add_argument("--repeats", type=int, help="override the preset's repetitions")
    ap.add_argument("--no-report", action="store_true")
    ap.add_argument("--ignore-test-failures", action="store_true")
    args = ap.parse_args(argv)

    from bench.harness import MODES
    from pqsacp import SUITES

    P = PRESETS[args.preset]
    over = {}
    if args.suites:
        bad = set(_split(args.suites)) - set(SUITES)
        if bad:
            ap.error(f"unknown suite(s) {sorted(bad)}; available: {', '.join(SUITES)}")
        over["suites"] = _split(args.suites)
    if args.modes:
        modes = _split(args.modes)
        bad = set(modes) - set(MODES)
        if bad:
            ap.error(f"unknown mode(s) {sorted(bad)}; available: {', '.join(MODES)}")
        over["modes"] = list(dict.fromkeys(["full", *modes]))  # full is always needed
    if args.netem:
        over["netem"] = args.netem
    if args.repeats:
        over["repeats"] = args.repeats
    P = replace(P, **over)

    names = list(EXPERIMENTS)
    if args.only:
        only = _split(args.only)
        bad = set(only) - set(names)
        if bad:
            ap.error(f"unknown experiment(s) {sorted(bad)}")
        names = [n for n in names if n in only]
    if args.skip:
        names = [n for n in names if n not in _split(args.skip)]

    out = args.out or os.path.join(
        ROOT, "results", f"{P.name}-{socket.gethostname()}-{dt.date.today():%Y-%m-%d}"
    )
    raw = os.path.join(out, "raw")
    if os.path.isdir(raw) and os.listdir(raw) and not args.resume:
        ap.error(f"{out} already has results; pass --resume to continue it or choose --out")
    os.makedirs(raw, exist_ok=True)
    log = Logger(os.path.join(out, "run.log"))

    env_path = os.path.join(out, "environment.json")
    if args.resume and os.path.exists(env_path):
        with open(env_path) as f:
            was = json.load(f).get("preset", {}).get("name")
        if was and was != P.name:
            ap.error(f"{out} was started with --preset {was}; resume it with the same preset")
    else:
        with open(env_path, "w") as f:
            json.dump(environment(P), f, indent=2)
    log(f"preset={P.name} repeats={P.repeats} out={out}")
    load, ncpu = _loadavg(), usable_cpus()
    if load and load[0] > 0.25 * ncpu:
        log(
            f"warning: machine is busy (load {load[0]:.1f} on {ncpu} usable CPUs); "
            "timings will be noisier. Check with `top` and stop other jobs if you can."
        )
    from pqsacp import SUITES

    if len(SUITES) < 10:
        log(
            f"warning: only {len(SUITES)} suites ({', '.join(SUITES)}); liboqs was not found, "
            "so HQ, SLH, SLHf and FN are missing. Run scripts/build_liboqs.sh."
        )
    log("experiments: " + ", ".join(names))

    if "netem" in names and P.netem != "off":
        from bench.exp_system import netem_permission

        allowed, prefix, reason = netem_permission()
        if not allowed and P.netem == "on":
            ap.error(f"--netem on, but {reason}")
        log(f"netem: {'will run' if allowed else 'will be skipped'} ({reason})")
        if prefix[:1] == ["sudo"]:
            _sudo_keepalive()

    funcs = _functions()
    ctx = {"log": log, "ignore_test_failures": args.ignore_test_failures}
    # Load everything already completed (dependencies and --resume).
    for name in EXPERIMENTS:
        path = os.path.join(raw, f"{name}.json")
        if os.path.exists(path):
            with open(path) as f:
                rec = json.load(f)
            if rec.get("status") == "done":
                ctx[name] = rec["data"]

    for k, name in enumerate(names, 1):
        path = os.path.join(raw, f"{name}.json")
        if args.resume and name in ctx:
            log(f"[{k}/{len(names)}] {name}: already done, kept")
            continue
        missing = [d for d in DEPENDS.get(name, ()) if d not in ctx]
        if missing:
            rec = {"status": "skipped", "reason": f"needs {', '.join(missing)}"}
            log(f"[{k}/{len(names)}] {name}: skipped ({rec['reason']})")
        else:
            log(f"[{k}/{len(names)}] {name}: {EXPERIMENTS[name][1]}")
            t0 = time.time()
            try:
                data = funcs[name](P, ctx)
                if isinstance(data, dict) and data.get("skipped"):
                    rec = {"status": "skipped", "reason": data["reason"]}
                else:
                    rec = {"status": "done", "data": data}
                    ctx[name] = data
            except KeyboardInterrupt:
                log(f"{name}: interrupted; completed experiments are saved, use --resume")
                raise
            except Exception as e:  # noqa: BLE001 - record the failure, keep going
                if name == "tests":
                    log(f"ABORT: {e}")
                    with open(path, "w") as f:
                        json.dump({"status": "failed", "reason": str(e)}, f, indent=2)
                    sys.exit(2)
                rec = {
                    "status": "failed",
                    "reason": f"{type(e).__name__}: {e}",
                    "traceback": traceback.format_exc(),
                }
                log(f"{name}: FAILED ({rec['reason']}); continuing")
            rec["seconds"] = round(time.time() - t0, 1)
            log(f"{name}: {rec['status']} in {rec['seconds'] / 60:.1f} min")
        rec["loadavg_end"] = _loadavg()
        rec["finished_utc"] = dt.datetime.now(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        with open(path, "w") as f:
            json.dump(rec, f, indent=1)

    merged = {
        "env": json.load(open(env_path)),
        "research_questions": RESEARCH_QUESTIONS,
        "experiments": {},
    }
    for name in EXPERIMENTS:
        path = os.path.join(raw, f"{name}.json")
        if os.path.exists(path):
            with open(path) as f:
                merged["experiments"][name] = json.load(f)
    results = os.path.join(out, "results.json")
    with open(results, "w") as f:
        json.dump(merged, f, indent=1)
    log(f"wrote {results}")
    if not args.no_report:
        from bench import report

        report.main(["--in", results])
        log(f"report: {os.path.join(out, 'report', 'REPORT.md')}")
    return results


if __name__ == "__main__":
    main()
