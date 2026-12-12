"""Handshake throughput against the number of worker processes.

Each worker owns a fresh agent pair and runs complete handshakes (both sides,
in-process) for a fixed time; all workers start together. Total handshakes per
second against worker count shows how an orchestrator scales on a multi-core
machine. Responder-only capacity per core is also derived from the measured
responder CPU (flow 2 + finish) in the handshake experiment.
"""

from __future__ import annotations

import multiprocessing as mp
import time

from bench.harness import MODES, pair, run_once, usable_cpus
from pqsacp import SUITES

FORMS = ("full", "resume+KEM")


def _worker(suite_id, mode, seconds, start, q):
    mk_i, mk_r, psk = MODES[mode]
    a, b = pair(SUITES[suite_id], psk)
    run_once(mk_i, mk_r, a, b)
    start.wait()
    t0 = time.perf_counter()
    count = 0
    while time.perf_counter() - t0 < seconds:
        run_once(mk_i, mk_r, a, b)
        count += 1
    q.put((count, time.perf_counter() - t0))


def _worker_counts(max_workers: int) -> list[int]:
    out, w = [], 1
    while w < max_workers:
        out.append(w)
        w *= 2
    return [*out, max_workers]


def exp_throughput(P, ctx):
    cpus = usable_cpus()
    max_w = min(P.tput_max_workers or cpus, cpus)
    try:
        mpc = mp.get_context("fork")
    except ValueError:
        mpc = mp.get_context("spawn")
    rows = []
    suites = [s for s in P.tput_suites if s in SUITES and (P.suites is None or s in P.suites)]
    for sid in suites:
        for mode in FORMS:
            if P.modes is not None and mode not in P.modes:
                continue
            for w in _worker_counts(max_w):
                start, q = mpc.Event(), mpc.Queue()
                procs = [
                    mpc.Process(target=_worker, args=(sid, mode, P.tput_seconds, start, q))
                    for _ in range(w)
                ]
                for p in procs:
                    p.start()
                time.sleep(0.5 + 0.05 * w)  # let workers build keys before the start signal
                start.set()
                res = [q.get(timeout=P.tput_seconds * 4 + 300) for _ in procs]
                for p in procs:
                    p.join()
                total = sum(c / t for c, t in res)
                rows.append(
                    {
                        "suite": sid,
                        "mode": mode,
                        "workers": w,
                        "handshakes_per_s": total,
                        "per_worker": total / w,
                    }
                )
            ctx["log"](f"throughput {sid}/{mode}: up to {max_w} workers")
    derived = []
    for r in ctx["handshake"]["rows"]:
        resp = r["responder_ms"]["mean"]
        derived.append(
            {
                "suite": r["suite"],
                "mode": r["mode"],
                "responder_ms": resp,
                "responder_per_core_per_s": 1e3 / resp if resp > 0 else None,
                "responder_all_cores_per_s": cpus * 1e3 / resp if resp > 0 else None,
            }
        )
    return {"rows": rows, "responder_capacity": derived, "cpus": cpus, "max_workers": max_w}
