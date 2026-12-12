"""Analytic model of handshake completion time on constrained links.

Reported as modelled, not measured: per-flight propagation (RTT/2),
serialisation (bytes / bandwidth), and extra round trips while TCP slow start
grows beyond a 10-segment initial window; no loss. The `netem` experiment
measures the same profiles for real when the machine allows it, and the
report compares the two.
"""

from __future__ import annotations

import math

PROFILES = [
    # name, RTT (ms), bandwidth (bit/s); names match the netem profiles
    ("LAN", 1, 1e9),
    ("WAN", 60, 50e6),
    ("LTE-M", 200, 1e6),
    ("NB-IoT", 600, 60e3),
]
MSS, INITCWND = 1460, 10


def flight_time_ms(nbytes, rtt_ms, bw):
    """One-way delivery time of one flight on an established TCP connection."""
    segs = math.ceil(nbytes / MSS)
    rounds = 0
    while INITCWND * (2 ** (rounds + 1) - 1) < segs:
        rounds += 1
    return rtt_ms / 2 + nbytes * 8 / bw * 1e3 + rounds * rtt_ms


def handshake_ms(bytes_flow, cpu_ms, rtt_ms, bw):
    return sum(flight_time_ms(b, rtt_ms, bw) for b in bytes_flow) + cpu_ms


def exp_links(P, ctx):
    rows = []
    for r in ctx["handshake"]["rows"]:
        cpu = r["cpu_ms"]["mean"]
        for name, rtt, bw in PROFILES:
            rows.append(
                {
                    "suite": r["suite"],
                    "mode": r["mode"],
                    "profile": name,
                    "rtt_ms": rtt,
                    "bw_bps": bw,
                    "cpu_ms": cpu,
                    "handshake_ms": handshake_ms(r["bytes_flow"], cpu, rtt, bw),
                }
            )
    return {"rows": rows, "profiles": [p[0] for p in PROFILES]}
