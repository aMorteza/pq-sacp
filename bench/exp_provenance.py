"""Verdict provenance (Eq. 10), capability attestation (Algorithm 2) and the
baseline comparison with the published SACP measurements.

* verdicts: size of a signed DETECTION_RESULT in the published JSON format
  (and in binary), and the time to sign and to verify one, for every suite.
* cap:      one CAP run (four messages) over a SACP session with a signature
  on every record (Eq. 9), for k samples: wire bytes and CPU of both parties.
* baseline: our classical suite against the published Table 4 and Table 7
  (derived; different hardware and library versions, stated in the report).
"""

from __future__ import annotations

import hashlib
import os
import random
import time

from bench.exp_measured import selected_suites
from bench.harness import iterations, pair, samples_us
from bench.stats import summarize
from pqsacp import Session, handshake
from pqsacp.cap import CapProver, CapVerifier, run_cap
from pqsacp.codec import CODECS
from pqsacp.verdict import decode_verdict, encode_verdict, sign_verdict, verify_verdict

TIMESTAMP = "2026-12-12T00:00:00Z"

# Published measurements (González-Gorrín and Prieto-Blázquez, Sci. Rep. 2026):
# Intel Core i7-12700K, OpenSSL 3.0.13 via cryptography 42.0, means over 1,000
# invocations (Table 7) or 1,000 handshakes (Table 4).
PAPER = {
    "hardware": "Intel Core i7-12700K, OpenSSL 3.0.13, cryptography 42.0",
    "table4": {
        "handshake_bytes": 1284,
        "handshake_ms": (1.94, 0.09),
        "record_enc_us_per_kb": (12.4, 0.8),
        "verdict_sign_us": (52.1, 2.4),
        "verdict_verify_us": (98.3, 3.1),
    },
    # (paper name, our primitive name, mean µs, sd µs)
    "table7": [
        ("X25519 keypair generation", "X25519 keygen", 48.2, 2.1),
        ("X25519 shared secret", "X25519 decapsulate", 47.8, 1.9),
        ("Ed25519 sign (64 B msg)", "Ed25519 sign", 52.1, 2.4),
        ("Ed25519 verify (64 B msg)", "Ed25519 verify", 98.3, 3.1),
        ("AES-256-GCM enc (1 KB)", "AES-256-GCM encrypt 1 KB", 12.4, 0.8),
        ("AES-256-GCM dec (1 KB)", "AES-256-GCM decrypt 1 KB", 11.9, 0.7),
        ("HKDF-SHA256 derive", "HKDF-SHA256 derive", 8.2, 0.4),
        ("SHA-256 hash (1 KB)", "SHA-256 1 KB", 2.1, 0.1),
    ],
}


# ------------------------------------------------------------------ verdicts


def exp_verdicts(P, ctx):
    rows = []
    sample = os.urandom(4096)
    for sid, suite in selected_suites(P):
        a, _ = pair(suite)
        sdr = sign_verdict(a, sample, "malicious", 0.97, TIMESTAMP)
        sizes = {w: len(encode_verdict(sdr, c)) for w, c in CODECS.items()}

        def sign_fn(a=a):
            return encode_verdict(sign_verdict(a, sample, "malicious", 0.97, TIMESTAMP), a.codec)

        n = iterations(sign_fn, P.n_op, P.budget_s)
        sign_t, verify_t = [], []
        for _ in range(P.repeats):
            a, _ = pair(suite)  # fresh keys per repetition
            msg = encode_verdict(sign_verdict(a, sample, "malicious", 0.97, TIMESTAMP), a.codec)

            def verify_fn(a=a, msg=msg):
                if not verify_verdict(decode_verdict(msg, a.codec), a.sig_pk, a.suite):
                    raise RuntimeError("verdict failed to verify")

            sign_t.append(samples_us(lambda a=a: sign_fn(a), n))
            verify_t.append(samples_us(verify_fn, max(n, min(P.n_op, 50))))
        rows.append(
            {
                "suite": sid,
                "sig": suite.sig.name,
                "bytes_json": sizes["json"],
                "bytes_binary": sizes["binary"],
                "signature_bytes": suite.sig.sig_len,
                "sign_us": summarize(sign_t, "us", P.seed),
                "verify_us": summarize(verify_t, "us", P.seed),
            }
        )
        ctx["log"](f"verdicts {sid}: {sizes['json']} B, n={n}x{P.repeats}")
    return {"rows": rows, "timestamp": TIMESTAMP}


# ----------------------------------------------------------------------- CAP


def _cap_setup(suite, k, seed):
    """A handshake, two per-record sessions (Eq. 9) and a CAP challenge of k
    samples with an oracle detector, so timing measures the protocol."""
    orch, agent = pair(suite)
    ri, rj, _ = handshake(orch, agent)
    so, sa = Session(ri, orch, "per-record"), Session(rj, agent, "per-record")
    rng = random.Random(seed)
    samples = [rng.randbytes(64) for _ in range(k)]
    labels = [rng.choice(["benign", "malicious"]) for _ in range(k)]
    truth = {hashlib.sha256(s).digest(): lab for s, lab in zip(samples, labels, strict=True)}
    return orch, agent, ri.session_id, so, sa, samples, labels, truth


def _cap_once(setup) -> tuple[int, int, float]:
    orch, agent, sid, so, sa, samples, labels, truth = setup
    wire = [0]

    def carry(direction, msg):
        tx, rx = (so, sa) if direction == "V->P" else (sa, so)
        out = None
        for w in tx.seal(msg):
            wire[0] += len(w)
            got = rx.open(w)
            out = got if got is not None else out
        return out

    t = time.perf_counter_ns()
    v = CapVerifier(orch.codec, sid, samples, labels, tau=0.9)
    p = CapProver(agent.codec, sid, truth.__getitem__)
    accepted, _, sizes = run_cap(v, p, carry)
    elapsed = (time.perf_counter_ns() - t) / 1e3
    if not accepted:
        raise RuntimeError("CAP rejected an exact detector")
    return sum(sizes), wire[0], elapsed


def exp_cap(P, ctx):
    rows = []
    for sid, suite in selected_suites(P):
        for k in P.cap_ks:
            msg_bytes, wire_bytes, _ = _cap_once(_cap_setup(suite, k, P.seed))
            setup = _cap_setup(suite, k, P.seed)
            n = iterations(lambda setup=setup: _cap_once(setup), P.n_hs, P.budget_s)
            reps = []
            for r in range(P.repeats):
                setup = _cap_setup(suite, k, P.seed + r)  # fresh keys
                reps.append([_cap_once(setup)[2] / 1e3 for _ in range(n)])  # ms
            rows.append(
                {
                    "suite": sid,
                    "sig": suite.sig.name,
                    "k": k,
                    "messages": 4,
                    "message_bytes": msg_bytes,
                    "wire_bytes": wire_bytes,
                    "record_overhead_bytes": wire_bytes - msg_bytes,
                    "cpu_ms": summarize(reps, "ms", P.seed),
                }
            )
            ctx["log"](f"cap {sid} k={k}: {wire_bytes} B on the wire, n={n}x{P.repeats}")
    return {"rows": rows, "transport": "per-record signatures (Eq. 9)", "tau": 0.9}


# ------------------------------------------------------------------ baseline


def exp_baseline(P, ctx):
    """Classical suite C in the published JSON format against Tables 4 and 7."""
    hs = {(r["suite"], r["mode"]): r for r in ctx["handshake"]["rows"]}
    tcp = {(r["suite"], r["mode"]): r for r in ctx["tcp"]["rows"]}
    prim = {r["op"]: r["time_us"] for r in ctx["primitives"]["rows"]}
    ver = {r["suite"]: r for r in ctx["verdicts"]["rows"]}
    if ("C", "full") not in hs:
        raise RuntimeError("the baseline needs suite C (use --suites with C)")
    t4 = PAPER["table4"]
    c = hs[("C", "full")]
    rows = [
        {
            "table": "Table 4",
            "metric": "Handshake bytes (full, JSON)",
            "paper": t4["handshake_bytes"],
            "paper_sd": None,
            "ours": c["bytes_total"],
            "ours_ci": None,
            "unit": "B",
        },
        {
            "table": "Table 4",
            "metric": "Handshake bytes (same fields, binary)",
            "paper": None,
            "paper_sd": None,
            "ours": c["bytes_total_binary"],
            "ours_ci": None,
            "unit": "B",
        },
    ]
    if ("C", "full") in tcp:
        lat = tcp[("C", "full")]["latency_ms"]
        rows.append(
            {
                "table": "Table 4",
                "metric": "Handshake latency, loopback",
                "paper": t4["handshake_ms"][0],
                "paper_sd": t4["handshake_ms"][1],
                "ours": lat["mean"],
                "ours_ci": [lat["ci95_lo"], lat["ci95_hi"]],
                "unit": "ms",
            }
        )

    def add(table, metric, paper, s):
        rows.append(
            {
                "table": table,
                "metric": metric,
                "paper": paper[0],
                "paper_sd": paper[1],
                "ours": s["mean"],
                "ours_ci": [s["ci95_lo"], s["ci95_hi"]],
                "unit": "µs",
            }
        )

    if "AES-256-GCM encrypt 1 KB" in prim:
        add(
            "Table 4",
            "Record encryption, 1 KB",
            t4["record_enc_us_per_kb"],
            prim["AES-256-GCM encrypt 1 KB"],
        )
    if "C" in ver:
        add(
            "Table 4",
            "Verdict signature (sign + encode)",
            t4["verdict_sign_us"],
            ver["C"]["sign_us"],
        )
        add(
            "Table 4",
            "Verdict verification (decode + verify)",
            t4["verdict_verify_us"],
            ver["C"]["verify_us"],
        )
    for paper_name, ours_name, mean, sd in PAPER["table7"]:
        if ours_name in prim:
            add("Table 7", paper_name, (mean, sd), prim[ours_name])
    return {"rows": rows, "paper_hardware": PAPER["hardware"]}
