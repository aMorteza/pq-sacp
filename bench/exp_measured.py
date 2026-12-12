"""Directly measured experiments: primitives, handshakes, loopback TCP, records.

Each timed quantity is measured in P.repeats independent repetitions with
fresh keys; see bench.stats for how they are summarised.
"""

from __future__ import annotations

import os
from functools import partial

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from bench.harness import (
    MODES,
    STEPS,
    byte_breakdown,
    iterations,
    pair,
    run_once,
    samples_us,
    step_times,
    tcp_handshakes_ms,
)
from bench.stats import summarize
from pqsacp import CA, SUITES, Agent, AnchorCA, Session, handshake
from pqsacp import oqs as _oqs
from pqsacp.codec import DEFAULT_WIRE, codec
from pqsacp.suites import (
    MLKEM768,
    MLKEM1024,
    X25519KEM,
    CompositeSig,
    Ed25519Sig,
    MLDSASig,
    OQSKEMAdapter,
    OQSSigAdapter,
    anchor_schemes,
)
from pqsacp.wire import sha256


def selected_suites(P):
    return [(s, v) for s, v in SUITES.items() if P.suites is None or s in P.suites]


def selected_modes(P):
    return [(m, v) for m, v in MODES.items() if P.modes is None or m in P.modes]


# ------------------------------------------------------------- primitives


def _primitive_ops():
    """(name, kind, factory) where factory() returns a zero-argument callable
    built on fresh keys; called once per repetition."""
    ops = []

    def kem_ops(make):
        def keygen():
            return make().keygen

        def enc():
            k = make()
            _, pk = k.keygen()
            return partial(k.encaps, pk)

        def dec():
            k = make()
            sk, pk = k.keygen()
            return partial(k.decaps, sk, k.encaps(pk)[1])

        name = make().name
        ops.extend(
            [
                (f"{name} keygen", "kem", keygen),
                (f"{name} encapsulate", "kem", enc),
                (f"{name} decapsulate", "kem", dec),
            ]
        )

    def sig_ops(make):
        msg = os.urandom(64)

        def sign():
            s = make()
            sk, _ = s.keygen()
            return partial(s.sign, sk, msg)

        def verify():
            s = make()
            sk, pk = s.keygen()
            return partial(s.verify, pk, s.sign(sk, msg), msg)

        name = make().name
        ops.extend([(f"{name} sign", "sig", sign), (f"{name} verify", "sig", verify)])

    for k in (X25519KEM, MLKEM768, MLKEM1024):
        kem_ops(k)
    if _oqs.lib() is not None:
        kem_ops(lambda: OQSKEMAdapter("HQC-3"))
    for s in (
        Ed25519Sig,
        lambda: MLDSASig(44),
        lambda: MLDSASig(65),
        lambda: MLDSASig(87),
        lambda: CompositeSig(MLDSASig(65)),
    ):
        sig_ops(s)
    if _oqs.lib() is not None:
        for alg, name in [
            ("Falcon-padded-512", "FN-DSA-512 (padded)"),
            ("SLH_DSA_PURE_SHA2_128S", "SLH-DSA-SHA2-128s"),
            ("SLH_DSA_PURE_SHA2_192S", "SLH-DSA-SHA2-192s"),
            ("SLH_DSA_PURE_SHA2_192F", "SLH-DSA-SHA2-192f"),
        ]:
            sig_ops(lambda a=alg, n=name: OQSSigAdapter(a, n))

    kb = os.urandom(1024)

    def aead_enc():
        a, nonce = AESGCM(os.urandom(32)), os.urandom(12)
        return partial(a.encrypt, nonce, kb, b"ad")

    def aead_dec():
        a, nonce = AESGCM(os.urandom(32)), os.urandom(12)
        return partial(a.decrypt, nonce, a.encrypt(nonce, kb, b"ad"), b"ad")

    def hkdf():
        ikm = os.urandom(32)
        return lambda: HKDF(hashes.SHA256(), 32, b"s", b"i").derive(ikm)

    ops += [
        ("AES-256-GCM encrypt 1 KB", "sym", aead_enc),
        ("AES-256-GCM decrypt 1 KB", "sym", aead_dec),
        ("HKDF-SHA256 derive", "sym", hkdf),
        ("SHA-256 1 KB", "sym", lambda: partial(sha256, kb)),
    ]
    return ops


def exp_primitives(P, ctx):
    rows = []
    for name, kind, factory in _primitive_ops():
        fn = factory()
        n = iterations(fn, P.n_op, P.budget_s)
        reps = [samples_us(factory(), n) for _ in range(P.repeats)]
        rows.append({"op": name, "kind": kind, "time_us": summarize(reps, "us", P.seed)})
        ctx["log"](f"primitives {name}: n={n}x{P.repeats}")
    return {"rows": rows}


# -------------------------------------------------------------- handshake


def exp_handshake(P, ctx):
    rows = []
    for sid, suite in selected_suites(P):
        for mode, (mk_i, mk_r, psk) in selected_modes(P):
            a, b = pair(suite, psk)
            sizes = run_once(mk_i, mk_r, a, b)
            sizes_bin = run_once(mk_i, mk_r, *pair(suite, psk, wire="binary"))
            n = iterations(partial(run_once, mk_i, mk_r, a, b), P.n_hs, P.budget_s)
            total, steps = [], {s: [] for s in STEPS}
            for _ in range(P.repeats):
                a, b = pair(suite, psk)  # fresh keys per repetition
                if run_once(mk_i, mk_r, a, b) != sizes:
                    raise RuntimeError(f"{sid}/{mode}: handshake size changed between repeats")
                parts = [step_times(mk_i, mk_r, a, b) for _ in range(n)]
                total.append([sum(p) / 1e3 for p in parts])  # ms
                for k, s in enumerate(STEPS):
                    steps[s].append([p[k] for p in parts])
            row = {
                "suite": sid,
                "mode": mode,
                "kem": suite.kem.name,
                "sig": suite.sig.name,
                "description": suite.description,
                "wire": DEFAULT_WIRE,
                "bytes_flow": list(sizes),
                "bytes_total": sum(sizes),
                "bytes_flow_binary": list(sizes_bin),
                "bytes_total_binary": sum(sizes_bin),
                "cpu_ms": summarize(total, "ms", P.seed),
                "steps_us": {s: summarize(v, "us", P.seed) for s, v in steps.items()},
            }
            # Initiator vs responder CPU (constrained devices usually initiate).
            ini = [
                [x + y for x, y in zip(f1, f3, strict=True)]
                for f1, f3 in zip(steps["flow1_I"], steps["flow3_I"], strict=True)
            ]
            res = [
                [x + y for x, y in zip(f2, f4, strict=True)]
                for f2, f4 in zip(steps["flow2_R"], steps["finish_R"], strict=True)
            ]
            row["initiator_ms"] = summarize([[v / 1e3 for v in r] for r in ini], "ms", P.seed)
            row["responder_ms"] = summarize([[v / 1e3 for v in r] for r in res], "ms", P.seed)
            if mode == "full":
                row["bytes_breakdown"] = byte_breakdown(suite, sizes, codec(DEFAULT_WIRE).expansion)
            rows.append(row)
            ctx["log"](f"handshake {sid}/{mode}: {sum(sizes)} B, n={n}x{P.repeats}")
    return {"rows": rows}


# ------------------------------------------------------------- loopback TCP


def exp_tcp(P, ctx, label="loopback", n_max=None):
    cpu = {(r["suite"], r["mode"]): r["cpu_ms"]["mean"] for r in ctx["handshake"]["rows"]}
    rows = []
    for sid, suite in selected_suites(P):
        for mode, (mk_i, mk_r, psk) in selected_modes(P):
            if (sid, mode) not in cpu:
                continue
            n = max(3, min(n_max or P.n_tcp, int(P.budget_s * 1e3 / max(cpu[(sid, mode)], 1e-3))))
            warm = min(10, n // 10)
            reps = []
            for _ in range(P.repeats):
                a, b = pair(suite, psk)
                reps.append(tcp_handshakes_ms(mk_i, mk_r, a, b, n, warm))
            rows.append({"suite": sid, "mode": mode, "latency_ms": summarize(reps, "ms", P.seed)})
            ctx["log"](f"tcp[{label}] {sid}/{mode}: n={n}x{P.repeats}")
    return {"rows": rows, "link": label}


# -------------------------------------------------------------- record layer


def _record_run(si, sj, n_rec, payload):
    import time

    wire, t_send, t_recv = 0, 0, 0
    for _ in range(n_rec):
        t = time.perf_counter_ns()
        ws = si.seal(payload)
        t_send += time.perf_counter_ns() - t
        for w in ws:
            wire += len(w)
            t = time.perf_counter_ns()
            sj.open(w)
            t_recv += time.perf_counter_ns() - t
    if len(sj.audit_log) != n_rec:
        raise RuntimeError("not every record became attributable")
    return (wire - n_rec * len(payload)) / n_rec, t_send / 1e3 / n_rec, t_recv / 1e3 / n_rec


def exp_records(P, ctx):
    """Per-record overhead and CPU for 1 KB payloads: per-record signatures
    (B = 1, Eq. 9), batched Merkle checkpoints under the handshake key, and
    batched checkpoints under a separate hash-based anchor key."""
    payload = os.urandom(1024)
    rows = []

    def measure(label, sig_name, anchor, batch, make_sessions, sign_s):
        mode = "per-record" if batch == 1 else "batched"
        n_rec = P.n_rec if batch > 1 else max(4, min(P.n_rec, int(P.budget_s / sign_s)))
        n_rec = max(n_rec, 2 * batch)
        n_rec -= n_rec % batch
        if batch > 1 and n_rec * sign_s / batch > 8 * P.budget_s and batch < 64:
            return  # small batches with a very slow signer: skipped (stated in report)
        ov, snd, rcv = [], [], []
        for _ in range(P.repeats):
            si, sj = make_sessions(mode, batch)
            o, s, r = _record_run(si, sj, n_rec, payload)
            ov.append([o])
            snd.append([s])
            rcv.append([r])
        rows.append(
            {
                "suite": label,
                "sig": sig_name,
                "anchor": anchor,
                "mode": mode,
                "batch": batch,
                "n_records": n_rec,
                "payload_bytes": len(payload),
                "overhead_bytes": summarize(ov, "B/record", P.seed),
                "send_us": summarize(snd, "us/record", P.seed),
                "recv_us": summarize(rcv, "us/record", P.seed),
                "sign_s": sign_s,
            }
        )
        ctx["log"](f"records {label} {anchor or sig_name} B={batch}: n={n_rec}x{P.repeats}")

    for sid, suite in selected_suites(P):
        if sid in ("HK", "HQ"):
            continue  # same signature as C / PQ, so the record layer is identical

        def make(mode, batch, suite=suite):
            ca = CA.create(suite)
            a, b = Agent.enroll(b"static-agent", ca), Agent.enroll(b"orchestrator", ca)
            ri, rj, _ = handshake(a, b)
            return Session(ri, a, mode, batch), Session(rj, b, mode, batch)

        sk, _ = suite.sig.keygen()
        sign_s = sum(samples_us(partial(suite.sig.sign, sk, b"x" * 32), 3)) / 3 / 1e6
        for batch in P.batches:
            measure(sid, suite.sig.name, None, batch, make, sign_s)

    if P.suites is None or "PQ" in P.suites:
        for name, scheme in anchor_schemes().items():

            def make_anchor(mode, batch, scheme=scheme):
                ca = CA.create(SUITES["PQ"])
                a, b = Agent.enroll(b"static-agent", ca), Agent.enroll(b"orchestrator", ca)
                aca = AnchorCA(scheme)
                aca.enroll(a)
                _, apk = aca.verify(a.anchor.cert)
                ri, rj, _ = handshake(a, b)
                return (
                    Session(ri, a, mode, batch, use_anchor=True),
                    Session(rj, b, mode, batch, peer_anchor=(scheme, apk)),
                )

            sk, _ = scheme.keygen()
            sign_s = sum(samples_us(partial(scheme.sign, sk, b"x" * 32), 2)) / 2 / 1e6
            for batch in P.anchor_batches:
                measure("PQ", SUITES["PQ"].sig.name, name, batch, make_anchor, sign_s)
    return {"rows": rows}
