"""Shared measurement helpers: handshake forms, agent pairs, timing, TCP framing."""

from __future__ import annotations

import os
import socket
import struct
import threading
import time

from pqsacp import (
    CA,
    Agent,
    Initiator,
    Responder,
    ResumeInitiator,
    ResumeResponder,
    handshake,
)
from pqsacp.codec import DEFAULT_WIRE
from pqsacp.wire import sha256


def usable_cpus() -> int:
    """CPUs this process may run on. On shared servers and under schedulers
    (SLURM, containers) this is often fewer than the machine has."""
    try:
        return len(os.sched_getaffinity(0))
    except AttributeError:  # macOS
        return os.cpu_count() or 1


# Handshake form -> (initiator factory, responder factory, uses an external PSK)
MODES = {
    "full": (lambda a, b: Initiator(a), lambda b: Responder(b), False),
    "full+PSK": (lambda a, b: Initiator(a), lambda b: Responder(b), True),
    "cached": (
        lambda a, b: Initiator(a, peer_cert_ref=sha256(b.cert), send_cert_ref=True),
        lambda b: Responder(b),
        False,
    ),
    "resume+KEM": (
        lambda a, b: ResumeInitiator(a, b.agent_id, fs=True),
        lambda b: ResumeResponder(b),
        False,
    ),
    "resume PSK": (
        lambda a, b: ResumeInitiator(a, b.agent_id, fs=False),
        lambda b: ResumeResponder(b),
        False,
    ),
}
STEPS = ("flow1_I", "flow2_R", "flow3_I", "finish_R")


def pair(suite, psk: bool = False, wire: str = DEFAULT_WIRE):
    """A fresh CA and two enrolled agents that have completed one handshake
    (so certificates are cached and a resumption ticket exists)."""
    ca = CA.create(suite)
    a = Agent.enroll(b"static-agent", ca, wire=wire)
    b = Agent.enroll(b"orchestrator", ca, wire=wire)
    if psk:
        k = os.urandom(32)
        a.set_psk(b.agent_id, k)
        b.set_psk(a.agent_id, k)
    handshake(a, b)
    return a, b


def run_once(mk_i, mk_r, a, b) -> tuple[int, int, int]:
    i, r = mk_i(a, b), mk_r(b)
    m1 = i.flow1()
    m2 = r.flow2(m1)
    m3, _ = i.flow3(m2)
    r.finish(m3)
    return len(m1), len(m2), len(m3)


def step_times(mk_i, mk_r, a, b) -> tuple[float, float, float, float]:
    """CPU time (µs) of each step of one handshake: flows 1-3 and finish."""
    i, r = mk_i(a, b), mk_r(b)
    t0 = time.perf_counter_ns()
    m1 = i.flow1()
    t1 = time.perf_counter_ns()
    m2 = r.flow2(m1)
    t2 = time.perf_counter_ns()
    m3, _ = i.flow3(m2)
    t3 = time.perf_counter_ns()
    r.finish(m3)
    t4 = time.perf_counter_ns()
    return (t1 - t0) / 1e3, (t2 - t1) / 1e3, (t3 - t2) / 1e3, (t4 - t3) / 1e3


def byte_breakdown(suite, sizes, expansion: int = 1) -> dict:
    """Split full-handshake bytes into certificates (public keys and CA
    signatures), CertificateVerify, key-establishment material and everything
    else (identities, nonces, MACs, timestamps, framing). expansion is the
    codec's wire bytes per byte of binary content (2 for hex in JSON)."""
    sig, kem = suite.sig, suite.kem
    certs = 2 * (sig.pk_len + sig.sig_len) * expansion
    cvs = 2 * sig.sig_len * expansion
    kex = (kem.pk_len + kem.ct_len) * expansion
    return {
        "certificates": certs,
        "cert_verify": cvs,
        "key_exchange": kex,
        "other": sum(sizes) - certs - cvs - kex,
    }


def iterations(fn, n_max: int, budget_s: float) -> int:
    """Iterations that fit roughly in budget_s (at least 3, at most n_max).
    Calls fn once as a probe and warm-up."""
    t = time.perf_counter()
    fn()
    one = time.perf_counter() - t
    return max(3, min(n_max, int(budget_s / max(one, 1e-9))))


def samples_us(fn, n: int) -> list[float]:
    """n timed calls (µs), after up to 10 warm-up calls."""
    for _ in range(min(10, n // 10)):
        fn()
    out = []
    for _ in range(n):
        t = time.perf_counter_ns()
        fn()
        out.append((time.perf_counter_ns() - t) / 1e3)
    return out


# ------------------------------------------------------------- TCP framing


def send_msg(sock, data: bytes) -> None:
    sock.sendall(struct.pack(">I", len(data)) + data)


def recv_msg(sock) -> bytes:
    hdr = b""
    while len(hdr) < 4:
        chunk = sock.recv(4 - len(hdr))
        if not chunk:
            raise ConnectionError("peer closed")
        hdr += chunk
    (n,) = struct.unpack(">I", hdr)
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("peer closed")
        buf += chunk
    return bytes(buf)


def _serve(srv, count, mk_r, b):
    conn, _ = srv.accept()
    conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    try:
        for _ in range(count):
            r = mk_r(b)
            send_msg(conn, r.flow2(recv_msg(conn)))
            r.finish(recv_msg(conn))
            send_msg(conn, b"ok")
    finally:
        conn.close()


def tcp_handshakes_ms(mk_i, mk_r, a, b, n: int, warm: int, timeout_s: float = 600) -> list[float]:
    """Run warm + n handshakes over one loopback TCP connection (connection
    set-up excluded). Each sample is measured at the initiator from building
    flow 1 until the responder confirms it has finished (ms)."""
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    th = threading.Thread(target=_serve, args=(srv, n + warm, mk_r, b), daemon=True)
    th.start()
    cli = socket.create_connection(("127.0.0.1", srv.getsockname()[1]), timeout=timeout_s)
    cli.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    xs = []
    try:
        for k in range(n + warm):
            t = time.perf_counter_ns()
            i = mk_i(a, b)
            send_msg(cli, i.flow1())
            m3, _ = i.flow3(recv_msg(cli))
            send_msg(cli, m3)
            if recv_msg(cli) != b"ok":
                raise RuntimeError("responder did not confirm")
            if k >= warm:
                xs.append((time.perf_counter_ns() - t) / 1e6)
    finally:
        cli.close()
        th.join(timeout=timeout_s)
        srv.close()
    return xs
