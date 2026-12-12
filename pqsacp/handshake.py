"""Full SACP handshake (Algorithm 1), with optional cached certificates and
external pre-shared keys."""

from __future__ import annotations

import datetime as dt
import hmac
import os
from dataclasses import dataclass

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .pki import Agent, store_ticket
from .wire import ProtocolError, sha256, transcript_hash

# Field order of the published session messages (Appendix B).
INIT_FIELDS = ["version", "role", "sender_id", "cert", "kex_pk", "nonce", "timestamp"]
FIN_FIELDS = ["cert_verify", "finished"]


def rfc3339_now() -> str:
    return dt.datetime.now(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def resp_fields(suite) -> list[str]:
    """Flow 2 carries the flow-1 fields with role R. For the classical suite the
    key share is the responder's X25519 public key, as published; for the
    KEM suites it is a KEM ciphertext."""
    kex = "kex_pk" if suite.id == "C" else "kex_ct"
    return ["version", "role", "sender_id", "cert", kex, "nonce", "timestamp"]


def kdf(ikm: bytes, n_i: bytes, n_j: bytes, ctx: bytes, label: bytes, n: int = 32) -> bytes:
    return HKDF(hashes.SHA256(), n, salt=n_i + n_j, info=label + ctx).derive(ikm)


def derive_keys(z: bytes, n_i: bytes, n_j: bytes, ctx: bytes):
    """Eq. 4: directional traffic keys and the Finished key."""
    return tuple(
        kdf(z, n_i, n_j, ctx, lb) for lb in (b"sacp-v3 c2s", b"sacp-v3 s2c", b"sacp-v3 fin")
    )


def derive_resumption(ikm: bytes, n_i: bytes, n_j: bytes, ctx: bytes):
    """Resumption master secret and ticket identifier for the next resumption.
    Both sides derive them, so issuing a ticket costs no extra message."""
    return (kdf(ikm, n_i, n_j, ctx, b"sacp-v3 res"), kdf(ikm, n_i, n_j, ctx, b"sacp-v3 tid", 16))


def _ctx(th2, id_i, id_j, cert_i, cert_j, kex_pk_i, kex_ct_j) -> bytes:
    return th2 + id_i + id_j + b"I" + b"R" + sha256(cert_i) + sha256(cert_j) + kex_pk_i + kex_ct_j


@dataclass
class HandshakeResult:
    k_send: bytes
    k_recv: bytes
    my_id: bytes
    peer_id: bytes
    peer_sig_pk: bytes
    session_id: bytes  # th3: commits to the complete handshake
    resumed: bool = False


class Initiator:
    """Role I. Call flow1(), then flow3(m2), then the session is ready.

    peer_cert_ref: SHA-256 of the responder's certificate, if this agent has it
                   cached; asks the responder to send the hash instead.
    send_cert_ref: send SHA-256 of our own certificate instead of the
                   certificate (the responder must have it cached).
    """

    def __init__(self, me: Agent, peer_cert_ref: bytes | None = None, send_cert_ref: bool = False):
        self.me, self.s = me, me.suite
        self.peer_cert_ref, self.send_cert_ref = peer_cert_ref, send_cert_ref

    def flow1(self) -> bytes:
        c = self.me.codec
        self.n_i = os.urandom(32)  # line 1
        self.kex_sk, self.kex_pk = self.s.kem.keygen()  # line 2
        cert_field = sha256(self.me.cert) if self.send_cert_ref else self.me.cert
        fields = [
            ("version", self.s.version.decode()),
            ("role", "I"),
            ("sender_id", self.me.name),
            ("cert", cert_field),
            ("kex_pk", self.kex_pk),
            ("nonce", self.n_i),
            ("timestamp", rfc3339_now()),
        ]
        if self.peer_cert_ref is not None:
            fields.append(("peer_cert_ref", self.peer_cert_ref))
        self.m1 = c.pack("SESSION_INIT_V3", fields)  # line 3
        return self.m1

    def flow3(self, m2: bytes) -> tuple[bytes, HandshakeResult]:
        c, names = self.me.codec, resp_fields(self.s)
        f = c.unpack(m2, "SESSION_RESP_V3", names + FIN_FIELDS)
        kex_ct_j, n_j, cv_j, fin_j = f[names[4]], f["nonce"], f["cert_verify"], f["finished"]
        if (
            f["version"] != self.s.version.decode()
            or f["role"] != "R"
            or len(n_j) != 32
            or len(kex_ct_j) != self.s.kem.ct_len
        ):
            raise ProtocolError("malformed flow 2")
        m2_0 = c.pack("SESSION_RESP_V3", [(k, f[k]) for k in names])
        cert_j, id_j, pk_sig_j = self.me.resolve_cert(f["cert"])  # line 13
        if f["sender_id"].encode() != id_j:
            raise ProtocolError("sender_id does not match the certificate")
        th2 = transcript_hash(self.s.version, self.m1, m2_0)  # line 14
        if not self.s.sig.verify(pk_sig_j, cv_j, b"sacp-cv" + th2):  # line 15
            raise ProtocolError("responder CertificateVerify invalid")
        try:
            z = self.s.kem.decaps(self.kex_sk, kex_ct_j)  # line 17
        except ValueError as e:  # e.g. low-order X25519 point
            raise ProtocolError("key establishment failed") from e
        ctx = _ctx(th2, self.me.agent_id, id_j, self.me.cert, cert_j, self.kex_pk, kex_ct_j)
        ikm = self.me._ikm(z, id_j)  # + external PSK, if any
        k_i2j, k_j2i, k_fin = derive_keys(ikm, self.n_i, n_j, ctx)  # line 18
        self.z_kem, self.n_j, self.ctx = z, n_j, ctx  # kept for analysis/tests
        expect = hmac.new(k_fin, b"fin-R" + th2 + cv_j, "sha256").digest()
        if not hmac.compare_digest(expect, fin_j):  # line 19
            raise ProtocolError("responder Finished invalid")
        th3 = transcript_hash(self.s.version, self.m1, m2)  # line 21
        cv_i = self.s.sig.sign(self.me.sig_sk, b"sacp-cv" + th3)  # line 22
        fin_i = hmac.new(k_fin, b"fin-I" + th3 + cv_i, "sha256").digest()
        m3 = c.pack("SESSION_FIN_V3", [("cert_verify", cv_i), ("finished", fin_i)])  # line 24
        rms, tid = derive_resumption(ikm, self.n_i, n_j, ctx + th3)
        store_ticket(self.me, "I", tid, rms, id_j, pk_sig_j, sha256(cert_j))
        return m3, HandshakeResult(k_i2j, k_j2i, self.me.agent_id, id_j, pk_sig_j, th3)


class Responder:
    """Role R. Call flow2(m1), then finish(m3)."""

    def __init__(self, me: Agent):
        self.me, self.s = me, me.suite

    def flow2(self, m1: bytes) -> bytes:
        c = self.me.codec
        f = c.unpack(m1, "SESSION_INIT_V3", INIT_FIELDS, optional=("peer_cert_ref",))
        kex_pk_i, n_i, peer_ref = f["kex_pk"], f["nonce"], f.get("peer_cert_ref")
        if f["version"] != self.s.version.decode():
            raise ProtocolError("version/suite mismatch")
        if f["role"] != "I" or len(n_i) != 32 or len(kex_pk_i) != self.s.kem.pk_len:
            raise ProtocolError("malformed flow 1")
        self.cert_i, self.id_i, self.pk_sig_i = self.me.resolve_cert(f["cert"])  # line 4
        if f["sender_id"].encode() != self.id_i:
            raise ProtocolError("sender_id does not match the certificate")
        n_j = os.urandom(32)  # line 5
        try:
            z, kex_ct_j = self.s.kem.encaps(kex_pk_i)  # lines 5, 8
        except ValueError as e:
            raise ProtocolError("key establishment failed") from e
        own_ref = sha256(self.me.cert)
        cert_field_j = own_ref if peer_ref == own_ref else self.me.cert
        names = resp_fields(self.s)
        head = [
            ("version", self.s.version.decode()),
            ("role", "R"),
            ("sender_id", self.me.name),
            ("cert", cert_field_j),
            (names[4], kex_ct_j),
            ("nonce", n_j),
            ("timestamp", rfc3339_now()),
        ]
        m2_0 = c.pack("SESSION_RESP_V3", head)  # line 6
        th2 = transcript_hash(self.s.version, m1, m2_0)  # line 7
        cv_j = self.s.sig.sign(self.me.sig_sk, b"sacp-cv" + th2)  # line 9
        self.ctx = _ctx(
            th2, self.id_i, self.me.agent_id, self.cert_i, self.me.cert, kex_pk_i, kex_ct_j
        )
        z = self.me._ikm(z, self.id_i)  # + external PSK, if any
        self.k_i2j, self.k_j2i, self.k_fin = derive_keys(z, n_i, n_j, self.ctx)  # line 10
        fin_j = hmac.new(self.k_fin, b"fin-R" + th2 + cv_j, "sha256").digest()  # line 11
        self.m2 = c.pack(
            "SESSION_RESP_V3", head + [("cert_verify", cv_j), ("finished", fin_j)]
        )  # line 12
        self.m1, self.z, self.n_i, self.n_j = m1, z, n_i, n_j
        return self.m2

    def finish(self, m3: bytes) -> HandshakeResult:
        f = self.me.codec.unpack(m3, "SESSION_FIN_V3", FIN_FIELDS)
        cv_i, fin_i = f["cert_verify"], f["finished"]
        th3 = transcript_hash(self.s.version, self.m1, self.m2)
        if not self.s.sig.verify(self.pk_sig_i, cv_i, b"sacp-cv" + th3):  # line 25
            raise ProtocolError("initiator CertificateVerify invalid")
        expect = hmac.new(self.k_fin, b"fin-I" + th3 + cv_i, "sha256").digest()
        if not hmac.compare_digest(expect, fin_i):
            raise ProtocolError("initiator Finished invalid")
        rms, tid = derive_resumption(self.z, self.n_i, self.n_j, self.ctx + th3)
        store_ticket(self.me, "R", tid, rms, self.id_i, self.pk_sig_i, sha256(self.cert_i))
        return HandshakeResult(
            self.k_j2i, self.k_i2j, self.me.agent_id, self.id_i, self.pk_sig_i, th3
        )


def handshake(initiator: Agent, responder: Agent, cached: bool = False):
    """Run a full in-memory handshake. Returns (result_i, result_j, wire_bytes).
    With cached=True both certificates are sent by reference (both sides must
    have verified each other's certificate before)."""
    if cached:
        i = Initiator(initiator, peer_cert_ref=sha256(responder.cert), send_cert_ref=True)
    else:
        i = Initiator(initiator)
    r = Responder(responder)
    m1 = i.flow1()
    m2 = r.flow2(m1)
    m3, res_i = i.flow3(m2)
    res_j = r.finish(m3)
    return res_i, res_j, (len(m1), len(m2), len(m3))
