"""Session resumption: single-use tickets derived from an earlier handshake,
PSK-only or with a fresh KEM exchange for forward secrecy.

  r1 = 0x11 || ver, "I", ticket_id, N_i, kex_pk_i (empty in PSK-only mode), binder
  r2 = 0x12 || "R", N_j, kex_ct_j (empty in PSK-only mode), Fin_R
  r3 = 0x13 || Fin_I

binder = HMAC(HKDF(rms, "binder"), "res-binder" || H(ver || r1 without binder))
keys   = HKDF(rms || Z, N_i || N_j, label || th2 || ids || ticket_id || kex material)
No signatures: both sides authenticate by knowing rms, which only the two
parties of the earlier, signature-authenticated handshake can derive.
"""

from __future__ import annotations

import hmac
import os
import time

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .handshake import HandshakeResult, derive_resumption, kdf
from .pki import Agent, store_ticket
from .wire import ProtocolError, dec, enc, transcript_hash


def _binder(rms: bytes, ver: bytes, partial: bytes) -> bytes:
    bk = HKDF(hashes.SHA256(), 32, salt=None, info=b"sacp-v3 binder").derive(rms)
    return hmac.new(bk, b"res-binder" + transcript_hash(ver, partial), "sha256").digest()


def _res_ctx(th2, id_i, id_j, tid, kex_pk_i, kex_ct_j) -> bytes:
    return th2 + id_i + id_j + b"I" + b"R" + tid + kex_pk_i + kex_ct_j


class ResumeInitiator:
    """Resume a session with a peer this agent holds a ticket for.
    fs=True adds a fresh KEM exchange (forward secrecy for the new session)."""

    def __init__(self, me: Agent, peer_id: bytes, fs: bool = True):
        self.me, self.s, self.fs = me, me.suite, fs
        self.t = me.tickets_held.pop(peer_id, None)  # single use
        if self.t is None or self.t.expires < time.time():
            raise ProtocolError("no valid ticket for peer")

    def flow1(self) -> bytes:
        self.n_i = os.urandom(32)
        if self.fs:
            self.kex_sk, self.kex_pk = self.s.kem.keygen()
        else:
            self.kex_sk, self.kex_pk = None, b""
        partial = b"\x11" + enc(self.s.version, b"I", self.t.ticket_id, self.n_i, self.kex_pk)
        binder = _binder(self.t.rms, self.s.version, partial)
        self.m1 = b"\x11" + enc(
            self.s.version, b"I", self.t.ticket_id, self.n_i, self.kex_pk, binder
        )
        return self.m1

    def flow3(self, m2: bytes) -> tuple[bytes, HandshakeResult]:
        if not m2 or m2[0] != 0x12:
            raise ProtocolError("unexpected message type")
        role, n_j, kex_ct_j, fin_j = dec(m2[1:], 4)
        if role != b"R" or len(n_j) != 32:
            raise ProtocolError("malformed resumption flow 2")
        if self.fs:
            if len(kex_ct_j) != self.s.kem.ct_len:
                raise ProtocolError("responder dropped the KEM exchange")
            try:
                z = self.s.kem.decaps(self.kex_sk, kex_ct_j)
            except ValueError as e:
                raise ProtocolError("key establishment failed") from e
        else:
            if kex_ct_j:
                raise ProtocolError("unexpected KEM ciphertext")
            z = b""
        m2_0 = b"\x12" + enc(role, n_j, kex_ct_j)
        th2 = transcript_hash(self.s.version, self.m1, m2_0)
        ctx = _res_ctx(
            th2, self.me.agent_id, self.t.peer_id, self.t.ticket_id, self.kex_pk, kex_ct_j
        )
        ikm = self.t.rms + z
        k_i2j, k_j2i, k_fin = (
            kdf(ikm, self.n_i, n_j, ctx, lb)
            for lb in (b"sacp-v3r c2s", b"sacp-v3r s2c", b"sacp-v3r fin")
        )
        if not hmac.compare_digest(hmac.new(k_fin, b"rfin-R" + th2, "sha256").digest(), fin_j):
            raise ProtocolError("responder resumption Finished invalid")
        th3 = transcript_hash(self.s.version, self.m1, m2)
        m3 = b"\x13" + enc(hmac.new(k_fin, b"rfin-I" + th3, "sha256").digest())
        rms, tid = derive_resumption(ikm, self.n_i, n_j, ctx + th3)
        store_ticket(
            self.me, "I", tid, rms, self.t.peer_id, self.t.peer_sig_pk, self.t.peer_cert_hash
        )
        return m3, HandshakeResult(
            k_i2j, k_j2i, self.me.agent_id, self.t.peer_id, self.t.peer_sig_pk, th3, resumed=True
        )


class ResumeResponder:
    """require_fs=True refuses PSK-only resumption."""

    def __init__(self, me: Agent, require_fs: bool = False):
        self.me, self.s, self.require_fs = me, me.suite, require_fs

    def flow2(self, m1: bytes) -> bytes:
        if not m1 or m1[0] != 0x11:
            raise ProtocolError("unexpected message type")
        ver, role, tid, n_i, kex_pk_i, binder = dec(m1[1:], 6)
        if ver != self.s.version:
            raise ProtocolError("version/suite mismatch")
        if role != b"I" or len(n_i) != 32 or len(tid) != 16:
            raise ProtocolError("malformed resumption flow 1")
        t = self.me.tickets_issued.get(tid)
        if t is None or t.expires < time.time():
            raise ProtocolError("unknown, used or expired ticket")
        partial = b"\x11" + enc(ver, role, tid, n_i, kex_pk_i)
        if not hmac.compare_digest(_binder(t.rms, ver, partial), binder):
            raise ProtocolError("resumption binder invalid")
        del self.me.tickets_issued[tid]  # single use; consumed even if the handshake fails later
        if kex_pk_i:
            if len(kex_pk_i) != self.s.kem.pk_len:
                raise ProtocolError("malformed KEM share")
            try:
                z, kex_ct_j = self.s.kem.encaps(kex_pk_i)
            except ValueError as e:
                raise ProtocolError("key establishment failed") from e
        elif self.require_fs:
            raise ProtocolError("PSK-only resumption refused by policy")
        else:
            z, kex_ct_j = b"", b""
        n_j = os.urandom(32)
        m2_0 = b"\x12" + enc(b"R", n_j, kex_ct_j)
        th2 = transcript_hash(ver, m1, m2_0)
        self.ctx = _res_ctx(th2, t.peer_id, self.me.agent_id, tid, kex_pk_i, kex_ct_j)
        self.ikm = t.rms + z
        self.k_i2j, self.k_j2i, self.k_fin = (
            kdf(self.ikm, n_i, n_j, self.ctx, lb)
            for lb in (b"sacp-v3r c2s", b"sacp-v3r s2c", b"sacp-v3r fin")
        )
        fin_j = hmac.new(self.k_fin, b"rfin-R" + th2, "sha256").digest()
        self.m2 = b"\x12" + enc(b"R", n_j, kex_ct_j, fin_j)
        self.m1, self.t, self.n_i, self.n_j = m1, t, n_i, n_j
        return self.m2

    def finish(self, m3: bytes) -> HandshakeResult:
        if not m3 or m3[0] != 0x13:
            raise ProtocolError("unexpected message type")
        (fin_i,) = dec(m3[1:], 1)
        th3 = transcript_hash(self.s.version, self.m1, self.m2)
        if not hmac.compare_digest(hmac.new(self.k_fin, b"rfin-I" + th3, "sha256").digest(), fin_i):
            raise ProtocolError("initiator resumption Finished invalid")
        rms, tid = derive_resumption(self.ikm, self.n_i, self.n_j, self.ctx + th3)
        t = self.t
        store_ticket(self.me, "R", tid, rms, t.peer_id, t.peer_sig_pk, t.peer_cert_hash)
        return HandshakeResult(
            self.k_j2i, self.k_i2j, self.me.agent_id, t.peer_id, t.peer_sig_pk, th3, resumed=True
        )


def resume(initiator: Agent, responder: Agent, fs: bool = True, require_fs: bool = False):
    """Run an in-memory resumption. Returns (result_i, result_j, wire_bytes)."""
    i = ResumeInitiator(initiator, responder.agent_id, fs)
    r = ResumeResponder(responder, require_fs)
    m1 = i.flow1()
    m2 = r.flow2(m1)
    m3, res_i = i.flow3(m2)
    res_j = r.finish(m3)
    return res_i, res_j, (len(m1), len(m2), len(m3))
