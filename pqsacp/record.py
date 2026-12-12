"""Record layer (Eqs. 5-9): sequence-bound AEAD, replay window, per-record or
batched Merkle-checkpoint signing, hash-based anchors and offline audit."""

from __future__ import annotations

import hmac
from dataclasses import dataclass

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .handshake import HandshakeResult
from .merkle import merkle_leaf, merkle_levels, merkle_root, merkle_verify, proof_from_levels
from .pki import Agent
from .suites import Suite
from .wire import ProtocolError, dec, enc, sha256

DATA, CHECKPOINT = 0, 1


class ReplayWindow:
    """64-entry sliding window (Section 4.4, Appendix B.5)."""

    SIZE = 64

    def __init__(self):
        self.high, self.bits = -1, 0

    def accept(self, seq: int) -> bool:
        if seq > self.high:
            shift = seq - self.high
            self.bits = (
                ((self.bits << shift) | 1) & ((1 << self.SIZE) - 1) if shift < self.SIZE else 1
            )
            self.high = seq
            return True
        off = self.high - seq
        if off >= self.SIZE or (self.bits >> off) & 1:
            return False
        self.bits |= 1 << off
        return True


@dataclass
class AuditEntry:
    """What a receiver keeps so a third party can later attribute a record."""

    seq: int
    ct: bytes
    ad: bytes
    signature: bytes | None = None  # per-record mode
    checkpoint: tuple | None = None  # batched mode: (first, last, root, sig)
    proof: list | None = None  # batched mode: Merkle audit path


class Session:
    """One direction pair of an established SACP session.

    mode="per-record": every record carries Sign(SHA256(c || ad)) (Eq. 9).
    mode="batched":    records carry only the AEAD tag; after every
                       `batch` records the sender emits a signed checkpoint over
                       the Merkle root of SHA256(c || ad) for that window.
    """

    MAX_SEQ = 2**64 - 1

    def __init__(
        self,
        hs: HandshakeResult,
        agent: Agent,
        mode="per-record",
        batch=64,
        use_anchor: bool = False,
        peer_anchor: tuple | None = None,
    ):
        """use_anchor: sign our checkpoints with our anchor key instead of our
        handshake key. peer_anchor: (scheme, pk) to verify the peer's
        checkpoints with its anchor key, obtained from an anchor certificate
        the caller has verified (AnchorCA.verify). Batched mode only."""
        if mode not in ("per-record", "batched"):
            raise ValueError(mode)
        if (use_anchor or peer_anchor) and mode != "batched":
            raise ValueError("anchor signatures are only used for batched checkpoints")
        self.hs, self.agent, self.suite = hs, agent, agent.suite
        if use_anchor and agent.anchor is None:
            raise ValueError("agent has no anchor key")
        self.ckpt_scheme = agent.anchor.scheme if use_anchor else self.suite.sig
        self.ckpt_sk = agent.anchor.sk if use_anchor else agent.sig_sk
        self.peer_ckpt_scheme, self.peer_ckpt_pk = peer_anchor or (self.suite.sig, hs.peer_sig_pk)
        self.mode, self.batch = mode, batch
        self.send_aead, self.recv_aead = AESGCM(hs.k_send), AESGCM(hs.k_recv)
        self.send_seq, self.window = 0, ReplayWindow()
        self._pending: list[tuple[int, bytes]] = []  # sender: (seq, digest)
        self._unattributed: dict[int, AuditEntry] = {}  # receiver: awaiting checkpoint
        self.audit_log: list[AuditEntry] = []

    # ---- helpers
    def _ad(self, sender: bytes, recipient: bytes, seq: int) -> bytes:
        return self.suite.version + sender + recipient + seq.to_bytes(8, "big")  # Eq. 6

    @staticmethod
    def _nonce(seq: int) -> bytes:
        return b"\x00" * 4 + seq.to_bytes(8, "big")  # Eq. 7

    def _ckpt_tbs(self, first: int, last: int, root: bytes, sender: bytes, scheme) -> bytes:
        return ckpt_tbs(self.hs.session_id, sender, first, last, root, scheme)

    # ---- sender
    def _seal_raw(self, kind: int, body: bytes, sign: bool):
        seq = self.send_seq
        if seq > self.MAX_SEQ:
            raise ProtocolError("sequence space exhausted; re-handshake")  # never wrap
        self.send_seq += 1
        ad = self._ad(self.hs.my_id, self.hs.peer_id, seq)
        ct = self.send_aead.encrypt(self._nonce(seq), bytes([kind]) + body, ad)  # Eq. 8
        digest = sha256(ct, ad)
        sig = self.suite.sig.sign(self.agent.sig_sk, digest) if sign else b""  # Eq. 9
        return seq, ct, ad, digest, enc(seq.to_bytes(8, "big"), ct, sig)

    def seal(self, payload: bytes) -> list[bytes]:
        """Encrypt one payload. Returns the wire records to send (one, or two
        when a checkpoint becomes due in batched mode)."""
        per_record = self.mode == "per-record"
        seq, _, _, digest, wire = self._seal_raw(DATA, payload, per_record)
        out = [wire]
        if not per_record:
            self._pending.append((seq, digest))
            if len(self._pending) >= self.batch:
                out.append(self.flush())
        return out

    def flush(self) -> bytes:
        """Emit a signed checkpoint covering all pending records."""
        if not self._pending:
            raise ProtocolError("nothing to checkpoint")
        first, last = self._pending[0][0], self._pending[-1][0]
        root = merkle_root([merkle_leaf(d) for _, d in self._pending])
        sig = self.ckpt_scheme.sign(
            self.ckpt_sk, self._ckpt_tbs(first, last, root, self.hs.my_id, self.ckpt_scheme)
        )
        self._pending.clear()
        body = enc(first.to_bytes(8, "big"), last.to_bytes(8, "big"), root, sig)
        return self._seal_raw(CHECKPOINT, body, False)[4]

    # ---- receiver
    def open(self, wire: bytes) -> bytes | None:
        """Verify and decrypt one record. Returns the payload of a data record,
        or None for a checkpoint. Raises ProtocolError on any failure."""
        seq_b, ct, sig = dec(wire, 3)
        seq = int.from_bytes(seq_b, "big")
        ad = self._ad(self.hs.peer_id, self.hs.my_id, seq)
        try:
            pt = self.recv_aead.decrypt(self._nonce(seq), ct, ad)
        except Exception as e:
            raise ProtocolError("AEAD authentication failed") from e
        # Window is updated only after the AEAD check, so forged records
        # cannot advance it.
        if not self.window.accept(seq):
            raise ProtocolError("replayed or too-old record")
        kind, body = pt[0], pt[1:]
        if kind == DATA:
            entry = AuditEntry(seq, ct, ad)
            if self.mode == "per-record":
                if not self.suite.sig.verify(self.hs.peer_sig_pk, sig, sha256(ct, ad)):
                    raise ProtocolError("record signature invalid")
                entry.signature = sig
                self.audit_log.append(entry)
            else:
                self._unattributed[seq] = entry
            return body
        if kind == CHECKPOINT and self.mode == "batched":
            first_b, last_b, root, csig = dec(body, 4)
            first, last = int.from_bytes(first_b, "big"), int.from_bytes(last_b, "big")
            entries = [self._unattributed.get(s) for s in range(first, last + 1)]
            if any(e is None for e in entries):
                raise ProtocolError("checkpoint covers records not received")
            levels = merkle_levels([merkle_leaf(sha256(e.ct, e.ad)) for e in entries])
            if not hmac.compare_digest(levels[-1][0], root):
                raise ProtocolError("checkpoint root mismatch")
            if not self.peer_ckpt_scheme.verify(
                self.peer_ckpt_pk,
                csig,
                self._ckpt_tbs(first, last, root, self.hs.peer_id, self.peer_ckpt_scheme),
            ):
                raise ProtocolError("checkpoint signature invalid")
            for k, e in enumerate(entries):
                e.checkpoint, e.proof = (first, last, root, csig), proof_from_levels(levels, k)
                self.audit_log.append(e)
                del self._unattributed[e.seq]
            return None
        raise ProtocolError("unexpected record kind")


def ckpt_tbs(session_id: bytes, sender: bytes, first: int, last: int, root: bytes, scheme) -> bytes:
    return (
        b"sacp-ckpt"
        + scheme.name.encode()
        + b"|"
        + session_id
        + sender
        + first.to_bytes(8, "big")
        + last.to_bytes(8, "big")
        + root
    )


def audit_verify(
    entry: AuditEntry,
    session_id: bytes,
    sender_id: bytes,
    sender_pk: bytes,
    suite: Suite,
    ckpt_scheme=None,
) -> bool:
    """Offline attribution check a third party can run from the audit log.
    For anchor-signed checkpoints pass the anchor scheme and anchor key."""
    digest = sha256(entry.ct, entry.ad)
    if entry.signature is not None:
        return suite.sig.verify(sender_pk, entry.signature, digest)
    if entry.checkpoint is None:
        return False
    first, last, root, csig = entry.checkpoint
    if not first <= entry.seq <= last:
        return False
    if not merkle_verify(merkle_leaf(digest), entry.proof, root):
        return False
    scheme = ckpt_scheme or suite.sig
    return scheme.verify(
        sender_pk, csig, ckpt_tbs(session_id, sender_id, first, last, root, scheme)
    )
