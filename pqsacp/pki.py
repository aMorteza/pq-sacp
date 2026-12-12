"""Certificate authorities, agents, resumption tickets and audit-anchor keys."""

from __future__ import annotations

import time
from dataclasses import dataclass, field

from .codec import DEFAULT_WIRE, Codec, codec
from .suites import Suite
from .wire import ProtocolError, dec, enc, sha256


@dataclass
class CA:
    suite: Suite
    sk: object = field(repr=False, default=None)
    pk: bytes = b""

    @classmethod
    def create(cls, suite: Suite) -> CA:
        sk, pk = suite.sig.keygen()
        return cls(suite, sk, pk)

    def _tbs(self, agent_id: bytes, pk_sig: bytes) -> bytes:
        return b"sacp-cert" + enc(self.suite.id.encode(), agent_id, pk_sig)

    def issue(self, agent_id: bytes, pk_sig: bytes) -> bytes:
        sig = self.suite.sig.sign(self.sk, self._tbs(agent_id, pk_sig))
        return enc(self.suite.id.encode(), agent_id, pk_sig, sig)

    def verify(self, cert: bytes) -> tuple[bytes, bytes]:
        """Return (agent_id, pk_sig) or raise. Lines 4 and 13 of Algorithm 1."""
        suite_id, agent_id, pk_sig, sig = dec(cert, 4)
        if suite_id != self.suite.id.encode():
            raise ProtocolError("certificate suite mismatch")
        if not self.suite.sig.verify(self.pk, sig, self._tbs(agent_id, pk_sig)):
            raise ProtocolError("certificate signature invalid")
        return agent_id, pk_sig


@dataclass
class Ticket:
    """Resumption state from an earlier session. Single use."""

    ticket_id: bytes
    rms: bytes  # resumption master secret
    peer_id: bytes
    peer_sig_pk: bytes
    peer_cert_hash: bytes
    expires: float


@dataclass
class Agent:
    agent_id: bytes
    suite: Suite
    ca_pk: bytes
    sig_sk: object = field(repr=False)
    sig_pk: bytes
    cert: bytes
    ticket_lifetime: float = 3600.0
    wire: str = DEFAULT_WIRE  # message encoding; both parties must use the same
    # Certificates this agent has verified under the CA, keyed by SHA-256.
    cert_cache: dict = field(default_factory=dict, repr=False)
    # Resumption tickets: held for peers we initiated to, issued to peers we answered.
    tickets_held: dict = field(default_factory=dict, repr=False)  # peer_id -> Ticket
    tickets_issued: dict = field(default_factory=dict, repr=False)  # ticket_id -> Ticket
    # External pre-shared keys by peer identity (RFC 9973 style). Mixed into
    # the key schedule of every handshake with that peer; never used for
    # authentication.
    psks: dict = field(default_factory=dict, repr=False)  # peer_id -> bytes
    # Optional audit-anchor key under a separate (hash-based) root of trust.
    anchor: AnchorKey | None = field(default=None, repr=False)

    @property
    def codec(self) -> Codec:
        return codec(self.wire)

    @property
    def name(self) -> str:
        return self.agent_id.decode()

    def set_psk(self, peer_id: bytes, psk: bytes):
        if len(psk) < 16:
            raise ValueError("external PSK must be at least 128 bits")
        self.psks[peer_id] = psk

    def _ikm(self, z: bytes, peer_id: bytes) -> bytes:
        return z + self.psks.get(peer_id, b"")

    @classmethod
    def enroll(cls, agent_id: bytes, ca: CA, **kw) -> Agent:
        sk, pk = ca.suite.sig.keygen()
        return cls(agent_id, ca.suite, ca.pk, sk, pk, ca.issue(agent_id, pk), **kw)

    def check_cert(self, cert: bytes) -> tuple[bytes, bytes]:
        return CA(self.suite, None, self.ca_pk).verify(cert)

    def resolve_cert(self, field_: bytes) -> tuple[bytes, bytes, bytes]:
        """A certificate field is either a full certificate or the SHA-256 of
        one this agent has already verified. Returns (cert, agent_id, pk_sig)."""
        if len(field_) == 32:  # a full certificate is always longer than 32 bytes
            hit = self.cert_cache.get(field_)
            if hit is None:
                raise ProtocolError("unknown certificate reference")
            return hit
        agent_id, pk_sig = self.check_cert(field_)  # lines 4 / 13
        self.cert_cache[sha256(field_)] = (field_, agent_id, pk_sig)
        return field_, agent_id, pk_sig


@dataclass
class AnchorKey:
    scheme: object  # a Sig, normally hash-based (SLH-DSA)
    sk: object = field(repr=False)
    pk: bytes = b""
    cert: bytes = b""


class AnchorCA:
    """A second root of trust, used only to certify audit-anchor keys.

    Keeping the anchor root separate from the handshake CA (NIST CSWP 39 §3.2.4)
    means the audit trail can rest on hash-based signatures alone, while
    handshakes keep fast lattice signatures."""

    def __init__(self, scheme):
        self.scheme = scheme
        self.sk, self.pk = scheme.keygen()

    def _tbs(self, agent_id, pk):
        return b"sacp-anchor-cert" + enc(self.scheme.name.encode(), agent_id, pk)

    def enroll(self, agent: Agent) -> AnchorKey:
        sk, pk = self.scheme.keygen()
        cert = enc(
            self.scheme.name.encode(),
            agent.agent_id,
            pk,
            self.scheme.sign(self.sk, self._tbs(agent.agent_id, pk)),
        )
        agent.anchor = AnchorKey(self.scheme, sk, pk, cert)
        return agent.anchor

    def verify(self, cert: bytes) -> tuple[bytes, bytes]:
        name, agent_id, pk, sig = dec(cert, 4)
        if name != self.scheme.name.encode() or not self.scheme.verify(
            self.pk, sig, self._tbs(agent_id, pk)
        ):
            raise ProtocolError("anchor certificate invalid")
        return agent_id, pk


def store_ticket(
    me: Agent,
    role: str,
    tid: bytes,
    rms: bytes,
    peer_id: bytes,
    peer_sig_pk: bytes,
    peer_cert_hash: bytes,
):
    t = Ticket(tid, rms, peer_id, peer_sig_pk, peer_cert_hash, time.time() + me.ticket_lifetime)
    if role == "I":
        me.tickets_held[peer_id] = t
    else:
        me.tickets_issued[tid] = t
