"""PQ-SACP: a post-quantum extension of the Secure Agent Communication Protocol.

Clean-room reimplementation from the published specification:
V. M. González-Gorrín and J. Prieto-Blázquez, "A transport-layer cryptographic
framework secures inter-agent communication and verdict provenance in
multi-agent malware detection pipelines", Scientific Reports, 2026,
doi:10.1038/s41598-026-66312-8 (Algorithm 1, Eqs. 3-10, Appendix B).

Deliberate deviations from the paper:

* Messages use a compact length-prefixed binary encoding instead of JSON, so
  byte counts are lower bounds for any encoding.
* Key establishment is expressed as a KEM. For suite "C" this is
  byte-for-byte the X25519 exchange of the paper.
* The suite identifier is part of the version string, so every transcript
  hash commits to the suite.

Optional extensions: cached certificates, external pre-shared keys, session
resumption, batched Merkle-checkpoint record signing and hash-based audit
anchors. See DESIGN.md.

Modules:
    suites      KEMs, signature schemes and the named suites
    wire        encoding, transcript hash, ProtocolError
    pki         CA, Agent, AnchorCA, tickets
    handshake   full handshake (Algorithm 1)
    resumption  ticket-based resumption
    merkle      Merkle trees for checkpoints
    record      record layer and offline audit
    verdict     signed detection results (Eq. 10)
    oqs         ctypes binding to liboqs (HQC, SLH-DSA, FN-DSA)
"""

from .handshake import HandshakeResult, Initiator, Responder, derive_keys, handshake
from .pki import CA, Agent, AnchorCA, AnchorKey, Ticket
from .record import AuditEntry, ReplayWindow, Session, audit_verify
from .resumption import ResumeInitiator, ResumeResponder, resume
from .suites import SUITES, Suite, anchor_schemes
from .verdict import sign_verdict, verify_verdict
from .wire import ProtocolError

__all__ = [
    "CA",
    "SUITES",
    "Agent",
    "AnchorCA",
    "AnchorKey",
    "AuditEntry",
    "HandshakeResult",
    "Initiator",
    "ProtocolError",
    "ReplayWindow",
    "Responder",
    "ResumeInitiator",
    "ResumeResponder",
    "Session",
    "Suite",
    "Ticket",
    "anchor_schemes",
    "audit_verify",
    "derive_keys",
    "handshake",
    "resume",
    "sign_verdict",
    "verify_verdict",
]
