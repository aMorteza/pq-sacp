"""PQ-SACP: a post-quantum extension of the Secure Agent Communication Protocol.

Clean-room reimplementation from the published specification:
V. M. González-Gorrín and J. Prieto-Blázquez, "A transport-layer cryptographic
framework secures inter-agent communication and verdict provenance in
multi-agent malware detection pipelines", Scientific Reports, 2026,
doi:10.1038/s41598-026-66312-8 (Algorithms 1 and 2, Eqs. 3-10, Appendix B).

The baseline is the published protocol: handshake, record layer, signed
verdicts and the Capability Attestation Protocol (cap), with handshake,
verdict and CAP messages in the published JSON format (codec). A compact
binary encoding of the same fields is available for comparison.

Deliberate deviations from the paper:

* Record-layer frames are binary: the paper fixes their cryptographic content
  but not their wire format. JSON messages hex-encode binary fields; the paper
  shows a hex-encoded signature and leaves the other byte fields unspecified.
* Key establishment is expressed as a KEM. For suite "C" this is
  byte-for-byte the X25519 exchange of the paper.
* The suite identifier is part of the version string for the post-quantum
  suites ("sacp-v3-pq/<suite>"), so every transcript hash commits to the
  suite; suite "C" keeps the paper's "sacp-v3".
* Each record's plaintext starts with a one-byte record type (data or
  checkpoint), and signed verdicts (Eq. 10) sign a domain label and
  length-prefixed fields rather than a bare concatenation.
* CAP runs over the SACP channel: sid is the session identifier (th3),
  samples travel as SHA-256 digests, labels and predictions as one byte each.

Optional extensions: cached certificates, external pre-shared keys, session
resumption, batched Merkle-checkpoint record signing and hash-based audit
anchors. See DESIGN.md.

Modules:
    suites      KEMs, signature schemes and the named suites
    wire        hashing, length-prefixed fields, transcript hash, ProtocolError
    codec       JSON (published) and binary message encodings
    pki         CA, Agent, AnchorCA, tickets
    handshake   full handshake (Algorithm 1)
    resumption  ticket-based resumption
    merkle      Merkle trees for checkpoints
    record      record layer and offline audit
    verdict     signed detection results (Eq. 10)
    cap         Capability Attestation Protocol (Algorithm 2)
    oqs         ctypes binding to liboqs (HQC, SLH-DSA, FN-DSA)
"""

from .cap import CapProver, CapVerifier, run_cap
from .codec import CODECS, DEFAULT_WIRE, codec
from .handshake import HandshakeResult, Initiator, Responder, derive_keys, handshake
from .pki import CA, Agent, AnchorCA, AnchorKey, Ticket
from .record import AuditEntry, ReplayWindow, Session, audit_verify
from .resumption import ResumeInitiator, ResumeResponder, resume
from .suites import SUITES, Suite, anchor_schemes
from .verdict import decode_verdict, encode_verdict, sign_verdict, verify_verdict
from .wire import ProtocolError

__all__ = [
    "CA",
    "CODECS",
    "DEFAULT_WIRE",
    "CapProver",
    "CapVerifier",
    "codec",
    "decode_verdict",
    "encode_verdict",
    "run_cap",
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
