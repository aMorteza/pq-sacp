"""Signed detection results (Eq. 10)."""

from __future__ import annotations

from .pki import Agent
from .suites import Suite
from .wire import ProtocolError, enc, sha256


def sign_verdict(
    agent: Agent, sample: bytes, verdict: str, confidence: float, timestamp: str
) -> dict:
    """Eq. 10. A verdict is always signed individually."""
    hs = sha256(sample)
    tbs = enc(
        hs, verdict.encode(), repr(float(confidence)).encode(), timestamp.encode(), agent.agent_id
    )
    return {
        "sample_hash": hs,
        "verdict": verdict,
        "confidence": float(confidence),
        "timestamp": timestamp,
        "agent_id": agent.agent_id,
        "signature": agent.suite.sig.sign(agent.sig_sk, b"sacp-sdr" + tbs),
    }


def verify_verdict(sdr: dict, pk: bytes, suite: Suite) -> bool:
    tbs = enc(
        sdr["sample_hash"],
        sdr["verdict"].encode(),
        repr(float(sdr["confidence"])).encode(),
        sdr["timestamp"].encode(),
        sdr["agent_id"],
    )
    return suite.sig.verify(pk, sdr["signature"], b"sacp-sdr" + tbs)


VERDICT_FIELDS = ["sample_hash", "verdict", "confidence", "agent_id", "timestamp", "signature"]


def encode_verdict(sdr: dict, codec) -> bytes:
    """The DETECTION_RESULT message of the published wire format (Appendix B)."""
    vals = dict(sdr, agent_id=sdr["agent_id"].decode())
    return codec.pack("DETECTION_RESULT", [(k, vals[k]) for k in VERDICT_FIELDS])


def decode_verdict(msg: bytes, codec) -> dict:
    f = codec.unpack(msg, "DETECTION_RESULT", VERDICT_FIELDS)
    if f["verdict"] not in ("malicious", "benign") or not 0.0 <= f["confidence"] <= 1.0:
        raise ProtocolError("malformed detection result")
    return dict(f, agent_id=f["agent_id"].encode())
