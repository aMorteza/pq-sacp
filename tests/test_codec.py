"""Message encodings: the published JSON format (default) and the compact
binary encoding carry the same fields and both run the whole protocol."""

import json

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from pqsacp import (
    CA,
    CODECS,
    DEFAULT_WIRE,
    SUITES,
    Agent,
    Initiator,
    ProtocolError,
    Responder,
    Session,
    decode_verdict,
    encode_verdict,
    handshake,
    resume,
    sign_verdict,
    verify_verdict,
)


def _pair(suite_id="C", wire="json"):
    ca = CA.create(SUITES[suite_id])
    return Agent.enroll(b"static-agent", ca, wire=wire), Agent.enroll(
        b"orchestrator", ca, wire=wire
    )


def test_default_is_the_published_json_format():
    assert DEFAULT_WIRE == "json"
    a, b = _pair()
    m1 = Initiator(a).flow1()
    obj = json.loads(m1)
    assert list(obj) == [
        "type",
        "version",
        "role",
        "sender_id",
        "cert",
        "kex_pk",
        "nonce",
        "timestamp",
    ]
    assert obj["type"] == "SESSION_INIT_V3" and obj["version"] == "sacp-v3"
    assert obj["role"] == "I" and obj["sender_id"] == "static-agent"
    assert len(bytes.fromhex(obj["kex_pk"])) == 32 and len(bytes.fromhex(obj["nonce"])) == 32
    assert obj["timestamp"].endswith("Z")
    m2 = json.loads(Responder(b).flow2(m1))
    assert m2["type"] == "SESSION_RESP_V3" and m2["role"] == "R"
    assert list(m2)[-2:] == ["cert_verify", "finished"]
    assert len(bytes.fromhex(m2["cert_verify"])) == 64  # Ed25519, as in Appendix B


@pytest.mark.parametrize("wire", sorted(CODECS))
@pytest.mark.parametrize("suite_id", [s for s in ("C", "HK", "PQ") if s in SUITES])
def test_whole_protocol_runs_in_both_encodings(wire, suite_id):
    a, b = _pair(suite_id, wire)
    ri, rj, sizes = handshake(a, b)
    assert ri.k_send == rj.k_recv
    ri, rj, _ = resume(a, b)
    assert ri.resumed and ri.k_send == rj.k_recv
    si, sj = Session(ri, a), Session(rj, b)
    for w in si.seal(b"features"):
        assert sj.open(w) == b"features"


def test_binary_is_smaller_than_json_for_every_message():
    sizes = {w: handshake(*_pair("PQ", w))[2] for w in CODECS}
    assert all(b < j for b, j in zip(sizes["binary"], sizes["json"], strict=True))


def test_encodings_do_not_interoperate():
    a, _ = _pair(wire="json")
    _, b = _pair(wire="binary")
    with pytest.raises(ProtocolError):
        Responder(b).flow2(Initiator(a).flow1())


@pytest.mark.parametrize(
    "mutate",
    [
        lambda o: o.update(nonce=o["nonce"].upper()),  # hex must be lowercase
        lambda o: o.update(extra="x"),  # unknown field
        lambda o: o.pop("timestamp"),  # missing field
        lambda o: o.update(type="SESSION_FIN_V3"),  # wrong message type
        lambda o: o.update(nonce=o["nonce"][:-1]),  # odd-length hex
        lambda o: o.update(role=1),  # wrong JSON type
    ],
)
def test_json_parser_is_strict(mutate):
    a, b = _pair()
    obj = json.loads(Initiator(a).flow1())
    mutate(obj)
    with pytest.raises(ProtocolError):
        Responder(b).flow2(json.dumps(obj, separators=(",", ":")).encode())


def test_non_canonical_json_is_rejected():
    """Whitespace or reordered keys would give the two parties different
    transcript bytes for the same message, so only the canonical form parses."""
    a, b = _pair()
    m1 = Initiator(a).flow1()
    with pytest.raises(ProtocolError, match="non-canonical|fields"):
        Responder(b).flow2(json.dumps(json.loads(m1), indent=1).encode())


def test_sender_id_must_match_certificate():
    a, b = _pair()
    obj = json.loads(Initiator(a).flow1())
    obj["sender_id"] = "orchestrator"
    with pytest.raises(ProtocolError, match="sender_id"):
        Responder(b).flow2(json.dumps(obj, separators=(",", ":")).encode())


@pytest.mark.parametrize("wire", sorted(CODECS))
def test_verdict_message_roundtrip(wire):
    a, _ = _pair("PQ", wire)
    sdr = sign_verdict(a, b"sample", "malicious", 0.97, "2026-12-12T00:00:00Z")
    msg = encode_verdict(sdr, a.codec)
    back = decode_verdict(msg, a.codec)
    assert verify_verdict(back, a.sig_pk, a.suite)
    if wire == "json":
        obj = json.loads(msg)
        assert list(obj) == [
            "type",
            "sample_hash",
            "verdict",
            "confidence",
            "agent_id",
            "timestamp",
            "signature",
        ]
        assert obj["type"] == "DETECTION_RESULT" and obj["confidence"] == 0.97
        back["verdict"] = "benign"
        assert not verify_verdict(back, a.sig_pk, a.suite)


def _xor(a: bytes, b: bytes) -> bytes:
    n = min(len(a), len(b))
    return bytes(x ^ y for x, y in zip(a[:n], b[:n], strict=True))


def test_attack15_single_key_both_directions_leaks_plaintext_xor():
    """Table 2, attack 15. With one key for both directions, records with the
    same sequence number reuse (key, nonce) and their XOR leaks; SACP's
    directional keys (Eq. 4) prevent it."""
    a, b = _pair()
    ri, _, _ = handshake(a, b)
    assert ri.k_send != ri.k_recv  # SACP: blocked by construction
    nonce = b"\x00" * 4 + (5).to_bytes(8, "big")
    p1, p2 = b"verdict: benign!", b"verdict: malware"
    weak = AESGCM(ri.k_send)  # weakened variant: one key, both directions
    c1, c2 = weak.encrypt(nonce, p1, b""), weak.encrypt(nonce, p2, b"")
    assert _xor(c1, c2)[: len(p1)] == _xor(p1, p2)  # broken: keystream reuse
    c2_sacp = AESGCM(ri.k_recv).encrypt(nonce, p2, b"")  # the other direction's key
    assert _xor(c1, c2_sacp)[: len(p1)] != _xor(p1, p2)
