"""Tests for cached-certificate handshakes and session resumption."""

import time

import pytest
from conftest import edit, flip, suite_params

from pqsacp import (
    CA,
    SUITES,
    Agent,
    Initiator,
    ProtocolError,
    Responder,
    ResumeInitiator,
    ResumeResponder,
    Session,
    audit_verify,
    handshake,
    resume,
)
from pqsacp.resumption import R1, R2
from pqsacp.wire import sha256


@pytest.fixture(params=suite_params())
def world(request):
    suite = SUITES[request.param]
    ca = CA.create(suite)
    return suite, ca, Agent.enroll(b"static-agent", ca), Agent.enroll(b"orchestrator", ca)


# ------------------------------------------------------- cached certificates


def test_cached_handshake_matches_full(world):
    _, _, a, b = world
    _, _, full = handshake(a, b)
    ri, rj, cached = handshake(a, b, cached=True)
    assert (
        ri.k_send == rj.k_recv and ri.peer_id == b"orchestrator" and rj.peer_id == b"static-agent"
    )
    assert sum(cached) < sum(full)


def test_classical_message_sizes_are_stable():
    """Both encodings carry the same fields; JSON hex-encodes binary fields.
    Sizes are fixed for fixed identities (the timestamp has a fixed width)."""
    ca = CA.create(SUITES["C"])
    sizes = {}
    for wire in ("json", "binary"):
        a = Agent.enroll(b"static-agent", ca, wire=wire)
        b = Agent.enroll(b"orchestrator", ca, wire=wire)
        sizes[wire] = handshake(a, b)[2]
        assert handshake(a, b)[2] == sizes[wire]
    assert sum(sizes["binary"]) < sum(sizes["json"]) < 2 * sum(sizes["binary"]) + 400


def test_unknown_certificate_reference_rejected(world):
    _, _, a, b = world
    # b has never seen a's certificate
    with pytest.raises(ProtocolError, match="unknown certificate reference"):
        Responder(b).flow2(Initiator(a, send_cert_ref=True).flow1())


def test_reference_to_unverified_certificate_impossible(world):
    """A rogue certificate is never cached, so a later reference to it fails."""
    suite, ca, a, b = world
    rogue = Agent.enroll(b"static-agent", CA.create(suite))
    rogue.ca_pk = ca.pk
    with pytest.raises(ProtocolError):
        handshake(rogue, b)
    assert sha256(rogue.cert) not in b.cert_cache
    with pytest.raises(ProtocolError, match="unknown certificate reference"):
        Responder(b).flow2(Initiator(rogue, send_cert_ref=True).flow1())


def test_reference_for_other_agent_cannot_impersonate(world):
    """Mallory sends a reference to Alice's (cached) certificate. The responder
    resolves it to Alice's key, so Mallory cannot produce CertificateVerify."""
    _, ca, a, b = world
    handshake(a, b)  # b caches a's certificate
    mallory = Agent.enroll(b"mallory", ca)
    # Certificates are public, so Mallory can claim Alice's certificate and
    # identity; it still only holds its own signing key.
    mallory.cert, mallory.agent_id = a.cert, a.agent_id
    i, r = Initiator(mallory, send_cert_ref=True), Responder(b)
    m3, _ = i.flow3(r.flow2(i.flow1()))  # Mallory signs with its own key
    with pytest.raises(ProtocolError, match="CertificateVerify"):
        r.finish(m3)


def test_stale_peer_reference_falls_back_to_full_certificate(world):
    _, _, a, b = world
    handshake(a, b)
    i = Initiator(a, peer_cert_ref=b"\x00" * 32)  # wrong guess about b's cert
    m2 = Responder(b).flow2(i.flow1())
    assert len(m2) > 32 + len(b.cert)  # full certificate was sent
    i.flow3(m2)


# --------------------------------------------------------------- resumption


@pytest.mark.parametrize("fs", [True, False])
def test_resumption_roundtrip(world, fs):
    _, _, a, b = world
    ri0, _, _ = handshake(a, b)
    ri, rj, _ = resume(a, b, fs=fs)
    assert ri.resumed and rj.resumed
    assert ri.k_send == rj.k_recv and ri.k_recv == rj.k_send
    assert ri.k_send != ri0.k_send
    assert ri.peer_id == b"orchestrator" and rj.peer_id == b"static-agent"


def test_resumption_chains_with_ticket_rotation(world):
    _, _, a, b = world
    handshake(a, b)
    keys = set()
    for fs in (True, False, True, False):
        ri, _, _ = resume(a, b, fs=fs)
        keys.add(ri.k_send)
    assert len(keys) == 4


def test_ticket_is_single_use(world):
    _, _, a, b = world
    handshake(a, b)
    i = ResumeInitiator(a, b.agent_id)
    r1 = i.flow1()
    ResumeResponder(b).flow2(r1)
    with pytest.raises(ProtocolError, match="ticket"):
        ResumeResponder(b).flow2(r1)  # replayed resumption request


def test_no_ticket_no_resumption(world):
    _, _, a, b = world
    with pytest.raises(ProtocolError, match="no valid ticket"):
        resume(a, b)


def test_bad_binder_rejected(world):
    _, _, a, b = world
    handshake(a, b)
    r1 = ResumeInitiator(a, b.agent_id).flow1()
    f = a.codec.unpack(r1, "RESUME_INIT_V3", [*R1, "binder"])
    bad = edit(a, r1, "RESUME_INIT_V3", [*R1, "binder"], binder=flip(f["binder"]))
    with pytest.raises(ProtocolError, match="binder"):
        ResumeResponder(b).flow2(bad)


def test_binder_covers_fs_choice(world):
    """Stripping the KEM share to force PSK-only mode invalidates the binder."""
    _, _, a, b = world
    handshake(a, b)
    r1 = ResumeInitiator(a, b.agent_id, fs=True).flow1()
    stripped = edit(a, r1, "RESUME_INIT_V3", [*R1, "binder"], kex_pk=b"")
    with pytest.raises(ProtocolError, match="binder"):
        ResumeResponder(b).flow2(stripped)


def test_expired_ticket_rejected(world):
    _, _, a, b = world
    handshake(a, b)
    for t in b.tickets_issued.values():
        t.expires = time.time() - 1
    with pytest.raises(ProtocolError, match="expired"):
        resume(a, b)


def test_require_fs_policy(world):
    _, _, a, b = world
    handshake(a, b)
    with pytest.raises(ProtocolError, match="policy"):
        resume(a, b, fs=False, require_fs=True)


def test_tampered_resumption_flow2_rejected(world):
    _, _, a, b = world
    handshake(a, b)
    i = ResumeInitiator(a, b.agent_id)
    m2 = ResumeResponder(b).flow2(i.flow1())
    names = [*R2, "finished"]
    f = a.codec.unpack(m2, "RESUME_RESP_V3", names)
    with pytest.raises(ProtocolError):
        i.flow3(edit(a, m2, "RESUME_RESP_V3", names, nonce=flip(f["nonce"])))


def test_tampered_resumption_flow3_rejected(world):
    _, _, a, b = world
    handshake(a, b)
    i, r = ResumeInitiator(a, b.agent_id), ResumeResponder(b)
    m3, _ = i.flow3(r.flow2(i.flow1()))
    f = a.codec.unpack(m3, "RESUME_FIN_V3", ["finished"])
    bad = edit(a, m3, "RESUME_FIN_V3", ["finished"], finished=flip(f["finished"]))
    with pytest.raises(ProtocolError, match="Finished"):
        r.finish(bad)


def test_third_agent_cannot_use_ticket(world):
    """A ticket is bound to the agents of the original session through rms."""
    _, ca, a, b = world
    handshake(a, b)
    c = Agent.enroll(b"other-responder", ca)
    c.tickets_issued = {}
    with pytest.raises(ProtocolError, match="ticket"):
        ResumeResponder(c).flow2(ResumeInitiator(a, b.agent_id).flow1())


@pytest.mark.parametrize("mode", ["per-record", "batched"])
def test_records_attributable_in_resumed_session(world, mode):
    suite, _, a, b = world
    handshake(a, b)
    ri, rj, _ = resume(a, b)
    si, sj = Session(ri, a, mode, 4), Session(rj, b, mode, 4)
    for k in range(8):
        for w in si.seal(b"%d" % k):
            sj.open(w)
    assert len(sj.audit_log) == 8
    assert all(audit_verify(e, rj.session_id, a.agent_id, a.sig_pk, suite) for e in sj.audit_log)
