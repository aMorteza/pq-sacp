"""Security and correctness tests for classical and post-quantum SACP."""

import os

import pytest
from conftest import suite_params

from pqsacp import (
    CA,
    SUITES,
    Agent,
    Initiator,
    ProtocolError,
    Responder,
    Session,
    audit_verify,
    handshake,
    sign_verdict,
    verify_verdict,
)
from pqsacp.merkle import merkle_leaf, merkle_proof, merkle_root, merkle_verify
from pqsacp.wire import dec, enc, sha256


@pytest.fixture(params=suite_params())
def world(request):
    suite = SUITES[request.param]
    ca = CA.create(suite)
    return suite, ca, Agent.enroll(b"static-agent", ca), Agent.enroll(b"orchestrator", ca)


def _sessions(world, mode="per-record", batch=4):
    suite, ca, a, b = world
    ri, rj, _ = handshake(a, b)
    return Session(ri, a, mode, batch), Session(rj, b, mode, batch), ri, rj


# --------------------------------------------------------------- handshake


def test_keys_agree_and_are_directional(world):
    _, _, a, b = world
    ri, rj, _ = handshake(a, b)
    assert ri.k_send == rj.k_recv and ri.k_recv == rj.k_send
    assert ri.k_send != ri.k_recv
    assert ri.session_id == rj.session_id
    assert ri.peer_id == b"orchestrator" and rj.peer_id == b"static-agent"


def test_fresh_keys_per_session(world):
    _, _, a, b = world
    assert handshake(a, b)[0].k_send != handshake(a, b)[0].k_send


@pytest.mark.parametrize("flow", [1, 2, 3])
def test_any_tampered_handshake_byte_aborts(world, flow):
    _, _, a, b = world
    i, r = Initiator(a), Responder(b)
    m1 = i.flow1()
    if flow == 1:
        msgs, step = m1, lambda m: r.flow2(m)
    else:
        m2 = r.flow2(m1)
        if flow == 2:
            msgs, step = m2, lambda m: i.flow3(m)
        else:
            m3, _ = i.flow3(m2)
            msgs, step = m3, lambda m: r.finish(m)
    positions = sorted(set(range(0, len(msgs), max(1, len(msgs) // 40))) | {len(msgs) - 1})
    for pos in positions:
        bad = bytearray(msgs)
        bad[pos] ^= 0x01
        # Flow 1 is unauthenticated until flow 3, so tampering is caught by the
        # initiator; re-run the remaining flows to completion to check that.
        with pytest.raises(ProtocolError):
            if flow == 1:
                i2, r2 = Initiator(a), Responder(b)
                good = i2.flow1()
                bad = bytearray(good)
                bad[pos] ^= 0x01
                i2.flow3(r2.flow2(bytes(bad)))
            else:
                step(bytes(bad))


def test_ephemeral_key_substitution_is_detected(world):
    """MITM replaces the initiator's ephemeral key: CV_j is over a transcript
    the initiator never saw, so the initiator aborts (Section 4.3)."""
    suite, _, a, b = world
    i, r = Initiator(a), Responder(b)
    m1 = i.flow1()
    ver, role, cert, _, n = dec(m1[1:], 5)
    _, attacker_pk = suite.kem.keygen()
    forged = b"\x01" + enc(ver, role, cert, attacker_pk, n)
    m2 = r.flow2(forged)
    with pytest.raises(ProtocolError, match="CertificateVerify"):
        i.flow3(m2)


def test_self_issued_certificate_rejected(world):
    suite, ca, a, b = world
    rogue_ca = CA.create(suite)
    impostor = Agent.enroll(b"orchestrator", rogue_ca)
    impostor.ca_pk = ca.pk  # impostor trusts the real CA but holds a rogue cert
    with pytest.raises(ProtocolError, match="certificate"):
        handshake(a, impostor)


def test_insider_cannot_claim_another_identity(world):
    """An enrolled agent (Mallory) answers in place of the orchestrator. It can
    only present its own certificate, so the initiator learns it is talking to
    Mallory, never to the orchestrator."""
    _, ca, a, b = world
    mallory = Agent.enroll(b"mallory", ca)
    ri, _, _ = handshake(a, mallory)
    assert ri.peer_id == b"mallory"


def test_suite_mismatch_rejected():
    ca_c, ca_pq = CA.create(SUITES["C"]), CA.create(SUITES["H"])
    a = Agent.enroll(b"a", ca_pq)
    b = Agent.enroll(b"b", ca_c)
    with pytest.raises(ProtocolError, match="version"):
        handshake(a, b)


def test_downgrade_by_rewriting_version_detected():
    """Rewriting the version string in flow 1 to the classical one is caught:
    the transcript hash commits to the version (and the classical responder
    cannot parse a hybrid key share)."""
    suite = SUITES["H"]
    ca = CA.create(suite)
    a, b = Agent.enroll(b"a", ca), Agent.enroll(b"b", ca)
    m1 = Initiator(a).flow1()
    _, role, cert, pk, n = dec(m1[1:], 5)
    forged = b"\x01" + enc(SUITES["C"].version, role, cert, pk, n)
    with pytest.raises(ProtocolError):
        Responder(b).flow2(forged)


# ------------------------------------------------------------ record layer


@pytest.mark.parametrize("mode", ["per-record", "batched"])
def test_records_roundtrip_both_directions(world, mode):
    si, sj, *_ = _sessions(world, mode)
    for k in range(9):
        for w in si.seal(b"i->j %d" % k):
            sj.open(w)
        for w in sj.seal(b"j->i %d" % k):
            si.open(w)


def test_tampered_record_rejected(world):
    si, sj, *_ = _sessions(world)
    w = bytearray(si.seal(b"payload")[0])
    w[20] ^= 0x01
    with pytest.raises(ProtocolError):
        sj.open(bytes(w))


def test_replay_and_window(world):
    si, sj, *_ = _sessions(world)
    recs = [si.seal(b"%d" % k)[0] for k in range(70)]
    sj.open(recs[1])
    sj.open(recs[0])  # out of order, inside window: ok
    with pytest.raises(ProtocolError, match="replay"):
        sj.open(recs[0])  # exact replay
    sj.open(recs[69])
    with pytest.raises(ProtocolError, match="replay"):
        sj.open(recs[2])  # older than 64 behind the highest seq


def test_reflection_rejected(world):
    si, _, *_ = _sessions(world)
    w = si.seal(b"hello")[0]
    with pytest.raises(ProtocolError):
        si.open(w)  # own record reflected back


def test_sequence_never_wraps(world):
    si, *_ = _sessions(world)
    si.send_seq = Session.MAX_SEQ + 1
    with pytest.raises(ProtocolError, match="exhausted"):
        si.seal(b"x")


# --------------------------------------------------------- attribution/audit


@pytest.mark.parametrize("mode", ["per-record", "batched"])
def test_audit_log_attributable_offline(world, mode):
    suite, _, a, _ = world
    si, sj, ri, rj = _sessions(world, mode, batch=5)
    for k in range(12):
        for w in si.seal(b"%d" % k):
            sj.open(w)
    if mode == "batched":
        sj.open(si.flush())
    assert len(sj.audit_log) == 12
    for e in sj.audit_log:
        assert audit_verify(e, rj.session_id, a.agent_id, a.sig_pk, suite)
        e.ct = bytes([e.ct[0] ^ 1]) + e.ct[1:]
        assert not audit_verify(e, rj.session_id, a.agent_id, a.sig_pk, suite)


def test_checkpoint_from_other_session_rejected(world):
    suite, _, a, _ = world
    si, sj, _, rj = _sessions(world, "batched", batch=3)
    for k in range(3):
        for w in si.seal(b"%d" % k):
            sj.open(w)
    e = sj.audit_log[0]
    assert not audit_verify(e, os.urandom(32), a.agent_id, a.sig_pk, suite)


def test_checkpoint_over_missing_records_rejected(world):
    si, sj, *_ = _sessions(world, "batched", batch=3)
    recs = []
    for k in range(3):
        recs += si.seal(b"%d" % k)
    sj.open(recs[0])
    sj.open(recs[2])  # skip record 1
    with pytest.raises(ProtocolError, match="not received"):
        sj.open(recs[3])  # checkpoint


def test_unattributed_until_checkpoint(world):
    si, sj, *_ = _sessions(world, "batched", batch=10)
    for k in range(4):
        for w in si.seal(b"%d" % k):
            sj.open(w)
    assert sj.audit_log == [] and len(sj._unattributed) == 4


@pytest.mark.parametrize("n", list(range(1, 18)))
def test_merkle_proofs(n):
    leaves = [merkle_leaf(sha256(bytes([k]))) for k in range(n)]
    root = merkle_root(leaves)
    for k in range(n):
        assert merkle_verify(leaves[k], merkle_proof(leaves, k), root)
        assert not merkle_verify(merkle_leaf(b"x"), merkle_proof(leaves, k), root)


# ----------------------------------------------------------------- verdicts


def test_verdict_signature(world):
    suite, _, a, b = world
    sdr = sign_verdict(a, b"sample-bytes", "malicious", 0.93, "2026-12-04T10:00:00Z")
    assert verify_verdict(sdr, a.sig_pk, suite)
    assert not verify_verdict(dict(sdr, verdict="benign"), a.sig_pk, suite)
    assert not verify_verdict(sdr, b.sig_pk, suite)


def test_composite_needs_both_components():
    suite = SUITES["H"]
    sk, pk = suite.sig.keygen()
    sig = suite.sig.sign(sk, b"m")
    c = suite.sig.c.sig_len
    assert suite.sig.verify(pk, sig, b"m")
    assert not suite.sig.verify(pk, sig[:c] + bytes(len(sig) - c), b"m")  # PQ part zeroed
    assert not suite.sig.verify(pk, bytes(c) + sig[c:], b"m")  # classical part zeroed
