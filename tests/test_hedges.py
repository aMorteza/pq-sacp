"""Tests for the assumption-failure hedges: external PSK mixing, the
cross-family hybrid KEM, and hash-based audit anchors."""

import os

import pytest
from conftest import edit, flip

from pqsacp import (
    CA,
    SUITES,
    Agent,
    AnchorCA,
    Initiator,
    ProtocolError,
    Responder,
    Session,
    anchor_schemes,
    audit_verify,
    derive_keys,
    handshake,
    resume,
)
from pqsacp.handshake import FIN_FIELDS, resp_fields

FAST = [s for s in SUITES if not s.startswith("SLH")]


def _pair(sid):
    ca = CA.create(SUITES[sid])
    return Agent.enroll(b"static-agent", ca), Agent.enroll(b"orchestrator", ca)


# ------------------------------------------------------------ external PSK


@pytest.mark.parametrize("sid", FAST)
def test_psk_handshake_works_and_changes_keys(sid):
    a, b = _pair(sid)
    plain, _, sizes_plain = handshake(a, b)
    psk = os.urandom(32)
    a.set_psk(b.agent_id, psk)
    b.set_psk(a.agent_id, psk)
    ri, rj, sizes_psk = handshake(a, b)
    assert ri.k_send == rj.k_recv
    assert sizes_psk == sizes_plain  # zero bytes on the wire


@pytest.mark.parametrize("sid", FAST)
def test_psk_mismatch_fails_closed(sid):
    a, b = _pair(sid)
    a.set_psk(b.agent_id, os.urandom(32))
    b.set_psk(a.agent_id, os.urandom(32))
    with pytest.raises(ProtocolError, match="Finished"):
        handshake(a, b)


@pytest.mark.parametrize("sid", FAST)
def test_one_sided_psk_fails_closed(sid):
    """A responder configured with a PSK never silently falls back to
    KEM-only keys, so stripping the PSK is not a downgrade path."""
    a, b = _pair(sid)
    b.set_psk(a.agent_id, os.urandom(32))
    with pytest.raises(ProtocolError, match="Finished"):
        handshake(a, b)


@pytest.mark.parametrize("sid", ["C", "PQ", "HQ"])
def test_psk_survives_simulated_kem_break(sid):
    """Model a complete break of key establishment: the attacker learns the
    KEM shared secret z. Without a PSK it derives the traffic keys; with one
    it does not."""
    if sid not in SUITES:
        pytest.skip("needs liboqs")
    a, b = _pair(sid)
    i, r = Initiator(a), Responder(b)
    m3, res = i.flow3(r.flow2(i.flow1()))
    assert derive_keys(i.z_kem, i.n_i, i.n_j, i.ctx)[0] == res.k_send  # broken

    psk = os.urandom(32)
    a.set_psk(b.agent_id, psk)
    b.set_psk(a.agent_id, psk)
    i, r = Initiator(a), Responder(b)
    m3, res = i.flow3(r.flow2(i.flow1()))
    assert derive_keys(i.z_kem, i.n_i, i.n_j, i.ctx)[0] != res.k_send  # protected


def test_psk_too_short_rejected():
    a, b = _pair("C")
    with pytest.raises(ValueError):
        a.set_psk(b.agent_id, b"short")


@pytest.mark.parametrize("fs", [True, False])
def test_resumption_inherits_psk(fs):
    """The resumption secret is derived from KEM output and PSK together, so
    resumed sessions keep the PSK's protection."""
    a, b = _pair("PQ")
    psk = os.urandom(32)
    a.set_psk(b.agent_id, psk)
    b.set_psk(a.agent_id, psk)
    handshake(a, b)
    ri, rj, _ = resume(a, b, fs=fs)
    assert ri.k_send == rj.k_recv


# ------------------------------------------------------ cross-family KEM


def test_cross_family_kem_components():
    if "HQ" not in SUITES:
        pytest.skip("needs liboqs")
    kem = SUITES["HQ"].kem
    assert [c.name for c in kem.parts] == ["ML-KEM-768", "HQC-3", "X25519"]
    assert kem.parts[1].alg_version == "v5.1.0"  # HQC specification version 5.1
    assert (kem.parts[1].pk_len, kem.parts[1].ct_len) == (4514, 8978)
    sk, pk = kem.keygen()
    ss, ct = kem.encaps(pk)
    assert kem.decaps(sk, ct) == ss and len(ss) == 96


def test_cross_family_tampered_component_rejected():
    if "HQ" not in SUITES:
        pytest.skip("needs liboqs")
    a, b = _pair("HQ")
    i, r = Initiator(a), Responder(b)
    m2 = r.flow2(i.flow1())
    names = resp_fields(a.suite) + FIN_FIELDS
    ct = a.codec.unpack(m2, "SESSION_RESP_V3", names)["kex_ct"]
    hqc_byte = 1088 + 100  # components: ML-KEM-768 (1,088 B), then HQC-3, then X25519
    bad = edit(a, m2, "SESSION_RESP_V3", names, kex_ct=flip(ct, hqc_byte))
    with pytest.raises(ProtocolError):
        i.flow3(bad)


# ------------------------------------------------------ hash-based anchors


@pytest.fixture(scope="module")
def anchored():
    schemes = anchor_schemes()
    if not schemes:
        pytest.skip("needs liboqs")
    scheme = schemes["SLH-DSA-SHA2-128s"]
    a, b = _pair("PQ")
    aca = AnchorCA(scheme)
    aca.enroll(a)
    return a, b, aca, scheme


def test_anchor_signed_checkpoints_attributable(anchored):
    a, b, aca, scheme = anchored
    _, anchor_pk = aca.verify(a.anchor.cert)
    ri, rj, _ = handshake(a, b)
    si = Session(ri, a, "batched", 8, use_anchor=True)
    sj = Session(rj, b, "batched", 8, peer_anchor=(scheme, anchor_pk))
    for k in range(8):
        for w in si.seal(b"%d" % k):
            sj.open(w)
    assert len(sj.audit_log) == 8
    for e in sj.audit_log:
        assert audit_verify(e, rj.session_id, a.agent_id, anchor_pk, SUITES["PQ"], scheme)
        # The lattice handshake key cannot stand in for the anchor key.
        assert not audit_verify(e, rj.session_id, a.agent_id, a.sig_pk, SUITES["PQ"])


def test_anchor_checkpoint_rejected_with_wrong_key(anchored):
    a, b, aca, scheme = anchored
    ri, rj, _ = handshake(a, b)
    si = Session(ri, a, "batched", 4, use_anchor=True)
    _, other_pk = scheme.keygen()
    sj = Session(rj, b, "batched", 4, peer_anchor=(scheme, other_pk))
    recs = []
    for k in range(4):
        recs += si.seal(b"%d" % k)
    for w in recs[:-1]:
        sj.open(w)
    with pytest.raises(ProtocolError, match="checkpoint signature"):
        sj.open(recs[-1])


def test_anchor_certificate_checked(anchored):
    a, _, _, scheme = anchored
    with pytest.raises(ProtocolError, match="anchor certificate"):
        AnchorCA(scheme).verify(a.anchor.cert)  # a different anchor root


def test_anchor_not_allowed_per_record(anchored):
    a, b, _, _ = anchored
    ri, _, _ = handshake(a, b)
    with pytest.raises(ValueError):
        Session(ri, a, "per-record", use_anchor=True)
