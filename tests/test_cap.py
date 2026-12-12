"""Capability Attestation Protocol (Algorithm 2), including the paper's
attacks 16 (commitment enumeration) and 17 (reveal reordering), each run
against a weakened variant and against CAP as published (Table 2)."""

import hashlib
import itertools
import os
import random

import pytest

from pqsacp import CA, CODECS, SUITES, Agent, ProtocolError, Session, handshake
from pqsacp.cap import (
    CapProver,
    CapVerifier,
    com_preds,
    encode_labels,
    run_cap,
)

K = 64
SID = os.urandom(32)


def _challenge(k=K, seed=1):
    rng = random.Random(seed)
    samples = [os.urandom(64) for _ in range(k)]
    labels = [rng.choice(["benign", "malicious"]) for _ in range(k)]
    truth = {s: lab for s, lab in zip(samples, labels, strict=True)}
    return samples, labels, truth


def _oracle(truth, error_rate=0.0, seed=2):
    """A detector that knows the samples' labels, wrong with probability error_rate."""
    rng = random.Random(seed)
    flip = {"benign": "malicious", "malicious": "benign"}
    by_hash = {hashlib.sha256(s).digest(): lab for s, lab in truth.items()}

    def analyze(h):
        lab = by_hash[h]
        return flip[lab] if rng.random() < error_rate else lab

    return analyze


@pytest.fixture(params=sorted(CODECS))
def codec(request):
    return CODECS[request.param]


def test_capable_prover_is_accepted(codec):
    samples, labels, truth = _challenge()
    v = CapVerifier(codec, SID, samples, labels, tau=0.9)
    p = CapProver(codec, SID, _oracle(truth, error_rate=0.02))
    accepted, correct, sizes = run_cap(v, p)
    assert accepted and correct >= 0.9 * K and len(sizes) == 4


def test_weak_prover_is_rejected(codec):
    samples, labels, _ = _challenge()
    v = CapVerifier(codec, SID, samples, labels, tau=0.9)
    p = CapProver(codec, SID, lambda h: random.Random(h).choice(["benign", "malicious"]))
    accepted, correct, _ = run_cap(v, p)
    assert not accepted and correct < 0.9 * K


def test_prover_cannot_change_predictions_after_labels(codec):
    """com_P binds the predictions before L is revealed (lines 13-14)."""
    samples, labels, _ = _challenge()
    v = CapVerifier(codec, SID, samples, labels, tau=0.9)
    p = CapProver(codec, SID, lambda h: "benign")
    m3 = v.on_commit(p.on_challenge(v.challenge()))
    m4 = p.on_reveal_labels(m3)
    f = codec.unpack(m4, "CAP_REVEAL_PREDS", ["sid", "preds", "r_P"])
    cheat = codec.pack(
        "CAP_REVEAL_PREDS", [("sid", SID), ("preds", encode_labels(labels)), ("r_P", f["r_P"])]
    )
    assert v.on_reveal(cheat) == (False, 0)


def test_verifier_cannot_change_labels_after_commit(codec):
    """com_L binds the labels; the prover aborts if it does not open (lines 10-11)."""
    samples, labels, truth = _challenge()
    v = CapVerifier(codec, SID, samples, labels, tau=0.9)
    p = CapProver(codec, SID, _oracle(truth))
    m3 = v.on_commit(p.on_challenge(v.challenge()))
    f = codec.unpack(m3, "CAP_REVEAL_LABELS", ["sid", "labels", "r_V"])
    other = bytes(1 - x for x in f["labels"])  # labels chosen to fail an honest prover
    bad = codec.pack("CAP_REVEAL_LABELS", [("sid", SID), ("labels", other), ("r_V", f["r_V"])])
    with pytest.raises(ProtocolError, match="does not open"):
        p.on_reveal_labels(bad)


def test_steps_cannot_be_reordered(codec):
    samples, labels, truth = _challenge()
    v = CapVerifier(codec, SID, samples, labels, tau=0.9)
    p = CapProver(codec, SID, _oracle(truth))
    with pytest.raises(ProtocolError, match="out of order"):
        v.on_commit(b"{}")  # no challenge yet
    m1 = v.challenge()
    with pytest.raises(ProtocolError, match="out of order"):
        p.on_reveal_labels(b"{}")  # labels before the prover committed
    with pytest.raises(ProtocolError, match="out of order"):
        v.challenge()  # a second challenge in the same run
    p.on_challenge(m1)


def test_commitments_are_bound_to_the_session(codec):
    """A commitment from one CAP run cannot be replayed into another (sid)."""
    samples, labels, truth = _challenge()
    v1 = CapVerifier(codec, SID, samples, labels, tau=0.9)
    p1 = CapProver(codec, SID, _oracle(truth))
    commit_from_run_1 = p1.on_challenge(v1.challenge())
    v2 = CapVerifier(codec, os.urandom(32), samples, labels, tau=0.9)
    v2.challenge()
    with pytest.raises(ProtocolError, match="another session"):
        v2.on_commit(commit_from_run_1)


# ----------------------------------------------- Table 2, attacks 16 and 17


def test_attack16_enumeration_breaks_unblinded_but_not_blinded_commitment():
    """With k binary predictions there are only 2^k candidate vectors. Without
    the blinding factor r_P, hashing all of them recovers the committed
    predictions before the reveal; with r_P, none matches."""
    k = 12
    preds = encode_labels(random.Random(3).choices(["benign", "malicious"], k=k))
    unblinded = com_preds(SID, preds, b"")
    blinded = com_preds(SID, preds, os.urandom(32))
    found_unblinded = found_blinded = None
    for bits in itertools.product((0, 1), repeat=k):
        cand = bytes(bits)
        c = com_preds(SID, cand, b"")
        if c == unblinded:
            found_unblinded = cand
        if c == blinded:
            found_blinded = cand
    assert found_unblinded == preds  # weakened variant: broken
    assert found_blinded is None  # CAP: blocked


class _EarlyRevealVerifier(CapVerifier):
    """Weakened variant: the labels travel with the challenge, before the
    prover commits."""

    def challenge(self):
        m = super().challenge()
        self.leaked = self.labels
        return m


def test_attack17_reveal_reordering_breaks_weakened_variant_only(codec):
    samples, labels, _ = _challenge()
    # Weakened: a prover with no detector copies the leaked labels and passes.
    v = _EarlyRevealVerifier(codec, SID, samples, labels, tau=0.9)
    m1 = v.challenge()
    hashes = [hashlib.sha256(x).digest() for x in samples]
    leaked = {h: ("benign", "malicious")[b] for h, b in zip(hashes, v.leaked, strict=True)}
    p = CapProver(codec, SID, lambda h: leaked[h])
    m3 = v.on_commit(p.on_challenge(m1))
    accepted, correct = v.on_reveal(p.on_reveal_labels(m3))
    assert accepted and correct == K  # broken
    # CAP as published: the same prover has nothing to copy before committing.
    v = CapVerifier(codec, SID, samples, labels, tau=0.9)
    p = CapProver(codec, SID, lambda h: "benign")  # best it can do without labels
    accepted, _, _ = run_cap(v, p)
    assert not accepted  # blocked


# ------------------------------------------------------- CAP over SACP


@pytest.mark.parametrize("suite_id", [s for s in ("C", "PQ", "FN") if s in SUITES])
@pytest.mark.parametrize("mode", ["per-record", "batched"])
def test_cap_runs_over_sacp_records(suite_id, mode):
    ca = CA.create(SUITES[suite_id])
    orch, agent = Agent.enroll(b"orchestrator", ca), Agent.enroll(b"static-agent", ca)
    ri, rj, _ = handshake(orch, agent)
    so, sa = Session(ri, orch, mode, batch=2), Session(rj, agent, mode, batch=2)
    sid = ri.session_id
    assert sid == rj.session_id

    def carry(direction, msg):
        tx, rx = (so, sa) if direction == "V->P" else (sa, so)
        out = None
        for w in tx.seal(msg):
            got = rx.open(w)
            out = got if got is not None else out
        return out

    samples, labels, truth = _challenge(k=32)
    v = CapVerifier(orch.codec, sid, samples, labels, tau=0.9)
    p = CapProver(agent.codec, sid, _oracle(truth))
    accepted, correct, _ = run_cap(v, p, carry)
    assert accepted and correct == 32
