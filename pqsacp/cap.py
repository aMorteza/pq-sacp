"""Capability Attestation Protocol (CAP), Algorithm 2 of the SACP paper.

A verifier V checks that a prover agent A_p meets a capability bar without
A_p revealing its detection function. V discloses samples S, keeps the
reference labels L hidden behind a commitment, A_p commits to its predictions
before L is revealed, and the two commitments are opened verifier first:

  1. V:   r_V <- Random(32); com_L = SHA256("cap-labels" || sid || L || r_V)
          V -> A_p: S, com_L                                  (CAP_CHALLENGE)
  2. A_p: p_j <- Analyze(s_j); r_P <- Random(32)
          com_P = SHA256("cap-preds" || sid || p_1..p_k || r_P)
          A_p -> V: com_P                                     (CAP_COMMIT)
  3. V -> A_p: L, r_V      A_p aborts if com_L does not open  (CAP_REVEAL_LABELS)
     A_p -> V: p, r_P      V returns 0 if com_P does not open (CAP_REVEAL_PREDS)
  4. V:   accept iff #{j : p_j = l_j} >= tau * k

Commitments are hash-based, so CAP itself needs no post-quantum migration;
its messages travel as SACP records, whose signatures do (see bench).

Encoding choices the paper leaves open: sid is the SACP session identifier
(th3) of the channel CAP runs over; samples are carried as their SHA-256
digests (the prover fetches the binaries from the sample store); labels and
predictions are one byte each (0 benign, 1 malicious).
"""

from __future__ import annotations

import hmac
import os
from collections.abc import Callable, Sequence

from .wire import ProtocolError, sha256

LABEL_CODE = {"benign": 0, "malicious": 1}


def encode_labels(labels: Sequence[str]) -> bytes:
    try:
        return bytes(LABEL_CODE[x] for x in labels)
    except KeyError as e:
        raise ValueError(f"labels must be 'benign' or 'malicious', not {e.args[0]!r}") from None


def decode_labels(b: bytes) -> list[str]:
    names = {v: k for k, v in LABEL_CODE.items()}
    try:
        return [names[x] for x in b]
    except KeyError as e:
        raise ProtocolError("invalid label byte") from e


def com_labels(sid: bytes, labels: bytes, r_v: bytes) -> bytes:
    return sha256(b"cap-labels", sid, labels, r_v)  # lines 2 and 10


def com_preds(sid: bytes, preds: bytes, r_p: bytes) -> bytes:
    return sha256(b"cap-preds", sid, preds, r_p)  # lines 7 and 13


CHALLENGE = ["sid", "samples", "com_L"]
COMMIT = ["sid", "com_P"]
REVEAL_L = ["sid", "labels", "r_V"]
REVEAL_P = ["sid", "preds", "r_P"]


class CapVerifier:
    """Role V. challenge() -> on_commit(m) -> on_reveal(m) -> (accepted, correct)."""

    def __init__(self, codec, sid: bytes, samples: Sequence[bytes], labels: Sequence[str], tau):
        if len(samples) != len(labels) or not samples:
            raise ValueError("need one label per sample")
        if not 0.0 <= tau <= 1.0:
            raise ValueError("tau must be in [0, 1]")
        self.c, self.sid, self.tau = codec, sid, tau
        self.sample_hashes = [sha256(s) for s in samples]
        self.labels = encode_labels(labels)
        self.state = "init"

    def challenge(self) -> bytes:
        if self.state != "init":
            raise ProtocolError("CAP out of order")
        self.r_v = os.urandom(32)  # line 1
        com_l = com_labels(self.sid, self.labels, self.r_v)  # line 2
        self.state = "challenged"
        return self.c.pack(  # line 3: samples disclosed here, labels not
            "CAP_CHALLENGE",
            [("sid", self.sid), ("samples", b"".join(self.sample_hashes)), ("com_L", com_l)],
        )

    def on_commit(self, msg: bytes) -> bytes:
        if self.state != "challenged":
            raise ProtocolError("CAP out of order")
        f = self.c.unpack(msg, "CAP_COMMIT", COMMIT)
        if f["sid"] != self.sid or len(f["com_P"]) != 32:
            raise ProtocolError("CAP commitment for another session")
        self.com_p = f["com_P"]
        self.state = "committed"
        # Line 9: only now, with the prover bound to its predictions, open com_L.
        return self.c.pack(
            "CAP_REVEAL_LABELS", [("sid", self.sid), ("labels", self.labels), ("r_V", self.r_v)]
        )

    def on_reveal(self, msg: bytes) -> tuple[bool, int]:
        if self.state != "committed":
            raise ProtocolError("CAP out of order")
        self.state = "done"
        f = self.c.unpack(msg, "CAP_REVEAL_PREDS", REVEAL_P)
        preds = f["preds"]
        if f["sid"] != self.sid or len(preds) != len(self.labels):
            return False, 0
        if not hmac.compare_digest(com_preds(self.sid, preds, f["r_P"]), self.com_p):
            return False, 0  # lines 13-14
        decode_labels(preds)  # rejects bytes other than 0/1
        correct = sum(p == q for p, q in zip(preds, self.labels, strict=True))  # line 15
        return correct >= self.tau * len(self.labels), correct  # line 16


class CapProver:
    """Role A_p. on_challenge(m) -> on_reveal_labels(m)."""

    def __init__(self, codec, sid: bytes, analyze: Callable[[bytes], str], fetch=None):
        """analyze maps a sample to 'benign' or 'malicious'. fetch maps a
        sample digest to the sample (default: the digest itself)."""
        self.c, self.sid, self.analyze = codec, sid, analyze
        self.fetch = fetch or (lambda h: h)
        self.state = "init"

    def on_challenge(self, msg: bytes) -> bytes:
        if self.state != "init":
            raise ProtocolError("CAP out of order")
        f = self.c.unpack(msg, "CAP_CHALLENGE", CHALLENGE)
        hashes = f["samples"]
        if f["sid"] != self.sid or len(f["com_L"]) != 32 or not hashes or len(hashes) % 32:
            raise ProtocolError("malformed CAP challenge")
        self.k = len(hashes) // 32
        self.com_l = f["com_L"]
        samples = [self.fetch(hashes[32 * j : 32 * j + 32]) for j in range(self.k)]
        self.preds = encode_labels([self.analyze(s) for s in samples])  # lines 4-5
        self.r_p = os.urandom(32)  # line 6
        self.state = "committed"
        return self.c.pack(  # lines 7-8
            "CAP_COMMIT", [("sid", self.sid), ("com_P", com_preds(self.sid, self.preds, self.r_p))]
        )

    def on_reveal_labels(self, msg: bytes) -> bytes:
        if self.state != "committed":
            raise ProtocolError("CAP out of order")
        self.state = "done"
        f = self.c.unpack(msg, "CAP_REVEAL_LABELS", REVEAL_L)
        if f["sid"] != self.sid or len(f["labels"]) != self.k:
            raise ProtocolError("malformed label reveal")
        if not hmac.compare_digest(com_labels(self.sid, f["labels"], f["r_V"]), self.com_l):
            raise ProtocolError("verifier label commitment does not open")  # lines 10-11
        decode_labels(f["labels"])
        return self.c.pack(  # line 12
            "CAP_REVEAL_PREDS", [("sid", self.sid), ("preds", self.preds), ("r_P", self.r_p)]
        )


def run_cap(verifier: CapVerifier, prover: CapProver, carry=None) -> tuple[bool, int, list[int]]:
    """Run the four CAP messages. carry(direction, msg) -> msg transports each
    message (e.g. as SACP records); by default messages are passed directly.
    Returns (accepted, correct, message sizes)."""
    carry = carry or (lambda _d, m: m)
    sizes = []

    def send(direction, m):
        sizes.append(len(m))
        return carry(direction, m)

    m1 = send("V->P", verifier.challenge())
    m2 = send("P->V", prover.on_challenge(m1))
    m3 = send("V->P", verifier.on_commit(m2))
    m4 = send("P->V", prover.on_reveal_labels(m3))
    accepted, correct = verifier.on_reveal(m4)
    return accepted, correct, sizes
