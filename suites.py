"""Key-establishment and signature suites for SACP.

Every key-establishment scheme is expressed as a KEM so the handshake code is
identical across suites:

* X25519 is used as a "DH-KEM": encapsulation generates the responder's
  ephemeral key pair, the ciphertext *is* the responder's ephemeral public key,
  and the shared secret is the X25519 output. On the wire this is exactly the
  classical SACP exchange (pk_kex_i in flow 1, pk_kex_j in flow 2).
* Hybrid X25519 + ML-KEM-768 concatenates public keys and ciphertexts and feeds
  ss_mlkem || ss_x25519 into HKDF (same ordering as the TLS X25519MLKEM768
  group). Both public keys and both ciphertexts are also bound into the HKDF
  info through the transcript context, which is what the concatenation
  combiner relies on.

Signatures follow the same pattern. The composite Ed25519 + ML-DSA scheme
verifies only if *both* component signatures verify, so it is unforgeable as
long as either component is.
"""

from __future__ import annotations

from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa, mlkem, x25519

_RAW = serialization.Encoding.Raw
_RAW_PUB = serialization.PublicFormat.Raw


# --------------------------------------------------------------------------- KEMs


class KEM:
    name: str
    pk_len: int
    ct_len: int

    def keygen(self):
        """Return (secret_key_object, public_key_bytes)."""
        raise NotImplementedError

    def encaps(self, pk: bytes) -> tuple[bytes, bytes]:
        """Return (shared_secret, ciphertext)."""
        raise NotImplementedError

    def decaps(self, sk, ct: bytes) -> bytes:
        raise NotImplementedError


class X25519KEM(KEM):
    name, pk_len, ct_len = "X25519", 32, 32

    def keygen(self):
        sk = x25519.X25519PrivateKey.generate()
        return sk, sk.public_key().public_bytes(_RAW, _RAW_PUB)

    def encaps(self, pk):
        eph = x25519.X25519PrivateKey.generate()
        ss = eph.exchange(x25519.X25519PublicKey.from_public_bytes(pk))
        return ss, eph.public_key().public_bytes(_RAW, _RAW_PUB)

    def decaps(self, sk, ct):
        return sk.exchange(x25519.X25519PublicKey.from_public_bytes(ct))


class MLKEM768(KEM):
    name, pk_len, ct_len = "ML-KEM-768", 1184, 1088
    _priv, _pub = mlkem.MLKEM768PrivateKey, mlkem.MLKEM768PublicKey

    def keygen(self):
        sk = self._priv.generate()
        return sk, sk.public_key().public_bytes_raw()

    def encaps(self, pk):
        return self._pub.from_public_bytes(pk).encapsulate()

    def decaps(self, sk, ct):
        return sk.decapsulate(ct)


class MLKEM1024(MLKEM768):
    name, pk_len, ct_len = "ML-KEM-1024", 1568, 1568
    _priv, _pub = mlkem.MLKEM1024PrivateKey, mlkem.MLKEM1024PublicKey


class OQSKEMAdapter(KEM):
    """A liboqs KEM (e.g. HQC-3) behind the same interface."""

    def __init__(self, alg: str):
        from .oqs import OQSKem

        self._k = OQSKem(alg)
        self.name, self.pk_len, self.ct_len = alg, self._k.pk_len, self._k.ct_len
        self.alg_version = self._k.alg_version

    def keygen(self):
        return self._k.keypair()

    def encaps(self, pk):
        return self._k.encaps(pk)

    def decaps(self, sk, ct):
        return self._k.decaps(sk, ct)


class HybridKEM(KEM):
    """Concatenation combiner over any number of component KEMs.

    Public keys, ciphertexts and shared secrets are concatenated in component
    order. Every public key and ciphertext is also bound into the HKDF info via
    the handshake context, which is what the combiner's security relies on
    (the shared secrets alone are not enough for IND-CCA of the combination).
    """

    def __init__(self, *components: KEM, name: str | None = None):
        self.parts = components
        self.name = name or "+".join(c.name for c in components)
        self.pk_len = sum(c.pk_len for c in components)
        self.ct_len = sum(c.ct_len for c in components)

    def _split(self, buf, attr):
        out, i = [], 0
        for c in self.parts:
            n = getattr(c, attr)
            out.append(buf[i : i + n])
            i += n
        return out

    def keygen(self):
        sks, pks = zip(*(c.keygen() for c in self.parts), strict=True)
        return tuple(sks), b"".join(pks)

    def encaps(self, pk):
        res = [c.encaps(p) for c, p in zip(self.parts, self._split(pk, "pk_len"), strict=True)]
        return b"".join(r[0] for r in res), b"".join(r[1] for r in res)

    def decaps(self, sk, ct):
        return b"".join(
            c.decaps(k, x)
            for c, k, x in zip(self.parts, sk, self._split(ct, "ct_len"), strict=True)
        )


# --------------------------------------------------------------------- signatures


class Sig:
    name: str
    pk_len: int
    sig_len: int

    def keygen(self):
        """Return (secret_key_object, public_key_bytes)."""
        raise NotImplementedError

    def sign(self, sk, msg: bytes) -> bytes:
        raise NotImplementedError

    def verify(self, pk: bytes, sig: bytes, msg: bytes) -> bool:
        raise NotImplementedError


class Ed25519Sig(Sig):
    name, pk_len, sig_len = "Ed25519", 32, 64

    def keygen(self):
        sk = ed25519.Ed25519PrivateKey.generate()
        return sk, sk.public_key().public_bytes(_RAW, _RAW_PUB)

    def sign(self, sk, msg):
        return sk.sign(msg)

    def verify(self, pk, sig, msg):
        try:
            ed25519.Ed25519PublicKey.from_public_bytes(pk).verify(sig, msg)
            return True
        except (InvalidSignature, ValueError):
            return False


class MLDSASig(Sig):
    _PARAMS = {
        44: (mldsa.MLDSA44PrivateKey, mldsa.MLDSA44PublicKey, 1312, 2420),
        65: (mldsa.MLDSA65PrivateKey, mldsa.MLDSA65PublicKey, 1952, 3309),
        87: (mldsa.MLDSA87PrivateKey, mldsa.MLDSA87PublicKey, 2592, 4627),
    }

    def __init__(self, level: int):
        self._priv, self._pub, self.pk_len, self.sig_len = self._PARAMS[level]
        self.name = f"ML-DSA-{level}"

    def keygen(self):
        sk = self._priv.generate()
        return sk, sk.public_key().public_bytes_raw()

    def sign(self, sk, msg):
        return sk.sign(msg)

    def verify(self, pk, sig, msg):
        try:
            self._pub.from_public_bytes(pk).verify(sig, msg)
            return True
        except (InvalidSignature, ValueError):
            return False


class OQSSigAdapter(Sig):
    """A liboqs signature (SLH-DSA, FN-DSA) behind the same interface."""

    def __init__(self, alg: str, name: str | None = None):
        from .oqs import OQSSig

        self._s = OQSSig(alg)
        self.name = name or alg
        self.pk_len, self.sig_len = self._s.pk_len, self._s.max_sig_len
        self.alg_version = self._s.alg_version

    def keygen(self):
        return self._s.keypair()

    def sign(self, sk, msg):
        return self._s.sign(sk, msg)

    def verify(self, pk, sig, msg):
        return self._s.verify(pk, sig, msg)


class CompositeSig(Sig):
    """Ed25519 + ML-DSA; valid only if both component signatures verify."""

    def __init__(self, pq: MLDSASig):
        self.c, self.q = Ed25519Sig(), pq
        self.name = f"Ed25519+{pq.name}"
        self.pk_len = self.c.pk_len + self.q.pk_len
        self.sig_len = self.c.sig_len + self.q.sig_len

    def keygen(self):
        skc, pkc = self.c.keygen()
        skq, pkq = self.q.keygen()
        return (skc, skq), pkc + pkq

    def sign(self, sk, msg):
        # Domain-separate the components so neither signature can be lifted
        # out of the composite and replayed as a stand-alone signature.
        tag = self.name.encode() + b"|"
        return self.c.sign(sk[0], tag + msg) + self.q.sign(sk[1], tag + msg)

    def verify(self, pk, sig, msg):
        if len(sig) != self.sig_len or len(pk) != self.pk_len:
            return False
        tag = self.name.encode() + b"|"
        pkc, pkq = pk[: self.c.pk_len], pk[self.c.pk_len :]
        sc, sq = sig[: self.c.sig_len], sig[self.c.sig_len :]
        ok_c = self.c.verify(pkc, sc, tag + msg)
        ok_q = self.q.verify(pkq, sq, tag + msg)
        return ok_c and ok_q


# ------------------------------------------------------------------------- suites


@dataclass(frozen=True)
class Suite:
    """A named (KEM, signature) pair. The id is bound into the protocol
    version string, so every transcript hash commits to the suite in use."""

    id: str
    kem: KEM
    sig: Sig
    description: str

    @property
    def version(self) -> bytes:
        return b"sacp-v3" if self.id == "C" else b"sacp-v3-pq/" + self.id.encode()


def _hybrid_x25519_mlkem768():
    return HybridKEM(MLKEM768(), X25519KEM(), name="X25519MLKEM768")


SUITES: dict[str, Suite] = {
    s.id: s
    for s in [
        Suite("C", X25519KEM(), Ed25519Sig(), "Classical SACP as published: X25519 + Ed25519"),
        Suite(
            "HK",
            _hybrid_x25519_mlkem768(),
            Ed25519Sig(),
            "Hybrid KEM, classical signatures (protects against harvest-now-decrypt-later only)",
        ),
        Suite(
            "H",
            _hybrid_x25519_mlkem768(),
            CompositeSig(MLDSASig(65)),
            "Hybrid KEM + composite Ed25519/ML-DSA-65 signatures",
        ),
        Suite("PQ", MLKEM768(), MLDSASig(65), "Pure post-quantum: ML-KEM-768 + ML-DSA-65"),
        Suite(
            "PQ44",
            MLKEM768(),
            MLDSASig(44),
            "Pure post-quantum, smaller signatures: ML-KEM-768 + ML-DSA-44",
        ),
        Suite(
            "PQ87", MLKEM1024(), MLDSASig(87), "Highest lattice category: ML-KEM-1024 + ML-DSA-87"
        ),
    ]
}

# Suites that need liboqs (HQC, SLH-DSA, FN-DSA). Registered only if liboqs loads.
try:
    from .oqs import lib as _oqs_lib

    if _oqs_lib() is not None:
        for _s in [
            Suite(
                "HQ",
                HybridKEM(
                    MLKEM768(), OQSKEMAdapter("HQC-3"), X25519KEM(), name="X25519MLKEM768HQC3"
                ),
                MLDSASig(65),
                "Cross-family KEM (lattice + code + elliptic curve) + ML-DSA-65",
            ),
            Suite(
                "SLH",
                _hybrid_x25519_mlkem768(),
                OQSSigAdapter("SLH_DSA_PURE_SHA2_192S", "SLH-DSA-SHA2-192s"),
                "Hybrid KEM + hash-based signatures (small, slow to sign)",
            ),
            Suite(
                "SLHf",
                _hybrid_x25519_mlkem768(),
                OQSSigAdapter("SLH_DSA_PURE_SHA2_192F", "SLH-DSA-SHA2-192f"),
                "Hybrid KEM + hash-based signatures (fast to sign, large)",
            ),
            Suite(
                "FN",
                MLKEM768(),
                OQSSigAdapter("Falcon-padded-512", "FN-DSA-512 (padded)"),
                "ML-KEM-768 + Falcon/FN-DSA-512: smallest lattice signatures (category 1)",
            ),
        ]:
            SUITES[_s.id] = _s
except OSError:  # pragma: no cover - liboqs present but unloadable
    pass


# Signature schemes for audit anchors (checkpoint signing under a separate,
# hash-based root of trust). See protocol.AnchorCA.
def anchor_schemes() -> dict:
    from .oqs import lib as _l

    if _l() is None:
        return {}
    return {
        "SLH-DSA-SHA2-128s": OQSSigAdapter("SLH_DSA_PURE_SHA2_128S", "SLH-DSA-SHA2-128s"),
        "SLH-DSA-SHA2-192s": OQSSigAdapter("SLH_DSA_PURE_SHA2_192S", "SLH-DSA-SHA2-192s"),
    }
