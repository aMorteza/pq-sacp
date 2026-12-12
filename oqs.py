"""Minimal ctypes binding to liboqs for algorithms `cryptography` lacks
(HQC, SLH-DSA, FN-DSA/Falcon).

The struct layouts mirror liboqs 0.18 (include/oqs/kem.h and sig.h). Set
PQSACP_LIBOQS to the path of the shared library; otherwise the copy built by
scripts/build_liboqs.sh (.deps/oqs/lib in the repository) is used. If the
library is missing, the suites that need it are simply not registered (see
suites.py).
"""

from __future__ import annotations

import ctypes as C
import os
from functools import cache

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_CANDIDATES = [
    os.path.join(base, "oqs", "lib", name)
    for base in (os.path.join(_ROOT, ".deps"), os.path.join(_ROOT, "..", "deps"))
    for name in ("liboqs.so", "liboqs.dylib")
]


def library_path() -> str | None:
    """The liboqs shared library that will be loaded, or None."""
    env = os.environ.get("PQSACP_LIBOQS")
    if env:
        return env if os.path.exists(env) else None
    return next((p for p in _CANDIDATES if os.path.exists(p)), None)


class _KEM(C.Structure):
    _fields_ = [
        ("method_name", C.c_char_p),
        ("alg_version", C.c_char_p),
        ("claimed_nist_level", C.c_uint8),
        ("ind_cca", C.c_bool),
        ("length_public_key", C.c_size_t),
        ("length_secret_key", C.c_size_t),
        ("length_ciphertext", C.c_size_t),
        ("length_shared_secret", C.c_size_t),
        ("length_keypair_seed", C.c_size_t),
        ("length_encaps_seed", C.c_size_t),
    ]


class _SIG(C.Structure):
    _fields_ = [
        ("method_name", C.c_char_p),
        ("alg_version", C.c_char_p),
        ("claimed_nist_level", C.c_uint8),
        ("euf_cma", C.c_bool),
        ("suf_cma", C.c_bool),
        ("sig_with_ctx_support", C.c_bool),
        ("length_public_key", C.c_size_t),
        ("length_secret_key", C.c_size_t),
        ("length_signature", C.c_size_t),
    ]


@cache
def lib():
    path = library_path()
    if path is None:
        return None
    L = C.CDLL(path)
    L.OQS_init()
    L.OQS_KEM_new.restype = C.POINTER(_KEM)
    L.OQS_KEM_new.argtypes = [C.c_char_p]
    L.OQS_SIG_new.restype = C.POINTER(_SIG)
    L.OQS_SIG_new.argtypes = [C.c_char_p]
    L.OQS_KEM_keypair.argtypes = [C.POINTER(_KEM), C.c_char_p, C.c_char_p]
    L.OQS_KEM_encaps.argtypes = [C.POINTER(_KEM), C.c_char_p, C.c_char_p, C.c_char_p]
    L.OQS_KEM_decaps.argtypes = [C.POINTER(_KEM), C.c_char_p, C.c_char_p, C.c_char_p]
    L.OQS_SIG_keypair.argtypes = [C.POINTER(_SIG), C.c_char_p, C.c_char_p]
    L.OQS_SIG_sign.argtypes = [
        C.POINTER(_SIG),
        C.c_char_p,
        C.POINTER(C.c_size_t),
        C.c_char_p,
        C.c_size_t,
        C.c_char_p,
    ]
    L.OQS_SIG_verify.argtypes = [
        C.POINTER(_SIG),
        C.c_char_p,
        C.c_size_t,
        C.c_char_p,
        C.c_size_t,
        C.c_char_p,
    ]
    L.OQS_version.restype = C.c_char_p
    return L


def version() -> str | None:
    L = lib()
    return L.OQS_version().decode() if L else None


class OQSKem:
    def __init__(self, alg: str):
        L = lib()
        p = L.OQS_KEM_new(alg.encode())
        if not p:
            raise ValueError(f"liboqs KEM {alg} not enabled")
        self._L, self._p, k = L, p, p.contents
        self.alg, self.alg_version = alg, k.alg_version.decode()
        self.pk_len, self.sk_len = k.length_public_key, k.length_secret_key
        self.ct_len, self.ss_len = k.length_ciphertext, k.length_shared_secret

    def keypair(self):
        pk, sk = C.create_string_buffer(self.pk_len), C.create_string_buffer(self.sk_len)
        if self._L.OQS_KEM_keypair(self._p, pk, sk) != 0:
            raise RuntimeError("keypair failed")
        return sk.raw, pk.raw

    def encaps(self, pk: bytes):
        if len(pk) != self.pk_len:
            raise ValueError("bad public key length")
        ct, ss = C.create_string_buffer(self.ct_len), C.create_string_buffer(self.ss_len)
        if self._L.OQS_KEM_encaps(self._p, ct, ss, pk) != 0:
            raise ValueError("encapsulation failed")
        return ss.raw, ct.raw

    def decaps(self, sk: bytes, ct: bytes):
        if len(ct) != self.ct_len:
            raise ValueError("bad ciphertext length")
        ss = C.create_string_buffer(self.ss_len)
        if self._L.OQS_KEM_decaps(self._p, ss, ct, sk) != 0:
            raise ValueError("decapsulation failed")
        return ss.raw


class OQSSig:
    def __init__(self, alg: str):
        L = lib()
        p = L.OQS_SIG_new(alg.encode())
        if not p:
            raise ValueError(f"liboqs signature {alg} not enabled")
        self._L, self._p, s = L, p, p.contents
        self.alg, self.alg_version = alg, s.alg_version.decode()
        self.pk_len, self.sk_len, self.max_sig_len = (
            s.length_public_key,
            s.length_secret_key,
            s.length_signature,
        )

    def keypair(self):
        pk, sk = C.create_string_buffer(self.pk_len), C.create_string_buffer(self.sk_len)
        if self._L.OQS_SIG_keypair(self._p, pk, sk) != 0:
            raise RuntimeError("keypair failed")
        return sk.raw, pk.raw

    def sign(self, sk: bytes, msg: bytes) -> bytes:
        sig, n = C.create_string_buffer(self.max_sig_len), C.c_size_t(0)
        if self._L.OQS_SIG_sign(self._p, sig, C.byref(n), msg, len(msg), sk) != 0:
            raise RuntimeError("sign failed")
        return sig.raw[: n.value]

    def verify(self, pk: bytes, sig: bytes, msg: bytes) -> bool:
        if len(pk) != self.pk_len or len(sig) > self.max_sig_len:
            return False
        return self._L.OQS_SIG_verify(self._p, msg, len(msg), sig, len(sig), pk) == 0
