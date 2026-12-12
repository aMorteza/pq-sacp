"""Wire format, hashing and the protocol error type."""

from __future__ import annotations

import hashlib
import struct


class ProtocolError(Exception):
    """Any verification failure. Every failure aborts the session."""


def sha256(*parts: bytes) -> bytes:
    h = hashlib.sha256()
    for p in parts:
        h.update(p)
    return h.digest()


# ------------------------------------------------------------------ wire format


def enc(*fields: bytes) -> bytes:
    """Concatenate fields, each prefixed with a 16-bit big-endian length."""
    out = bytearray()
    for f in fields:
        if len(f) > 0xFFFF:
            raise ValueError("field too long")
        out += struct.pack(">H", len(f)) + f
    return bytes(out)


def dec(buf: bytes, n: int) -> list[bytes]:
    """Parse exactly n length-prefixed fields; reject trailing or short input."""
    out, i = [], 0
    for _ in range(n):
        if i + 2 > len(buf):
            raise ProtocolError("truncated message")
        (ln,) = struct.unpack(">H", buf[i : i + 2])
        i += 2
        if i + ln > len(buf):
            raise ProtocolError("truncated field")
        out.append(buf[i : i + ln])
        i += ln
    if i != len(buf):
        raise ProtocolError("trailing bytes")
    return out


def dec_all(buf: bytes) -> list[bytes]:
    """Parse all length-prefixed fields in buf."""
    out, i = [], 0
    while i < len(buf):
        if i + 2 > len(buf):
            raise ProtocolError("truncated message")
        (ln,) = struct.unpack(">H", buf[i : i + 2])
        i += 2
        if i + ln > len(buf):
            raise ProtocolError("truncated field")
        out.append(buf[i : i + ln])
        i += ln
    return out


def transcript_hash(version: bytes, *msgs: bytes) -> bytes:
    """Eq. 3, with each message length-prefixed (Appendix B.3)."""
    h = hashlib.sha256(version)
    for m in msgs:
        h.update(struct.pack(">I", len(m)) + m)
    return h.digest()
