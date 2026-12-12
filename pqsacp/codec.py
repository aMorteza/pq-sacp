"""Message encodings for handshake, resumption, verdict and CAP messages.

Two codecs carry exactly the same fields:

* ``json`` (default) follows the published wire format (Appendix B of the
  SACP paper): one JSON object per message with a ``type`` field, text fields
  as strings and binary fields hex-encoded. Messages are serialised
  canonically (fields in a fixed order, no whitespace), so the transcript hash
  over the message bytes is well defined.
* ``binary`` is a compact alternative: a one-byte message type followed by
  length-prefixed fields. It is not part of the published protocol; the
  benchmarks use it to measure how much of the handshake is encoding.

Record-layer frames (Eqs. 5-9) are binary in both cases: the paper fixes their
cryptographic content (sequence number, ciphertext, signature) but no wire
format, and hex-encoding every ciphertext would double the payload.
"""

from __future__ import annotations

import json
import re

from .wire import ProtocolError, dec, dec_all, enc

# Message types. The handshake names follow the paper; the rest are ours.
TYPES = {
    "SESSION_INIT_V3": 0x01,
    "SESSION_RESP_V3": 0x02,
    "SESSION_FIN_V3": 0x03,
    "RESUME_INIT_V3": 0x11,
    "RESUME_RESP_V3": 0x12,
    "RESUME_FIN_V3": 0x13,
    "DETECTION_RESULT": 0x21,
    "CAP_CHALLENGE": 0x31,
    "CAP_COMMIT": 0x32,
    "CAP_REVEAL_LABELS": 0x33,
    "CAP_REVEAL_PREDS": 0x34,
}
# Fields carried as text or as a number rather than bytes.
TEXT = {"version", "role", "sender_id", "timestamp", "verdict", "agent_id"}
NUMBER = {"confidence"}
_HEX = re.compile(r"\A[0-9a-f]*\Z")


class Codec:
    name = "abstract"
    expansion = 1  # wire bytes per byte of binary field content

    def pack(self, mtype: str, fields: list[tuple[str, bytes | str]]) -> bytes:
        raise NotImplementedError

    def unpack(
        self, msg: bytes, mtype: str, names: list[str], optional: tuple[str, ...] = ()
    ) -> dict[str, bytes | str]:
        raise NotImplementedError


class JsonCodec(Codec):
    name = "json"
    expansion = 2

    def pack(self, mtype, fields):
        obj = {"type": mtype}
        for k, v in fields:
            obj[k] = v if (k in TEXT or k in NUMBER) else v.hex()
        return json.dumps(obj, separators=(",", ":"), ensure_ascii=True).encode()

    def unpack(self, msg, mtype, names, optional=()):
        try:
            obj = json.loads(msg)
        except (ValueError, UnicodeDecodeError) as e:
            raise ProtocolError("malformed JSON message") from e
        if not isinstance(obj, dict) or obj.get("type") != mtype:
            raise ProtocolError("unexpected message type")
        expected = ["type", *names]
        got = list(obj)
        if got != expected and got != expected + [o for o in optional if o in obj]:
            raise ProtocolError("unexpected or missing fields")
        out = {}
        for k in got[1:]:
            v = obj[k]
            if k in NUMBER:
                if isinstance(v, bool) or not isinstance(v, (int, float)):
                    raise ProtocolError(f"field {k} must be a number")
                out[k] = float(v)
                continue
            if not isinstance(v, str):
                raise ProtocolError(f"field {k} must be a string")
            if k in TEXT:
                out[k] = v
            else:
                if not _HEX.match(v) or len(v) % 2:
                    raise ProtocolError(f"field {k} is not lowercase hex")
                out[k] = bytes.fromhex(v)
        # Canonical form only: re-encoding must reproduce the exact bytes, so
        # two parties can never hash different encodings of one message.
        if self.pack(mtype, list(out.items())) != msg:
            raise ProtocolError("non-canonical encoding")
        return out


class BinaryCodec(Codec):
    name = "binary"
    expansion = 1

    def pack(self, mtype, fields):
        vals = [
            repr(float(v)).encode() if k in NUMBER else v.encode() if isinstance(v, str) else v
            for k, v in fields
        ]
        return bytes([TYPES[mtype]]) + enc(*vals)

    def unpack(self, msg, mtype, names, optional=()):
        if not msg or msg[0] != TYPES[mtype]:
            raise ProtocolError("unexpected message type")
        vals = dec_all(msg[1:])
        if len(vals) == len(names):
            keys = names
        elif optional and len(vals) == len(names) + len(optional):
            keys = [*names, *optional]
        else:
            raise ProtocolError("unexpected or missing fields")
        dec(msg[1:], len(keys))  # strict re-parse: no trailing bytes
        out = {}
        for k, v in zip(keys, vals, strict=True):
            if k in NUMBER:
                try:
                    out[k] = float(v.decode())
                except (UnicodeDecodeError, ValueError) as e:
                    raise ProtocolError(f"field {k} is not a number") from e
            elif k in TEXT:
                try:
                    out[k] = v.decode()
                except UnicodeDecodeError as e:
                    raise ProtocolError(f"field {k} is not text") from e
            else:
                out[k] = v
        return out


CODECS: dict[str, Codec] = {"json": JsonCodec(), "binary": BinaryCodec()}
DEFAULT_WIRE = "json"


def codec(name: str) -> Codec:
    try:
        return CODECS[name]
    except KeyError:
        raise ValueError(f"unknown wire format {name!r}; use one of {sorted(CODECS)}") from None
