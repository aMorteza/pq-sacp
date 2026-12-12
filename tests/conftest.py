"""Shared test helpers.

SLH-DSA suites sign in about a second, so their parametrisations are marked
`slow`. Run `pytest -m "not slow"` for a fast pass.
"""

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(__file__))

from pqsacp import SUITES  # noqa: E402

SLOW_SUITES = {"SLH", "SLHf"}


def suite_params():
    """All registered suites, with the slow ones marked."""
    return [
        pytest.param(s, marks=pytest.mark.slow, id=s) if s in SLOW_SUITES else pytest.param(s, id=s)
        for s in SUITES
    ]


def pytest_configure(config):
    config.addinivalue_line("markers", "slow: SLH-DSA suites (minutes)")


# ----------------------------------------------------------- message editing
# Attack tests modify one named field and re-encode, so they exercise the
# protocol checks rather than the parser, whatever the wire format.


def fields(agent, msg: bytes, mtype: str, names, optional=()):
    return agent.codec.unpack(msg, mtype, list(names), tuple(optional))


def repack(agent, mtype: str, f: dict) -> bytes:
    return agent.codec.pack(mtype, list(f.items()))


def edit(agent, msg: bytes, mtype: str, names, optional=(), **changes) -> bytes:
    f = fields(agent, msg, mtype, names, optional)
    f.update(changes)
    return repack(agent, mtype, f)


def flip(value: bytes, pos: int = -1) -> bytes:
    b = bytearray(value)
    b[pos] ^= 1
    return bytes(b)
