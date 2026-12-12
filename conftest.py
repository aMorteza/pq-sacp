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
