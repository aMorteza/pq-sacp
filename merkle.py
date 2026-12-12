"""Merkle trees for batched record checkpoints (domain-separated leaves and nodes)."""

from __future__ import annotations

import hmac

from .wire import sha256


def merkle_leaf(record_digest: bytes) -> bytes:
    return sha256(b"\x00", record_digest)


def merkle_levels(leaves: list[bytes]) -> list[list[bytes]]:
    """All tree levels, leaves first. An odd last node is promoted unchanged."""
    if not leaves:
        raise ValueError("empty tree")
    levels = [list(leaves)]
    while len(levels[-1]) > 1:
        level = levels[-1]
        nxt = [sha256(b"\x01", level[k], level[k + 1]) for k in range(0, len(level) - 1, 2)]
        if len(level) % 2:
            nxt.append(level[-1])
        levels.append(nxt)
    return levels


def merkle_root(leaves: list[bytes]) -> bytes:
    return merkle_levels(leaves)[-1][0]


def proof_from_levels(levels: list[list[bytes]], index: int) -> list[tuple[bool, bytes]]:
    """Audit path: list of (sibling_is_left, sibling_hash)."""
    path, idx = [], index
    for level in levels[:-1]:
        sib = idx ^ 1
        if sib < len(level):
            path.append((sib < idx, level[sib]))
        idx //= 2
    return path


def merkle_proof(leaves: list[bytes], index: int) -> list[tuple[bool, bytes]]:
    return proof_from_levels(merkle_levels(leaves), index)


def merkle_verify(leaf: bytes, path: list[tuple[bool, bytes]], root: bytes) -> bool:
    h = leaf
    for is_left, sib in path:
        h = sha256(b"\x01", sib, h) if is_left else sha256(b"\x01", h, sib)
    return hmac.compare_digest(h, root)
