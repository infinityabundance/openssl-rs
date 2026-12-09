#!/usr/bin/env python3
"""Domain-separated Merkle tree over sorted leaf digests.

Only digests are retained: a leaf is a 32-byte SHA-256 value supplied by the
caller, and the tree stores exactly those 32-byte values (plus one 32-byte
root).  Leaf *content* is never held, so peak memory is bounded by the digest
list, not by the population it summarises.

Domain separation uses three distinct prefixes, so a leaf hash, an internal
node hash and the empty-tree root cannot collide structurally:

===== =====================================================
0x00  leaf:   SHA-256(0x00 || leaf_digest)
0x01  node:   SHA-256(0x01 || left_child || right_child)
0x02  empty:  SHA-256(0x02)
===== =====================================================

An odd node at any level is promoted unchanged (it is not duplicated and not
rehashed), which avoids the duplicate-subtree ambiguity of naive
duplicate-the-last constructions.  Duplicate leaf *values* are nevertheless
allowed and retained as distinct leaves: the tree is a multiset, and an
inclusion proof is positional.

``streaming_root`` accepts an iterator of already sorted digests and keeps a
binary-counter frontier of O(log n) hashes, so a caller that can produce
digests in order never materialises the list.  It rejects out-of-order input
rather than silently building a different tree.

Run by name: ``python3 -m unittest forensics.tools.tests.test_merkle``
"""

from __future__ import annotations

import bisect
import hashlib
from typing import Iterable, Iterator, NamedTuple, Sequence

LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"
EMPTY_PREFIX = b"\x02"

DIGEST_SIZE = 32
EMPTY_ROOT = hashlib.sha256(EMPTY_PREFIX).digest()

Proof = tuple[tuple[str, bytes], ...]


class MerkleError(ValueError):
    """A malformed digest, proof or index."""


def normalise_digest(value: bytes | bytearray | memoryview | str) -> bytes:
    """Coerce a 32-byte digest (bytes-like) or 64-hex string to bytes."""
    if isinstance(value, str):
        try:
            raw = bytes.fromhex(value)
        except ValueError as exc:
            raise MerkleError(f"not a hex digest: {value!r}") from exc
    elif isinstance(value, (bytes, bytearray, memoryview)):
        raw = bytes(value)
    else:
        raise MerkleError(f"unsupported digest type: {type(value).__name__}")
    if len(raw) != DIGEST_SIZE:
        raise MerkleError(f"digest must be {DIGEST_SIZE} bytes, got {len(raw)}")
    return raw


def leaf_hash(digest: bytes | str) -> bytes:
    """Hash a leaf digest with the leaf domain prefix."""
    return hashlib.sha256(LEAF_PREFIX + normalise_digest(digest)).digest()


def node_hash(left: bytes, right: bytes) -> bytes:
    """Hash two child hashes with the node domain prefix."""
    return hashlib.sha256(NODE_PREFIX + left + right).digest()


def _levels(leaves: Sequence[bytes]) -> Iterator[list[bytes]]:
    """Yield each level, bottom-up, starting with the hashed leaves."""
    level = [leaf_hash(leaf) for leaf in leaves]
    while True:
        yield level
        if len(level) <= 1:
            return
        level = [
            node_hash(level[i], level[i + 1]) if i + 1 < len(level) else level[i]
            for i in range(0, len(level), 2)
        ]


def compute_root(leaves: Iterable[bytes | str]) -> bytes:
    """Root over an arbitrary iterable of digests (sorts a private copy)."""
    ordered = sorted(normalise_digest(leaf) for leaf in leaves)
    return _root_of_sorted(ordered)


def _root_of_sorted(ordered: Sequence[bytes]) -> bytes:
    if not ordered:
        return EMPTY_ROOT
    level = [leaf_hash(leaf) for leaf in ordered]
    while len(level) > 1:
        level = [
            node_hash(level[i], level[i + 1]) if i + 1 < len(level) else level[i]
            for i in range(0, len(level), 2)
        ]
    return level[0]


def streaming_root(leaves: Iterator[bytes | str]) -> bytes:
    """Root over an already sorted iterator, with O(log n) live hashes.

    Raises :class:`MerkleError` if the input is not in non-decreasing digest
    order; a caller with unsorted digests must sort first (which costs O(n) in
    the digest list) or use :func:`compute_root`.
    """
    frontier: list[tuple[int, bytes]] = []
    previous: bytes | None = None
    count = 0
    for value in leaves:
        digest = normalise_digest(value)
        if previous is not None and digest < previous:
            raise MerkleError("streaming_root requires sorted leaf digests")
        previous = digest
        node = leaf_hash(digest)
        level = 0
        while frontier and frontier[-1][0] == level:
            _, sibling = frontier.pop()
            node = node_hash(sibling, node)
            level += 1
        frontier.append((level, node))
        count += 1
    if count == 0:
        return EMPTY_ROOT
    # Fold the binary-counter frontier top-down: each higher subtree is the
    # left child of the accumulated right subtree, which reproduces the
    # level-by-level "promote the odd node" shape exactly.
    accumulator: bytes | None = None
    for _level, node in reversed(frontier):
        accumulator = node if accumulator is None else node_hash(node, accumulator)
    assert accumulator is not None
    return accumulator


class InclusionProof(NamedTuple):
    """A positional inclusion proof: ``(side, sibling)`` from leaf to root."""

    index: int
    leaf_count: int
    path: Proof

    def verify(self, leaf: bytes | str, root: bytes) -> bool:
        return verify_inclusion(leaf, self.path, root)


def verify_inclusion(leaf: bytes | str, proof: Proof, root: bytes) -> bool:
    """Recompute the root from ``leaf`` and ``proof``; compare in constant scope.

    Any malformed proof entry returns ``False`` rather than raising, so a
    hostile proof cannot turn a verification into an exception.
    """
    try:
        node = leaf_hash(leaf)
    except MerkleError:
        return False
    if not isinstance(root, (bytes, bytearray, memoryview)) or len(root) != DIGEST_SIZE:
        return False
    for entry in proof:
        if not isinstance(entry, tuple) or len(entry) != 2:
            return False
        side, sibling = entry
        if not isinstance(sibling, (bytes, bytearray, memoryview)) or len(sibling) != DIGEST_SIZE:
            return False
        if side == "left":
            node = node_hash(bytes(sibling), node)
        elif side == "right":
            node = node_hash(node, bytes(sibling))
        else:
            return False
    return node == bytes(root)


class MerkleTree:
    """A sorted multiset of leaf digests and its root.

    ``leaves`` is the sorted tuple of 32-byte digests (the only population
    storage).  Proofs are built on demand, one level at a time, so a proof
    costs O(n) transient hashes and O(log n) retained ones.
    """

    def __init__(self, leaves: Iterable[bytes | str]) -> None:
        self.leaves: tuple[bytes, ...] = tuple(
            sorted(normalise_digest(leaf) for leaf in leaves)
        )
        self.root: bytes = _root_of_sorted(self.leaves)

    def __len__(self) -> int:
        return len(self.leaves)

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"MerkleTree(leaves={len(self.leaves)}, root={self.root.hex()[:16]}...)"

    def find(self, leaf: bytes | str) -> int | None:
        """Index of the first occurrence of ``leaf``, or ``None``."""
        target = normalise_digest(leaf)
        index = bisect.bisect_left(self.leaves, target)
        if index < len(self.leaves) and self.leaves[index] == target:
            return index
        return None

    def contains(self, leaf: bytes | str) -> bool:
        """Whole-tree membership test (not a logarithmic absence proof)."""
        return self.find(leaf) is not None

    def inclusion_proof(self, index: int) -> InclusionProof:
        """Prove that the leaf at ``index`` is in the tree."""
        if not isinstance(index, int) or isinstance(index, bool):
            raise MerkleError("index must be an integer")
        if not 0 <= index < len(self.leaves):
            raise IndexError(f"leaf index {index} out of range")
        proof: list[tuple[str, bytes]] = []
        position = index
        for level in _levels(self.leaves):
            if len(level) <= 1:
                break
            if position % 2 == 1:
                proof.append(("left", level[position - 1]))
            elif position + 1 < len(level):
                proof.append(("right", level[position + 1]))
            # else: the odd node is promoted, so this level has no sibling.
            position //= 2
        return InclusionProof(index, len(self.leaves), tuple(proof))

    def inclusion_proof_for(self, leaf: bytes | str) -> InclusionProof | None:
        """Proof for the first occurrence of ``leaf``, or ``None`` if absent."""
        index = self.find(leaf)
        return None if index is None else self.inclusion_proof(index)

    def verify(self, leaf: bytes | str, proof: Proof | InclusionProof) -> bool:
        path = proof.path if isinstance(proof, InclusionProof) else proof
        return verify_inclusion(leaf, path, self.root)
