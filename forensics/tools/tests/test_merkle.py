#!/usr/bin/env python3
"""Synthetic suite for ``merkle.py``.

The tree stores leaf *digests* only (32 bytes each) and separates the leaf,
node and empty domains.  These tests pin inclusion at every position for odd
and even populations, rejection of a tampered or absent leaf, the defined
duplicate-leaf multiset behaviour, and the streaming builder's agreement with
the level-by-level tree.

Run by name: ``python3 -m unittest forensics.tools.tests.test_merkle -v``
"""

from __future__ import annotations

import hashlib
import sys
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1]
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import merkle as mk  # noqa: E402


def _digest(label: str) -> bytes:
    return hashlib.sha256(label.encode()).digest()


def _leaves(count: int) -> list[bytes]:
    return [_digest(f"leaf-{i}") for i in range(count)]


class Roots(unittest.TestCase):
    def test_empty_tree(self) -> None:
        tree = mk.MerkleTree([])
        self.assertEqual(len(tree), 0)
        self.assertEqual(tree.root, mk.EMPTY_ROOT)
        self.assertEqual(mk.compute_root([]), mk.EMPTY_ROOT)
        self.assertEqual(mk.streaming_root(iter(())), mk.EMPTY_ROOT)
        self.assertIsNone(tree.find(_digest("x")))

    def test_single_leaf(self) -> None:
        leaf = _digest("only")
        tree = mk.MerkleTree([leaf])
        self.assertEqual(len(tree), 1)
        self.assertEqual(tree.root, mk.leaf_hash(leaf))
        self.assertNotEqual(tree.root, mk.node_hash(tree.root, tree.root))
        proof = tree.inclusion_proof(0)
        self.assertTrue(tree.verify(leaf, proof))

    def test_root_is_order_independent(self) -> None:
        leaves = _leaves(9)
        forward = mk.MerkleTree(leaves).root
        backward = mk.MerkleTree(list(reversed(leaves))).root
        shuffled = mk.MerkleTree(leaves[3:] + leaves[:3]).root
        self.assertEqual(forward, backward)
        self.assertEqual(forward, shuffled)

    def test_domain_separation(self) -> None:
        leaf = _digest("d")
        self.assertNotEqual(mk.leaf_hash(leaf), hashlib.sha256(leaf).digest())
        self.assertNotEqual(mk.leaf_hash(leaf), mk.node_hash(leaf, leaf))
        self.assertNotEqual(mk.EMPTY_ROOT, mk.leaf_hash(leaf))
        self.assertNotEqual(mk.EMPTY_ROOT, mk.node_hash(leaf, leaf))

    def test_inclusion_at_every_position(self) -> None:
        for count in (1, 2, 3, 4, 5, 7, 8, 9, 16):
            leaves = _leaves(count)
            tree = mk.MerkleTree(leaves)
            for index in range(count):
                proof = tree.inclusion_proof(index)
                self.assertTrue(
                    mk.verify_inclusion(tree.leaves[index], proof.path, tree.root),
                    f"count={count} index={index}",
                )
                self.assertTrue(tree.verify(tree.leaves[index], proof))
                # The proof path is at most log2(n)+1 entries.
                self.assertLessEqual(len(proof.path), count.bit_length())

    def test_tamper_and_absence_are_rejected(self) -> None:
        leaves = _leaves(6)
        tree = mk.MerkleTree(leaves)
        proof = tree.inclusion_proof(2)
        self.assertFalse(mk.verify_inclusion(tree.leaves[3], proof.path, tree.root))
        self.assertFalse(mk.verify_inclusion(tree.leaves[2], proof.path, _digest("root")))

        if proof.path:
            side, sibling = proof.path[0]
            tampered = ((side, bytes([sibling[0] ^ 1]) + sibling[1:]),) + proof.path[1:]
            self.assertFalse(mk.verify_inclusion(tree.leaves[2], tampered, tree.root))

        absent = _digest("absent")
        self.assertIsNone(tree.find(absent))
        self.assertIsNone(tree.inclusion_proof_for(absent))
        self.assertFalse(mk.verify_inclusion(absent, proof.path, tree.root))

    def test_malformed_proof_is_false_not_an_exception(self) -> None:
        tree = mk.MerkleTree(_leaves(4))
        leaf = tree.leaves[0]
        self.assertFalse(mk.verify_inclusion(leaf, (("sideways", b"x" * 32),), tree.root))
        self.assertFalse(mk.verify_inclusion(leaf, (("left", b"short"),), tree.root))
        self.assertFalse(mk.verify_inclusion(leaf, (("left", b"x" * 32),), b"short"))

    def test_duplicate_leaves_are_distinct_positions(self) -> None:
        leaf = _digest("same")
        tree = mk.MerkleTree([leaf, leaf])
        self.assertEqual(len(tree), 2)
        self.assertEqual(tree.leaves, (leaf, leaf))
        self.assertNotEqual(tree.root, mk.MerkleTree([leaf]).root)
        for index in (0, 1):
            proof = tree.inclusion_proof(index)
            self.assertTrue(mk.verify_inclusion(leaf, proof.path, tree.root))
        self.assertEqual(tree.find(leaf), 0)

    def test_streaming_root_matches_sorted_tree(self) -> None:
        for count in range(0, 17):
            leaves = sorted(_leaves(count))
            self.assertEqual(
                mk.streaming_root(iter(leaves)),
                mk.MerkleTree(leaves).root,
                f"count={count}",
            )

    def test_streaming_root_rejects_unsorted_input(self) -> None:
        unsorted = [b"\xff" * 32, b"\x00" * 32]
        with self.assertRaises(mk.MerkleError):
            mk.streaming_root(iter(unsorted))

    def test_digest_normalisation(self) -> None:
        leaf = _digest("hex")
        self.assertEqual(mk.normalise_digest(leaf.hex()), leaf)
        self.assertEqual(mk.normalise_digest(memoryview(leaf)), leaf)
        with self.assertRaises(mk.MerkleError):
            mk.normalise_digest(b"short")
        with self.assertRaises(mk.MerkleError):
            mk.normalise_digest("zz")
        with self.assertRaises(mk.MerkleError):
            mk.normalise_digest(123)  # type: ignore[arg-type]

    def test_large_tree_stays_digest_only(self) -> None:
        count = 1000
        leaves = _leaves(count)
        tree = mk.MerkleTree(leaves)
        self.assertEqual(len(tree.leaves), count)
        self.assertTrue(all(len(leaf) == 32 for leaf in tree.leaves))
        for index in (0, 1, count // 2, count - 2, count - 1):
            self.assertTrue(tree.verify(tree.leaves[index], tree.inclusion_proof(index)))

    def test_out_of_range_index(self) -> None:
        tree = mk.MerkleTree(_leaves(3))
        with self.assertRaises(IndexError):
            tree.inclusion_proof(3)
        with self.assertRaises(IndexError):
            tree.inclusion_proof(-1)


if __name__ == "__main__":
    unittest.main()
