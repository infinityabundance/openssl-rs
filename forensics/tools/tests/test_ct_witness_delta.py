"""Controls for the witness-delta reviewer output.

The point of the delta is that review attention should land on contexts that
changed, not on a table that is re-read and rubber-stamped by the third
release. These controls pin the four categories a reviewer must be able to
distinguish: added, removed, caller-chain changed, and address-only moved.
"""

import importlib.util
import unittest
from pathlib import Path

_HERE = Path(__file__).resolve().parent.parent


def _load():
    spec = importlib.util.spec_from_file_location(
        "ct_witness_record", _HERE / "ct_witness_record.py"
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _w(profile: str, pattern: str, category: str, addr: int, callers: list[str]) -> dict:
    return {
        "dso_sha256": "aa",
        "profile": profile,
        "pattern": pattern,
        "category": category,
        "attribution": "x",
        "inline_top": False,
        "section": ".text",
        "instruction_range": [hex(addr), hex(addr)],
        "caller_frames": [{"pattern": c, "range": ["0x1", "0x1"]} for c in callers],
    }


class WitnessDelta(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = _load()

    def test_identical_tables_report_nothing_changed(self):
        table = [_w("rsa", "BN_bn2binpad", "authorised-boundary", 0x10, ["enc"])]
        out = self.mod._delta(table, list(table))
        self.assertIn("added:     0", out)
        self.assertIn("removed:   0", out)
        self.assertIn("chains:    0", out)
        self.assertIn("moved:     0", out)
        self.assertNotIn("ADDED", out)

    def test_address_only_move_is_counted_not_listed(self):
        base = [_w("rsa", "BN_bn2binpad", "authorised-boundary", 0x10, ["enc"])]
        new = [_w("rsa", "BN_bn2binpad", "authorised-boundary", 0x12, ["enc"])]
        out = self.mod._delta(new, base)
        self.assertIn("moved:     1", out)
        self.assertNotIn("ADDED", out)
        self.assertNotIn("CHAIN", out)

    def test_new_context_is_listed_for_review(self):
        base = [_w("rsa", "BN_sub", "inherent", 0x10, ["recomb"])]
        new = base + [_w("ec", "ladder", "residue", 0x30, ["mul"])]
        out = self.mod._delta(new, base)
        self.assertIn("added:     1", out)
        self.assertIn("ADDED   ec/residue ladder", out)

    def test_removed_context_is_listed(self):
        base = [_w("rsa", "BN_sub", "inherent", 0x10, ["recomb"])]
        out = self.mod._delta([], base)
        self.assertIn("removed:   1", out)
        self.assertIn("REMOVED rsa/inherent BN_sub", out)

    def test_changed_caller_chain_is_listed_with_both_chains(self):
        base = [_w("rsa", "BN_sub", "inherent", 0x10, ["recomb"])]
        new = [_w("rsa", "BN_sub", "inherent", 0x10, ["recomb2"])]
        out = self.mod._delta(new, base)
        self.assertIn("chains:    1", out)
        self.assertIn("was: recomb", out)
        self.assertIn("now: recomb2", out)

    def test_category_change_is_an_addition_and_a_removal(self):
        # A context that keeps its symbol but changes classification must not
        # silently inherit the old verdict.
        base = [_w("rsa", "BN_sub", "inherent", 0x10, ["recomb"])]
        new = [_w("rsa", "BN_sub", "authorised-boundary", 0x10, ["recomb"])]
        out = self.mod._delta(new, base)
        self.assertIn("added:     1", out)
        self.assertIn("removed:   1", out)


if __name__ == "__main__":
    unittest.main()
