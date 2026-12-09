#!/usr/bin/env python3
"""Negative controls for symbol-scoped locator re-binding.

The extension in ``rebind_locators.py`` re-binds a non-unique token only when
exactly one occurrence lies inside the region of the locator's ``symbol``.  Two
synthetic controls prove the instrument fires in both directions:

* the token occurs twice, once inside the named item and once outside -> the
  inside occurrence is chosen;
* the token occurs twice inside the named item -> the locator is refused.

Run inside the court:

    python3 -m unittest forensics.tools.tests.test_rebind_locators -v
"""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))
import rebind_locators as rb  # noqa: E402

# Line numbers are 1-based.  Lines 4-10 separate the two items so the recorded
# line's validator window (four before, three after) contains no occurrence.
SOURCE = """\
fn outside() {
    let a = TOKEN_HERE;
}
// padding
// padding
// padding
// padding
// padding
// padding
// padding
// padding
fn target() {
    let b = TOKEN_HERE;
}
"""

SOURCE_DUPLICATE_INSIDE = """\
fn outside() {
    let a = TOKEN_HERE;
}
// padding
// padding
// padding
// padding
// padding
// padding
// padding
// padding
fn target() {
    let b = TOKEN_HERE;
    let c = TOKEN_HERE;
}
"""


class SymbolScopedRebind(unittest.TestCase):
    def _classify(self, source: str, old_line: int) -> dict:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "src" / "sample.rs").write_text(source, encoding="utf-8")
            locator = {
                "path": "src/sample.rs",
                "line": old_line,
                "symbol": "target",
                "token": "TOKEN_HERE",
            }
            return rb._classify(locator, root)

    def test_unique_occurrence_inside_symbol_rebinds_to_it(self) -> None:
        decision = self._classify(SOURCE, old_line=7)
        self.assertEqual(decision["occurrences"], 2)
        self.assertEqual(decision["status"], rb.REBIND)
        self.assertEqual(decision["new_line"], 13)
        self.assertEqual(decision["region"], [12, 14])

    def test_two_occurrences_inside_symbol_are_refused(self) -> None:
        decision = self._classify(SOURCE_DUPLICATE_INSIDE, old_line=7)
        self.assertEqual(decision["occurrences"], 3)
        self.assertEqual(decision["status"], rb.CANNOT)
        self.assertIsNone(decision["new_line"])
        self.assertIn("ambiguous within the symbol region", decision["reason"])
        self.assertEqual(decision["region"], [12, 15])


if __name__ == "__main__":
    unittest.main()
