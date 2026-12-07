#!/usr/bin/env python3
"""Synthetic suite for ``freeze_all.py``.

The driver exists because a scoped re-pin leaves different populations bound to
different identities.  Its load-bearing rule is the pre-flight identity check:
if ``--commit`` disagrees with the base a generator pins, it must refuse
*before the first write*.  The fixtures below are temporary scripts and marker
files; no record generator is executed and the real corpus is untouched.

Run by name:

    python3 -m unittest forensics.tools.tests.test_freeze_all -v
"""

from __future__ import annotations

import contextlib
import io
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))
import freeze_all as fa  # noqa: E402


def _head() -> str:
    return subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=str(fa.REPO_ROOT),
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()


class FreezeAll(unittest.TestCase):
    def test_declared_order_is_consistent(self) -> None:
        # Must not raise SystemExit for the real declared order.
        self.assertIsNone(fa._check_order())

    def test_order_violation_is_refused(self) -> None:
        good = (
            fa.Generator("A", "r", (), fa.MECHANICAL, ("x",)),
            fa.Generator("B", "r", ("A",), fa.MECHANICAL, ("x",)),
        )
        with mock.patch.object(fa, "GENERATORS", good):
            self.assertIsNone(fa._check_order())
        bad = (fa.Generator("B", "r", ("A",), fa.MECHANICAL, ("x",)),)
        with mock.patch.object(fa, "GENERATORS", bad):
            with self.assertRaises(SystemExit):
                fa._check_order()

    def test_render_substitutes_commit_and_python(self) -> None:
        rendered = fa._render(("{python}", "build.py", "{commit}"), "abc123")
        self.assertEqual(rendered[0], sys.executable)
        self.assertEqual(rendered[2], "abc123")

    def test_pin_matching_is_prefix_both_ways(self) -> None:
        self.assertTrue(fa._matches("abcdef123", "abcdef"))
        self.assertTrue(fa._matches("abcdef", "abcdef123"))
        self.assertFalse(fa._matches("abcdef", "123456"))
        self.assertFalse(fa._matches("abcdef", ""))

    def test_constant_pin_prefers_the_longest_value(self) -> None:
        script = "BASE_COMMIT = 'aaaa'\nSOURCE_COMMIT_LONG = 'bbbbbbbb'\n"
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "gen.py"
            path.write_text(script, encoding="utf-8")
            generator = fa.Generator(
                "G", "evidence/g", (), fa.MECHANICAL, ("x",), pin_source=str(path)
            )
            pinned, origin = fa._discover_pin(generator)
        self.assertEqual(pinned, "bbbbbbbb")
        self.assertIn("constant in", origin)

    def test_pin_rows_statuses(self) -> None:
        head = _head()
        generators = (
            fa.Generator("PINNED", "r", (), fa.MECHANICAL, ("x",)),
            fa.Generator("DECLARED", "r", (), fa.MECHANICAL, ("x",),
                         observed_at=head),
            fa.Generator("OBSBAD", "r", (), fa.MECHANICAL, ("x",),
                         observed_at="a" * 40),
            fa.Generator("NONE", "r", (), fa.MECHANICAL, ("x",)),
            fa.Generator("DEC", "r", (), fa.DECISION, ("x",), decision="D-1"),
        )
        answers = {
            "PINNED": (head, "constant"),
            "DECLARED": (head, "constant"),
            "OBSBAD": ("f" * 40, "constant"),
            "NONE": (None, "none declared"),
            "DEC": (None, "none declared"),
        }
        with mock.patch.object(fa, "GENERATORS", generators), mock.patch.object(
            fa, "_discover_pin", lambda generator: answers[generator.id]
        ):
            rows = {row.generator.id: row.status for row in fa._pin_rows()}
        self.assertEqual(
            rows,
            {
                "PINNED": "match",
                "DECLARED": "match",
                "OBSBAD": "MISMATCH",
                "NONE": "WITHHELD",
                "DEC": "SKIP-DECISION",
            },
        )

    def test_identity_refusal_exits_one(self) -> None:
        head = _head()
        row = fa.PinRow(
            fa.Generator("MISS", "r", (), fa.MECHANICAL, ("x",)),
            "f" * 40,
            "constant in x",
            "MISMATCH",
        )
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(fa._identity_refusal([row], head), 1)

    def test_missing_commit_is_not_run_exit_two(self) -> None:
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(fa.main([]), 2)

    def test_dry_run_without_commit_passes(self) -> None:
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(fa.main(["--dry-run"]), 0)

    def test_regression_refuses_before_the_first_write(self) -> None:
        # The generator declares an observed_at that disagrees with the base its
        # producer pins.  The write command would create `marker` if it ran.
        head = _head()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            script = root / "gen.py"
            script.write_text("BASE_COMMIT = '" + head + "'\n", encoding="utf-8")
            marker = root / "marker"
            generator = fa.Generator(
                "G",
                "evidence/g",
                (),
                fa.MECHANICAL,
                ("touch", str(marker)),
                pin_source=str(script),
                observed_at="0" * 40,
            )
            with mock.patch.object(fa, "GENERATORS", (generator,)):
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(
                    io.StringIO()
                ):
                    code = fa.main(["--commit", head])
            self.assertEqual(code, 1)
            self.assertFalse(marker.exists(), "a refusing pre-flight wrote a record")


if __name__ == "__main__":
    unittest.main()
