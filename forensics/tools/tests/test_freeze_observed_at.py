#!/usr/bin/env python3
"""Synthetic tests for per-generator ``observed_at`` in ``freeze_all.py``.

The migration needs each generator to reproduce at *its own* observation
identity while ``--commit`` remains the run-wide fallback.  These tests are
synthetic: temporary pin scripts and marker files, no record generator is
executed and no real record is read or written.

Controls covered:

* ``{commit}`` renders from ``observed_at`` when set, otherwise from the run
  commit; a generator without the token is unaffected;
* a pin disagreement is reported against the generator whose effective identity
  disagrees, naming that identity;
* one generator's mismatch does not mask another's in either the report or the
  refusal;
* ``--dry-run`` prints the effective identity and pin agreement and writes
  nothing (``git status --porcelain`` unchanged, marker absent).

Run by name:

    python3 -m unittest forensics.tools.tests.test_freeze_observed_at -v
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


class Rendering(unittest.TestCase):
    def test_observed_at_overrides_run_commit(self) -> None:
        generator = fa.Generator(
            "G", "evidence/g", (), fa.MECHANICAL, ("x",), observed_at="a" * 40
        )
        rendered = fa._render(("{python}", "build.py", "{commit}"), "b" * 40, generator)
        self.assertEqual(rendered[0], sys.executable)
        self.assertEqual(rendered[2], "a" * 40)

    def test_run_commit_is_the_fallback(self) -> None:
        generator = fa.Generator("G", "evidence/g", (), fa.MECHANICAL, ("x",))
        rendered = fa._render(("{python}", "build.py", "{commit}"), "b" * 40, generator)
        self.assertEqual(rendered[2], "b" * 40)

    def test_generator_without_placeholder_is_unaffected(self) -> None:
        generator = fa.Generator(
            "G", "evidence/g", (), fa.MECHANICAL, ("x",), observed_at="a" * 40
        )
        self.assertEqual(
            fa._render(("{python}", "cbom.py", "--output", "out.json"), "b" * 40,
                       generator),
            [sys.executable, "cbom.py", "--output", "out.json"],
        )

    def test_freeze_population_value_follows_observed_at(self) -> None:
        # ``--freeze-population`` carries ``{commit}`` as its value, so it is
        # generator-scoped by the same substitution.
        generator = fa.Generator(
            "G", "evidence/g", (), fa.MECHANICAL, ("x",), observed_at="a" * 40
        )
        rendered = fa._render(
            ("{python}", "b.py", "--source-commit", "{commit}",
             "--freeze-population", "{commit}"),
            "b" * 40,
            generator,
        )
        self.assertEqual(rendered[2:], ["--source-commit", "a" * 40,
                                        "--freeze-population", "a" * 40])


class Preflight(unittest.TestCase):
    RUN = "b" * 40
    OBS_GOOD = "a" * 40
    OBS_BAD = "c" * 40
    RUN_BAD = "d" * 40

    def _generators(self) -> tuple[fa.Generator, ...]:
        return (
            fa.Generator("MATCH", "r", (), fa.MECHANICAL, ("x",)),
            fa.Generator("OBS", "r", (), fa.MECHANICAL, ("x",),
                         observed_at=self.OBS_GOOD),
            fa.Generator("OBSBAD", "r", (), fa.MECHANICAL, ("x",),
                         observed_at=self.OBS_BAD),
            fa.Generator("MISS", "r", (), fa.MECHANICAL, ("x",)),
        )

    def _answers(self, generator: fa.Generator) -> tuple[str | None, str]:
        return {
            "MATCH": (self.RUN, "constant"),
            "OBS": (self.OBS_GOOD, "constant"),
            "OBSBAD": (self.RUN_BAD, "constant"),
            "MISS": (self.RUN_BAD, "constant"),
        }[generator.id]

    def test_effective_identity_and_status_are_per_generator(self) -> None:
        with mock.patch.object(fa, "GENERATORS", self._generators()), mock.patch.object(
            fa, "_discover_pin", self._answers
        ):
            rows = {row.generator.id: row for row in fa._pin_rows(self.RUN)}

        self.assertEqual(rows["MATCH"].status, "match")
        self.assertEqual(rows["MATCH"].effective, self.RUN)
        self.assertEqual(rows["MATCH"].identity, "run-commit")

        self.assertEqual(rows["OBS"].status, "match")
        self.assertEqual(rows["OBS"].effective, self.OBS_GOOD)
        self.assertEqual(rows["OBS"].identity, "observed_at")

        self.assertEqual(rows["OBSBAD"].status, "MISMATCH")
        self.assertEqual(rows["OBSBAD"].effective, self.OBS_BAD)
        self.assertEqual(rows["OBSBAD"].identity, "observed_at")

        self.assertEqual(rows["MISS"].status, "MISMATCH")
        self.assertEqual(rows["MISS"].effective, self.RUN)
        self.assertEqual(rows["MISS"].identity, "run-commit")

    def test_disagreement_names_the_generator_and_identity(self) -> None:
        with mock.patch.object(fa, "GENERATORS", self._generators()), mock.patch.object(
            fa, "_discover_pin", self._answers
        ):
            rows = fa._pin_rows(self.RUN)
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            self.assertEqual(fa._identity_refusal(rows, self.RUN), 1)
        message = stderr.getvalue()
        self.assertIn(f"OBSBAD: effective {self.OBS_BAD}", message)
        self.assertIn(f"MISS: effective {self.RUN}", message)
        self.assertNotIn("OBS: effective", message)
        self.assertNotIn("MATCH: effective", message)

    def test_one_disagreement_does_not_mask_another(self) -> None:
        with mock.patch.object(fa, "GENERATORS", self._generators()), mock.patch.object(
            fa, "_discover_pin", self._answers
        ):
            rows = fa._pin_rows(self.RUN)
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            fa._print_pins(self.RUN, rows)
            fa._identity_refusal(rows, self.RUN)
        listing = stdout.getvalue()
        refusal = stderr.getvalue()
        for generator_id, effective in (("OBSBAD", self.OBS_BAD),
                                        ("MISS", self.RUN)):
            self.assertIn(f"{generator_id:<7}", listing)
            self.assertIn(f"effective={effective[:9]}", listing)
            self.assertIn(f"{generator_id}: effective {effective}", refusal)

    def test_refusal_still_stops_before_the_first_write(self) -> None:
        run = _head()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            marker = root / "marker"
            script = root / "gen.py"
            script.write_text(f"BASE_COMMIT = '{run}'\n", encoding="utf-8")
            generator = fa.Generator(
                "OBSBAD",
                "evidence/g",
                (),
                fa.MECHANICAL,
                ("touch", str(marker)),
                pin_source=str(script),
                observed_at=self.OBS_BAD,
            )
            with mock.patch.object(fa, "GENERATORS", (generator,)):
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(
                    io.StringIO()
                ):
                    code = fa.main(["--commit", run])
            self.assertEqual(code, 1)
            self.assertFalse(marker.exists(), "a refusing pre-flight wrote a record")


class DryRun(unittest.TestCase):
    def test_dry_run_reports_identities_and_writes_nothing(self) -> None:
        head = _head()
        short = head[:9]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            marker = root / "marker"
            script = root / "gen.py"
            script.write_text(f"BASE_COMMIT = '{head}'\n", encoding="utf-8")
            matched = fa.Generator(
                "OBSOK",
                "evidence/g",
                (),
                fa.MECHANICAL,
                ("touch", str(marker)),
                pin_source=str(script),
                observed_at=head,
            )
            mismatched = fa.Generator(
                "OBSBAD",
                "evidence/g2",
                (),
                fa.MECHANICAL,
                ("touch", str(marker)),
                pin_source=str(script),
                observed_at="c" * 40,
            )
            before = fa._git("status", "--porcelain").stdout
            stdout = io.StringIO()
            with mock.patch.object(fa, "GENERATORS", (matched, mismatched)):
                with contextlib.redirect_stdout(stdout):
                    code = fa.main(["--dry-run", "--commit", head])
            after = fa._git("status", "--porcelain").stdout

        output = stdout.getvalue()
        self.assertEqual(code, 0)
        self.assertEqual(before, after, "--dry-run changed the working tree")
        self.assertFalse(marker.exists(), "--dry-run executed a write command")
        self.assertIn(f"effective={short} (observed_at) match", output)
        self.assertIn("effective=ccccccccc (observed_at) MISMATCH", output)
        # The write command is printed, not run.
        self.assertIn(f"write:  touch {marker}", output)


if __name__ == "__main__":
    unittest.main()
