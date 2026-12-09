#!/usr/bin/env python3
"""Synthetic tests for per-generator ``observed_at`` in ``freeze_all.py``.

The migration needs each generator to reproduce at *its own* observation
identity; the run-wide ``--commit`` is never substituted.  These tests are
synthetic: temporary pin scripts and marker files, no record generator is
executed and no real record is read or written, except the real-registry tests
that assert the declared identities still agree with the producers.

Controls covered:

* ``{commit}`` renders from the generator's ``observed_at`` when set, otherwise
  from its discovered pin; a generator without the token is unaffected;
* a generator with no pin is withheld, never rendered at the run commit;
* an explicit ``observed_at`` that disagrees with the pin is reported against
  the generator whose effective identity disagrees, naming that identity;
* one generator's mismatch does not mask another's in either the report or the
  refusal;
* the real registry declares an ``observed_at`` for every pinned generator and
  none for the eight no-pin generators, and the two agree;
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
    def test_declared_observed_at_wins_over_the_pin(self) -> None:
        generator = fa.Generator(
            "G", "evidence/g", (), fa.MECHANICAL, ("x",), observed_at="a" * 40
        )
        identity, source = fa._effective_identity(generator, "b" * 40)
        self.assertEqual((identity, source), ("a" * 40, "observed_at"))
        rendered = fa._render(("{python}", "build.py", "{commit}"), identity)
        self.assertEqual(rendered[0], sys.executable)
        self.assertEqual(rendered[2], "a" * 40)

    def test_pin_is_the_identity_when_not_overridden(self) -> None:
        generator = fa.Generator("G", "evidence/g", (), fa.MECHANICAL, ("x",))
        identity, source = fa._effective_identity(generator, "b" * 40)
        self.assertEqual((identity, source), ("b" * 40, "pinned"))

    def test_no_pin_is_withheld_not_the_run_commit(self) -> None:
        generator = fa.Generator("G", "evidence/g", (), fa.MECHANICAL, ("x",))
        identity, source = fa._effective_identity(generator, None)
        self.assertIsNone(identity)
        self.assertEqual(source, "withheld")

    def test_generator_without_placeholder_is_unaffected(self) -> None:
        self.assertEqual(
            fa._render(("{python}", "cbom.py", "--output", "out.json"), "a" * 40),
            [sys.executable, "cbom.py", "--output", "out.json"],
        )

    def test_freeze_population_value_follows_the_identity(self) -> None:
        # ``--freeze-population`` carries ``{commit}`` as its value, so it
        # follows the same per-generator identity.
        rendered = fa._render(
            ("{python}", "b.py", "--source-commit", "{commit}",
             "--freeze-population", "{commit}"),
            "a" * 40,
        )
        self.assertEqual(rendered[2:], ["--source-commit", "a" * 40,
                                        "--freeze-population", "a" * 40])


class Preflight(unittest.TestCase):
    RUN = "b" * 40
    OBS_GOOD = "a" * 40
    OBS_BAD = "c" * 40
    OBS_BAD2 = "d" * 40
    RUN_BAD = "e" * 40
    RUN_BAD2 = "f" * 40

    def _generators(self) -> tuple[fa.Generator, ...]:
        return (
            fa.Generator("MATCH", "r", (), fa.MECHANICAL, ("x",)),
            fa.Generator("OBS", "r", (), fa.MECHANICAL, ("x",),
                         observed_at=self.OBS_GOOD),
            fa.Generator("OBSBAD", "r", (), fa.MECHANICAL, ("x",),
                         observed_at=self.OBS_BAD),
            fa.Generator("OBSBAD2", "r", (), fa.MECHANICAL, ("x",),
                         observed_at=self.OBS_BAD2),
            fa.Generator("NOPIN", "r", (), fa.MECHANICAL, ("x",)),
        )

    def _answers(self, generator: fa.Generator) -> tuple[str | None, str]:
        return {
            "MATCH": (self.RUN, "constant"),
            "OBS": (self.OBS_GOOD, "constant"),
            "OBSBAD": (self.RUN_BAD, "constant"),
            "OBSBAD2": (self.RUN_BAD2, "constant"),
            "NOPIN": (None, "none declared"),
        }[generator.id]

    def test_effective_identity_and_status_are_per_generator(self) -> None:
        with mock.patch.object(fa, "GENERATORS", self._generators()), mock.patch.object(
            fa, "_discover_pin", self._answers
        ):
            rows = {row.generator.id: row for row in fa._pin_rows()}

        self.assertEqual(rows["MATCH"].status, "match")
        self.assertEqual(rows["MATCH"].effective, self.RUN)
        self.assertEqual(rows["MATCH"].identity, "pinned")

        self.assertEqual(rows["OBS"].status, "match")
        self.assertEqual(rows["OBS"].effective, self.OBS_GOOD)
        self.assertEqual(rows["OBS"].identity, "observed_at")

        self.assertEqual(rows["OBSBAD"].status, "MISMATCH")
        self.assertEqual(rows["OBSBAD"].effective, self.OBS_BAD)
        self.assertEqual(rows["OBSBAD"].identity, "observed_at")

        self.assertEqual(rows["OBSBAD2"].status, "MISMATCH")
        self.assertEqual(rows["OBSBAD2"].effective, self.OBS_BAD2)
        self.assertEqual(rows["OBSBAD2"].identity, "observed_at")

        self.assertEqual(rows["NOPIN"].status, "WITHHELD")
        self.assertIsNone(rows["NOPIN"].effective)
        self.assertEqual(rows["NOPIN"].identity, "withheld")

    def test_disagreement_names_the_generator_and_identity(self) -> None:
        with mock.patch.object(fa, "GENERATORS", self._generators()), mock.patch.object(
            fa, "_discover_pin", self._answers
        ):
            rows = fa._pin_rows()
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            self.assertEqual(fa._identity_refusal(rows, self.RUN), 1)
        message = stderr.getvalue()
        self.assertIn(f"OBSBAD: effective {self.OBS_BAD}", message)
        self.assertIn(f"OBSBAD2: effective {self.OBS_BAD2}", message)
        self.assertNotIn("OBS: effective", message)
        self.assertNotIn("MATCH: effective", message)
        self.assertNotIn("NOPIN", message)

    def test_withheld_is_not_a_refusal(self) -> None:
        # A no-pin generator is a recorded decision, not a rebase: it appears in
        # the plan as WITHHELD but never in the refusal.
        with mock.patch.object(fa, "GENERATORS", self._generators()), mock.patch.object(
            fa, "_discover_pin", self._answers
        ):
            rows = fa._pin_rows()
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            fa._print_pins(self.RUN, rows)
            fa._identity_refusal(rows, self.RUN)
        self.assertIn("NOPIN", stdout.getvalue())
        self.assertIn("WITHHELD", stdout.getvalue())
        self.assertNotIn("NOPIN", stderr.getvalue())

    def test_one_disagreement_does_not_mask_another(self) -> None:
        with mock.patch.object(fa, "GENERATORS", self._generators()), mock.patch.object(
            fa, "_discover_pin", self._answers
        ):
            rows = fa._pin_rows()
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            fa._print_pins(self.RUN, rows)
            fa._identity_refusal(rows, self.RUN)
        listing = stdout.getvalue()
        refusal = stderr.getvalue()
        for generator_id, effective in (("OBSBAD", self.OBS_BAD),
                                        ("OBSBAD2", self.OBS_BAD2)):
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


class RealRegistry(unittest.TestCase):
    """The registry must declare each pinned identity explicitly."""

    #: The generators the pre-flight reports without a pin (and so withholds).
    #: A21 is here because its records carry no identity of their own: its
    #: summary is about A20's decision, whose ``candidate.commit`` is the
    #: identity.  It can therefore be re-emitted only with an explicit
    #: ``--reemit --identity``, never from a pinned write pass.
    NO_PIN = {"UNSAFE", "TRACE", "A5", "A21", "A22", "A26", "CBOM", "RENDER"}

    def test_every_pinned_generator_declares_its_own_identity(self) -> None:
        manifest = fa.load_pin_manifest()
        rows = {row.generator.id: row for row in fa._pin_rows()}
        declared: dict[str, str] = {}
        for generator in fa.GENERATORS:
            if generator.write is None or generator.classification == fa.DECISION:
                continue
            pinned, origin = fa._discover_pin(generator)
            if pinned is None:
                self.assertIsNone(
                    generator.observed_at,
                    f"{generator.id} has no pin but declares observed_at",
                )
                self.assertNotIn(
                    generator.id,
                    manifest,
                    f"{generator.id} has no pin but a manifest entry",
                )
                continue
            # The manifest is the authority for the declared identity; the code
            # constant this generator still carries is the documented fallback.
            self.assertIn(
                generator.id,
                manifest,
                f"{generator.id} pins {pinned} ({origin}) but has no manifest entry",
            )
            entry = manifest[generator.id]
            entry_declared = entry.get("declared") or entry.get("full")
            entry_full = entry.get("full")
            self.assertTrue(
                isinstance(entry_declared, str)
                and isinstance(entry_full, str)
                and fa._matches(entry_declared, entry_full),
                f"{generator.id}: manifest declared {entry_declared} "
                f"does not extend full {entry_full}",
            )
            effective = rows[generator.id].effective
            self.assertIsNotNone(effective, generator.id)
            declared[generator.id] = str(effective)
        self.assertEqual(len(declared), 10, declared)

    def test_preflight_counts_and_withheld_set(self) -> None:
        rows = fa._pin_rows()
        counts: dict[str, int] = {}
        for row in rows:
            counts[row.status] = counts.get(row.status, 0) + 1
        self.assertEqual(
            counts,
            {
                "match": 5,
                "PRE_WORK_MARKER": 5,
                "WITHHELD": 8,
                "SKIP-DECISION": 2,
            },
        )
        pre_work = {
            row.generator.id for row in rows if row.status == "PRE_WORK_MARKER"
        }
        self.assertEqual(pre_work, {"A15", "A17", "B2", "B4", "A13"})
        withheld = {row.generator.id for row in rows if row.status == "WITHHELD"}
        self.assertEqual(withheld, self.NO_PIN)
        for row in rows:
            if row.status == "match":
                self.assertTrue(fa._matches(row.effective, row.pinned))
            if row.status == "WITHHELD":
                self.assertIsNone(row.effective)
            if row.status == "PRE_WORK_MARKER":
                # Explicitly not an observation identity, even though the
                # effective value is retained for the reproduce diagnostic.
                self.assertIn(
                    row.generator.id, {"A15", "A17", "B2", "B4", "A13"}
                )

    def test_pre_work_markers_are_not_write_identities(self) -> None:
        head = _head()
        rows = fa._pin_rows()
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            fa._print_plan(head, rows)
            fa._print_pins(head, rows)
        output = stdout.getvalue()
        self.assertIn("PRE_WORK_MARKER", output)
        self.assertIn("forensics/PRE-WORK-MARKERS.md", output)
        # The five producers are never rendered as write commands at the
        # pre-work base.
        for producer in (
            "evidence/a15/build_evidence.py",
            "evidence/a17/build_evidence.py",
            "evidence/b2/build_evidence.py",
            "evidence/b4/build_evidence.py",
            "evidence/a13/build_evidence.py",
        ):
            self.assertNotIn(producer, output)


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
                ("{python}", "build.py", "--source-commit", "{commit}",
                 "--marker", str(marker)),
                pin_source=str(script),
                observed_at=head,
            )
            withheld = fa.Generator(
                "NOPIN",
                "evidence/g2",
                (),
                fa.MECHANICAL,
                ("{python}", "build2.py", "--source-commit", "{commit}",
                 "--marker", str(marker)),
            )
            before = fa._git("status", "--porcelain").stdout
            stdout = io.StringIO()
            with mock.patch.object(fa, "GENERATORS", (matched, withheld)):
                with contextlib.redirect_stdout(stdout):
                    code = fa.main(["--dry-run", "--commit", head])
            after = fa._git("status", "--porcelain").stdout

        output = stdout.getvalue()
        self.assertEqual(code, 0)
        self.assertEqual(before, after, "--dry-run changed the working tree")
        self.assertFalse(marker.exists(), "--dry-run executed a write command")
        self.assertIn(f"effective={short} (observed_at) match", output)
        self.assertIn(f"--source-commit {head}", output)
        self.assertIn("NOPIN", output)
        self.assertIn("WITHHELD", output)
        self.assertNotIn(f"build2.py --source-commit {head}", output)


if __name__ == "__main__":
    unittest.main()
