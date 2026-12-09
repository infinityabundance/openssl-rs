#!/usr/bin/env python3
"""Focused controls for ``pin_resolvability.py``.

The guard exists so a declared generator identity cannot disappear silently:
every pin must have a definitive per-pin status, development mode must report
rather than refuse, and ``--strict`` must refuse a release when a required pin
is missing or has drifted from the durable manifest.

The git fixtures here are synthetic temporary repositories.  The real-corpus
tests check the manifest/registry relationship and the *shape* of the report;
they never assert that a historical pin still resolves, because a fresh clone
that has not fetched it must still pass the ordinary development suite.

Run by name:

    python3 -m unittest forensics.tools.tests.test_pin_resolvability -v
"""

from __future__ import annotations

import contextlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

TOOLS = Path(__file__).resolve().parents[1]
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import freeze_all as fa  # noqa: E402
import pin_resolvability as pr  # noqa: E402

_GIT_ID = (
    "-c", "user.email=pin@example.invalid",
    "-c", "user.name=pin",
    "-c", "commit.gpgsign=false",
)


def _git(root: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args], cwd=str(root), capture_output=True, text=True, check=False
    )
    if proc.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} failed: {proc.stderr.strip()}")
    return proc.stdout


def _commit(root: Path, message: str) -> str:
    _git(root, "add", "-A")
    _git(root, *_GIT_ID, "commit", "-q", "-m", message)
    return _git(root, "rev-parse", "HEAD").strip()


def _make_two_pins(root: Path) -> tuple[str, str]:
    """A repo whose first commit has the producer and whose second removes it."""
    root.mkdir(parents=True)
    _git(root, "init", "-q")
    _git(root, "symbolic-ref", "HEAD", "refs/heads/main")
    producer = root / "evidence" / "g" / "build_evidence.py"
    producer.parent.mkdir(parents=True)
    producer.write_text("", encoding="utf-8")
    (root / "evidence" / "g" / "OUT.json").write_text("{}\n", encoding="utf-8")
    good = _commit(root, "with producer")
    producer.unlink()
    bare = _commit(root, "without producer")
    return good, bare


def _gen(generator: str, pin: str, *, producer: str = "evidence/g/build_evidence.py") -> fa.Generator:
    return fa.Generator(
        id=generator,
        record="evidence/g",
        requires=(),
        classification=fa.MECHANICAL,
        write=("{python}", producer, "--out", "evidence/g"),
        observed_at=pin,
    )


def _manifest(path: Path, entries: list[dict[str, object]]) -> None:
    path.write_text(
        json.dumps({"schema": "test/1", "identities": entries}),
        encoding="utf-8",
    )


class RealCorpus(unittest.TestCase):
    """The manifest and the registry describe the same required pins."""

    def test_registry_pins_reads_every_declared_identity(self) -> None:
        pins = pr.registry_pins()
        self.assertEqual(
            {pin[0] for pin in pins},
            {"A15", "A17", "B2", "A19", "A20", "B4", "B8", "A13", "A16", "A11"},
        )
        self.assertEqual(len(pins), 10)

    def test_manifest_covers_every_declared_pin(self) -> None:
        declared = {
            generator.id: generator.observed_at
            for generator in fa.GENERATORS
            if generator.observed_at
        }
        by_generator = pr.load_manifest(pr.MANIFEST)
        self.assertEqual(set(by_generator), set(declared))
        # The manifest is the authority: a generator's effective identity is its
        # entry's ``full``, and the code constant it superseded remains recorded
        # in the entry's history rather than being silently dropped.
        rows = {row.generator.id: row for row in fa._pin_rows()}
        for generator, pin in declared.items():
            entry = by_generator[generator]
            self.assertEqual(rows[generator].effective, entry["full"], generator)
            recorded = [entry.get("declared")]
            recorded += [
                item.get("declared")
                for item in entry.get("superseded", [])
                if isinstance(item, dict)
            ]
            self.assertIn(
                pin, recorded, f"{generator}: code constant {pin} is not recorded"
            )

    def test_manifest_full_shas_are_full_and_extend_the_declared_pin(self) -> None:
        for generator, entry in pr.load_manifest(pr.MANIFEST).items():
            full = entry["full"]
            declared = entry["declared"]
            self.assertRegex(full, r"^[0-9a-f]{40}$", generator)
            self.assertTrue(
                full.startswith(declared) or declared.startswith(full),
                f"{generator}: {full} does not extend {declared}",
            )

    def test_guard_reports_every_pin_without_requiring_resolution(self) -> None:
        rows, problems = pr.evaluate()
        declared = pr.registry_pins()
        self.assertEqual(len(rows), len(declared))
        self.assertEqual(problems, [])
        for row in rows:
            self.assertIn(row.status, {pr.RESOLVED, pr.MISSING})
            # A missing historical pin is a reported status, not a refusal.


class ManifestAuthority(unittest.TestCase):
    """The manifest, not the code constant, is the authority for a pin.

    The fixtures are one synthetic repository and one generator whose code
    constant is the *older* commit.  A manifest that names the newer commit must
    win everywhere: the driver's pre-flight and the guard's resolution.
    """

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.repo = self.root / "repo"
        self.old, self.new = _make_two_pins(self.repo)
        self.manifest = self.root / "manifest.json"
        self.generator = _gen("G1", self.old)
        _manifest(
            self.manifest,
            [{"generator": "G1", "declared": self.new, "full": self.new}],
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _driver_rows(self) -> dict[str, fa.PinRow]:
        with mock.patch.object(fa, "GENERATORS", (self.generator,)), mock.patch.object(
            fa, "PIN_MANIFEST", self.manifest
        ):
            return {row.generator.id: row for row in fa._pin_rows()}

    def _run(self, *extra: str, manifest: Path | None = None) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(fa, "GENERATORS", (self.generator,)), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = pr.main(
                [
                    "--repo", str(self.repo),
                    "--manifest", str(manifest or self.manifest),
                    *extra,
                ]
            )
        return code, out.getvalue(), err.getvalue()

    def test_driver_prefers_the_manifest_over_the_code_constant(self) -> None:
        row = self._driver_rows()["G1"]
        self.assertEqual(row.effective, self.new)
        self.assertEqual(row.pinned, self.new)
        self.assertEqual(row.identity, "manifest")
        self.assertEqual(row.origin, "pin_manifest.json")
        self.assertEqual(row.status, "match")
        # The code constant was not edited to make this true.
        self.assertEqual(self.generator.observed_at, self.old)

    def test_guard_resolves_from_the_manifest_and_strict_passes(self) -> None:
        rows, problems = pr.evaluate(
            self.repo, self.manifest, registry=(self.generator,)
        )
        self.assertEqual(problems, [])
        self.assertEqual(rows[0].declared, self.new)
        self.assertEqual(rows[0].full, self.new)
        self.assertEqual(rows[0].drift, ())
        code, _, err = self._run("--strict")
        self.assertEqual((code, err), (0, ""))

    def test_missing_manifest_falls_back_to_the_code_constant_in_the_driver(self) -> None:
        missing = self.root / "absent.json"
        with mock.patch.object(fa, "GENERATORS", (self.generator,)), mock.patch.object(
            fa, "PIN_MANIFEST", missing
        ), mock.patch.object(fa, "_discover_pin", lambda generator: (self.old, "constant")):
            rows = {row.generator.id: row for row in fa._pin_rows()}
        self.assertEqual(rows["G1"].effective, self.old)
        self.assertEqual(rows["G1"].identity, "observed_at")
        self.assertEqual(rows["G1"].status, "match")

    def test_missing_manifest_is_refused_by_the_guard(self) -> None:
        missing = self.root / "absent.json"
        with self.assertRaises(pr.ManifestError):
            pr.load_manifest(missing)
        code, _, err = self._run(manifest=missing)
        self.assertEqual(code, 2)
        self.assertIn("file is absent", err)

    def test_malformed_manifest_is_refused_by_the_driver(self) -> None:
        self.manifest.write_text("{not json", encoding="utf-8")
        with mock.patch.object(fa, "GENERATORS", (self.generator,)), mock.patch.object(
            fa, "PIN_MANIFEST", self.manifest
        ):
            with self.assertRaises(SystemExit) as raised:
                fa._pin_rows()
        self.assertIn("pin manifest is invalid", str(raised.exception))
        code, _, err = self._run()
        self.assertEqual(code, 2)
        self.assertIn("not valid JSON", err)

    def test_advance_edits_only_the_manifest_and_moves_the_effective_identity(self) -> None:
        _manifest(
            self.manifest,
            [{"generator": "G1", "declared": self.old, "full": self.old}],
        )
        tools_before = Path(fa.__file__).read_bytes()
        summary = pr.advance_pin("G1", self.new, self.manifest)

        self.assertEqual(summary["previous"], {"declared": self.old, "full": self.old})
        self.assertEqual(Path(fa.__file__).read_bytes(), tools_before)
        self.assertEqual(self.generator.observed_at, self.old)
        entry = pr.load_manifest(self.manifest)["G1"]
        self.assertEqual((entry["declared"], entry["full"]), (self.new, self.new))
        self.assertEqual(
            entry["superseded"], [{"declared": self.old, "full": self.old}]
        )

        row = self._driver_rows()["G1"]
        self.assertEqual(row.effective, self.new)
        self.assertEqual(row.status, "match")
        rows, problems = pr.evaluate(
            self.repo, self.manifest, registry=(self.generator,)
        )
        self.assertEqual((problems, rows[0].declared, rows[0].drift), ([], self.new, ()))

    def test_advance_cli_writes_only_the_manifest(self) -> None:
        _manifest(
            self.manifest,
            [{"generator": "G1", "declared": self.old, "full": self.old}],
        )
        code, out, _ = self._run("--advance", f"G1={self.new}")
        self.assertEqual(code, 0)
        self.assertIn("manifest only", out)
        self.assertEqual(
            pr.load_manifest(self.manifest)["G1"]["full"], self.new
        )

    def test_advance_refuses_short_identity_unknown_generator_and_absence(self) -> None:
        _manifest(
            self.manifest,
            [{"generator": "G1", "declared": self.old, "full": self.old}],
        )
        with self.assertRaises(pr.ManifestError):
            pr.advance_pin("G1", "abc1234", self.manifest)
        with self.assertRaises(pr.ManifestError):
            pr.advance_pin("G9", self.new, self.manifest)
        with self.assertRaises(pr.ManifestError):
            pr.advance_pin("G1", self.new, self.root / "absent.json")
        self.assertEqual(
            pr.load_manifest(self.manifest)["G1"]["full"], self.old
        )


class DevAndStrict(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name)
        self.repo = root / "repo"
        self.good, self.bare = _make_two_pins(self.repo)
        self.manifest = root / "manifest.json"
        _manifest(
            self.manifest,
            [
                {"generator": "G1", "declared": self.good, "full": self.good},
                {"generator": "G2", "declared": self.bare, "full": self.bare},
                {"generator": "G3", "declared": "0" * 40, "full": "0" * 40},
            ],
        )
        self.registry = (
            _gen("G1", self.good),
            _gen("G2", self.bare),
            _gen("G3", "0" * 40),
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _run(self, *extra: str) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(fa, "GENERATORS", self.registry), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = pr.main(
                ["--repo", str(self.repo), "--manifest", str(self.manifest), *extra]
            )
        return code, out.getvalue(), err.getvalue()

    def test_development_reports_missing_and_exits_zero(self) -> None:
        code, out, _ = self._run()
        self.assertEqual(code, 0)
        self.assertIn("G3", out)
        self.assertIn(pr.MISSING, out)
        self.assertIn("missing=1", out)

    def test_strict_refuses_a_missing_required_pin(self) -> None:
        code, _, err = self._run("--strict")
        self.assertEqual(code, 1)
        self.assertIn("REFUSED", err)

    def test_json_lists_every_pin_with_its_status(self) -> None:
        code, out, _ = self._run("--json")
        self.assertEqual(code, 0)
        document = json.loads(out)
        statuses = {row["generator"]: row["status"] for row in document["pins"]}
        self.assertEqual(
            statuses, {"G1": pr.RESOLVED, "G2": pr.RESOLVED, "G3": pr.MISSING}
        )

    def test_producer_presence_is_measured_at_the_pin(self) -> None:
        rows, _ = pr.evaluate(self.repo, self.manifest, registry=self.registry)
        by_generator = {row.generator: row for row in rows}
        self.assertTrue(by_generator["G1"].producer_present)
        self.assertFalse(by_generator["G2"].producer_present)
        self.assertTrue(by_generator["G2"].record_present)

    def test_inconsistent_manifest_entry_is_reported_as_drift(self) -> None:
        # The manifest is the authority, so a code constant that disagrees with it
        # is superseded rather than drift.  Drift is the manifest disagreeing with
        # itself: ``declared`` here does not extend ``full``.
        _manifest(
            self.manifest,
            [
                {"generator": "G1", "declared": "f" * 40, "full": self.good},
                {"generator": "G2", "declared": self.bare, "full": self.bare},
                {"generator": "G3", "declared": "0" * 40, "full": "0" * 40},
            ],
        )
        rows, _ = pr.evaluate(self.repo, self.manifest, registry=self.registry)
        drift = {row.generator: row.drift for row in rows if row.drift}
        self.assertIn("G1", drift)
        code, _, err = self._run("--strict")
        self.assertEqual(code, 1)
        self.assertIn("REFUSED", err)

    def test_missing_manifest_entry_is_a_row_drift(self) -> None:
        _manifest(
            self.manifest,
            [
                {"generator": "G1", "declared": self.good, "full": self.good},
                {"generator": "G3", "declared": "0" * 40, "full": "0" * 40},
            ],
        )
        rows, _ = pr.evaluate(self.repo, self.manifest, registry=self.registry)
        by_generator = {row.generator: row for row in rows}
        self.assertTrue(by_generator["G2"].drift)

    def test_extra_manifest_entry_is_a_structural_problem(self) -> None:
        _manifest(
            self.manifest,
            [
                {"generator": "G1", "declared": self.good, "full": self.good},
                {"generator": "G2", "declared": self.bare, "full": self.bare},
                {"generator": "G3", "declared": "0" * 40, "full": "0" * 40},
                {"generator": "G9", "declared": "0" * 40, "full": "0" * 40},
            ],
        )
        _, problems = pr.evaluate(self.repo, self.manifest, registry=self.registry)
        self.assertTrue(any("G9" in problem for problem in problems))

    def test_fetch_missing_is_opt_in(self) -> None:
        with mock.patch.object(pr, "_fetch_one", return_value=(False, "no remote")) as fetch:
            self._run()
            self.assertEqual(fetch.call_count, 0)
            self._run("--fetch-missing")
            self.assertEqual(fetch.call_count, 1)

    def test_fetch_target_prefers_the_full_manifest_sha(self) -> None:
        row = pr.PinFacts(
            generator="G",
            declared="ebc539869",
            producer=None,
            record="evidence/g",
            manifest_declared="ebc539869",
            manifest_full="e" * 40,
            full=None,
            producer_present=None,
            record_present=None,
            ancestor_of_head=None,
        )
        self.assertEqual(pr._fetch_target(row), "e" * 40)
        short = pr.PinFacts(
            generator="G",
            declared="ebc539869",
            producer=None,
            record="evidence/g",
            manifest_declared="ebc539869",
            manifest_full="not-a-sha",
            full=None,
            producer_present=None,
            record_present=None,
            ancestor_of_head=None,
        )
        self.assertIsNone(pr._fetch_target(short))

    def test_malformed_manifest_exits_two(self) -> None:
        self.manifest.write_text("not json", encoding="utf-8")
        code, _, err = self._run()
        self.assertEqual(code, 2)
        self.assertIn("not valid JSON", err)

    def test_duplicate_manifest_generator_is_refused(self) -> None:
        _manifest(
            self.manifest,
            [
                {"generator": "G1", "declared": self.good, "full": self.good},
                {"generator": "G1", "declared": self.good, "full": self.good},
            ],
        )
        with self.assertRaises(pr.ManifestError):
            pr.load_manifest(self.manifest)


class LazyFetchGuard(unittest.TestCase):
    def test_read_queries_disable_lazy_fetch(self) -> None:
        with mock.patch.object(pr.subprocess, "run") as run:
            run.return_value = subprocess.CompletedProcess([], 0, "", "")
            pr._resolve(Path("."), "HEAD")
        self.assertEqual(
            run.call_args.kwargs["env"].get("GIT_NO_LAZY_FETCH"), "1"
        )

    def test_explicit_fetch_does_not_disable_fetch(self) -> None:
        with mock.patch.object(pr.subprocess, "run") as run:
            run.return_value = subprocess.CompletedProcess([], 0, "", "")
            pr._fetch_one(Path("."), "origin", "a" * 40, 10)
        environment = run.call_args.kwargs.get("env") or {}
        self.assertNotEqual(environment.get("GIT_NO_LAZY_FETCH"), "1")


if __name__ == "__main__":
    unittest.main()
