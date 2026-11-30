#!/usr/bin/env python3
"""Tests for forensics/tools/build_identity.py -- the `PFP-85` build-input identity.

Why these tests
---------------
The manifest is the cheap, fail-closed pre-filter in front of the reproducible
DSO digest.  Its whole value is that an identity which silently omits one input
would let a real source change through unnoticed, so the properties that make it
trustworthy are pinned here:

* the Merkle-style root is order-independent and changes when one digest or one
  path changes;
* the court-container rebase resolves ``/work/...`` onto the checkout, and an
  unresolvable or ambiguous suffix is a refusal rather than a guess;
* a synthetic cargo fixture derives exactly the declared inputs (the binary
  dep-info, ``cargo:rerun-if-changed=``/``cargo:rerun-if-env-changed=`` lines,
  the mandatory manifests) and a file named by two declarations is hashed once;
* a missing fingerprint, a missing build-script output, an empty dep-info and an
  absent manifest are each a named refusal -- never an empty "clean" set.

Every fixture is a fresh ``tempfile.mkdtemp`` tree; nothing is written inside the
real repository, so a test can never perturb the committed manifest.

Run directly (`python3 forensics/tools/tests/test_build_identity.py`) or with
`python3 -m unittest forensics.tools.tests.test_build_identity -v`.
"""

from __future__ import annotations

import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))

import build_identity  # noqa: E402


class RootTests(unittest.TestCase):
    """The Merkle root commits to every path and digest in the set."""

    def test_root_is_order_independent(self) -> None:
        one = [("b", "2"), ("a", "1")]
        other = [("a", "1"), ("b", "2")]
        self.assertEqual(build_identity._root(one), build_identity._root(other))

    def test_root_changes_with_one_digest(self) -> None:
        base = [("a", "1"), ("b", "2")]
        changed = [("a", "9"), ("b", "2")]
        self.assertNotEqual(build_identity._root(base), build_identity._root(changed))

    def test_root_changes_with_one_path(self) -> None:
        base = [("a", "1"), ("b", "2")]
        renamed = [("c", "1"), ("b", "2")]
        self.assertNotEqual(build_identity._root(base), build_identity._root(renamed))


class Fixture(unittest.TestCase):
    """A throwaway checkout under ``tempfile.mkdtemp``, never the real tree."""

    def setUp(self) -> None:
        self.root = Path(tempfile.mkdtemp(prefix="build-identity-"))
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        self.target = self.root / "target"

    def write(self, relative: str, text: str) -> Path:
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    def cargo(self, version: str = "0.0.52") -> None:
        self.write("Cargo.toml", f'[package]\nname = "openssl-rs"\nversion = "{version}"\n')
        self.write("Cargo.lock", "version = 3\n")
        self.write("build.rs", "fn main() {}\n")
        self.write("rust-toolchain.toml", '[toolchain]\nchannel = "1.98.1"\n')
        self.write("src/lib.rs", "pub fn marker() {}\n")
        self.write("config/abi.json", "{}\n")

    def families(self) -> None:
        """The two declared families F1/F4 added: index metadata and packaging."""
        self.write("forensics/repro/crates-index/registry/index/config.json", "{}\n")
        self.write(
            "forensics/repro/crates-index/registry/index/index.crates.io-1949cf8c6b5b557f/.cache/lo/om/loom",
            "loom\n",
        )
        self.write(
            "forensics/repro/PACKAGING-INPUTS.json",
            json.dumps({
                "entry_points": ["forensics/tools/packaging_entry.py"],
                "data_files": ["forensics/atlas/BUILD_RECORDS.json"],
            }),
        )
        # The entry point imports atlas_common; the closure must add it without
        # the declaration naming it.
        self.write("forensics/tools/packaging_entry.py", "from atlas_common import thing\n")
        self.write("forensics/tools/atlas_common.py", "thing = 1\n")
        self.write("forensics/atlas/BUILD_RECORDS.json", "{}\n")

    def dep_info(self) -> Path:
        path = self.target / "debug" / ".fingerprint" / "openssl-rs-fixture" / "dep-lib-openssl_rs"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"\x00src/lib.rs\x00")
        return path

    def build_output(self, *lines: str) -> Path:
        path = self.target / "debug" / "build" / "openssl-rs-fixture" / "output"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return path


class RebaseTests(Fixture):
    """Court-container paths are rebased only when the survivor is unambiguous."""

    def test_rebases_court_absolute_path(self) -> None:
        expected = self.write("docs/X.md", "x")
        self.assertEqual(build_identity._rebase(self.root, "/work/docs/X.md"), expected)

    def test_refuses_path_that_resolves_nowhere(self) -> None:
        with self.assertRaises(build_identity.Refusal) as caught:
            build_identity._rebase(self.root, "/work/docs/X.md")
        self.assertEqual(caught.exception.code, build_identity.BI_INPUT_UNREADABLE)

    def test_refuses_ambiguous_suffix(self) -> None:
        self.write("docs/X.md", "a")
        self.write("X.md", "b")
        with self.assertRaises(build_identity.Refusal) as caught:
            build_identity._rebase(self.root, "/work/docs/X.md")
        self.assertEqual(caught.exception.code, build_identity.BI_INPUT_UNREADABLE)

    def test_refuses_escaping_relative_path(self) -> None:
        with self.assertRaises(build_identity.Refusal) as caught:
            build_identity._rebase(self.root, "../outside.json")
        self.assertEqual(caught.exception.code, build_identity.BI_INPUT_UNREADABLE)


class DeriveTests(Fixture):
    """A synthetic cargo record yields exactly the declared inputs."""

    def setup_fixture(self) -> None:
        self.cargo()
        self.families()
        self.dep_info()
        self.build_output(
            "cargo:rerun-if-changed=/work/config/abi.json",
            "cargo:rerun-if-env-changed=OPENSSL_RS_COMPAT",
        )

    def test_derives_declared_inputs(self) -> None:
        self.setup_fixture()
        document = build_identity.derive(self.root, self.target, "debug")
        paths = {item["path"] for item in document["inputs"]}
        self.assertIn("config/abi.json", paths)
        self.assertIn("src/lib.rs", paths)
        self.assertIn("Cargo.lock", paths)
        self.assertIn("rust-toolchain.toml", paths)
        self.assertIn("<env:OPENSSL_RS_COMPAT>", paths)
        self.assertEqual(
            document["root"],
            build_identity._root([(i["path"], i["sha256"]) for i in document["inputs"]]),
        )

    def test_families_are_derived_and_rooted_separately(self) -> None:
        self.setup_fixture()
        document = build_identity.derive(self.root, self.target, "debug")
        families = {family["name"]: family for family in document["families"]}
        self.assertEqual(set(families), {"source", "cargo-index", "packaging"})
        # The source family root is the historical top-level root, unchanged.
        self.assertEqual(families["source"]["root"], document["root"])
        # The index is addressed by its CARGO_HOME position, not its repo path.
        index_paths = {entry["path"] for entry in families["cargo-index"]["inputs"]}
        self.assertIn("registry/index/config.json", index_paths)
        self.assertNotIn("registry/index/../..", index_paths)
        for entry in families["cargo-index"]["inputs"]:
            self.assertTrue((self.root / entry["repo_path"]).is_file())
        # Both address conventions are recorded: the CARGO_HOME position and the
        # tree as it sits under registry/index.
        self.assertEqual(
            families["cargo-index"]["tree_root"],
            build_identity._root([
                (entry["path"].removeprefix("registry/index/"), entry["sha256"])
                for entry in families["cargo-index"]["inputs"]
            ]),
        )
        # The import closure adds a module the declaration never named.
        packaging_paths = {entry["path"] for entry in families["packaging"]["inputs"]}
        self.assertIn("forensics/tools/atlas_common.py", packaging_paths)
        self.assertIn("forensics/tools/packaging_entry.py", packaging_paths)
        self.assertIn("forensics/repro/PACKAGING-INPUTS.json", packaging_paths)
        self.assertEqual(document["total_input_count"], sum(
            family["input_count"] for family in document["families"]
        ))
        self.assertEqual(document["manifest_root"], build_identity._root([
            (f"{family['name']}/{entry['path']}", entry["sha256"])
            for family in document["families"]
            for entry in family["inputs"]
        ]))

    def test_absent_cargo_index_family_is_refused(self) -> None:
        self.cargo()
        self.families()
        shutil.rmtree(self.root / "forensics/repro/crates-index")
        self.dep_info()
        self.build_output("cargo:rerun-if-changed=/work/config/abi.json")
        with self.assertRaises(build_identity.Refusal) as caught:
            build_identity.derive(self.root, self.target, "debug")
        self.assertEqual(caught.exception.code, build_identity.BI_FAMILY_MISSING)

    def test_absent_packaging_declaration_is_refused(self) -> None:
        self.cargo()
        self.families()
        (self.root / "forensics/repro/PACKAGING-INPUTS.json").unlink()
        self.dep_info()
        self.build_output("cargo:rerun-if-changed=/work/config/abi.json")
        with self.assertRaises(build_identity.Refusal) as caught:
            build_identity.derive(self.root, self.target, "debug")
        self.assertEqual(caught.exception.code, build_identity.BI_FAMILY_MISSING)

    def test_duplicate_declaration_is_hashed_once(self) -> None:
        self.cargo()
        self.families()
        self.dep_info()  # names src/lib.rs relatively
        self.build_output("cargo:rerun-if-changed=/work/src/lib.rs")  # same file, absolutely
        document = build_identity.derive(self.root, self.target, "debug")
        paths = [item["path"] for item in document["inputs"]]
        self.assertEqual(paths.count("src/lib.rs"), 1)

    def test_unresolvable_declared_input_is_refused(self) -> None:
        self.cargo()
        self.dep_info()
        self.build_output("cargo:rerun-if-changed=/work/nope/missing.json")
        with self.assertRaises(build_identity.Refusal) as caught:
            build_identity.derive(self.root, self.target, "debug")
        self.assertEqual(caught.exception.code, build_identity.BI_INPUT_UNREADABLE)

    def test_missing_fingerprint_is_refused(self) -> None:
        self.cargo()
        self.build_output("cargo:rerun-if-changed=/work/config/abi.json")
        with self.assertRaises(build_identity.Refusal) as caught:
            build_identity.derive(self.root, self.target, "debug")
        self.assertEqual(caught.exception.code, build_identity.BI_DEPINFO_MISSING)

    def test_missing_build_output_is_refused(self) -> None:
        self.cargo()
        self.dep_info()
        with self.assertRaises(build_identity.Refusal) as caught:
            build_identity.derive(self.root, self.target, "debug")
        self.assertEqual(caught.exception.code, build_identity.BI_BUILD_OUTPUT_MISSING)

    def test_empty_dep_info_is_refused(self) -> None:
        self.cargo()
        self.dep_info().write_bytes(b"")
        self.build_output("cargo:rerun-if-changed=/work/config/abi.json")
        with self.assertRaises(build_identity.Refusal) as caught:
            build_identity.derive(self.root, self.target, "debug")
        self.assertEqual(caught.exception.code, build_identity.BI_DEPINFO_MISSING)


class CheckTests(Fixture):
    """`check` refuses a tree without a manifest and detects one-input drift."""

    def test_absent_manifest_is_refused(self) -> None:
        self.cargo()
        refusals = build_identity.check(self.root, self.target, "debug")
        self.assertEqual(
            [refusal.code for refusal in refusals], [build_identity.BI_MANIFEST_MISSING]
        )

    def test_write_then_check_is_clean_and_drift_is_refused(self) -> None:
        self.cargo()
        self.families()
        self.dep_info()
        self.build_output(
            "cargo:rerun-if-changed=/work/config/abi.json",
            "cargo:rerun-if-env-changed=OPENSSL_RS_COMPAT",
        )
        build_identity.write(self.root, self.target, "debug")
        self.assertEqual(build_identity.check(self.root, self.target, "debug"), [])

        self.write("src/lib.rs", "pub fn changed() {}\n")
        refusals = build_identity.check(self.root, self.target, "debug")
        self.assertEqual([refusal.code for refusal in refusals], [build_identity.BI_ROOT_MISMATCH])

    def test_family_drift_is_refused(self) -> None:
        self.cargo()
        self.families()
        self.dep_info()
        self.build_output("cargo:rerun-if-changed=/work/config/abi.json")
        build_identity.write(self.root, self.target, "debug")
        self.write("forensics/atlas/BUILD_RECORDS.json", '{"changed": true}\n')
        refusals = build_identity.check(self.root, self.target, "debug")
        self.assertEqual([refusal.code for refusal in refusals], [build_identity.BI_FAMILY_DRIFT])
        self.assertIn("packaging", refusals[0].detail)

    def test_removed_family_is_refused(self) -> None:
        self.cargo()
        self.families()
        self.dep_info()
        self.build_output("cargo:rerun-if-changed=/work/config/abi.json")
        build_identity.write(self.root, self.target, "debug")
        shutil.rmtree(self.root / "forensics/repro/crates-index")
        refusals = build_identity.check(self.root, self.target, "debug")
        self.assertEqual([refusal.code for refusal in refusals], [build_identity.BI_FAMILY_MISSING])


if __name__ == "__main__":
    unittest.main()
