#!/usr/bin/env python3
"""Synthetic suite for ``split_artifact_check.py``.

The gate turns five hand-measured link properties of the split libssl into a
check that runs every time.  It exists because a relink can reintroduce a
cryptographic body, and ``--allow-multiple-definition`` hides that duplication.
The cases below feed ``evaluate``/``_apply_scope``/``_derive_watched`` synthetic
data; no ELF artifact is read and the missing-artifact path asserts exit 2.

Run by name:

    python3 -m unittest forensics.tools.tests.test_split_artifact_check -v
"""

from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))
import split_artifact_check as sac  # noqa: E402


def _data(**overrides) -> dict:
    data = {
        "needed": ["libcrypto.so.3", "libc.so.6"],
        "unresolved": [],
        "undefined_total": 3,
        "resolved_libcrypto": 2,
        "resolved_system": 1,
        "weak_skipped": 0,
        "unlocated_dependencies": [],
        "watched_total": 10,
        "watched_patterns": [],
        "watched_defined": [],
        "libssl_exports": 603,
        "authority_ssl": 603,
        "missing": [],
        "extra": [],
        "duplicate_count": 0,
        "duplicate_top10": [],
    }
    data.update(overrides)
    return data


def _statuses(results: list[dict]) -> dict[str, str]:
    return {result["id"]: result["status"] for result in results}


class SplitArtifactCheck(unittest.TestCase):
    def test_all_five_assertions_pass_on_a_clean_split(self) -> None:
        statuses = _statuses(sac.evaluate(_data()))
        self.assertEqual(set(statuses.values()), {"PASS"})
        self.assertEqual(len(statuses), 5)

    def test_every_violation_fails_its_assertion(self) -> None:
        statuses = _statuses(
            sac.evaluate(
                _data(
                    needed=["libc.so.6"],
                    unresolved=["missing@OPENSSL_3.0.0"],
                    watched_defined=["SHA256_Init"],
                    missing=["absent_sym"],
                    extra=["extra_sym"],
                    duplicate_count=2,
                    duplicate_top10=["SHA256_Init", "AES_encrypt"],
                )
            )
        )
        self.assertEqual(set(statuses.values()), {"FAIL"})

    def test_regression_duplicate_and_crypto_body_fail(self) -> None:
        # The exact class `--allow-multiple-definition` hides: libssl defines a
        # crypto implementation libcrypto also exports.
        statuses = _statuses(
            sac.evaluate(
                _data(
                    watched_defined=["SHA256_Init"],
                    duplicate_count=1,
                    duplicate_top10=["SHA256_Init"],
                )
            )
        )
        self.assertEqual(statuses["no-crypto-implementation"], "FAIL")
        self.assertEqual(statuses["no-duplicate-definitions"], "FAIL")
        self.assertEqual(statuses["needed-libcrypto"], "PASS")

    def test_monolithic_control_defers_split_only_assertions(self) -> None:
        # The documented control: a monolithic pair is expected to violate the
        # two split-only properties, so scoping must report NOT_RUN, not PASS.
        results = sac.evaluate(
            _data(
                watched_defined=["SHA256_Init"],
                duplicate_count=1,
                duplicate_top10=["SHA256_Init"],
            )
        )
        sac._apply_scope(results, "monolithic")
        statuses = _statuses(results)
        self.assertEqual(statuses["no-crypto-implementation"], "NOT_RUN")
        self.assertEqual(statuses["no-duplicate-definitions"], "NOT_RUN")
        self.assertEqual(statuses["needed-libcrypto"], "PASS")
        self.assertNotIn("FAIL", statuses.values())

    def test_watched_set_is_derived_from_the_authority_list(self) -> None:
        # Derived, not hand-listed: a new authority export matching a pattern is
        # watched automatically.
        watched, patterns = sac._derive_watched(
            {"SHA256_Init", "AES_encrypt", "BN_new", "EC_POINT_add", "plain"}
        )
        self.assertEqual(
            watched, {"SHA256_Init", "AES_encrypt", "BN_new", "EC_POINT_add"}
        )
        self.assertNotIn("plain", watched)
        self.assertEqual(len(patterns), len(sac.WATCH_PATTERNS))

    def test_identity_manifest_loads(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            manifest = Path(tmp) / "IDENTITY.json"
            manifest.write_text(json.dumps({"sha256": "a" * 64}), encoding="utf-8")
            self.assertEqual(sac._load_identity(manifest)["sha256"], "a" * 64)

    def test_missing_identity_manifest_is_cannot_run(self) -> None:
        with self.assertRaises(sac.CannotRun):
            sac._load_identity(Path("/nonexistent/IDENTITY.json"))

    def test_malformed_identity_manifest_is_cannot_run(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            manifest = Path(tmp) / "IDENTITY.json"
            manifest.write_text(json.dumps({"other": 1}), encoding="utf-8")
            with self.assertRaises(sac.CannotRun):
                sac._load_identity(manifest)

    def test_missing_artifact_is_not_run_exit_two(self) -> None:
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = sac.main(
                [
                    "--libssl",
                    "/nonexistent/libssl.so.3",
                    "--libcrypto",
                    "/nonexistent/libcrypto.so.3",
                    "--authority",
                    "/nonexistent/authority",
                ]
            )
        self.assertEqual(code, 2)
        self.assertIn("NOT_RUN", out.getvalue())


if __name__ == "__main__":
    unittest.main()
