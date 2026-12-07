#!/usr/bin/env python3
"""Synthetic suite for ``pair_contract_check.py``.

The gate exists because a split ``libssl.so.3`` paired with a libcrypto that
predated ``OPENSSL_RS_INTERNAL_1.0`` failed to load with
``undefined symbol: openssl_rs_init_crypto``.  The cases below feed the pure
``evaluate``/``check_fingerprints`` paths and never read a built DSO; the
missing-artifact case asserts exit 2 rather than a pass.

Run by name:

    python3 -m unittest forensics.tools.tests.test_pair_contract_check -v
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
import pair_contract_check as pcc  # noqa: E402

INTERNAL = pcc.INTERNAL_VERSION


def _data(requirements=(), exports=(), missing=()) -> dict:
    return {
        "requirements": set(requirements),
        "crypto_exports": set(exports),
        "missing": list(missing),
    }


def _manifest(root: Path, name: str, fingerprint: str) -> Path:
    path = root / name
    path.write_text(json.dumps({"fingerprint": fingerprint}), encoding="utf-8")
    return path


class PairContractCheck(unittest.TestCase):
    def test_evaluate_passes_when_every_requirement_is_provided(self) -> None:
        self.assertEqual(pcc.evaluate(_data()), [])

    def test_evaluate_names_a_missing_internal_symbol(self) -> None:
        findings = pcc.evaluate(
            _data(missing=[("openssl_rs_init_crypto", INTERNAL)])
        )
        self.assertEqual(len(findings), 1)
        self.assertIn("openssl_rs_init_crypto", findings[0])
        self.assertIn("internal node", findings[0])

    def test_control_fires(self) -> None:
        # A provided internal requirement is removed from a filtered set; the
        # check must refuse it.  Asserting the control here makes a broken
        # control fail the suite.
        data = _data(
            requirements=[
                ("openssl_rs_init_crypto", INTERNAL),
                ("other", "OPENSSL_3.0.0"),
            ],
            exports=[
                ("openssl_rs_init_crypto", INTERNAL),
                ("other", "OPENSSL_3.0.0"),
            ],
        )
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(pcc.negative_control(data), 0)

    def test_control_refuses_vacuously(self) -> None:
        # Nothing required is provided: the control cannot distinguish an
        # omission, so it must report NOT_RUN (2), never a pass.
        data = _data(
            requirements=[("needed", INTERNAL)],
            exports=[("different", INTERNAL)],
        )
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(pcc.negative_control(data), 2)

    def test_fingerprints_agree(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ssl = _manifest(root, "ssl.json", "abc123")
            crypto = _manifest(root, "crypto.json", "abc123")
            code, _ = pcc.check_fingerprints(str(ssl), str(crypto))
        self.assertEqual(code, 0)

    def test_fingerprints_mismatch_are_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ssl = _manifest(root, "ssl.json", "abc123")
            crypto = _manifest(root, "crypto.json", "def456")
            code, message = pcc.check_fingerprints(str(ssl), str(crypto))
        self.assertEqual(code, 1)
        self.assertIn("mismatch", message)

    def test_one_sided_fingerprint_is_not_run(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ssl = _manifest(Path(tmp), "ssl.json", "abc123")
            code, message = pcc.check_fingerprints(str(ssl), None)
        self.assertEqual(code, 2)
        self.assertIn("NOT_RUN", message)

    def test_missing_manifest_is_not_run(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            present = _manifest(Path(tmp), "ssl.json", "abc123")
            code, message = pcc.check_fingerprints(
                str(present), str(Path(tmp) / "absent.json")
            )
        self.assertEqual(code, 2)
        self.assertIn("NOT_RUN", message)

    def test_missing_artifact_is_not_run_exit_two(self) -> None:
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = pcc.main(
                [
                    "--libssl",
                    "/nonexistent/libssl.so.3",
                    "--libcrypto",
                    "/nonexistent/libcrypto.so.3",
                ]
            )
        self.assertEqual(code, 2)
        self.assertIn("NOT_RUN", out.getvalue())


if __name__ == "__main__":
    unittest.main()
