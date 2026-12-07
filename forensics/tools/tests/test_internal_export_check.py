#!/usr/bin/env python3
"""Synthetic suite for ``internal_export_check.py``.

The gate exists because a ``#[no_mangle]`` definition that is absent from
``OPENSSL_RS_INTERNAL_1.0`` is made LOCAL by the generated version script, so a
two-DSO link leaves libssl unresolved (``openssl_rs_err_set_error`` and
``openssl_rs_evp_pkey_q_keygen`` were found LOCAL by ``readelf`` this way).  The
static check needs no build, so its inputs are patched to synthetic source text
and authority sets; the real ``src/`` tree and the authority atlas are not read.

Run by name:

    python3 -m unittest forensics.tools.tests.test_internal_export_check -v
"""

from __future__ import annotations

import contextlib
import io
import sys
import unittest
from pathlib import Path
from unittest import mock

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))
import internal_export_check as iec  # noqa: E402

EMPTY_AUTHORITY = {"libcrypto": set(), "libssl": set()}

TEXTS = {
    "src/crypto_abi.rs": (
        'unsafe extern "C" {\n'
        "    pub(crate) unsafe fn foreign_sym(x: i32);\n"
        "}\n"
    ),
    "src/crypto/impl.rs": '#[no_mangle]\npub extern "C" fn foreign_sym() {}\n',
}


def _check(texts, exports, extra=frozenset()):
    with mock.patch.object(iec, "_source_texts", lambda: texts), mock.patch.object(
        iec, "_authority_symbols", lambda: EMPTY_AUTHORITY
    ), mock.patch.object(iec, "INTERNAL_EXPORTS", exports):
        return iec.check_static(extra)


class InternalExportCheck(unittest.TestCase):
    def test_side_classification(self) -> None:
        self.assertEqual(iec._side("src/crypto_abi.rs"), "shared")
        self.assertEqual(iec._side("src/ssl/statem.rs"), "ssl")
        self.assertEqual(iec._side("src/apps/main.rs"), "ssl")
        self.assertEqual(iec._side("src/evp/pkey.rs"), "crypto")

    def test_foreign_decls_are_brace_scoped(self) -> None:
        text = (
            'unsafe extern "C" {\n'
            "    pub(crate) unsafe fn declared_helper(x: i32);\n"
            "}\n"
            "pub(crate) unsafe fn local_helper() {}\n"
        )
        self.assertEqual(iec._crypto_abi_foreign_decls({"src/crypto_abi.rs": text}),
                         {"declared_helper"})

    def test_definitions_read_all_export_forms(self) -> None:
        texts = {
            "src/a.rs": (
                '#[no_mangle]\npub extern "C" fn plain() {}\n'
                '#[export_name = "renamed"]\npub fn inner() {}\n'
                "#[no_mangle]\npub static mut FLAG: u8 = 0;\n"
            )
        }
        defs = iec._definitions(texts)
        self.assertIn("plain", defs)
        self.assertIn("renamed", defs)
        self.assertIn("FLAG", defs)

    def test_static_pass_when_foreign_symbol_is_declared(self) -> None:
        findings, _counts = _check(
            TEXTS, {"libcrypto": {"foreign_sym"}, "libssl": set()}
        )
        self.assertEqual(findings, [])

    def test_declared_but_undefined_symbol_is_a_finding(self) -> None:
        findings, _counts = _check(
            {"src/empty.rs": ""}, {"libcrypto": {"ghost_sym"}, "libssl": set()}
        )
        self.assertTrue(any("ghost_sym" in finding for finding in findings))
        self.assertTrue(any("no #[no_mangle]" in finding for finding in findings))

    def test_control_injected_foreign_declaration_fires(self) -> None:
        # Mirrors --negative-control: a real crypto-only definition injected as a
        # foreign call must be refused when it is absent from the node.
        texts = {
            "src/crypto_abi.rs": "",
            "src/crypto/impl.rs": '#[no_mangle]\npub extern "C" fn injected_sym() {}\n',
        }
        baseline, _ = _check(texts, {"libcrypto": set(), "libssl": set()})
        self.assertEqual(baseline, [])
        findings, _ = _check(
            texts,
            {"libcrypto": set(), "libssl": set()},
            frozenset({"injected_sym"}),
        )
        self.assertTrue(any("injected_sym" in finding for finding in findings))
        self.assertTrue(
            any("OPENSSL_RS_INTERNAL_1.0" in finding for finding in findings)
        )

    def test_declaration_of_an_authority_symbol_is_a_finding(self) -> None:
        authority = {"libcrypto": {"authority_sym"}, "libssl": set()}
        with mock.patch.object(iec, "_source_texts", lambda: {}), mock.patch.object(
            iec, "_authority_symbols", lambda: authority
        ), mock.patch.object(
            iec, "INTERNAL_EXPORTS", {"libcrypto": {"authority_sym"}, "libssl": set()}
        ):
            findings, _ = iec.check_static()
        self.assertTrue(any("authority symbol" in finding for finding in findings))

    def test_missing_static_input_is_not_run_exit_two(self) -> None:
        def missing():
            raise FileNotFoundError("synthetic missing src tree")

        with mock.patch.object(iec, "_source_texts", missing):
            with contextlib.redirect_stdout(io.StringIO()) as out:
                code = iec.main([])
        self.assertEqual(code, 2)
        self.assertIn("NOT_RUN", out.getvalue())


if __name__ == "__main__":
    unittest.main()
