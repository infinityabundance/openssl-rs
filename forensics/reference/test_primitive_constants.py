"""Differential tests for independently derived primitive constants.

The tests parse the *literal* tables embedded in the Rust crate and compare them
elementwise against the specification-derived values in
:mod:`forensics.reference.primitive_constants_ref`.  A mismatch fails with the
index, expected value and actual value.  A table that the crate computes at run
time rather than tabulating is recorded as ``N/A: computed at runtime`` instead
of being compared.

These tests validate the *spec model and the constant identity only*.  They do
not build or run the Rust crate, and they say nothing about runtime behaviour,
constant-time discipline, or full primitive conformance.

Run from the repository root:

    python3 -m unittest forensics.reference.test_primitive_constants -v

SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

from forensics.reference import primitive_constants_ref as R

REPO_ROOT = Path(__file__).resolve().parents[2]
TABLES_RS = REPO_ROOT / "src" / "digest" / "tables.rs"
SHA2_RS = REPO_ROOT / "src" / "digest" / "sha2.rs"
SHA3_RS = REPO_ROOT / "src" / "digest" / "sha3.rs"

_HEX = re.compile(r"0x[0-9A-Fa-f_]+")


def _hex_values(body: str, source: str, name: str) -> list[int]:
    values = [int(token.replace("_", ""), 16) for token in _HEX.findall(body)]
    if not values:
        raise AssertionError(f"{source}: no hex values found for {name}")
    return values


def parse_hex_array(path: Path, name: str) -> list[int]:
    """Parse ``static|const <name>: [T; N] = [ 0x..., ... ];`` from ``path``."""
    text = path.read_text(encoding="utf-8")
    match = re.search(
        rf"(?:static|const)\s+{re.escape(name)}\s*:\s*\[[^\]]*\]\s*=\s*\[(.*?)\];",
        text,
        re.S,
    )
    if match is None:
        raise AssertionError(f"{path}: cannot find the {name} initialiser")
    return _hex_values(match.group(1), str(path), name)


def parse_sha256_h0() -> list[int]:
    text = SHA2_RS.read_text(encoding="utf-8")
    match = re.search(r"fn\s+sha256_init_words\s*\(\)[^{]*\{(.*?)\}", text, re.S)
    if match is None:
        raise AssertionError(f"{SHA2_RS}: cannot find fn sha256_init_words")
    return _hex_values(match.group(1), str(SHA2_RS), "sha256_init_words")


def parse_sha512_h0() -> list[int]:
    text = SHA2_RS.read_text(encoding="utf-8")
    # SHA-512's H0 is an inline array literal in SHA512_Init.  Several other
    # initialisers (SHA-224/384/512-224/512-256) also assign a literal here, so
    # the search is anchored to the SHA512_Init function before the array.
    match = re.search(
        r"fn\s+SHA512_Init\b.*?\(\*c\)\.h\s*=\s*\[(.*?)\];", text, re.S)
    if match is None:
        raise AssertionError(f"{SHA2_RS}: cannot find the SHA512_Init H0 literal")
    return _hex_values(match.group(1), str(SHA2_RS), "SHA512_Init H0")


def parse_rhotates() -> list[list[int]]:
    text = SHA3_RS.read_text(encoding="utf-8")
    match = re.search(
        r"const\s+RHOTATES\s*:\s*\[\[u32;\s*5\];\s*5\]\s*=\s*\[(.*?)\];",
        text,
        re.S,
    )
    if match is None:
        raise AssertionError(f"{SHA3_RS}: cannot find the RHOTATES initialiser")
    rows = re.findall(r"\[([^\[\]]*)\]", match.group(1))
    table: list[list[int]] = []
    for row in rows:
        table.append([int(v.strip(), 10) for v in row.split(",") if v.strip()])
    if len(table) != 5 or any(len(row) != 5 for row in table):
        raise AssertionError(f"{SHA3_RS}: RHOTATES is not a 5x5 table")
    return table


def flatten(table: list[list[int]]) -> list[int]:
    return [value for row in table for value in row]


class PrimitiveConstantsTest(unittest.TestCase):
    """Compare spec-derived constants against the crate's literal tables."""

    def assert_table_matches(self, label: str, expected: list[int],
                             actual: list[int]) -> None:
        mismatch = R.first_mismatch(expected, actual)
        if mismatch is not None:
            index, exp, act = mismatch
            self.fail(
                f"{label} MISMATCH at index {index}: "
                f"expected {exp!r}, actual {act!r} "
                f"(reference len={len(expected)}, crate len={len(actual)})"
            )

    # -- SHA-256 ---------------------------------------------------------

    def test_sha256_h0_match(self) -> None:
        self.assert_table_matches("SHA-256 H0", R.sha256_h0(), parse_sha256_h0())

    def test_sha256_k_match(self) -> None:
        self.assert_table_matches(
            "SHA-256 K", R.sha256_k(), parse_hex_array(TABLES_RS, "K256"))

    # -- SHA-512 ---------------------------------------------------------

    def test_sha512_h0_match(self) -> None:
        self.assert_table_matches("SHA-512 H0", R.sha512_h0(), parse_sha512_h0())

    def test_sha512_k_match(self) -> None:
        self.assert_table_matches(
            "SHA-512 K", R.sha512_k(), parse_hex_array(TABLES_RS, "K512"))

    # -- SHA-3 -----------------------------------------------------------
    #
    # The rate/capacity are NOT tabulated: SHA3_BLOCKSIZE(bitlen) is a `const fn`
    # computing (1600 - 2*bitlen)/8, so they are "N/A: computed at runtime" and
    # are not compared here.

    def test_sha3_rcon_match(self) -> None:
        if "IOTAS" not in SHA3_RS.read_text(encoding="utf-8"):
            self.skipTest("N/A: SHA-3 round constants are not tabulated")
        self.assert_table_matches(
            "SHA-3 RC", R.sha3_rc(), parse_hex_array(SHA3_RS, "IOTAS"))

    def test_sha3_rhotates_match(self) -> None:
        if "RHOTATES" not in SHA3_RS.read_text(encoding="utf-8"):
            self.skipTest("N/A: rotation offsets are not tabulated")
        self.assert_table_matches(
            "SHA-3 rho offsets", flatten(R.sha3_rot_offsets()),
            flatten(parse_rhotates()))

    # -- AES -------------------------------------------------------------
    #
    # The crate's portable rounds use xtime() with the 0x1B reduction rather than
    # MixColumns T-tables, so there is no MixColumns constant table to compare;
    # 0x1B is the GF(2^8) reduction polynomial already exercised by the S-box.

    def test_aes_sbox_match(self) -> None:
        if "AES_SBOX" not in TABLES_RS.read_text(encoding="utf-8"):
            self.skipTest("N/A: AES S-box is not tabulated")
        self.assert_table_matches(
            "AES S-box", R.aes_sbox(), parse_hex_array(TABLES_RS, "AES_SBOX"))

    def test_aes_inv_sbox_match(self) -> None:
        if "AES_INV_SBOX" not in TABLES_RS.read_text(encoding="utf-8"):
            self.skipTest("N/A: AES inverse S-box is not tabulated")
        self.assert_table_matches(
            "AES inverse S-box", R.aes_inv_sbox(),
            parse_hex_array(TABLES_RS, "AES_INV_SBOX"))

    def test_aes_rcon_match(self) -> None:
        if "AES_RCON" not in TABLES_RS.read_text(encoding="utf-8"):
            self.skipTest("N/A: AES Rcon is not tabulated")
        expected = [value << 24 for value in R.aes_rcon_bytes()]
        self.assert_table_matches(
            "AES Rcon", expected, parse_hex_array(TABLES_RS, "AES_RCON"))

    # -- Known-answer tests over the derived construction ----------------

    def test_sha2_known_answer(self) -> None:
        vectors = [
            ("SHA-256('abc')", R.sha256(b"abc"),
             "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
            ("SHA-256('')", R.sha256(b""),
             "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
            ("SHA-512('abc')", R.sha512(b"abc"),
             "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
             "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"),
        ]
        for label, got, want in vectors:
            with self.subTest(vector=label):
                self.assertEqual(got.hex(), want,
                                 f"{label}: derived construction disagrees with KAT")

    # -- Mutation controls ----------------------------------------------

    def test_mutation_controls(self) -> None:
        """Each independently generated table must be detected when perturbed."""
        tables = {
            "SHA-256 H0": R.sha256_h0(),
            "SHA-256 K": R.sha256_k(),
            "SHA-512 H0": R.sha512_h0(),
            "SHA-512 K": R.sha512_k(),
            "SHA-3 RC": R.sha3_rc(),
            "SHA-3 rho offsets": flatten(R.sha3_rot_offsets()),
            "AES S-box": R.aes_sbox(),
            "AES inverse S-box": R.aes_inv_sbox(),
            "AES Rcon": R.aes_rcon_bytes(),
        }
        for label, derived in tables.items():
            with self.subTest(table=label):
                self.assertIsNone(R.first_mismatch(derived, list(derived)),
                                  f"{label}: identical tables reported as unequal")
                index = len(derived) // 2
                mutated = list(derived)
                mutated[index] ^= 1
                detected = R.first_mismatch(mutated, derived)
                self.assertIsNotNone(
                    detected, f"{label}: mutation at {index} went undetected")
                self.assertEqual(detected[0], index,
                                 f"{label}: mutation reported at the wrong index")


if __name__ == "__main__":
    unittest.main()
