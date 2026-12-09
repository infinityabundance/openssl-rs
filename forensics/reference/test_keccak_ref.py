"""Known-answer and property tests for the independent Keccak / SHA-3 / SHAKE model.

The model under test is :mod:`forensics.reference.keccak_ref`, which derives the
Keccak-f[1600] round constants from the FIPS 202 LFSR and the rho offsets from
the lane tour.  These tests check that model against standard known-answer
vectors, verify the sponge's prefix/variable-length behaviour, prove that a
perturbed round constant changes the outputs (mutation sensitivity), and cross
check the *rate* and *domain-separation* values the Rust crate uses.

These tests validate the *spec model and its outputs only*.  They do not build
or run the Rust crate, so they say nothing about the Rust implementation's
correctness, constant-time behaviour, or a Rust<->model differential.

Run from the repository root:

    python3 -m unittest forensics.reference.test_keccak_ref -v

SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import os
import re
import unittest
from pathlib import Path

from forensics.reference import keccak_ref as K
from forensics.reference.primitive_constants_ref import sha3_rc, sha3_rot_offsets

REPO_ROOT = Path(__file__).resolve().parents[2]
LEGACY_SHA3_RS = REPO_ROOT / "src" / "evp" / "legacy_sha3.rs"
SHA3_RS = REPO_ROOT / "src" / "digest" / "sha3.rs"

# Standard FIPS 202 known-answer vectors (hex of the digest bytes).
KAT_SHA3_256_EMPTY = (
    "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
)
KAT_SHA3_256_ABC = (
    "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
)
KAT_SHA3_512_EMPTY = (
    "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a6"
    "15b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26"
)
KAT_SHAKE128_EMPTY_32 = (
    "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26"
)
KAT_SHAKE256_EMPTY_32 = (
    "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"
)

# The RHO table from FIPS 202 Table 2, in standard [y][x] presentation.
FIPS202_RHO_YX = [
    [0, 1, 62, 28, 27],
    [36, 44, 6, 55, 20],
    [3, 10, 43, 25, 39],
    [41, 45, 15, 21, 8],
    [18, 2, 61, 56, 14],
]

# A stable, machine-readable KAT source used only on a best-effort basis.
NIST_STYLE_KAT_URL = (
    "https://raw.githubusercontent.com/XKCP/XKCP/master/"
    "tests/TestVectors/ShortMsgKAT_SHA3-256.txt"
)


def _fetch_first_kat(url: str):
    """Best-effort fetch of the first byte-aligned SHA-3 message/digest pair.

    Returns ``(message_bytes, digest_hex)`` on success, else ``None``.  Network
    access is treated as optional: an offline run marks these extra vectors
    UNVERIFIED rather than failing (the standard KATs above are authoritative).
    The file's ``Len`` is a *bit* length; ``Len = 0`` is the empty message.
    """
    if os.environ.get("OPENSSL_RS_OFFLINE"):
        return None
    try:
        import urllib.error
        import urllib.request

        try:
            with urllib.request.urlopen(url, timeout=4) as response:
                text = response.read().decode("ascii", "replace")
        except urllib.error.HTTPError as exc:
            exc.close()
            return None
    except Exception:
        return None

    length_bits = None
    msg_hex = None
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("Len ="):
            if length_bits is not None and msg_hex is not None:
                break
            length_bits = int(line.split("=", 1)[1].strip())
            msg_hex = None
            continue
        if line.startswith("Msg =") and length_bits is not None:
            msg_hex = line.split("=", 1)[1].strip()
            continue
        if line.startswith("MD =") and length_bits is not None and msg_hex is not None:
            if length_bits % 8:
                # Only byte-aligned messages are compared here.
                return None
            nbytes = length_bits // 8
            raw = bytes.fromhex(msg_hex)
            message = raw[:nbytes] if nbytes else b""
            return message, line.split("=", 1)[1].strip().lower()
    return None


class KeccakReferenceTest(unittest.TestCase):
    def test_round_constants_are_lfsr_derived(self):
        """The 24 RC values must equal an independent LFSR re-derivation."""
        self.assertEqual(len(K.ROUND_CONSTANTS), 24)
        self.assertEqual(K.ROUND_CONSTANTS, sha3_rc())
        # spot checks against FIPS 202 Algorithm 6
        self.assertEqual(K.ROUND_CONSTANTS[0], 0x0000000000000001)
        self.assertEqual(K.ROUND_CONSTANTS[1], 0x0000000000008082)
        self.assertEqual(K.ROUND_CONSTANTS[23], 0x8000000080008008)

    def test_rho_offsets_match_fips202(self):
        self.assertEqual(K._RHO_YX, sha3_rot_offsets())
        self.assertEqual(K._RHO_YX, FIPS202_RHO_YX)

    def test_rate_and_domain_separation(self):
        self.assertEqual(K.rate_bytes(256), 136)
        self.assertEqual(K.rate_bytes(384), 104)
        self.assertEqual(K.rate_bytes(512), 72)
        self.assertEqual(K.rate_bytes(128), 168)
        self.assertEqual(K.PARAMETERS["SHA3-256"], (136, 0x06))
        self.assertEqual(K.PARAMETERS["SHA3-384"], (104, 0x06))
        self.assertEqual(K.PARAMETERS["SHA3-512"], (72, 0x06))
        self.assertEqual(K.PARAMETERS["SHAKE128"], (168, 0x1F))
        self.assertEqual(K.PARAMETERS["SHAKE256"], (136, 0x1F))

    def test_sha3_256_empty_kat(self):
        self.assertEqual(K.sha3_256(b"").hex(), KAT_SHA3_256_EMPTY)

    def test_sha3_256_abc_kat(self):
        self.assertEqual(K.sha3_256(b"abc").hex(), KAT_SHA3_256_ABC)

    def test_sha3_384_abc_kat(self):
        # FIPS 202 example value for SHA3-384("abc").
        expected = (
            "ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596"
            "da7cf0e49be4b298d88cea927ac7f539f1edf228376d25"
        )
        self.assertEqual(K.sha3_384(b"abc").hex(), expected)

    def test_sha3_512_empty_kat(self):
        self.assertEqual(K.sha3_512(b"").hex(), KAT_SHA3_512_EMPTY)

    def test_shake128_empty_kat(self):
        self.assertEqual(K.shake128(b"", 32).hex(), KAT_SHAKE128_EMPTY_32)

    def test_shake256_empty_kat(self):
        self.assertEqual(K.shake256(b"", 32).hex(), KAT_SHAKE256_EMPTY_32)

    def test_shake_prefix_consistency(self):
        """A short SHAKE output must prefix a longer one (both XOFs)."""
        for name, fn in (("SHAKE128", K.shake128), ("SHAKE256", K.shake256)):
            short = fn(b"", 32)
            long = fn(b"", 64)
            with self.subTest(xof=name):
                self.assertEqual(long[:32], short)
            # an arbitrary longer output, across a rate boundary
            rate = K.PARAMETERS[name][0]
            longer = fn(b"", rate + 37)
            self.assertEqual(longer[:64], long)

    def test_shake_variable_length(self):
        """Outputs for several lengths are prefixes of one another."""
        for name, fn in (("SHAKE128", K.shake128), ("SHAKE256", K.shake256)):
            lengths = [0, 1, 7, 8, 31, 32, 33, 64, 167, 168, 169, 200]
            blobs = {n: fn(b"the quick brown fox", n) for n in lengths}
            for small, large in zip(lengths, lengths[1:]):
                with self.subTest(xof=name, small=small, large=large):
                    self.assertEqual(blobs[large][:small], blobs[small])
                    self.assertEqual(len(blobs[large]), large)

    def test_mutation_control(self):
        """Flipping one derived round constant must break the KATs, then restore."""
        saved = list(K.ROUND_CONSTANTS)
        mutated = list(saved)
        mutated[0] ^= 0x0000000000000001
        self.assertNotEqual(mutated[0], saved[0])
        try:
            K.ROUND_CONSTANTS[0] = mutated[0]
            self.assertNotEqual(K.sha3_256(b"").hex(), KAT_SHA3_256_EMPTY)
            self.assertNotEqual(K.sha3_256(b"abc").hex(), KAT_SHA3_256_ABC)
            self.assertNotEqual(K.shake128(b"", 32).hex(), KAT_SHAKE128_EMPTY_32)
        finally:
            K.ROUND_CONSTANTS[0] = saved[0]
        # after restore the KATs pass again
        self.assertEqual(K.sha3_256(b"").hex(), KAT_SHA3_256_EMPTY)

    def test_rust_rate_is_computed_not_literal(self):
        """The Rust rate is the ``(1600 - bitlen*2)/8`` expression, not a literal."""
        if not LEGACY_SHA3_RS.is_file():
            self.skipTest(f"{LEGACY_SHA3_RS} not present")
        text = LEGACY_SHA3_RS.read_text(encoding="utf-8")
        for name, security_bits in (
            ("SHA3_256_CBLOCK", 256),
            ("SHA3_384_CBLOCK", 384),
            ("SHA3_512_CBLOCK", 512),
            ("SHAKE128_CBLOCK", 128),
            ("SHAKE256_CBLOCK", 256),
        ):
            match = re.search(
                rf"const\s+{name}\s*:\s*c_int\s*=\s*\(\s*KECCAK1600_WIDTH"
                rf"\s*-\s*(\d+)\s*\*\s*2\s*\)\s*/\s*8\s*;",
                text,
            )
            self.assertIsNotNone(match, f"{name} is not the computed expression")
            self.assertEqual(int(match.group(1)), security_bits, name)
            self.assertEqual(
                (1600 - int(match.group(1)) * 2) // 8,
                K.rate_bytes(security_bits),
                name,
            )

    def test_rust_domain_separation_bytes(self):
        """The Rust constants must be 0x06 (SHA-3) and 0x1f (SHAKE)."""
        if not LEGACY_SHA3_RS.is_file():
            self.skipTest(f"{LEGACY_SHA3_RS} not present")
        text = LEGACY_SHA3_RS.read_text(encoding="utf-8")
        sha3_pad = re.search(r"const\s+SHA3_PAD\s*:\s*u8\s*=\s*(0x[0-9A-Fa-f]+)\s*;", text)
        shake_pad = re.search(
            r"const\s+SHAKE_PAD\s*:\s*u8\s*=\s*(0x[0-9A-Fa-f]+)\s*;", text
        )
        self.assertIsNotNone(sha3_pad, "SHA3_PAD not found")
        self.assertIsNotNone(shake_pad, "SHAKE_PAD not found")
        self.assertEqual(int(sha3_pad.group(1), 16), 0x06)
        self.assertEqual(int(shake_pad.group(1), 16), 0x1F)
        self.assertEqual(K.PARAMETERS["SHA3-256"][1], 0x06)
        self.assertEqual(K.PARAMETERS["SHAKE128"][1], 0x1F)

    def test_nist_style_extra_vector_best_effort(self):
        """Best-effort extra KAT; UNVERIFIED (skipped) when not retrievable."""
        pair = _fetch_first_kat(NIST_STYLE_KAT_URL)
        if pair is None:
            self.skipTest(
                "UNVERIFIED: NIST-style FIPS 202 short-message KAT not retrieved "
                "(offline); the standard vectors above are authoritative"
            )
        message, digest = pair
        self.assertEqual(K.sha3_256(message).hex(), digest)


if __name__ == "__main__":
    unittest.main()
