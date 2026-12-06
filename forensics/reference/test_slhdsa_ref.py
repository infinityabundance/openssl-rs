"""Differential and property tests for the independent SLH-DSA reference model.

Standard-library ``unittest`` only.  These tests validate the *reference model*
and the *identity of the structural constants embedded in the Rust crate*; they
do not build, run, or otherwise exercise the Rust code.

Run from the repository root:

    python3 -m unittest forensics.reference.test_slhdsa_ref -v

What is checked
---------------
* ADRS field offsets/lengths and the seven type constants parsed from
  ``src/slh_dsa/adrs.rs`` agree with the reference model, including the two
  aliases the crate implements (``set_tree_height`` == ``set_chain_address`` at
  offset 24, ``set_tree_index`` == ``set_hash_address`` at offset 28).
* ADRS domain isolation: switching the type clears the whole type-specific
  region (as the Rust ``set_type_and_clear`` does); the model *detects* the
  contamination that a non-clearing type change would cause, and the unused high
  half of the tree field is flagged when stale.
* WOTS+ / FORS / hypertree geometry computed from the FIPS 205 closed forms
  agrees with the source constants for all twelve parameter sets.
* The derived size formulas reproduce every declared ``pk_len`` / ``sig_len``.

Mutation controls flip a defining parameter and confirm the model's outputs
change, so a vacuous comparator cannot pass.

SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

from forensics.reference import slhdsa_ref as R

REPO_ROOT = Path(__file__).resolve().parents[2]
PARAMS_RS = REPO_ROOT / "src" / "slh_dsa" / "params.rs"
ADRS_RS = REPO_ROOT / "src" / "slh_dsa" / "adrs.rs"
WOTS_RS = REPO_ROOT / "src" / "slh_dsa" / "wots.rs"


# ---------------------------------------------------------------------------
# Source parsers
# ---------------------------------------------------------------------------

def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _param_field(body: str, name: str) -> int:
    m = re.search(rf"\b{re.escape(name)}:\s*(\d+)", body)
    if m is None:
        raise AssertionError(f"params.rs: missing numeric field {name!r} in row")
    return int(m.group(1))


def parse_param_sets() -> list[dict]:
    """Parse the twelve named ``SlhDsaParams`` rows (skip the NULL terminator)."""
    text = _read(PARAMS_RS)
    rows: list[dict] = []
    for m in re.finditer(r"SlhDsaParams\s*\{(.*?)\}\s*,", text, re.S):
        body = m.group(1)
        name_m = re.search(r'c"([^"]+)"', body)
        if name_m is None:
            continue  # the { NULL } terminator
        rows.append(
            {
                "name": name_m.group(1),
                "n": _param_field(body, "n"),
                "h": _param_field(body, "h"),
                "d": _param_field(body, "d"),
                "hm": _param_field(body, "hm"),
                "a": _param_field(body, "a"),
                "k": _param_field(body, "k"),
                "m": _param_field(body, "m"),
                "security_category": _param_field(body, "security_category"),
                "pk_len": _param_field(body, "pk_len"),
                "sig_len": _param_field(body, "sig_len"),
            }
        )
    if len(rows) != 12:
        raise AssertionError(f"params.rs: expected 12 parameter sets, parsed {len(rows)}")
    return rows


def _usize_const(text: str, name: str) -> int:
    m = re.search(rf"{re.escape(name)}:\s*usize\s*=\s*(\d+)", text)
    if m is None:
        raise AssertionError(f"adrs.rs: missing usize constant {name!r}")
    return int(m.group(1))


def parse_adrs_constants() -> dict:
    text = _read(ADRS_RS)
    offsets = {
        "SIZE": _usize_const(text, "SLH_ADRS_SIZE"),
        "OFF_LAYER": _usize_const(text, "SLH_ADRS_OFF_LAYER_ADR"),
        "OFF_TREE": _usize_const(text, "SLH_ADRS_OFF_TREE_ADR"),
        "OFF_TYPE": _usize_const(text, "SLH_ADRS_OFF_TYPE"),
        "OFF_KEYPAIR": _usize_const(text, "SLH_ADRS_OFF_KEYPAIR_ADDR"),
        "OFF_CHAIN": _usize_const(text, "SLH_ADRS_OFF_CHAIN_ADDR"),
        "OFF_HASH": _usize_const(text, "SLH_ADRS_OFF_HASH_ADDR"),
        "SIZE_TYPE": _usize_const(text, "SLH_ADRS_SIZE_TYPE"),
        "SIZE_KEYPAIR": _usize_const(text, "SLH_ADRS_SIZE_KEYPAIR_ADDR"),
    }
    # SLH_ADRS_SIZE_TYPECLEAR is defined as an expression, not a literal:
    #   SLH_ADRS_SIZE - (SLH_ADRS_OFF_TYPE + SLH_ADRS_SIZE_TYPE)
    if "SLH_ADRS_SIZE - (SLH_ADRS_OFF_TYPE + SLH_ADRS_SIZE_TYPE)" not in text:
        raise AssertionError("adrs.rs: TYPECLEAR expression changed; update the parser")
    offsets["SIZE_TYPECLEAR"] = offsets["SIZE"] - (
        offsets["OFF_TYPE"] + offsets["SIZE_TYPE"]
    )
    types = {
        name: int(val)
        for name, val in re.findall(
            r"SLH_ADRS_TYPE_([A-Z_]+):\s*u32\s*=\s*(\d+)", text
        )
    }
    # The two aliases are wired in both the uncompressed (``slh_adrs_*``) and
    # compressed (``slh_adrsc_*``) method tables, i.e. two occurrences each.
    alias = {
        "tree_height_is_chain": len(
            re.findall(r"set_tree_height:\s*slh_adrs[c]?_set_chain_address", text)
        ),
        "tree_index_is_hash": len(
            re.findall(r"set_tree_index:\s*slh_adrs[c]?_set_hash_address", text)
        ),
    }
    return {"offsets": offsets, "types": types, "alias": alias}


def parse_wots_constants() -> dict:
    text = _read(WOTS_RS)
    return {
        "LOGW": _usize_const(text, "SLH_WOTS_LOGW"),
        "W": _usize_const(text, "SLH_WOTS_W"),
        "LEN2": _usize_const(text, "SLH_WOTS_LEN2"),
        # The crate's collapsed length functions, proven present in source.
        "len_expr_present": "2 * n + SLH_WOTS_LEN2" in text,
    }


# ---------------------------------------------------------------------------
# ADRS layout
# ---------------------------------------------------------------------------

class AdrsLayout(unittest.TestCase):
    def test_adrs_layout_matches_rust(self):
        src = parse_adrs_constants()
        off, types, alias = src["offsets"], src["types"], src["alias"]

        # Structural size and offsets.
        self.assertEqual(off["SIZE"], R.ADRS_SIZE, "SLH_ADRS_SIZE vs model ADRS_SIZE")
        self.assertEqual(off["OFF_LAYER"], R.LAYER_OFF)
        self.assertEqual(off["OFF_TREE"], R.TREE_OFF)
        self.assertEqual(off["OFF_TYPE"], R.TYPE_OFF)
        self.assertEqual(off["SIZE_TYPE"], R.TYPE_LEN)
        # Type-specific field offsets and lengths.
        self.assertEqual(off["OFF_KEYPAIR"], R.KEYPAIR_OFF)
        self.assertEqual(off["OFF_CHAIN"], R.CHAIN_OFF)
        self.assertEqual(off["OFF_HASH"], R.HASH_OFF)
        self.assertEqual(off["SIZE_KEYPAIR"], R.KEYPAIR_LEN)
        self.assertEqual(off["SIZE_TYPECLEAR"], R.ADRS_SIZE - R.KEYPAIR_OFF)

        # The type field must select exactly one of the seven domains.
        expected_types = {
            "WOTS_HASH": R.TYPE_WOTS_HASH,
            "WOTS_PK": R.TYPE_WOTS_PK,
            "TREE": R.TYPE_TREE,          # the brief's "hash_tree"
            "FORS_TREE": R.TYPE_FORS_TREE,
            "FORS_ROOTS": R.TYPE_FORS_ROOTS,
            "WOTS_PRF": R.TYPE_WOTS_PRF,
            "FORS_PRF": R.TYPE_FORS_PRF,
        }
        self.assertEqual(types, expected_types, "ADRS type constants")

        # The transform between the FIPS field names and the crate's aliases:
        # tree_height shares chain's offset (24); tree_index shares hash's (28).
        self.assertEqual(alias["tree_height_is_chain"], 2, "alias wiring")
        self.assertEqual(alias["tree_index_is_hash"], 2, "alias wiring")
        self.assertEqual(R.FIELD_LAYOUT["tree_height"], (R.CHAIN_OFF, R.CHAIN_LEN))
        self.assertEqual(R.FIELD_LAYOUT["tree_index"], (R.HASH_OFF, R.HASH_LEN))

        # The tree field is 12 bytes but the crate writes only its low 64 bits.
        self.assertEqual(R.TREE_LEN, 12)
        self.assertEqual(R.TREE_OFF + 4 + 8, R.TREE_OFF + R.TREE_LEN)


class AdrsDomainIsolation(unittest.TestCase):
    def test_clearing_type_change_isolates_domains(self):
        # This is the Rust set_type_and_clear behaviour: switching type zeroes
        # the whole 12-byte type-specific region.
        a = R.Adrs()
        a.set_type(R.TYPE_WOTS_HASH)
        a.set_field("keypair", 7)
        a.set_field("chain", 9)
        a.set_field("hash", 11)
        a.set_type(R.TYPE_TREE)  # clears bytes 20..32
        self.assertFalse(a.is_contaminated())
        self.assertEqual(a.stale_bytes(), [])
        self.assertEqual(a.get_field("tree_height"), 0)
        self.assertEqual(a.get_field("tree_index"), 0)
        self.assertEqual(a.buf[20:32], b"\x00" * 12)

    def test_nonclearing_type_change_is_flagged(self):
        # A bare type store would let stale bytes be reinterpreted: chain(24)
        # becomes tree_height(24) and hash(28) becomes tree_index(28); keypair
        # (20) becomes unused and is reported as a stale byte.
        b = R.Adrs()
        b.set_type(R.TYPE_WOTS_HASH)
        b.set_field("keypair", 7)
        b.set_field("chain", 9)
        b.set_field("hash", 11)
        b.set_type(R.TYPE_TREE, clear=False)
        self.assertTrue(b.is_contaminated(), "non-clearing switch must be flagged")
        # The keypair value 7 lives in the low byte of the 20..24 field; those
        # bytes are unused by TREE and must be reported as stale.
        stale = b.stale_bytes()
        self.assertTrue(stale, "stale keypair bytes must be reported")
        self.assertTrue(
            all(R.KEYPAIR_OFF <= o < R.KEYPAIR_OFF + R.KEYPAIR_LEN for o in stale),
            f"stale bytes outside the keypair field: {stale}",
        )
        self.assertEqual(
            b.buf[R.KEYPAIR_OFF:R.KEYPAIR_OFF + R.KEYPAIR_LEN],
            (7).to_bytes(R.KEYPAIR_LEN, "big"),
        )
        self.assertEqual(b.get_field("tree_height"), 9, "chain leaked into tree_height")
        self.assertEqual(b.get_field("tree_index"), 11, "hash leaked into tree_index")

    def test_type_selects_exactly_one_domain(self):
        a = R.Adrs()
        # A TREE address has no chain/hash/keypair domain.
        a.set_type(R.TYPE_TREE)
        for bad in ("keypair", "chain", "hash"):
            with self.assertRaises(ValueError):
                a.set_field(bad, 1)
            with self.assertRaises(ValueError):
                a.get_field(bad)
        # A WOTS_PK address uses only the keypair field.
        a.set_type(R.TYPE_WOTS_PK)
        a.set_field("keypair", 5)
        for bad in ("chain", "hash", "tree_height", "tree_index"):
            with self.assertRaises(ValueError):
                a.set_field(bad, 1)

    def test_tree_high_half_staleness(self):
        t = R.Adrs()
        t.set_type(R.TYPE_TREE)
        t.set_tree(0x1122334455667788)
        self.assertEqual(t.get_tree(), 0x1122334455667788)
        # Fresh (zeroed) high half is clean.
        self.assertEqual(t.tree_high_stale(), [])
        # The crate assumes the leading four tree bytes are zero; a reused
        # address with dirty high bytes is detected rather than silently kept.
        t.buf[R.TREE_OFF:R.TREE_OFF + 4] = b"\xde\xad\xbe\xef"
        self.assertEqual(t.tree_high_stale(), [4, 5, 6, 7])


# ---------------------------------------------------------------------------
# WOTS+ / FORS / hypertree geometry
# ---------------------------------------------------------------------------

class Geometry(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sets = parse_param_sets()
        cls.wots = parse_wots_constants()

    def test_wots_geometry(self):
        w = self.wots["W"]
        self.assertEqual(w, R.W_DEFAULT)
        self.assertEqual(R.lg(w), self.wots["LOGW"])
        self.assertTrue(self.wots["len_expr_present"], "source len = 2*n + LEN2")
        self.assertEqual(self.wots["LEN2"], 3)
        for s in self.sets:
            n = s["n"]
            src_len1 = 2 * n
            src_len2 = self.wots["LEN2"]
            src_len = src_len1 + src_len2
            self.assertEqual(
                R.wots_len1(n, w), src_len1,
                f"{s['name']}: len1 model != source 2n",
            )
            self.assertEqual(
                R.wots_len2(n, w), src_len2,
                f"{s['name']}: len2 model != source LEN2",
            )
            self.assertEqual(
                R.wots_len(n, w), src_len,
                f"{s['name']}: len model != source 2n+LEN2",
            )

    def test_wots_mutation_control(self):
        # Flipping w must change the formula output.
        n = 16
        self.assertEqual(R.wots_len(n, 16), 35)
        self.assertEqual(R.wots_len(n, 4), 68)
        self.assertNotEqual(R.wots_len(n, 16), R.wots_len(n, 4))
        self.assertNotEqual(R.wots_len1(n, 16), R.wots_len1(n, 4))

    def test_fors_and_hypertree_geometry(self):
        for s in self.sets:
            n, h, d, hm, a, k, m = (
                s["n"], s["h"], s["d"], s["hm"], s["a"], s["k"], s["m"],
            )
            # Hypertree: h divisible by d, per-layer height equals source hm.
            self.assertEqual(h % d, 0, f"{s['name']}: h % d != 0")
            self.assertEqual(
                R.hypertree_height(h, d), hm, f"{s['name']}: hm model != source"
            )
            # FORS: k trees of height a, 2^a leaves; index bits fit in m bytes.
            self.assertEqual(R.fors_leaves(a), 1 << a)
            self.assertEqual(R.fors_index_bits(k, a), k * a)
            self.assertLessEqual(
                R.fors_index_bits(k, a), 8 * m,
                f"{s['name']}: k*a bits exceed the m-byte digest",
            )
            # FORS signature portion and hypertree signature portion are
            # consistent with the full formula assembled in test_size_formulas.
            self.assertEqual(R.fors_sig_len(n, k, a), k * (a + 1) * n)

    def test_geometry_mutation_controls(self):
        # FORS leaves double per extra height level.
        self.assertEqual(R.fors_leaves(6) * 2, R.fors_leaves(7))
        # A layer count that does not divide h is rejected.
        with self.assertRaises(ValueError):
            R.hypertree_height(63, 5)
        # Changing d changes the per-layer height.
        self.assertNotEqual(R.hypertree_height(66, 22), R.hypertree_height(66, 11))


# ---------------------------------------------------------------------------
# Size formulas
# ---------------------------------------------------------------------------

class Sizes(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sets = parse_param_sets()

    def test_size_formulas(self):
        mismatches: list[str] = []
        for s in self.sets:
            n, h, d, a, k = s["n"], s["h"], s["d"], s["a"], s["k"]
            pk = R.pk_len(n)
            if pk != s["pk_len"]:
                mismatches.append(
                    f"{s['name']}: pk_len expected {s['pk_len']} actual {pk}"
                )
            sig = R.sig_len(n, h, d, a, k)
            if sig != s["sig_len"]:
                mismatches.append(
                    f"{s['name']}: sig_len expected {s['sig_len']} actual {sig}"
                )
            # sk = 4n.  params.rs does not declare an sk_len column; the model's
            # value is checked to equal 2n secret seed + 2n public key.
            self.assertEqual(R.sk_len(n), 4 * n)
            self.assertEqual(R.sk_len(n), 2 * R.pk_len(n))
        if mismatches:
            self.fail("size mismatches:\n" + "\n".join(mismatches))

    def test_size_mutation_control(self):
        s = self.sets[0]
        n, h, d, a, k = s["n"], s["h"], s["d"], s["a"], s["k"]
        base = R.sig_len(n, h, d, a, k)
        self.assertNotEqual(base, R.sig_len(n + 1, h, d, a, k))
        self.assertNotEqual(R.pk_len(n), R.pk_len(n + 1))

    def test_brief_formula_discrepancy_documented(self):
        # The task brief's literal expression was
        #   n + k*(a+1)*n + (h/d)*len*n + d*n
        # It is NOT the FIPS 205 size formula: record the counterexample so it
        # cannot be "fixed" back into the model.
        s = self.sets[0]
        n, h, d, a, k = s["n"], s["h"], s["d"], s["a"], s["k"]
        length = R.wots_len(n)
        naive = n + k * (a + 1) * n + (h // d) * length * n + d * n
        self.assertNotEqual(
            naive, s["sig_len"],
            f"{s['name']}: brief formula unexpectedly equals sig_len",
        )
        self.assertEqual(naive, 8080, "recorded 128s counterexample")


if __name__ == "__main__":
    unittest.main()
