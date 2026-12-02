"""Independent reference model of SLH-DSA (FIPS 205) structural geometry and ADRS layout.

This module exists to answer one question independently of the Rust crate:
*are the structural constants, the address layout, and the parameter geometry of
SLH-DSA what the crate claims they are?*  It is written from the FIPS 205
definitions (Section 4.2/Table 1 addresses, Section 5 WOTS+, Section 7/8 FORS
and hypertrees, Section 11 Table 2 parameter sets) and elementary arithmetic
only (standard library, no build, no Rust, no import of any other reference
module), so it does **not** share a code path, table, or generator with
``src/slh_dsa``.

What it derives from first principles
-------------------------------------
* **ADRS (uncompressed, 32 bytes)** — the FIPS 205 Section 4.2 field layout:
  ``layer`` (4 bytes @0), ``tree`` (12 bytes @4), ``type`` (4 bytes @16), and the
  12 type-specific bytes (20..32) reinterpreted per type.  The model enforces
  that the ``type`` field selects exactly one domain and can *detect* stale
  type-specific bytes (the §12 concern this model targets).
* **WOTS+ geometry** (FIPS 205 Section 5): ``w = 16`` for every parameter set,
  ``lg w = 4``, ``len1 = ceil(8n / lg w)``, ``len2 = floor(lg(len1·(w-1)) / lg w) + 1``,
  ``len = len1 + len2``.  For ``w = 16`` and every FIPS ``n`` this collapses to
  ``len1 = 2n`` and ``len2 = 3``, i.e. ``len = 2n + 3`` — but the model computes
  it from the closed form, not from the collapsed constants.
* **FORS geometry** (FIPS 205 Section 8): ``k`` trees of height ``a``, ``2**a``
  leaves each; the signature carries ``k·(a+1)·n`` bytes; the ``k·a`` index bits
  must fit in the ``m``-byte message digest.
* **Hypertree geometry** (FIPS 205 Section 7): ``d`` layers, each a Merkle tree
  of height ``hm = h / d`` (so ``h`` must be divisible by ``d``); one XMSS
  signature per layer, each ``len·n`` (WOTS+) plus ``hm·n`` (auth path).
* **Size formulas** (derived below):
  ``pk = 2n``, ``sk = 4n``,
  ``sig = n + k·(a+1)·n + d·len·n + h·n``.

Exact signature-size derivation (FIPS 205 §7.2 / §9)
----------------------------------------------------
A signature is ``R || SIG_FORS || SIG_HT``:

* ``R``: ``n`` bytes;
* ``SIG_FORS``: ``k`` FORS trees, each revealing ``a`` values plus one root,
  i.e. ``k·(a+1)·n`` bytes;
* ``SIG_HT``: ``d`` XMSS signatures.  Each XMSS signature is a WOTS+ signature
  (``len·n`` bytes) plus an authentication path of ``hm = h/d`` nodes
  (``hm·n`` bytes).  Summed over the ``d`` layers:
  ``d·(len·n + (h/d)·n) = d·len·n + h·n``.

Total: ``sig = n + k·(a+1)·n + d·len·n + h·n``.

**Correction recorded, not silently applied.** The task brief's parenthetical
wrote ``sig = n + k·(a+1)·n + (h/d)·len·n + d·n``.  That is arithmetically a
different quantity (for ``SLH-DSA-*‑128s`` it gives 8080, not the declared
7856) and is not the FIPS 205 formula.  This model implements the derived
formula above and the differential test confirms it reproduces every declared
``sig_len`` in ``src/slh_dsa/params.rs``; the brief's literal expression is
recorded as a defect in ``docs/CAMPAIGN-B/REFERENCE-MODEL-SLHDSA.md``.

Non-claims (see ``docs/CAMPAIGN-B/REFERENCE-MODEL-SLHDSA.md``)
-------------------------------------------------------------
This model does **not** prove the Rust functions compute correctly, does not
prove constant-time behaviour, and does not verify the hash primitives (SHA-2
/ SHAKE).  It validates the *spec model* and the *constant/geometry identity*
only.  A Rust↔model behavioural differential requires a build window and is
NOT_RUN here.

SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

# ---------------------------------------------------------------------------
# ADRS — FIPS 205 Section 4.2, Table 1 (uncompressed 32-byte address)
# ---------------------------------------------------------------------------

ADRS_SIZE = 32

# Fixed structural fields.
LAYER_OFF = 0
LAYER_LEN = 4
TREE_OFF = 4
TREE_LEN = 12
TYPE_OFF = 16
TYPE_LEN = 4

# Type-specific fields, bytes 20..32.  FIPS 205 reuses the same 12 bytes and
# reinterprets them per type; the crate implements the two aliases
# ``set_tree_height`` == ``set_chain_address`` (offset 24) and
# ``set_tree_index`` == ``set_hash_address`` (offset 28).
KEYPAIR_OFF = 20
KEYPAIR_LEN = 4
CHAIN_OFF = 24
CHAIN_LEN = 4        # alias: tree_height
HASH_OFF = 28
HASH_LEN = 4         # alias: tree_index

# The seven address types — FIPS 205 Section 4.2 / ``slh_adrs.h``.
TYPE_WOTS_HASH = 0
TYPE_WOTS_PK = 1
TYPE_TREE = 2        # the Merkle / "hash tree" address
TYPE_FORS_TREE = 3
TYPE_FORS_ROOTS = 4
TYPE_WOTS_PRF = 5
TYPE_FORS_PRF = 6

TYPE_NAMES = {
    TYPE_WOTS_HASH: "WOTS_HASH",
    TYPE_WOTS_PK: "WOTS_PK",
    TYPE_TREE: "TREE",
    TYPE_FORS_TREE: "FORS_TREE",
    TYPE_FORS_ROOTS: "FORS_ROOTS",
    TYPE_WOTS_PRF: "WOTS_PRF",
    TYPE_FORS_PRF: "FORS_PRF",
}

# Logical field name -> (offset, length).  ``chain`` and ``tree_height`` alias
# the same 4 bytes; so do ``hash`` and ``tree_index``.
FIELD_LAYOUT = {
    "keypair": (KEYPAIR_OFF, KEYPAIR_LEN),
    "chain": (CHAIN_OFF, CHAIN_LEN),
    "hash": (HASH_OFF, HASH_LEN),
    "tree_height": (CHAIN_OFF, CHAIN_LEN),
    "tree_index": (HASH_OFF, HASH_LEN),
}

# Which logical fields each type is allowed to use (FIPS 205 Table 1).  This is
# the "exactly one domain per type" rule: a field not listed for the current
# type is neither readable nor writable.
TYPE_FIELDS = {
    TYPE_WOTS_HASH: ("keypair", "chain", "hash"),
    TYPE_WOTS_PK: ("keypair",),
    TYPE_TREE: ("tree_height", "tree_index"),
    TYPE_FORS_TREE: ("keypair", "tree_height", "tree_index"),
    TYPE_FORS_ROOTS: ("keypair", "tree_height", "tree_index"),
    TYPE_WOTS_PRF: ("keypair", "chain", "hash"),
    TYPE_FORS_PRF: ("keypair", "tree_height", "tree_index"),
}


class Adrs:
    """A 32-byte SLH-DSA address, modelled byte-for-byte after FIPS 205.

    The backing store is a ``bytearray`` so the model is at the same
    representation level as the C/Rust blob and stale bytes are observable.
    The type field gates every type-specific field: :meth:`set_field` and
    :meth:`get_field` raise when the requested field is not part of the current
    type's domain (FIPS 205 Table 1).

    Domain-isolation discipline
    ---------------------------
    :meth:`set_type` clears the whole 12-byte type-specific region (bytes
    20..32) by default, matching the crate's ``set_type_and_clear``.  Because
    ``chain``/``tree_height`` share offset 24 and ``hash``/``tree_index`` share
    offset 28, *not* clearing would let a value written under one type be
    silently reinterpreted under another.  The model therefore records
    contamination when a type change is performed without clearing and any
    type-specific byte was nonzero, and :meth:`stale_bytes` reports nonzero
    bytes that the current type does not use.
    """

    def __init__(self) -> None:
        self.buf = bytearray(ADRS_SIZE)
        self._contaminated = False

    # -- low-level big-endian accessors -------------------------------------
    def _store_be(self, off: int, length: int, value: int) -> None:
        if off < 0 or off + length > ADRS_SIZE:
            raise ValueError(f"write [{off}:{off + length}] outside {ADRS_SIZE}-byte ADRS")
        if value < 0 or value >= (1 << (8 * length)):
            raise ValueError(
                f"value {value} does not fit in {length} bytes at offset {off}"
            )
        self.buf[off:off + length] = value.to_bytes(length, "big")

    def _load_be(self, off: int, length: int) -> int:
        return int.from_bytes(self.buf[off:off + length], "big")

    # -- structural fields ---------------------------------------------------
    def zero(self) -> None:
        self.buf[:] = b"\x00" * ADRS_SIZE
        self._contaminated = False

    def set_layer(self, value: int) -> None:
        self._store_be(LAYER_OFF, LAYER_LEN, value)

    def get_layer(self) -> int:
        return self._load_be(LAYER_OFF, LAYER_LEN)

    def set_tree_full(self, value: int) -> None:
        """Write the full 96-bit tree address (FIPS 205 semantics)."""
        self._store_be(TREE_OFF, TREE_LEN, value)

    def set_tree(self, value: int) -> None:
        """Write only the low 64 bits of the tree address (crate semantics).

        The crate's ``set_tree_address`` stores a ``u64`` at
        ``TREE_OFF + 4`` (offset 8..16) and assumes the leading four bytes
        (offset 4..8) are already zero.  Modelling that faithfully is what lets
        :meth:`tree_high_stale` detect the §12 stale-field hazard.
        """
        self._store_be(TREE_OFF + 4, 8, value)

    def get_tree(self) -> int:
        return self._load_be(TREE_OFF, TREE_LEN)

    def tree_high_stale(self) -> list[int]:
        """Offsets in the unused high half (4..8) of the tree field that are nonzero."""
        return [o for o in range(TREE_OFF, TREE_OFF + 4) if self.buf[o] != 0]

    # -- type and type-specific fields --------------------------------------
    def set_type(self, type_: int, clear: bool = True) -> None:
        """Set the type field; by default clear the type-specific region.

        ``clear=True`` mirrors the crate's ``set_type_and_clear`` (zero bytes
        20..32 after writing the type).  ``clear=False`` models a hypothetical
        bare type store and marks the address contaminated if any type-specific
        byte would survive and be reinterpreted.
        """
        if type_ not in TYPE_NAMES:
            raise ValueError(f"unknown ADRS type {type_}")
        had_residual = any(self.buf[KEYPAIR_OFF:ADRS_SIZE])
        previous = self.get_type()
        self._store_be(TYPE_OFF, TYPE_LEN, type_)
        if clear:
            self.buf[KEYPAIR_OFF:ADRS_SIZE] = b"\x00" * (ADRS_SIZE - KEYPAIR_OFF)
            self._contaminated = False
        elif had_residual and previous != type_:
            # Type-specific bytes survive a type change and will be read under
            # the new domain.  This is exactly the contamination to avoid.
            self._contaminated = True

    def get_type(self) -> int:
        return self._load_be(TYPE_OFF, TYPE_LEN)

    def type_name(self) -> str:
        return TYPE_NAMES.get(self.get_type(), f"UNKNOWN({self.get_type()})")

    def _require_field(self, name: str) -> tuple[int, int]:
        fields = TYPE_FIELDS.get(self.get_type())
        if fields is None:
            raise ValueError(f"ADRS has no field domain (type {self.get_type()})")
        if name not in fields:
            raise ValueError(
                f"field {name!r} is not valid for type {self.type_name()}; "
                f"valid fields: {fields}"
            )
        return FIELD_LAYOUT[name]

    def set_field(self, name: str, value: int) -> None:
        off, length = self._require_field(name)
        self._store_be(off, length, value)

    def get_field(self, name: str) -> int:
        off, length = self._require_field(name)
        return self._load_be(off, length)

    # -- staleness / domain-isolation introspection -------------------------
    def used_offsets(self) -> set[int]:
        fields = TYPE_FIELDS.get(self.get_type(), ())
        used: set[int] = set()
        for name in fields:
            off, length = FIELD_LAYOUT[name]
            used.update(range(off, off + length))
        return used

    def stale_bytes(self) -> list[int]:
        """Nonzero type-specific bytes (20..32) the current type does not use."""
        used = self.used_offsets()
        return [
            off
            for off in range(KEYPAIR_OFF, ADRS_SIZE)
            if off not in used and self.buf[off] != 0
        ]

    def is_contaminated(self) -> bool:
        """True if a non-clearing type change left residual domain bytes."""
        return self._contaminated


# ---------------------------------------------------------------------------
# WOTS+ geometry — FIPS 205 Section 5
# ---------------------------------------------------------------------------

W_DEFAULT = 16  # w = 16 for every SLH-DSA parameter set (FIPS 205 Section 11)


def lg(x: int) -> int:
    """Exact integer log2 of a power of two (raises otherwise)."""
    if x <= 0:
        raise ValueError("lg() undefined for non-positive values")
    b = x.bit_length() - 1
    if (1 << b) != x:
        raise ValueError(f"lg() requires a power of two, got {x}")
    return b


def ceil_div(a: int, b: int) -> int:
    return -(-a // b)


def wots_len1(n: int, w: int = W_DEFAULT) -> int:
    """``len1 = ceil(8n / lg w)`` — FIPS 205 Section 5."""
    return ceil_div(8 * n, lg(w))


def wots_len2(n: int, w: int = W_DEFAULT) -> int:
    """``len2 = floor(lg(len1·(w-1)) / lg w) + 1`` — FIPS 205 Section 5.

    Computed with exact integer arithmetic.  Because ``lg w`` is an integer for
    any power-of-two ``w`` (here ``lg 16 = 4``), the identity
    ``floor(log2(y)/k) == floor(floor(log2(y))/k)`` holds, so the floor of the
    base-2 logarithm is ``y.bit_length() - 1`` and no floating point is used.
    """
    l1 = wots_len1(n, w)
    y = l1 * (w - 1)
    return ((y.bit_length() - 1) // lg(w)) + 1


def wots_len(n: int, w: int = W_DEFAULT) -> int:
    """``len = len1 + len2`` — FIPS 205 Section 5."""
    return wots_len1(n, w) + wots_len2(n, w)


# ---------------------------------------------------------------------------
# FORS geometry — FIPS 205 Section 8
# ---------------------------------------------------------------------------

def fors_leaves(a: int) -> int:
    """Number of leaves in each FORS tree: ``2**a``."""
    return 1 << a


def fors_index_bits(k: int, a: int) -> int:
    """Total FORS index bits: ``k * a`` (must fit in the ``m``-byte digest)."""
    return k * a


def fors_sig_len(n: int, k: int, a: int) -> int:
    """``SIG_FORS = k·(a+1)·n`` bytes (a reveals plus one root per tree)."""
    return k * (a + 1) * n


# ---------------------------------------------------------------------------
# Hypertree geometry — FIPS 205 Section 7
# ---------------------------------------------------------------------------

def hypertree_height(h: int, d: int) -> int:
    """Per-layer tree height ``hm = h / d``; requires ``h % d == 0``."""
    if d <= 0 or h % d != 0:
        raise ValueError(f"hypertree requires d>0 and h divisible by d, got h={h} d={d}")
    return h // d


def hypertree_sig_len(n: int, h: int, d: int, w: int = W_DEFAULT) -> int:
    """``SIG_HT = d·len·n + h·n`` bytes (WOTS+ plus auth path, per layer)."""
    hm = hypertree_height(h, d)
    length = wots_len(n, w)
    return d * length * n + d * hm * n


# ---------------------------------------------------------------------------
# Key and signature sizes
# ---------------------------------------------------------------------------

def pk_len(n: int) -> int:
    """Encoded public key length: ``PK.seed || PK.root`` = ``2n``."""
    return 2 * n


def sk_len(n: int) -> int:
    """Encoded secret key length: ``SK.seed || SK.prf || PK.seed || PK.root`` = ``4n``."""
    return 4 * n


def sig_len(n: int, h: int, d: int, a: int, k: int, w: int = W_DEFAULT) -> int:
    """Full signature length — derived in the module docstring.

    ``sig = n + k·(a+1)·n + d·len·n + h·n``
    """
    hm = hypertree_height(h, d)
    length = wots_len(n, w)
    return n + k * (a + 1) * n + d * length * n + d * hm * n
