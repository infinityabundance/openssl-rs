"""Independent reference model of ML-DSA (FIPS 204 / Dilithium) core arithmetic.

This module exists to answer one question independently of the Rust crate:
*are the mathematical constants and the arithmetic definitions of ML-DSA what
the crate claims they are?*  It is written from the FIPS 204 (Dilithium)
definitions and elementary number theory only (standard library, no build, no
Rust, no import of any other reference module), so it does **not** share a code
path, table, or generator with ``src/ml_dsa``.

What it derives from first principles
-------------------------------------
* the field ``Z_q`` with ``q = 2^23 - 2^13 + 1 = 8380417`` (prime) and
  ``n = 256``;
* the primitive 512th root of unity ``ζ = 1753`` (``ζ^256 ≡ -1``,
  ``ζ^512 ≡ 1``), including an exact *order* argument;
* the forward zeta table ``ζ_k = 1753^{bitrev8(k)}`` for the transform and its
  **Montgomery-form** image ``ζ_k · R mod q`` that the authority stores (the
  transform used for the table comparison is documented in
  ``docs/CAMPAIGN-B/REFERENCE-MODEL-MLDSA.md``);
* the Montgomery constants ``R = 2^32 mod q``, ``R² = 2^64 mod q``,
  ``QINV = q^{-1} mod 2^32`` and ``Q_NEG_INV = 2^32 - QINV``, each derived
  rather than transcribed;
* ``montgomery_reduce`` as a pure integer function with exact ``R^{-1}``
  semantics, plus the ``reduce_once`` / ``mod_sub`` helpers the crate uses in
  place of ``reduce32`` / ``caddq`` / ``csubq``;
* the in-place forward NTT and inverse NTT (FIPS 204 Algorithms 41 and 42)
  using the Montgomery-form zeta table, with the inverse scaling
  ``f = R² · n^{-1} mod q``;
* ``Power2Round``, ``Decompose`` / ``HighBits`` / ``LowBits``,
  ``MakeHint`` and ``UseHint`` (FIPS 204 Algorithms 35-40).

Non-claims (see ``docs/CAMPAIGN-B/REFERENCE-MODEL-MLDSA.md``)
------------------------------------------------------------
This model does **not** prove the Rust functions compute correctly, does not
prove constant-time behaviour, and does not establish that the Rust and this
model agree on *runtime behaviour*.  It validates the *spec model* and the
*constant identity* only.  A Rust↔model behavioural differential requires a
build window and is NOT_RUN here.

SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

# ---------------------------------------------------------------------------
# Parameters (confirmed against src/ml_dsa/mod.rs and src/ml_dsa/tables.rs)
# ---------------------------------------------------------------------------

#: The ML-DSA prime modulus, ``q = 2^23 - 2^13 + 1 = 8380417`` (prime).
Q = 8380417

#: The polynomial degree, ``n = 256`` (the NTT length).
N = 256

#: The primitive 512th root of unity; ``ζ^256 ≡ -1`` and ``ζ^512 ≡ 1 (mod q)``.
ROOT = 1753

#: ``d``, the number of dropped low bits in ``Power2Round`` (``ML_DSA_D_BITS``).
D_BITS = 13

#: ``R = 2^32 mod q``, the Montgomery radix projected into ``Z_q``.
R = (1 << 32) % Q

#: ``R² = 2^64 mod q``.
R2 = (R * R) % Q

#: ``QINV = q^{-1} mod 2^32`` (``ML_DSA_Q_INV``), derived by modular inverse.
QINV = pow(Q, -1, 1 << 32)

#: ``Q_NEG_INV = 2^32 - QINV`` (``ML_DSA_Q_NEG_INV``), the REDC multiplier.
Q_NEG_INV = (1 << 32) - QINV

#: ``n^{-1} mod q``.
DEGREE_INV = pow(N, -1, Q)

#: ``f = R² · n^{-1} mod q`` (``ML_DSA_DEGREE_INV_MONTGOMERY``).  Because REDC
#: divides by ``R``, the inverse transform's final multiply by ``f`` leaves a
#: net scaling of exactly ``R`` on a round trip.
DEGREE_INV_MONT = (R2 * DEGREE_INV) % Q

#: ``γ1`` values (``ML_DSA_GAMMA1_*``): coefficient range of ``y``.
GAMMA1_2POW19 = 1 << 19
GAMMA1_2POW17 = 1 << 17

#: ``γ2`` values (``ML_DSA_GAMMA2_*``): low-order rounding range.
GAMMA2_Q_MINUS1_DIV32 = (Q - 1) // 32
GAMMA2_Q_MINUS1_DIV88 = (Q - 1) // 88

#: Hint weight bound ``ω`` per FIPS 204 parameter set (the authority's
#: ``params->omega``: 80 for ML-DSA-44, 55 for ML-DSA-65, 75 for ML-DSA-87).
OMEGA = {"ML-DSA-44": 80, "ML-DSA-65": 55, "ML-DSA-87": 75}


# ---------------------------------------------------------------------------
# Zeta table generation (natural order and Montgomery form)
# ---------------------------------------------------------------------------


def bitrev8(k: int) -> int:
    """Reverse the low 8 bits of ``k`` (the ``bitrev`` of Dilithium's zeta table).

    Contract: ``0 <= k < 256``; returns the 8-bit bit reversal in ``0..255``.
    """
    r = 0
    for _ in range(8):
        r = (r << 1) | (k & 1)
        k >>= 1
    return r


def generate_zetas() -> list[int]:
    """Return the natural-order zeta table ``ζ_k = ROOT^{bitrev8(k)} mod q``.

    Contract: length ``N``; every entry canonical in ``[0, q)``; ``ζ_0 = 1``.
    """
    return [pow(ROOT, bitrev8(k), Q) for k in range(N)]


def generate_zetas_montgomery() -> list[int]:
    """Return the Montgomery-form zeta table ``ζ_k · R mod q``.

    Each entry is produced through :func:`montgomery_reduce` applied to
    ``ζ_k · R²``, which equals ``ζ_k · R mod q`` because REDC divides by ``R``.
    This is the exact convention the authority stores (see the module
    docstring); the equality ``montgomery_reduce(ζ_k·R²) == ζ_k·R mod q`` is
    itself checked by the tests.
    """
    return [montgomery_reduce(z * R2) for z in generate_zetas()]


# ---------------------------------------------------------------------------
# Modular helpers (the crate's reduce_once / mod_sub, i.e. caddq / csubq)
# ---------------------------------------------------------------------------


def reduce_once(x: int) -> int:
    """``x < q ? x : x - q`` — one conditional subtraction.

    Contract: ``0 <= x < 2q``; returns the canonical residue in ``[0, q)``.
    """
    return x - Q if x >= Q else x


def mod_sub(a: int, b: int) -> int:
    """``(a - b) mod q`` as a canonical value in ``[0, q)``.

    Contract: ``0 <= a, b < q``.
    """
    return reduce_once(Q + a - b)


def montgomery_reduce(a: int) -> int:
    """``REDC(a) = a · R^{-1} mod q`` with ``R = 2^32`` (FIPS 204 / Dilithium).

    The body is the authority's own:
    ``t = (a mod 2^32) · Q_NEG_INV mod 2^32``, ``c = (a + t·q) >> 32``, then one
    :func:`reduce_once`.  By construction ``a + t·q`` is divisible by ``2^32``,
    so the shift is exact division, and ``c ≡ a · 2^{-32} (mod q)``.

    Contract: ``0 <= a < q · R`` (so the pre-reduction result is ``< 2q``).
    Returns the canonical residue ``a · R^{-1} mod q`` in ``[0, q)``.
    """
    t = ((a & 0xFFFFFFFF) * Q_NEG_INV) & 0xFFFFFFFF
    b = a + t * Q
    if b & 0xFFFFFFFF:
        raise AssertionError("montgomery_reduce: a + t*q not divisible by 2^32")
    c = b >> 32
    return reduce_once(c)


# ---------------------------------------------------------------------------
# NTT and inverse NTT (FIPS 204 Algorithms 41 and 42)
# ---------------------------------------------------------------------------


def ntt(f: list[int], zetas: list[int] | None = None) -> list[int]:
    """In-place forward NTT of a length-``n`` vector, returned as a new list.

    Uses the Montgomery-form zeta table, so each butterfly is
    ``t = REDC(ζ_k^Mont · odd) = ζ_k · odd mod q`` (the ``R`` cancels).  The
    output is the plain NTT of the input (no Montgomery factor).

    Contract: ``len(f) == N``; entries are reduced mod ``q`` on entry; output
    entries are canonical in ``[0, q)``.
    """
    z = generate_zetas_montgomery() if zetas is None else zetas
    a = [x % Q for x in f]
    if len(a) != N:
        raise ValueError(f"ntt: expected {N} coefficients, got {len(a)}")
    offset = N
    step = 1
    while step < N:
        offset >>= 1
        k = 0
        for i in range(step):
            zr = z[step + i]
            for j in range(k, k + offset):
                even = a[j]
                t = montgomery_reduce(zr * a[j + offset])
                a[j] = reduce_once(even + t)
                a[j + offset] = mod_sub(even, t)
            k += 2 * offset
        step <<= 1
    return a


def inv_ntt(f: list[int], zetas: list[int] | None = None) -> list[int]:
    """Inverse NTT (FIPS 204 Algorithm 42) with the Dilithium toeplitz scaling.

    The butterflies use ``-ζ_k^Mont`` and the final loop multiplies by
    ``f = R² · n^{-1} mod q`` through REDC.  Consequently a forward-then-inverse
    round trip scales the input by exactly ``R = 2^32 mod q``:
    ``inv_ntt(ntt(x)) == [x_i · R mod q]``.

    Contract: ``len(f) == N``; entries reduced mod ``q`` on entry; output
    entries are canonical in ``[0, q)``.
    """
    z = generate_zetas_montgomery() if zetas is None else zetas
    a = [x % Q for x in f]
    if len(a) != N:
        raise ValueError(f"inv_ntt: expected {N} coefficients, got {len(a)}")
    step = N
    offset = 1
    while offset < N:
        step >>= 1
        k = 0
        for i in range(step):
            zr = (Q - z[step + (step - 1 - i)]) % Q
            for j in range(k, k + offset):
                even = a[j]
                odd = a[j + offset]
                a[j] = reduce_once(odd + even)
                a[j + offset] = montgomery_reduce(zr * (Q + even - odd))
            k += 2 * offset
        offset <<= 1
    for i in range(N):
        a[i] = montgomery_reduce(a[i] * DEGREE_INV_MONT)
    return a


# ---------------------------------------------------------------------------
# Rounding, decomposition and hints (FIPS 204 Algorithms 35-40)
# ---------------------------------------------------------------------------


def _centered_mod(x: int, m: int) -> int:
    """Centered remainder of ``x`` modulo ``m`` in ``(-m/2, m/2]``.

    Contract: ``m`` even and positive; returns the representative ``r`` with
    ``r ≡ x (mod m)`` and ``-m/2 < r <= m/2``.
    """
    r = x % m
    if r > m // 2:
        r -= m
    return r


def power2round(r: int) -> tuple[int, int]:
    """``Power2Round(r) -> (r1, r0)`` (FIPS 204 Algorithm 35).

    Writes ``r ≡ r1·2^d + r0 (mod q)`` with ``r0`` the centered residue in
    ``(-2^{d-1}, 2^{d-1}]`` and ``r1`` in ``[0, 2^{23-d})``.  Contract:
    ``0 <= r < q`` up to reduction; ``r`` is reduced mod ``q`` first.

    Note: the authority's ``power2_round`` keeps ``r0`` as an unsigned
    representative (adding ``q`` in the negative case); interpreted as a signed
    integer it equals this ``r0``.  The transform is recorded in the campaign
    document.
    """
    r %= Q
    r0 = _centered_mod(r, 1 << D_BITS)
    r1 = (r - r0) // (1 << D_BITS)
    return r1, r0


def decompose(r: int, gamma2: int) -> tuple[int, int]:
    """``Decompose(r, γ2) -> (r1, r0)`` (FIPS 204 Algorithm 36).

    With ``α = 2γ2``: ``r0`` is the centered residue of ``r`` modulo ``α`` and
    ``r1 = (r - r0) / α``, except the ``r - r0 == q - 1`` edge case, where
    ``r1 = 0`` and ``r0`` is decremented by one.  Postcondition:
    ``r ≡ r1·α + r0 (mod q)``, ``|r0| <= γ2`` and ``r1 in [0, (q-1)/α]``.
    Contract: ``0 <= r < q`` up to reduction; ``r`` is reduced mod ``q`` first.
    """
    alpha = 2 * gamma2
    rp = r % Q
    r0 = _centered_mod(rp, alpha)
    if rp - r0 == Q - 1:
        r1 = 0
        r0 -= 1
    else:
        r1 = (rp - r0) // alpha
    return r1, r0


def highbits(r: int, gamma2: int) -> int:
    """``HighBits(r)`` (FIPS 204 Algorithm 37): the ``r1`` of :func:`decompose`."""
    return decompose(r, gamma2)[0]


def lowbits(r: int, gamma2: int) -> int:
    """``LowBits(r)`` (FIPS 204 Algorithm 38): the ``r0`` of :func:`decompose`."""
    return decompose(r, gamma2)[1]


def make_hint(z: int, r: int, gamma2: int) -> int:
    """``MakeHint(z, r) -> {0, 1}`` (FIPS 204 Algorithm 39).

    Returns ``[[HighBits(r) != HighBits(r + z)]]``.  The FIPS correctness
    identity ``UseHint(MakeHint(z,r), r+z) == HighBits(r)`` holds under the
    algorithm's precondition ``||z||∞ <= γ2``; the tests exercise it.
    """
    return 1 if highbits((r + z) % Q, gamma2) != highbits(r, gamma2) else 0


def use_hint(h: int, r: int, gamma2: int) -> int:
    """``UseHint(h, r)`` (FIPS 204 Algorithm 40), returning high bits in ``[0,m)``.

    With ``m = (q - 1) / (2γ2)``: if ``h == 1`` adjust ``r1`` by ``+1`` when
    ``r0 > 0`` and by ``-1`` otherwise, modulo ``m``; else return ``r1``.
    Contract: ``h in {0,1}``; ``0 <= r < q`` up to reduction.
    """
    alpha = 2 * gamma2
    m = (Q - 1) // alpha
    r1, r0 = decompose(r, gamma2)
    if h == 1:
        return (r1 + 1) % m if r0 > 0 else (r1 - 1) % m
    return r1


__all__ = [
    "Q",
    "N",
    "ROOT",
    "D_BITS",
    "R",
    "R2",
    "QINV",
    "Q_NEG_INV",
    "DEGREE_INV",
    "DEGREE_INV_MONT",
    "GAMMA1_2POW19",
    "GAMMA1_2POW17",
    "GAMMA2_Q_MINUS1_DIV32",
    "GAMMA2_Q_MINUS1_DIV88",
    "OMEGA",
    "bitrev8",
    "generate_zetas",
    "generate_zetas_montgomery",
    "reduce_once",
    "mod_sub",
    "montgomery_reduce",
    "ntt",
    "inv_ntt",
    "power2round",
    "decompose",
    "highbits",
    "lowbits",
    "make_hint",
    "use_hint",
]
