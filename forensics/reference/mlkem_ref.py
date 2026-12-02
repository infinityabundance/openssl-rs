"""Independent reference model of ML-KEM (FIPS 203) core arithmetic.

This module exists to answer one question independently of the Rust crate:
*are the mathematical constants and the arithmetic definition of ML-KEM what
the crate claims they are?*  It is written from the FIPS 203 definitions and
elementary number theory only (standard library, no build, no Rust), so it does
**not** share a code path, table, or generator with ``src/ml_kem``.

What it derives from first principles
-------------------------------------
* the field ``Z_q`` with ``q = 3329`` (prime) and ``n = 256``;
* the primitive 256th root of unity ``ζ = 17``, including an *order* proof;
* the forward zeta table ``ζ_i = 17^{bitrev7(i)}``;
* the inverse-root table ``17^{-bitrev7(i)}`` in the inverse NTT's documented
  *consumption order* (the "use-order" permutation);
* the ``R_q`` multiplication root table ``17^{2·bitrev7(i)+1}``;
* the incomplete (7-layer) NTT and its inverse, with the ``128^{-1} ≡ 3303``
  scaling;
* the Barrett and Montgomery reductions as pure integer functions;
* ``Compress_d`` / ``Decompress_d`` for ``d ∈ {1, 4, 5, 10, 11}``.

Non-claims (see ``docs/CAMPAIGN-B/REFERENCE-MODEL-MLKEM.md``)
------------------------------------------------------------
This model does **not** prove the Rust functions compute correctly, does not
prove constant-time behaviour, and does not establish that the Rust and this
model agree on *behaviour*.  It validates the *spec model* and the *constant
identity* only.  A Rust↔model behavioural differential requires a build window.

SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

# ---------------------------------------------------------------------------
# Parameters (confirmed against src/ml_kem/mod.rs and tables.rs)
# ---------------------------------------------------------------------------

#: The ML-KEM prime modulus, ``q = 13·256 + 1 = 3329`` (prime).
Q = 3329

#: The polynomial ring degree, ``n = 256`` (a power of two, so ``x^256 + 1``).
N = 256

#: The standard ML-KEM primitive 256th root of unity in ``Z_q``.
ROOT = 17

#: ``128^{-1} mod q``, the inverse-NTT scaling factor (source: INVERSE_DEGREE).
#: ``128·3303 ≡ 1 (mod 3329)``.
INV_DEGREE = 3303

#: ``log2(q)`` rounded up is not used; the source fixes LOG2PRIME = 12 and
#: BARRETT_SHIFT = 2·LOG2PRIME = 24.
LOG2PRIME = 12
BARRETT_SHIFT = 2 * LOG2PRIME  # 24

#: ``floor(2^24 / q) = floor(16777216 / 3329) = 5039``.
KBARRETT_MULTIPLIER = (1 << BARRETT_SHIFT) // Q

#: ``(q - 1) / 2 = 1664``.
KHALFPRIME = (Q - 1) // 2

#: Montgomery radix ``R = 2^16`` and ``q^{-1} mod R``.
MONT_R = 1 << 16

#: Compression/decompression widths used by the three parameter sets.
PARAM_SETS = {
    "ML-KEM-512": {"k": 2, "du": 10, "dv": 4},
    "ML-KEM-768": {"k": 3, "du": 10, "dv": 4},
    "ML-KEM-1024": {"k": 4, "du": 11, "dv": 5},
}

#: The bit widths the prompt/implementation exercise directly.
D_WIDTHS = (1, 4, 5, 10, 11)


def _modinv(a: int, m: int) -> int:
    """Modular inverse of ``a`` modulo ``m`` via the extended Euclidean algorithm.

    Contract: ``0 < a < m`` and ``gcd(a, m) == 1``; returns ``x`` with
    ``0 < x < m`` and ``a·x ≡ 1 (mod m)``.
    """
    a %= m
    if a == 0:
        raise ValueError("a is not invertible modulo m")
    old_r, r = a, m
    old_s, s = 1, 0
    while r:
        quot = old_r // r
        old_r, r = r, old_r - quot * r
        old_s, s = s, old_s - quot * s
    if old_r != 1:
        raise ValueError("a is not invertible modulo m")
    return old_s % m


#: ``q^{-1} mod 2^16`` (independently derived; equals the Kyber constant 62209).
QINV = _modinv(Q, MONT_R)

#: ``128^{-1} mod q``; must equal the source's ``INVERSE_DEGREE``.
#: The incomplete NTT inverts with ``(n/2)^{-1} = 128^{-1}``, not ``n^{-1}``.
INV128 = _modinv(N // 2, Q)


# ---------------------------------------------------------------------------
# Bit reversal and root generation
# ---------------------------------------------------------------------------

def bitrev7(i: int) -> int:
    """Reverse the low seven bits of ``i``.

    Contract: ``0 <= i < 128``; returns ``r`` in ``[0, 128)`` whose 7-bit
    binary representation is ``i``'s reversed.  This is the FIPS 203
    ``BitRev7`` used by the NTT root indexing.
    """
    if not 0 <= i < 128:
        raise ValueError("bitrev7 domain is [0, 128)")
    r = 0
    v = i
    for _ in range(7):
        r = (r << 1) | (v & 1)
        v >>= 1
    return r


def root_order() -> int:
    """Return the multiplicative order of ``ROOT`` modulo ``Q``.

    Contract: returns the least ``k > 0`` with ``ROOT^k ≡ 1 (mod Q)``, computed
    from the divisor structure of ``q - 1 = 256`` (a power of two).  The result
    must be exactly 256 for ``ROOT`` to be a primitive 256th root of unity.
    """
    if pow(ROOT, Q - 1, Q) != 1:  # Fermat: not even in the group
        return -1
    # q - 1 = 3328 = 2^8 · 13; strip each prime factor as often as possible.
    order = Q - 1
    progressed = True
    while progressed:
        progressed = False
        for prime in (2, 13):
            while order % prime == 0 and pow(ROOT, order // prime, Q) == 1:
                order //= prime
                progressed = True
    return order


def zetas_forward() -> list[int]:
    """Forward zeta table ``ζ_i = 17^{bitrev7(i)} mod q``, ``i in [0, 128)``.

    Contract: 128 entries in ``[1, q)``; entry 0 is ``1`` and is unused by the
    forward NTT (which indexes 1..127).  This is the "natural" order of FIPS 203
    Algorithm 9.
    """
    return [pow(ROOT, bitrev7(i), Q) for i in range(128)]


def zetas_inverse_natural() -> list[int]:
    """Natural inverse-root table ``17^{-bitrev7(i)} mod q``, ``i in [0, 128)``.

    Contract: 128 entries in ``[1, q)``; the multiplicative inverse of each
    ``zetas_forward()[i]``.  Order is "natural" (index ``i`` ↔ ``bitrev7(i)``).
    """
    return [pow(ROOT, (256 - bitrev7(i)) % 256, Q) for i in range(128)]


def use_order_indices() -> list[int]:
    """The inverse-NTT consumption order as natural indices.

    Contract: a permutation of ``range(128)`` beginning ``0``, then the halves
    ``[64,128)``, ``[32,64)``, ``[16,32)``, ``[8,16)``, ``[4,8)``, ``[2,4)`` and
    finally ``1``.  This is the block order the inverse NTT consumes roots in
    (the "use-order" documented by the authority), reconstructed here from that
    description rather than copied from the crate's literal.
    """
    seq = [0]
    half = N // 4  # 64
    while half >= 2:
        seq.extend(range(half, 2 * half))
        half //= 2
    seq.append(1)
    assert len(seq) == 128 and sorted(seq) == list(range(128))
    return seq


def zetas_inverse_use_order() -> list[int]:
    """Inverse-root table re-indexed into the inverse NTT's consumption order.

    Contract: ``result[k] == zetas_inverse_natural()[use_order_indices()[k]]``;
    the same 128 values as the natural table, permuted.  This is the convention
    the crate's ``KINVERSE_NTT_ROOTS`` is defined in.
    """
    natural = zetas_inverse_natural()
    return [natural[j] for j in use_order_indices()]


def zetas_mod() -> list[int]:
    """Multiplication root table ``17^{2·bitrev7(i)+1} mod q``, ``i in [0, 128)``.

    Contract: 128 entries in ``[1, q)``; the roots used for base-case
    multiplication in ``R_q`` (the crate's ``KMOD_ROOTS``).
    """
    return [pow(ROOT, 2 * bitrev7(i) + 1, Q) for i in range(128)]


# ---------------------------------------------------------------------------
# The incomplete NTT and its inverse (FIPS 203 Algorithms 9 and 10)
# ---------------------------------------------------------------------------

def ntt(x: list[int]) -> list[int]:
    """Forward incomplete NTT, FIPS 203 Algorithm 9.

    Contract: ``x`` is a length-``N`` list with entries in ``[0, q)``; returns a
    length-``N`` list in ``[0, q)``.  7 layers (lengths 128,64,...,2) with the
    forward zeta table indexed 1..127.  This is the NTT of the polynomial whose
    coefficients are ``x`` in the usual ``R_q`` coefficient order.
    """
    if len(x) != N:
        raise ValueError("ntt input must have length N")
    a = [v % Q for v in x]
    zetas = zetas_forward()
    idx = 1
    length = N // 2
    while length >= 2:
        for start in range(0, N, 2 * length):
            zeta = zetas[idx]
            idx += 1
            for j in range(start, start + length):
                t = (zeta * a[j + length]) % Q
                a[j + length] = (a[j] - t) % Q
                a[j] = (a[j] + t) % Q
        length //= 2
    return a


def inv_ntt(x: list[int]) -> list[int]:
    """Inverse incomplete NTT, FIPS 203 Algorithm 10.

    Contract: ``x`` is a length-``N`` list in ``[0, q)``; returns a length-``N``
    list in ``[0, q)`` equal to ``ntt``'s inverse (post-multiplied by
    ``128^{-1} ≡ 3303``).  7 layers (lengths 2,4,...,128) consume the *forward*
    zeta table in decreasing index 127..1, then scale by ``INV128``.
    """
    if len(x) != N:
        raise ValueError("inv_ntt input must have length N")
    a = [v % Q for v in x]
    zetas = zetas_forward()
    idx = 127
    length = 2
    while length <= N // 2:
        for start in range(0, N, 2 * length):
            zeta = zetas[idx]
            idx -= 1
            for j in range(start, start + length):
                t = a[j]
                a[j] = (t + a[j + length]) % Q
                a[j + length] = (zeta * (a[j + length] - t)) % Q
        length *= 2
    return [(v * INV128) % Q for v in a]


# ---------------------------------------------------------------------------
# Reductions (pure integer)
# ---------------------------------------------------------------------------

def reduce_once(x: int) -> int:
    """Conditional subtract of ``q`` once.

    Contract: ``0 <= x < 2q``; returns ``x`` if ``x < q`` else ``x - q``, i.e.
    the canonical residue in ``[0, q)``.
    """
    if not 0 <= x < 2 * Q:
        raise ValueError("reduce_once domain is [0, 2q)")
    return x - Q if x >= Q else x


def barrett_reduce(x: int) -> int:
    """Barrett reduction exactly as the Kyber/OpenSSL ``reduce`` integer routine.

    Contract: ``0 <= x < q + 2·q²`` (the source's stated bound); returns the
    canonical residue ``x mod q`` in ``[0, q)``.  Computes
    ``xh = (x · floor(2^24/q)) >> 24`` then ``r = x - xh·q`` and applies one
    conditional subtraction.  For inputs in the stated bound the estimate is at
    most one too small, so a single ``reduce_once`` yields the exact residue.
    """
    if not 0 <= x < Q + 2 * Q * Q:
        raise ValueError("barrett_reduce domain is [0, q + 2q^2)")
    qh = (x * KBARRETT_MULTIPLIER) >> BARRETT_SHIFT
    r = x - qh * Q
    return reduce_once(r)


def centred_reduce(x: int) -> int:
    """Centred residue of an arbitrary integer modulo ``q``.

    Contract: any integer ``x``; returns the unique ``r`` with
    ``-1664 <= r <= 1664`` and ``r ≡ x (mod q)`` (range ``[-(q-1)/2, (q-1)/2]``).
    """
    return ((x + Q // 2) % Q) - Q // 2


def montgomery_reduce(a: int) -> int:
    """Montgomery reduction with ``R = 2^16``.

    Contract: any integer ``a`` with ``|a|`` small enough that the quotient is
    representable (practically ``|a| < q·R``); returns ``t`` with
    ``t ≡ a·R^{-1} (mod q)`` and ``t = (a - m·q) / R`` where
    ``m = (a · q^{-1}) mod R`` makes the division exact.  This is a pure
    arithmetic reference; the ML-KEM source uses Barrett reduction only and
    does not call a Montgomery routine.
    """
    m = (a * QINV) & (MONT_R - 1)
    diff = a - m * Q
    # By construction diff ≡ 0 (mod R); assert to keep the exact-division claim.
    if diff % MONT_R != 0:
        raise AssertionError("Montgomery reduction is not exact")
    return diff // MONT_R


# ---------------------------------------------------------------------------
# Compression (FIPS 203 equations 4.7 and 4.8)
# ---------------------------------------------------------------------------

def compress(x: int, d: int) -> int:
    """``Compress_d(x) = round(2^d · x / q) mod 2^d`` (FIPS 203 eq. 4.7).

    Contract: ``0 <= x < q`` and ``1 <= d <= 12``; returns ``y`` in ``[0, 2^d)``.
    Implemented as ``((x << d) + (q-1)//2) // q  &  (2^d - 1)``; because ``q`` is
    odd there are no ties, so this is round-to-nearest.
    """
    if not 0 <= x < Q or not 1 <= d <= 12:
        raise ValueError("compress domain is x in [0,q), d in [1,12]")
    return (((x << d) + KHALFPRIME) // Q) & ((1 << d) - 1)


def decompress(y: int, d: int) -> int:
    """``Decompress_d(y) = round(q · y / 2^d)`` (FIPS 203 eq. 4.8).

    Contract: ``0 <= y < 2^d`` and ``1 <= d <= 12``; returns ``x`` in ``[0, q)``.
    Implemented as ``(y·q + 2^{d-1}) >> d`` (round half up).
    """
    if not 0 <= y < (1 << d) or not 1 <= d <= 12:
        raise ValueError("decompress domain is y in [0,2^d), d in [1,12]")
    return (y * Q + (1 << (d - 1))) >> d


def compress_truncate(x: int, d: int) -> int:
    """A deliberately-wrong (truncating) variant, for the mutation control.

    Contract: same domain/codomain as :func:`compress`, but floors instead of
    rounding.  Used only to demonstrate that the error bound is not vacuous.
    """
    if not 0 <= x < Q or not 1 <= d <= 12:
        raise ValueError("compress_truncate domain is x in [0,q), d in [1,12]")
    return ((x << d) // Q) & ((1 << d) - 1)
