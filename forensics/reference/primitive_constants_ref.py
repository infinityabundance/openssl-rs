"""Independent, build-free derivation of hash/cipher primitive constants.

Every value this module produces is derived from the written specification, not
transcribed from the Rust crate:

* SHA-256 / SHA-512 initial words ``H0`` and round constants ``K`` from the
  fractional parts of the square / cube roots of the first primes (FIPS 180-4
  §4.2.2 / §4.2.3, §5.3.3 / §5.3.5).  The integer roots are computed exactly
  with integer arithmetic at a sufficient scaling, so no floating point and no
  hard-coded table is involved.
* SHA-3 / Keccak round constants ``RC[24]`` from the spec LFSR ``rc(t)`` over
  GF(2)[x]/(x^8 + x^6 + x^5 + x^4 + 1) and the bit positions ``2**j - 1``
  (FIPS 202 §3.2.5, Algorithm 5 and 6), plus the rho rotation offsets from the
  Keccak lane tour.
* AES S-box from the multiplicative inverse in GF(2^8) mod 0x11B followed by
  the affine transform, the inverse S-box as its inverse permutation, and the
  round constants ``Rcon`` from the spec recurrence (FIPS 197 §5.1.1, §5.2).

Standard library only.  This module is a *spec model*: it does not build, link
or run the Rust crate and it says nothing about the crate's runtime behaviour,
constant-time discipline, or full primitive conformance.

SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import math

# --------------------------------------------------------------------------
# Exact integer roots.  `math.isqrt` is exact; the cube root is integer Newton
# with a final correction, so both are floored exactly for any non-negative int.
# --------------------------------------------------------------------------


def icbrt(n: int) -> int:
    """Return ``floor(cbrt(n))`` exactly for ``n >= 0``."""
    if n < 0:
        raise ValueError("icbrt argument must be non-negative")
    if n == 0:
        return 0
    x = 1 << ((n.bit_length() + 2) // 3)  # an upper bound on the root
    while True:
        y = (2 * x + n // (x * x)) // 3
        if y >= x:
            break
        x = y
    while (x + 1) ** 3 <= n:
        x += 1
    while x ** 3 > n:
        x -= 1
    return x


def _fractional_root_bits(p: int, root: int, bits: int) -> int:
    """``floor(frac(p**(1/root)) * 2**bits)`` for prime ``p``.

    ``floor(frac(r) * 2**bits) == floor(r * 2**bits) - floor(r) * 2**bits``, and
    ``floor(r * 2**bits)`` for ``r = p**(1/root)`` is ``floor((p * 2**(root*bits))
    ** (1/root))`` -- an exact integer root at the scaled magnitude.
    """
    if root == 2:
        scaled = math.isqrt(p << (2 * bits))
        whole = math.isqrt(p) << bits
    elif root == 3:
        scaled = icbrt(p << (3 * bits))
        whole = icbrt(p) << bits
    else:
        raise ValueError("root must be 2 or 3")
    return (scaled - whole) & ((1 << bits) - 1)


def first_primes(count: int) -> list[int]:
    """The first ``count`` primes (2, 3, 5, ...)."""
    primes: list[int] = []
    candidate = 2
    while len(primes) < count:
        is_prime = True
        limit = math.isqrt(candidate)
        for q in primes:
            if q > limit:
                break
            if candidate % q == 0:
                is_prime = False
                break
        if is_prime:
            primes.append(candidate)
        candidate += 1
    return primes


# --------------------------------------------------------------------------
# SHA-2 initial words and round constants (FIPS 180-4).
# --------------------------------------------------------------------------


def sha256_h0() -> list[int]:
    """``H0[i] = floor(frac(sqrt(p_i)) * 2**32)`` for the first eight primes."""
    return [_fractional_root_bits(p, 2, 32) for p in first_primes(8)]


def sha256_k() -> list[int]:
    """``K[i] = floor(frac(cbrt(p_i)) * 2**32)`` for the first sixty-four primes."""
    return [_fractional_root_bits(p, 3, 32) for p in first_primes(64)]


def sha512_h0() -> list[int]:
    """``H0[i] = floor(frac(sqrt(p_i)) * 2**64)`` for the first eight primes."""
    return [_fractional_root_bits(p, 2, 64) for p in first_primes(8)]


def sha512_k() -> list[int]:
    """``K[i] = floor(frac(cbrt(p_i)) * 2**64)`` for the first eighty primes."""
    return [_fractional_root_bits(p, 3, 64) for p in first_primes(80)]


# --------------------------------------------------------------------------
# SHA-3 / Keccak round constants and rho offsets (FIPS 202).
# --------------------------------------------------------------------------

# x^8 + x^6 + x^5 + x^4 + 1, as a 9-bit polynomial mask.
_SHA3_LFSR_POLY = 0x171


def _rc_bit(t: int) -> int:
    """FIPS 202 Algorithm 5: ``rc(t)`` for ``t >= 0``."""
    t %= 255
    if t == 0:
        return 1
    r = 1  # the polynomial x^0
    for _ in range(1, t + 1):
        r <<= 1
        if r & 0x100:
            r ^= _SHA3_LFSR_POLY
    return r & 1


def sha3_rc() -> list[int]:
    """``RC[ir] = sum_j rc(7*ir + j) << (2**j - 1)`` for ``j in 0..6``."""
    out: list[int] = []
    for ir in range(24):
        value = 0
        for j in range(7):
            if _rc_bit(7 * ir + j):
                value |= 1 << ((1 << j) - 1)
        out.append(value)
    return out


def sha3_rot_offsets() -> list[list[int]]:
    """The rho rotation offsets ``rot[y][x]`` from the Keccak lane tour.

    ``(x, y) = (1, 0)`` and ``(x, y) = (y, 2x + 3y mod 5)`` for 24 steps; the
    offset at step ``t`` is ``(t+1)(t+2)/2 mod 64``.  ``rot[0][0] = 0``.
    """
    rot = [[0] * 5 for _ in range(5)]
    x, y = 1, 0
    for t in range(24):
        rot[y][x] = ((t + 1) * (t + 2) // 2) % 64
        x, y = y, (2 * x + 3 * y) % 5
    return rot


# --------------------------------------------------------------------------
# AES S-box, inverse S-box and Rcon (FIPS 197, GF(2^8) mod 0x11B).
# --------------------------------------------------------------------------

_AES_REDUCTION = 0x1B


def gf_mul(a: int, b: int) -> int:
    """Multiply two bytes in GF(2^8) modulo the AES polynomial 0x11B."""
    product = 0
    for _ in range(8):
        if b & 1:
            product ^= a
        high = a & 0x80
        a = (a << 1) & 0xFF
        if high:
            a ^= _AES_REDUCTION
        b >>= 1
    return product


def gf_pow(a: int, exponent: int) -> int:
    result = 1
    while exponent:
        if exponent & 1:
            result = gf_mul(result, a)
        a = gf_mul(a, a)
        exponent >>= 1
    return result


def gf_inv(a: int) -> int:
    """Multiplicative inverse in GF(2^8); ``gf_inv(0) == 0`` by AES convention."""
    if a == 0:
        return 0
    return gf_pow(a, 254)


def xtime(a: int) -> int:
    """Multiply a byte by x (i.e. 2) modulo 0x11B."""
    return ((a << 1) ^ (_AES_REDUCTION if a & 0x80 else 0)) & 0xFF


def _rotl8(value: int, amount: int) -> int:
    return ((value << amount) | (value >> (8 - amount))) & 0xFF


def _aes_affine(b: int) -> int:
    return (
        b
        ^ _rotl8(b, 1)
        ^ _rotl8(b, 2)
        ^ _rotl8(b, 3)
        ^ _rotl8(b, 4)
        ^ 0x63
    ) & 0xFF


def aes_sbox() -> list[int]:
    """``S[a] = affine(gf_inv(a))`` for all 256 bytes."""
    return [_aes_affine(gf_inv(a)) for a in range(256)]


def aes_inv_sbox() -> list[int]:
    """The inverse permutation of :func:`aes_sbox`."""
    forward = aes_sbox()
    inverse = [0] * 256
    for a, s in enumerate(forward):
        inverse[s] = a
    return inverse


def aes_rcon_bytes() -> list[int]:
    """The ten AES round-constant bytes ``01, 02, ..., 36`` by the spec recurrence."""
    out: list[int] = []
    value = 1
    for _ in range(10):
        out.append(value)
        value = xtime(value)
    return out


# --------------------------------------------------------------------------
# Comparison helper: the single routine the mutation controls exercise.
# --------------------------------------------------------------------------


def first_mismatch(expected: list[int], actual: list[int]):
    """Return ``(index, expected, actual)`` for the first difference, else ``None``.

    A length difference is reported at the index where the shorter list ends,
    with the unavailable side reported as ``None``.
    """
    for index in range(min(len(expected), len(actual))):
        if expected[index] != actual[index]:
            return (index, expected[index], actual[index])
    if len(expected) != len(actual):
        index = min(len(expected), len(actual))
        exp = expected[index] if index < len(expected) else None
        act = actual[index] if index < len(actual) else None
        return (index, exp, act)
    return None


# --------------------------------------------------------------------------
# SHA-256 / SHA-512 from the derived constants (used only by the KATs).
# --------------------------------------------------------------------------


def _pad(data: bytes, length_field_bytes: int, block_bytes: int) -> bytes:
    bit_length = len(data) * 8
    padded = bytearray(data)
    padded.append(0x80)
    while len(padded) % block_bytes != block_bytes - length_field_bytes:
        padded.append(0)
    padded += bit_length.to_bytes(length_field_bytes, "big")
    return bytes(padded)


def sha256(data: bytes) -> bytes:
    """SHA-256 of ``data``, built from the derived H0 and K."""
    mask = 0xFFFFFFFF

    def rotr(x: int, n: int) -> int:
        return ((x >> n) | (x << (32 - n))) & mask

    h = sha256_h0()
    k = sha256_k()
    padded = _pad(data, 8, 64)
    for offset in range(0, len(padded), 64):
        block = padded[offset:offset + 64]
        w = [int.from_bytes(block[i * 4:i * 4 + 4], "big") for i in range(16)]
        for i in range(16, 64):
            s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3)
            s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10)
            w.append((w[i - 16] + s0 + w[i - 7] + s1) & mask)
        a, b, c, d, e, f, g, hh = h
        for i in range(64):
            big_s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)
            ch = (e & f) ^ (~e & g)
            temp1 = (hh + big_s1 + ch + k[i] + w[i]) & mask
            big_s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)
            maj = (a & b) ^ (a & c) ^ (b & c)
            temp2 = (big_s0 + maj) & mask
            hh, g, f, e, d, c, b, a = g, f, e, (d + temp1) & mask, c, b, a, (temp1 + temp2) & mask
        h = [(x + y) & mask for x, y in zip(h, [a, b, c, d, e, f, g, hh])]
    return b"".join(x.to_bytes(4, "big") for x in h)


def sha512(data: bytes) -> bytes:
    """SHA-512 of ``data``, built from the derived H0 and K."""
    mask = 0xFFFFFFFFFFFFFFFF

    def rotr(x: int, n: int) -> int:
        return ((x >> n) | (x << (64 - n))) & mask

    h = sha512_h0()
    k = sha512_k()
    padded = _pad(data, 16, 128)
    for offset in range(0, len(padded), 128):
        block = padded[offset:offset + 128]
        w = [int.from_bytes(block[i * 8:i * 8 + 8], "big") for i in range(16)]
        for i in range(16, 80):
            s0 = rotr(w[i - 15], 1) ^ rotr(w[i - 15], 8) ^ (w[i - 15] >> 7)
            s1 = rotr(w[i - 2], 19) ^ rotr(w[i - 2], 61) ^ (w[i - 2] >> 6)
            w.append((w[i - 16] + s0 + w[i - 7] + s1) & mask)
        a, b, c, d, e, f, g, hh = h
        for i in range(80):
            big_s1 = rotr(e, 14) ^ rotr(e, 18) ^ rotr(e, 41)
            ch = (e & f) ^ (~e & g)
            temp1 = (hh + big_s1 + ch + k[i] + w[i]) & mask
            big_s0 = rotr(a, 28) ^ rotr(a, 34) ^ rotr(a, 39)
            maj = (a & b) ^ (a & c) ^ (b & c)
            temp2 = (big_s0 + maj) & mask
            hh, g, f, e, d, c, b, a = g, f, e, (d + temp1) & mask, c, b, a, (temp1 + temp2) & mask
        h = [(x + y) & mask for x, y in zip(h, [a, b, c, d, e, f, g, hh])]
    return b"".join(x.to_bytes(8, "big") for x in h)
