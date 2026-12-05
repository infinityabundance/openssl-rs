"""Independent, build-free model of elliptic-curve domain parameters and X25519.

Every value and routine here is derived from the public standards, not
transcribed from the Rust crate:

* P-256 and P-384 domain parameters from the standards:

  - P-256 (a.k.a. secp256r1 / prime256v1 / NIST P-256): FIPS 186-4
    Appendix D.1.2.3 and SEC 2 v2.0 §2.4.2.  The prime is the Solinas
    prime ``p = 2^256 - 2^224 + 2^192 + 2^96 - 1``; ``a = -3``; ``b``,
    ``Gx``, ``Gy``, ``n`` and ``h = 1`` are the standard constants.
  - P-384 (secp384r1 / NIST P-384): FIPS 186-4 Appendix D.1.2.4 and
    SEC 2 v2.0 §2.5.1, with the Solinas prime
    ``p = 2^384 - 2^128 - 2^96 + 2^32 - 1``; ``a = -3``.

  The prime identities are recomputed from the exponent expression rather
  than restated as a decimal literal, and ``a = -3`` is recomputed as
  ``p - 3``.  ``b``, ``Gx``, ``Gy`` and ``n`` are the published constants
  (there is no closed form for them); they are written once here and the
  tests compare them to the crate.

* X25519 from RFC 7748 ("Elliptic Curves for Security", January 2016):
  ``p = 2^255 - 19``, ``A = 486662``, ``a24 = (A - 2) / 4 = 121665``,
  base point ``U(P) = 9``, cofactor 8, and the Montgomery ladder of §5
  (clamping of §5, byte order of §5).

Standard library only.  This module is a *spec model*: it does not build,
link or run the Rust crate and it says nothing about the crate's runtime
behaviour, constant-time discipline, or full conformance.  It models
affine point arithmetic and a Python reference ladder only; it is not a
constant-time implementation and makes no timing claim.

SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

# --------------------------------------------------------------------------
# Standard domain parameters (integers).  Sources are named per constant.
# --------------------------------------------------------------------------

# P-256 — FIPS 186-4 D.1.2.3 / SEC 2 v2.0 §2.4.2.
P256_P = 2**256 - 2**224 + 2**192 + 2**96 - 1
P256_A = P256_P - 3  # a = -3 mod p
P256_B = int(
    "5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b", 16)
P256_GX = int(
    "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296", 16)
P256_GY = int(
    "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5", 16)
P256_N = int(
    "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16)
P256_H = 1

# P-384 — FIPS 186-4 D.1.2.4 / SEC 2 v2.0 §2.5.1.
P384_P = 2**384 - 2**128 - 2**96 + 2**32 - 1
P384_A = P384_P - 3  # a = -3 mod p
P384_B = int(
    "b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875a"
    "c656398d8a2ed19d2a85c8edd3ec2aef", 16)
P384_GX = int(
    "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a38"
    "5502f25dbf55296c3a545e3872760ab7", 16)
P384_GY = int(
    "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c0"
    "0a60b1ce1d7e819d7a431d7c90ea0e5f", 16)
P384_N = int(
    "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf"
    "581a0db248b0a77aecec196accc52973", 16)
P384_H = 1

# X25519 / curve25519 — RFC 7748 §4.1 and §5.
X25519_P = 2**255 - 19
X25519_A = 486662
X25519_A24 = 121665  # (A - 2) / 4
X25519_BASE_U = 9
X25519_COFACTOR = 8
X25519_ORDER = 2**252 + 0x14DEF9DEA2F79CD65812631A5CF5D3ED


# --------------------------------------------------------------------------
# Affine short-Weierstrass arithmetic over F_p: y^2 = x^3 + a*x + b.
# Points are ``(x, y)`` or ``None`` for the point at infinity.
# --------------------------------------------------------------------------


def _inv(x: int, p: int) -> int:
    """Modular inverse of ``x`` mod prime ``p`` (Fermat); ``0 -> 0``."""
    return pow(x % p, p - 2, p)


def point_double(point, p: int, a: int):
    """Double an affine point on ``y^2 = x^3 + a*x + b`` over ``F_p``."""
    if point is None:
        return None
    x, y = point
    if y % p == 0:
        return None  # tangent is vertical -> infinity
    lam = (3 * x * x + a) * _inv(2 * y, p) % p
    xr = (lam * lam - 2 * x) % p
    yr = (lam * (x - xr) - y) % p
    return (xr, yr)


def point_add(left, right, p: int, a: int):
    """Add two affine points; ``None`` is the identity."""
    if left is None:
        return right
    if right is None:
        return left
    x1, y1 = left
    x2, y2 = right
    if x1 % p == x2 % p:
        if (y1 + y2) % p == 0:
            return None  # P + (-P)
        return point_double(left, p, a)
    lam = (y2 - y1) * _inv(x2 - x1, p) % p
    xr = (lam * lam - x1 - x2) % p
    yr = (lam * (x1 - xr) - y1) % p
    return (xr, yr)


def scalar_mul(k: int, point, p: int, a: int):
    """Double-and-add scalar multiplication ``[k]P`` (not constant time)."""
    if k < 0:
        raise ValueError("scalar must be non-negative")
    result = None
    addend = point
    while k:
        if k & 1:
            result = point_add(result, addend, p, a)
        addend = point_double(addend, p, a)
        k >>= 1
    return result


def on_curve(point, p: int, a: int, b: int) -> bool:
    """True iff an affine point satisfies ``y^2 = x^3 + a*x + b`` mod p."""
    if point is None:
        return True
    x, y = point
    return (y * y - (x * x * x + a * x + b)) % p == 0


class Curve:
    """A short-Weierstrass curve ``y^2 = x^3 + a*x + b`` over ``F_p``."""

    __slots__ = ("name", "p", "a", "b", "gx", "gy", "n", "h")

    def __init__(self, name, p, a, b, gx, gy, n, h):
        self.name = name
        self.p = p
        self.a = a
        self.b = b
        self.gx = gx
        self.gy = gy
        self.n = n
        self.h = h

    @property
    def generator(self):
        return (self.gx, self.gy)

    def is_on_curve(self, point) -> bool:
        return on_curve(point, self.p, self.a, self.b)

    def mul(self, k: int, point):
        return scalar_mul(k, point, self.p, self.a)


P256 = Curve("P-256", P256_P, P256_A, P256_B, P256_GX, P256_GY, P256_N, P256_H)
P384 = Curve("P-384", P384_P, P384_A, P384_B, P384_GX, P384_GY, P384_N, P384_H)


# --------------------------------------------------------------------------
# X25519 — RFC 7748 §5.
# --------------------------------------------------------------------------


def _decode_little_endian(data: bytes) -> int:
    return int.from_bytes(data, "little")


def decode_u_coordinate(data: bytes) -> int:
    """Decode a 32-byte u-coordinate, masking the unused high bit (§5)."""
    if len(data) != 32:
        raise ValueError("X25519 u-coordinate must be 32 bytes")
    masked = bytearray(data)
    masked[31] &= 0x7F
    return _decode_little_endian(bytes(masked))


def decode_scalar(data: bytes) -> int:
    """Clamp a 32-byte X25519 scalar exactly as RFC 7748 §5 specifies.

    ``k[0] &= 248``; ``k[31] &= 127``; ``k[31] |= 64``.  The result is
    ``2^254 + 8*t`` for ``0 <= t < 2^251``.
    """
    if len(data) != 32:
        raise ValueError("X25519 scalar must be 32 bytes")
    clamped = bytearray(data)
    clamped[0] &= 248
    clamped[31] &= 127
    clamped[31] |= 64
    return _decode_little_endian(bytes(clamped))


def montgomery_ladder(k: int, u: int, p: int = X25519_P,
                      a24: int = X25519_A24) -> int:
    """RFC 7748 §5 Montgomery ladder on the raw scalar ``k`` (no clamping).

    The conditional swap is written with a branch; this is a reference model,
    not a constant-time implementation.  Returns the affine u-coordinate
    ``x_2 / z_2`` (``0`` when ``z_2 == 0``).
    """
    x1 = u % p
    x2, z2 = 1, 0
    x3, z3 = x1, 1
    swap = 0
    for t in range(254, -1, -1):  # bits = 255
        k_t = (k >> t) & 1
        swap ^= k_t
        if swap:
            x2, x3 = x3, x2
            z2, z3 = z3, z2
        swap = k_t

        a = (x2 + z2) % p
        aa = a * a % p
        b = (x2 - z2) % p
        bb = b * b % p
        e = (aa - bb) % p
        c = (x3 + z3) % p
        d = (x3 - z3) % p
        da = d * a % p
        cb = c * b % p
        x3 = (da + cb) ** 2 % p
        z3 = x1 * ((da - cb) ** 2 % p) % p
        x2 = aa * bb % p
        z2 = e * ((aa + a24 * e) % p) % p

    if swap:
        x2, x3 = x3, x2
        z2, z3 = z3, z2

    return x2 * pow(z2, p - 2, p) % p


def x25519(k_bytes: bytes, u_bytes: bytes, p: int = X25519_P) -> bytes:
    """The public X25519(k, u) function (RFC 7748 §5), clamping applied."""
    k = decode_scalar(k_bytes)
    u = decode_u_coordinate(u_bytes)
    return montgomery_ladder(k, u, p).to_bytes(32, "little")


def x25519_base(k_bytes: bytes) -> bytes:
    """``X25519(k, 9)`` with the RFC 7748 base u-coordinate."""
    return x25519(k_bytes, X25519_BASE_U.to_bytes(32, "little"))


def first_mismatch(expected, actual):
    """Return ``(index, expected, actual)`` for the first differing element."""
    for index, (exp, act) in enumerate(zip(expected, actual)):
        if exp != act:
            return index, exp, act
    if len(expected) != len(actual):
        index = min(len(expected), len(actual))
        exp = expected[index] if index < len(expected) else "<missing>"
        act = actual[index] if index < len(actual) else "<missing>"
        return index, exp, act
    return None
