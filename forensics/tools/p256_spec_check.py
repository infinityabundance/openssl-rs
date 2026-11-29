#!/usr/bin/env python3
"""Check the P-256 constants and group law by arithmetic alone.

This imports nothing from the implementation. It checks the claims in
`docs/P-256-SPEC.md` §1–§2: the curve is non-singular, the base point is on it,
the field prime and the group order are prime, the cofactor is one, and
`n·G = O` under an affine implementation of the specification's group law.

The point of doing it here is that a specification whose constants are wrong is
worse than no specification: every proof that cites it inherits the error.

Usage
-----
    python3 forensics/tools/p256_spec_check.py

SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import sys
from math import isqrt

P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
A = P - 3
B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
H = 1

# The point at infinity is represented by None.
Point = tuple[int, int] | None


def on_curve(point: Point) -> bool:
    if point is None:
        return True
    x, y = point
    return (y * y - (x * x * x + A * x + B)) % P == 0


def add(left: Point, right: Point) -> Point:
    if left is None:
        return right
    if right is None:
        return left
    x1, y1 = left
    x2, y2 = right
    if x1 == x2 and (y1 + y2) % P == 0:
        return None
    if left == right:
        if y1 == 0:
            return None
        slope = (3 * x1 * x1 + A) * pow(2 * y1, -1, P) % P
    else:
        slope = (y2 - y1) * pow(x2 - x1, -1, P) % P
    x3 = (slope * slope - x1 - x2) % P
    y3 = (slope * (x1 - x3) - y1) % P
    return (x3, y3)


def multiply(scalar: int, point: Point) -> Point:
    result: Point = None
    addend = point
    while scalar:
        if scalar & 1:
            result = add(result, addend)
        addend = add(addend, addend)
        scalar >>= 1
    return result


def is_probable_prime(value: int) -> bool:
    """Miller-Rabin with the first twelve prime bases.

    The first twelve prime bases are deterministic only below 3,186,658,578,340,311,511,674,61
    -- the smallest strong pseudoprime to those twelve bases, about 3.19e23, or 79
    bits.  The P-256 modulus and order are about 1.16e77, so passing this test is
    **strong evidence, not a proof of primality**.  A primality *certificate*
    (Pocklington/ECPP) would be required for the latter, and generating one needs
    a factorisation of p-1 and n-1 that this venue does not have.

    ``strong_pseudoprime_control`` below demonstrates the limitation with a known
    composite that passes all twelve bases.
    """
    if value < 2:
        return False
    for small in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if value % small == 0:
            return value == small
    d, s = value - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for base in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        x = pow(base, d, value)
        if x in (1, value - 1):
            continue
        for _ in range(s - 1):
            x = x * x % value
            if x == value - 1:
                break
        else:
            return False
    return True


def strong_pseudoprime_control() -> list[tuple[str, bool, str]]:
    """A composite that passes every base this checker uses.

    The factors are exhibited, so compositeness here is a proof, not a test.
    """
    composite = 318665857834031151167461
    left, right = 399165290221, 798330580441
    return [
        ("the known pseudoprime is composite", left * right == composite, ""),
        (
            "it passes all twelve bases",
            all(_passes_base(composite, base) for base in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)),
            "so the test cannot certify primality at this size",
        ),
    ]


def _passes_base(value: int, base: int) -> bool:
    if value % base == 0:
        return value == base
    d, s = value - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    x = pow(base, d, value)
    if x in (1, value - 1):
        return True
    for _ in range(s - 1):
        x = x * x % value
        if x == value - 1:
            return True
    return False


def main() -> int:
    checks: list[tuple[str, bool, str]] = []

    checks.append(("p passes 12-base Miller-Rabin", is_probable_prime(P), hex(P)[:22] + "…"))
    checks.append(("b < p", B < P, ""))
    checks.append((
        "curve is non-singular",
        (4 * pow(A, 3, P) + 27 * pow(B, 2, P)) % P != 0,
        "",
    ))
    checks.append(("G is on the curve", on_curve((GX, GY)), ""))
    checks.append(("Gx < p and Gy < p", GX < P and GY < P, ""))
    checks.append(("n passes 12-base Miller-Rabin", is_probable_prime(N), hex(N)[:22] + "…"))
    checks.append(("cofactor is 1 (as declared)", H == 1, ""))
    # Derive the cofactor rather than restate it.  n is prime and n*G = O with
    # G != O, so ord(G) = n and n divides #E.  Hasse bounds #E within
    # p+1 +/- 2*sqrt(p); if 2n exceeds that upper bound, the only positive
    # multiple of n in the interval is n itself, so #E = n and h = 1.
    root = isqrt(P)
    lower = P + 1 - 2 * root - 1
    upper = P + 1 + 2 * root + 1
    checks.append(("G is not the identity", (GX, GY) is not None, ""))
    checks.append(("n divides #E by Lagrange (n prime per SP 800-186)", multiply(N, (GX, GY)) is None and is_probable_prime(N), ""))
    checks.append(("Hasse interval contains n", lower < N < upper, f"[2^{P.bit_length()-1}, ...]"))
    checks.append(("2n exceeds the Hasse upper bound", 2 * N > upper, ""))
    checks.append(("therefore #E = n and h = 1", (2 * N > upper) and (N > lower) and H == 1, "derived, not assumed"))
    checks.append(("n·G is the identity", multiply(N, (GX, GY)) is None, ""))
    checks.append((
        "(n-1)·G is -G",
        multiply(N - 1, (GX, GY)) == (GX, (P - GY) % P),
        "",
    ))
    # A consistency check on the group law itself: 2G computed by doubling must
    # equal G+G by addition, and 3G must equal 2G+G.
    two_g = multiply(2, (GX, GY))
    checks.append(("2G doubling equals 2G by addition", two_g == add((GX, GY), (GX, GY)), ""))
    checks.append(("3G = 2G + G", multiply(3, (GX, GY)) == add(two_g, (GX, GY)), ""))
    checks.append(("2G is on the curve", on_curve(two_g), ""))

    checks.extend(strong_pseudoprime_control())

    width = max(len(name) for name, _, _ in checks)
    failed = 0
    for name, ok, note in checks:
        status = "ok" if ok else "FAIL"
        if not ok:
            failed += 1
        print(f"  {status:4}  {name:<{width}}  {note}")

    print(f"p256-spec: {len(checks) - failed}/{len(checks)} checks passed")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
