#!/usr/bin/env python3
"""An independent ECDSA/P-256 reference model (FRC-10 step 1 / FRC-9 class 8).

This implements `docs/P-256-SPEC.md` from the definition, not from the crate: a
second implementation whose only purpose is to disagree when the first is wrong.
It is not a proof and it is not a conformance vector set; it is the other side of
a differential.

Deterministic nonces only. A test vector needs a fixed `k`; production signing
must never derive `k` this way.

Usage
-----
    python3 forensics/tools/p256_ecdsa_model.py --self-test

SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import argparse
import hashlib
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import p256_spec_check as curve  # noqa: E402

P, A, B, GX, GY, N = curve.P, curve.A, curve.B, curve.GX, curve.GY, curve.N
G = (GX, GY)


def _inverse(value: int, modulus: int) -> int:
    return pow(value, -1, modulus)


def public_key(private: int) -> tuple[int, int]:
    if not 1 <= private <= N - 1:
        raise ValueError("private key outside [1, n-1]")
    point = curve.multiply(private, G)
    assert point is not None
    return point


def sign(private: int, message: bytes, nonce: int, hash_name: str = "sha256") -> tuple[int, int]:
    """Sign per docs/P-256-SPEC.md §3 with an explicit nonce."""
    if not 1 <= private <= N - 1:
        raise ValueError("private key outside [1, n-1]")
    if not 1 <= nonce <= N - 1:
        raise ValueError("nonce outside [1, n-1]")
    digest = hashlib.new(hash_name, message).digest()
    e = int.from_bytes(digest, "big")
    width = N.bit_length()
    if len(digest) * 8 > width:
        e >>= len(digest) * 8 - width  # leftmost bits, not the low bits
    point = curve.multiply(nonce, G)
    assert point is not None
    r = point[0] % N
    if r == 0:
        raise ValueError("r is zero; choose another nonce")
    s = _inverse(nonce, N) * (e + r * private) % N
    if s == 0:
        raise ValueError("s is zero; choose another nonce")
    return r, s


def verify(public: tuple[int, int], message: bytes, signature: tuple[int, int],
           hash_name: str = "sha256") -> bool:
    """Verify per docs/P-256-SPEC.md §3, including every rejection rule."""
    r, s = signature
    if not (1 <= r <= N - 1 and 1 <= s <= N - 1):
        return False
    if public is None:
        return False
    qx, qy = public
    # Canonical representative before curve membership: on_curve evaluates the
    # equation modulo p, so a non-canonical pair could satisfy it while naming a
    # different field element than the one a consumer would parse.
    if not (0 <= qx < P and 0 <= qy < P):
        return False
    if not curve.on_curve(public):
        return False
    digest = hashlib.new(hash_name, message).digest()
    e = int.from_bytes(digest, "big")
    width = N.bit_length()
    if len(digest) * 8 > width:
        e >>= len(digest) * 8 - width
    w = _inverse(s, N)
    u1, u2 = e * w % N, r * w % N
    point = curve.add(curve.multiply(u1, G), curve.multiply(u2, public))
    if point is None:
        return False
    return point[0] % N == r


def self_test() -> int:
    checks: list[tuple[str, bool, str]] = []
    private = 0x519B423D715F8B581F4FA8EE59F4771A5B44C8130B4E3EACCA54A56DDA72B464
    public = public_key(private)
    message = b"openssl-rs FRC-10 reference model"
    signature = sign(private, message, 0x1234567890ABCDEF)
    checks.append(("sign/verify round trip", verify(public, message, signature), ""))
    r, s = signature
    checks.append(("a flipped r is rejected", not verify(public, message, (r ^ 1, s)), ""))
    checks.append(("a flipped s is rejected", not verify(public, message, (r, s ^ 1)), ""))
    checks.append(("r = 0 is rejected", not verify(public, message, (0, s)), ""))
    checks.append(("s = n is rejected", not verify(public, message, (r, N)), ""))
    checks.append(("a changed message is rejected", not verify(public, message + b".", signature), ""))
    checks.append((
        "an off-curve public key is rejected",
        not verify((public[0], public[1] ^ 1), message, signature),
        "",
    ))
    # The public key must be d*G and on the curve.
    checks.append(("public key is on the curve", curve.on_curve(public), ""))
    checks.append(("public key is d*G", public == curve.multiply(private, G), ""))

    width = max(len(name) for name, _, _ in checks)
    failures = 0
    for name, ok, note in checks:
        if not ok:
            failures += 1
        print(f"  {'ok' if ok else 'FAIL':4}  {name:<{width}}  {note}")
    print(f"p256-model: {len(checks) - failures}/{len(checks)} checks passed")
    return 1 if failures else 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)
    if not args.self_test:
        parser.error("--self-test is the only mode")
    return self_test()


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
