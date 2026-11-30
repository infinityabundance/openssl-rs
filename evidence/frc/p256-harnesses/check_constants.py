#!/usr/bin/env python3
"""FRC-P256 — independent constant checks for the P-256 field and order kernels.

These are *arithmetic* checks (Python big integers), not Kani proofs: they verify
that the literals `src/ec/p256.rs` carries at staging `d0a1c551` are the values
their doc comments claim, and that `N0`/`R2`/`ORDER_MINUS_2` are what the REDC and
Fermat arguments need. They complement the Kani structural harness
`06_domain_separation.rs`; they are not a substitute for it.

Usage: python3 evidence/frc/p256-harnesses/check_constants.py
Exit 0 iff every check holds.
"""

from __future__ import annotations

import sys

M64 = 1 << 64

# Literals copied byte-identically from src/ec/p256.rs (staging d0a1c551).
FIELD_MODULUS = [
    0xFFFF_FFFF_FFFF_FFFF,
    0x0000_0000_FFFF_FFFF,
    0x0000_0000_0000_0000,
    0xFFFF_FFFF_0000_0001,
]
ORDER_MODULUS = [
    0xF3B9_CAC2_FC63_2551,
    0xBCE6_FAAD_A717_9E84,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_0000_0000,
]
ORDER_MINUS_2 = [
    0xF3B9_CAC2_FC63_254F,
    0xBCE6_FAAD_A717_9E84,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_0000_0000,
]
FIELD_N0 = 1
ORDER_N0 = 0xCCD1_C8AA_EE00_BC4F
FIELD_R2 = [
    0x0000_0000_0000_0003,
    0xFFFF_FFFB_FFFF_FFFF,
    0xFFFF_FFFF_FFFF_FFFE,
    0x0000_0004_FFFF_FFFD,
]
ORDER_R2 = [
    0x8324_4C95_BE79_EEA2,
    0x4699_799C_49BD_6FA6,
    0x2845_B239_2B6B_EC59,
    0x66E1_2D94_F3D9_5620,
]

N = (1 << 256) - (1 << 224) + (1 << 192) + (1 << 96) - 1


def val(limbs: list[int]) -> int:
    return sum(limb << (64 * i) for i, limb in enumerate(limbs))


def is_probable_prime(n: int, bases: tuple[int, ...]) -> bool:
    if n < 2:
        return False
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for a in bases:
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def main() -> int:
    checks: list[tuple[str, bool]] = []
    p = val(FIELD_MODULUS)
    n = val(ORDER_MODULUS)

    checks.append(("FIELD_MODULUS == 2^256 - 2^224 + 2^192 + 2^96 - 1", p == N))
    checks.append(
        (
            "ORDER_MODULUS == 0xffffffff00000000ffffffffffffffff"
            "bce6faada7179e84f3b9cac2fc632551",
            n
            == int(
                "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
                16,
            ),
        )
    )
    checks.append(("p is odd", p & 1 == 1))
    checks.append(("n is odd", n & 1 == 1))
    checks.append(("p > 2^255", p > (1 << 255)))
    checks.append(("n > 2^255", n > (1 << 255)))
    checks.append(("FIELD_N0 == -p0^-1 mod 2^64", FIELD_N0 == (-pow(p % M64, -1, M64)) % M64))
    checks.append(("ORDER_N0 == -n0^-1 mod 2^64", ORDER_N0 == (-pow(n % M64, -1, M64)) % M64))
    checks.append(("(p0*FIELD_N0 + 1) % 2^64 == 0", (p % M64 * FIELD_N0 + 1) % M64 == 0))
    checks.append(("(n0*ORDER_N0 + 1) % 2^64 == 0", (n % M64 * ORDER_N0 + 1) % M64 == 0))
    checks.append(("ORDER_MINUS_2 == n - 2", val(ORDER_MINUS_2) == n - 2))
    checks.append(("FIELD_R2 == 2^512 mod p", val(FIELD_R2) == pow(2, 512, p)))
    checks.append(("ORDER_R2 == 2^512 mod n", val(ORDER_R2) == pow(2, 512, n)))
    checks.append(("p != n", p != n))
    checks.append(("FIELD_R2 != ORDER_R2", FIELD_R2 != ORDER_R2))
    checks.append(("p is probable prime (MR bases 2,3,5,7,11)", is_probable_prime(p, (2, 3, 5, 7, 11))))
    checks.append(("n is probable prime (MR bases 2,3,5,7,11)", is_probable_prime(n, (2, 3, 5, 7, 11))))

    ok = True
    for label, result in checks:
        print(f"{'PASS' if result else 'FAIL'}  {label}")
        ok &= result
    print(f"\n{len(checks)} checks, {sum(1 for _, r in checks if r)} passed")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
