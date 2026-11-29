# P-256 — independent specification

This document specifies the curve and the signing operation independently of any
implementation in this repository. It exists so that FRC-1's proofs and FRC-10's
chain have a specification identity that is not a description of the code.

Primary sources: **FIPS 186-4** (Digital Signature Standard) and **NIST SP 800-186**
(Recommendations for Discrete Logarithm-based Cryptography). The parameters and
formulas below are those standards; the wording here is ours.

`forensics/tools/p256_spec_check.py` checks every constant in §1 and §2 by
arithmetic alone, without importing the implementation.

## 1. Field

```
p  = 2^256 - 2^224 + 2^192 + 2^96 - 1
   = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
```

`F_p` is the field of integers modulo `p`. Elements are `{0, …, p-1}`; the
canonical representative is the unique value in that range. Addition,
subtraction, multiplication and inversion are the ring operations of `F_p`, with
`a^-1` defined for `a ≠ 0` and unique.

## 2. Curve

Short Weierstrass form `y² = x³ + a·x + b` over `F_p`:

```
a = p - 3
b = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b
```

The curve is non-singular: `4a³ + 27b² ≠ 0 (mod p)`.

Base point:

```
Gx = 0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296
Gy = 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5
G  = (Gx, Gy),  satisfying Gy² = Gx³ + a·Gx + b (mod p)
```

Group order and cofactor:

```
n = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
h = 1
```

`n` is prime, `n·G = O` (the point at infinity), and the group of points is
cyclic of order `n` because `h = 1`.

### Group law (affine, complete for the cases used here)

For `P = (x1, y1)`, `Q = (x2, y2)` on the curve:

* `O` is the identity; `-P = (x1, -y1)`.
* If `x1 = x2` and `y1 = -y2`, then `P + Q = O`.
* If `P = Q` and `y1 ≠ 0`: `λ = (3x1² + a) / (2y1)`, else `P + Q = O`.
* Otherwise: `λ = (y2 − y1) / (x2 − x1)`.
* `x3 = λ² − x1 − x2`, `y3 = λ·(x1 − x3) − y1`.

All divisions are inversion in `F_p`; `P + Q` is the group operation.

### Scalar multiplication

`k·P` for `k ∈ Z` uses double-and-add over the binary expansion of `k`, with
`k·P = O` for `k ≡ 0 (mod n)` and `k·P = (k mod n)·P` for `P` in the order-`n`
subgroup. The specification requires only the group-law result; it does not
constrain the algorithm.

## 3. ECDSA over P-256

Public key `Q = d·G` for private `d ∈ [1, n−1]`, `Q ≠ O`.

### Signing

1. `e = H(m)` reduced to an integer, then truncated to the leftmost
   `bitlen(n) = 256` bits: `e = H(m) mod 2^256` for a 256-bit hash.
2. Choose `k ∈ [1, n−1]` (uniform, independent of `e` and `d`).
3. `R = k·G`; `r = x_R mod n`. If `r = 0`, restart at step 2.
4. `s = k⁻¹·(e + r·d) mod n`. If `s = 0`, restart at step 2.
5. Output `(r, s)`.

### Verification

1. Reject unless `r, s ∈ [1, n−1]`.
2. `w = s⁻¹ mod n`; `u1 = e·w mod n`; `u2 = r·w mod n`.
3. `X = u1·G + u2·Q`. If `X = O`, reject.
4. Accept iff `x_X mod n = r`.

## 4. What this specification fixes, and what it does not

Fixed: the field, the curve, the group law, the order, the signing and
verification equations, and the canonical representative of every field element.

Not fixed, and therefore not part of any conformance claim: the scalar
multiplication algorithm, the coordinate system, the representation of field
elements in memory, the randomness source for `k`, and the hash used for `e`
(this document treats `H` as a parameter).

## 5. Conformance an implementation must establish

1. Every field element it accepts is canonical (`0 ≤ x < p`), or it converts to
   canonical form before use.
2. Every group element it accepts is on the curve and in the order-`n` subgroup
   (cofactor 1 makes the second automatic for on-curve points).
3. Its scalar multiplication computes the group-law result of §2.
4. Its signing and verification compute §3 exactly, including the rejection
   conditions and the `r`, `s` range checks.

FRC-1 supplies (3) for the arithmetic kernels it covers; FRC-2 supplies the
memory and secret-lifetime invariants; FRC-5 supplies the per-call-site
obligations; FRC-3 and FRC-4 address leakage and source-to-binary correspondence.
This document is the specification identity those obligations cite, not a proof
of any of them.
