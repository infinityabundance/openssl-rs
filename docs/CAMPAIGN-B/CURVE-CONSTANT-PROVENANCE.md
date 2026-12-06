# CAMPAIGN-B — elliptic-curve constant and X25519 provenance

Status: **deterministic, build-free reference validation only.** This unit
independently models the P-256 / P-384 domain parameters (FIPS 186-4 / SEC 2)
and X25519 (RFC 7748), compares them with the constants committed in the Rust
crate, and exercises an independent RFC 7748 ladder. It does **not** build or
run the crate and does **not** validate the Rust ladder or point arithmetic.

Evidence:

- `forensics/reference/ec_constants_ref.py` — stdlib-only spec model.
- `forensics/reference/test_ec_constants.py` — 11 `unittest` cases.
- `forensics/reference/ec-constants.log` — captured run (`Ran 11 tests ... OK`,
  exit 0).
- Verifier stages `reference-primitive-constants` and `reference-ec-constants`
  in `forensics/campaign-verify.py` (see `COMPACT-VERIFY.md`).

Reproduce:

```
python3 -m unittest forensics.reference.test_ec_constants -v
```

## 1. What is verified

| curve | verified |
|---|---|
| P-256 | `p`, `a`, `b`, `Gx`, `Gy`, `n` in `src/ec/curve_data.rs` equal the FIPS 186-4 / SEC 2 values; `p`, `n` in `src/ec/p256.rs` (`[Limb; 4]`) equal the same; `G` satisfies `y^2 = x^3 + a*x + b (mod p)`; `[n]G = O`. |
| P-384 | `p`, `a`, `b`, `Gx`, `Gy`, `n` in `src/ec/curve_data.rs` equal the FIPS 186-4 / SEC 2 values; the Solinas constant `C_LIMBS` in `src/ec/p384.rs` equals `2^384 - p`; `G` is on the curve; `[n]G = O`. |
| X25519 | `p = 2^255 - 19` encoded as `P_LO` matches; the doubling multiplier `121666` matches RFC 7748's `a24 = 121665` through the algebraic identity below; an independent RFC 7748 ladder reproduces the RFC §5.2 and §6.1 vectors, the scalar-1 identity, and DH commutativity. |

These are properties of the **reference model** and its **identity with the
committed constants/geometry**, plus the correctness of an **independent**
X25519 implementation against published vectors. They are not a safety,
compatibility or constant-time result.

## 2. Literal vs runtime-derived, and the source transforms

| constant | source form | transform used by the test |
|---|---|---|
| P-256 `p`, `n` | **literal** `[Limb; 4]` little-endian in `src/ec/p256.rs` (`FIELD_MODULUS`, `ORDER_MODULUS`) | `sum(limb[i] << 64*i)` |
| P-256 `p,a,b,Gx,Gy,n` | **literal** big-endian byte array `_EC_X9_62_PRIME_256V1_DATA` (276 B: 20-B seed then 8 x 32-B fields) in `src/ec/curve_data.rs` | skip 20-byte seed, read six 32-byte fields big-endian |
| P-256 `h` | literal (`cofactor: 1` in the `EcCurveData` struct) | read from the struct |
| P-384 `p,a,b,Gx,Gy,n` | **literal** big-endian byte array `_EC_NIST_PRIME_384_DATA` (308 B: 20-B seed then 6 x 48-B fields) in `src/ec/curve_data.rs`; `p384.rs::tracked()` **assembles limbs at runtime** from that literal array | skip 20-byte seed, read six 48-byte fields big-endian |
| P-384 `2^384 - p` | **literal** `[Limb; 3]` little-endian (`C_LIMBS`) in `src/ec/p384.rs` | `sum(limb[i] << 64*i)`; compare to `2^384 - p` |
| X25519 `p` | **literal limb form** `P_LO = [0xffffffffffffffed, u64::MAX, u64::MAX, 0x7fffffffffffffff]` in `fe64_tobytes` (with the `2^255 == 19` fold), not a single integer | `sum(limb[i] << 64*i)` |
| X25519 `a24` | **literal** multiplier `121666` in `fe64_mul121666_arr` / `fe51_mul121666_arr`; there is no `121665` literal | see §3 |
| X25519 base `u` | not stored: the caller supplies `9` (RFC 7748 §6.1) | `N/A: caller-supplied`; exercised functionally |
| X25519 `order`, cofactor | not tabulated by the ladder (it relies on scalar clamping) | `N/A: not a stored ladder constant` |

No constant relevant to this check is computed by an opaque runtime routine: the
P-384 limbs are assembled from a literal byte array, and everything else is a
literal limb/byte/integer form.

## 3. The X25519 `a24` correspondence

RFC 7748 §5 defines `a24 = (A - 2)/4 = 121665` and the doubling step

```
z_2 = E * (AA + a24 * E)      with A = x_2 + z_2, B = x_2 - z_2, AA = A^2, BB = B^2, E = AA - BB
```

The OpenSSL-derived Rust code computes `z_2 = E * (BB + 121666 * E)`. Since
`AA = BB + E`, the two are identical:

```
AA + 121665*E = (BB + E) + 121665*E = BB + 121666*E
```

so the crate's literal `121666` is the RFC `a24` in the `BB` form, not a
different constant. The test asserts `121666 - 1 == 121665`, checks the RFC
relation `A = 4*a24 + 2 = 486662`, and confirms the independent ladder (which
uses the `AA + 121665*E` form) reproduces the published X25519 vectors.

## 4. Functional results (independent reference ladder)

| property | result |
|---|---|
| raw ladder `[1]P` with `u = 9` returns `9` (group identity) | PASS |
| clamping `0x01` yields `2^254`; the clamped `X25519` path equals `ladder(2^254, 9)` | PASS |
| DH commutativity `X25519(a, X25519(b,9)) = X25519(b, X25519(a,9))` over 4 deterministic scalars / 6 pairs, all non-zero | PASS |
| RFC 7748 §5.2 vectors (2 independent scalar/u pairs) | PASS |
| RFC 7748 §6.1 Alice/Bob public keys and shared secret | PASS |
| P-256 generator on curve; `[n]G = O` | PASS |
| P-384 generator on curve; `[n]G = O` | PASS |

**KAT status: VERIFIED.** The RFC 7748 test vectors were fetched independently
from `rfc-editor.org/rfc/rfc7748.txt` on 2026-12-01, not taken from the crate's
own tests. The crate's embedded vectors (in `curve25519.rs` tests) happen to
agree, but agreement is reported as a consequence of independent retrieval.

### Transcription corrections made during this unit

The comparison is designed to fail on any disagreement, and it did — on **the
reference's own transcription**, not on the crate:

- The published P-384 order was first written as `...F4372DF9...`; the correct
  SEC 2 / FIPS 186-4 value is `...F4372DDF...`. The `[n]G = O` test and the
  byte-array comparison both failed, identifying the field as `n`. It was
  corrected to the **published** value (not copied from the crate); the
  corrected order then satisfies `[n]G = O`, which independently corroborates
  it.
- The `A = 2*a24 + 2` check was a transcription slip for the correct
  `A = 4*a24 + 2`.

- The limb parser initially skipped the decimal literal `1` in P-384
  `C_LIMBS`, under-reading `2^384 - p`; the parser was corrected to accept
  decimal limbs. The crate value was correct throughout.

These are recorded because a green run after silently editing the reference to
match the crate would not be evidence. Here the crate and the published
standards agree, and the only edits were to the reference's mistranscribed
constants/formula and to a parser bug.

## 5. Mutation controls

Three independently-generated constants are perturbed in memory and the
comparison must detect exactly the perturbed field:

| curve | mutated field | detected |
|---|---|---|
| P-256 | `b` | yes, at `b` |
| P-384 | `gx` | yes, at `gx` |
| X25519 | `p` | yes, at `p` |

## 6. Non-claims

- **Not Rust arithmetic correctness.** The Rust Montgomery ladder
  (`x25519_scalar_mulx`, `x25519_scalar_mult_fe51`), field reductions, and the
  P-256/P-384 point kernels are **not** executed or validated here. The
  build-time Rust↔model differential is `NOT_RUN`.
- **Not constant-time.** The reference ladder and point arithmetic are plain
  Python with branches and are not constant-time; nothing here measures timing.
- **Not full curve validation.** Only the domain parameters and base-point
  membership/order are checked; subgroup/cofactor, twist security, embedding
  degree and CM discriminant are not re-derived.
- **Not cryptographic assurance.** The RFC 7748 vectors are functional
  known-answer tests; they are not Wycheproof/ACVP coverage and are not a NIST
  validation.
- **Priorities-preserving.** No `src/` change, no build, no commit, no safety
  or compatibility claim; AGENTS.md §8 (three axes) and §11 (instruments)
  apply unchanged.

## 7. Build-window consumption

None. This unit ran only `python3` reference suites and the campaign verifier;
no compiler, linker, test build or runtime court was invoked. Per AGENTS.md
§24.3 each reference module was run one at a time (no `unittest discover`).

At the run that produced `campaign-verify-human.log` the live precondition
reported `available = 3.94 GiB`, `cap = min(4, 3.94 - 8) = -4.06 GiB` (below the
2 GiB floor) and `SwapFree = 2000 kB`, so `build-window-precondition` is
`BLOCKED` (never `PASS`), and the three build-dependent stages remain `NOT_RUN`.
