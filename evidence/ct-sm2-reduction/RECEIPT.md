# CT-SM2-REDUCTION — SM2's `dA·r` product moved to the order's Montgomery domain

Status: **`dA·r mod n` converted and measured (2026-12-04); the second product
`(1+dA)⁻¹·(k − r·dA)` is retained on `BN_mod_mul` because its multiplicand is a
signed difference, not a reduced residue.** This closes one of the two
`limbs::rem_fallible` products named in `CT-SM2-MODADD`; the other is recorded,
with the reason, rather than forced.

## 1. Identity

See `IDENTITY.txt`. Headline values: source `902b2c8f5` plus the uncommitted
`src/sm2/sign.rs` change (`765d5b1c…`); before DSO `b7960760…`, after DSO
`7110daa3…`; release gate `67a104d32fa982ca`, **PASS** (exit 0). The "before"
DSO's `src_diff` is empty (`e3b0c442…`), confirming it is exactly HEAD; the
"after" DSO's `src_diff_sha256` is `5af66979…`.

## 2. Mechanism and the one product that could not move

`src/sm2/sign.rs` computed both signing-equation products with `BN_mod_mul →
BN_nnmod → limbs::rem_fallible`. The change applies DSA's route to the first
one only:

- an RAII `OrderMont` owner prepares the order's Montgomery domain once per
  signing operation;
- `dA·r` is converted with `to_montgomery_fixed_width`, multiplied with
  `mod_mul_montgomery_fixed_width`, and stored as an intermediate with
  `store_consttime_fixed` (public width, no value-dependent trim);
- `OrderMont::prepare` is error-queue neutral (mark/pop), so a refused
  preparation leaves no record the authority would not have produced;
- a refused preparation, a refused operand shape, or a refused allocation falls
  back to the authority's exact `BN_mod_mul(tmp, dA, r, n, ctx)`.

**Product B is not mod n as an ordinary residue.** After
`BN_sub(tmp, k, tmp)` the multiplicand is `k − (dA·r mod n) ∈ (−n, n)`, and is
negative roughly half the time. The Montgomery product takes an *ordinary*
residue in `[0, n)`; converting a negative value by magnitude would compute
`|tmp|`, not `tmp mod n`, and change `s`. `BN_mod_mul`/`BN_nnmod` reduces the
signed value correctly, so `BN_mod_mul(s, s, tmp, n, ctx)` is retained
unchanged. Because `BN_nnmod` is still reached by that product, the T28
remainder is reduced, not eliminated.

## 3. ctgrind, `dA` tainted (nonce defined)

Raw: `before/ctgrind.log` (719 errors / 129 contexts), `after/ctgrind.log`
(570 / 126). `classes.txt` in each directory is produced by `classify_ct.py`
from the already-symbolised log.

| class (contexts whose stack contains it) | before | after |
|---|---:|---:|
| `bn::limbs::divide_fallible` | 15 | **12** |
| `bn::limbs::rem_fallible` | 15 | **12** |
| `bn::limbs::mul_fallible` | 18 | 18 |
| `bn::limbs::normalise` | 8 | 8 |
| `set_len` | 1 | 1 |
| `checked_mul` / `checked_add` | 4 / 6 | 4 / 6 |
| **total contexts** | **129** | **126** |
| **total errors** | **719** | **570** |

The Montgomery path itself contributes **zero** contexts: no
`mont::fixed_mont_mul` or `mont::mont_mul_fallible` frame appears in the after
log, so the conversion, product and fixed-width store are branch-free on the
tainted key. The three removed `divide_fallible`/`rem_fallible` contexts are
exactly the `dA·r` reduction.

**Newly exposed T8 length contexts: none.** `normalise`, `set_len`,
`checked_mul` and `checked_add` are unchanged — the fixed-width store avoids
the value-dependent trim a normalising store would add — so the three removed
division contexts are a net reduction with nothing offsetting them. The
remaining 12 division contexts belong to the retained signed product B and to
`ossl_ec_group_do_inverse_ord` on `1+dA`; both are outside this product's
conversion.

## 4. Correctness

- `the_annex_a_signature_is_byte_identical_for_the_published_nonce` still passes
  with the pinned Annex A nonce: `r = F5A03B06…20B3`, `s = B1B6AA29…C1AA`,
  the authority's own known answer. Value-identical at every intermediate.
- New boundary differential `mont_scale_order_matches_bn_mod_mul`: for the SM2
  order, `ordinary ∈ {1, n−1}` and `convert ∈ {1, n−1, n, 2^256−1}` (the
  unreduced-but-below-`R` class), both the normalising and fixed-width stores
  equal `BN_mod_mul` exactly. An even modulus is refused with the error queue
  left empty, so the signing fallback is queue-identical.

## 5. Timing

Provider SM2/SM3 `DigestSign`, 2000 signs/sample, five paired replications,
`taskset -c 1`, inside the court (`timing.txt`):

| build | median µs/sign |
|---|---:|
| authority 3.6.4 | 169.208 |
| before (`b7960760…`) | 722.273 |
| after (`7110daa3…`) | 724.338 |

**+0.286 %** — under the 10 % threshold, so the change is retained (not
reverted). Candidate/authority ratio 4.28×, unchanged generic-BIGNUM profile.

## 6. Gates

- `cargo fmt --all -- --check`: clean.
- `cargo clippy --all-targets -- -D warnings`: clean.
- `cargo test --lib -- --test-threads=4`: **2773 passed / 0 failed / 56
  ignored** (floor 2772; the +1 is the new boundary differential).
- `forensics/tools/ct_release_gate.py` against `7110daa3…`: **PASS**, exit 0,
  matrix complete, every context classified, memory-borne canary fired.
- OOM: one heavy command at a time; cgroup `oom 0`, `oom_kill 0`.

## 7. Safety accounting

No new production unsafe operation without a contract. Added
`OrderMont`/`impl Drop`, `OrderMont::prepare` (`unsafe fn`, `# Safety`) and
`mont_scale_order` (`unsafe fn`, `# Safety`); every raw call inside them has a
`SAFETY:` comment. Unsafe assumptions **relocated** into those two audited
boundaries (the DSA-equal form); the value-dependent remainder on `dA·r` was
**eliminated**; **hidden = 0**. The retained product B is not an unsafe
operation, only a retained value-dependent reduction, and is named here.

## 8. Residual

`CT-SM2-REDUCTION` remains OPEN for the single signed product
`(1+dA)⁻¹·(k − r·dA)`: it is not reducible through the magnitude-only helper
as written. Closing it needs either a constant-time modular subtraction to make
the multiplicand a `[0, n)` residue, or a `div_rem_ct_fallible` reduction
(measured at 2.7× signing cost and still not wired into `BN_nnmod`). Neither is
in this batch.
