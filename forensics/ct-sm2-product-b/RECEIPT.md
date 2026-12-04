# CT-SM2-PRODUCT-B — fixed subtraction and fixed-store inverse for SM2 product B

Status: **fixed, measured, release gate PASS (2026-12-04).** Source `b6cc3b23c`
(working tree clean); receipt and raw evidence retained in
`evidence/ct-sm2-product-b/` with `IDENTITY.txt`.

Scope: `sm2_sig_gen` on `NID_sm2`, valid private key `dA ∈ [1, n-1]`, builtin
method table. Not covered: a method-supplied `field_inverse_mod_ord` (staged but
not measured), a negative or `>= n` private key (falls back), an even order, and
physical timing / dudect.

## 1. The two missing pieces

**Constant-pattern below-`n` subtraction.** `limbs::mod_sub_fixed_top_in_place`
already existed (a value borrow, two masked conditional additions of the
modulus, every loop bound the public width). It had no `bn::arith` entry and no
fixed-width store, so this batch adds `mod_sub_reduced_ct_fixed`: stage the
minuend at `m.len()`, call `mod_sub_fixed_top_into`, and write the result with
`store_consttime_fixed`. `k − r·dA mod n` is now a non-negative residue in
`[0, n)` at the order's public width, with no sign for the next product to
interpret. The routine's carry accumulation was also changed from a `u128` sum
to `overflowing_add`, removing the debug profile's overflow-check branch
(2 ctgrind contexts at `mod_sub_fixed_top_in_place`).

**Fixed-store inverse.** The shared `ossl_ec_group_do_inverse_ord` reaches
`ec_field_inverse_mod_ord`, whose `bn_mod_exp_mont_fixed_top` is the crate's
normalising substitution. This batch adds the per-call entry
`ossl_ec_group_do_inverse_ord_fixed_top` and a `fixed_top` arm in
`ec_field_inverse_mod_ord_impl`: Fermat inversion over the **public** exponent
`n−2` runs through `bn_mod_exp_mont_public_exponent`, which forces the
constant-time schedule and stores at the order's public limb count — the same
per-call fixed-store shape DSA uses. `1 + dA` is now produced by
`mod_add_reduced_ct_fixed` as well, so the ladder stages a public length.

With both residues fixed-width and below `n`, the second product also runs
through the prepared order Montgomery domain (`mont_scale_order`), and the
signed Barrett path (`barrett_mul_signed` / `BN_mod_mul` + `BN_nnmod`) is gone
from the signing equation. `BN_mod_mul` remains only for a degraded order
(negative `dA` or even `n`, neither a valid SM2 key) or a refused allocation.

## 2. ctgrind before / after

Same test binary profile and harness; `valgrind --tool=memcheck`, 24 callers.

| run | before | after |
|---|---|---|
| `dA` tainted | **612 errors / 120 contexts** | **348 / 61** |
| `CTGRIND_NONCE=1` (`dA` + nonce) | **104409 / 190** | **104144 / 171** |
| control (`CTGRIND_CONTROL=1`) | — | fires: 348→352 errors, 61→62 contexts, the extra context at the test's own tainted branch |

Removed top-frame classes (`before → after`, conditional-jump classification):

* `barrett::fixed_mul` 9 → 0
* `memmove` 12 → 0 in the `dA`-only run (the nonce run keeps the EC-ladder 12)
* `limbs::normalise_branchless` 4 → 0
* `limbs::normalise` 2 → 0 and `limbs::normalise_consttime` 2 → 0
* `limbs::sub_fallible` 2 → 0, `limbs::cmp` 2 → 0
* `BN_sub` 1 → 0, `arith::pad_secret` 1 → 0, `arith::run_mont_ladder` 1 → 0
* the allocation/copy frames those paths owned (`malloc`/`realloc`,
  `copy_nonoverlapping`, `maybe_is_nonoverlapping`, `from_raw_parts`,
  `checked_mul`, `index_mut`, `Ord::min`)

**What remains in the `dA`-only run is the DER export of the tainted `s` at the
authorised boundary.** The only class-count increase is inside `bit_len`
(`next_back` / `rposition` 1 → 2) reached from `encode_der_integer`, which
`ossl_sm2_internal_sign` runs on the returned signature before the test
declassifies it; the same export already appeared before the change as
`encode_der_length` / `to_bytes`. No signing-arithmetic class was added.
`mod_sub_fixed_top_in_place` and the inverse base staging now contribute **0**
conditional contexts.

## 3. Correctness

* Annex A pinned nonce: `the_annex_a_signature_is_byte_identical_for_the_published_nonce`
  passes — `r` and `s` byte-identical to the published vector, and the produced
  signature verifies on the same key.
* New `mod_sub_reduced_ct_fixed_matches_bn_mod_sub_over_boundary_shapes` is the
  subtraction differential against `BN_mod_sub` (= `BN_sub` + `BN_nnmod`):
  `k < r·dA` (a borrow), equality, `dA = n-1` (with `k = 1` and the equality
  partner), order-boundary shapes, and a 256-case deterministic sweep; each
  result is below `n` and keeps the order's public limb width.
* `cargo fmt --all -- --check` clean; `cargo clippy --all-targets -- -D warnings`
  clean; `cargo test --lib -- --test-threads=4` **2777 passed / 0 failed / 56
  ignored** (floor 2776).

## 4. Timing

Release libcrypto pair, five paired replications, `taskset -c 1`, 2000
signs/sample:

| build | median µs/sign |
|---|---:|
| before (`a4207f8a…`) | 707.357 |
| after (`8af3786e…`) | 698.898 |

**−1.20 %**, below the 10 % revert threshold; retained.

## 5. Release gate

`forensics/tools/ct_release_gate.py` on the after pair (`libcrypto 8af3786e…`,
`libssl a5f61a31…`, canary `1d919706…`, gate identity `fdf014a4c1af1e00`):
**PASS** — required matrix complete, 0 carrier, 0 recombination, every context
classified, memory-borne canary fired. The residue is reported above and is not
certified clean.

## 6. Safety accounting

No ABI change (`#[no_mangle]` surface unchanged; all additions are
`pub(crate)`). New unsafe items each carry a `# Safety` section:
`mod_sub_reduced_ct_fixed`, `stage_fixed_width`,
`ec_field_inverse_mod_ord_fixed_top`, `ossl_ec_group_do_inverse_ord_fixed_top`.

* **Eliminated:** the signed-difference reduction (`BN_sub` + `BN_nnmod` +
  Barrett) and the normalised inverse on the SM2 product path.
* **Relocated:** the inverse base is staged at the modulus' public width; the
  fixed subtraction's borrow and two conditional additions are masked.
* **Hidden:** 0.
* **Retained:** the DER export of the returned `s` (authorised output) and the
  EC-ladder classes present in the nonce-inclusive run.

## 7. Evidence map

`evidence/ct-sm2-product-b/`: `IDENTITY.txt`; `before-sign.log`,
`after-sign.log`, `before-nonce.log`, `after-nonce.log`, `after-control.log`;
`.classes` and `.stdout` companions; `timing.txt`; `gate.stdout`,
`gate-report.json`, `gate-runs/`; `build_pair.sh`; `source_commit.txt`.
