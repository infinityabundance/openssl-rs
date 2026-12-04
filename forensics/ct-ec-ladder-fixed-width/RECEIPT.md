# CT-EC-LADDER-FIXED-WIDTH — P-384/P-521 ladder over the field's public width

Status: **DONE for the ladder step; `CT-EC-LADDER-POST` OPEN.** Source
`e54ac3b92` (working tree clean for `src`). The ladder keeps its four projective
coordinates at the modulus' public limb count from `ladder_pre` to `ladder_post`;
the public `EC_POINT` representation and the public `BN_consttime_swap` are
unchanged. Evidence: `evidence/ct-ec-ladder-fixed-width/` (`IDENTITY.txt`,
`pfp11-diff.json`, `raw/`).

Scope: `ossl_ec_scalar_mul_ladder` on exactly P-384 and P-521, where
`p384::admits`/`p521::admits` and the admitted reduction hold. Every other curve
(including the Montgomery method's other users) keeps the authority's normalising
step. `ladder_post` and affine export still normalise.

## 1. Producer / consumer diagnosis (corrected consumer identity)

Producer: `ossl_ec_GFp_mont_field_mul` → `BN_mod_mul_montgomery`; its `store`
calls `limbs::normalise` and trims the `BigNum` magnitude, so `d.len()` becomes a
function of the secret coordinate. The ladder's `BN_mod_add_quick`/`BN_mod_sub_quick`
/`BN_mod_lshift*_quick` stores and `BN_consttime_swap` trim in the same way.

Corrected consumer identity: the leak is **two** length-dependent reads inside
`BN_mod_mul_montgomery`, not `pad_to` alone:

1. the operand clone in `parts_fallible` → `try_clone_slice` (`mont.rs:1121/1126`);
2. `pad_to`'s `take = v.len().min(n)` and its `copy_from_slice` (`mont.rs:1143-1147`).

The T8 note's `18` was a top-frame count. With full-stack grouping the baseline
logs show 46 copy-class contexts, of which 45 are associated with the ladder step
(10 explicitly under `ossl_ec_GFp_simple_ladder_step`; 35 carry truncated stacks
whose innermost EC frame is the step). This receipt does not claim the literal
`18`; it reports the full-stack grouping and the same mechanism.

## 2. Step differential (landed first, as required)

`smpl::tests::the_mont_ladder_step_is_bit_identical_to_the_authoritys_step`
compares, for P-384 and P-521, the authority's normalising
`ossl_ec_GFp_simple_ladder_step` against the fixed-width
`ossl_ec_GFp_mont_ladder_step` over the seven edge shapes (zero, one, `p-1`,
top limb alone, full-width pattern, trimmed pattern, random) and 41 deterministic
random inputs each. It asserts value equality for all six coordinates and that
each X/Z output is the exact zero-extension of the authority's magnitude to `n`
limbs. PASS.

## 3. Fixed helpers and the step

* `bn::arith::mod_lshift_quick_fixed` / `mod_lshift1_quick_fixed`: one-bit
  doubling with a masked conditional subtraction over the public width, storing
  through `store_consttime_fixed` (the authority's `BN_mod_lshift*_quick` shifts
  by a value-dependent window and compares).
* `smpl::ossl_ec_GFp_mont_ladder_step`: same `ecp_smpl.c:1560-1623` dataflow
  (13 multiplies, 7 squarings, 6 adds, 6 subtractions, 3 shifts), products via
  `mod_mul_montgomery_fixed_width`, add/sub via `mod_add_reduced_ct_fixed` /
  `mod_sub_reduced_ct_fixed`, every result stored with `store_consttime_fixed`.
* `stage_coordinate_fixed` / `stage_point_xz_fixed`: one staging pass at the
  boundary (`ladder_pre` → loop); the trimmed `d.len()` read here is the single
  relocated length residual.
* `bn::mont::fixed_mont_mul` now dispatches to the admitted Solinas/Mersenne
  kernel, as `BN_mod_mul_montgomery` does. Guard:
  `smpl::tests::the_fixed_width_mont_mul_uses_the_admitted_kernel` asserts the
  admission shape `(mersenne, solinas, n0, is_p384, is_p521)` and that the probe
  counter moves for both curves. Without this the P-521 path takes generic SOS
  and regresses.

## 4. Ladder-local conditional swap

`ec::mult::ec_point_cswap_fixed` swaps exactly `width = group->field.d.len()`
limbs of X and Z under a `wrapping_neg` mask, never calling `limbs::normalise`,
and reports failure if either magnitude is not at the ladder width. Y is not
swapped (the step neither reads nor writes it; `ladder_post` recomputes `r->Y`).
The public `BN_consttime_swap` is untouched. Negative control:
`pfp2_tests::fixed_cswap_mask_is_the_all_ones_expansion` shows a raw condition
(`mask = 1`) fails to swap and is detected.

## 5. Measured ctgrind (P-384, same harness, debug test binary)

| run | before | after | step copy contexts |
|---|---|---|---|
| scalar-mul, scalar tainted | 278404 errors / 113 contexts | 92663 / 102 | 45 → **0** |
| sign, key+nonce tainted | 278305 / 128 | 92743 / 111 | 45 → **0** |

After the change every copy-class context is under
`ossl_ec_GFp_simple_ladder_post` (47 scalar / 46 sign); no copy-class context
contains the fixed step, and no `store_consttime_fixed`, `mod_*_fixed` or shift
helper appears in any taint context. The two contexts that now name
`ossl_ec_GFp_mont_ladder_step` are the **pre-existing** `solinas::mul_c`
`debug_assert`/u128-check branches inside the admitted kernel (baseline reached
them through `BN_mod_mul_montgomery`; 2 contexts, now 4 scalar / 6 sign). They are
debug-only and compile out of release; no secret-dependent branch was added by
this batch. Control (`CTGRIND_CONTROL=1`) still fires.

## 6. Residual: `CT-EC-LADDER-POST`

`ladder_post` and the affine export still run through the normalising
`BN_mod_mul_montgomery`, so its copy contexts remain. Their severity depends on
the caller: for **ECDSA** the final affine x is the published `r` (public), so
the length is legitimately observable; for **ECDH** the shared x-coordinate is
the secret output, so a secret-derived length there is a genuine (negligible,
`~2^-64`) residual. The new ledger item records that distinction. Closing it
needs the same fixed-width treatment applied to `ladder_post`/affine export, or
an argument that the boundary's length is authorised for each reachable caller.

## 7. Timing (paired sign, 5 replications, order rotated, `taskset -c 1`)

| curve | candidate median | recorded same-machine baseline | delta | ratio vs authority |
|---|---|---|---|---|
| P-384 | 994.9 µs | 1109.9 µs | **−10.4 %** | 2.55 (was 2.82) |
| P-521 | 1710.6 µs | 1815.2 µs | **−5.8 %** | 1.83 (was 1.94) |

Within the 10 % revert bound; both curves are faster. Raw medians under
`raw/timing/`.

## 8. Correctness and same-digest re-verification

* **PFP-11 PASS**, candidate libcrypto `1566cc3a…`: P-384/P-521 ECDSA 48 each
  (+96 cross-verifications), `sign_ex` 48 each, `k·G`/`k·P` 16 each, Ed25519 32,
  X25519 36; 0 mismatches. `pfp11-diff.json`, raw under `raw/pfp11/`.
* **Release gate PASS** (exit 0), identity `d96ed9292894d07d`, libcrypto
  `1566cc3a…`, libssl `3d013be3…`, canary `9905dc99…` fired (2 `key::decap`
  carriers); ECDSA 6 residue / 0 carrier, RSA CRT rows PASS, recombination
  control SILENT. `raw/gate-report.json`.
* **RSA / P-256 at the same digest:** the gate's BN, RSA (crt, crt_exp,
  crt_primes, crt_dec, noncrt) and P-256 ECDSA entry points all ran on
  `1566cc3a…` and passed; this is the artifact-level re-verification for the
  shared fixed helpers.
* **SM2:** the changed `fixed_mont_mul` dispatch is admitted only for P-384/P-521;
  the SM2 order modulus takes the generic arm unchanged, and the guard test
  proves the admission predicate. SM2's shared fixed add/sub/inverse sites are
  covered by the 2,780-test library suite at source `e54ac3b92`. No DSO-bound SM2
  differential at `1566cc3a…` was run: **NOT_RUN** at artifact level.
* Local gate: `cargo fmt --check` clean, `cargo clippy --all-targets -- -D
  warnings` clean, `cargo test --lib -- --test-threads=4` **2780 passed / 0
  failed / 56 ignored** (floor 2777; +3 tests).

## 9. Residuals

* `CT-EC-LADDER-POST` (above) is the remaining copy class on this path.
* The `mul_c` debug-only contexts are a property of the pre-existing admitted
  kernel, not a new branch; they are visible because the fixed step now calls
  that kernel directly.
* The staging pass reads each coordinate's trimmed length once per scalar
  multiplication; this is a relocation of the length read, not an elimination,
  and is bounded to four coordinates plus the input X.
* Not claimed: dudect/BINSEC/physical-channel evidence; `ladder_post`; curves
  other than P-384/P-521.
