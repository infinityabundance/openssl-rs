# CT-EC-FIELD-COORD-WIDTH — design note and landed result

Status: **implemented for the ladder step at `e54ac3b92`**; `ladder_post`
remains (`CT-EC-LADDER-POST`). The implemented design is §3 with the
boundary narrowed as described in §7. The original diagnosis and baseline
measurements are retained below. Receipt:
`forensics/ct-ec-ladder-fixed-width/RECEIPT.md`.

## 1. Diagnosis (P-384/P-521 Montgomery ladder)

Producer (why the coordinate's length is a value property):

1. `ossl_ec_scalar_mul_ladder` (`src/ec/mult.rs:363-365`) sets
   `BN_FLG_CONSTTIME` on the request and point coordinates, then runs the
   generic loop (`:570-599`) for every non-P-256 method. P-384/P-521 select
   `EC_GFp_mont_method`, so `field_mul = ossl_ec_GFp_mont_field_mul`
   (`src/ec/mont.rs:107`, `:372`).
2. `ossl_ec_GFp_mont_field_mul` calls `BN_mod_mul_montgomery`
   (`src/bn/mont.rs:1111`). Its result is written through `store`
   (`:1170`), which calls `limbs::normalise` (`src/bn/bignum.rs:678`,
   `src/bn/limbs.rs:41-45`) and trims leading zero limbs. The EC_POINT
   coordinates are ordinary `BigNum`s (`EcPoint.x/y/z`), so the trimmed
   `d.len()` is now a function of the secret coordinate.
3. The ladder step's non-multiply stores are also normalising:
   `mod_add_reduced_ct` (`src/bn/arith.rs:752`), `BN_mod_sub_quick`,
   `BN_mod_lshift_quick`/`BN_mod_lshift1_quick`
   (`src/ec/smpl.rs:2445-2478`), and `ladder_pre` (`:2313-2368`).
   `BN_consttime_swap` also normalises both coordinates after each per-bit
   swap (`src/bn/bignum.rs:1602-1603`).

Consumer (where the secret length is read):

- `BN_mod_mul_montgomery` tests `ad.len()/bd.len()` and then calls
  `pad_to(&ad, n)` (`src/bn/mont.rs:1142-1147`). `pad_to` computes
  `take = v.len().min(n)` and `copy_from_slice(&v[..take])`
  (`src/bn/arith.rs:1719-1723`) — the `min`, the slice bounds and the
  `memmove` are all value-dependent reads of the trimmed length.
- The same `pad_to`/`len` shape is in `fixed_mont_mul`
  (`src/bn/mont.rs:985-995`), reached by the shared
  `mod_mul_montgomery_fixed_width` (RSA CRT/SM2), not by the EC step
  directly; recording it here because it is the same class and would become
  the EC entry if the fixed store is reused.
- On P-384/P-521 the reduction itself is the specialised Solinas/Mersenne
  kernel (`src/bn/mont.rs:1149-1152`), which already returns exactly `n`
  limbs; only `pad_to`'s input copy is the leak.

Measured baseline (re-measured, §5): complete P-384 signing and P-384
scalar multiplication each retain **18 length-dependent copy contexts** under
`ossl_ec_GFp_mont_field_mul`/`ossl_ec_GFp_simple_ladder_step` →
`BN_mod_mul_montgomery`; P-384 `sign_ex` is 2 contexts / 2 errors at the
authority's published-`s` boundary (`forensics/ct-t8-fixed-width/RECEIPT.md`
§2).

## 2. Why a field-multiply-local patch is not the smallest sound step

Storing only `field_mul`'s result at width `n` does not break the cycle:
the first multiply of each step reads `r->x`/`s->x`/`r->z`/`s->z`, which
were last written by the previous step's `mod_add_reduced_ct`,
`BN_mod_sub_quick` or `BN_mod_lshift*`, all of which trim. The per-bit
`ec_point_cswap` → `BN_consttime_swap` then trims again before the next
step. So `pad_to` would still see a secret-derived length every iteration.

## 3. Smallest coherent design (bounded to the EC scalar-mult ladder)

Keep the four projective coordinates at the field's **public limb count `n`**
for the whole ladder, in local fixed-width state, and normalise only at the
boundary:

1. A Montgomery-aware ladder step (selected when
   `meth.field_mul == ossl_ec_GFp_mont_field_mul`, next to the existing
   `ossl_ec_GFp_simple_ladder_step`) that consumes/produces fixed-width
   operands. Reuse `mod_mul_montgomery_fixed_width`,
   `mod_add_reduced_ct_fixed` (`src/bn/arith.rs:772`) and
   `mod_sub_reduced_ct_fixed` (`:822`); add the missing fixed
   `mod_lshift_quick`/`mod_lshift1_quick` (masked conditional subtract over
   the public width) and store every result with
   `store_consttime_fixed` (`src/bn/bignum.rs:760`).
2. A ladder-local conditional swap over exactly `n` limbs that does **not**
   call `limbs::normalise`; the public `BN_consttime_swap` cannot be changed
   because other consumers rely on its normalised post-state.
3. Stage `ladder_pre`'s outputs once into fixed width (reusing the audited
   `zero_extend_storage` + `copy_magnitude_fixed_width` pair already used by
   `stage_fixed_width`, `src/ec/lib.rs:2529`), and let `ladder_post` /
   affine export normalise the point at the boundary.

This does **not** change `EC_POINT`'s public representation (the exported
BigNums stay normalised) and does not touch every P-384/P-521 operation; the
points are only fixed-width between `ladder_pre` and `ladder_post`.

## 4. Blockers that stopped this batch (historic; resolved at `e54ac3b92` for the step)

- Requires new production unsafe (`store_consttime_fixed` call sites and a
  fixed-width swap over `BigNum.d`); each needs a `SAFETY:` contract and a
  misuse audit, plus a negative control for the masked swap.
- The fixed-width step is a second implementation of the authority's
  `ecp_smpl.c:1560-1623` dataflow. It needs the PFP-11 P-384/P-521
  differential (ECDSA 48+48, `sign_ex`, `k·G`, `k·P`, Ed25519/X25519
  controls), an ECDH differential, and a bit-identical step comparison — the
  existing `the_workspace_ladder_step_is_bit_identical_to_the_authoritys_step`
  is P-256-only because P-384/P-521 currently refuse the plain workspace
  (`src/ec/smpl.rs:3056`).
- The change must not regress the timing budget; the fixed add/sub/shift
  path must stay within the 10 % revert threshold on P-384 sign.
- This batch is scoped to diagnosis. Landing the step requires the full
  BATCH/BOUNDARY gate (fmt, clippy `-D warnings`, 2777 lib tests, ctgrind
  scalar-mul + complete sign, PFP-11, release gate), which was not run for
  an untouched tree.

## 5. Measurement performed for this note (baseline, no source change)

Harness binary: `court/tmp/ct-ecdsa-fixedtop/target/debug/deps/
openssl_rs-1d7d0450c203e5d1`, sha256
`7834dd4028ec781bdf7ac4cd381c0c9ce277efd83905d6abeeee8905f03c502a`,
built 2026-12-03. It already contains the fixed-width modular add
(`9021d9ed6`) and the two P-384 ctgrind cases; `src/ec/mult.rs`, `src/ec/mont.rs`
and the ladder step in `src/ec/smpl.rs` are unchanged between it and `HEAD`.

| case | errors / contexts | copy-class contexts | split |
|---|---:|---:|---|
| `ctgrind_p384_scalar_mul_taints_scalar` | 278404 / 113 | **18** | 8 `try_clone_slice` + 8 `pad_to`→`memmove` + 2 `copy_from_slice` |
| `ctgrind_p384_sign_taints_key_and_derived_nonce` | 278305 / 128 | **18** | 8 `try_clone_slice` + 8 `pad_to`→`memmove` + 2 `copy_from_slice` |

Both are inside `BN_mod_mul_montgomery` (`mont.rs:1121/1126` operand clone,
`:1143-1147` `pad_to`). The `try_clone_slice` half is the operand clone in
`parts_fallible`, not `pad_to`; it is the same leak and must be counted with
it. Adjacent value-dependent classes in the same runs: `limbs::cmp` 12/16,
`limbs::normalise` 11/13, `limbs::sub_fallible` 6/6.

Because no production source was edited for this note, **after == before**:
newly exposed contexts = 0, and the timing delta is 0 % (nothing to revert).

Correctness of the current candidate was re-run against the existing release
DSO, not rebuilt: `PFP-11/run_diff.py` on
`court/tmp/ct-sm2-product-b/after-release/distribution/libcrypto.so.3`
(sha256 `8af3786e…`) vs the pinned 3.6.4 authority (sha256 `611e511d…`) →
**PASS**, 0 mismatches: P-384/P-521 ECDSA 48 each (+96 cross-verifications),
`sign_ex` 48 each, `k·G`/`k·P` 16 each, Ed25519 32, X25519 36
(`raw/pfp11-diff.json`). The release gate is not re-run here: the exact
`8af3786e` / `a5f61a31` pair already has a recorded `ct_release_gate.py` PASS
(`forensics/ct-sm2-product-b/RECEIPT.md` §5), and this note changes no source.

## 6. Measurement plan when the step is implemented

- ctgrind harnesses already exist and are the right ones:
  `ec::ecdsa_ossl::tests::ctgrind_p384_scalar_mul_taints_scalar` and
  `ctgrind_p384_sign_taints_key_and_derived_nonce`
  (`src/ec/ecdsa_ossl.rs:5481`, `:5534`), with `CTGRIND_CONTROL=1`.
- Report per-class before/after, with `pad_to` expected to leave the
  ladder and any new fixed add/sub/shift or staging class named explicitly.
  Newly exposed contexts must be 0 for `SAFETY_DISCHARGED`; any staging
  class is a relocation, not an elimination, and must be reported as such.

## 7. Landed implementation and what remains (2026-12-04, `e54ac3b92`)

Implemented, for P-384/P-521 only (gated by `p384::admits`/`p521::admits` and
the admitted reduction):

1. `ossl_ec_GFp_mont_ladder_step`, the §3.1 step, with
   `mod_mul_montgomery_fixed_width`, `mod_add_reduced_ct_fixed`,
   `mod_sub_reduced_ct_fixed`, the new
   `mod_lshift_quick_fixed`/`mod_lshift1_quick_fixed`, and every store through
   `store_consttime_fixed`.
2. `ec_point_cswap_fixed`, the §3.2 swap over exactly `n` limbs that does not
   call `limbs::normalise` (public `BN_consttime_swap` untouched).
3. `stage_coordinate_fixed`/`stage_point_xz_fixed`, the §3.3 one-time staging;
   `ladder_post`/affine export still normalise, so `EC_POINT`'s public
   representation is unchanged.
4. The §4 blockers are discharged: the P-384/P-521 step differential landed
   first (`the_mont_ladder_step_is_bit_identical_to_the_authoritys_step`),
   PFP-11 and the release gate pass at `1566cc3a…`, and the timing delta is
   −10.4 % / −5.8 %. `fixed_mont_mul` also dispatches to the admitted kernel,
   guarded by `the_fixed_width_mont_mul_uses_the_admitted_kernel`.

Measured result: copy-class contexts associated with the ladder step 45 → 0
(full-stack grouping; the note's `18` was a top-frame count). Every residual
copy-class context is in `ossl_ec_GFp_simple_ladder_post`.

Remaining (`CT-EC-LADDER-POST`): `ladder_post` and affine export still use the
normalising `BN_mod_mul_montgomery`. For ECDSA the final affine x is the public
`r`; for ECDH the shared x is secret, which is where the residual matters. The
next step is either a fixed-width `ladder_post`/export or an authorised-boundary
argument per reachable caller.
