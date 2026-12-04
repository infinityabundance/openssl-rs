# CT-EC-LADDER-POST — P-384/P-521 fixed-width `ladder_post` and affine export

## Identity

- source `77eff6213` + working tree; `src_fingerprint=788ce9b0ccc729f5d70b8609eea3aaef13664af3040e0dddd0e1cfe3dd6605a4`
- candidate libcrypto `7c1de559bee697215852bcae85b9fd216008fbddf31c4b652b14ec8aa1987792`
- candidate libssl `c281443077ab66a3383c61bd5b54d9b87b964243aa788d4cf35ab52bc79762a1`
- authority libcrypto `611e511db4273c4b6b522031fd171efce71b80661bb8310c2a21dfd18ec0efd2`
- release gate identity `7df391b1dcb75ae4`, canary `9905dc99…` (FIRED)
- PFP-11 bench source `e3a4f196…` (adds `ecdh-diff` and `ecdh`)

## Measurement (P-384, `valgrind --tool=memcheck --num-callers=30 --error-limit=no`, scalar/private key tainted)

| case | before copy-class | after copy-class | after unique contexts |
|---|---|---|---|
| ECDH (`ctgrind_p384_ecdh_taints_private_scalar`) | 46: all `ladder_post` + 0 affine | **0 `ladder_post`, 0 affine** | 46 |
| ECDSA sign (derived nonce) | 46: all `ladder_post`, 0 affine | **0 `ladder_post`, 0 affine**; 40 in `sign_sig_impl` order multiply | 79 |
| scalar mul `k·G` | 47: all `ladder_post` | **0** | 15 |

The ECDH secret is genuinely secret, so its `ladder_post` copies were maskable;
the affine export (`EC_POINT_get_affine_coordinates`) contributed **0** copy
contexts both before and after (z is one after `ladder_post`, so it decodes x/y
directly; the admitted Solinas/Mersenne reduction does not use the copy helpers).

The 40 ECDSA-sign contexts are at `sign_sig_impl` `s = s·k⁻¹` (the generically
computed nonce inverse's value-dependent length). They are not `ladder_post` or
affine-export contexts, the code path is untouched, and they were present before
this change: the pre-change run reported 111 unique contexts, above valgrind's
100-context full-detail cap (`baseline-p384-sign.log:4226` "More than 100 errors
detected … in less detail"), so post-cap stacks were not printed. They are
recorded as a separate, pre-existing obligation, not claimed clean.

## Change

- `src/ec/smpl.rs`: `ossl_ec_GFp_simple_ladder_post` dispatches admitted
  Montgomery P-384/P-521 groups to `ossl_ec_GFp_mont_ladder_post`, which
  reproduces the authority's dataflow with `mod_mul_montgomery_fixed_width`,
  `mod_add_reduced_ct_fixed`, `mod_sub_reduced_ct_fixed`,
  `mod_lshift1_quick_fixed`, a fixed decode/encode, and fixed-top inverse;
  intermediates are `store_consttime_fixed`, the two published affine
  coordinates are normalised once at the boundary (`store`), preserving
  `EC_POINT`'s canonical representation.
- `src/ec/mont.rs`: `ossl_ec_GFp_mont_field_inv` refactored onto a shared body;
  `ossl_ec_GFp_mont_field_inv_fixed` publishes at the field width.
- `src/bn/mont.rs`: `bn_mod_exp_mont_consttime_fixed_top`, a `pub(crate)`
  forwarder to the existing `fixed_top` arm.
- Every new unsafe fn/block carries a `SAFETY:` contract; no exported symbol,
  `#[repr(C)]` layout or allocator seam changed.

## Correctness and gates

- ECDH differential vs 3.6.4: P-384 and P-521, 64 fixed cases + leading-zero case
  each, **0 mismatches**; leading-zero x observed at P-384 `t=12`, P-521 `t=1`
  (`raw/pfp11/ecdh-*.txt`).
- PFP-11 **PASS**: ECDSA 48+48 (+96 cross), `sign_ex` 48+48, `k·G`/`k·P` 16+16,
  Ed25519 32, X25519 36, ECDH 65+65, 0 mismatches.
- `cargo fmt --check` and `clippy --all-targets -D warnings` clean;
  `cargo test --lib -- --test-threads=4`: **2781 passed / 0 failed / 56 ignored**.
- `ct_release_gate.py`: **PASS** (0 carrier, 0 recombination, 0 unclassified).
- Timing, 15 paired reps `taskset -c 1`: ECDSA sign P-384 1015.4 µs
  (+2.1 % vs recorded 994.9 baseline), P-521 1702.5 µs (−0.5 %); ECDH P-384
  1005.3 µs (ratio 2.66 vs authority), P-521 1673.6 µs (1.85). Within 10 %.

## Residual obligations

- The 40 ECDSA-sign `sign_sig_impl` copy contexts (generically derived `k⁻¹`
  length) — pre-existing, outside this item.
- `ladder_post`'s `s.z == 0` / `r.z == 0` early branches remain the authority's
  value-dependent forms; they are not copy-class and are unchanged.
