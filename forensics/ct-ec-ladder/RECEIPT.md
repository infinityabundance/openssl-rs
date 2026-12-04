# CT-EC-LADDER — the generic EC ladder's modular add

Status: **FIXED and measured (2026-12-03).** The rank-1 finding of
`forensics/ct-survey/FIXED-TOP-SUBSTITUTION-SURVEY.md` is confirmed by ctgrind,
repaired, and re-measured. The repair changes nine call sites in
`src/ec/smpl.rs`; no new `unsafe` is introduced.

## 1. Identity

| item | value |
|---|---|
| source | `c406f5f4b` (`staging`) plus the working-tree change in `src/ec/smpl.rs` |
| survey | `forensics/ct-survey/FIXED-TOP-SUBSTITUTION-SURVEY.md` §2 item 1 |
| ctgrind subject | debug test binary, P-384 scalar multiplication with the scalar tainted |
| ctgrind logs | `evidence/ec-ladder-ct/before-p384.log`, `after-p384.log`, `after2-p384.log` |
| candidate DSO | `fd1c87f6b08317fbbf10c799fa5989211ce4d5293fa65c4257bc7576283e7bd8` |
| authority | `openssl-3.6.4-production`, `611e511db4273c4b6b522031fd171efce71b80661bb8310c2a21dfd18ec0efd2` |

The ctgrind runs are source-bound (a test binary), not DSO-bound; the DSO-bound
correctness and release-gate runs are separate and named below.

## 2. Mechanism

The authority's `BN_mod_add_quick` is `bn_mod_add_fixed_top`
(`crypto/bn/bn_mod.c:54-112`): a masked conditional subtraction over the
modulus' public width. The crate's `BN_mod_add_quick`
(`src/bn/arith.rs:899-920`) is `BN_uadd` + `limbs::cmp` + a conditional
`BN_usub`, which branches on the magnitude of the sum.

The generic ladder step is used by every non-P-256 named curve on this profile:
P-384 and P-521 select `EC_GFp_mont_method` (the authority's `curve_list[]` has
no P-384/P-521 constructor), whose coordinates and `a`/`b` are
Montgomery-encoded, so the plain `ScalarLadderWorkspace` that serves P-256
cannot serve them. `ossl_ec_GFp_simple_ladder_step` therefore runs on the
Montgomery method and performs six `BN_mod_add_quick` per scalar bit.

**Measurement first.** With the P-384 scalar marked undefined through
valgrind's client request
(`ec::ecdsa_ossl::tests::ctgrind_p384_scalar_mul_taints_scalar`, added to the
existing EC ctgrind driver), the pre-fix run reports:

```
ERROR SUMMARY: 231938 errors from 99 contexts
66  BN_mod_add_quick          9  limbs::cmp (top frame)
24  BN_uadd                  24  BN_usub
37  ossl_ec_GFp_simple_ladder_step
```

The stacks are
`BN_mod_add_quick → BN_uadd → limbs::add_fallible` and
`BN_mod_add_quick → limbs::cmp`, reached from
`ossl_ec_GFp_simple_ladder_step` per iteration. Measurement also showed the
same substitution in `ossl_ec_GFp_simple_ladder_post` (three adds on
secret-derived coordinates), which the source survey had not named.

## 3. Repair

Nine adds — the six in `ossl_ec_GFp_simple_ladder_step` and the three in
`ossl_ec_GFp_simple_ladder_post` — now call the existing
`bn::arith::mod_add_reduced_ct` (the `mod_add_reduced_ct_limbs` masked fixed-top
add) instead of `BN_mod_add_quick`. Every addend on both paths is a reduced
field residue in `[0, group->field)`, which is the helper's arithmetic
precondition; the helper masks the conditional subtraction and stores through
`store_consttime`, with no value-dependent compare or conditional subtract.

P-256 is untouched: it takes the `ScalarLadderWorkspace` path, gated by
`ec_method_field_is_plain`, and never reaches this step. The other `_quick`
operations in the step/post (`BN_mod_lshift_quick`, `BN_mod_lshift1_quick`,
`BN_mod_sub_quick`) are the authority's own value-dependent forms and are left
unchanged (survey item 5, `NOT-A-SUBSTITUTION`).

Unsafe accounting: **eliminated** the secret-dependent compare/subtract
branches; **relocated** nothing new; **hidden = 0**. No `unsafe fn`, block or
lint exemption was added; the calls use `mod_add_reduced_ct`'s audited contract.

## 4. After measurement

Same test, same taint, post-fix:

```
ERROR SUMMARY: 278540 errors from 114 contexts
0  BN_mod_add_quick      0  BN_uadd      0  BN_usub
11 limbs::cmp (top frame) — all under BN_mod_lshift1_quick / BN_sub
```

`BN_mod_add_quick`, `BN_uadd`, `BN_usub` and their `limbs::cmp` /
`limbs::add_fallible` / `limbs::sub_fallible` contexts are gone from the
scalar-multiplication path. The remaining `limbs::cmp` contexts belong to the
authority-identical shift/subtract forms, not to the add substitution.

## 5. Correctness against the authority

`evidence/performance-frontier/campaigns/PFP-11/run_diff.py` (existing DSO
differential court; extended with a `mul-diff` op for k*G and k*P at an
arbitrary base) against the pinned 3.6.4 authority:

| case | cases | mismatches | status |
|---|---|---|---|
| ECDSA P-384 (k*G public key, sign, verify, cross-verify) | 48 (+96 cross) | 0 | PASS |
| ECDSA P-521 | 48 (+96 cross) | 0 | PASS |
| P-384 k*G and k*P | 16 | 0 | PASS |
| P-521 k*G and k*P | 16 | 0 | PASS |
| Ed25519 / X25519 controls | 32 / 36 | 0 | PASS |

Record: `evidence/ec-ladder-ct/pfp11-diff.json`, raw transcripts under
`evidence/ec-ladder-ct/pfp11-raw/`.

The library suite passes: **2765 passed, 0 failed, 56 ignored** with
`cargo test --lib -- --test-threads=4`.

## 6. Timing delta

Paired P-384/P-521 ECDSA-sign timing, five replications each, candidate vs the
same authority, order rotated, `taskset -c 1`. Pre-fix DSO built from
`git archive HEAD` (`/tmp/pre-libcrypto.so.3`,
`7bbef968…`); post-fix DSO `fd1c87f6…`.

| curve | pre median (µs) | post median (µs) | delta |
|---|---|---|---|
| P-384 | 1102.569 | 1109.909 | +0.67 % |
| P-521 | 1764.761 | 1815.172 | +2.86 % |

Against the authority the candidate ratios move 2.787→2.816 (P-384) and
1.891→1.940 (P-521). The cost is the fixed helper's two small allocations per
add; it buys the removed branch. Raw medians under
`evidence/ec-ladder-ct/timing/` and `timing-pre/`.

## 7. Release gate

`forensics/tools/ct_release_gate.py`: **PASS** (exit 0), identity
`2632b601e4e5ece3`, at libcrypto `fd1c87f6…`, libssl `c151559f…`, memory-borne
canary `4a31e079…` (fired). ECDSA entry point: 6 residue contexts, 0 carrier.
The gate's ECDSA driver is P-256; it does not see the P-384/P-521 ladder, so the
ctgrind section above is the ladder evidence and the gate result is the
unchanged release-gate floor.

## 8. Residuals (not claimed closed)

* `BN_mod_add_quick` remains the variable-time form for public callers and for
  `ossl_ec_GFp_simple_add`/`dbl`/`is_on_curve`; those are not on the measured
  ladder path.
* `CT-DSA-MODADD` and `CT-ECDSA-FIXEDTOP` remain `OPEN`; SM2's T28-class
  reduction remains as recorded.
* The scalar-length scan (`BN_num_bits`) in `ossl_ec_scalar_mul_ladder` still
  reports under length taint; it is the authority's own shape and is outside
  this finding.
* No dudect, BINSEC, or physical-channel evidence is claimed.
