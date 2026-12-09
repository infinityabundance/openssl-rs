# CT-IMPLICIT-FLOW-SOURCES — normalising-store tripwire

## Identity

- Source: `staging@d4657af2d` plus the working-tree change in this batch
  (`src/bn/barrett.rs`, `src/bn/arith.rs`, `src/ec/smpl.rs`, `src/dsa/ossl.rs`
  and the registry).
- Registry (authoritative): `src/bn/implicit_flow.sites.whitelist`
  (sha256 `b662ad2ab10a01379597b74ac14e2afcebee76ff0d10e9bd5d9d598424ea80d3`).
  It ships inside the packaged `src/` tree; no forensics-side duplicate is kept.
- No commit, push, tag or publish was made by this batch.

## Why this exists

ctgrind cannot see an **implicit** flow: a stored length produced by control
flow leaves the length word defined, so a later read of that length is
invisible. Every implicit flow of this kind starts at a **normalising store on
secret data**. This tripwire names those sources without taint analysis, using
the existing test suite as the oracle.

The reviewer's second point is recorded with the result: **the branch inside the
normalising store is itself visible to ctgrind**, so the set of
*normalise-on-secret* contexts is a **lower bound** on the implicit-flow class
in a way that downstream context counts are not. The count is printed by the
test (see "Where the count appears").

## Mechanism

`src/bn/implicit_flow.rs` is `#[cfg(test)]` only. Its `probe` submodule has a
thread-local armed flag and a deduplicated list of `(file, line, trimmed)`.
`record` is called by the normalising stores:

| store | site | recorded when |
|---|---|---|
| `bignum::store` | `src/bn/bignum.rs` | the destination carries `BN_FLG_SECURE` or `BN_FLG_CONSTTIME` (the crate's existing secret marks) |
| `bignum::store_consttime` | `src/bn/bignum.rs` | always (this store exists for magnitudes that may be secret) |
| `ec::smpl::store_coordinate_owned` | `src/ec/smpl.rs` | the coordinate carries `BN_FLG_SECURE`/`BN_FLG_CONSTTIME` (the ladder marks coordinates `BN_FLG_CONSTTIME`) |

Each store is `#[cfg_attr(test, track_caller)]`, so production builds get no
hidden location argument and no probe code. The test calls
`probe::arm()` around each operation, merges the callers, and requires the set
to equal the whitelist. A new site fails with its `file:line`; a stale entry
fails too.

`store_consttime_fixed` is deliberately **not** instrumented: it is the safe
target because it keeps the public width. `normalise_consttime` is reached
through `store_consttime` and is recorded there. `normalise_branchless` is
reached through `store_coordinate_owned` and is recorded there.

## Operations and fixtures

The test reuses the crate's existing fixtures, not a new harness:

| operation | fixture |
|---|---|
| RSA CRT sign, decrypt | `RSA_generate_key_ex(1024)`, `RSA_NO_PADDING`, no blinding |
| ECDSA sign | `EC_KEY_generate_key(NID_X9_62_prime256v1)` |
| ECDH | a second generated P-256 key's public point |
| DSA sign | the pinned `courts/phase17/fixtures/dsa-key.pem` values used by `dsa::ossl` tests |
| SM2 sign | the `test/sm2_internal_test.c` Annex A private key |
| SM2 ECDH | two freshly generated `NID_sm2` keys; each side derives the shared secret from the other's public point and the two results must agree |
| DH agreement | `DH_new_by_nid(NID_ffdhe2048)` |

## Result after this batch: 14 sites → 11 sites, 3 more fixed (5 total)

Before this batch the representative operations reached **14** distinct
normalising stores (13 internal sources + 3 boundaries, after the earlier batch
fixed two). This batch added a fixed-width **plain-field product** and a
fixed-width **inverse**, reused at the P-256 simple-ladder and plain-field
inverse call sites, so three more sources are no longer reached (**14 → 11**):

| site | verdict before | disposition |
|---|---|---|
| `src/bn/arith.rs:469` `BN_mul` | CHANNEL | **FIXED** — `ossl_ec_GFp_simple_ladder_pre`/`_ladder_post` take `mod_mul_fixed_width` (`BarrettCtx::mul_mod_fixed`) |
| `src/bn/arith.rs:649` `BN_nnmod` | CHANNEL | **FIXED** — the same product reduces at the fixed `2k`-limb Barrett width; `BN_nnmod` is no longer on the P-256 field path |
| `src/bn/arith.rs:1296` `mod_inverse_impl` const-time store | CHANNEL | **FIXED** — the plain field inverse and DSA's blinding-factor inverse take `mod_inverse_fixed_width` (public-exponent window) |
| `src/bn/arith.rs:805` `mod_add_reduced_ct` | CHANNEL | **FIXED** (earlier) — generic `ladder_step`/`ladder_post` use `mod_add_reduced_ct_fixed` |
| `src/bn/mont.rs:1925` `BN_mod_exp_mont_consttime` normalising arm | CHANNEL | **FIXED** (earlier) — the mont field inverse publishes through `bn_mod_exp_mont_consttime_fixed_top` |

The fixed product pads both operands to the modulus' public limb width `k`,
multiplies over exactly `k × k` limbs, and reduces the `2k`-limb dividend with
the existing fixed-width Barrett reduction; every loop bound is public geometry.
The inverse raises the base to the public exponent `m - 2` by a fixed-window
(`w = 4`) square-and-multiply over that product, so the schedule, table index and
iteration count depend only on the public modulus. Both results are stored at
exactly `k` limbs, so the next field operation reads public geometry.

The 11 remaining sites are classified per site in
`src/bn/implicit_flow.sites.whitelist`:

- **BOUNDARY (3, unchanged):** `src/dsa/ossl.rs:370`, `src/sm2/sign.rs:441`
  (published signature `s`) and `src/ec/smpl.rs:2979` (`declassify_coordinate`).
- **INERT (7):** `src/bn/arith.rs:142,178,204,295,1474`;
  `src/bn/bignum.rs:1781`; `src/bn/mont.rs:1155`. They are reached only from
  `ossl_ec_GFp_simple_ladder_pre`, which acts on the **public base point** (the
  peer public key for ECDH, the generator for SM2 sign) and fresh
  `BN_priv_rand_range` blinding — never on the private scalar or nonce. The DSA
  nonce `BN_add` path was replaced by `add_fixed_width` in `dsa_sign_setup`, so
  `:142` no longer carries a nonce length.
- **CHANNEL, UNRESOLVED (1):** `src/bn/mont.rs:1347`
  (`BN_mod_mul_montgomery`). It runs on SM2's secret coordinates in the
  Montgomery `ladder_step`/`ladder_post`, and the next mont field operation
  reads the normalised length. `mod_mul_montgomery_fixed_width` exists but needs
  the group's mont context, which the generic step does not have; removing it
  needs SM2 admission to the fixed-width Montgomery workspace step. It stays
  OPEN.

The three P-256 plain-field sources are no longer reached: the fixed product
replaces `BN_mul`/`BN_nnmod` in `ladder_pre`/`ladder_post`, and the fixed inverse
replaces the const-time store in both the plain `field_inv` and DSA's
blinding-factor inverse. Their former consumers were:

Consumers established by the backtrace (now fed fixed-width values):

- `469`/`649`: `ossl_ec_GFp_simple_ladder_post` writes `(*r).x`/`(*r).y`
  (CONSTTIME) through `field_mul`; the product and squaring now go through
  `mod_mul_fixed_width`, and the ECDH fixed-width export stage
  (`ossl_ecdh_simple_compute_key` → `stage_coordinate_fixed`) reads a public
  width.
- `1296`: `ossl_ec_GFp_simple_field_inv` during `ladder_post`; the blinding
  product, the public-exponent inverse and the unblind product all keep the
  modulus' public width.
- `1347`: `ossl_ec_GFp_mont_field_sqr`/`_mul` in SM2's `ladder_step`/
  `ladder_post`; the next mont field operation still reads the length. This is
  the one site left OPEN.

None of the sites trimmed on this input (the values were full width), so this
is a source-*context* set, not a trim count.

## SM2 admission attempt (2026-12-05)

SM2 (`NID_sm2`) was added to the fixed-width Montgomery arm at **both** gates:
the step predicate in `src/ec/mult.rs` and `group_is_admitted_mont` in
`src/ec/smpl.rs` (which selects the fixed post and fixed affine decode). The
step and post are modulus-agnostic, so the coupled representation contract is
satisfied for the whole group; `ec::sm2::tests::the_standard_sm2_group_is_admitted`
asserts the exact constants and `z_is_one`.

**The site count does not drop: it stays 11.** The fixed step/post use
`fixed_mont_mul` and no longer reach `BN_mod_mul_montgomery`, but the generic
`ossl_ec_GFp_simple_ladder_pre` (its `fixed` branch is P-256-plain only) and/or
`ossl_ec_GFp_simple_point_get_affine_coordinates` (affine export of the secret
`k*G`) still call the mont `field_mul`/`field_sqr`, which reaches
`src/bn/mont.rs:1347`. The previous attribution of that site to the ladder
step/post is therefore **refuted**; the residual is affine export and/or pre on
marked ladder coordinates. It is **not** reclassified INERT to reach a count:
the ledger stays OPEN and names this residual. The next fix is a fixed-width
affine-export/pre path for admitted groups, or a per-call-site witness.

## SM2 ECDH case closes the mont.rs:1347 residual (2026-12-05)

The SM2 sign fixture alone could not witness whether the site was reached from
the public input point (`ladder_pre`) or from affine export of the secret
`k*G`. An **SM2 ECDH** case was added to the same test: two freshly generated
`NID_sm2` keys each derive the shared secret from the other's public point
(`ECDH_compute_key`), and the two results must agree. It records the same 11
sites, all whitelisted, with no new site; `src/bn/mont.rs:1347` is recorded
`[no-trim, shared] sm2-ecdh,sm2-sign`.

Per-call-site witness for the site: both chains reach it only through the
generic mont `field_sqr`/`field_mul` in `ossl_ec_GFp_simple_ladder_pre`, whose
operands are the input point (the peer public key for ECDH, the generator for
signing) and the public curve constant -- never the private scalar. The
secret-scalar result is produced by the admitted fixed step and fixed mont
post; `ossl_ec_GFp_mont_ladder_post` sets `r.z_is_one = 1`, so
`EC_POINT_get_affine_coordinates` takes the `BN_is_one` fast path and the fixed
decode, never `field_mul`, on the shared-secret coordinate. The site is
therefore reclassified **INERT** (public operand) and the sole channel is
closed.

**CT-IMPLICIT-FLOW-SOURCES is DONE.** Scope: the source lower bound across the
operations this fixture exercises (RSA-1024 CRT sign/decrypt, P-256 ECDSA
sign, P-256 ECDH, DSA sign, SM2 sign, SM2 ECDH, ffdhe2048 DH agreement); it is
not a statement about every caller and it measures no width.

Gate after the change: `cargo fmt --all -- --check` exit 0; `cargo clippy
--all-targets -- -D warnings` exit 0; `cargo test --lib -- --test-threads=4`
2810 passed / 0 failed / 56 ignored.

## Where the count appears

The test prints, to stderr:

```
implicit-flow tripwire: 11 distinct normalising-store site(s) on secret-marked
values, 11 whitelisted (normalise-on-secret is a ctgrind-visible lower bound)
  src/bn/arith.rs:142 [no-trim, shared] ecdh,sm2-ecdh,sm2-sign
  ...
```

`cargo test --lib bn::implicit_flow::tests::secret_bearing_operations_only_normalise_at_whitelisted_sites -- --exact --nocapture`
prints it directly; without `--nocapture` it is captured unless the test fails,
and an unwhitelisted site is named in the failure message.

## Limits

- It finds **sources in the operations the test exercises**, not all possible
  callers of the stores.
- It identifies the **source**, not the width of the leak; the downstream stored
  length is named per site in `src/bn/implicit_flow.sites.whitelist` but not
  instrumented.
- The secret signal is the destination's existing `BN_FLG_SECURE` /
  `BN_FLG_CONSTTIME` mark. A secret value stored into an **unmarked** temporary
  is outside the tripwire; no such case was assumed safe.
- On this input no site trimmed, so the trim branches ran but no derived length
  was produced. A fixture with leading-zero secrets would exercise the trim
  path; the site set is the same.
- Zero sites for RSA and DH is a property of **this** fixture and path, not a
  claim that no other RSA/DH caller can normalise a secret.
- The one UNRESOLVED channel is named, not counted as fixed. The ledger stays
  OPEN until it is fixed and re-measured.

## Reproduction

```
# Memory: available >= cap + headroom; cap = min(4g, available - 8g), floor 2g.
env OPENSSL_RS_COURT_MEM=4g OPENSSL_RS_COURT_MEMSWAP=4g \
  sh docker/openssl-rs-court.sh exec \
  env PATH=/usr/local/cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
  CARGO_BUILD_JOBS=4 CARGO_PROFILE_TEST_DEBUG=0 \
  cargo test --lib bn::implicit_flow::tests::secret_bearing_operations_only_normalise_at_whitelisted_sites \
  -- --exact --nocapture
```

Production impact: the probe and all recording are `#[cfg(test)]`; the stores
carry `#[cfg_attr(test, track_caller)]`. The production change is the fixed-width
plain-field product and inverse, their P-256 ladder and plain-field-inverse call
sites, the DSA blinding-factor inverse, and the earlier `add_fixed_width` and
`fixed_top` substitutions; no public API and no exported symbol changed.
