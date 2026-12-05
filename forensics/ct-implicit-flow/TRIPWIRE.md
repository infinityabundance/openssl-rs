# CT-IMPLICIT-FLOW-SOURCES — normalising-store tripwire

## Identity

- Source: `staging@af3279490` plus the working-tree change in this batch
  (`src/bn/arith.rs`, `src/bn/implicit_flow.rs`, `src/dsa/ossl.rs`,
  `src/ec/smpl.rs`, `src/ec/mont.rs` and the registry).
- Registry: `forensics/ct-implicit-flow/SITES.whitelist`.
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
| DH agreement | `DH_new_by_nid(NID_ffdhe2048)` |

## Result after this batch: 16 sources → 14 sites, 2 fixed

Before this batch the representative operations reached **16** distinct
normalising stores (13 internal sources + 3 boundaries). This batch traced each
internal site's downstream read with a test-only backtrace and applied the
campaign's existing fixed-width pattern where the stored length escapes on a
key/nonce-derived value. Two sites are no longer reached (**16 → 14**):

| site | verdict before | disposition |
|---|---|---|
| `src/bn/arith.rs:805` `mod_add_reduced_ct` | CHANNEL | **FIXED** — generic `ladder_step`/`ladder_post` now use `mod_add_reduced_ct_fixed` (`store_consttime_fixed`) |
| `src/bn/mont.rs:1925` `BN_mod_exp_mont_consttime` normalising arm | CHANNEL | **FIXED** — the mont field inverse now publishes through `bn_mod_exp_mont_consttime_fixed_top` |

The 14 remaining sites are classified per site in `SITES.whitelist`:

- **BOUNDARY (3, unchanged):** `src/dsa/ossl.rs:369`, `src/sm2/sign.rs:441`
  (published signature `s`) and `src/ec/smpl.rs:2922` (`declassify_coordinate`).
- **INERT (7):** `src/bn/arith.rs:141,177,203,294,1386`;
  `src/bn/bignum.rs:1781`; `src/bn/mont.rs:1155`. They are reached only from
  `ossl_ec_GFp_simple_ladder_pre`, which acts on the **public base point** (the
  peer public key for ECDH, the generator for SM2 sign) and fresh
  `BN_priv_rand_range` blinding — never on the private scalar or nonce. The DSA
  nonce `BN_add` path was replaced by `add_fixed_width` in `dsa_sign_setup`, so
  `:141` no longer carries a nonce length.
- **CHANNEL, UNRESOLVED (4):** `src/bn/arith.rs:469` (`BN_mul`), `:649`
  (`BN_nnmod`), `:1296` (`mod_inverse_impl` constant-time store) and
  `src/bn/mont.rs:1347` (`BN_mod_mul_montgomery`). They run on the **secret
  result point** in the *non-admitted* P-256 simple and SM2 Montgomery
  `ladder_step`/`ladder_post`, and the next field operation reads the normalised
  length. The existing fixed dataflow is admitted only for P-384/P-521, and no
  fixed-width plain-field product/inverse exists, so removing these four is
  outside this batch's "reuse an existing variant" bound. They stay OPEN.

Consumers established by the backtrace:

- `469`/`649`: `ossl_ec_GFp_simple_ladder_post` writes `(*r).x`/`(*r).y`
  (CONSTTIME) through `field_mul` = `BN_mod_mul`; the following `field_mul` and
  the ECDH fixed-width export stage (`ossl_ecdh_simple_compute_key` →
  `stage_coordinate_fixed`) read the length.
- `1296`: `ossl_ec_GFp_simple_field_inv` during `ladder_post`; the unblind
  `field_mul` reads the inverse's length.
- `1347`: `ossl_ec_GFp_mont_field_sqr`/`_mul` in SM2's `ladder_step`/
  `ladder_post`; the next mont field operation reads the length.

None of the sites trimmed on this input (the values were full width), so this
is a source-*context* set, not a trim count.

## Where the count appears

The test prints, to stderr:

```
implicit-flow tripwire: 14 distinct normalising-store site(s) on secret-marked
values, 14 whitelisted (normalise-on-secret is a ctgrind-visible lower bound)
  src/bn/arith.rs:141 [no-trim, shared] ecdh,sm2-sign
  ...
```

`cargo test --lib bn::implicit_flow::tests::secret_bearing_operations_only_normalise_at_whitelisted_sites -- --exact --nocapture`
prints it directly; without `--nocapture` it is captured unless the test fails,
and an unwhitelisted site is named in the failure message.

## Limits

- It finds **sources in the operations the test exercises**, not all possible
  callers of the stores.
- It identifies the **source**, not the width of the leak; the downstream stored
  length is named per site in `SITES.whitelist` but not instrumented.
- The secret signal is the destination's existing `BN_FLG_SECURE` /
  `BN_FLG_CONSTTIME` mark. A secret value stored into an **unmarked** temporary
  is outside the tripwire; no such case was assumed safe.
- On this input no site trimmed, so the trim branches ran but no derived length
  was produced. A fixture with leading-zero secrets would exercise the trim
  path; the site set is the same.
- Zero sites for RSA and DH is a property of **this** fixture and path, not a
  claim that no other RSA/DH caller can normalise a secret.
- The four UNRESOLVED channels are named, not counted as fixed. The ledger stays
  OPEN until they are fixed and re-measured.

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
carry `#[cfg_attr(test, track_caller)]`. The production change is the three
fixed-width substitutions above and the DSA `add_fixed_width`; no public API and
no exported symbol changed.
