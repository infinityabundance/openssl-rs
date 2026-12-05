# CT-IMPLICIT-FLOW-SOURCES — normalising-store tripwire

## Identity

- Source: `staging@4db7f07cc` plus the working-tree change in this batch
  (`src/bn/implicit_flow.rs`, the two `#[cfg_attr(test, track_caller)]` stores
  in `src/bn/bignum.rs`, and the coordinate store in `src/ec/smpl.rs`).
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

## Result: 16 distinct sites, 16 whitelisted

No site **actually trimmed** on this input (the values were full width), so this
is a source-*context* set, not a trim count. `RSA CRT sign/decrypt` and
`DH agreement` recorded **zero** sites in this fixture.

| # | site | operations | class |
|---|---|---|---|
| 1 | `src/bn/arith.rs:141` | dsa-sign, ecdh, sm2-sign | FINDING — `BN_add`, `bn_correct_top`-identical |
| 2 | `src/bn/arith.rs:177` | ecdh, sm2-sign | FINDING — `BN_sub` |
| 3 | `src/bn/arith.rs:203` | ecdh, sm2-sign | FINDING — `BN_uadd` |
| 4 | `src/bn/arith.rs:294` | ecdh, sm2-sign | FINDING — `BN_usub` |
| 5 | `src/bn/arith.rs:469` | ecdh | FINDING — `BN_mul` |
| 6 | `src/bn/arith.rs:649` | ecdh | FINDING — `BN_nnmod` |
| 7 | `src/bn/arith.rs:805` | ecdh, sm2-sign | FINDING — `mod_add_reduced_ct` |
| 8 | `src/bn/arith.rs:1292` | dsa-sign, ecdh | FINDING — `mod_inverse_impl` consttime |
| 9 | `src/bn/arith.rs:1382` | ecdh, sm2-sign | FINDING — `BN_lshift` |
| 10 | `src/bn/bignum.rs:1781` | ecdh, sm2-sign | FINDING — `BN_bin2bn` |
| 11 | `src/bn/mont.rs:1155` | sm2-sign | FINDING — `BN_from_montgomery` |
| 12 | `src/bn/mont.rs:1347` | sm2-sign | FINDING — `BN_mod_mul_montgomery` |
| 13 | `src/bn/mont.rs:1925` | sm2-sign | FINDING — `BN_mod_exp_mont_consttime` |
| 14 | `src/dsa/ossl.rs:369` | dsa-sign | BOUNDARY — published `s` |
| 15 | `src/ec/smpl.rs:2922` | ecdh | BOUNDARY — P-256 `declassify_coordinate` |
| 16 | `src/sm2/sign.rs:441` | sm2-sign | BOUNDARY — published `s` |

The 3 boundaries are publication/declassification points where the value is
about to leave the process (or is the documented typed exit to the exported
`BIGNUM`). The 13 findings are internal normalising stores; the authority's
`bn_correct_top` trims at the same generic BN stores, so they are
authority-identical rather than crate substitutions. Their downstream
stored-length read is **not traced in this batch**, which is why they are
`FINDING` (open), not `BOUNDARY`.

The full reason text for every line — including which operation reaches it and
whether the authority trims there — is in `SITES.whitelist`. A `FINDING:` line
is a recorded open source, not an approval.

## Where the count appears

The test prints, to stderr:

```
implicit-flow tripwire: 16 distinct normalising-store site(s) on secret-marked
values, 16 whitelisted (normalise-on-secret is a ctgrind-visible lower bound)
  src/bn/arith.rs:141 [no-trim, shared] dsa-sign,ecdh,sm2-sign
  ...
```

`cargo test --lib bn::implicit_flow::tests::secret_bearing_operations_only_normalise_at_whitelisted_sites -- --exact --nocapture`
prints it directly; without `--nocapture` it is captured unless the test fails,
and an unwhitelisted site is named in the failure message.

## Limits

- It finds **sources in the operations the test exercises**, not all possible
  callers of the stores.
- It identifies the **source**, not the width of the leak; the stored length is
  read downstream and that path is not traced here.
- The secret signal is the destination's existing `BN_FLG_SECURE` /
  `BN_FLG_CONSTTIME` mark. A secret value stored into an **unmarked** temporary
  is outside the tripwire; no such case was assumed safe.
- On this input no site trimmed, so the trim branches ran but no derived length
  was produced. A fixture with leading-zero secrets would exercise the trim
  path; the site set is the same.
- Zero sites for RSA and DH is a property of **this** fixture and path, not a
  claim that no other RSA/DH caller can normalise a secret.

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
carry `#[cfg_attr(test, track_caller)]`. No public API, no exported symbol and
no non-test code path changed.
