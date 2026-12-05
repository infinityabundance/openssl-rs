# CT-BARRETT-RESIDUE — the Barrett residue's ownership and admitted width

Scope: `src/bn/barrett.rs` (shared by DSA `dsa_sign_setup` and the test-only
SM2 signed-product oracle), the destination store in `src/bn/bignum.rs`, and the
one DSA call site in `src/dsa/ossl.rs`. Source identity: `staging@80ebd9ec8` plus
this change.

## What moved

Before this batch the final reduced residue left the module as an ordinary
`Vec<Limb>` in three places:

| path | before | after |
|---|---|---|
| `reduce_fixed` (production transfer) | `SecretBuf` -> fresh ordinary `Vec` | removed; `reduce` / `reduce_wide_impl` return the `SecretBuf` |
| `reduce` / `reduce_wide_fixed` / `reduce_wide` | `Option<Vec<Limb>>` | `Option<SecretBuf<Limb>>` |
| `mul_mod_signed` (test-only oracle) | `SecretBuf` -> ordinary `Vec` | returns the trimmed `SecretBuf` |
| DSA destination store | `store_consttime_fixed(as_mut(r), Vec, ..)` | `store_consttime_fixed_secret(as_mut(r), SecretBuf, ..)` |

The trimmed (normalising) forms now use `trim_secret`
(`src/bn/barrett.rs:345`): it computes the branchless highest-nonzero length with
`limbs::highest_nonzero_len` and copies the retained prefix into a second
`SecretBuf`. The source is wiped by its own `Drop`. No new storage abstraction is
introduced; `SecretBuf` is reused.

`store_consttime_fixed_secret` (`src/bn/bignum.rs:885`) is the only new
destination path. It copies the `SecretBuf`'s visible prefix into the
destination-owned vector and hands that vector to the existing
`store_consttime_fixed`, which either moves it into `dst.d` or cleanses it on
every failure arm. The `SecretBuf` source is cleansed by `Drop` on return.

## Failure paths covered

Between residue production and the destination store:

* `reduce_fixed_secret` refusal (`within_bound`, `src/bn/barrett.rs:137`) — no
  residue allocation exists yet.
* Every `?` on `SecretBuf::try_zeroed`, `fixed_mul`, and `checked_add` — the
  already-allocated secret buffers are `SecretBuf`s and are wiped by `Drop`.
* `reduce_wide_impl`'s final-window return (`src/bn/barrett.rs:255`) — the window
  `t` is a `SecretBuf`; the returned residue is the only surviving allocation.
* `trim_secret` allocation refusal — the source `SecretBuf` is wiped by `Drop`.
* `store_consttime_fixed_secret`'s `d.len() > width` refusal and its
  `try_zeroed` refusal — the source `SecretBuf` drops and cleanses.
* `store_consttime_fixed`'s own refusals (`d.len() > width`, `grow_cleansed`
  failure, `None` destination) — it cleanses the destination-owned vector it was
  given.

No path abandons a secret-derived buffer without cleansing.

## Width refusal

`reduce_wide_impl` now checks `within_bound(x, width)` **before** the
`width == 0` fast path (`src/bn/barrett.rs:217`). Previously `width == 0`
returned an empty result for any dividend, silently truncating a non-zero value.
The admitted value for width 0 is the zero value, which is still accepted (the
fixed form records `k` zero limbs). `passes`, `base` and the window index use
`checked_add` / `checked_div` / `checked_mul`.

The refusal branch cannot be selected by a secret value: `width` is the caller's
public storage width, and an admitted dividend has only zero limbs beyond it, so
the `within_bound` fold sees zeros and its outcome is fixed for every admitted
input.

Tests (`src/bn/barrett.rs`):

* `width_contract_is_enforced_at_the_entry` — a value exactly at the admitted
  width succeeds; one limb beyond it is refused by both wide entry points; a
  non-zero dividend at width 0 is refused; the zero dividend at width 0 succeeds.
* `refuses_a_dividend_beyond_its_declared_bound` — the pre-existing domain-bound
  refusal, still passing.
* `residue_is_cleansed_on_release` — the live-destruction observer is armed on the
  returned residue allocation itself. It observed `nonzero_before > 0` and
  `nonzero_bytes == 0`, i.e. the residue held secret bytes and was wiped before
  release.

## Correctness / byte identity

* DSA pinned-draw (`dsa::ossl::tests::dsa_sign_fixed_draw_matches_the_recorded_reduction`):
  **1/1**, `r=d75432715ae9e0f15f9dfb2c00ecc498bdade11de0cc544a6edfab49`,
  `s=8d4bfd9c6c70796bcef82afbfa8c4ed0dc40aeeab4ff150d0e932a1f`.
* SM2 Annex A pinned nonce
  (`sm2::sign::tests::the_annex_a_signature_is_byte_identical_for_the_published_nonce`):
  **1/1**.
* Full library gate: **2807 passed / 0 failed / 56 ignored**; `cargo fmt --all --
  --check` clean; `cargo clippy --all-targets -- -D warnings` clean.

## Court results

The gap recorded above is closed. The distribution DSO was rebuilt at this HEAD
with `forensics/tools/build_phase2.sh` inside the court container (4 GiB cgroup
cap; no cgroup OOM: `oom 0 / oom_kill 0`). Candidate
`artifacts/phase2/install/lib/libcrypto.so.3` =
`de34fc3fb2656baec490d916cfcd5b436d3813c4b85ae4e03f470f2b4979ddcc`; authority
`611e511db4273c4b6b522031fd171efce71b80661bb8310c2a21dfd18ec0efd2`.

| court | command | result |
|---|---|---|
| DSA transcript (`RT-DSA`) | `phase8_courts.court("RT-DSA", courts/phase8/rt_dsa_probe.c, authority, DSO)` | **342/342** observations, 0 residuals |
| DSA differential (authority-vs-candidate sign/verify arms) | `rt_dsa_probe.{authority,candidate}` run, transcripts `diff`ed | **342/342** lines identical; 49 sign and 33 verify arms; diff empty |
| SM2 Annex A pinned nonce | `cargo test --lib sm2::sign::tests::the_annex_a_signature_is_byte_identical_for_the_published_nonce` | **1/1** pass |
| SM2 differential (no separate `RT-SM2` court exists) | `cargo test --lib mod_sub_reduced_ct_fixed_matches_bn_mod_sub_over_boundary_shapes` (`BN_mod_sub` reference over boundary shapes) | **1/1** pass |
| RSA transcript (`pfp5_diff`) | `courts/performance-frontier/pfp5/pfp5_diff.c` vs the authority | **161/161** lines identical (MX 150, RSA 8, DH 2) |
| RSA differential | RSA lines of the same transcript | **8/8** identical |

The test-profile runs used `CARGO_PROFILE_TEST_DEBUG=0`: the default
`debuginfo=2` test build aborted with `rustc-LLVM ERROR: out of memory` against
the 4 GiB `RLIMIT_DATA`/cgroup cap (no cgroup OOM event). The source and the
assertions are unchanged; only debug information was omitted. No mismatch was
observed in any court.

## Residuals

The representation T8 residual (a returned magnitude's normalised length is
value-dependent) is unchanged for the trimmed oracle forms; the production DSA
path uses the fixed-width form. `trim_secret`'s allocation size is itself the
secret-derived trimmed length, which is the same T8 class and is confined to the
test-only oracle paths.
