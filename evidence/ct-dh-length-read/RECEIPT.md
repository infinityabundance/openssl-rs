# CT-DH-LENGTH-READ — DH shared-secret / private-exponent length reads

**Source identity.** Pre-fix measurement: `staging@74d8db93c` (HEAD at the time).
Post-fix measurement: the same tree with the uncommitted `CT-DH-LENGTH-READ`
repair in `src/dh/key.rs` and `src/bn/mont.rs`. Not committed, per instruction.
instruction. Test binary is the debug test profile built with
`CARGO_PROFILE_TEST_DEBUG=0`; only test-profile codegen was measured. A
release-profile run is `NOT_RUN`.

**Authority.** OpenSSL 3.6.4, `artifacts/phase2/install` (libcrypto), harness
`target/ct-dh/authority_dh.c`. `NID_ffdhe2048`, `g = 2`.

## What was traced

| site | secret | primitive | class |
|---|---|---|---|
| `src/dh/key.rs:208` (pre-fix) | shared secret `z` | `BN_bn2binpad` → `padded_bytes` (`src/bn/bignum.rs:1888`) → `limbs::bit_len`/`to_bytes` | **secret-derived length; removed** |
| `src/dh/key.rs:319` | none (modulus width) | `BN_num_bits(p)` | public geometry |
| `src/dh/key.rs:266-287` (`DH_compute_key`) | shared secret | branchless leading-zero scan; `ptr::copy` at the stripped length | **authorised declassification** (the unpadded export's length is the output) |
| `src/dh/key.rs:645,649,653,709,711,727,771` | none | `BN_num_bits(p/q)` | public geometry |
| `src/dh/key.rs:789` → `src/dh/object.rs:128` | private exponent | `magnitude(...).len()` captured at ingestion (PFP-39) | retained; feeds `resolve_ladder_width` |
| `src/dh/key.rs:198` call path → `src/bn/mont.rs` / `src/bn/arith.rs:2886` | private exponent limb count | ladder width `max(policy, stored)`; result stored via `store_consttime` | in-policy width is public; out-of-policy widening retained (PFP-43) |
| `src/dh/check.rs:538,541` | private exponent | `BN_num_bits(priv_key)` | validation boundary; public accept/reject |

## Measurements (ctgrind, only the private exponent tainted)

| case | before | after | after contexts |
|---|---:|---:|---|
| `DH_compute_key` (ffdhe2048, padded) | 289 errors / 28 contexts | **4 errors / 3 contexts** | `BN_cmp` × 1, `limbs::cmp` × 2 (post-exp `z<=1`, `z==p-1`) |
| `DH_generate_key` (preset exponent) | 1 / 1 | 1 / 1 | `Vec::set_len` precondition in `normalise_consttime` (debug only) |

The before contexts included `bn::bignum::padded_bytes`, `bn::limbs::bit_len`,
`limbs::cmp`, slice `get`/`rposition`/`div_ceil` — the `BN_bn2binpad` export
length scan — plus the same `BN_cmp`. After the repair no export-site context
remains. The single keygen context is the constant-time trim's `Vec::set_len`
debug assertion; release compiles it out, but release was not measured.

Commands (inside a 4 GiB `openssl-rs-court-tools:1` container):

```
cargo test --lib --no-run
valgrind --tool=memcheck --error-exitcode=99 --leak-check=no --num-callers=24 \
  --track-origins=yes --log-file=<log> <test-bin> --exact \
  dh::key::tests::ctgrind_dh_compute_key_taints_private_exponent --test-threads=1
valgrind ... dh::key::tests::ctgrind_dh_generate_key_taints_private_exponent ...
```

## Repair

`dh_bn_mod_exp` now stores the agreement residue at the modulus' public limb
count (`fixed_top`) when invoked for `DH_compute_key` on this crate's own method;
the public-key derivation keeps the authority's normalised result. The export is
`zero_extend_storage` + `to_bytes_fixed` over the public width, so it does no
value-dependent length scan. An externally installed method keeps the authority's
normalised result and the staging still produces the same bytes.

## Authority differential (padded export, 256 bytes)

* ordinary (`a = 0x1234567890abcdef`, `b = 3`): no leading zero byte;
* leading (`b = 0x119`): padded starts `00b1d498…`, unpadded length 255.

Both the pre-fix and post-fix binaries reproduce the authority bytes exactly
(`the_fixed_width_export_agrees_with_the_authority`).

## Residuals

* `BN_cmp` post-exponentiation checks remain value-dependent, as in the
  authority; they decide a public accept/reject, not a length. Retained.
* Out-of-policy caller-supplied exponent: `resolve_ladder_width` widens to the
  ingestion-captured limb count (PFP-43). Coarse (64-bit) length channel,
  retained and documented.
* Release-profile removal of the `Vec::set_len` debug check: `NOT_RUN`.
* HPKE remains `NOT_RUN`.

## Gate

`cargo fmt --all -- --check` clean; `cargo clippy --all-targets -- -D warnings`
clean; `cargo test --lib -- --test-threads=4` → **2793 passed, 0 failed,
56 ignored** (floor 2790).
