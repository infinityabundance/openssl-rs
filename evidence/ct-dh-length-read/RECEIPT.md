# CT-DH-LENGTH-READ — DH shared-secret / private-exponent length reads

**Source identity.** Pre-fix measurement: `staging@74d8db93c` (HEAD at the time).
Post-fix measurement: the same tree with the uncommitted `CT-DH-LENGTH-READ`
repair in `src/dh/key.rs` and `src/bn/mont.rs`. Not committed, per instruction.
instruction. Test binary is the debug test profile built with
`CARGO_PROFILE_TEST_DEBUG=0`; only test-profile codegen was measured. A
release-profile run is `NOT_RUN`.

Later hardening (2026-12-04) adds the external-method export bound below, and
was re-measured against release DSO `ef493bc686b3…` (17,288,320 bytes); see that
section and the gate summary.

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

## External-method export bound (2026-12-04)

The fixed-width export is sound only when the producer proves
`z < 2^(8*nbytes)`. The builtin `dh_bn_mod_exp_impl` reduces modulo `p`, so that
bound holds (`nbytes = ceil(bits(p)/8)`); an externally installed `bn_mod_exp`
is an arbitrary in-process producer and proves nothing. `DhExportBound` records
the distinction at the existing public method-pointer comparison:
`ReducedBelowPublicModulus` for the builtin path, `Unproven` otherwise.
`export_shared_secret` takes the fixed-width copy only for the proved bound, or
when `nbytes % 8 == 0` (every width-limb value then fits). For an `Unproven`
producer on a partial top limb it defers to `BN_bn2binpad`, which rejects an
overflow with -1 and leaves `key` untouched, instead of truncating the high
bits. The selection reads only public geometry (`nbytes`, `width`) and the
public method pointer.

Regression tests at the real entry point:
`an_external_method_result_wider_than_the_modulus_is_refused` (a caller-installed
method whose `bn_mod_exp` returns `2^528` against a 521-bit modulus, so
`nbytes = 66` and the value fits nine limbs but needs 67 bytes: `-1` and the
`0xAA` output buffer unchanged) and
`the_export_helper_refuses_an_unproven_partial_top_limb` (the helper-level
`2^104` against a 13-byte width, plus fixed-path agreement with
`BN_bn2binpad`).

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
clean; `cargo test --lib -- --test-threads=4` → **2795 passed, 0 failed,
56 ignored** (floor 2793; the two tests above are the increase).

### Re-measurement after the external-method hardening (2026-12-04)

Source identity `staging@0c50e77fe` plus the uncommitted bound; release DSO
`ef493bc686b3…` (17,288,320 bytes; whole-archive link; `court_mem_peak`
4,188,741,632 B at a 4 GiB cap).

* ctgrind `DH_compute_key` (private exponent tainted): **4 errors / 3
  contexts**, unchanged; `CTGRIND_CONTROL=1` canary **5 / 4** (fires);
  `DH_generate_key` **1 / 1**.
* Timing smoke (`DH_compute_key_padded`, ffdhe2048, warm object, 1000×5,
  pinned CPU): authority median 325.5–326.7 µs, candidate 328.6–329.4 µs
  (+0.9–1.2%). Latency smoke only, not a constant-time result.
* Release gate **PASS** on the candidate/canary pair (canary
  `9905dc99…`); negative `CRYPTO_memcmp` control silent (0), positive
  `cmpnaive` FIRED (4096), `length-taint` FIRED without a carrier (5),
  recombination control SILENT, canary FIRED (2 carrier). 37 witnesses were
  re-recorded for the new DSO digest and appended to `WITNESSES`.
