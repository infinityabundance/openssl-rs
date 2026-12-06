# CT-HPKE-LENGTH-READ — HPKE encap/decap under ctgrind

**Source identity.** `staging@435f88932` plus the uncommitted test additions in
`src/hpke/mod.rs` (only test code; no production change). Test binary sha256
`57297f69d65a55f2337913b14ac756983b1b03ae8a48e234b0eb1c9a04ae6f6e`, debug
test profile (`CARGO_PROFILE_TEST_DEBUG=0`), valgrind 3.19.0 in
`openssl-rs-court-tools:1` at a 4 GiB cap. A release-profile run is `NOT_RUN`.

**Authority.** OpenSSL 3.6.4, `artifacts/phase2/install`, harness
`evidence/ct-hpke-length-read/authority_hpke.c`.

## What was traced

| site | secret | sink | class |
|---|---|---|---|
| `src/hpke/mod.rs:2118-2376` (`hpke_do_middle`) | shared secret, HKDF outputs | none: every length is `nh`/`nk`/`nn` or a caller-supplied public length | **HPKE key schedule clean** |
| `src/hpke/mod.rs:738-920` (`hpke_labeled_extract/expand`) | ikm/prk | lengths are public sums (`checked_labeled_len`) | public geometry |
| `src/ec/ecdh_ossl.rs:262-283` (`ECDH_compute_key`) | shared x | `stage_coordinate_fixed` + `to_bytes_fixed` over `EC_GROUP_get_degree` | public geometry (already fixed by `CT-EC-NONLADDER`) |
| `src/ec/mult.rs:505` | none | `BN_num_bits(cardinality)` (order × cofactor) | public geometry |
| `src/ec/mult.rs:520` | private scalar | `BN_num_bits(k)` (ladder setup) | **secret-derived, inherited; open `CT-EC-PUBLIC-WIDTH-SCALAR`** |
| `src/ec/smpl.rs:2875-2899`, `src/ec/mult.rs:899-902` | shared x / P-256 coordinates | `store_coordinate_owned` → `normalise_branchless`/`store` | **secret-derived, inherited; open `CT-EC-LADDER-POST-TRIM`** |
| `src/ec/oct.rs:386,396,404,414` (`point2oct`) | ephemeral public key | `BN_num_bits` padding count, `BN_bn2bin`/`to_bytes` | **authorised output: the returned `enc`** |
| `src/ec/key.rs:942` (`ossl_ec_key_public_check`) | peer public coordinates | `BN_num_bits` | public validation |
| `src/provider/ec_kem.rs:80-104` (`eckey_check`) | private scalar | `BN_div(priv, order)` → `limbs::normalise`/`cmp`, `BN_is_zero(rem)` | key-validation accept/reject boundary (authority-identical) |
| `src/provider/ec_kem.rs:838` (`DeriveKeyPair`) | candidate scalar | `BN_cmp(priv, order)` | inherent RFC 9180 rejection sampling |

Encapsulation never reads the recipient private key. The decap taint is the
recipient private scalar; the encap taint is the sender's ephemeral seed
(`ctx->ikme`), which is encap's actual secret input.

## Measurements (ctgrind)

| case | errors | contexts |
|---|---:|---:|
| decap, recipient private scalar tainted | 4110 | 122 |
| decap negative control (injected branch) | 4123 | 127 |
| encap, sender `ikme` tainted | 4878 | 172 |
| encap negative control (injected branch) | 4843 | 170 |
| §16 standalone canary | **1** | **1** |

The HPKE key schedule contributes exactly two contexts in each run: the
`#[cfg(test)]` `nonzero_before` count in `SecretArray::drop`
(`src/runtime/secret.rs:436`), which release builds do not carry. No
`BN_bn2binpad`, `pad_to`, `store_consttime` or `limbs::normalise` context
appears in `hpke_do_middle`. The encap public-key encoding contributes 88
contexts (`point2oct` 75 + affine derivation 13) on the value that is
returned as `enc`.

The operational control's *aggregate* count is not monotonic because valgrind
deduplicates contexts differently once the injected branch is present; the
standalone canary is the deterministic instrument check. The control-specific
top frame (the test function) appears only in the control logs.

## Differential against the authority

`hpke_p256_encap_decap_agrees_between_the_two_roles` uses fixed inputs
(`ikm = 0x5a*32`, `ikme = 0x11*32`, `info = "ct-hpke-length-read"`) and
asserts the crate's recipient public key, `enc`, exporter secret and sealed
ciphertext against the hex in `authority.out`. It passes byte-for-byte. The
crate does not carry the full RFC 9180 Appendix A encap/decap vectors; it
carries the DeriveKeyPair P-256 values
(`the_dhkem_derive_private_matches_rfc9180_p256`), so the end-to-end proof is
the pinned-authority differential above. Since there is no production change,
the pre- and post-measurement artefact is the same; "before/after" is this
one candidate.

## Timing

`hpke_key_schedule_timing_smoke` (manual, `#[ignore]`, `taskset -c 1`) times
only `hpke_do_middle` over 200 iterations for shared-secret patterns
`00`/`ff`/`55`: medians **94.1 / 94.3 / 93.0 µs**. This is a smoke test, not a
dudect result; the authoritative measurement is the ctgrind case.

## Disposition

No production change. HPKE's own key schedule has no secret-dependent length
read. The secret-derived sinks are the ECDH scalar-setup and ladder-post reads
already tracked by open EC items (`CT-EC-PUBLIC-WIDTH-SCALAR`,
`CT-EC-LADDER-POST-TRIM`); their prescribed repair is a public-width scalar
type, not an HPKE-local `_fixed` substitution. The public-key encoding reads
are the authorised `enc` output, and `eckey_check`'s division is the
authority's key-validation accept/reject boundary.

## Residuals

* Release-profile ctgrind for the HPKE cases: `NOT_RUN` (debug test profile
  measured).
* Statistical timing (`dudect`) of encap/decap: `NOT_RUN`; only the
  key-schedule smoke above.
* The inherited ECDH reads remain open under their own EC items and were not
  fixed here.

## Gate

`cargo fmt --all -- --check` clean; `cargo clippy --all-targets -- -D
warnings` clean; `cargo test --lib -- --test-threads=4` → **2797 passed, 0
failed, 57 ignored** (floor 2793; the +1 ignored is the manual timing smoke).

## Files

`summary.txt`, `classes.txt`, `frames.txt`, `run-meta.txt`, the four memcheck
logs, `canary.log`, `timing.out`, `authority_hpke.c`, `authority.out`,
`binary.sha256`, `source_commit.txt`.
