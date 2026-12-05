# CT-EC-SCALAR-BLINDING — fixed-width blinded scalar in `ossl_ec_scalar_mul_ladder`

Status: **DONE for the ladder's scalar blinding on every ladder-selected curve.**
Source `5148d8001` (working tree: `src/bn/arith.rs`, `src/ec/mult.rs`,
`forensics/tools/ct_release_gate.py` witnesses only). Evidence:
`forensics/ct-ec-scalar-blinding/raw/`. Not committed.

## 1. Producer / consumer diagnosis

Producer: `ossl_ec_scalar_mul_ladder` (`src/ec/mult.rs`) forms the blinded
scalar for **every** curve the ladder serves — P-256 (ECDH, keygen, and the
non-fixed-base arms; the ECDSA `k·G` typed comb bypasses it), P-384 and P-521
(Montgomery ladder) — with

    lambda = k + cardinality;  k = lambda + cardinality;
    BN_consttime_swap(top_bit(lambda), k, lambda, group_top + 2)

`BN_add` stores through `store` (trim), and `BN_consttime_swap` calls
`limbs::normalise` after the swap. Both make `k.d.len()` a function of the
secret scalar.

Consumer: the ladder's per-bit `BN_is_bit_set(k, i)` — in `p256_ladder_run` for
P-256 and the generic loop for P-384/P-521 — reaches `limbs::bit`'s
`v.get(i/64)`, a bounds branch on the trimmed length. `BN_is_bit_set(lambda,
cardinality_bits)` before the swap reads the same value-dependent length.

## 2. Change

* `bn::arith::add_fixed_width` — `a + b` over the caller's public `width`,
  stored with `store_consttime_fixed` (zero-extended; value unchanged). It
  never trims, so the destination's length is public geometry.
* `ec::mult::scalar_cswap_fixed` — the ladder-local masked swap of exactly
  `width` limbs, no `limbs::normalise`. The public `BN_consttime_swap` is
  unchanged and still serves the point swap and the test-only legacy arm.
* `ossl_ec_scalar_mul_ladder` now forms `lambda`/`k` at
  `scalar_width = group_top + 2` and selects with `scalar_cswap_fixed`.
  `#[cfg(test)] probe::legacy_scalar_blinding()` (env
  `CT_EC_LEGACY_SCALAR_BLINDING`) keeps the authority's normalising arm in the
  same test binary for the A/B; it is absent from release artefacts.

No exported symbol, `#[repr(C)]` layout or allocator-seam call changed.

## 3. Value preservation (requirement 5)

`ec::mult::pfp2_tests::the_fixed_width_scalar_blinding_matches_the_authority_on_p384_and_p521`
compares `k` and `lambda` after the fixed sequence against
`BN_add` + `BN_consttime_swap` for both admitted curves over zero, one,
`order-1`, a full-width all-ones value and 8 deterministic random scalars:
values equal, and both fixed magnitudes are exactly `scalar_width` limbs. PASS.
PFP-11 (independent DSO differential) is also bit-identical (§5).

## 4. Measured ctgrind (P-384, private scalar tainted, same test binary)

Both arms run from `CT_EC_LEGACY_SCALAR_BLINDING` on the **same** binary; the
pre-change binary could not be rebuilt at the 4 GiB `RLIMIT_DATA` floor (four
LLVM allocation aborts, `memory.events` clean), so the A/B is in-binary.

| case | before (legacy) | after (fixed) |
|---|---|---|
| `k·G` | 42 errors / 13 ctx | 39 / 11 |
| ECDSA sign | 62 / 31 | 59 / 29 |
| ECDH | 43 / 14 | 40 / 12 |

Per class (`k·G` / sign / ECDH): value-normalising contexts
6/15/7 → 2/11/3; input `BN_num_bits(k)` bit-length 3/6/3 → 3/6/3 (unchanged);
other 4/10/4 → 2/8/2. **New:** four `add_fixed_width` bounds-check contexts per
case (checks of an operand's stored length; the input scalar's `BN_copy`
normalises, so that length is the same pre-existing length class). Net −2
contexts and −3 errors per case; the four value-normalising branches on secret
limbs are gone. Residual: the input scalar's length read is relocated, not
eliminated; the blinded scalar's own length is now public (proven in §3).

## 5. Compatibility / timing / release gate

* PFP-11 **PASS**, candidate libcrypto
  `6e1ecb99a059b4c338708b92c16abeeebfa678363fcff56e4b5656a449bad4fc`, libssl
  `292733c7465db559070bcd8d6c63a59a38d44d57a1071889e7f3e96205d95f18`;
  ECDSA 48+48 (+96 cross), `sign_ex` 48+48, `k·G`/`k·P` 16+16, Ed25519 32,
  X25519 36, ECDH 65+65 with the leading-zero case reached on both curves; 0
  mismatches.
* Timing (5 paired reps, `taskset -c 1`): P-384 sign 1004.9 µs (ratio 2.575),
  P-521 sign 1686.2 µs (1.804), P-384 ECDH 980.9 µs (2.643), P-521 ECDH 1629.8
  µs (1.841). Deltas vs the recorded baseline: **+1.0 % / −1.4 % / −2.4 % /
  −2.6 %** — within 10 %.
* Release gate **PASS** at the new digest, identity `012ccaa8fb800e24`:
  required matrix complete, 0 carrier, 0 recombination, every context
  classified; canary FIRED (2 `key::decap` carriers), positive control FIRED
  (1), length-taint control FIRED (5), `CRYPTO_memcmp` control silent,
  recombination control SILENT. The 40 witnesses for the new digest were
  recorded with `ct_witness_record.py` and appended to
  `ct_release_gate.WITNESSES`; the ECDSA rows are the two
  `ecdsa_sign_setup` residues (`known-and-attributed-residue`).
* Release-build peak: cgroup `memory.peak` 4,275,560,448 B (3.98 GiB) at the
  4 GiB cap, `memory.events` oom/oom_kill = 0.

## 6. Local gate

`cargo fmt --all -- --check` clean; `cargo clippy --all-targets -- -D warnings`
clean; `cargo test --lib -- --test-threads=4` **2789 passed / 0 failed / 56
ignored** (floor 2788; +1 test). The dev test profile was built with
`CARGO_PROFILE_TEST_DEBUG=0` after the debug-info build aborted at the 4 GiB
`RLIMIT_DATA`.

## 7. Residuals

* `add_fixed_width`'s four operand-length bounds contexts (§4): the input
  scalar's normalised length, the same class as the unchanged
  `BN_num_bits(k)` read. Not eliminated.
* `CT-EC-LADDER-POST`'s remaining reading of the published/secret coordinate
  and `CT-ECDSA-PUBLISHED-S` are out of this item's scope.
* Not claimed: dudect/BINSEC/physical-channel evidence; curves outside the
  ladder's blinding (the fixed-base P-256 comb and wNAF do not use it).
