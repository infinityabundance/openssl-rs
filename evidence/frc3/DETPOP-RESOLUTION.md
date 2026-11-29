# Deterministic-input resolution — closes REVIEW-declass §5 and §8

Date: 2026-11-29. Source identity for the harness: `staging` `41c9e13c` plus
the test-only diff described below (no production source changed). The two
measured candidates are `3f9e4da7` (Design B2) and `fe41bc1f` (declass), each
with the same test-only input population.

AGENTS.md sections applied: §5 (secret-bearing memory and constant-time
diagnostics), §11 (distinct evidence instruments), §22 (candidate/evidence
identity), §24 (memory-incident stop-work). Venue: minimal court
`openssl-rs-court` (cap 4 GiB) for builds and gates, tools court
`openssl-rs-court-pfp58-tools` (cap 4 GiB) for valgrind 3.19.0.

## 1. What was added, and why it is test-only

Two test-only pieces, both outside the production path:

1. `src/rand/rand_lib.rs`, `#[cfg(test)] mod deterministic_test_source`: a
   thread-local xorshift byte source armed by an RAII guard. Its only call
   site is a `#[cfg(test)]` block at the top of `rand_bytes_ex_get0`; when the
   thread is not armed the function is exactly the previous path. It is not a
   DRBG reseed — the armed thread bypasses the DRBG and receives the bytes a
   DRBG would have supplied — but it fixes the nonce because
   `ossl_bn_gen_dsa_nonce_fixed_top` mixes each draw into a key- and
   message-bound SHA-512 derivation.
2. `src/ec/ecdsa_ossl.rs` test module: `CTGRIND_POPULATION` and
   `ctgrind_key`. The population has three private scalars (`d = 1`, a fixed
   canonical random-looking `d < n`, and `d = n - 1`), two fixed digests
   (32 bytes, and 48 bytes so the order-width truncation arm runs), and a
   fixed nonce per case from the armed source. `ctgrind_key` sets the scalar
   with `EC_KEY_set_private_key`, derives `d·G` with `EC_POINT_mul`, and takes
   no DRBG draw.

Production randomness is untouched. Structural proof: the module and its call
site are both `#[cfg(test)]`, so neither exists in a normal or release
compilation. Empirical corroboration: a release `cargo build --release --lib`
contains no code object mentioning the module (the only occurrence of the two
names is in the crate metadata's name table, which is not executable), and
`CTGRIND_POPULATION` does not occur in the release rlib at all.

## 2. Determinism — N = 3 repeats

Each candidate was built (`cargo test --lib --no-run`, debug test profile) and
each of `sign`, `control`, `ex` was run three times under:

```
valgrind --tool=memcheck --error-exitcode=99 --leak-check=no --error-limit=no \
  --track-origins=yes --num-callers=40 --xml=yes ...
```

The raw XML necessarily differs in `<pid>`, `<time>` and the recorded command;
the execution content does not. Canonicalising the classification to
(run totals, per-context per-run contexts/errors, full function stacks,
mechanism table) gives a single digest per candidate across the three repeats:

| candidate | r1 | r2 | r3 | identical |
|---|---|---|---|---|
| B2 | `4038dede557f2283` | `4038dede557f2283` | `4038dede557f2283` | yes |
| declass | `bcf1c36de4c7097b` | `bcf1c36de4c7097b` | `bcf1c36de4c7097b` | yes |

**Variance: zero.** No context, weight or total varies across repeats. Run
totals (contexts / uninit contexts / uninit errors), identical in all three:

| run | B2 | declass |
|---|---|---|
| sign | 111 / 75 / 522 | 65 / 29 / 220 |
| control | 112 / 76 / 523 | 66 / 30 / 221 |
| ex | 66 / 32 / 178 | 43 / 9 / 84 |

## 3. Matched B2-vs-declass table

Per mechanism, `context_count` / weighted errors `(sign, control, ex)`, with
the same fixed population on both sides:

| mechanism | B2 | declass |
|---|---:|---:|
| MECH-01 | 5 / 136,136,68 | 5 / 136,136,68 |
| MECH-02 | 1 / 8,8,0 | absent |
| MECH-04 | 16 / 116,116,0 | absent |
| MECH-05 | 16 / 152,152,52 | 6 / 24,24,8 |
| MECH-06 | 8 / 40,40,0 | 8 / 40,40,0 |
| MECH-08 | 0 / 0,0,0 | 0 / 0,0,0 |
| MECH-09 | 3 / 8,9,4 | 3 / 8,9,4 |
| MECH-10 | 18 / 62,62,54 | 4 / 12,12,4 |

The removed set is 41 contexts and the added set is 0; all 41 removed contexts
contain `ossl_ecdsa_simple_verify_sig`. MECH-01, MECH-06, MECH-08 and MECH-09
are identical, as they were in the original measurement.

## 4. Resolution of the MECH-05 question

The two retained `BN_is_zero(s)` contexts move identically under matched
inputs:

| context | B2 | declass |
|---|---|---|
| `47affa3e4f952935` (sign/control) | 1 ctx, 20 errors | 1 ctx, 4 errors |
| `51e2b8d4ffeb8232` (ex) | 1 ctx, 8 errors | 1 ctx, 4 errors |

The ratio is exactly the original 5→1 and 2→1 (four signs: 5×4 and 1×4).
**The shift reproduces under matched inputs. It is a build/source effect, not
key or nonce variance.**

What the diagnostic established:

* The four case signatures were dumped from identical diagnostic builds of
  both candidates (`CTGRIND_DUMP`, no valgrind) and are **byte-identical**,
  limb for limb. The keys, digests, nonces, `r` and `s` are the same.
* With a one-entry population, both builds call `BN_is_zero` exactly once per
  sign, on the same four-limb, non-zero value.
* The count is attached to the iterator bound check inside
  `bn::limbs::is_zero` (`next<u64>`, `slice/iter/macros.rs:180`), not to the
  limb predicate. The `limbs::is_zero`, `all<...>` and `BN_is_zero` machine
  code has the same size and the same instruction stream in both binaries.
* Therefore the difference is in the compiled debug artefact: the same
  operation produces five taint-conditional reports in B2 and one in declass
  on the same value. It is not a change in the signing computation. The
  precise compiler transformation that leaves `s`'s length word tainted in one
  build and defined in the other is **not isolated**; that residual is
  recorded as undetermined rather than claimed.

Consequence for the review: the §5 sentence that the secret-side population is
byte-identical is still **refuted as a weight statement**, and the 5→1 shift
does not hide or add a context and does not reflect changed signing. It is a
compiled-artefact/taint-observation difference caused by the test-only source
difference.

## 5. Control status

The deliberate control still fires **exactly once**: control-only context
`27fc8d10a8e8c6f0`, one context in both candidates, and sign → control is
`+1 context / +1 error` in both. Its weight is stable at 1 because it runs on
the first fixed key (`d = 1`, a one-limb magnitude); it is a key-limb branch,
so a fixed key — not the fixed nonce — is what makes its weight stable.

## 6. §22 identity

A pristine checkout of `fe41bc1f` was rebuilt at `/work` in a fresh target
directory with `CARGO_BUILD_JOBS=4 cargo test --lib --no-run`:

| item | value |
|---|---|
| path | `court/frc3/identity-work-target/debug/deps/openssl_rs-5db681622f212b68` |
| sha256 | `6d7be78c5375aec6b15138ee1c6a863946536889f3921629310cf8d8e05a23a8` |
| size | 120,020,728 bytes |
| recorded | `6d7be78c...`, 120,020,728 bytes |

**It reproduces exactly.** The same build in a differently named directory
(`court/frc3/identity`) gave `6854728f...`, 120,021,104 bytes: the debug
artefact embeds the build path, so the identity is the `/work` build, not an
arbitrary directory. `raw/MANIFEST.json` now names `fe41bc1f` (tree
`86fec8b0...`) with this confirmed digest.

## 7. Gate (staging tree with the test-only changes)

| command | result |
|---|---|
| `cargo fmt --all -- --check` | exit 0 |
| `cargo clippy --all-targets -- -D warnings` | exit 0 |
| `cargo test --lib ec:: -- --test-threads=4` | 126 passed / 0 failed / 1 ignored |
| `cargo test --lib -- --test-threads=4` | **2624 passed / 0 failed / 56 ignored** (baseline 2623 + the one new seam test) |
| release `cargo build --release --lib` | seam absent from every code object |

## 8. What remains undetermined

* The compiler-level reason the taint observation for the same `is_zero`
  operation differs between the two debug artefacts. The values and the
  instruction stream are identical; the difference is the definedness of the
  length word entering that code. A compiler/taint analysis is the settling
  method.
* B2's original measured binary `4201c28d...` is still absent; the matched B2
  numbers come from a rebuild of `3f9e4da7` plus this test-only harness, not
  from that binary.
* Both matched subjects are debug test binaries, not the shipped DSO
  (`6188dbdc...`).
