# CT-SM2-MODADD — SM2 signing's fixed-width adds, and the retained product reductions

Status: **adds fixed and measured (2026-12-03/04); product reductions retained as a
named residual.** ctgrind confirms the value-dependent adds on the secret key and the
nonce-derived coordinate, the adds are replaced by the masked helper, and the two
`BN_mod_mul` reductions are recorded, not silently closed.

## 1. Identity

| item | value |
|---|---|
| source | HEAD `f4653539a` plus the uncommitted working-tree change (`worktree_diff_sha256` in `IDENTITY.txt`) |
| src fingerprint | `591061771df3be14d9b89bf955c357a0a229ed8a177ae5a97caabc6683314dc0` |
| `src/sm2/sign.rs` | `55a5e010653be7664f3c0e043482ef72715f4da9b8de58bcd34560f8b0e3dc71` |
| `src/rand/rand_lib.rs` | `c94a17117dfa23698362bf1c81642007f24c1fee4d5cbfdae63de66aeaaa3012` |
| candidate libcrypto | `67564d91ac605399d6d872b27ce287aade07fef51e2c6bff554aea339878daec` |
| candidate libssl | `3a2531f99c2967382cf3931f2dc8889664d8bc36f74c54a0202814e3d1eec6b6` |
| canary | `9905dc99f9bb77720a09440463474fa2367ba98e46b94024f292451b202e8b86` |
| build id | `5df2b6c60144ff5a56748ebfa5b95a09bc62b969` |
| ctgrind subject | debug test `sm2::sign::tests::ctgrind_sm2_sign_taints_private_key_and_nonce` |
| valgrind | 3.19.0 (tools image `openssl-rs-ctgate`, 4 GiB cap) |

Raw: `before-da.log`, `after-da.log`, `before-both.log`, `after-both.log`,
`gate-report.json`, `gate.stdout`, `gate-subject/`, `timing.txt`,
`sm2_sign_bench.c`.

## 2. Mechanism

`src/sm2/sign.rs` computed `r = (e + x1) mod n` with `BN_mod_add` (`BN_add` then
`BN_nnmod` → `limbs::rem_fallible`) and `1 + dA` with `BN_add`. `x1` is nonce-derived
and the sum is a function of the nonce; `dA` is the private key. The authority source
(`crypto/sm2/sm2_sign.c`) uses the same generic forms, so this is a §17
known-mechanism elimination, not a compatibility fix.

## 3. Measurement (SM2 sign; `dA` tainted, nonce defined unless noted)

`CTGRIND_NONCE=1` additionally taints the nonce draw. The published DER is
declassified before it is read.

| class | before | after |
|---|---|---|
| `limbs::add_fallible` (the `1 + dA` add) | 2 | **0** |
| signing-equation-attributed contexts | 12 | **9** |
| `limbs::divide_fallible` (the two `BN_mod_mul` reductions) | 11 | 11 |
| `limbs::normalise` | 9 | 7 |
| valgrind summary (errors / contexts) | 690 / 102 | 719 / 129 |

The context total rises because `mod_add_reduced_ct` adds its own allocation and
length-normalisation plumbing; that is the crate-wide T8 length residual, not a new
value branch. In the nonce-inclusive run (`before-both.log` / `after-both.log`, ≈104 k
errors / 186→208 contexts) the count is dominated by the unchanged EC scalar
multiplication on the tainted nonce — authority-identical and outside this batch, so it
is reported, not claimed.

## 4. Repair

`src/sm2/sign.rs`: the public digest `e` is reduced with `BN_nnmod` (public data); the
nonce-derived `x1` and `1+dA` are reduced with `bn::arith::mod_add_reduced_ct`
(`x1 < p < 2n`, so one masked subtraction); the sum is the same fixed-pattern add. No
new `unsafe`; the calls use the audited helper's contract. Unsafe accounting:
**eliminated** the value-dependent add and the `x1` remainder; **relocated** nothing;
**hidden = 0**.

## 5. Retained residual: the secret-product reductions (T28 → `CT-SM2-REDUCTION`)

`BN_mod_mul(tmp, dA, r)` and `BN_mod_mul(s, s, tmp)` still reduce through
`BN_mul → BN_nnmod → limbs::rem_fallible`, whose Knuth division is value-dependent.
This is deliberately **not** wired to `div_rem_ct_fallible`: no fixed-pattern field
reduction exists, and routing `BN_nnmod` there was measured at **2.7× signing cost**
(`src/bn/arith.rs:531-544`). Recorded as `CT-SM2-REDUCTION`, status OPEN.

## 6. Correctness: byte-identical to the authority's known answer

The Annex A ephemeral nonce `k = 5927…BC21` is pinned through a test-only fixed-bytes
source (the analogue of the authority's `fake_rand`). With that nonce, SM2 sign produces
exactly the published `(r, s)` of GM/T 0003.5-2012 Annex A —
`F5A03B06…20B3`, `B1B6AA29…C1AA` — which is the pair the authority's own
`test/sm2_internal_test.c` asserts. Test:
`the_annex_a_signature_is_byte_identical_for_the_published_nonce` (passes on both the
pre- and post-fix builds, so the change is value-preserving). The produced signature
also verifies.

## 7. Timing

Provider SM2/SM3 `DigestSign`, 2000 signs per sample, 5 replications, `taskset -c 1`:

| build | median µs/sign |
|---|---|
| authority 3.6.4 | 170.69 |
| before (`61ecd6a7…`) | 710.46 |
| after (`67564d91…`) | 696.07 |

The change costs **−2.0 %** (slightly faster); candidate/authority ratio 4.08×, the
unchanged generic-BIGNUM profile.

## 8. Gates

`cargo fmt --all -- --check` clean; `cargo clippy --all-targets -- -D warnings` clean;
`cargo test --lib -- --test-threads=4`: **2770 passed / 0 failed / 56 ignored**
(floor 2768). `forensics/tools/ct_release_gate.py`: **PASS**, exit 0, 0 carriers, 0
unclassified, memory-borne canary fired (2 `key::decap` contexts).
