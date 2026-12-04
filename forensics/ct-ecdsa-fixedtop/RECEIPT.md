# CT-ECDSA-FIXEDTOP — the generic ECDSA `s` chain normalised between secret products

Status: **FIXED and measured (2026-12-03).** Rank-2 finding of
`forensics/ct-survey/FIXED-TOP-SUBSTITUTION-SURVEY.md` §2 item 2: the authority
keeps `s` fixed-top through `bn_to_mont_fixed_top`/`bn_mul_mont_fixed_top` and
normalises only the final multiply (`crypto/ec/ecdsa_ossl.c:360-374`); the crate
called the normalising public wrappers at every step. No new `unsafe` expression
is added; one small `pub(crate) unsafe fn` (`mod_add_reduced_ct_fixed`) carries a
`# Safety` contract and reuses the audited `store_consttime_fixed` contract.

## 1. Identity

| item | value |
|---|---|
| source | `a8775850` (`HEAD`) plus the working-tree change in `src/bn/arith.rs`, `src/ec/ecdsa_ossl.rs` |
| survey | `forensics/ct-survey/FIXED-TOP-SUBSTITUTION-SURVEY.md` §2 item 2 |
| ctgrind subject | debug test binary, P-384 ECDSA with `d` and `k⁻¹` tainted |
| ctgrind logs | `court/tmp/ct-ecdsa-fixedtop/{before,after}/` |
| candidate DSO | `7cfdf628384f96afe1a2d79f319429034b4fb52ad2f404df235abd284763f9b5` |
| pre-fix DSO | `fd1c87f6b08317fbbf10c799fa5989211ce4d5293fa65c4257bc7576283e7bd8` (deterministic rebuild of `HEAD`) |
| authority | `611e511db4273c4b6b522031fd171efce71b80661bb8310c2a21dfd18ec0efd2` |

## 2. Measurement (P-384, supplied nonce; `d` and `kinv` tainted)

`ec::ecdsa_ossl::tests::ctgrind_p384_sign_ex_taints_key_and_nonce_inverse`
reaches `sign_sig_impl`'s generic Montgomery arm (P-384 is not adopted by the
typed P-256 kernels). The nonce setup runs untainted, so the run isolates the
`r·d → +m → ·k⁻¹` chain.

| class (frame occurrences) | before | after |
|---|---|---|
| `BN_to_montgomery` (normalising to-Mont) | 264 | 0 |
| `pad_to` (length-dependent `min`/`copy`) | 16 | 0 |
| `parts_fallible` (length-driven clone/`memmove`) | 24 | 0 |
| `store`→`normalise` / `normalise_consttime` | 3 | 1 (final published `s`) |
| **ERROR SUMMARY** | **52 errors / 47 contexts** | **2 errors / 2 contexts** |

The two residual contexts are the authority's own final boundary: the last
`BN_mod_mul_montgomery`'s `store`→`normalise` (`mont.rs:1170`) and
`BN_is_zero(s)` (`ecdsa_ossl.c:378`), both on the **published** signature
component after the final multiply. Complete-sign P-384 (`d` tainted, `k`
derived) is 278356/129 → 278305/128; its remaining contexts are the nonce-KDF and
the item-1 ladder residue, not this chain.

## 3. Repair

`sign_sig_impl`'s generic arm now mirrors the authority exactly:

* `bn_to_mont_fixed_top(s, ret->r)` → `mont::to_montgomery_fixed_width` +
  `store_consttime_fixed(.., order_words)`;
* `bn_mul_mont_fixed_top(s, s, priv_key)` →
  `mont::mod_mul_montgomery_fixed_width` + `store_consttime_fixed`;
* `bn_mod_add_fixed_top` → new `arith::mod_add_reduced_ct_fixed` (same masked
  add, stored at the modulus width, no trim);
* `bn_to_mont_fixed_top(s, s)` → fixed-width conversion + fixed store;
* the final `BN_mod_mul_montgomery(s, s, ckinv)` is left **normalising**, the
  authority's one trim on the chain.

Every intermediate keeps `order_words` (public curve geometry) limbs, so no
`store` trim or length read derived from `d`, `k⁻¹` or the running `s` sits
between the secret products. The private-scalar width refusal is unchanged.

Unsafe accounting: **eliminated** the value-dependent trim/length reads;
**relocated** nothing new; **introduced** one `unsafe fn`
(`mod_add_reduced_ct_fixed`) with a `# Safety` contract; **hidden = 0**.

## 4. Correctness against the authority

PFP-11 differential (bench `fcc852a0`), candidate `7cfdf628` vs 3.6.4:

| case | cases | mismatches | status |
|---|---|---|---|
| ECDSA P-384 (internal nonce), +96 cross-verify | 48 | 0 | PASS |
| ECDSA P-521 (internal nonce), +96 cross-verify | 48 | 0 | PASS |
| ECDSA P-384 **caller-supplied nonce**, DER bytes | 48 | 0 | PASS |
| ECDSA P-521 **caller-supplied nonce**, DER bytes | 48 | 0 | PASS |
| k*G / k*P P-384, P-521 | 16 / 16 | 0 | PASS |
| Ed25519 / X25519 controls | 32 / 36 | 0 | PASS |

The `-ex` op feeds both libraries the same deterministic
`(kinv, r) = (k⁻¹, x(kG) mod n)` from a fixed `k`. Record:
`evidence/ct-ecdsa-fixedtop/pfp11-diff.json`.

## 5. Timing and release gate

Paired sign timing, 5 replications, order rotated, `taskset -c 1`:

| curve | pre (µs) | post (µs) | delta |
|---|---|---|---|
| P-384 | 1127.429 | 1131.637 | +0.37 % |
| P-521 | 1840.451 | 1839.041 | −0.08 % |

`ct_release_gate.py`: **PASS**, identity `fb0a39487256d5e0`, libcrypto
`7cfdf628`, libssl `57e0f145`, memory-borne canary fired; ECDSA entry point 6
residue / 0 carrier (unchanged floor). Library suite **2767 passed / 0 failed /
56 ignored**; fmt and clippy `-D warnings` clean.

## 6. Residuals

* The final normalising `BN_mod_mul_montgomery` and `BN_is_zero(s)` on the
  published `s` remain — the authority's own boundary.
* P-256's typed path is untouched; caller-supplied nonce on P-256 still takes the
  typed arm when `adopts_scalar` admits it (unchanged).
* `CT-DSA-MODADD` (survey item 3), SM2 (item 4), the public non-ladder
  `BN_mod_add_quick` callers, and all dudect/BINSEC/physical-channel evidence
  remain open.
