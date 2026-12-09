# CT-DSA-MODADD — DSA signing's modular add

Status: **FIXED and measured (2026-12-03).** ctgrind confirms the branchy add on
the blinded DSA sum, the add is replaced by the constant-pattern helper, and the
result is re-measured. The reduction residual is retained and named.

## 1. Identity

| item | value |
|---|---|
| source | `2aedaff13` |
| src fingerprint | `bf5168379badfce5183628a52d3d75b02fd896fdc54988f5c7fa8e06f2f6d09f` |
| ctgrind subject | debug test binary, `dsa::ossl::tests::ctgrind_dsa_sign_taints_key_nonce_and_blind` |
| libcrypto | `61ecd6a7f26bfb10987ef9adbf49153fee6a8931636aa361c55f5a20930c04a9` |
| libssl | `cc5c5b914c4ce123b124866de1b07ab24dfe1454ccfa7724eb7805a63e4d5295` |
| canary | `9905dc99f9bb77720a09440463474fa2367ba98e46b94024f292451b202e8b86` |
| fixture | `courts/phase17/fixtures/dsa-key.pem`, `933dcf406eba7bf911b8eada5021c9b63e41b7072bb1c016597dbf53b022b085` |

Raw: `evidence/ct-dsa-fixedtop/` (`before-sign.log`, `after-sign.log`,
`gate-report.json`, `build-inputs.txt`, `gate-subject/`, `IDENTITY.txt`).

## 2. Mechanism

`src/dsa/ossl.rs` computes `s = blind⁻¹·k⁻¹·(blind·m + blind·r·x) mod q`. The add
at line 373 was `BN_mod_add_quick`, which is `BN_uadd` + `limbs::cmp` + a
conditional `BN_usub`: it branches on the magnitude of the sum, and that sum is a
function of the private key. The authority's quick add is `bn_mod_add_fixed_top`
(`crypto/bn/bn_mod.c:54`), a masked conditional subtraction over `q`'s public
width. This is the same substitution already fixed in the EC ladder
(`CT-EC-LADDER-MODADD`) and the ECDSA chain (`CT-ECDSA-FIXEDTOP`).

## 3. Measurement (DSA sign; `d` tainted; nonce and blind draws tainted)

The key is the fixed 1024/160 fixture, rebuilt from hex so no PEM/EVP machinery
is on the path. `x` is tainted directly; `ossl_bn_gen_dsa_nonce_fixed_top`
derives `k` from it, and the test-only deterministic source is armed to mark its
output undefined, so the blinding draw is secret too. The published `r`/`s` are
declassified before verify/assertions.

| class | before | after |
|---|---|---|
| `BN_mod_add_quick` contexts | 5 | **0** |
| `BN_uadd` (add path) | 2 | **0** |
| `limbs::add_fallible` via quick add | 2 | **0** |
| `limbs::cmp` via `BN_mod_add_quick` | 2 | **0** |
| `rem_fallible`/`divide_fallible` (residual) | 85 | 85 |
| other `limbs::cmp` (`BN_ucmp` 2, `BN_div` 4) | 6 | 6 |
| valgrind summary (errors/contexts) | 1901/137 | 1894/133 |

After the fix no `BN_mod_add_quick`, `BN_uadd` or `BN_usub` appears on the signing
path. The three remaining `limbs::add_fallible` are `BN_add` for `l = k + q` and
`k = l + q` in `dsa_sign_setup`, and the two `BN_ucmp` are the nonce range
rejection; both are the authority's own value-dependent forms.

## 4. Repair

`src/dsa/ossl.rs:373` now calls `bn::arith::mod_add_reduced_ct`, the masked
fixed-width add. Both addends are `BN_mod_mul` outputs, hence reduced in
`[0, q)` — the helper's arithmetic precondition. `(*ret).s` does not alias either
addend, so the in-place-capable contract is satisfied trivially. No new `unsafe`;
the call uses the audited helper's contract. Unsafe accounting: **eliminated**
the secret-dependent compare and conditional subtract; **relocated** nothing;
**hidden = 0**.

## 5. Retained residual: the secret-product reductions (T28)

The four `BN_mod_mul` calls (`:342-349,359,367`) still reduce through
`BN_mul` → `BN_nnmod` → `limbs::rem_fallible`, whose Knuth division is
value-dependent. That is the recorded T28 class, and it is **not** closed here.

**Why `div_rem_ct_fallible` is not wired into `BN_nnmod`.** A constant-pattern
reduction exists only as the bit-at-a-time binary division in
`limbs::div_rem_ct_fallible`; there is no fixed-pattern *field* reduction of the
kind the RSA CRT work built for its fixed-top operation. Routing `BN_nnmod`
through it was implemented and withdrawn: the EC ladder stamps `BN_FLG_CONSTTIME`
on every coordinate, so the flag reaches the field arithmetic. Measured on the
same harness, routing `BN_nnmod` through the fixed-pattern division cost
`ecdsa256` 1722 µs vs 632 µs without it — **2.7×** signing time — for the generic
binary division, not a field reduction. `BN_nnmod` therefore keeps the
variable-time remainder and T28 stays open (`src/bn/arith.rs:531-544`). This is a
deliberate, measured deferral, not an unnoticed omission.

## 6. Correctness

The add is value-identical to the pre-change operation: both `tmp` and `blindm`
are in `[0, q)`, and for reduced operands `mod_add_reduced_ct` returns exactly
`(a + b) mod q`, which `BN_mod_add_quick` also returns. The existing differential
`bn::arith::tests::mod_add_reduced_ct_matches_bn_mod_add_over_boundary_shapes`
checks the helper against `BN_mod_add` over boundary shapes and 256 deterministic
random operand pairs. The new end-to-end test signs and verifies on the fixture,
and the pre- and post-fix builds both pass with the same deterministic nonce and
blind draw, so the changed step produces the same `s`.

No literal byte-for-byte signature comparison against the authority is possible:
DSA has no interface for supplying a fixed nonce or blinding factor, and neither
library exposes a deterministic DSA nonce (the RFC 6979 arm is unimplemented in
this crate). The value-equivalence argument above is the available proof; the
cross-implementation check remains the property court (`RT-DSA`), which asserts
round-trip and range properties rather than byte identity.

## 7. Timing

Paired `DSA_do_sign` on the fixture key, 2000 signs per sample, 5 replications,
`taskset -c 1`, candidate and authority via `LD_LIBRARY_PATH`:

| build | median µs/sign |
|---|---|
| authority 3.6.4 | 67.7 |
| pre-fix `29a9177d…` | 322.98 |
| post-fix `61ecd6a7…` | 323.29 |

The fix costs **+0.09 %** (≈0.3 µs/sign, the helper's two small allocations per
add). The candidate/authority ratio is 4.77×, the unchanged generic-BIGNUM
profile.

## 8. Gates

`cargo fmt --all -- --check` clean; `cargo clippy --all-targets -D warnings`
clean; `cargo test --lib -- --test-threads=4`: **2768 passed / 0 failed / 56
ignored** (floor 2767). `forensics/tools/ct_release_gate.py`: **PASS** (exit 0) on
the pair above — required matrix complete, no carrier/recombination/unclassified
context, memory-borne canary fired.

## 9. Residuals

* T28: the four `BN_mod_mul` reductions on the DSA signing path
  (`CT-DSA-REDUCTION`, OPEN).
* `BN_add`'s carry branch in `dsa_sign_setup` (`l = k + q`, `k = l + q`) and the
  `BN_ucmp` nonce range rejection — authority-identical forms.
* No dudect, BINSEC or physical-channel evidence is claimed.
