# CT-ECDSA-INV — `k⁻¹` at the order's public width on the signing path

Status: **DONE**. Source `5c6fd99d0`; receipt evidence under
`evidence/ct-ecdsa-inv/`.

## Diagnosis

The generic signing arm derived `k⁻¹` in `ecdsa_sign_setup` through
`ossl_ec_group_do_inverse_ord`, whose default Fermat inverse
(`ec_field_inverse_mod_ord_impl`) publishes through a **normalising** store
(`bn_mod_exp_mont_fixed_top` → `store_consttime` / `normalise_consttime`). The
result's `d.len()` was therefore a function of the secret inverse. The signing
equation's last product, `s = s·k⁻¹`
(`sign_sig_impl`: `BN_mod_mul_montgomery(s, s, ckinv, …)`), clones both operands
in `parts_fallible` (`try_clone_slice`) and pads them in `pad_to` — both reading
the second operand's stored limb count.

On P-384 with `d` and the derived nonce tainted: complete sign **79 contexts,
40 of them copy-class** (`try_clone_slice` 24, `pad_to` 16, `copy_from_slice`
12, overlapping). These were previously invisible because the earlier run
exceeded valgrind's 100-context full-detail cap.

## Fix

`ecdsa_sign_setup` now calls `ossl_ec_group_do_inverse_ord_fixed_top(group, k, k,
ctx)` — the per-call fixed-store inverse introduced by SM2 product-B. It runs
the public exponent `n−2` through `bn_mod_exp_mont_public_exponent` and stores
`k⁻¹` at the order's public limb count. The shared normalising entry is
untouched, so verification keeps its authority shape. The value is unchanged;
only the stored limb count was made public geometry.

**Public `ECDSA_sign_setup` note (recorded, not hidden):** a caller of the public
setup now receives `kinv` at `ceil(order_bits/64)` limbs rather than the trimmed
width. The value is identical (`BN_num_bits` and every comparison are value
based); this is a representation change on a public entry point, accepted as the
declassifying limb-count boundary.

## Measurement

| case | before | after |
|---|---|---|
| complete P-384 sign | 79 contexts, 40 copy | **35 contexts, 0 copy** |
| caller-supplied `(kinv, r)` | 2 contexts, 0 copy | 2 contexts, 0 copy |

`compare.py`: after-only (new) contexts **0**; removed contexts are exactly the
24 `try_clone_slice`, 16 `pad_to` and 12 `copy_from_slice` stacks under the
`k⁻¹` operand.

Remaining, **the authority's own boundary** (tracked as `CT-ECDSA-PUBLISHED-S`):
the final normalising `BN_mod_mul_montgomery` that publishes `s`, and
`BN_is_zero(s)` on that published component.

## Correctness / gates

- PFP-11 **PASS**: ECDSA 48+48 (+96 cross), `sign_ex` 48+48 (byte-identical
  signatures, so `k⁻¹` is value-identical), `k·G`/`k·P` 16+16, Ed25519 32,
  X25519 36, ECDH 65+65 including the leading-zero arm; 0 mismatches.
- Timing (5 rotated reps, pre/post/authority): P-384 **−2.24 %**
  (1013.9 → 991.2 µs), P-521 **+0.24 %** (1698.6 → 1702.8 µs).
- fmt/clippy clean; **2781 passed / 0 failed / 56 ignored**.
- `ct_release_gate.py` **PASS**, identity `57a27a1c53950242`, post libcrypto
  `0efd8547…`, post libssl `32966f39…`, canary `4a31e079…` (FIRED).
