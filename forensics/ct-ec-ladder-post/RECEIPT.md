# CT-EC-LADDER-POST — fixed-width `ladder_post` and affine export (P-384/P-521)

Status: **DONE** for the admitted P-384/P-521 Montgomery ladder. Source
`7f928e656`; receipt evidence under `evidence/ct-ec-ladder-post/`.

## Identity

- production source `7f928e6565603137674001c77ee05e15b9fd7e8b`, `src` fingerprint
  `3f3b6643…`; the measured DSO also carried the test-only ECDH harness
  (committed with `5c6fd99d0`), so the gate recorded source `77eff6213` /
  fingerprint `788ce9b0…` — see `evidence/ct-ec-ladder-post/IDENTITY.txt`.
- candidate libcrypto `7c1de559bee697215852bcae85b9fd216008fbddf31c4b652b14ec8aa1987792`
- candidate libssl `c281443077ab66a3383c61bd5b54d9b87b964243aa788d4cf35ab52bc79762a1`
- release-gate identity `7df391b1dcb75ae4`; canary `9905dc99…` (FIRED)

## Context counts (P-384, `valgrind --num-callers=30 --error-limit=no`, scalar tainted)

| case | `ladder_post` copy contexts | affine-export copy contexts |
|---|---:|---:|
| ECDH (shared x is secret) | **46 → 0** | **0 → 0** |
| ECDSA sign (x becomes public `r`) | **46 → 0** | **0 → 0** |
| raw scalar multiplication `k·G` | **47 → 0** | — |

Affine export contributed none in either direction: after `ladder_post` `z` is
one, so `EC_POINT_get_affine_coordinates` decodes x/y directly through the
admitted Solinas/Mersenne reduction, which has no `try_clone_slice`/`pad_to`/
`copy_from_slice` context. The ECDH case matters because its shared x is secret;
the ECDSA contexts were the published-`r` boundary.

## Change

`ossl_ec_GFp_simple_ladder_post` dispatches admitted P-384/P-521 Montgomery
groups to `ossl_ec_GFp_mont_ladder_post`: fixed-width multiply/square, add, sub
and shift, fixed decode/encode, and a fixed-top field inverse
(`ossl_ec_GFp_mont_field_inv_fixed` + `bn_mod_exp_mont_consttime_fixed_top`).
Intermediates are `store_consttime_fixed`; the two published affine coordinates
take one normalising `store` so `EC_POINT` stays canonical. Every other method
keeps the authority's body. New unsafe has `SAFETY:`; no exported
symbol/`#[repr(C)]`/allocator-seam change.

## Correctness / gates

- ECDH differential vs 3.6.4: 64 cases + a leading-zero case per curve,
  **0 mismatches**; a zero top byte was reached (P-384 `t=12`, P-521 `t=1`) and
  the padded secret is byte-identical.
- PFP-11 **PASS**: ECDSA 48+48 (+96 cross), `sign_ex` 48+48, `k·G`/`k·P` 16+16,
  Ed25519 32, X25519 36, ECDH 65+65.
- fmt/clippy clean; **2781 passed / 0 failed / 56 ignored**;
  `ct_release_gate.py` **PASS** (0 carrier, 0 recombination, 0 unclassified).
- Timing (15 paired reps): sign P-384 +2.1 %, P-521 −0.5 % vs the recorded
  same-machine baseline; ECDH P-384 1005 µs (2.66× authority), P-521 1674 µs
  (1.85×). Within 10 %.

## Discovery surfaced, and residual

The pre-change run reported 111 unique contexts, above valgrind's 100-context
full-detail cap, so 40 ECDSA-sign contexts in `sign_sig_impl`'s
`s = s·k⁻¹` (the generically derived `k⁻¹` length) had been invisible. They are
neither ladder nor affine; they are now tracked and fixed as **CT-ECDSA-INV**
(`5c6fd99d0`, 79 → 35 contexts, copy class 40 → 0). The published-`s`
normalising multiply and `BN_is_zero` remain the authority's own boundary,
tracked as **CT-ECDSA-PUBLISHED-S**.
