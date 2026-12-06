# CT release gate — residue-class occurrence ranking

**Annotation, not a pass/fail rule.** This file and
`RESIDUE-RANKING.json` add a per-class occurrence estimate to the
`known-and-attributed-residue` class. They do not change the mandatory matrix,
the witness acceptance, the exit codes, the canary, the controls, or any
PASS/FAIL decision.

**A probability annotation is not a severity claim.** A rare event can still be
decisive if an attacker can repeat it. The ranking only stops a frequent residue
from sitting unranked beside one that is structurally unreachable.

## Binding

| item | value |
|---|---|
| run identity | `6ba0f75e81e449a4` |
| source | `440355272` + EC fixes; `src` `c7d2a7ee…` |
| `libcrypto` | `d90996fa2318d43c45a4f4f30ea5ad723c4f189077bdc99e771a3b8fc85cc77a` |
| `libssl` | `85ca5d012d041a25ee2027bd4ca81c74331a4b8ad531ca8f5fc075aaaa3ec0c8` |
| canary | `9905dc99…` (fires 2 `key::decap`) |
| gate / witness table | `357c8c78…` / `24260806…` |
| raw report | `forensics/ct-release-gate/runs/6ba0f75e81e449a4/report.json` |
| re-run (this annotation) | `openssl-rs-ctgate`, **PASS**, exit 0 |

The observed counts below are the residue contexts in that run, not
per-operation frequencies. The ranking basis is the **highest-frequency
supported configuration**: P-521 for curve-generic EC classes, P-256 for
P-256-only classes, and all ML-KEM parameter sets. The gate-measured P-256 value
is shown where it differs, so the rank never hides a class that occurs more
often on a supported curve. The `curve_sensitivity` column gives the full
P-384/P-521 arithmetic.

## Ranked classes

| rank | residue class | observed | non-default event | estimate per operation | arithmetic / sensitivity |
|---:|---|---:|---|---|---|
| 1 | **ML-KEM matrix expansion** (`mlkem`, `matrix_expand` → `sample_scalar`) | 2 per parameter set (6 entry, 2 canary) | 12-bit draw rejected (`d >= 3329`) | **≈ 1** (hundreds of rejections) | `767/4096 = 0.187255859375` per draw; `256·767/3329 = 58.9823` per scalar; `rank²` scalars → **235.93 / 530.84 / 943.72** per 512/768/1024 expansion. |
| 2 | **ECDSA nonce import** (`ecdsa`, `bignum::from_bytes` → `normalise`) | 1 | zero top limb in the imported value | **2^-16** (1.5259e-5) | P-521: 66-byte import = 528 bits, top limb 16 bits → `2^-16`; after the 7-bit truncation the 521-bit value has a 9-bit top limb → `2^-9` (1.953e-3, ≈ once per 512). P-256 gate: 32 bytes = 4 limbs, top limb 64 bits → `2^-64` (5.4210e-20). P-384: 48 bytes = 6 limbs, top limb 64 bits → `2^-64`. |
| 3 | **ECDSA nonce derivation** (`ecdsa`, `ossl_bn_gen_dsa_nonce_fixed_top_be32`) | 1 | candidate `>= n` (reject/redraw) | **2^-32** (2.3283e-10) | P-256: `(2^256 − n)/2^256 = 2.3283e-10`; the leading term is `(2^32−1)·2^192`, so the ratio is `≈ 2^-32`. |
| 4 | **ECDSA signature assembly** (`ecdsa`, `sign_sig_impl` → `BN_is_zero(s)`) | 1 | zero low limb in the `BN_is_zero` scan | **2^-64** (5.4210e-20) | `limbs::is_zero` scans from limb 0; first zero limb → `2^-64`. The separate `s == 0` retry is `1/n ≈ 2^-256`. The published-`s` normalising store is a separate sub-event: P-384 `2^-64`; P-521 9-bit top limb → `2^-9`. |
| 5 | **ECDSA nonce setup** (`ecdsa`, `ecdsa_sign_setup`, two redraw tests) | 2 | `k == 0` or `r == 0` (redraw) | **2^-255** (1.727e-77) | `P(k=0) = 1/(n−1) ≈ 2^-256`; `P(r=0) = 1/n ≈ 2^-256` (r is uniform in `[0,n)`); two tests → `≈ 2^-255` for P-256. P-384 `≈ 2^-383`; P-521 `≈ 2^-520`. |
| 6 | **ECDSA fixed-base multiplication** (`ecdsa`, `fixed_base::typed_base_mul_x`) | 1 | `affine.infinity != 0` (recorded outer-symbol branch) | **0** (upper bound 2^-63) | The caller rejects `k == 0` at `ecdsa_ossl.rs:615`, so `kG` is never infinity and the recorded branch is unreachable. If the recorded instruction is instead the inlined affine export, the two coordinates give at most `2·2^-64 = 2^-63` at P-256. |

## Why the order matters

The previous report listed all six classes as one flat
`known-and-attributed-residue` bucket. The bucket spans a sampler rejection that
occurs hundreds of times per ML-KEM expansion and an infinity check that is
structurally unreachable on the measured path. Ranking by the estimated
occurrence of the non-default event makes the frequent class visible first;
it does not make the unreachable class safe or the frequent class a finding.
