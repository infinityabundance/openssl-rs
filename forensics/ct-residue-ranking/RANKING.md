# CT residue ranking — five separate dimensions

**Annotation, not acceptance.** This file ranks existing `known-and-attributed-residue`
classes and the non-CRT blinding residue. It does not add or change a gate witness,
the mandatory matrix, the exit codes, the canary, the controls, or any PASS/FAIL
decision. A probability is not a severity; the five fields are deliberately kept
separate so one score cannot hide another.

## Identity

| item | value |
|---|---|
| branch / HEAD | `staging` @ `0657c142f` |
| candidate DSO (current) | `artifacts/phase2/install/lib/libcrypto.so.3`, sha256 `a83bc08931748a6351f64daa209b3412419d365f695af6ac4eadc2040d5d4f0d` |
| fixture | `courts/phase18/timing/fixtures/rsa2048.der`, sha256 `e21dc604…4e4f1` |
| driver | `courts/phase18/timing/ct_rsa.c` (`noncrt`, `noncrt_blind`) and `ecdsa_ct.c` |
| instrument | valgrind 3.19.0 memcheck, `--error-limit=no --num-callers=8` |
| court | `openssl-rs-court-58-tools`, cap 4 GiB; host available 28 GiB → cap `min(4,20)=4g` |
| authority (source) | OpenSSL 3.6.4, `forensics/authorities/src/openssl-3.6.4` (pinned) |
| authority (binary) | `forensics/authorities/prefix/openssl-3.6.4-production/lib/libcrypto.so.3`, sha256 `611e511d…` |

---

# Part A — the non-CRT blinding residue

## A.1 Premise correction (measured, not assumed)

The recorded 9 → 23 contexts (and "14 extra") is bound to the **pre-fix** DSO
`0d5bdb7e…` in `forensics/ct-rsa-blinding/raw/noncrt*.log` (2026-12-04 20:25).
Against the current candidate `a83bc089…` (which contains the fix `1136a2e8c`,
"unblind on a fixed-top Montgomery product") the same driver and fixture measure:

| mode | blinding | contexts | top frames |
|---|---:|---:|---|
| `noncrt` | off | **9** | 9 × `BN_bn2binpad` (7 `Conditional jump`, 2 `Use of uninitialised value of size 8`) |
| `noncrt_blind` | on | **11** | 8 blind-path frames + 3 `BN_bn2binpad` |

The fix removed **12 of the 14 net** pre-fix extras (net is now **+2**: 8 new frames
minus 6 off-only `BN_bn2binpad` frames; 3 `BN_bn2binpad` frames are shared). The
pre-fix 23/14 remains valid for DSO `0d5bdb7e…` only; it is **not** the current
state and is not reused here.

## A.2 Current `noncrt_blind` contexts (DSO `a83bc089…`, 11)

Caller chain for every row:
`rsa_ossl_private_encrypt` (`src/rsa/ossl.rs:1046`, invert at `:1208`) →
`BN_BLINDING_invert_ex` (`src/bn/blinding.rs:502`) → `bn_mod_mul_montgomery_fixed_top`
(`src/bn/mont.rs:1224`); then back in `rsa_ossl_private_encrypt` for the export.

| # | top frame (offset) | caller | blind-only? |
|---|---|---|---|
| 1 | `bn_mod_mul_montgomery_fixed_top` `+0x4C4CA1C` | invert_ex → private_encrypt | **yes** |
| 2 | `fixed_mont_mul` `+0x4C4AF62` | fixed_top → invert_ex | **yes** |
| 3–8 | `memmove` (`+0x…B2B3,B2DF,B32B,B37D,B394,B3D5`) | `fixed_mont_mul` `+0x4C4B023` | **yes** |
| 9–11 | `BN_bn2binpad` (`+0x…D49,D76,D94`) | `rsa_ossl_private_encrypt` | no (shared) |

The 6 `BN_bn2binpad` frames present with blinding off but not on are off-only; they
are the same `authorised-boundary` public-signature export class already witnessed
for the `rsa_noncrt` profile.

## A.3 What each blind-only frame observes (source)

- `fixed_mont_mul` (`src/bn/mont.rs:1073`) branches at `:1075` on
  `a.len() > n || b.len() > n`; `pad_to` (`src/bn/arith.rs:1883`) copies
  `v.len().min(n)` limbs (`:1081–1082`). The operand is `magnitude(x)` where `x` is
  the mod-exp result; its `top` is the normalised length of a secret-derived value.
- `bn_mod_mul_montgomery_fixed_top` (`:1249`) branches on `ad.len() <= width && bd.len() <= width`
  — the same operand tops.
- The six `memmove` frames are the `pad_to`/`SecretBuf` copies whose length is the
  same `a.len()`/`b.len()`.
- No frame observes a limb *value* directly; they observe the operand **length**
  (top limb) of the secret-derived unblinding product.

## A.4 Authority counterpart (pinned source and repaired binary run)

The authority's own non-CRT private operation is not constant-time on the
secret-derived result. With the repaired `ct_rsa.c` (runtime layout detection,
positive control fired; ledger `CT-AUTHORITY-TAINT-HARNESS`) against the pinned
3.6.4 binary `forensics/authorities/prefix/openssl-3.6.4-production/lib/libcrypto.so.3`
(sha256 `611e511d…`), the raw logs
`forensics/ct-rsa-blinding/raw/auth.noncrt.repaired.log` and
`auth.noncrt_blind.repaired.log` report:

| mode | contexts | top frames |
|---|---:|---|
| `noncrt` | **2** | `bn_correct_top` (called by `BN_mod_exp_mont_consttime`), `bn2binpad` |
| `noncrt_blind` | **3** | `bn_correct_top` (same), `bn2binpad` ×2 |

Two corrections to the earlier source-only statement follow from the binary run:

- `rsa_ossl_private_encrypt` sets `BN_FLG_CONSTTIME` on `d` (`rsa_ossl.c:404`), so
  `BN_mod_exp_mont` dispatches to `BN_mod_exp_mont_consttime` (`bn_exp.c:332–335`),
  **not** to the variable-time sliding window. No context appears at the
  `bn_exp.c:414`/`:434` `BN_is_bit_set` sites; the exponent is not branched on
  bit-by-bit here. The earlier "variable-time on secret exponent bits" claim was
  wrong for this call site.
- The authority's observed variable-time point is `bn_correct_top`, the trim of the
  secret-derived **result** inside `BN_mod_exp_mont_consttime`, plus the final
  `bn2binpad` export. The run shows **no** context in `BN_BLINDING_invert_ex` or
  `bn_mul_mont_fixed_top`: the harness taints limb **contents**, not the `top`
  length metadata those functions branch on, so their source-level top branches are
  not observable under this taint model.

The operation is therefore variable-time, but at `bn_correct_top`/`bn2binpad`, not
at the exponent window and not (observably) at the unblinding multiply. The run
supports the broad "authority leaks the secret-derived result top" reading and
contradicts the earlier "same places" specificity.

## A.5 Verdict per current blind-only context

| contexts | verdict | evidence |
|---|---|---|
| 1–8 (all 8) | **`authority-variable-on-the-same-secret-derived-top; same-function counterpart not observed`** | The authority binary is variable-time on the top of a secret-derived result at `bn_correct_top` (A.4, 2/3 contexts), the same **class** of quantity these crate frames observe (the operand top/length of a secret-derived value), though at a different operation. No authority context appears at `BN_BLINDING_invert_ex`/`bn_mul_mont_fixed_top`, so a same-function counterpart is **not** established by the binary; the old `matches-authority-variable-time` verdict was source-only. |

**No `secret-dependent-and-not-in-authority` context remains in the current
candidate.** The pre-fix `BN_mod_mul_montgomery` `store → limbs::normalise`
context (`0x4D6C006` in the old log) *was* such a divergence — the authority's
unblinding trim is branchless `bn_correct_top_consttime` — and it is the defect
already fixed at `1136a2e8c`. It is history, not a current finding. The repaired
binary does **not** show the current 8 blind-only frames at the same functions as
any authority context; it shows the authority exposing the same secret-derived
top elsewhere (`bn_correct_top`). Treating that as equivalence is an inference,
not an observation.

## A.6 The pre-fix 23 contexts (historical, DSO `0d5bdb7e…` only)

Reproduced from the committed raw log `forensics/ct-rsa-blinding/raw/noncrt_blind.log`.
All rows share the caller chain `rsa_ossl_private_encrypt → run_noncrt (ct_rsa.c:353) → main`.

| # | top frame (pre-fix offset) | direct caller |
|---|---|---|
| 1 | `BN_mod_mul_montgomery` `+0x4D6BF1C` | `rsa_ossl_private_encrypt` |
| 2 | `RawVecInner::finish_grow` `+0x49B55E8` | `BN_mod_mul_montgomery +0x4D6C243` |
| 3 | `RawVecInner::finish_grow` `+0x49B5619` | `BN_mod_mul_montgomery +0x4D6C243` |
| 4 | `alloc (unix.rs:13)` `+0x4E3C5C2` | `finish_grow +0x49B562C` |
| 5 | `malloc` `+0x484175D` | `finish_grow +0x49B562C` |
| 6–11 | `memmove` (`+0x484B2B3,B2DF,B32B,B37D,B394,B3D5`) | `BN_mod_mul_montgomery +0x4D6C2F4` |
| 12 | `BN_mod_mul_montgomery` `+0x4D6BF5D` | `rsa_ossl_private_encrypt` |
| 13–18 | `memmove` (same six offsets) | `BN_mod_mul_montgomery +0x4D6C17A` |
| 19 | `BN_mod_mul_montgomery` `+0x4D6C006` (**the normalise divergence**; fixed) | `rsa_ossl_private_encrypt` |
| 20 | `BN_mod_mul_montgomery` `+0x4D6C443` | `rsa_ossl_private_encrypt` |
| 21–23 | `BN_bn2binpad` (`+0x4DA5379,53A6,53C4`) | `rsa_ossl_private_encrypt` |

**Precision on “the 14”.** The on-only frame set is **20** (rows 1–20); the off-only
set is **6** (`BN_bn2binpad` `5363,5370,537F,538B,543C,547A`); the **net** cardinality
delta is `20 − 6 = 14`. So “14 extra” is a net count, not a set of fourteen frames.
Of the 20, the four `BN_mod_mul_montgomery` frames (including the `store → normalise`
divergence at `+0x4D6C006`) and the allocation/`finish_grow`/`memmove` frames are all
consequences of the variable-length `Vec` staging that the fixed-top fix replaced;
they are absent from the current candidate (A.1).

---

# Part B — ranked residues (five separate fields)

Every row is a `known-and-attributed-residue` witness class in
`forensics/tools/ct_release_gate.py` (`SYMBOL_REGISTRY` + `WITNESSES`), except row 7,
which is the current non-CRT set. `occurrence` is the probability of the
**leak-relevant non-default event per operation**, derived from representation
geometry; `unreachable`/`underivable` is used rather than guessed.

| rank | profile / pattern / category | source (current) | occurrence per operation (derivation) | controllability | information exposed per occurrence | repeatability | consequence | authority counterpart |
|---:|---|---|---|---|---|---|---|---|
| 1 | `mlkem` `matrix_expand` → `sample_scalar`; `known-and-attributed-residue` | `src/ml_kem/arith.rs:973`; rejection branches `:302`,`:310` | **≈1**: per 12-bit draw reject `(4096−3329)/4096 = 767/4096 = 0.1873`; `767/3329 = 0.2304` rejects/coeff ×256 = 58.98/scalar; ×rank² (4/9/16) = **235.9/530.8/943.7** per expansion; `P(≥1) ≈ 1` | seed is public; a supplied public key fixes `rho`; attacker cannot target a secret | one public SHAKE128(rho‖i‖j) word is ≥ q — **0 secret bits** (rho is public) | hundreds per expansion, every operation | none for secrecy; a taint-model artefact of a public seed | FIPS 203 rejection sampler; same public decision |
| 2 | `ecdsa` `sign_sig_impl`; `known-and-attributed-residue` | `src/ec/ecdsa_ossl.rs:1360` (normalising `BN_mod_mul_montgomery`), `:1371` (`BN_is_zero`), `src/bn/limbs.rs:323` | top-limb store: P-521 521-bit top limb = 9 bits → **2⁻⁹ ≈ 1/512**; P-256/P-384 top limb 64 bits → **2⁻⁶⁴**; `BN_is_zero` low-limb scan → 2⁻⁶⁴ on all | high (request signatures), but `s` is the published output | top/low-limb position of `s`; **`s` is public** (signature component) | per signature | none for secrecy: `s` is published; `s==0` retry is `1/n ≈ 2⁻²⁵⁶` | authority normalises `s` too (`BN_mod_mul_montgomery` / `BN_is_zero`) |
| 3 | `ecdsa` `bignum::from_bytes`; `known-and-attributed-residue` | `src/ec/ecdsa_ossl.rs:1044` (`BN_bin2bn(dgst,…)`), `src/bn/bignum.rs:1699`,`:1724`, `src/bn/limbs.rs:41` | recorded site is the **digest** import: P-256 32 B = top limb 64 bits → **2⁻⁶⁴**; P-521 66 B = 528 bits, top limb 16 bits → **2⁻¹⁶** (a 521-bit value would be 2⁻⁹) | high (message chosen by requester), but the operand is the public digest | top-limb length of the message digest — **public** | per signature | none: the operand is public; the harness taints the message only to model the derived nonce | authority `BN_bin2bn` normalises the same import |
| 4 | `ecdsa` `ossl_bn_gen_dsa_nonce_fixed_top_be32`; `known-and-attributed-residue` | `src/bn/rand.rs:1316`; `be32_lt` `:1274`; accept at `:1428` | P-256-only (32-byte API): `(2²⁵⁶−n)/2²⁵⁶`. `2²⁵⁶−n ≈ 2²²⁴` (order starts `ffffffff00000000…`) → **≈2⁻³² = 2.33e-10** | nonce is RNG/HMAC-derived; attacker cannot choose the candidate | one bit: a discarded candidate was `≥ n`; accepted `k` stays uniform in `[0,n)` | per signature | negligible; the authority redraws on the same event | authority `BN_rand_range` rejects `≥ n` too |
| 5 | non-CRT unblinding (not a gate witness; current set A.2) | `src/rsa/ossl.rs:1208` → `src/bn/blinding.rs:502` → `src/bn/mont.rs:1224`,`:1073`,`:1075`,`:1081` | operand `top` is secret-derived **every operation**; the distinguishable top-limb shift is RSA-2048 32×64-bit → **2⁻⁶⁴** | decryption oracle: attacker chooses ciphertexts (high trigger), but blinding randomises the top (low value control) | top-limb of the unblinded result; for signing that result is public, for decrypt it precedes padding/return | per private operation | dominated by the authority's `bn_correct_top` variable trim of the same result; no new class shown | authority variable at `bn_correct_top` (repaired binary, A.4); no observable context at `BN_BLINDING_invert_ex`/`bn_mul_mont_fixed_top`, and the exponent runs `BN_mod_exp_mont_consttime` |
| 6 | `ecdsa` `fixed_base::typed_base_mul_x`; `known-and-attributed-residue` | `src/ec/p256/fixed_base.rs:1240`; `affine.infinity` `:1251` | P-256-only. Recorded branch = infinity: **0 (unreachable)** because `ecdsa_ossl.rs:615` rejects `k==0`; if the instruction is the coordinate export instead, top limb 64 bits ×2 coords → upper bound **2⁻⁶³** | none (random `k`) | infinity (none) or x-coordinate top limb — `x` becomes the published `r` | per signature | none / published output | authority `EC_POINT_mul` + infinity check |
| 7 | `ecdsa` `ecdsa_sign_setup`; `known-and-attributed-residue` | `src/ec/ecdsa_ossl.rs:615` (`k_scalar.is_zero_mask`), `:631` (`r_typed.is_zero_mask`); `src/ec/p256.rs:1227` | `P(k=0) ≈ 1/(n−1)`, `P(r=0) ≈ 1/n`, two tests → **≈2⁻²⁵⁵** for P-256 (2⁻³⁸³ P-384, 2⁻⁵²⁰ P-521) | none (random nonce) | essentially none (an astronomically rare redraw event) | per signature | negligible | authority `do { … } while (k==0)` / `r==0` |

Shared/other classes are **not** residue and are not ranked: `BN_bn2binpad`
(`authorised-boundary`, public-signature export), `rsa_ossl_mod_exp`
(`inherent-fault-decision`), `ml_kem_pairwise_test` (`inherent-fault-decision`),
`mod_exp_core_consttime_from_parts_prepared` (`authorised-boundary`), and
`do_cmpnaive` (control sink).

## Part C — top of the ranking, and the expectation check

1. **ML-KEM matrix expansion** — occurrence ≈ 1 per operation, and it depends only
   on the **public** seed `rho`; information exposed = 0 secret bits. As expected,
   it tops the occurrence list without being a secrecy defect.
2. **ECDSA signature assembly** (`s` store / `BN_is_zero`) — 2⁻⁹ at P-521, 2⁻⁶⁴ at
   P-256/P-384; the operand is the **published** `s`.
3. **ECDSA digest import** (`from_bytes`) — 2⁻¹⁶ (P-521 528-bit) / 2⁻⁶⁴ (P-256);
   the operand is the **public** digest.

The evidence **matches** the expected shape: the highest-frequency secret-adjacent
EC events are at or below 2⁻⁹, and the first genuinely secret-dependent EC class is
nonce derivation at ≈2⁻³² (rank 4), then nonce setup at ≈2⁻²⁵⁵ (rank 7). It also
sharpens the expectation: the 2⁻⁹/2⁻¹⁶ EC contexts (ranks 2–3) observe **public**
values (published `s`, the message digest), so their frequency does not translate
into secret exposure. Ranks were not reordered to fit the expectation; ranks 2–3
are public and still rank above the secret 2⁻³² class because ranking is by
occurrence, not by secrecy.

## Underivable / unresolved

- **Authority binary differential — repaired and runnable, but narrower than the
  source reading.** After `CT-AUTHORITY-TAINT-HARNESS` the authority reports
  `noncrt` **2** / `noncrt_blind` **3** contexts (A.4). It confirms a variable-time
  `bn_correct_top`/`bn2binpad` class, but it does **not** observe the same-function
  `BN_BLINDING_invert_ex`/`bn_mul_mont_fixed_top` branches (the taint model does not
  taint `top` metadata), and it does not observe the exponent-window branches. The
  same-function equivalence in A.5 is therefore **not established**.
- **P-521 nonce-derivation rejection probability — `underivable` here.** The typed
  `ossl_bn_gen_dsa_nonce_fixed_top_be32` API is 32-byte/P-256 only; P-384/P-521 use
  the generic path, so no P-521 value is claimed.
- **Exact instruction identity for `typed_base_mul_x`** — the recorded symbol
  branch is the (unreachable) infinity test; whether the same offset is instead the
  inlined coordinate export is not established from source alone, so rank 6 carries
  an upper bound rather than a single value.
- **Non-CRT informative event** — the length read is present every operation; the
  2⁻⁶⁴ figure is the probability that the top limb is zero (a distinguishable
  boundary shift), not the probability that the code touches the length.
