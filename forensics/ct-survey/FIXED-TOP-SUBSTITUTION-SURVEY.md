# Fixed-top substitution survey: the RSA finding on other secret paths

**Status: source survey, 2026-12-03.** No build, ctgrind, dudect, branch audit or
authority differential was run *for the original source read*; every verdict
below that says `CONFIRMED-EXISTS` without a measurement is exactly that, a read.

**Update 2026-12-03:** items 1 (`CT-EC-LADDER`), 2 (`CT-ECDSA-FIXEDTOP`) and
  the add half of item 3 (`CT-DSA-MODADD`) have since been confirmed by ctgrind
  and fixed (§§6–8). Item 3's `BN_mod_mul` reduction residual remains open as
  `CT-DSA-REDUCTION`; the other rows retain their source-read status.

**Update 2026-12-04:** item 3's `BN_mod_mul` reduction residual
  (`CT-DSA-REDUCTION`) is now fixed and ctgrind-confirmed (§9): all five mod-`q`
  products use a prepared order Montgomery domain, and the only remaining
  division on the DSA signing path is the authority-identical `BN_div` in
  `dsa_sign_setup` (`CT-DSA-NONCE-REDUCTION`). The other rows retain their
  source-read status.

The RSA CRT work found that a value-preserving replacement of OpenSSL's
fixed-top arithmetic with the ordinary normalised `BIGNUM` operation preserves
the value but discards the timing property (`forensics/ct-rsa-crt/RECEIPT.md`
§§10–15). This survey looks for the same substitution elsewhere.

**Authority:** `forensics/authorities/src/openssl-3.6.4` (3.6.4).
**Crate:** `src/`.

## 1. The authority's fixed-top / constant-time variants

| authority variant | authority coordinate | crate counterpart |
|---|---|---|
| `bn_mod_add_fixed_top` | `crypto/bn/bn_mod.c:54`; `BN_mod_add_quick` at `:103` adds `bn_correct_top` | `BN_mod_add_quick` is `BN_uadd` + `limbs::cmp` + conditional `BN_usub` (`src/bn/arith.rs:899-920`); **no** masked fixed-top add |
| `bn_mod_sub_fixed_top` | `crypto/bn/bn_mod.c:136`; RSA private recombination | `limbs::mod_sub_fixed_top_in_place` (`src/bn/limbs.rs:657`); RSA uses it since F-CT-RSA-CRT, no remaining secret normalised call site found |
| `BN_mod_lshift_quick` | `crypto/bn/bn_mod.c:292` | the same loop (`src/bn/arith.rs:835-886`); variable-time in both |
| `bn_mul_mont_fixed_top`, `bn_to_mont_fixed_top` | `bn_mul_mont_fixed_top` at `crypto/bn/bn_mont.c:36`, `bn_to_mont_fixed_top` in the `BN_to_montgomery` body; used **directly** by ECDSA sign (`crypto/ec/ecdsa_ossl.c:360-361,373`) | fixed-width helpers exist (`mod_mul_montgomery_fixed_width`, `to_montgomery_fixed_width`, `src/bn/mont.rs:974,955`), but ECDSA uses the normalising public wrappers |
| `BN_mod_exp_mont_consttime` | `crypto/bn/bn_exp.c:1146`, over `bn_mod_exp_mont_fixed_top` | fixed-pattern ladder + `store_consttime` (`src/bn/arith.rs:1462-1501`, `src/bn/mont.rs`); no substitution found |
| `BN_mod_exp_mont_word` | `crypto/bn/bn_exp.c:1159`; refuses a CONSTTIME operand at `:1184-1189` | the same refusal (`src/bn/mont.rs:1805-1808`); no secret caller in `src/` |
| ECDSA/DSA fixed-width scalar | DSA `BN_consttime_swap` + fixed-top nonce (`crypto/dsa/dsa_ossl.c:294-335`); ECDSA p256 typed path | DSA mirrors it (`src/dsa/ossl.rs:624-706`); ECDSA typed path is `src/ec/p256/fixed_base.rs`; no substitution found |

## 2. Candidates, ranked by secret reachability × leak class

| # | operation | crate file:line | why secret | fixed helper exists? | likely leak class | verdict |
|---|---|---|---|---|---|---|
| 1 | EC ladder step: six `BN_mod_add_quick` per bit | `src/ec/smpl.rs:2424,2425,2435,2441,2451,2457`; impl `src/bn/arith.rs:899-920` | temporary coordinates derived from the nonce/private scalar in `k·G` (ECDSA, ECDH, keygen) on every non-P256 curve | yes: `mod_add_reduced_ct_limbs` (`src/bn/arith.rs:636`) | magnitude compare + length scan: `limbs::cmp` scans zeros from the top and branches at `arith.rs:913`; `BN_uadd`/`BN_usub` lengths are value-dependent; the authority masks the compare | **FIXED 2026-12-03** — ctgrind-confirmed and repaired, §6 |
| 2 | ECDSA `s`: `r·d`, `+m`, `·k⁻¹` | `src/ec/ecdsa_ossl.rs:1240,1281,1299-1300` (the add at `:1290` is the fixed helper) | `d` private and `k⁻¹` nonce inverse; `s` after the first product is secret (`r` itself is the public signature component) | yes: `to_montgomery_fixed_width`, `mod_mul_montgomery_fixed_width` (`src/bn/mont.rs:955,974`) | normalise-into-length: `BN_to_montgomery`/`BN_mod_mul_montgomery` call `store` (`src/bn/bignum.rs:678`) → `limbs::normalise`; the next `pad_to`/copy and the add read the secret-derived length (`mont.rs:1031,1142`) | **FIXED 2026-12-03** — ctgrind-confirmed and repaired, §7 |
| 3 | DSA `s`: `blind·d·r + blind·m`, then `·k⁻¹`, `·blind⁻¹` | `src/dsa/ossl.rs:342-349,373,359-367` | `d`, `k⁻¹`, `blind`, and their products | add: `mod_add_reduced_ct_fixed` (operands reduced); products: `to_montgomery_fixed_width`/`mod_mul_montgomery_fixed_width` in a per-sign order domain; inverse already dispatches CONSTTIME (`arith.rs:1048-1054`) | add compare/length fixed; products no longer reach `BN_nnmod` → `rem_fallible` | **FIXED 2026-12-04** — add (§8) and reduction (§9) both ctgrind-confirmed; remaining `BN_div` in `dsa_sign_setup` is `CT-DSA-NONCE-REDUCTION` |
| 4 | SM2 `s`: `e+x1`, `d_a·r`, `s·tmp` | `src/sm2/sign.rs:356,378,380` | `d_a`, `s=(1+d_a)⁻¹`, nonce-derived `x1` | no fixed add wired; `mod_add_reduced_ct_limbs` exists | variable-time division: `BN_mod_add`/`BN_mod_mul` → `BN_nnmod` → `limbs::rem_fallible` (`arith.rs:582`), where the authority's `BN_mod` → `BN_div` is `bn_div_fixed_top` (`bn_div.c:231`) | **CONFIRMED-EXISTS** (T28 class) |
| 5 | EC ladder `BN_mod_lshift_quick` / `BN_mod_sub_quick` / `BN_mod_lshift1_quick` | `src/ec/smpl.rs:2428-2457` | ladder coordinates | no | value-dependent batch (`BN_num_bits`, `arith.rs:853`) and compare | NOT-A-SUBSTITUTION (authority-identical) |
| 6 | ECDH shared-secret length `BN_num_bits(x)` | `src/ec/ecdh_ossl.rs:249` | shared x-coordinate | no | significant-length scan | NOT-A-SUBSTITUTION (authority-identical) |

## 3. The most serious, and what would confirm each

### 1. EC generic ladder — `BN_mod_add_quick` (`src/ec/smpl.rs`, `src/bn/arith.rs`)

The ladder step calls `BN_mod_add_quick` six times per scalar bit on coordinates
that are functions of the nonce or private scalar. The authority's quick add is
`bn_mod_add_fixed_top`: a masked conditional subtraction at the modulus' public
width, with only the final `bn_correct_top` trimming. The crate's add compares
`limbs::cmp(sum, m)` and branches, then either returns or calls `BN_usub` — a
secret-dependent magnitude comparison and a variable-length subtraction. P-256
on the plain field is served by the fixed `ScalarLadderWorkspace`
(`src/ec/field.rs`); **P-384/P-521 and the Montgomery method keep this step**.

On this profile P-384/P-521 are not `EC_GFp_simple`: the named groups select
`EC_GFp_mont_method` (the authority's `curve_list[]` has no constructor for
them), so their coordinates are Montgomery-encoded and the plain workspace
cannot serve them. The step is therefore the Montgomery/generic path.

**Confirmed by measurement.** ctgrind on a P-384 scalar multiplication with the
scalar tainted reports 99 contexts / 231,938 errors, with
`BN_mod_add_quick → BN_uadd → limbs::add_fallible` and
`BN_mod_add_quick → limbs::cmp` stacks under
`ossl_ec_GFp_simple_ladder_step` (66 `BN_mod_add_quick`, 24 `BN_uadd`, 24
`BN_usub`, 9 top-frame `limbs::cmp`). The same measurement found the identical
substitution in `ossl_ec_GFp_simple_ladder_post` (three adds), which the source
read did not name.

**Fixed.** All nine adds now call `mod_add_reduced_ct`; both addends on both
paths are reduced field residues. After the fix the P-384 run has **0**
`BN_mod_add_quick`/`BN_uadd`/`BN_usub` contexts; the remaining `limbs::cmp`
contexts are under `BN_mod_lshift1_quick`/`BN_sub` (item 5, the authority's own
forms). P-256 is unchanged. Receipt: `forensics/ct-ec-ladder/RECEIPT.md`.

### 2. ECDSA generic signing — fixed-top Montgomery chain normalised (`src/ec/ecdsa_ossl.rs`)

`crypto/ec/ecdsa_ossl.c:360-374` keeps `s` at the modulus' fixed word count
through `r·d`, the add and the final multiply, normalising only the last
`BN_mod_mul_montgomery`. The crate's generic arm
(`ossl_ecdsa_simple_sign_sig` → `sign_sig_impl`) calls the normalising public
wrappers at every step, so `store`'s value-dependent trim and the next
operation's length-dependent pad/copy sit between secret products. The typed
P-256 hand-off avoids the generic arm; **all non-P256 curves, and P-256 when the
caller supplies `(kinv, r)` or a custom method, take it**.

*Confirm:* ctgrind on a P-384 ECDSA sign with `d` and `k` tainted, contexts at
`store`/`normalise`/`pad_to` between the Montgomery products; then a rewrite using
the existing fixed-width helpers with a byte-identical signature.

### 3. DSA signing — `BN_mod_add_quick` and the `BN_mod_mul` reductions (`src/dsa/ossl.rs`)

The add at `:373` was the same substitution as #1, on `tmp`/`blindm`. The five
`BN_mod_mul` calls at `:342-349,359,367` reduced the secret product through
`BN_nnmod` → `limbs::rem_fallible`, while the authority's `BN_mod` reaches
`BN_div` → `bn_div_fixed_top`; this is the already-recorded T28 obligation, not a
new discovery, but DSA is a live secret caller of it.

**Confirmed and fixed (2026-12-03).** ctgrind on a DSA sign with `d` tainted and
the nonce/blind draws tainted: 5 contexts on the quick add
(`BN_mod_add_quick` → `BN_uadd` → `limbs::add_fallible`, and `limbs::cmp`). The
add now calls `mod_add_reduced_ct`; both addends are reduced `BN_mod_mul` outputs.
Post-fix: 0 `BN_mod_add_quick`/`BN_uadd`/`BN_usub` on the signing path. The
reduction residual is retained and tracked separately (`CT-DSA-REDUCTION`): no
constant-pattern field reduction exists, and wiring the bit-at-a-time
`div_rem_ct_fallible` into `BN_nnmod` was measured at 2.7× signing cost. Receipt:
`forensics/ct-dsa-fixedtop/RECEIPT.md`.

**Confirmed and fixed (2026-12-04) — the reduction half.** All five mod-`q`
products now run through a per-sign Montgomery order domain
(`to_montgomery_fixed_width`/`mod_mul_montgomery_fixed_width`), with only the
published `s` normalised; `BN_nnmod` is gone from the signing path and the
remaining division is `dsa_sign_setup`'s `(g^k mod p) mod q` (`BN_div`). See §9.

## 4. Checked and not a substitution

* **`BN_mod_exp_mont_consttime`**: the crate dispatches a marked base/exponent/
modulus to the fixed-pattern ladder and stores through `store_consttime`
(`src/bn/arith.rs:1462-1501`); this is the RSA/DH path. Residual T8 length
storage, not a fixed-top substitution.
* **`BN_mod_exp_mont_word`**: both sides refuse a CONSTTIME operand and the
crate's core is variable-time; no caller in `src/` passes a secret.
* **HMAC / CMAC / KDF**: no BIGNUM fixed-top counterpart. The key schedule and
CMAC paths in `src/mac/{hmac,cmac}.rs` and the KDF modules perform no `BN_*`
operation on key material, so this finding does not apply.
* **RSA non-CRT private operation**: `BN_mod_exp_mont` with `BN_FLG_CONSTTIME`
(`src/rsa/ossl.rs:1106-1112`) takes the fixed ladder.
* **RSA CRT recombination**: already repaired (§§10–15 of the RSA receipt).
* **ECDSA/DSA fixed-width scalar import**: the ECDSA p256 typed path and DSA's
`BN_consttime_swap` nonce selection were read and do not substitute a normalised
operation.

## 5. Limits

This document began as a source read, not a measurement. For item 1 the missing
measurement now exists (§6); for every other row the verdict still names only
the code path and the branch class, not exploitability, and
ctgrind/dudect/branch-audit evidence remains `NOT_RUN`. Any claim built on those
rows needs a digest-bound candidate (§22) and the matching instrument at that
digest. The ranking is reachability-by-reading, not a measured attack surface.

## 6. Resolution — CT-EC-LADDER (2026-12-03)

Source `c406f5f4b` + the `src/ec/smpl.rs` working-tree change; receipt
`forensics/ct-ec-ladder/RECEIPT.md`; logs under `evidence/ec-ladder-ct/`.

| item | pre-fix | post-fix |
|---|---|---|
| ctgrind, P-384 scalar tainted | 99 contexts / 231,938 errors | 114 contexts / 278,540 errors |
| `BN_mod_add_quick` | 66 occurrences | 0 |
| `BN_uadd` / `BN_usub` | 24 / 24 | 0 / 0 |
| top-frame `limbs::cmp` | 9 | 11 (all `BN_mod_lshift1_quick`/`BN_sub`) |

The nine repaired adds are the six in `ossl_ec_GFp_simple_ladder_step` and the
three in `ossl_ec_GFp_simple_ladder_post`; all now call `mod_add_reduced_ct`.
P-256 keeps its workspace. Correctness: PFP-11 differential against 3.6.4 —
P-384/P-521 ECDSA 48/48 each with 96 cross-verifications, and k*G/k*P 16/16
each, 0 mismatches; library suite 2765 passed / 0 failed. Timing (paired,
5 reps): P-384 +0.67 %, P-521 +2.86 % at the same authority anchor.
`ct_release_gate.py` PASS (identity `2632b601e4e5ece3`).

Not closed here: item 4 (SM2), the public `BN_mod_add_quick` callers outside
the ladder, and all dudect/BINSEC and physical-channel evidence. The DSA
`BN_mod_mul` reduction residual (`CT-DSA-REDUCTION`, item 3's retained half) was
subsequently closed in §9.

## 7. Resolution — CT-ECDSA-FIXEDTOP (2026-12-03)

Source `a8775850` + the `src/{bn/arith,ec/ecdsa_ossl}.rs` working-tree change;
receipt `forensics/ct-ecdsa-fixedtop/RECEIPT.md`; logs under
`evidence/ct-ecdsa-fixedtop/`.

ctgrind on P-384 signing with `d` and `k⁻¹` tainted (supplied-nonce arm, so the
`k·G` ladder and nonce KDF are excluded):

| class | pre-fix | post-fix |
|---|---|---|
| `BN_to_montgomery` frames | 264 | 0 |
| `pad_to` (length-dependent copy) | 16 | 0 |
| `parts_fallible` clones | 24 | 0 |
| ERROR SUMMARY | 52 errors / 47 contexts | 2 errors / 2 contexts |

The two residuals are the authority's own boundary on the **published** `s`:
the final `BN_mod_mul_montgomery` normalisation and `BN_is_zero(s)`. The generic
arm now calls `to_montgomery_fixed_width`/`mod_mul_montgomery_fixed_width` plus a
fixed-width add (`mod_add_reduced_ct_fixed`), storing each intermediate at the
order's public width; only the last multiply normalises, as at
`ecdsa_ossl.c:373`. P-256's typed path is unchanged.

Correctness: PFP-11 differential PASS — P-384/P-521 internal-nonce 48/48 (+96
cross each), **caller-supplied nonce 48/48 each with byte-identical DER**, k*G/k*P
16/16, Ed25519/X25519 controls 0 mismatches. Timing (paired, 5 reps): P-384
+0.37 %, P-521 −0.08 %. Library suite 2767 passed / 0 failed; `ct_release_gate.py`
PASS (identity `fb0a39487256d5e0`, ECDSA 6 residue / 0 carrier).

## 8. Resolution — CT-DSA-MODADD (2026-12-03)

Source `2aedaff13`; receipt `forensics/ct-dsa-fixedtop/RECEIPT.md`; logs and gate
report under `evidence/ct-dsa-fixedtop/`.

| class | pre-fix | post-fix |
|---|---|---|
| `BN_mod_add_quick` contexts | 5 | 0 |
| `BN_uadd` (add path) | 2 | 0 |
| `limbs::add_fallible` via quick add | 2 | 0 |
| `limbs::cmp` via `BN_mod_add_quick` | 2 | 0 |
| `rem_fallible`/`divide_fallible` (retained T28) | 85 | 85 |
| ERROR SUMMARY | 1901 errors / 137 contexts | 1894 errors / 133 contexts |

The add at `src/dsa/ossl.rs:373` now calls `mod_add_reduced_ct`. The four
`BN_mod_mul` reductions remained on `BN_nnmod` → `rem_fallible` at this commit;
that residual was `CT-DSA-REDUCTION` (since fixed in §9). Correctness: the add is value-identical for reduced
operands (existing differential plus the end-to-end sign/verify with the same
deterministic nonce and blind); DSA exposes no fixed nonce, so no literal
authority byte comparison exists. Timing (paired, 5 reps): +0.09 % (322.98 →
323.29 µs/sign). Library suite 2768 passed / 0 failed; `ct_release_gate.py` PASS
(libcrypto `61ecd6a7…`, canary `9905dc99…`).

## 9. Resolution — CT-DSA-REDUCTION (2026-12-04)

Source `3de1701aa`; receipt `forensics/ct-dsa-reduction/RECEIPT.md`; raw logs,
gate report and the RT-DSA transcripts under `evidence/ct-dsa-reduction/`.

The five mod-`q` products now run as fixed-width Montgomery multiplications in an
`OrderMont` prepared once per signing operation from the public order `q`. One
operand is taken into the domain (which also reduces a digest or private key
that may exceed `q`), the other must already be below `q`; intermediates are
stored fixed-width and only the published `s` is normalised. The original
`BN_mod_mul` sequence remains the fallback for an even/zero/tiny/negative order,
a negative private key or a refused allocation, and preparation is
error-queue-neutral.

ctgrind on DSA sign with `d` and the nonce/blind draws tainted:

| class | pre-fix | post-fix |
|---|---|---|
| `BN_nnmod` stack frames | 66 | 0 |
| `limbs::divide_fallible` top-frame contexts | 42 | 31 |
| `limbs::mul_fallible` top-frame contexts | 9 | 0 |
| `rem_fallible`/`divide_fallible` error lines | 95 / 95 | 84 / 84 |
| ERROR SUMMARY | 1894 errors / 133 contexts | 1169 errors / 122 contexts |

The 31 remaining divide contexts are reached only from `BN_div` in
`dsa_sign_setup` — `r = (g^k mod p) mod q` — and are tracked as
`CT-DSA-NONCE-REDUCTION`; the authority also divides this value, so it is an
authority-identical residual rather than a crate substitution. About 15 new
length-class (T8) contexts in `pad_to`/`memmove`/`fixed_mont_mul` read the limb
count of a normalised secret operand; they are recorded and offset by the 20
removed divide/multiply contexts (net −11 contexts, −725 errors).

Correctness: the pinned-draw signature bytes are identical pre/post
(`r=d7543271…ab49`, `s=8d4bfd9c…2a1f`); `mont_scale_order` matches `BN_mod_mul`
for `convert ∈ {1, q−1, q, 2q−1}` under both stores; `RT-DSA` reports 342/342
identical observations. Timing (paired, 5 reps): +0.88 % (324.127 → 326.990
µs/sign). Library suite 2772 passed / 0 failed; `ct_release_gate.py` PASS
(libcrypto `b7960760…`, canary `1d919706…`).
