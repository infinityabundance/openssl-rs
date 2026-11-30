# FRC-3 context adjudication — candidate `1d3aac93`

**Subject:** stripped deployment DSO
`1d3aac93d289cfbd60d539bc84d3a839fe445158b9a9a3a9f695c388ad2a52fd`
(GNU build-id `93245d13ccc015d9c03b15e1309cffe9f8284966`), source
`6834d9e8442df92e1eaa06607d577380054bff93`, detached DWARF
`a2efb3af8522c23998795bf73dd12f1cb02154253e5e764eb8ee08fc3a8c9857`.

**Model:** `evidence/frc3/LEAKAGE-MODEL.md`. This document applies that model; it
does not restate every rule. An adjudication is "permitted" only when the model's
argument is written out, never because the authority behaves the same or because
a measurement was quiet.

**Machine record:** `evidence/frc3/ADJUDICATION-1d3aac93.json` (per-context
entries, per-status/per-mechanism counts, MECH-01 contexts, the address
obligation, and the `UNDETERMINED` list).

---

## 1. Evidence identity and method

### 1.1 The measurement

The attribution is `court/frc4/canon2/ctgrind/attribution.json`, produced from
the candidate's 28 ctgrind runs (`court/frc4/canon2/ctgrind/raw/*.xml`). The
harness is `evidence/frc3/dso/build/ctgrind_dso`, loaded from
`court/frc4/canon2b/lib` (a copy of the stripped candidate; sha256 verified). The
run log records `ctgrind_dso.base=0x4852000` in every case. Each DSO
`<ip>` is reduced by that base to the offset in the tables below; the offset is
resolved with the retained detached DWARF. The measurement subject is the
stripped DSO; the DWARF is a separate companion with the same build-id and
byte-identical executable sections (`evidence/frc4/CANDIDATE-1d3aac93.md` §4).

| population | unique contexts | weighted errors | kind |
|---|---:|---:|---|
| `P1-sign-tainted-d` | 7 | 42 | UninitCondition |
| `P1b-sign-with-setup` | 9 | 9 | UninitCondition |
| `P2-ex-tainted-kinv` | 2 | 12 | UninitCondition |
| `P2b-ex-tainted-kinv-and-d` | 3 | 18 | UninitCondition |
| `P3-tainted-digest` | 15 | 90 | UninitCondition (13) + UninitValue (2) |
| `qualification-probe` | 5 | 8 | UninitCondition |
| `control-positive-cmpnaive` | 1 | 4,096 | UninitCondition |
| `control-negative-cmpcmp` | 0 | 0 | — |

The counts are identical across the three keys and both digest lengths; the
candidate report records the function-identical site list against `606b63c3`
and `8e48150a` (`court/frc4/canon2/ctgrind/site-comparison.txt`).

### 1.2 Reading an entry

- **offset / rel** — DSO offset (base `0x4852000` already subtracted) and
  function-relative offset from the enclosing symbol in the unstripped
  companion. The instruction is quoted from `objdump` on the same text.
- **DWARF** — the line resolved by `addr2line -f -C -i -e libcrypto.so.3.debug`
  at the offset, and the inline chain where the top frame is a standard-library
  macro. `resolved: false` / "does not resolve" is stated where the subject has
  no debug information (the MECH-01 debug test binary).
- **source** — the candidate's `src/...` coordinate and the code at that line.
  The DWARF paths are remapped `/build/src/...`; the project paths are
  `src/...`.
- **status** — `PERMITTED`, `PERMITTED_EXCEPTION`, `PROHIBITED_OPEN`,
  `UNDETERMINED`, `OUT_OF_SCOPE_INSTRUMENTATION` (model §8).

### 1.3 Status counts (36 secret-population contexts)

| status | contexts | weighted errors |
|---|---:|---:|
| `PERMITTED` | 22 | 117 |
| `PERMITTED_EXCEPTION` | 9 | 39 |
| `PROHIBITED_OPEN` | 5 | 15 |
| `UNDETERMINED` | 0 | 0 |

The 5 prohibited-open contexts are two typed-vs-generic selections on `d`
(P1 and P2b), the same selection in P1b, and the two key-construction trims on
`d` (P1b). They are enumerated with repairs in §8. The MECH-01 debug contexts
and the address obligation are counted separately in §§6–7; they are also
prohibited-open where indicated.

### 1.4 Per-mechanism counts

| mechanism | status | contexts | weighted errors |
|---|---|---:|---:|
| MECH-05 typed-vs-generic selection (`d`) | `PROHIBITED_OPEN` | 3 | 13 |
| MECH-01 key-import trim (`d`) | `PROHIBITED_OPEN` | 2 | 2 |
| MECH-06 nonce-KDF acceptance | `PERMITTED_EXCEPTION` | 3 | 13 |
| MECH-05 `k == 0` | `PERMITTED_EXCEPTION` | 3 | 13 |
| MECH-05 `r == 0` | `PERMITTED_EXCEPTION` | 3 | 13 |
| MECH-05 `s == 0` (two iterator contexts per population) | `PERMITTED` | 10 | 50 |
| MECH-07 affine infinity | `PERMITTED` | 3 | 13 |
| MECH-02 public digest reduction | `PERMITTED` | 9 | 54 |
| qualification probe | `OUT_OF_SCOPE_INSTRUMENTATION` | 5 | 8 |
| `cmpnaive` control | `OUT_OF_SCOPE_INSTRUMENTATION` | 1 | 4,096 |

---

## 2. `P1-sign-tainted-d` — complete sign, tainted `d`

Fixed inputs: `d ∈ {1, 0x5a…5a, n−1}`, digests of 32 and 48 bytes. The public
point is derived from a defined copy of `d`, so verification uses a defined key;
only the signer's private scalar is tainted. One sign per process per case.

| # | offset / rel | DWARF line | source | value / provenance | dispatch | channel | status |
|---|---|---|---|---|---|---|---|
| 0 | `0x417259` / `0xb9` | `src/ec/ecdsa_ossl.rs:439` | `if want_typed && …::typed_nonce_admits(group) {` | `d`, via `adopts_scalar(d)` | direct `ecdsa_sign_setup` | branch, length, address | `PROHIBITED_OPEN` |
| 1 | `0x4b6f34` / `0x384` | `src/bn/rand.rs:1346` | `if accepted {` | KDF candidate (secret) | direct `draw_typed_nonce` → KDF | branch | `PERMITTED_EXCEPTION` |
| 2 | `0x417567` / `0x3c7` | `src/ec/ecdsa_ossl.rs:512` | `if k_scalar.is_zero_mask() != 0 {` | `k` | direct, typed loop | branch | `PERMITTED_EXCEPTION` |
| 3 | `0x35e105` / `0x355` | `src/ec/p256/fixed_base.rs:1171` | `if affine.infinity != 0 {` | `k` (via `k·G`) | direct `typed_base_mul_x` | branch | `PERMITTED` |
| 4 | `0x4175cd` / `0x42d` | `src/ec/ecdsa_ossl.rs:528` | `if r_typed.is_zero_mask() != 0 \|\| forced_zero {` | `r` (nonce-derived, pending output) | direct, typed loop | branch | `PERMITTED_EXCEPTION` |
| 5 | `0x432c71` / `0x3b1` | `macros.rs:180` → `limbs.rs:324` / `bignum.rs:949` | `if BN_is_zero(s) != 0 {` (`src/ec/ecdsa_ossl.rs:1118`) | `s` (public output on `s≠0`) | direct `BN_is_zero`, inlined iterator | branch, length, instruction count | `PERMITTED` |
| 6 | `0x432c7c` / `0x3bc` | `macros.rs:315` → `limbs.rs:324` / `bignum.rs:949` | `if BN_is_zero(s) != 0 {` (`src/ec/ecdsa_ossl.rs:1118`) | `s` (as #5) | inlined `Iterator::all` | branch, length, instruction count | `PERMITTED` |

**Per-site argument.**

- **#0 `439` — prohibited-open.** The branch is on
  `want_typed = wants_typed && adopts_scalar(d)`, and `adopts_scalar` reads
  `d`'s `neg` flag, normalised limb count (`stage_limbs`) and `ct_ge(d,n)`. For a
  correctly generated key the outcome is constant, but `EC_KEY_set_private_key`
  accepts `d ≥ n` and the generic sequence signs with it, so the non-canonical
  path is reachable with a secret and is not a public-invalid error path. This
  is a value-dependent branch on `d`, with a length/address component from
  `stage_limbs`. `d` is never public. Open; repair §8.
- **#1 `1346` — permitted exception.** The KDF candidate-range predicate.
  `P(candidate ≥ n) = (2^256−n)/2^256 = 2.3283064359965952e-10`
  (log2 = −32.0000000003). `be32_lt` is a 32-iteration full-width borrow chain
  with no early exit; the branch reveals only accept/redraw and the rejected
  candidate is discarded. The 64-candidate loop bound is public; the rejection
  count has nonzero probability ≈2^-32. Admissible under model §3.4.
- **#2 `512` — permitted exception.** `k == 0`, probability `1/n ≈ 2^-256`;
  the branch is on the final all-ones zero mask, not a magnitude. Admissible
  under model §3.1.
- **#3 `1171` — permitted (lemma).** `k·G` is finite for every admitted
  `k ∈ [1,n−1]` (the zero nonce was rejected at #2; the order is prime), so the
  predicate is false on the entire reachable secret domain. There is no taken
  path. The permission is conditional on the `k ≠ 0` precheck and prime order.
- **#4 `528` — permitted exception.** `r == 0`, probability `≤4/n ≈ 2^-254`;
  the branch is on the final zero mask. The subsequent representation length of
  `r` is a separate MECH-01 question, not cleared by this context.
- **#5/#6 `1118` — permitted (public output).** `s` is the operation's second
  output component. The predicate is the named `s == 0` rejection
  (probability `≤2/n`); on every path
  with `s ≠ 0`, `s` is returned unchanged, and the only non-return path is the
  named predicate. The iterator short-circuits on the first nonzero limb, so the
  iteration count is a function of `s`'s representation length — but `s` is
  `PUBLIC_DATA` at the output boundary and the observation is on the value that
  is returned. This is the model's §4/§5.3 public-output argument, not
  "OpenSSL does the same." It is conditional on the signature being the
  operation's public output; if the consumer treats the signature as secret
  until it publishes it, both contexts become `PROHIBITED_OPEN`.

---

## 3. `P1b-sign-with-setup` — the same sign, construction counted

Nine contexts: the seven signing contexts of P1 plus the two key-construction
contexts. The construction contexts are `BN_bin2bn` and
`EC_KEY_set_private_key`'s `BN_dup` (P1 suppresses them; P1b does not).

| # | offset / rel | DWARF line | source | value / provenance | dispatch | channel | status |
|---|---|---|---|---|---|---|---|
| 0 | `0x163516` / `0x226` | `src/bn/limbs.rs:42` (inlined in `bignum::from_bytes`) | `while v.last() == Some(&0) {` (`BN_bin2bn` of `d`) | `d`, key construction | direct `BN_bin2bn` → `from_bytes` | branch, length | `PROHIBITED_OPEN` |
| 1 | `0x4b9756` / `0x26` | `src/bn/limbs.rs:42` (inlined in `try_new_owned`) | `while v.last() == Some(&0) {` (`BN_dup` in `EC_KEY_set_private_key`) | `d`, key construction | direct `EC_KEY_set_private_key` → `BN_dup` | branch, length | `PROHIBITED_OPEN` |
| 2 | `0x417259` / `0xb9` | `src/ec/ecdsa_ossl.rs:439` | as P1 #0 | `d` | direct `ecdsa_sign_setup` | branch, length, address | `PROHIBITED_OPEN` |
| 3 | `0x4b6f34` / `0x384` | `src/bn/rand.rs:1346` | as P1 #1 | KDF candidate | direct KDF | branch | `PERMITTED_EXCEPTION` |
| 4 | `0x417567` / `0x3c7` | `src/ec/ecdsa_ossl.rs:512` | as P1 #2 | `k` | direct | branch | `PERMITTED_EXCEPTION` |
| 5 | `0x35e105` / `0x355` | `src/ec/p256/fixed_base.rs:1171` | as P1 #3 | `k` | direct | branch | `PERMITTED` |
| 6 | `0x4175cd` / `0x42d` | `src/ec/ecdsa_ossl.rs:528` | as P1 #4 | `r` (pending output) | direct | branch | `PERMITTED_EXCEPTION` |
| 7 | `0x432c71` / `0x3b1` | macros → `limbs.rs:324` | `BN_is_zero(s)` at `ecdsa_ossl.rs:1118` | `s` (public output) | direct, inlined | branch, length, count | `PERMITTED` |
| 8 | `0x432c7c` / `0x3bc` | macros → `limbs.rs:324` | `BN_is_zero(s)` at `ecdsa_ossl.rs:1118` | `s` (public output) | inlined | branch, length, count | `PERMITTED` |

**#0/#1 — prohibited-open (key construction).** Both are the
`normalise` trim on `d` during key construction. The trim's trip count is a
function of `d`'s limb values. P1 suppresses this reporting, P1b counts it. The
contexts are outside the signing call but inside key import; the model has no
key-import exception. Repairs in §8. The signing contexts inherit P1's
arguments unchanged.

---

## 4. `P2-ex-tainted-kinv` and `P2b` — caller-supplied inverse

`P2` taints the caller-supplied `kinv`; `P2b` taints `kinv` and `d`. The
public point and `d` are otherwise defined. The only reported contexts are the
`s == 0` predicate; the `kinv` staging path is not reported (see §7 for the
address obligation that covers it).

| population | # | offset / rel | DWARF line | source | value / provenance | dispatch | channel | status |
|---|---|---|---|---|---|---|---|---|
| P2 | 0 | `0x432c71` / `0x3b1` | macros → `limbs.rs:324` | `BN_is_zero(s)` at `ecdsa_ossl.rs:1118` | `s = k⁻¹(m+r·d)`; `kinv` tainted | direct, inlined | branch, length, count | `PERMITTED` |
| P2 | 1 | `0x432c7c` / `0x3bc` | macros → `limbs.rs:324` | same | same | inlined | branch, length, count | `PERMITTED` |
| P2b | 0 | `0x432b18` / `0x258` | `src/ec/ecdsa_ossl.rs:1027` | `None if …::adopts_scalar(priv_key) => {` | `d` (secret) | direct `ossl_ecdsa_simple_sign_sig` | branch, length, address | `PROHIBITED_OPEN` |
| P2b | 1 | `0x432c71` / `0x3b1` | macros → `limbs.rs:324` | `BN_is_zero(s)` at `ecdsa_ossl.rs:1118` | `s` (public output) | direct, inlined | branch, length, count | `PERMITTED` |
| P2b | 2 | `0x432c7c` / `0x3bc` | macros → `limbs.rs:324` | same | `s` (public output) | inlined | branch, length, count | `PERMITTED` |

**The `s` contexts** are permitted by the same public-output argument as P1
#5/#6: `s` is returned unchanged on `s ≠ 0`, and `s == 0` is the named
exception. The fact that `kinv` is secret does not make the *observed value*
`s` secret; the observation is on the output component. The argument is
conditional on the signature being public output.

**P2b #0 `1027` — prohibited-open.** The same typed-vs-generic selection as
P1 #0 in the final signing arm. The branch is `adopts_scalar(d)`, which reads
`d`'s shape and canonical range through `stage_limbs` and `ct_ge`. Because the
API accepts `d ≥ n` and the generic path signs with it, the variable path is
reachable with a secret; `d` is never public. Repair §8.

**The `P2`/`P2b` quietness is not a clean `kinv` result.** `try_sign_scalar`
imports the caller-supplied `kinv` through `import_scalar` → `stage_limbs`;
that ingress is the address obligation in §7. ctgrind did not report it, for
the instrument reason stated there.

---

## 5. `P3-tainted-digest` — the public message digest

The digest is tainted, the key is defined. The 15 contexts split into nine
public-digest reduction contexts (P3 #0–#8) and the six signing contexts that
inherit taint through the KDF (P3 #9–#14). The digest is `PUBLIC_DATA`; the
observation of its own reduction is permitted. The signing contexts are the same
predicates as P1 and carry the same dispositions.

| # | offset / rel | DWARF line | source | value / provenance | dispatch | channel | status |
|---|---|---|---|---|---|---|---|
| 0 | `0x163516` / `0x226` | `src/bn/limbs.rs:42` (in `from_bytes`) | `while v.last() == Some(&0) {` (`BN_bin2bn` of digest) | digest (public) | direct `BN_bin2bn` → `from_bytes` | branch, length | `PERMITTED` |
| 1 | `0x1d5cdf` / `0x3f` | `src/bn/limbs.rs:331` (in `divide_fallible`) | `while let Some(&0) = a.last() {` | digest vs. order | direct `BN_nnmod` → `rem_fallible` → `divide_fallible` | branch, length, count | `PERMITTED` |
| 2 | `0x1d5d04` / `0x64` | `src/bn/limbs.rs:337` | `if a.len() != b.len() {` | digest vs. order | same | branch, length | `PERMITTED` |
| 3 | `0x1d5d14` / `0x74` | `src/bn/limbs.rs:340` | `for i in (0..a.len()).rev() {` | digest vs. order | same | branch, length, count | `PERMITTED` |
| 4 | `0x1d5d16` / `0x76` | `src/bn/limbs.rs:341` | `match a[i].cmp(&b[i]) {` | digest; tainted load (`UninitValue`; address and/or value) | same | address, branch, count | `PERMITTED` |
| 5 | `0x1d5d1b` / `0x7b` | `src/bn/limbs.rs:341` | `match a[i].cmp(&b[i]) {` | digest; tainted compare (`UninitValue`; address and/or value) | same | address, branch | `PERMITTED` |
| 6 | `0x1d5d20` / `0x80` | `src/bn/limbs.rs:341` | `match a[i].cmp(&b[i]) {` | digest | same | branch, count | `PERMITTED` |
| 7 | `0x1d5d22` / `0x82` | `src/bn/limbs.rs:812` | `if cmp(a, b) == core::cmp::Ordering::Less {` | digest vs. order | same | branch | `PERMITTED` |
| 8 | `0x4744b5` / `0x155` | `src/bn/limbs.rs:42` (in `BN_nnmod` → `store`) | `while v.last() == Some(&0) {` | digest remainder | direct `BN_nnmod` → `store` → `normalise` | branch, length | `PERMITTED` |
| 9 | `0x4b6f34` / `0x384` | `src/bn/rand.rs:1346` | `if accepted {` | KDF candidate (digest-derived, secret) | direct KDF | branch | `PERMITTED_EXCEPTION` |
| 10 | `0x417567` / `0x3c7` | `src/ec/ecdsa_ossl.rs:512` | `if k_scalar.is_zero_mask() != 0 {` | `k` | direct | branch | `PERMITTED_EXCEPTION` |
| 11 | `0x35e105` / `0x355` | `src/ec/p256/fixed_base.rs:1171` | `if affine.infinity != 0 {` | `k` (via `k·G`) | direct | branch | `PERMITTED` |
| 12 | `0x4175cd` / `0x42d` | `src/ec/ecdsa_ossl.rs:528` | `if r_typed.is_zero_mask() != 0 \|\| forced_zero {` | `r` (pending output) | direct | branch | `PERMITTED_EXCEPTION` |
| 13 | `0x432c71` / `0x3b1` | macros → `limbs.rs:324` | `BN_is_zero(s)` at `ecdsa_ossl.rs:1118` | `s` (public output) | direct, inlined | branch, length, count | `PERMITTED` |
| 14 | `0x432c7c` / `0x3bc` | macros → `limbs.rs:324` | same | `s` (public output) | inlined | branch, length, count | `PERMITTED` |

**#0–#8 — public-data observations.** Every input is the public digest or the
public group order. The loops, lengths, instruction counts and the two
`UninitValue` tainted uses (address and/or value) depend only on the digest's limbs and length.
The digest also seeds the nonce KDF, but that does not make the *reduction* a
secret observation. The message-dependent dudect signal (`REPORT.md` §5) is
consistent with this public channel. Permitted under model §4.

**#9–#14** carry the P1 arguments: the KDF candidate-range exception, the
`k == 0` and `r == 0` negligible-probability exceptions, the unreachable
infinity lemma, and the public-output `s` argument. The taint here arrives via
the digest, but the observed predicates are the same.

### 5.6 `qualification-probe` and the controls (retained, out of scope)

The probe is the harness's own serialization of `d`; it is not the signing call.
It is listed because every retained population is adjudicated, but it is not
used to clear or condemn a production site.

| population | # | offset / rel | DWARF line | source | value | status |
|---|---|---|---|---|---|---|
| probe | 0 | `0x163516` / `0x226` | `src/bn/limbs.rs:42` (in `from_bytes`) | `while v.last() == Some(&0) {` (`BN_bin2bn` of `d`) | `d` | `OUT_OF_SCOPE_INSTRUMENTATION` |
| probe | 1 | `0x4a03a9` / `0x69` | `macros.rs:407` → `src/bn/limbs.rs:351` | `match v.iter().rposition(\|&l\| l != 0) {` | `d` bit length | `OUT_OF_SCOPE_INSTRUMENTATION` |
| probe | 2 | `0x4a03d6` / `0x96` | `src/bn/limbs.rs:353` | `Some(i) => i * 64 + (64 - v[i].leading_zeros() as usize),` | `d` bit length | `OUT_OF_SCOPE_INSTRUMENTATION` |
| probe | 3 | `0x4a03f4` / `0xb4` | `src/bn/bignum.rs:1554` | `if limbs::bit_len(&b.d).div_ceil(8) > tolen as usize {` | `d` padded length | `OUT_OF_SCOPE_INSTRUMENTATION` |
| probe | 4 | `0x4b9756` / `0x26` | `src/bn/limbs.rs:42` (in `try_new_owned`) | `while v.last() == Some(&0) {` (`BN_dup` of `d`) | `d` | `OUT_OF_SCOPE_INSTRUMENTATION` |
| control | 0 | no DSO top | — | harness `do_cmpnaive` | the positive control | `OUT_OF_SCOPE_INSTRUMENTATION` |

The `cmpcmp` negative control has **0** contexts; the `cmpnaive` positive
control has 1 context / 4,096 errors. Both are instrument controls, not
production contexts. The probe's five `d`-length contexts are the same oracles
that MECH-06 (`BN_bn2binpad`'s `bit_len(d)`) would expose; they demonstrate the
oracle on the probe's own serialization, not on the signing call.

---

## 6. MECH-01 — the publication boundary, per context

This section tests the earlier claim that **all 136 sign occurrences** of
MECH-01 are the public `r`/`s` publication writes. It is false in bulk: the
136 splits into 64 `s`, 64 `r`, and 8 `r` debug-check occurrences.

### 6.1 Subject warning

The 136 occurrences are from the debug test binary
`court/frc3/typednonce-guard-binary/openssl_rs-f7189eb519a6b0ec`
(sha256 `9374d2ac…`), not from the stripped DSO `1d3aac93`. That binary has no
`.debug_info`/`.debug_line`; the candidate's detached DWARF is a different
artifact and **does not resolve these addresses**. The function-relative offsets
below are from the committed classification; the source coordinates are the
candidate's analogous lines. The per-context publication argument is
source-path-based, not a per-case execution observation on the candidate.

### 6.2 The five contexts

| context id | phase | top (function + rel) | runs | value | observation | publication state | status |
|---|---|---|---|---|---|---|---|
| `55c2287488751250` | sign-setup | `normalise_branchless` +0xfe | sign 4 / 64 | `r` written by `ecdsa_sign_setup` `declassify_coordinate` (`ecdsa_ossl.rs:659`) | value-derived `Vec::len` / `set_len` | `BECOMES_PUBLIC_LATER`, not guaranteed | `PROHIBITED_OPEN` |
| `abce8969d95addbd` | sign-final | `normalise_branchless` +0xfe | sign 4 / 64 | `s` written by `sign_adopted` `declassify_coordinate` (`fixed_base.rs:1546`) | value-derived `Vec::len` / `set_len` | `BECOMES_PUBLIC_LATER` with `s==0` exception | `PERMITTED` |
| `c084aece5406e481` | sign-setup | `Vec::set_len::precondition_check` +0x8 | sign 1 / 8 | the same `r` length | debug-only UB check | same as `55c…` | `PROHIBITED_OPEN` |
| `c4e58b44088c96af` | sign-final | `normalise_branchless` +0xfe | ex 4 / 64 | `s` on the `_ex` arm | value-derived `Vec::len` / `set_len` | `BECOMES_PUBLIC_LATER` with `s==0` exception | `PERMITTED` |
| `ff3e6131f1d9ee2b` | sign-final | `Vec::set_len::precondition_check` +0x8 | ex 1 / 4 | the same `s` length | debug-only UB check | same as `c4e…` | `PERMITTED` |

### 6.3 Per-context publication-boundary conclusion

- **`55c2287488751250` (r, 64 sign occurrences) — prohibited-open.** The
  length is installed in `ecdsa_sign_setup` at `ecdsa_ossl.rs:659`, before the
  signature is computed. If `s == 0`, the retry calls setup again and computes a
  fresh `r` from a fresh nonce, so the first `r` is discarded; if a later allocation fails, the call returns an error. The
  first `r` is then `NEVER_PUBLIC`. The `r` value is nonzero (the `r == 0`
  rejection is earlier), so the named `r == 0` exception does not cover the
  length observation. The model's §5.2 therefore does not admit the
  early-publication argument. The probability is small (`P(s=0) ≤ 2/n ≈ 2^-255`, plus
  environmental allocation failure), but the model has no
  negligible-non-publication exception. **Cannot argue early observation
  admissible; prohibited-open.**
- **`abce8969d95addbd` (s, 64 sign occurrences) — permitted.** The write is
  after the final arithmetic; if `s ≠ 0` the operation returns `s` unchanged;
  the only non-return path is the named `s == 0` predicate. The length is a
  function of the output value or of the named exception. Early observation is
  admissible under model §4/§5.3, conditional on the signature being the
  operation's public output. It is *not* cleared because the authority also
  writes a normalised `s`.
- **`c084aece5406e481` (r, 8 sign occurrences) — prohibited-open.** The
  debug-only `set_len` precondition check is a witness to the same value-derived
  `r` length as `55c…`; release compiles the check out, but the length producer
  remains. Same non-publication path; same conclusion.
- **`c4e58b44088c96af` (s, 64 ex occurrences) — permitted.** Same as
  `abce…` on the caller-supplied `(kinv, r)` arm; `s ≠ 0` is returned,
  `s == 0` is the named exception.
- **`ff3e6131f1d9ee2b` (s, 4 ex occurrences) — permitted.** The debug-only
  check on the same public-output `s` length.

### 6.4 Weighted conclusion

| quantity | value |
|---|---:|
| MECH-01 sign weighted occurrences | 136 |
| — `r` before publication (`55c…` 64 + `c084…` 8) | **72** |
| — `s` public-output (`abce…` 64) | 64 |
| MECH-01 `_ex` weighted occurrences | 68 |
| — `s` public-output (`c4e…` 64 + `ff3…` 4) | **68** |

The earlier bulk claim is **refuted for 72 of the 136 sign occurrences**. The
`s` occurrences are permitted by the public-output argument; the `r`
occurrences are prohibited-open because a retry or later failure can discard
that `r`.

### 6.5 The release DSO has no MECH-01 context — not a clean result

On `1d3aac93`, no secret population reports a `normalise_branchless` or
`set_len` context. This is **detector coverage**, not a repair:

- release compiles out `Vec::set_len`'s debug `precondition_check`;
- `normalise_branchless` has no branch on a limb (its loop bound is the public
  write width);
- the returned `r`/`s` are declassified and the error reporting is disabled by
  the harness before serialization.

The value-derived `Vec::len` is still installed by `store_coordinate` at
`src/ec/smpl.rs:2676`. The first release consumer of that length is
`UNDETERMINED` (§9); a quiet release run does not clear the producer.

---

## 7. The address dependency — retained and open

**Source:** `src/ec/p256/fixed_base.rs:966-967`

```rust
let index = i & (present as usize);
let limb = src.get(index).copied().unwrap_or(0);
```

The source doc (`:898-920`) states the residual:

> The selected *address* still depends on the presence mask, hence on the
> operand's length: an absent limb reads `d[0]` instead of a fixed offset. …
> This is recorded as a retained memory-access obligation, not claimed as a
> fully address-independent ingress.

**Machine evidence on `1d3aac93`.** `stage_limbs` is a retained symbol at
`0x35b590` in the **unstripped companion**
(`court/frc4/canon2b/candidate/libcrypto.so.3`, sha256 `9100818d…`), whose
`.text` is byte-identical to the stripped measurement subject
(`evidence/frc4/CANDIDATE-1d3aac93.md` §4). The stripped DSO does not expose
the internal Rust symbol; the offsets below are the same because `.text` is
identical. The variable-index loads are at function-relative `+0x6c`
(`0x35b5fc: and (%rax,%r9,8),%r8`), `+0x9f` (`0x35b62f`) and `+0xd2`
(`0x35b662`). The presence mask in `%r9/%r10/%r11` is derived from the
operand's length; for an absent limb it is zero, so the load reads `d[0]`. The
bounds checks at `+0x6a/+0x9d/+0xd0` are not taken for a non-empty magnitude, so
the branch direction is constant for `n > 0`; the **address** is not.

**Status: `PROHIBITED_OPEN`, not permitted.** This is an address-channel
observation of a secret-derived length. The candidate's ctgrind runs did not
report it, and that is not evidence of absence. A plausible explanation is that
the `value_barrier` (`core::hint::black_box`) on the presence bit is also a
memcheck taint barrier, and memcheck does not report a tainted load address
unless the loaded value or the address is subsequently used in a reported
context; the exact reason the run was quiet is **not established**. The model's
address prohibition applies; no named exception covers it.

**Provenance.** The same `stage_limbs` is on:
- `d` at `ecdsa_sign_setup` (`adopts_scalar` and `admit_private_scalar`) and at
  `ossl_ecdsa_simple_sign_sig:1027` — `SECRET_DATA`, prohibited-open;
- `kinv` in the caller-supplied `_ex` arm (`try_sign_scalar` imports it) —
  `SECRET_DATA`, prohibited-open;
- `r` in the mixed arm (`try_sign_scalar` imports it) — pending public output,
  prohibited-open while pending;
- `m` (the digest) — `PUBLIC_DATA`, permitted as a public-data observation.

**Candidate repair.** Keep the signing ingress in a fixed-width owner:
`SecretLimbs4`/`Canonical4` for `d` and `kinv`, read all four limbs at fixed
offsets, and do not index a variable-length slice by a secret-derived index. A
literal four-limb read of an externally produced `BIGNUM`'s spare capacity is
not sound unless every producer zero-initialises the spare limbs (`AGENTS.md`
§2); the fixed-width owner is the sound route. Until then this is a retained
memory-access obligation.

---

## 8. `PROHIBITED_OPEN` items and candidate repairs

| item | contexts | why prohibited | candidate repair |
|---|---|---|---|
| typed-vs-generic selection on `d` | P1 `439`, P1b `439`, P2b `1027` (3 ctx / 13 errs) | value-dependent branch on `d`; `d ≥ n` is API-reachable and signs on the generic path; `d` is never public | fixed-width adoption at key import; cache a public admission flag; refuse `d ≥ n` at import rather than branching on it during signing |
| key-import trim on `d` | P1b `0x163516`, `0x4b9756` (2 ctx / 2 errs) | `normalise` trip count is a function of `d`'s limbs during `BN_bin2bn`/`BN_dup`; no key-import exception | fixed-width private-scalar storage at `EC_KEY_set_private_key`; no value-trim on the secret magnitude |
| `r` length before publication | `55c2287488751250`, `c084aece5406e481` (2 ctx / 72 sign occ.) | the value is nonce-derived and is not guaranteed to be returned; retry/failure discards it; the `r == 0` exception does not cover a nonzero `r`'s length | fixed-width publication representation; install a value-derived `len` only after the output is irrevocably committed |
| `stage_limbs` address dependency | `MECH-01-INGRESS-ADDRESS` (1 obligation) | load address is a function of the operand's normalised length; absent limbs read `d[0]`; ctgrind blind due to the `black_box` barrier | read a fixed-width `SecretLimbs4`/`Canonical4` owner at fixed offsets |

All four are open in `1d3aac93`; none is a pass. No production source was
modified by this adjudication.

---

## 9. `UNDETERMINED` (unknown is not permitted)

| item | why | what would resolve it |
|---|---|---|
| the first release consumer of the tainted `r`/`s` `Vec::len` | release removes the debug `set_len` check; `normalise_branchless` has no limb branch; the returned signature is declassified and suppressed by the harness | a release build with a reported check on the length, or a line-resolved attribution of the serialization path |
| the magnitude of the `stage_limbs` address channel | ctgrind does not report it (`black_box` taint barrier); callgrind counts instructions, dudect times classes but was not run with a length-class population and a fixed address | a cache/address-trace instrument or a pinned address-trace run on the length classes |
| the exact address-vs-value nature of the two P3 `UninitValue` contexts | memcheck's "Use of uninitialised value of size 8" does not distinguish a tainted load address from the tainted loaded value; the disassembly shows both the index and the loaded limb are tainted | a taint-granularity trace; the adjudication is unchanged because both are functions of the public digest |
| the exact per-case `r`/`s` publication outcome of the debug MECH-01 contexts | the debug binary has no DWARF and the classification does not record whether the case returned | a per-case trace of the setup/retry/sign path with the returned/error outcome |
| the `s == 0` iterator's exact instruction count in the release DSO | the DWARF top resolves to inlined core macros; the call site (`1118`) is known, but the per-case count was not isolated | a line-resolved release trace or a callgrind per-case count |
| the key-import construction contexts' production reachability outside the harness | P1 suppresses construction, P1b counts it in the same process; a real caller's `EC_KEY_set_private_key` was not measured separately | a separate key-import ctgrind population with and without the construction reporting |

The P3 digest and the `s`/`k`/`r` predicate contexts are **not** in this list:
their arguments are resolved by the public-data classification and the named
exceptions. The MECH-01 `r` contexts and the address dependency are
`PROHIBITED_OPEN`, not `UNDETERMINED`: the prohibition is established, only the
magnitude/first consumer is unresolved.

---

## 10. What this adjudication does not establish

- **No exploitability claim.** `PROHIBITED_OPEN` is a leakage channel under the
  model; no key recovery, attack or timing bound is claimed.
- **No constant-time claim** for the typed arithmetic, the `stage_limbs`
  ingress, or the digest reduction. ctgrind is not a timing instrument;
  callgrind counts instructions; dudect was not run on a key-class population
  with the address held fixed.
- **No cache, branch-predictor, speculation, EM or power measurement.** Those
  channels were not measured and are outside the instrument set.
- **No claim about the authority's security.** Compatibility is a §8 axis; an
  observation the authority also makes is compatible, not thereby permitted.
- **No `SAFE_COMPATIBLE` or `SAFETY_DISCHARGED` promotion.** This is a
  per-context adjudication on one candidate, one CPU, one compiler, one build.
- **No claim that the debug MECH-01 136 occurrences are the candidate's
  execution.** They are from the debug test binary; the candidate's analogous
  source sites are identified, but the release behaviour is a separate
  measurement.

---

## 11. Evidence chain

```
candidate 1d3aac93  source 6834d9e8  build-id 93245d13
  ├─ stripped DSO  1d3aac93…  12,434,040 B
  ├─ detached DWARF a2efb3af…  63,816,160 B  (used only for lines/names)
  ├─ attribution   court/frc4/canon2/ctgrind/attribution.json
  ├─ raw XMLs      court/frc4/canon2/ctgrind/raw/*.xml  (28 runs, rc=0)
  └─ candidate receipt evidence/frc4/CANDIDATE-1d3aac93.md
```

The MECH-01 debug contexts are bound to
`court/frc3/typednonce-guard-binary/openssl_rs-f7189eb519a6b0ec`
(sha256 `9374d2ac…`), with the classification
`evidence/frc3/classification-typednonce-guard-r1.json`; they are **not** the
candidate's execution.

---

## 12. Post-fix — fixed-width ingress for the private scalar (2026-11-29)

This section is added after the change. The verdicts in §§1–11 are the
pre-fix adjudication on `1d3aac93` and are left unchanged; the rows below say
what happened to each, not that the original verdict was wrong.

### 12.1 Identity

| | value |
|---|---|
| source | `staging` = `9d90f09f` plus the uncommitted fixed-width ingress (`src/bn/bignum.rs`, `src/ec/{key,backend,ecdsa_ossl}.rs`, `src/ec/p256/fixed_base.rs`) |
| unstripped companion | `court/frc4/mech01fix/candidate/libcrypto.so.3`, sha256 `44ed26db2737f0b5d04ee9878e0a5f39b2b83dd8d65c26be7821ba5e12f00941` |
| detached DWARF | `court/frc4/mech01fix/candidate/libcrypto.so.3.debug`, sha256 `c39aeb18dbde3bcb97c1da63983d815aef21d7890227ff22c3a1d80888954113` |
| measurement subject (stripped) | `court/frc4/mech01fix/lib/libcrypto.so.3`, sha256 `e44afcdb80909da2a649272da5ea4e782b0cb2792d72ca0e7de61c8555681619` |
| GNU build-id | `7678ec50919585f93226e7dc43ed7bef680d5672` (all three forms) |
| archive | `563817bc79acd667020eec428794b26a87ce6f0add358c660ccfbbb7d6292b92` |
| profile | release, `CARGO_PROFILE_RELEASE_DEBUG=2`, `CARGO_BUILD_JOBS=4`; peak sampled 3,910,029,312 B at the 4 GiB cap, cgroup `oom`/`oom_kill` unchanged at 2/2 |
| machinery | `court/frc4/canon2_build.sh` (same procedure as `1d3aac93`) |

### 12.2 What changed

The private scalar `d` is now staged and **stored** at a fixed four-limb width
at every key-ingress point, and the signing arm reads that storage at fixed
offsets instead of through the masked-index `stage_limbs`:

| ingress | change |
|---|---|
| `EC_KEY_set_private_key` | the stored copy is built by `new_fixed_width_private` → `try_new_owned_fixed_top` with `d.len() == LIMBS`; no `BN_dup` and no `normalise` trim on the canonical path. A negative or wider-than-four-limb scalar keeps the authority's `BN_dup`. |
| keygen (`ec_generate_key`), DHKEM | `establish_private_scalar_storage` widens the generated scalar in place |
| `ossl_ec_key_simple_oct2priv` (ASN.1/octet import) | same in-place establishment |
| `EC_KEY_copy`, provider key dup (`backend.rs`) | same in-place establishment after `BN_copy` |
| signing ingress | `stage_private_scalar` reads limbs `0,8,0x10,0x18` from the fixed storage; `adopts_scalar`, `admit_private_scalar` and the three `try_sign_scalar*` entries use it for `d`. `stage_limbs` remains for `r`, `kinv` and `m`. |

The public observables are unchanged: `BN_num_bits` (`bit_len` over the limbs),
serialisation (`BN_bn2binpad`/`BN_bn2bin` use `bit_len`), `BN_cmp` (trims
trailing zero limbs), and the generic `BIGNUM` arithmetic all see the same value.
`d.len()` is now the constant `LIMBS` on the fixed-width path, which is what
removes the length channel from signing; it is not exposed by any public API on
the private key (`bn_get_top` is internal and not applied to it).

### 12.3 The five prohibited-open contexts and the address object

| pre-fix item | post-fix result |
|---|---|
| typed-vs-generic selection on `d` — P1 `:439`, P1b `:439`, P2b `:1027` (3 ctx / 13 errs) | **changed, not eliminated.** The same source branches remain and ctgrind still reports them. The value is now read at fixed offsets; the remaining observation is the final `d < n` result, modelled as the validity predicate **§3.7** of `LEAKAGE-MODEL.md`. Reported as `PERMITTED_EXCEPTION`, not as a pass and not as removed. |
| key-import trim on `d` — `BN_dup` in `EC_KEY_set_private_key` (P1b `0x4b9756`, 1 ctx / 1 err) | **gone.** `new_fixed_width_private` builds the four limbs without `normalise`. P1b's construction set drops from 2 contexts to 1 (the caller's `BN_bin2bn`), and P1b overall from 9/9 to **8/8**. |
| key-import trim on `d` — `BN_bin2bn` constructing `d` (P1b `0x163516`, 1 ctx / 1 err) | **persists, caller-side.** This is the harness/caller building `d` with the public `BN_bin2bn` before it reaches the key; it is not `EC_KEY_set_private_key`. Fixing it would mean changing public `BN_bin2bn` normalisation for all callers. Not reclassified as a pass. |
| `stage_limbs` address dependency — `MECH-01-INGRESS-ADDRESS` on `d` | **discharged for `d`.** The new reader has no value-derived index (§12.4). |
| the same `stage_limbs` on caller-supplied `kinv`/`r` | **retained.** The crate does not own those `BIGNUM`s and cannot establish a fixed-width spare region without reading uninitialised storage (AGENTS.md §2). Recorded as a named external-operand obligation. `m` is public data (§4). |

### 12.4 Disassembly of the new ingress (unstripped companion)

`stage_private_scalar` is inlined into the two exported readers. On the final
candidate:

`adopts_scalar` @ `0x5b1f40`:

```text
5b1f43  test   %rdi,%rdi                         ; NULL
5b1f49  cmpl   $0x0,0x18(%rdi)                   ; neg == 0 (shape)
5b1f53  cmpq   $0x4,0x10(%rdi)                   ; d.len() == LIMBS (shape)
5b1f5e  mov    0x8(%rdi),%rcx                    ; limb-array base
5b1f62  mov    (%rcx),%rax                       ; limb 0   @ +0x00
5b1f8d  mov    0x8(%rcx),%rax                    ; limb 1   @ +0x08
5b1f94  ...    mov 0x10(%rcx),..                 ; limb 2   @ +0x10
5b1f...  ...    mov 0x18(%rcx),..                 ; limb 3   @ +0x18
```

`admit_private_scalar` @ `0x5b5100`:

```text
5b510c  cmpl   $0x0,0x18(%rsi)                   ; neg == 0
5b5116  cmpq   $0x4,0x10(%rsi)                   ; d.len() == LIMBS
5b5126  mov    0x8(%rsi),%rcx                    ; limb-array base
5b512a  movups (%rcx),%xmm0                    ; limbs 0,1 @ +0x00,+0x08
5b512f  movups 0x10(%rcx),%xmm0                 ; limbs 2,3 @ +0x10,+0x18
```

Every limb load is a **constant displacement from the limb-array base** (the
pointer at `BigNum+0x8`). There is no `(%base,%index,8)` addressing mode and no
index register derived from the scalar or its length in either function. The
three branches before the loads are the NULL, `neg` and `d.len() == LIMBS`
checks; the length is the constant `4` on this path. The full-width comparison
that follows is the branchless borrow chain `ct_ge`; the branch on its result is
§3.7. (The old `and (%rax,%r9,8),…` loads are still present in `stage_limbs`,
which now serves only `r`, `kinv` and the public `m`.)

### 12.5 ctgrind populations (same 28 runs, rebuilt candidate)

`court/frc4/mech01fix/ctgrind/attribution.json`; all 28 runs rc=0.

| population | pre (1d3aac93) ctx/err | post (44ed26db) ctx/err |
|---|---:|---:|
| `P1-sign-tainted-d` | 7 / 42 | **7 / 42** |
| `P1b-sign-with-setup` | 9 / 9 | **8 / 8** |
| `P2-ex-tainted-kinv` | 2 / 12 | **2 / 12** |
| `P2b-ex-tainted-kinv-and-d` | 3 / 18 | **3 / 18** |
| `P3-tainted-digest` | 15 / 90 | **15 / 90** |
| `qualification-probe` | 5 / 8 | **4 / 7** |
| `control-positive-cmpnaive` | 1 / 4,096 | **1 / 4,096** |
| `control-negative-cmpcmp` | 0 / 0 | **0 / 0** |

The P1b and probe reductions are the removed `BN_dup` trim. The probe drops by
the same one context. No context was added; the `try_new_owned_fixed_top`
zero-test that appeared in an intermediate build was removed before this
measurement (it was a branch on the secret limbs, exactly the class this batch
removes). The remaining P1b construction context is the caller's `BN_bin2bn`.

### 12.6 KEYCLASS `limb2` and `len` (rebuilt candidate, fixed nonce)

Two independent 20-run campaigns on `court/frc4/mech01fix/lib`:
`court/frc4/mech01fix/keyclass/summary.md` (run 1) and
`keyclass2/summary.md` (run 2). `N=60,000`, one process per core, the same
`limb2`/`len`/`negctl` classes and the `cmpcmp`/`cmpnaive` calibration.

| exp | run | fires (state 0) | winsor Stouffer Z | median winsor75 ΔTSC |
|---|---|---:|---:|---:|
| `len` | 1 | 0 / 20 | -0.9 | -0.044 |
| `len` | 2 | 0 / 20 | -0.3 | +0.014 |
| `negctl` | 1 | 0 / 20 | -0.8 | -0.014 |
| `negctl` | 2 | 0 / 20 | +1.3 | +0.094 |
| `limb2` | 1 | **1 / 20** | +12.3 | +0.079 |
| `limb2` | 2 | 0 / 20 | -0.3 | +0.001 |

`len` shows no signal in either campaign. `limb2` has one firing run in
campaign 1 (raw `t=+5.20`, `max|t|=49.8`, a single-core outlier) and none in
campaign 2 (20/20 state 1). The pooled Stouffer Z of campaign 1 is driven by
that run; the point estimate is +0.079 TSC against the pre-fix 1.265 TSC and
the intermediate 0.057 TSC. **The single fire did not reproduce and is reported
as a non-reproducible outlier; it is not a clean length-class result and it is
not called pass.** `cmpcmp` stayed state 1 and `cmpnaive` state 0 in both
campaigns, so the instrument still discriminates.

### 12.7 Regression controls

- Gate on the final tree: `cargo fmt --all -- --check` exit 0; `cargo clippy
  --all-targets -- -D warnings` exit 0; `cargo test --lib -- --test-threads=4`
  **2647 passed / 0 failed / 56 ignored** (the floor is 2645/0/56; the two
  additions are the fixed-width storage tests).
- `evidence/frc3/ALLOC-FAILURE-DIFFERENTIAL.md` controls re-run against
  `e44afcdb`: `sign` 20, `sign_setup` 26, `sign_buf` 24 raw allocations, all
  stable, **0 aborts**; the seven shared seam coordinates all `same: true`; the
  key-setup leak probe 0 definitely/0 indirectly lost. Result:
  `evidence/frc3/alloc-failure/mech01fix/postfix-sweep.json`.
- The `d >= n` fallback test and the `d`-five-limb fallback test pass on the new
  tree; the typed-vs-generic equivalence test establishes the fixed-width
  storage on `d` before exercising the typed entry.

### 12.8 Obligations not discharged

- The validity predicate of §3.7 is a model decision, not an eliminated
  observation; the branch remains and is still reported by ctgrind at P1/P1b/P2b.
- The **one-time import staging** of the caller's `BIGNUM` (`stage_limbs`, called
  by `new_fixed_width_private`/`establish_private_scalar_storage`) still uses the
  masked-index read, because the source is a caller-owned variable-length
  `BIGNUM`. Its load address can vary with the caller's normalised length. The
  *stored* representation and the *per-signature* signing ingress are fixed; the
  import read is the residual external-operand boundary. Eliminating it needs a
  representation-wide change (fixed-top `BIGNUM` storage, `MECH01-DESIGN.md`
  Design A), which this batch does not take.
- The caller's `BN_bin2bn` trim on `d` persists (public API, outside the EC
  key-ingress code).
- The `stage_limbs` masked-index address pattern persists for caller-supplied
  `kinv`/`r`, as a named external-operand obligation.
- MECH-06 (`BN_bn2binpad(d)`'s `bit_len(d)`) is unchanged; the typed-nonce KDF
  path does not read it, but the generic path does.
- No constant-time, no cache/branch-predictor/speculation/EM and no
  exploitability claim. The 28-run ctgrind populations and the two KEYCLASS
  campaigns are not a proof.

---

## 13. Post-fix — the typed-vs-generic selection on `d` is eliminated by measurement (2026-11-29)

This section is added after §12. The verdicts in §§1–11 and the §12 rows are left
unchanged as the historical record; where §12.3 says the selection was “changed,
not eliminated”, this section supersedes that one row. Nothing here edits a
verdict.

### 13.1 Identity

| | value |
|---|---|
| source | `staging` = `d233d871` plus the uncommitted change (`src/ec/ecdsa_ossl.rs`, `src/ec/p256/fixed_base.rs`, `evidence/frc3/LEAKAGE-MODEL.md`) |
| measurement subject | OpenSSL 3.6.4 production authority (`forensics/authorities/prefix/openssl-3.6.4-production`) |
| probe | `court/authority-dsign-measure/authority_dsign.c` |
| ctgrind subject | debug test binary `target/debug/deps/openssl_rs-5db681622f212b68` (the current full-suite build) |

### 13.2 The measurement

`ECDSA_do_sign_ex` with a fixed `k`, `r = x(kG) mod n`, `kinv = k⁻¹ mod n`,
`m = 0x5a…5a` and a caller-supplied private scalar. The authority's `s`:

| `d` | limbs | `s` | = `k⁻¹(m + r·(d mod n))` |
|---|---|---|---|
| `n - 1` | 4 | `01469104…605819AD` | yes |
| `n` | 4 | `D2D2D2D2…554851A648` | yes |
| `n + 1` | 4 | `A45F14A0…33E80D92` | yes |
| `n + 2` | 4 | `75EB566F…1F7E74DC` | yes |
| `2^256 - 1` | 4 | `F2394E39…6DFC202B` | yes |
| `2n` | 5 | error, `ecdsa_ossl.c:362` | — |

The full values are in `LEAKAGE-MODEL.md` §3.7. The generic path was believed
not to reduce `d`; it does. The typed entry's reduction is the same operation,
and the nonce KDF keeps the raw `d`, so the whole sign is value-identical.

### 13.3 What changed

- `adopts_scalar` is a shape test (`stage_private_scalar(...).is_some()`): no
  `ct_ge(d, n)`, no secret-magnitude predicate.
- `private_scalar_kdf_input` supplies the raw four-limb `d` to the nonce KDF
  (`BN_bn2binpad`'s bytes), so the deterministic nonce stream is unchanged for a
  non-canonical four-limb key.
- The fallback test is replaced by
  `a_four_limb_private_scalar_at_or_above_the_order_takes_the_typed_arm`, which
  asserts the three non-canonical cases against the authority values for
  `ECDSA_do_sign_ex`, and asserts typed == the authority-faithful generic path
  for `ECDSA_do_sign` on the same deterministic stream.

### 13.4 The three selection contexts

| pre-fix item | post-fix result |
|---|---|
| typed-vs-generic selection on `d` — P1 `:439`, P1b `:439`, P2b `:1027` (3 ctx / 13 errs) | **eliminated.** No `d < n` predicate exists. The remaining shape test reads representation metadata (`neg`, `len`), a public-invalid class not tainted by the magnitude population. §12.3's “changed, not eliminated” is superseded for this row, and so is §12.8's first bullet (“the validity predicate … the branch remains”). |

### 13.5 ctgrind delta (debug test binary, cheap)

Same ctgrind cases, run under `valgrind --tool=memcheck`:

| case | contexts | top frames |
|---|---:|---|
| `ctgrind_ecdsa_sign_taints_nonce_and_key` | 17 | `normalise_branchless` via `store_coordinate` (`r`/`s` publication), `k_scalar.is_zero_mask` (`k == 0`), `r_typed.is_zero_mask` (`r == 0`), `ossl_bn_gen_dsa_nonce_fixed_top_be32` (KDF range), `typed_base_mul_x` infinity lemma, `BN_is_zero(s)` (`s == 0`); test-only `record_attempt_r`; debug `set_len` check |
| `ctgrind_ecdsa_sign_ex_taints_nonce_inverse` | 7 | `s` publication (`normalise_branchless`/`store_coordinate`), `s == 0` |
| negative control (`CTGRIND_CONTROL=1`) | 18 | the sign case plus one deliberate branch on a marked limb |

`adopts_scalar`, `stage_private_scalar` and the `ct_ge` compare appear in **none**
of the lists. The count rises from 17 to 18 with the control, so the instrument
still discriminates. This is a debug-binary result; a release-DSO rebuild (SEAL)
is still required to bind the machine-level claim to a candidate, and is not run
here.

### 13.6 Gate

- `cargo fmt --all -- --check`: exit 0.
- `cargo clippy --all-targets -- -D warnings`: exit 0.
- `cargo test --lib -- --test-threads=4`: **2647 passed / 0 failed / 56 ignored**.
  One test removed, one added; the floor is unchanged.
- The change moves no allocator seam. For canonical keys the path is identical.
  For non-canonical four-limb keys it switches from the generic sequence to the
  typed one, which allocates no `k` `BIGNUM` — fewer allocations on a path already
  covered by the allocation-failure tests, and no new allocation-failure edge.
  `every_allocation_failure_in_ecdsa_operations_returns_an_error` and
  `ecdsa_signing_allocation_census` pass in the full suite.

### 13.7 Obligations not discharged

- A five-limb `d` (`2n`) stays on the generic sequence. The authority refuses it
  at `ecdsa_ossl.c:362`; the crate's generic path currently succeeds. This is a
  pre-existing divergence, recorded and not repaired here.
- The `stage_limbs` masked-index address obligation for caller-supplied
  `kinv`/`r` (§12.8) persists.
- The one-time import staging of the caller's `BIGNUM` (§12.8) persists.
- MECH-01 `r` publication (`55c…`/`c084…`) remains `PROHIBITED_OPEN` per §6; this
  section does not touch it.
- No constant-time, cache, speculation or exploitability claim. The ctgrind debug
  populations and the authority probe are not a proof.
