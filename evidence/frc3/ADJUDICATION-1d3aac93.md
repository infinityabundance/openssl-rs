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

---

## 14. Post-fix — the import-time ingress is an adopted boundary (2026-11-29)

This section is added after §13. Sections 1–13 are the historical record and are
not edited. §14 chooses between the two resolutions the task left open for the
**one-time** read of the caller's variable-length private-scalar `BIGNUM`, and
binds the choice to a candidate, a disassembly, a test and a ctgrind population.

### 14.1 Identity

| | value |
|---|---|
| source | `staging` = `f09ee499` plus a **comment- and test-only** working-tree change (`src/ec/p256/fixed_base.rs` doc comments, `src/ec/ecdsa_ossl.rs` tests). No production statement is added, removed or reordered. |
| unstripped companion | `court/frc4/mech01import/candidate/libcrypto.so.3`, sha256 `228e32c37e4d0fb0466922de73576421c07169db29f6035288a9a03a512d9284`, 73,111,296 bytes |
| detached DWARF | `court/frc4/mech01import/candidate/libcrypto.so.3.debug`, sha256 `9dec91c192c8a988110cb688488e81ea9344451dda8ffd80e686a876253e4308`, 63,676,968 bytes |
| measurement subject (stripped) | `court/frc4/mech01import/lib/libcrypto.so.3`, sha256 `7268ff463312be75a4c1bcff86f83917433832812b2a3a07025ee5cf9add6a1e` |
| GNU build-id | `f45a4791707a48cb3df0aba6f16f911d76b820c9` (all three forms) |
| archive / rlib | `136bf0f48f7a19fa3e99322c912067dd2c942c1f127057c0c48ec79ed3324488` / `1476704664d7c46c072ce1e22637818d21a3444c1a981f7c0ea926a79186e572` |
| profile | release, `CARGO_PROFILE_RELEASE_DEBUG=2`, `CARGO_BUILD_JOBS=4`; sampled peak 2,584,989,696 B at the 4 GiB cgroup cap; `memory.events` `oom`/`oom_kill` unchanged at 2/2 (historical), no new OOM |
| debug test binary | `target/debug/deps/openssl_rs-5db681622f212b68`, sha256 `55bf28fda10e1d62b116b45f51d27e54b9e6f51d015d4ea6541c553891d633e2` |
| machinery | `court/frc4/canon2_build.sh mech01import /work/court/frc4/mech01import /work/court/frc4/mech01fix-target` (same procedure as `1d3aac93`); logs `court/frc4/mech01import/logs/mech01import.*` |
| ctgrind raw | `court/frc4/mech01import/ctgrind-debug/{sign,control,ex}.xml` (valgrind 3.19.0, `--error-limit=no --track-origins=yes --num-callers=40`) |

The companion is a rebuilt library, not the shipped
`artifacts/phase2/install/lib/libcrypto.so.3`; no claim is made about the
shipped DSO in this section.

### 14.2 Decision: (b), the adoption-boundary decision, not Design A

**Design A cannot reach the object at issue without breaking its own contract.**
The open read is of a caller-owned `const BIGNUM *` passed to
`EC_KEY_set_private_key`. To make that object's limb count constant at the point
of the read, one of three things is required:

1. **mutate the caller's object** to the fixed width before reading it — a write
   through a `const BIGNUM *`, observable by the caller, and unsafe for an object
   flagged `BN_FLG_STATIC_DATA`;
2. **read the source allocation's spare capacity** up to four limbs — the spare
   limbs are uninitialised, which AGENTS.md §2 forbids; or
3. **require callers to pre-establish a wide top** — `BN_bin2bn`, the ordinary
   way a caller constructs a scalar, produces a normalised value, so this is a
   public-contract change.

Each is a refusal under `MECH01-DESIGN.md` §6. Design A remains the right end
state for a *crate-produced* scalar (it would remove the one-time
`establish_private_scalar_storage` read at keygen/DHKEM/octet import), but it does
not remove the caller-boundary read, which is the item this batch owns.

A **full** Design A — real `BN_FLG_FIXED_TOP` storage semantics for secure
`BIGNUM`s — is the roughly twelve-file, generic-`BIGNUM`-semantics change costed
in `MECH01-DESIGN.md` §4.1. It widens the representation consequence beyond the
narrow key-scalar storage already landed: `BN_is_one`, `BN_is_word`/
`BN_abs_is_word` and `BN_get_word` would need to become value-based (or the
divergence would grow), and every other representation-testing consumer would
need an audit. That is a BOUNDARY + SEAL batch, not this one, and it would still
not touch the caller's `const` object. Taking it would half-land the
representation change.

**Therefore (b):** the import-time read is admitted as an *adopted-boundary*
observation under `LEAKAGE-MODEL.md` §3.8, and the proof obligation — that no
per-signature path reads the caller's variable-length object afterwards — is
discharged below. The masked read is **not** claimed as eliminated. That is the
honest scope: eliminated from every signature; retained once at import.

### 14.3 The proof obligation, discharged

The only public entry that adopts a caller-owned `const BIGNUM *` as the private
scalar is `EC_KEY_set_private_key` (`src/ec/key.rs:1405`). It reads the argument
once, through `new_fixed_width_private` (`src/ec/p256/fixed_base.rs:1057`) →
`stage_limbs` (`:937`), and stores a **new** object:

- canonical shape: `new_fixed_width_private` → `try_new_owned_fixed_top`, a fresh
  four-limb object;
- refused shape (negative, five limbs): `BN_dup`, also a fresh object.

Either way `(*key).priv_key = tmp_key` (`key.rs:1480`) stores the fresh object,
and `EC_KEY_get0_private_key` (`key.rs:1379`) returns that stored pointer. The
caller's object is never retained.

Every per-signature read of `d` goes through that stored pointer:

| entry | site | reader | limbs loaded |
|---|---|---|---|
| `ecdsa_sign_setup` admission | `src/ec/ecdsa_ossl.rs:439` | `adopts_scalar` → `stage_private_scalar` | none (shape only) |
| `ecdsa_sign_setup` typed hand-off | `:442` | `admit_private_scalar` → `stage_private_scalar` | fixed `0, 8, 0x10, 0x18` |
| typed nonce KDF input | `:507` | `private_scalar_kdf_input` → `stage_private_scalar` | fixed `0, 8, 0x10, 0x18` |
| final sign, typed `d` | `:1019` / `:1656` | `typed_d` (already typed) | none |
| final sign, staged `d` | `:1028`, `:1044` | `try_sign_scalar*` → `import_private_scalar` → `stage_private_scalar` | fixed `0, 8, 0x10, 0x18` |

The generic nonce KDF (`ossl_bn_gen_dsa_nonce_fixed_top(..., priv_key, ...)`,
`ecdsa_ossl.rs:565`) runs only when `typed_private` is `None`; it reads the
**stored** `priv_key` through `BN_bn2binpad`, whose `bit_len(d)` is MECH-06, and
not the caller's object. The generic final-sign fall-through
(`ecdsa_ossl.rs:1108-1129`) is reached only when `adopts_scalar` refused the
stored shape, i.e. the stored object is a normalised `BN_dup` copy — again not the
caller's object.

The source sites outside this table (`ec_generate_key`, `ossl_ec_key_simple_oct2priv`,
`EC_KEY_copy`, `ossl_ec_key_dup`, DHKEM) call `establish_private_scalar_storage`
on a **crate-owned** object once per key operation. They are one-time setup reads,
not the caller boundary and not per-signature; `LEAKAGE-MODEL.md` §3.8 records
them as retained, not covered by the caller-known argument.

The two method-table `set_private` slots that `EC_KEY_set_private_key` invokes
before storing anything are `None` in every crate table (`src/ec/mod.rs`,
`kmeth.rs`, `nist.rs`, `smpl.rs`, `smpl2.rs`, `mont.rs`). An application-supplied
callback is application code operating on the application's own object and is
outside this read-site enumeration; it is not a crate observation.

### 14.4 Disassembly (unstripped companion, build-id `f45a4791…`)

**Import path.** `stage_limbs` @ `0x3dbf30` (a standalone symbol; the same body is
inlined into `new_fixed_width_private` @ `0x3e0430`). `%rcx` is `d.len()`.

```text
3dbf6b  and  (%rax),%rdx               ; limb 0 @ +0x00          (fixed)
3dbf9c  and  (%rax,%r9,8),%r8          ; limb 1 @ +8*r9,  r9 = (n >= 2) ? 1 : 0
3dbfcf  and  (%rax,%r10,8),%r9         ; limb 2 @ +8*r10, r10 = (n >= 3) ? 2 : 0
3dc002  and  (%rax,%r11,8),%r10        ; limb 3 @ +8*r11, r11 = (n == 4) ? 3 : 0
```

The index registers are formed from `%rcx` by `cmp`/`setcc`/`neg`/`and`; the
load addresses at offsets 8, 16 and 24 therefore **vary with the operand's
normalised length**. This is the retained import-time address channel, reported
rather than hidden. The three `cmp`/`jae` guards are the presence/bounds tests;
only limb 0 is at a constant displacement.

**Per-signature readers.** All are fixed-displacement loads from the limb-array
base (`BigNum+0x8`), with no index register:

```text
adopts_scalar @ 0x3dce40:
  3dce49  cmpl $0x0,0x18(%rdi)          ; neg == 0
  3dce53  cmpq $0x4,0x10(%rdi)          ; d.len() == LIMBS
  ...     (no limb load; the stack SecretLimbs4 is zeroed and the shape accepted)

admit_private_scalar @ 0x3dfac0:
  3dfad6  cmpq $0x4,0x10(%rsi)          ; d.len() == LIMBS
  3dfae6  mov  0x8(%rsi),%rcx           ; limb-array base
  3dfaea  movups (%rcx),%xmm0           ; limbs 0,1 @ +0x00,+0x08
  3dfaf1  movups 0x10(%rcx),%xmm0       ; limbs 2,3 @ +0x10,+0x18

private_scalar_kdf_input @ 0x3e09f0:
  3e0a06  cmpq $0x4,0x10(%rsi)
  3e0a11  mov  0x8(%rsi),%rcx
  3e0a15  mov  (%rcx),%rdx              ; limb 0 @ +0x00
  3e0a18  mov  0x8(%rcx),%rsi           ; limb 1 @ +0x08
  3e0a1c  mov  0x10(%rcx),%rdi          ; limb 2 @ +0x10
  3e0a29  mov  0x18(%rcx),%rcx          ; limb 3 @ +0x18
```

No `(%base,%index,8)` form and no index register derived from the scalar or its
length appears in any of the three. `EC_KEY_set_private_key` calls
`new_fixed_width_private` at `0x592ff7`; the copy it stores is the object these
readers receive.

In the three `try_sign_scalar*` functions the masked
`and (%rax,%r10,8),%r9` instruction is still present, but it belongs to
`import_scalar` staging `r`, `kinv` or `m` (the retained external-operand read),
not to `d`. For `d` the same functions show the fixed-width pair. In
`try_sign_scalar` @ `0x3dd0c0`, the `r` staging is the masked load at `0x3dd214`
and the `d` read is `cmpq $0x4,0x10(%r13)` / `mov 0x8(%r13),%rax` /
`movups (%rax)` / `movups 0x10(%rax)` at `0x3dd369`; the split repeats at
`0x3dfc88` in `try_sign_scalar_with_typed_inverse` and at `0x3e1211` in
`try_sign_scalar_typed`. No indexed load reads `d`.

### 14.5 Consumer analysis for the normalised-representation invariant

The fixed-width storage (landed in §12) is the representation the caller can
observe through `EC_KEY_get0_private_key`. For a scalar with a **zero top limb**
this is exactly where the invariant matters.

| consumer | reads | result for a zero-top-limb fixed-width `d` | authority-observable change |
|---|---|---|---|
| `BN_num_bits` | `limbs::bit_len` = `rposition` over nonzero limbs (`src/bn/limbs.rs:350`) | the significant bit count | **none** |
| `BN_cmp` / `BN_ucmp` | `limbs::cmp` trims trailing zeros (`limbs.rs:328`) | the same ordering | **none** |
| `BN_bn2bin` / `BN_bn2binpad` | `bit_len`, then `to_bytes` with a public loop bound (`bignum.rs:1399,1585,1612`) | the same bytes | **none** |
| `i2d_ECPrivateKey`, `EC_KEY_priv2oct`, provider export | `BN_num_bits`/`BN_bn2binpad`/`BN_cmp` | the same encodings | **none** |
| `bn_get_top` | `d.len()` (`bignum.rs:2230`) | `4` instead of the value's top | **none on `d`**: applied to the order (`key.rs:1473`, `backend.rs:688`), the group field/cardinality (`mult.rs`), and DSA `q`; never to the private scalar |
| generic `BIGNUM` arithmetic | `d.len()` in several helpers | not reached with the fixed-width `d` on the typed path; the generic fallback holds a normalised `BN_dup` copy | **none on the typed path** |
| `BN_is_one` | `d.len() == 1 && d[0] == 1` (`bignum.rs:1023`) | false for value 1 | **yes** |
| `BN_is_word` / `BN_abs_is_word` | `Vec` equality includes `len` (`bignum.rs:1039`) | false for a one-limb word | **yes** |
| `BN_get_word` | `d.len() > 1 → BN_ULONG_MAX` (`bignum.rs:1167`) | `ULONG_MAX` for a word-sized value | **yes** |

The last three are the authority's `top`-based tests (`a->top == 1`, `a->top > 1`)
ported unchanged. For a normalised value they agree with the value; for the
fixed-width key storage they do not. **Reachability:** the stored object is what
`EC_KEY_get0_private_key` returns. On the keygen and octet-import paths it is the
`BN_secure_new` scalar itself (the fixed width is established in place), so a
zero-top-limb value there is a `BN_FLG_SECURE` value; on `EC_KEY_set_private_key`
the copy is `BN_FLG_CONSTTIME`-flagged. A small scalar is therefore a reachable
input to all three predicates. This is **recorded as a deliberate consequence**
of the storage, with its consequence (a caller inspecting
`EC_KEY_get0_private_key` sees a different word-predicate answer for a
zero-top-limb scalar), not as a property to preserve. The named repair is to make
the three predicates compare the trimmed magnitude; it is not taken in this
batch because it is a separate public-`BN_*` change.
`the_fixed_width_storage_is_visible_to_the_length_based_word_predicates`
characterises the current answer so a future repair cannot land silently.

`BN_num_bits`, serialisation and comparison — the observables this batch is
required to preserve — are **unchanged**, and the test asserts all three.

#### 14.5.1 Post-fix — the four word predicates are value-based (2026-11-29)

The repair named above is **taken**. `BN_is_one`, `BN_is_word`, `BN_abs_is_word`
and `BN_get_word` now compare the trimmed magnitude; none reads `d.len()` as the
value's top.

| predicate | before | after |
|---|---|---|
| `BN_is_one` | `d.len() == 1 && d[0] == 1` | `limbs::is_word(&d, 1)` — low limb equals 1, every higher limb zero |
| `BN_is_word` | `d == limbs::from_u64(w)` (`Vec` equality includes `len`) | `limbs::is_word(&d, w)` |
| `BN_abs_is_word` | delegated to that length-sensitive test | delegates to the value-based `BN_is_word` (magnitude) |
| `BN_get_word` | `d.len() > 1 → ULONG_MAX`, else `d[0]` | `limbs::word_value(&d)` — `None` (`ULONG_MAX`) only when a higher limb is non-zero |

`limbs::is_word` and `limbs::word_value` sit next to `is_zero` in
`src/bn/limbs.rs`. Neither mutates the limbs, normalises the value, changes its
storage, nor assumes the no-trailing-zero invariant. A side effect is that
`BN_is_word` no longer allocates: the old body called `limbs::from_u64`, whose
one-limb allocation is now test-only.

**Neighbouring predicates — audited, none shares the defect, none changed:**

| predicate | reads | verdict |
|---|---|---|
| `BN_is_zero` | `limbs::is_zero` (every limb) | already value-based |
| `BN_is_negative` | the separate `neg` field; a zero magnitude never carries it | already value-based |
| `BN_is_odd` | `limbs::is_even`, the least significant limb | already value-based |
| `BN_is_bit_set` | `limbs::bit` indexes `n/64`; an absent limb is zero | already value-based |
| `BN_num_bits` | `limbs::bit_len`, `rposition` over non-zero limbs | already value-based |

**Constant-time consequence.** The old tests were O(1) reads of `d.len()` plus,
for `BN_is_word`, a length-sensitive slice comparison. The new tests visit every
limb up to the stored length: the loop bound is the slice's length (public
geometry for the fixed-width key scalar) and **no exit depends on a limb's
value** — `is_word` accumulates `low ^ w` and the OR of the higher limbs, and
`word_value` ORs every higher limb, both to the end. That is not a weaker
property than the old code for a normalised value: the old code revealed the
same top-limb position through `len`, which `BN_num_bits` already reports by
value. For the fixed-width scalar the old code revealed nothing because it
always answered "not one"/"not a word"/`ULONG_MAX`; the new code reveals only
what the answer itself and `BN_num_bits` already reveal. No secret-dependent
branch or early exit was introduced.

**Tests.** `bn::bignum::tests::the_word_predicates_compare_the_value_not_the_limb_count`
covers `d = 1`, `d = 2`, `d = 0xFFFFFFFFFFFFFFFF`, `d = 0` and a four-limb
canonical value. For each it builds a fixed-width representation
(`try_new_owned_fixed_top(..., 4)`, leading zero limbs) and a normalised one
(`new_owned`) and asserts: the same answer from both for `BN_is_zero`,
`BN_is_one`, `BN_is_word` over five probe words, `BN_abs_is_word` over the same,
`BN_get_word`, `BN_num_bits`, `BN_is_odd`, `BN_is_negative` and
`BN_is_bit_set(0/63/64/200)`; and the authority's answer for the value
(`get_word` word-or-sentinel, `is_one`, `is_zero`, `is_odd`, `num_bits`). The
characterisation test §14.5 named is renamed
`the_fixed_width_storage_is_invisible_to_the_word_predicates` and now asserts the
repaired answer through `EC_KEY_get0_private_key`.

**Mutation (demonstrated).** Each new assertion's mutation is the `top`-based
test it replaces (recorded on the test). Demonstrated: restore `BN_is_word`'s
`b.d == limbs::from_u64(w as Limb)` and run the test —

```text
thread '...the_word_predicates_compare_the_value_not_the_limb_count' panicked at
src/bn/bignum.rs:2665:21:
assertion `left == right` failed: is_word(1) on [1]
  left: 0
 right: 1
test result: FAILED. 0 passed; 1 failed; ...
```

Reverting restores the pass.

**Gate.** `cargo fmt --all -- --check` 0; `cargo clippy --all-targets -- -D
warnings` 0; focused `bn::` **203 passed / 0 failed / 2 ignored**, `ec::` **143
passed / 0 failed / 1 ignored**; full library **2650 passed / 0 failed / 56
ignored** (floor 2649; one test added, none removed or newly ignored).
`forensics/tools/frc_package.py --write` then `--check` exit 0 (884 files; the
root is the package's own content digest, so it is not restated here). The debug-`2` test build aborted against the 4 GiB `RLIMIT_DATA`
(recorded as incident `evidence/incidents/2026-11-29-3`); the counts above are
from the documented reduced recipe (`CARGO_PROFILE_TEST_DEBUG=0`,
`CARGO_INCREMENTAL=0`), which changes no `cfg(test)` code.

**`bn_get_top` consumers.** `bn_get_top` is unchanged and still answers
`d.len()`, so for a fixed-width scalar it answers `4`. No consumer is now
inconsistent with the repaired predicates: every `bn_get_top` call site reads
public geometry — the group order (`ec/key.rs`, `ec/backend.rs`), the group
field/cardinality (`ec/mult.rs`), DSA `q` (`dsa/ossl.rs`) and the intern bridges
(`bn/intern.rs`) — never the private scalar. A caller holding the key through
`EC_KEY_get0_private_key` can observe the stored width only through the
non-exported `bn_get_top`; the opaque type exposes no `top` field.

**Still divergent from the authority.** For non-negative values the repaired
predicates now agree with the authority. What remains is a *pre-existing*
sign-handling difference, unrelated to the representation and left unchanged
because this repair is scoped to the representation: this crate's `BN_is_one`
and `BN_is_word` ignore `neg`, where the authority's `BN_is_one` requires
`a->neg == 0` and its `BN_is_word` requires `!a->neg` for a non-zero word.
`BN_abs_is_word` and `BN_get_word` ignore the sign in both implementations. So
`BN_is_one(-1)` and `BN_is_word(-1, 1)` answer `1` here and `0` in the
authority, while the fixed-width and normalised representations still agree with
each other. Changing that would alter normalised-value behaviour, so it is
reported, not silently bundled into this repair.

### 14.6 The tests, and the demonstrated mutation

`the_sign_path_reads_the_key_owned_scalar_not_the_callers_bignum`
(`src/ec/ecdsa_ossl.rs`) uses a 32-byte scalar whose most significant limb is
zero (normalised width three, fixed width four) and asserts:

1. `EC_KEY_get0_private_key(ec)` is a **different pointer** from the caller's
   `BIGNUM`, with `d.len() == 4`;
2. `BN_num_bits`, `BN_bn2bin` and `BN_cmp` return the same value as the caller's
   object (the §14.5 value-based consumers);
3. two `ECDSA_do_sign_ex` calls with the **same** fixed `(kinv, r)`, one before
   and one after `BN_set_word(caller_d, 7)`, produce identical `r` and `s` and a
   signature that verifies under the original public key; the key's stored
   scalar still holds the imported value.

**Mutation (stated and demonstrated).** In `EC_KEY_set_private_key`, replace
`(*key).priv_key = tmp_key;` with
`(*key).priv_key = priv_key as *mut BigNum;` (retain the caller's object). Build
and run the exact test:

```text
cargo test --lib -- --test-threads=4 --exact \
  ec::ecdsa_ossl::tests::the_sign_path_reads_the_key_owned_scalar_not_the_callers_bignum

thread '...the_sign_path_reads_the_key_owned_scalar_not_the_callers_bignum' panicked at src/ec/ecdsa_ossl.rs:2873:13:
the key must own a distinct scalar, not the caller's object
test result: FAILED. 0 passed; 1 failed; ...
```

Reverting the line restores the pass. The test therefore detects the "the key
re-reads the caller's object" defect at the property it protects.

### 14.7 ctgrind populations (debug test binary `55bf28fd…`)

The same two cases as §13.5, rebuilt from the current tree, run under valgrind
3.19.0 with `--error-limit=no --track-origins=yes --num-callers=40 --xml=yes`:

| case | errors/contexts | innermost sites |
|---|---:|---|
| `ctgrind_ecdsa_sign_taints_nonce_and_key` | **17** | `normalise_branchless` ×8, `ecdsa_sign_setup` ×2, KDF closure ×1, `typed_base_mul_x` ×1, `Vec::set_len` precondition ×1, `offset_from_unsigned` precondition ×1, `min` ×1, `next<u64>` ×1, `is_zero` iterator ×1 |
| same, `CTGRIND_CONTROL=1` | **18** | the same, plus the deliberate test branch exactly once |
| `ctgrind_ecdsa_sign_ex_taints_nonce_inverse` | **7** | `normalise_branchless` ×4, `Vec::set_len` precondition ×1, `next<u64>` ×1, `is_zero` iterator ×1 |

All errors are `UninitCondition`; zero `UninitValue`. The counts are identical
to §13.5 (**17 / 18 / 7**), so **nothing moved**. The control adds exactly one
context, so the instrument still discriminates. `stage_limbs`,
`new_fixed_width_private`, `stage_private_scalar`, `adopts_scalar`,
`admit_private_scalar`, `private_scalar_kdf_input` and
`EC_KEY_set_private_key` appear in **none** of the three XMLs. That is consistent
with the source and with the address blind spot of §7: the import masked-index
address is not something memcheck reports; the disassembly in §14.4 is the
evidence for it. A quiet ctgrind run is not evidence that the import address is
constant, and it is not reported as one.

### 14.8 Gate and allocation differential

- `cargo fmt --all -- --check`: exit 0.
- `cargo clippy --all-targets -- -D warnings`: exit 0.
- focused `cargo test --lib -- --test-threads=4 ec::`: **143 passed / 0 failed / 1 ignored** (the ignored test is pre-existing).
- full `cargo test --lib -- --test-threads=4`: **2649 passed / 0 failed / 56 ignored**. The floor was 2647/0/56; the two additions are the tests in §14.6. No test was removed or newly ignored.
- **Allocation differential.** The production diff is doc comments only; the test
diff is inside `#[cfg(test)] mod tests`. No allocation site, `unsafe` block or
`repr(C)` layout changed, so no allocation site can have moved. The allocation
census and the every-allocation-failure tests pass in the full suite above. A
re-sweep of `ALLOC-FAILURE-DIFFERENTIAL.md` was therefore not required; this is
the "show it cannot have moved" branch of the requirement, not a skipped sweep.

### 14.9 Obligations not discharged

- **The import-time masked read is retained, not eliminated.** It executes once
  per key import, its load address varies with the caller's normalised length,
  and it is permitted only by the §3.8 scope decision. Design A was not taken.
- **One-time crate-owned ingress reads remain**: `establish_private_scalar_storage`
  at keygen/DHKEM/octet import stages a crate-produced normalised scalar with the
  same masked index. They are not per-signature and are not covered by §3.8's
  caller-known argument; recorded, not removed.
- **Caller-supplied `kinv`/`r` per signature** still use the masked `stage_limbs`
  read (§12.8). Not touched here.
- **`BN_is_one`/`BN_is_word`/`BN_get_word` diverge** for a zero-top-limb fixed-width
  scalar (§14.5). Recorded, with the named repair; not repaired here.
- **MECH-06** (`BN_bn2binpad(d)`'s `bit_len`) is unchanged on the generic nonce
  path.
- **A five-limb `d`** stays on the generic sequence and the pre-existing
  authority divergence (§3.7) remains.
- **No constant-time, cache, branch-predictor, speculation, EM or exploitability
  claim.** The debug ctgrind populations and one release companion are not a
  proof; the companion is not the shipped DSO.

---

## 15. Post-fix — the sign predicates and the `stage_limbs` classification (2026-11-29)

Appended after §14. Sections 1–14 are the historical record and are not edited;
this section completes the sign-handling divergence §14.5.1 recorded as open and
classifies every `stage_limbs` reader that is not the private scalar.

### 15.1 Identity

| | value |
|---|---|
| source | `staging` = `94d382bb` plus a working-tree change: `src/bn/bignum.rs` (three predicates, doc comments and one test) |
| authority | `forensics/authorities/prefix/openssl-3.6.4-production` (production prefix; probe `court/frc4/signpred/probe.c`) |
| companion | `court/frc4/mech01import/candidate/libcrypto.so.3` (unstripped), GNU build-id `f45a4791…`, the same binary §14.4 used. Item B adds no EC code, and `BN_is_one`/`BN_is_word`/`BN_abs_is_word` are not on the staging path, so this companion remains the correct subject for the staging reads. |
| debug test binary | `target/debug/deps/openssl_rs-443788bf4e67085a` (`CARGO_PROFILE_TEST_DEBUG=0`, `CARGO_INCREMENTAL=0`; debug info level does not change codegen) |
| ctgrind raw | `court/frc4/signpred/ctgrind/{sign,control,ex}.xml`; valgrind 3.19.0, `--error-limit=no --track-origins=yes --num-callers=40` |
| profile | debug test build at the court's 4 GiB cgroup cap and 4 GiB `RLIMIT_DATA`; no OOM |

### 15.2 The authority's exact sign answers

Measured, not read from the header (the authority's bodies agree):

```text
zero        num_bits=0 is_one=0 is_word(0)=1 is_word(1)=0 is_word(2)=0
            abs_is_word(0)=1 abs_is_word(1)=0 get_word=0   is_zero=1 is_negative=0
one         is_one=1 is_word(0)=0 is_word(1)=1 abs_is_word(0)=0 abs_is_word(1)=1 get_word=1
neg-one     is_one=0 is_word(0)=0 is_word(1)=0 abs_is_word(1)=1 get_word=1
two         is_one=0 is_word(2)=1 abs_is_word(2)=1 get_word=2
neg-two     is_one=0 is_word(2)=0 abs_is_word(2)=1 get_word=2
zero-then-set-neg   is_word(0)=1 is_negative=0   (BN_set_negative on zero is a no-op)
2^64 / (-2^64)      get_word=0xffffffffffffffff for both signs
```

So the authority's predicates are `BN_is_one = BN_abs_is_word(a,1) && !neg`,
`BN_is_word = BN_abs_is_word(a,w) && (!w || !neg)`, `BN_abs_is_word` with **no**
sign term, and `BN_get_word` with **no** sign term. `BN_set_negative` cannot
install `neg` on a zero magnitude, and every crate writer either clears `neg`
for zero (`store`, `BN_zero_ex`, `BN_set_word`, `BN_clear_bit`) or guards on a
non-empty magnitude (`BN_set_negative`, the byte decoders). `-0` is therefore
not constructible through either API; `BN_is_word(-0, 0)` is nevertheless pinned
because the authority's `!w` arm ignores the sign.

### 15.3 Predicate changes (`src/bn/bignum.rs`)

| predicate | before §15 | after §15 |
|---|---|---|
| `BN_is_one` | `limbs::is_word(&d, 1)` | `limbs::is_word(&d, 1) && b.neg == 0` |
| `BN_is_word` | `limbs::is_word(&d, w)` | `limbs::is_word(&d, w) && (w == 0 \|\| b.neg == 0)` |
| `BN_abs_is_word` | delegated to the sign-blind `BN_is_word` | its own `limbs::is_word(&d, w)`, no sign term |
| `BN_get_word` | `limbs::word_value(&d)` | unchanged — already sign-blind, and the authority is too |

`BN_abs_is_word` no longer delegates: after `BN_is_word` gains the sign rule the
delegation would have made `abs_is_word(-1, 1)` answer 0. The value-based
behaviour for non-negative values (the §14.5.1 repair) is unchanged.

The test `the_word_predicates_apply_the_authority_sign_rule` pins every row
above, including the fixed-width `[1, 0, 0, 0]` with `neg = 1` and a two-limb
negative value. **Mutation demonstrated:** removing `&& b.neg == 0` from
`BN_is_one` makes the test fail with
`assertion left == right failed: authority: is_one(-1) == 0  left: 1 right: 0`;
restoring it passes.

### 15.4 Which `stage_limbs` readers carry a secret

The full classification is `LEAKAGE-MODEL.md` §3.9. In short, `m` is public and
`r` is pending output, so neither is a `SECRET_DATA` read; the private scalar is
read at fixed offsets by `stage_private_scalar`; and the secrets that can reach
`stage_limbs` are `kinv` and the mixed-arm nonce `k`.

* **Fully typed nonce arm** (the shipped arm for every group `admits`): `k`,
  `k⁻¹` and `r` are `P256Scalar`s and are never staged. `try_sign_scalar_typed`
  stages only `m`. This is the B1/B2/B3 end state.
* **`adopt_typed_nonce` (`k`)**: latent. It runs only if `typed_nonce_admits` is
  false while `admits` is true. The standard P-256 method supplies `mul = None`
  and `field_inverse_mod_ord = None`, and `default_kernel_id()` is the constant
  `Mont`, so `typed_private` is `Some` and this function is not called. It is
  recorded open, not claimed eliminated.
* **Deterministic entry (`kinv`)**: reachable, and a per-signature crate-produced
  secret read. `ossl_ecdsa_deterministic_sign` draws the nonce with a NULL typed
  hand-off and re-enters through `ECDSA_do_sign_ex`, so `try_sign_scalar` stages
  its crate-produced `kinv`. The provider selects this branch for any
  `nonce_type != 0` (`src/provider/ecdsa_sig.rs`), the parameter is not
  range-checked, and only `nonce_type == 1` is refused inside setup (D333), so
  `nonce_type ∉ {0,1}` reaches the sign on the standard group. §3.8 condition 1
  fails (the crate produced the value), so it is not admissible. It is **open**,
  not eliminated: re-staging a normalised `BIGNUM` at fixed width would read the
  very normalised length being closed (or read uninitialised spare capacity);
  producing it typed requires threading the typed hand-off across the setup/sign
  boundary, and doing that through the internal `ossl_ecdsa_simple_sign_sig`
  would (a) feed setup the *truncated* digest where the deterministic entry must
  feed the original `dlen` (a different nonce for digests wider than the order)
  and (b) turn `s == 0` from the authority's `NEED_NEW_SETUP_VALUES` refusal into
  a redraw. Both are observable behaviour changes, so this is a structural batch,
  not a fixed-width staging change.
* **Public fast path (`ECDSA_sign_setup` → `ECDSA_do_sign_ex` with `kinv`)**: the
  same read without the internal re-entry. The `kinv` value is crate-produced,
  but it crosses the ABI as a caller-owned `const` object and is read back once
  per signature. §3.8 condition 1 holds; condition 2 fails (a per-signature
  operand is not one-time). It remains **open** and cannot be eliminated
  without mutating the caller's object or reading uninitialised spare capacity.
* **`r`**: staged, but it is the published component before the ABI return; its
  variable length is the MECH-01 length observation (§5.3), not a new
  secret-value channel. MECH-01 stays open.

No read was reclassified to make the interior look cleaner; the newly identified
reachable arm is added to the open set in §15.8.

### 15.5 Disassembly of the staging path (companion `f45a4791…`)

`stage_limbs` is a standalone symbol at `0x3dbf30` and is inlined into several
callers. `%rcx` (or `%esi+0x10`) is the operand's normalised limb count. Each of
the four loads visits an already-initialised limb; limbs 1–3 select index `i`
when present and index `0` when absent, so the **address depends on the length**.
There is no index register derived from a limb's *value*.

```text
stage_limbs @ 0x3dbf30 (and the same body inlined into try_sign_scalar,
                        try_sign_scalar_with_typed_inverse, adopt_typed_nonce)
  3dbf6b  and  rdx, QWORD PTR [rax]        ; limb 0 @ base+0,  no index, CONSTANT
  3dbf9c  and  r8,  QWORD PTR [rax+r9*8]   ; limb 1 @ base+8*r9,  r9 = (n>=2)?1:0  VARIES
  3dbfcf  and  r9,  QWORD PTR [rax+r10*8]  ; limb 2 @ base+8*r10, r10 = (n>=3)?2:0 VARIES
  3dc002  and  r10, QWORD PTR [rax+r11*8]  ; limb 3 @ base+8*r11, r11 = (n==4)?3:0 VARIES
```

The index registers are formed by `cmp`/`setae`/`sete`/`neg`/`and` on `%rcx`
(e.g. adopt_typed_nonce `0x3decde` `cmp rcx,0x2` / `setae sil`; `0x3ded40`
`cmp rcx,0x4` / `sete r8b`). The `cmp <index>,rcx` / `jae` pair skips a load only
for a zero-length magnitude; for 1–4 significant limbs all four loads execute,
so the instruction count is constant over that range and the address is not.

| function | operand(s) staged | loads | addressing mode | index varies with a secret? |
|---|---|---|---|---|
| `stage_limbs` | any | 4 | base, base+8·r9, base+8·r10, base+8·r11 | yes for limbs 1–3, with the operand's length |
| `try_sign_scalar` @ `0x3dd0c0` | `r` (inlined), `kinv` (`call stage_limbs` @ `0x3dd4bd`), `m` (`call import_scalar` @ `0x3dd5bd`) | 3 masked + 2 callees | `[rax]`, `[rax+r8*8]`, `[rax+r9*8]`, `[rax+r10*8]` | `r`/`m`: secret-independent (public/pending output); `kinv`: yes |
| `try_sign_scalar_with_typed_inverse` @ `0x3e0fa0` | `r` (inlined), `m` (`call stage_limbs` @ `0x3e136a`) | 3 masked + 1 callee | same | `r`: pending output; `m`: public |
| `try_sign_scalar_typed` @ `0x3dfbc0` | `m` only (two arms: inlined or `call stage_limbs` @ `0x3dfd7d`) | 3 masked | same | `m`: public |
| `adopt_typed_nonce` @ `0x3dec50` | `k` (inlined) | 4 | same | yes if reached (latent) |
| `try_sign_scalar*` — private scalar | `d` (inlined `stage_private_scalar`) | 2 | `movups xmm0,[rax]`, `movups xmm0,[rax+0x10]` @ `0x3dd378`,`0x3dd383` (and `0x3e1222`,`0x3e122d`; `0x3dfc99`,`0x3dfca0`) | **no** — fixed displacements 0 and 0x10 |

The private-scalar side of the same functions contains **no** `(%base,%index,8)`
form, which is the §14.4 result and is unchanged here.

### 15.6 ctgrind populations (debug test binary, rebuilt)

Same two cases as §14.7, rebuilt from the current tree:

| case | errors | result |
|---|---:|---|
| `ctgrind_ecdsa_sign_taints_nonce_and_key` | 17 | identical site list to §14.7 (`normalise_branchless` ×8, `ecdsa_sign_setup` ×2, KDF closure ×1, `typed_base_mul_x` ×1, `Vec::set_len` ×1, `offset_from_unsigned` ×1, `min` ×1, `next<u64>` ×1, `is_zero` iterator ×1) |
| same, `CTGRIND_CONTROL=1` | 18 | the same plus the deliberate test branch exactly once |
| `ctgrind_ecdsa_sign_ex_taints_nonce_inverse` | 7 | `normalise_branchless` ×4, `Vec::set_len` ×1, `next<u64>` ×1, `is_zero` iterator ×1 |

Counts are **17 / 18 / 7**, identical to §14.7, so **nothing moved**; the control
still fires and adds exactly one context. `stage_limbs`, `import_scalar`,
`adopt_typed_nonce`, `try_sign_scalar*` and `try_sign_scalar_typed` appear in
none of the three XMLs — consistent with the memcheck address blind spot of
§7.5: the staging address channel is not something memcheck reports, and the
disassembly in §15.5 is the evidence for it. A quiet ctgrind run is not evidence
that the staging address is constant.

### 15.7 Gate

- `cargo fmt --all -- --check`: exit 0.
- `cargo clippy --all-targets -- -D warnings`: exit 0.
- focused `cargo test --lib bn::`: **204 passed / 0 failed / 2 ignored** (203
  before; the addition is the new sign test).
- focused `cargo test --lib ec::`: **143 passed / 0 failed / 1 ignored** (the
  ignored test is pre-existing).
- full `cargo test --lib -- --test-threads=4`: **2651 passed / 0 failed / 56
  ignored** (floor 2650; one test added, none removed or newly ignored).

### 15.8 Obligations not discharged

- **The reachable caller-supplied `kinv` read is retained, not eliminated.** It
  is the §12.8 external-operand obligation; §3.8 does not admit it (condition 2
  fails) and it cannot be staged at fixed width without UB or a caller-contract
  change (AGENTS.md §2, `MECH01-DESIGN.md` §6).
- **Newly identified, reachable: the deterministic entry's crate-produced
  `kinv`** (§15.4). Reached for `nonce_type ∉ {0,1}` via the provider's
  nonce-type parameter; recorded open, not reclassified as permissible. Its
  elimination is structural (digest-length and `s == 0` semantics), as §15.4
  states.
- **Newly identified, latent: `adopt_typed_nonce`'s staged nonce `k`** for a
  group or kernel that fails `typed_nonce_admits` while passing `admits`
  (§15.4). Recorded open; eliminating it would need a representation change to
  the shared nonce draw (also used by DSA) or a typed-hand-off threading across
  the setup/sign boundary, each a separate batch.
- **`r`'s length observation** remains MECH-01 (`§5.3`), not repaired here.
- **`BN_get_word` on a zero-top-limb fixed-width value** still answers the value
  rather than the authority's `top`-based sentinel; that is the §14.5.1
  value-based divergence, unchanged and intentional.
- **No constant-time, cache, branch-predictor, speculation, EM or exploitability
  claim.** The debug ctgrind populations and the §14 companion are not a proof;
  item B's newly identified arms are not measured at all.

---

## 16. Post-fix — MECH-01 fixed-width publication tested, the mixed nonce arm removed, and caller `kinv` adjudicated (2026-11-30)

Appended after §15. Sections 1–15 are the historical record and are not edited;
this section supersedes §15.8 only for the items it names.

### 16.1 Identity

| | value |
|---|---|
| source | `staging` = `e369f05e` plus this batch's working-tree change: `src/ec/ecdsa_ossl.rs`, `src/ec/p256/fixed_base.rs` (mixed nonce adoption removed; one test rewritten) |
| authority | `forensics/authorities/prefix/openssl-3.6.4-production` (unchanged; no authority measurement is newly claimed) |
| companion | `court/frc4/item3/candidate/libcrypto.so.3` (unstripped), GNU build-id `a80456dafcf6f5df694765b1d2781462ee47f05b`, sha256 `96ac2f8a…`; stripped `59066b97…`; release, `CARGO_PROFILE_RELEASE_DEBUG=2`, remapped source `/build/src` |
| debug test binary | `target/debug/deps/openssl_rs-443788bf4e67085a` (`CARGO_PROFILE_TEST_DEBUG=0`, `CARGO_INCREMENTAL=0`) |
| ctgrind raw | `court/frc4/signpred/ctgrind-item3/{sign,control,ex}.xml`; valgrind 3.19.0, `--error-limit=no --track-origins=yes --num-callers=40` |
| profile | debug test build and release companion at the court's 4 GiB cgroup cap and 4 GiB `RLIMIT_DATA`; release sampled peak **3,451,359,232 B (3.21 GiB)**, cgroup `memory.peak` remained `4,294,967,296` (the cap), `memory.events` `oom=2 oom_kill=2` unchanged. See the incident in §16.9. |

### 16.2 Item (i) — MECH-01 fixed-width publication is **not** observationally identical; not adopted

The question was whether publishing `r` and `s` at fixed width (so that
`store_coordinate` installs no value-derived `Vec::len` before the value is
irrevocably output) is invisible through the public API, now that `BN_num_bits`
is value-based and the word predicates compare the value.

**It is not.** A temporary `#[cfg(test)]` probe (run from a working tree that was
reverted after the measurement) constructed a normalised value and the same
value padded to four limbs (`[v,0,0,0]`) and compared every public operation it
exercised. Predicates (`BN_is_zero`/`is_one`/`is_word`/`abs_is_word`/`is_odd`/
`is_negative`/`is_bit_set`/`get_word`), `BN_num_bits`, `BN_cmp`/`BN_ucmp`,
`BN_bn2bin`/`BN_bn2binpad`/`BN_bn2mpi`/`BN_bn2hex`/`BN_bn2dec`, `BN_add`,
`BN_sub`, `BN_mul`, `BN_lshift`/`BN_rshift`, `BN_add_word`/`BN_sub_word`/
`BN_mul_word`/`BN_div_word`/`BN_mod_word`, `BN_gcd` and `BN_mod_inverse`
agreed. The observed mismatches (reproduced from the probe, with the large limb
vectors elided):

```text
one-limb(5) div_as_divisor: normal=1:q=[...]/0:r=[2]/0 fixed=0:q=[]/0:r=[]/0
one-limb(5) nnmod_as_m:     normal=1:[2]/0              fixed=0:[]/0
one-limb(5) mod_exp_as_m:   normal=1:[]/0               fixed=0:[]/0
one-limb(5) mod_add_as_m:   normal=1:[2]/0              fixed=0:[...]/0
one-limb(5) mod_sub_as_m:   normal=1:[2]/0              fixed=0:[...]/0
one-limb(5) mod_mul_as_m:   normal=1:[]/0               fixed=0:[...]/0
one-limb(5) mod_sqr_as_m:   normal=1:[]/0               fixed=0:[100]/0
one-limb(5) mask_bits:      normal=0:[5]/0              fixed=1:[5]/0
two-limb    div_as_divisor: normal=1:q=[...]/0:r=[...]/0 fixed=0:q=[]/0:r=[]/0
two-limb    nnmod_as_m:     normal=1:[...]/0           fixed=0:[]/0
three-limb  div_as_divisor: normal=1:q=[1]/0:r=[...]/0 fixed=0:q=[]/0:r=[]/0
zero        mask_bits:      normal=0:[]/0              fixed=1:[]/0
```

A `guard_ffi` panic was observed inside the fixed-width division: `attempt to
shift left with overflow` at `src/bn/limbs.rs:892` (`un[k] = (l << shift) | back`
with `shift == 64`); `guard_ffi` caught it and returned the documented failure
value `0` to the caller. `divide_fallible` assumes the divisor's top limb is
non-zero so that the D1 normalisation shift is at most 63; a fixed-width
leading-zero top limb violates that, and `a.len().checked_sub(n)` can also
underflow.

**Conclusion: `PROHIBITED_OPEN`, not repaired.** The fixed-width publication
would move the top-limb-zero observation into a functional failure of public
arithmetic, in the same rare event. The disagreeing operations are `BN_div`
(as divisor), `BN_nnmod` (as modulus), `BN_mod_add`/`BN_mod_sub`/`BN_mod_mul`/
`BN_mod_sqr` (as modulus), `BN_mod_exp` (as modulus) and `BN_mask_bits`
(return code). Families not exercised by the probe (primality, GF(2^m), the
NIST reductions, `BN_kronecker`, `BN_mod_sqrt`, `BN_mod_lshift*`, the
signed/native encoders) are **NOT_RUN**; they do not change the conclusion
because a disagreement is already established.

**Pre-existing consequence, recorded.** The private scalar is already stored
fixed-width (`d.len() == LIMBS`), and `EC_KEY_get0_private_key` returns that
object. An application that passes it as the divisor/modulus to the operations
above hits the same failure when `d`'s top limb is zero (`~2^-64` for a
generated key; deterministic for a caller-set small `d`). The signing interior
does not call these entry points on `d`, so this is a public-API behaviour
defect, not a signing failure. It is **not** repaired in this batch.

A sound repair is either to make the division path value-based for a
leading-zero divisor (generic arithmetic; also removes the `d` consequence) or
to keep `r`/`s` fixed-width only while pending and install the length after the
output is irrevocably committed. Neither is attempted here.

### 16.3 Item (ii) — the mixed `adopt_typed_nonce` arm is eliminated

`adopt_typed_nonce` staged a crate-drawn nonce `k` through `import_scalar` →
`stage_limbs`, a secret-length index. It was recorded latent in §15.4. The arm
is now **removed**, by the reachability argument in `LEAKAGE-MODEL.md` §3.9.1:

- it ran only when `want_typed && !typed_nonce_admits(group)`;
- its own gates returned before staging for `!admits`, a method inverse, or a
  null Montgomery context;
- after those gates the only remaining refusal was `mul.is_some()` (the
  non-Montgomery kernel is test-only), and it then returned `r = None`;
- the caller consumed the adoption only when `r().is_some()`, so a `None` only
  meant the unchanged generic `EC_POINT_mul` → `BN_nnmod` sequence ran.

The adoption was reachable but **observationally inert**: its only effect was
the staging read itself. Deleting it is therefore behaviour-preserving, and it
removes the only production call that reached `stage_limbs(k)`. The function and
its call site are gone from `src/ec/p256/fixed_base.rs` and
`src/ec/ecdsa_ossl.rs`; the `typed_accepted`/`attempt` control flow goes with it.

Two tests changed, not to hide the removal:

- `the_typed_k_times_g_x_matches_the_generic_path` now builds the nonce as a
  `P256Scalar` (`from_be_bytes_admitted`) and calls `typed_base_mul_x`, so the
  comb-vs-generic equality check is retained without a `BIGNUM` adoption.
- the method-provided-`mul` test now asserts that **no** typed nonce is adopted
  (`typed_nonce_count` unchanged), which is the stronger statement the removal
  makes true.

`try_inverse_order` is a different, pre-existing reader and is not touched; see
§16.8.

One consequence, recorded rather than silently left: `TypedNonce` now has no
constructor that sets `r = None`, so `TypedSetup::r()` is always `Some` and the
`try_sign_scalar_with_typed_inverse` arm of the signing match is no longer
reachable from production. It is retained because its operands are the typed
`kinv` and the pending/published `r` (no secret-length `kinv` read) and its
characterisation tests call it directly; deleting it is a separate cleanup, not
part of this elimination.

### 16.4 ctgrind populations (debug test binary)

Same two cases and control as §15.6, rebuilt from the current tree:

| case | errors | result |
|---|---:|---|
| `ctgrind_ecdsa_sign_taints_nonce_and_key` | 17 | identical function set to §15.6 |
| same, `CTGRIND_CONTROL=1` | 18 | the same plus the deliberate test branch exactly once |
| `ctgrind_ecdsa_sign_ex_taints_nonce_inverse` | 7 | `normalise_branchless` ×4, `Vec::set_len` ×1, `next<u64>` ×1, `is_zero` iterator ×1 |

Counts are **17 / 18 / 7**, identical to §15.6; nothing moved and the control
still fires. `stage_limbs`, `adopt_typed_nonce`, `try_sign_scalar*` and
`try_sign_scalar_typed` appear in none of the three XMLs, consistent with the
memcheck address blind spot of §7.5. The disassembly below is the evidence for
the address channel.

### 16.5 Disassembly of the changed setup (companion `a80456da…`)

`adopt_typed_nonce` is **absent** from `.symtab`. `ecdsa_sign_setup`
(`0x1c35c0`, 1023 lines) contains:

- no `call` to `stage_limbs`, `adopt_typed_nonce`, `try_inverse_order` or an
  indirect equivalent for the removed path;
- `30` occurrences of the `(base,index,8)` addressing form, and **every one is a
  zero-fill store** (`movq $0x0,(%rcx,%rsi,8)` and its unrolled neighbours, or
  `lea (%rcx,%rsi,8)`): compiler-generated allocation/zeroing loops whose index
  is the buffer position (`%rsi`/`%rdx` incremented by 8 or 1), not a limb value
  or a secret-derived length;
- zero non-store masked-index operations. The former `and (%rax,%r9,8)` in the
  inlined adoption is gone.

The remaining calls from the setup are `adopts_scalar`, `admits`,
`admit_private_scalar`, `private_scalar_kdf_input`, `draw_typed_nonce`,
`typed_base_mul_x`, `declassify_coordinate`, `ossl_bn_is_word_fixed_top`, the two
nonce draws, `BN_nnmod`, `BN_set_bit`, `BN_num_bits`, `setup_err` and
`raise_site`. The private-scalar readers are the fixed-offset
`stage_private_scalar` (inside the called functions), unchanged from §14.4.

`stage_limbs` remains a symbol (`0x235f60`) because `try_sign_scalar` still
stages `r`, `kinv` and `m`; that ingress is unchanged and remains the §3.9/§3.10
classification.

### 16.6 Allocation statement

No signing-entry allocation moved. The removed call staged `k` into a stack
`SecretLimbs4` (`stage_limbs` performs no heap allocation) and produced no
consumed typed value; on the shipped path the function was not called at all.
The typed draw path (`draw_typed_nonce`, `typed_base_mul_x`, `sign_adopted`) is
untouched. An allocation sweep is therefore not required; the statement is the
reason it cannot have moved.

### 16.7 Gate

- `cargo fmt --all -- --check`: exit 0.
- `cargo clippy --all-targets -- -D warnings`: exit 0 (`CARGO_PROFILE_DEV_DEBUG=0
  CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0`, the OOM-reduced profile).
- focused `cargo test --lib bn::`: **204 passed / 0 failed / 2 ignored**.
- focused `cargo test --lib ec::`: **143 passed / 0 failed / 1 ignored**.
- full `cargo test --lib -- --test-threads=4`: **2651 passed / 0 failed / 56
  ignored** (floor 2651; no test removed or newly ignored).

### 16.8 Obligations not discharged

- **MECH-01 (`r`'s pre-publication length) remains `PROHIBITED_OPEN`.** §16.2
  establishes that the fixed-width publication repair is not observationally
  identical through the public API; the deferred-publication alternative is
  named but not implemented.
- **The pre-existing fixed-width-private-scalar arithmetic consequence** (§16.2):
  `EC_KEY_get0_private_key`'s object can fail as a divisor/modulus in
  `BN_div`/`BN_mod_*`/`BN_mask_bits` when its top limb is zero. Not repaired.
- **The caller-supplied `kinv` address read** (§3.10, §15.8): retained open; the
  §3.8 analogy fails.
- **The deterministic entry's crate-produced `kinv`** (§15.4): retained open; its
  elimination is structural.
- **`try_inverse_order`** (`src/ec/p256/fixed_base.rs`): the generic order
  inverse copies `operand.d.len()` limbs into an `ordinary` array, a
  length-dependent read of a secret `k` on the non-adopted arm (five-limb `d`,
  or a group whose typed inverse is refused). It is **not** a `stage_limbs`
  reader and was outside this batch; newly recorded, not repaired.
- **`BN_get_word` value-based divergence** (§14.5.1): unchanged.
- **No constant-time, cache, branch-predictor, speculation, EM or exploitability
  claim.** The disassembly and ctgrind populations are not a timing measurement.

### 16.9 Item (iii) — caller-supplied `kinv` on `ECDSA_do_sign_ex`: the exception does not hold

The full analysis is `LEAKAGE-MODEL.md` §3.10. In short: the value is the
caller's (condition 1 of §3.8 holds), but §3.8's conditions 2 (one-time) and 3
(no per-signature read of the caller's variable-length object) fail, and the
observer of the address channel is a co-resident party, not necessarily the
caller. Same-process/same-domain caller knowledge is not same-domain *observer*
knowledge. The argument therefore does **not** support the same exception; the
read stays `PROHIBITED_OPEN` as the named external-operand address obligation.
It would not have covered a library-generated secret in any case (the
deterministic entry's `kinv`).

### 16.10 Memory incident

The temporary probe's first build used the default test profile (`debug=2`,
incremental on) and was killed by `rustc-LLVM ERROR: out of memory` (SIGABRT) at
the 4 GiB cap; `memory.peak` reached `4,294,967,296` and `memory.events` stayed
`oom=2 oom_kill=2` (the per-process bound preceded the cgroup OOM counter).
§24.6 receipt: `evidence/incidents/2026-11-30-1/RECEIPT.md`. The unit was
reduced to `CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0` and was not retried
at the failing size.

## 17. Post-fix — value-based division and fixed-width `r`/`s` publication (2026-11-30)

Appended after §16. Sections 1–16 are the historical record and are not edited.
This section supersedes §16.2's "not repaired" conclusion and the first two
bullets of §16.8 only where it says so.

### 17.1 Identity

| | value |
|---|---|
| source | `staging` = `3d33b301` plus this batch's working tree: `src/bn/limbs.rs`, `src/bn/arith.rs` (value-based division and reduction), `src/ec/smpl.rs`, `src/ec/ecdsa_ossl.rs`, `src/ec/p256/fixed_base.rs` (fixed-width publication) |
| authority | `forensics/authorities/prefix/openssl-3.6.4-production` (unchanged; no authority measurement is newly claimed) |
| debug test binary | `target/debug/deps/openssl_rs-443788bf4e67085a` (`CARGO_PROFILE_TEST_DEBUG=0`, `CARGO_INCREMENTAL=0`), built in `openssl-rs-court-tools:1` |
| ctgrind | `evidence/frc3/ctgrind-pre/{sign,control,ex}.xml` and `evidence/frc3/ctgrind-post/{sign,control,ex}.xml`; valgrind 3.19.0, `--error-limit=no --track-origins=yes --num-callers=40` |
| enumeration | `evidence/frc3/FIXED-WIDTH-ENUMERATION.txt` |

### 17.2 Stage 1 — division and reduction read the divisor/modulus by value

`limbs::significant_len` answers the position of the highest non-zero limb plus
one (zero for an all-zero value). `divide_fallible` now derives the divisor's
length from it and divides by `b[..blen]`; the caller's object is neither
mutated nor normalised. For a normalised divisor `blen == b.len()`, so every
allocation, loop bound and result on the ordinary path is unchanged. A zero
divisor (including a fixed-width `[0, 0, 0, 0]`) now answers `None` instead of
reaching a `shift == 64` left shift or an `a.len() - n` underflow.

Operations repaired or made value-based, and their entry points:

- `BN_div`, `BN_nnmod`, and through them `BN_mod_add`, `BN_mod_sub`,
  `BN_mod_mul`, `BN_mod_sqr`, `BN_mod_lshift`, `BN_mod_lshift1`, and the
  non-Montgomery `BN_mod_exp` / `BN_mod_exp_simple` (`rem_fallible`,
  `divide_fallible`, `mod_exp_core`).
- `BN_mask_bits` compares `n / 64` against `significant_len(&d)` instead of the
  stored length.
- `rem_fallible`'s one-limb shortcut and `divide_fallible`'s one-limb arm use
  the value length; the discarded quotient in the remainder-only arm is released
  through `SecretLimbs`, matching the existing cleansed path.
- `limbs::mod_inverse` treats `|m| == 1` and `|m| == 0` by value; `mod_exp_core`'s
  zero-exponent `|m| == 1` case and zero-modulus case are value-based, as are
  `ladder_geometry` and the constant-time policy's zero-modulus check.
- `BN_mod_sqrt`'s `|p| == 1` / `|p| == 2` predicates are value-based.

Inspected and **not** changed because they are already value-correct or outside
the assumption:

- `div_rem_ct_fallible` (the `BN_FLG_CONSTTIME` division): already indexes by
  `get(j).unwrap_or(0)` and trims at the end, so a leading-zero divisor is
  handled; the new test checks it against the value-based result.
- `BN_mod_add_quick`, `BN_mod_sub_quick`, `BN_mod_lshift*_quick`: use
  `limbs::cmp`/`bit_len` (value-based); their documented `a, b < m` domain has no
  admissible nonzero operand for a zero modulus.
- `BN_mod_word`/`BN_div_word`: the divisor is a word, not a `BIGNUM`.
- `BN_mod_exp_mont*`/`BN_MONT_CTX_set`: the Montgomery radix `R = 2^(64*len)` is
  internally consistent with the stored width, and a leading-zero modulus is
  mathematically valid for REDC; not exercised by the enumeration (NOT_RUN).
- `BN_mod_inverse_consttime`: fixed-width modulus not exhaustively exercised
  (NOT_RUN); the public variable-time dispatch was repaired.
- `BN_reciprocal`, the primality tests and the GF(2^m) family: not inspected in
  this batch (NOT_RUN).

**Timing property, stated and not worsened.** `divide_fallible` is a
variable-time algorithm already: it branches on the divisor's top-limb
`leading_zeros`, on the D3 quotient estimate and on the D6 add-back.
`significant_len` adds a scan of the divisor's leading zero limbs. On a
normalised divisor it examines exactly the top limb, which the existing
`leading_zeros` already examines; on a fixed-width divisor it reveals the
whole-limb zero count, the same class of top-limb information the (formerly
overflowing) `leading_zeros` read would have used. No new secret datum reaches
control flow, and the constant-time `div_rem_ct_fallible` is unchanged. The
signing path does not call this division on `d`; its `BN_nnmod` reduces the
public digest modulo the public order, both normalised, so `blen == b.len()` and
its allocations are unchanged.

### 17.3 The enumeration is clean

The previous batch's probe is now a permanent test,
`bn::arith::tests::fixed_width_operands_agree_with_normalised_across_the_public_surface`,
and its transcript is `evidence/frc3/FIXED-WIDTH-ENUMERATION.txt`. For each of
zero, one-, two- and three-limb values it compares the normalised object and the
same value stored at four limbs across: `BN_is_zero`/`is_one`/`is_word`/
`abs_is_word`/`is_odd`/`is_negative`/`is_bit_set`, `BN_num_bits`, `BN_cmp`/
`BN_ucmp`, `BN_bn2hex`/`BN_bn2dec`/`BN_bn2binpad`/`BN_bn2mpi`, `BN_add`/`BN_sub`/
`BN_mul`/`BN_sqr`, the word operations, `BN_lshift`/`BN_rshift`, `BN_gcd`,
`BN_mod_inverse`, `BN_div` (two dividends), `BN_nnmod` (positive and negative
dividend), `BN_mod_add`/`BN_mod_sub`/`BN_mod_mul`/`BN_mod_sqr`,
`BN_mod_exp` (exponent 3 and 0), `BN_mod_lshift1`, the `_quick` variants within
their domain, `BN_mask_bits`, and `BN_mod_sqrt` for the prime moduli 5 and 7.
Every operation now agrees. The operations that disagreed in §16.2 — `BN_div`,
`BN_nnmod`, `BN_mod_add/sub/mul/sqr`, `BN_mod_exp` and `BN_mask_bits` — are in
that list.

### 17.4 Stage 2 — fixed-width publication of `r` and `s`

Because the enumeration is clean, the MECH-01 pre-publication length is removed
on the typed signing path. `smpl::store_coordinate_fixed` writes the engine's
whole four-limb `Canonical4` and installs the public constant length 4 without a
value-derived `Vec::len`; it inspects no limb. `declassify_coordinate_fixed` is
its typed entry. `ecdsa_sign_setup` publishes `r` through it and
`sign_adopted` publishes `s` through it. `store_coordinate` (trimming) remains
for the projective/intermediate coordinate write-backs and for
`try_inverse_order`'s `kinv`, which are not the `r`/`s` publication.

The returned components are the same magnitude the normalised form has; the
enumeration above is the evidence that the public arithmetic and encoders treat
the two representations identically. A new test,
`ec::smpl::tests::fixed_width_publication_keeps_the_width_and_the_value`, pins
the mechanism (a four-limb source yields `d.len() == 4`, and the value/encodings
are unchanged), with its mutation stated: replacing it with the trimming
`store_coordinate` restores length 1 for the value 1.

### 17.5 ctgrind delta (debug test binary)

Same two cases and control as §16.4, measured on the stage-1 tree (before) and
the final tree (after), same binary path. Counts are the memcheck
`UninitCondition` errors; the harness' `Leak_PossiblyLost` entries are excluded
from both columns (they are the test harness' own retained allocations and are
not secret contexts).

| case | before | after | `normalise_branchless` frames (before → after) |
|---|---:|---:|---|
| `ctgrind_ecdsa_sign_taints_nonce_and_key` | 17 | 5 | 9 → 0 |
| same, `CTGRIND_CONTROL=1` | 18 | 6 | 9 → 0 |
| `ctgrind_ecdsa_sign_ex_taints_nonce_inverse` | 7 | 1 | 5 → 0 |

The control adds exactly one error in both columns (17→18 and 5→6), so the
instrument still fires. The debug-only `Vec::set_len` contexts also fall from
2 to 0 in each population. The contexts that **remain** are the nonce-KDF
candidate (`ossl_bn_gen_dsa_nonce_fixed_top_be32`), two in `ecdsa_sign_setup`,
one in `typed_base_mul_x`, and the `BN_is_zero(s)` iterator short-circuit — the
same set §16/§15 classified, with no `normalise_branchless` and no `set_len`
context left. They are not evidence of a length channel through `store_coordinate`.

### 17.6 Allocation statement

No signing-entry allocation moved. `store_coordinate_fixed` has exactly
`store_coordinate`'s allocation structure: `reserve_cleansed` only when
`capacity < src.len()`, then `extend_from_slice(src)`. The removed
`normalise_branchless` allocates nothing. For `r`, the destination was
pre-grown with `BN_set_bit(r, order_bits)`, so no reserve runs under either
form; for `s`, `BN_new`'s capacity is zero, so both forms reserve exactly four
limbs. Count, size and order are identical; a sweep is therefore not required.

### 17.7 Gate

- `cargo fmt --all -- --check`: exit 0.
- `cargo clippy --all-targets -- -D warnings`: exit 0
  (`CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0`,
  the OOM-reduced profile).
- focused `cargo test --lib bn::`: **207 passed / 0 failed / 2 ignored**.
- focused `cargo test --lib ec::`: **144 passed / 0 failed / 1 ignored**.
- full `cargo test --lib -- --test-threads=4`: **2655 passed / 0 failed / 56
  ignored** (floor 2651 + this batch's four new tests; none removed or newly
  ignored).

### 17.8 Obligations not discharged

- **MECH-01's typed `r` and `s` pre-publication length is removed**, by the
  ctgrind result in §17.5 (no `normalise_branchless`/`set_len` context) and the
  fixed-width publication mechanism. This is a source-measured result on the
  debug test binary, not a release-DSO measurement.
- **MECH-01 on the generic (non-admitted) path is not claimed.** That path still
  reduces through `BN_nnmod`, whose normalising store is the value's own
  length; the named pre-publication contexts were the typed
  `store_coordinate` writes.
- **Returned `r`/`s` now carry leading zero limbs.** Their compatibility rests
  on the value-based public surface of §17.3. Families not exercised there
  (primality, GF(2^m), the NIST reductions, Montgomery entry points,
  `BN_mod_sqrt` beyond `p ∈ {5, 7}`, `BN_reciprocal`) are **NOT_RUN** as
  representation-compatibility evidence; `BN_usub`'s limb-count shortfall on a
  zero modulus is a known out-of-domain edge in the `_quick` family.
- **The pre-existing `EC_KEY_get0_private_key` arithmetic consequence is
  repaired** in the operations of §17.2 (value-based division/reduction), which
  is the §16.2 pre-existing defect. It is not claimed for the NOT_RUN families
  above.
- **The caller-supplied `kinv` address read** (§3.10, §16.9) remains open.
- **The deterministic entry's crate-produced `kinv`** (§15.4) remains open.
- **`try_inverse_order`** (`src/ec/p256/fixed_base.rs`) remains the
  length-dependent read of a non-adopted nonce `k`; not touched here.
- **`BN_get_word` value-based divergence** (§14.5.1): unchanged.
- **No constant-time, cache, branch-predictor, speculation, EM or exploitability
  claim.** The ctgrind counts are not a timing measurement.

---

## 18. Post-fix — the deterministic entry consumes the typed nonce, and `try_inverse_order` stages at fixed width (2026-11-30)

Appended after §17. Sections 1–17 are the historical record and are not edited.
This section supersedes §17.8's last two bullets (deterministic `kinv`,
`try_inverse_order`) only where it says so.

### 18.1 Identity

| | value |
|---|---|
| source | `staging` = `15c4551e` plus this batch's working tree: `src/ec/ecdsa_ossl.rs` (deterministic typed hand-off), `src/ec/p256/fixed_base.rs` (`try_inverse_order` staging) |
| authority | `forensics/authorities/src/openssl-3.6.4/crypto/ec/ecdsa_ossl.c` (`:95-130`, `:268-409`); `forensics/authorities/prefix/openssl-3.6.4-production` (unchanged; no authority measurement is newly claimed) |
| debug test binary | `target/debug/deps/openssl_rs-443788bf4e67085a` (`CARGO_PROFILE_TEST_DEBUG=0`, `CARGO_INCREMENTAL=0`), sha256 `87783873…`; built in `openssl-rs-court-tools:1` |
| release archive | `target/release/libopenssl_rs.a` (`cargo build --release --lib`, `CARGO_PROFILE_RELEASE_DEBUG=2`), sha256 `936efb25…` |
| disassembly companion | `court/frc3/dettyped/libcrypto-dis.so`, locally linked (`cc -shared --whole-archive libopenssl_rs.a`), build-id `16ce09fb36351c4d5e0805005e5982051093b66d`, sha256 `273743b7…`. **Not** the canonical version-scripted FRC companion; no compatibility claim is made for it. It is used only because linked call targets are named, which the relocatable archive's relocation dump cannot show. |
| ctgrind raw | `evidence/frc3/dettyped/ctgrind/{before,after}/{sign,control,ex}.xml`; valgrind 3.19.0, `--error-limit=no --track-origins=yes --num-callers=40 --xml=yes` |
| incident | `evidence/incidents/2026-11-30-2/RECEIPT.md` (reduced-profile variable not forwarded through `docker exec`) |

### 18.2 The two named constraints — verified, not inherited

§15.4/§17.8 said producing `kinv` typed would change (a) the digest length fed
to the nonce KDF and (b) the `s == 0` `NEED_NEW_SETUP_VALUES` semantics. Both
statements are correct about **threading through `ossl_ecdsa_simple_sign_sig`'s
own setup call**; neither is a blocker on a dedicated entry, because the
deterministic function calls setup and sign itself.

- **(a) Digest length.** In the authority, `ossl_ecdsa_deterministic_sign`
  (`ecdsa_ossl.c:95-130`) calls `ecdsa_sign_setup(…, dgst, dlen, …)` with the
  **raw** `dlen`, then `ECDSA_do_sign_ex(dgst, dlen, …)`, which truncates a
  local `dgst_len` only for `m`. `ossl_ecdsa_simple_sign_sig` (`:268-409`)
  truncates `dgst_len` *before* calling setup, so its internal setup sees the
  truncated length. Reusing that call would therefore draw a different nonce
  for digests wider than the order. The change calls setup from the
  deterministic entry with the raw `dlen` and lets the shared body truncate only
  `m`, reproducing the authority's two call sites.
- **(b) `s == 0`.** The authority raises `EC_R_NEED_NEW_SETUP_VALUES` when a
  fixed `(kinv, r)` gives `s == 0` and does not redraw. A pre-computed typed
  nonce is equally fixed. The shared body computes `nonce_fixed = preset.is_some()
  || (in_kinv != NULL && in_r != NULL)` once, and the `s == 0` branch tests it;
  the generating arm's retry path is byte-for-byte unchanged.

Both are constraints on *where* the typed value is threaded, satisfied by
threading it in the deterministic entry rather than through the ABI body.

### 18.3 What changed

`src/ec/ecdsa_ossl.rs`:

- `ossl_ecdsa_simple_sign_sig` is now a thin `#[no_mangle] extern "C"` wrapper
  over `sign_sig_impl(..., preset_typed = None)`; the body is otherwise the
  existing one.
- `sign_sig_impl` takes `Option<PresetTyped>` (a `TypedSetup` plus the borrowed
  published `r`). When present it installs the typed setup, copies the published
  `r` exactly as the caller-supplied `in_r` arm does, and uses `nonce_fixed`.
- `ossl_ecdsa_deterministic_sign` requests the typed slot only when
  `sign_dispatch_is_default(eckey)` — `EC_KEY_METHOD.sign_sig` is
  `ossl_ecdsa_sign_sig` **and** `EC_METHOD.ecdsa_sign_sig` is
  `ossl_ecdsa_simple_sign_sig` (function-pointer identity). Otherwise it passes
  NULL and keeps the `BIGNUM` re-entry, so a custom key or curve method is
  unaffected. On the typed path it calls `sign_sig_impl` directly with the
  raw `dlen`.

`src/ec/p256/fixed_base.rs`: `try_inverse_order` replaces
`ordinary[..operand.d.len()].copy_from_slice(&operand.d)` with
`import_scalar(x)?` (the `stage_limbs` ingress). The value is unchanged
(`from_canonical_reduced` on the zero-extended magnitude); the copy length is
now a fixed four iterations.

### 18.4 Reachability of the generic inverse — the honest scope

`try_inverse_order` is gated by `admits(group)`, which only the **standard
P-256 group** passes (field/order/`a`/`b`/cofactor/generator constants, the
plain method and the ladder-step identity). It is therefore **not** reachable
for any other curve; those take the generic Fermat ladder in
`ec_field_inverse_mod_ord`, which this batch does not touch, and variable-length
BIGNUM arithmetic for them remains the separately named obligation. On P-256 the
length-dependent copy was reached with a secret `k` through:

1. the public `ECDSA_sign_setup` entry (`ossl_ecdsa_simple_sign_setup`, typed
   slot NULL) — still reachable; this batch removes its secret-length copy;
2. the deterministic entry — reachable before this batch, removed from the arm
   by §18.3 (it now uses the typed inverse);
3. the internal sign path when `d` is not admitted (negative or five limbs) or
   the typed nonce kernel is refused — still reachable; same repair applies.

The repair removes the secret-**length** copy on exactly the P-256 arm it was
reachable on. The `stage_limbs` **load-address** residual (an absent limb reads
`d[0]`) remains and is the already-recorded MECH-01 address obligation; it is
not claimed fixed here.

### 18.5 Disassembly of the changed paths (companion `16ce09fb…`)

`ossl_ecdsa_deterministic_sign` (section size `0x640`) has exactly four named
call targets: `raise_site` ×2, `Option<TypedSetup>` drop glue ×2,
`ecdsa_sign_setup` ×1 and **`sign_sig_impl` ×1**. There is **no** `call` to
`try_sign_scalar`, `stage_limbs` or `import_scalar`. Its forty `(base,index,8)`
operations are all `movq $0x0,…` zero-fill stores and `lea`; there is no masked
index *load*:

```text
248e95/248f75/249025/249105: lea (%rcx,%rsi,8),%rcx    ; zero-fill loop
(all other index forms)     movq $0x0,(%rcx,%rsi,8)     ; zero-fill store
call <sign_sig_impl>                                    ; typed path
call <ecdsa_sign_setup>                                 ; nonce draw
call <Option<TypedSetup>::drop_glue>                    ; typed owner wiped
```

`sign_sig_impl` calls all three arms (`try_sign_scalar_typed`,
`try_sign_scalar_with_typed_inverse`, `try_sign_scalar`); the typed arm is the
one the preset selects. `try_sign_scalar_typed` reads the private scalar at the
two fixed offsets and stages only `m`:

```text
try_sign_scalar_typed @ 0x3806b0
  380789  movups (%rax),%xmm0          ; d limb 0..1, fixed offset
  380790  movups 0x10(%rax),%xmm0      ; d limb 2..3, fixed offset
  380af9  and (%rax,%r8,8),%rdi        ; m, masked-index staging
  380b33  and (%rax,%r9,8),%r8         ; m
  380b6f  and (%rax,%r10,8),%r9        ; m
```

`try_sign_scalar_typed` has **one** `stage_limbs` call and no `import_scalar`
call; the generic `try_sign_scalar` (the BIGNUM `kinv` arm) has `import_scalar`
plus `stage_limbs`. `r` and `k⁻¹` are `P256Scalar`s with no length and no
variable-index load. The deterministic entry therefore no longer reaches the
per-signature staging of a crate-produced `kinv`.

`try_inverse_order` (section size `0xcbf`) now has the four masked-index loads of
the inlined `stage_limbs` and **no `memcpy`/`rep movs`**:

```text
try_inverse_order @ 0x37f880
  37f8f6  and (%rax),%rdx              ; limb 0, fixed
  37f8ff  cmp $0x2,%rcx / setae %sil   ; presence of limb 1
  37f92f  and (%rax,%r8,8),%rdi        ; limb 1 (index 0 or 1)
  37f938  cmp $0x3,%rcx / setae %dil
  37f969  and (%rax,%r9,8),%r8         ; limb 2 (index 0 or 2)
  37f973  cmp $0x4,%rcx / sete %r8b
  37f9a5  and (%rax,%r10,8),%r9        ; limb 3 (index 0 or 3)
```

The index registers are formed from `%rcx` (the normalised limb count), so the
address still varies with the secret length (the MECH-01 residual); the *size of
the copy* no longer does.

### 18.6 ctgrind delta

The same two cases and control as §17.5, measured on the baseline tree
(`git checkout` of the two files) and the final tree, same binary path, same
valgrind options. Counts are memcheck `UninitCondition` errors; the harness'
`Leak_PossiblyLost` entries are excluded (they are the harness' own retained
allocations).

| case | before | after |
|---|---:|---:|
| `ctgrind_ecdsa_sign_taints_nonce_and_key` | 5 | 5 |
| same, `CTGRIND_CONTROL=1` | 6 | 6 |
| `ctgrind_ecdsa_sign_ex_taints_nonce_inverse` | 1 | 1 |

Nothing moved; the control adds exactly one error in both columns, so the
instrument still fires. These cases exercise the internal typed path and the
caller-supplied-`kinv` path; neither reaches `try_inverse_order`, and the
deterministic-entry change is covered by the new tests and the §18.5
disassembly, not by these populations. As §7.5 records, ctgrind does not report
the staging address channel, so a quiet run is not evidence that the address is
constant.

### 18.7 Allocation statement

The deterministic typed path's allocation set is a **strict subset** of the
old path's: the typed setup allocates no `BIGNUM` `k` and the typed inverse
performs no Montgomery `BN_CTX` work. The sign body allocates the same objects
in the same order, and its `BN_copy(ret->r, r)` is identical to the old
caller-supplied `in_r` copy. No new fallible allocation is introduced and no
failure site changes; the only moved allocations are removals.

A `sweep_sites` sweep was therefore scoped to the part whose allocations moved,
the typed setup: `ec::ecdsa_ossl::tests::every_allocation_failure_in_the_typed_setup_is_reported`
fails each distinct seam-visible site in turn and requires the setup to report
failure, then succeed with the seam disarmed. The **whole-entry** sweep was
tried first and correctly flagged a *pre-existing* authority behaviour — the
deterministic entry (like `ossl_ecdsa_sign`, `ecdsa_ossl.c:95-130`) does not
check `i2d_ECDSA_SIG`'s return, so an allocation failure there still returns 1
with a bogus `siglen`. That is the authority's behaviour, is unchanged by this
batch, and is not a regression; changing it would be a divergence and is left
open (see §18.9). The sweep axis checks failure *reporting*, not leaks; a
valgrind leak axis for failing runs is `NOT_RUN`.

### 18.8 Gate

- `cargo fmt --all -- --check`: exit 0.
- `cargo clippy --all-targets -- -D warnings`: exit 0
  (`CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0`, the
  OOM-reduced profile).
- focused `cargo test --lib ec::`: **147 passed / 0 failed / 1 ignored**
  (144 before; the three additions are the new tests).
- full `cargo test --lib -- --test-threads=4`: **2658 passed / 0 failed / 56
  ignored** (floor 2655 + three new tests; none removed or newly ignored).
- New tests:
  `the_deterministic_entry_consumes_the_typed_nonce_and_matches_the_generic_path`
  (typed == generic DER for a 48-byte digest and `nonce_type = 2`, and the typed
  arm runs); `the_deterministic_entry_does_not_redraw_on_zero_s`;
  `every_allocation_failure_in_the_typed_setup_is_reported`.

### 18.9 Obligations not discharged

- **The public `ECDSA_sign_setup` → `ECDSA_do_sign_ex` caller-supplied `kinv`
  read remains `PROHIBITED_OPEN`** (§3.10, §16.9). This batch changes neither the
  ABI nor the caller's `const BIGNUM` contract.
- **`try_inverse_order`'s `stage_limbs` load-address residual remains** (MECH-01).
  The secret-length copy is removed; the address channel is not.
- **Non-P-256 variable-length BIGNUM arithmetic** is unchanged and remains a
  separate named obligation. No claim is made for it.
- **The unchecked `i2d_ECDSA_SIG` return in the deterministic entry** is the
  authority's exact behaviour and is not changed. An allocation failure during
  encoding still returns success with a value-derived `*siglen`; that is a
  pre-existing risk, newly *observed* by the whole-entry sweep, and deliberately
  not "fixed" into a divergence.
- **The release DSO's allocation/ctgrind evidence is not re-taken on this
  candidate.** The ctgrind populations are a debug-test-binary result; the
  disassembly is on a locally linked unstripped companion from the release
  archive, not the canonical FRC companion. A SEAL rebuild binds both to `S`.
- **No constant-time, cache, branch-predictor, speculation, EM or exploitability
  claim.** The ctgrind counts and the §18.5 disassembly are not a timing
  measurement.

---

## 19. Post-fix — the extended representation-invariance court (2026-11-30)

Appended after §18. Sections 1–18 are the historical record and are not edited.

### 19.1 Identity

| | value |
|---|---|
| source | `staging` = `9499696b` plus this batch's working tree: `src/bn/invariance.rs` (new), `src/bn/mod.rs`, `src/bn/{kron,mont,nist,recp}.rs` |
| court | `bn::invariance::fixed_width_operands_agree_across_the_extended_public_surface` and `bn::invariance::mod_exp_core_is_value_based_for_every_operand_position`, run by `cargo test --lib` |
| evidence | `evidence/frc3/REPRESENTATION-INVARIANCE.md` (coverage matrix, disagreement transcript, mutations) |
| authority | unchanged; no new authority measurement is claimed |

### 19.2 The property and the court

For every public `BN_*` operation, a value stored with leading zero limbs must
produce the same observable result as the same value normalised. This is the
obligation the fixed-width `r`/`s` publication (§17.4) creates for a consumer
that applies public arithmetic to a returned component. §17.8 left primality,
GF(2^m), the NIST reductions, the Montgomery entry points, `BN_reciprocal`, the
inverse variants, `BN_mod_sqrt`, `BN_kronecker` and the word/shift forms as
**NOT_RUN**; they are run here.

The runner executes each case once normalised and once per operand position
with only that position padded, and compares the return value, every output
value (by value, not representation), the error queue and each operand's
mutation. Padding each position independently is the property, not an
enumeration: the 2026-11-30 division defect lived in the divisor, not the
dividend. The complete operation × position matrix is in the evidence file.

### 19.3 Disagreements found and repaired

| # | operation | position | normalised | padded | repair |
|---|---|---|---|---|---|
| 1 | `BN_kronecker` (b = 0) | a | `1` | `0` | trim `av`/`bv` from `parts` |
| 2 | `BN_kronecker` (a = 0) | a | `0` | `-2` (panic caught) | same trim |
| 3 | `BN_RECP_CTX_set` (d = 0) | d | `set=0` | `set=1` | trim `dd`; refuse by value |
| 4 | `BN_mod_exp_recp` (p = 0, m = 1) | m | `1:0` | `1:0000000000000001` | `limbs::is_word(&md, 1)` |
| 5 | `BN_MONT_CTX_set` (m = 0) | m | quiet `0` | `0` + `BN_R_NO_INVERSE` | `significant_len(md) == 0` |
| 6 | `BN_to_montgomery`, `BN_from_montgomery`, `BN_mod_mul_montgomery`, copied-context `BN_to_montgomery` | m | `R = 2^128` | `R = 2^320` | `mont_set` uses `significant_len`; `context_matches` uses the value width |
| 7 | `BN_nist_mod_func` (padded P-256) | p | selects `BN_nist_mod_256` | `none` | compare with `limbs::cmp` |

Group 2 reached the FFI panic boundary, which returned the documented failure
value: no undefined behaviour occurred. Group 6's value-based `mont_set`
exposed `context_matches`'s stored-width comparison (a padded prime reaching
Miller–Rabin through `BN_mod_exp_mont` was refused with `BN_R_INVALID_RANGE`),
so the context comparison was made value-based while keeping its full-width,
no-early-exit accumulation on the normalised path. All seven are
**representation/compatibility** defects; none is a memory-safety defect. The
court reports zero disagreements after the repairs.

### 19.4 Mutation sensitivity (demonstrated, restored)

- Reverting `divide_fallible`'s `let blen = significant_len(b);` to
  `let blen = b.len();` produced **21 disagreements** (division, reduction,
  inverse, reciprocal, exponent and primality entries). `src/bn/limbs.rs` was
  restored byte-for-byte (`sha256` `ef3bc541…`) and `git diff` for that file is
  empty.
- Reverting `mont_set`'s `let slen = limbs::significant_len(m);` to
  `let slen = m.len();` produced **34 disagreements**, including all four
  Montgomery operations and the primality entries that reach Miller–Rabin
  through the prepared domain. `src/bn/mont.rs` was restored byte-for-byte
  (`sha256` `638777b86d…`) and its `git diff` digest is the pre-mutation digest
  `074cf1741f…`.

### 19.5 Allocation statement

No allocation on a normalised-input path changed. In `mont_set`,
`significant_len` equals `m.len()` for every normalised modulus, so `ri_bits`,
`pow2_mod_consttime`, `clone_secret`, `try_zeroed(m.len())` and
`mont_mul_fallible` keep identical sizes and order; only a padded modulus, which
previously built a different `R`, now uses the value width. `context_matches`
allocates nothing; its loop bound is the caller's stored width (the value width
for a normalised operand). The trims, `limbs::is_word`, `limbs::cmp` and the
court itself add no allocation to any product path. A sweep is therefore not
required.

### 19.6 Gate

- `cargo fmt --all -- --check`: exit 0.
- `cargo clippy --all-targets -- -D warnings`: exit 0
  (`CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0`).
- focused `cargo test --lib bn::`: **209 passed / 0 failed / 2 ignored**.
- focused `cargo test --lib bn::invariance`: **2 passed / 0 failed**.
- full `cargo test --lib -- --test-threads=4`: **2660 passed / 0 failed / 56
  ignored** (floor 2658 + this batch's two tests; none removed or newly ignored).

### 19.7 Obligations not discharged

- **This is representation compatibility, not a constant-time or timing result.**
  It does not change §17.8's MECH-01 conclusions about the pending `r`/`s`
  representation, and it makes no cache, branch-predictor, speculation or EM
  claim.
- **The specialised Montgomery kernels** (Mersenne P-521, Solinas P-384) are
  `NOT_RUN`: they require exact modulus identity and the court's modulus is a
  generic two-limb odd value.
- **`BN_mod_exp_mont`, `BN_mod_exp_mont_consttime`, `BN_mod_exp_mont_consttime_x2`,
  `BN_mod_exp2_mont` and `BN_mod_exp_mont_word`** are not in the brief and are
  not swept per operand position; their ladder is value-based and the
  prepared-domain validation is exercised through the Montgomery entries.
- **Even-degree `BN_GF2m_mod_solve_quad`** draws a random `rho`, so its value is
  not deterministic; the odd-degree arm is covered here and the existing GF(2^m)
  tests check the even-degree relation.
- **Miller–Rabin-only composites** are base-dependent and are `NOT_RUN`; primes
  are covered for every primality entry and small-factor composites for the
  trial-division entries.
- **`BN_are_coprime`** and the `BN_GF2m_*_arr` wrappers are not part of the
  brief's list; `BN_are_coprime` shares `limbs::gcd` with `BN_gcd`, and the
  `_arr` wrappers take an `int` array rather than a `BIGNUM` operand.
- **Generation entry points** (`BN_generate_prime*`, `BN_X931_*`) take no
  caller-supplied value whose representation could be padded.

---

## 20. Post-fix — the five-limb private-scalar divergence is measured and resolved (2026-11-30)

Appended after §19. Sections 1–19 are the historical record and are not edited;
this section closes the compatibility residual §13.7 and §14.9 recorded as open
and replaces the "open compatibility item" sentence at the end of
`LEAKAGE-MODEL.md` §3.7 with the §3.11 record. Nothing here reopens the §13
selection result or changes a verdict.

### 20.1 Identity

| | value |
|---|---|
| source | `staging` = `f770ea0b` plus the working-tree change: `src/ec/ecdsa_ossl.rs`, `src/ec/p256/fixed_base.rs`, `evidence/frc3/LEAKAGE-MODEL.md`, `evidence/frc3/fivelimb/` |
| authority | `forensics/authorities/prefix/openssl-3.6.4-production`, `libcrypto.so.3` sha256 `611e511db4273c4b6b522031fd171efce71b80661bb8310c2a21dfd18ec0efd2`, 7,295,816 B; `OpenSSL 3.6.4 25 Aug 2026` |
| probe | `court/frc4/fivelimb/probe.c`, sha256 `058b5103ddb8b5353903e00fe59e4d56b4b94e81b967cec095fb635c4d8c9f62`; binary sha256 `7ed16619f0adbef7aabde163a347b0f17c36fa58fc2678a754dbdfa2f270c1dc`; gcc 12.2.0; transcript `evidence/frc3/fivelimb/authority-transcript.txt` |
| debug test binary | `target/debug/deps/openssl_rs-443788bf4e67085a`, sha256 `05cb8c5f9e78934380b3e37d6e453fc42e2e7fe7f8ede4862c43b92c33b49c37` (`CARGO_PROFILE_TEST_DEBUG=0`, `CARGO_INCREMENTAL=0`) |
| profile | debug test build in the running court (4 GiB cgroup cap, 4 GiB `RLIMIT_DATA`); host `available` 11 GiB before every heavy command; cgroup `memory.peak` 4,059,648,000 B, `memory.events` `oom`/`oom_kill` 0/0; no incident |

### 20.2 The measured authority response

`ECDSA_do_sign_ex` with the fixed nonce of `court/authority-dsign-measure`, a
five-limb `d`, and a canonical public point. Full transcript in
`evidence/frc3/fivelimb/authority-transcript.txt`.

| `d` | words | import | `ECDSA_do_sign_ex` | `ECDSA_do_sign` | `ECDSA_sign` | records |
|---|---:|---|---|---|---|---:|
| `n - 1` | 4 | 1, no error | signature | signature | 1, DER written | 0 |
| `n` | 4 | 1, no error | signature | signature | 1, DER written | 0 |
| `2n` | 5 | 1, no error | **NULL** | **NULL** | 0, `*siglen = 0`, buffer untouched | 1 |
| `2n + 1` | 5 | 1, no error | **NULL** | **NULL** | 0, `*siglen = 0`, buffer untouched | 1 |
| `2^256` | 5 | 1, no error | **NULL** | **NULL** | 0, `*siglen = 0`, buffer untouched | 1 |
| `2^320` | 6 | 1, no error | **NULL** | **NULL** | 0, `*siglen = 0`, buffer untouched | 1 |

The one record, in queue order (there is exactly one, and the queue is empty
after it is drained):

```text
code=0x08080003 lib=16 reason=524291
file=../../src/openssl-3.6.4/crypto/ec/ecdsa_ossl.c line=362
func=ossl_ecdsa_simple_sign_sig
```

`524291 = 0x80003 = ERR_LIB_BN | ERR_RFLAG_COMMON`, i.e. `ERR_R_BN_LIB`, raised
by the sign function at its Montgomery sequence — not at key import. `in_r`,
`in_kinv`, `EC_KEY_get0_private_key` (pointer and value) and
`EC_KEY_get0_public_key` are unchanged; a repeated call fails identically, so
nothing is cached. The `flags`/`data` pair is error-state history (the authority's
`err_clear(..., 0)` retains an allocated empty buffer if the slot had one), not a
property of this raise.

The cause is measured from the pinned source and matches the word-count result:
`bn_to_mont_fixed_top` leaves `s` at the modulus' fixed word count `num`, and
`bn_mul_mont_fixed_top` returns 0 before allocating when
`a->top + b->top > 2 * num` (`crypto/bn/bn_mont.c:56`), i.e. `priv_key->top >
num`. The condition is independent of `r`, the nonce and the scalar's magnitude
within a width.

### 20.3 What changed

- `src/ec/ecdsa_ossl.rs`, generic sequence of `sign_sig_impl`: after the
  successful `BN_to_montgomery(s, ret->r, ...)` and before
  `BN_mod_mul_montgomery(s, s, priv_key, ...)`, the stored word count of the
  private scalar is compared with `BN_num_bits(order).div_ceil(64)`; a wider
  scalar raises `ECDSA_OSSL_362` and returns through `sign_sig_err`. This is the
  authority's own record (lib 16, reason 524291, file, line 362, function) and
  the authority's own failure point: import still accepts the scalar, and the
  internally drawn arm still performs its setup before failing.
- The check reads `(*priv_key).d.len()` only. It reads no limb value, no reduced
  magnitude and no nonce-derived length; it is constant-false for every
  `d < order`, so its only taken arm is the public-invalid representation class.
  This is the same class as `adopts_scalar`'s `d.len() != LIMBS` test, not the
  §2 length/limb-position channel. Analysis: `LEAKAGE-MODEL.md` §3.11.
- Doc comments in `src/ec/ecdsa_ossl.rs` and `src/ec/p256/fixed_base.rs` that
  said a five-limb `d` "stays generic" now say it stays generic and is refused
  there at the authority's coordinate. No other production statement changed.
- The old test `a_non_adopted_private_scalar_falls_back_to_the_generic_sequence`
  asserted the pre-fix behaviour (a five-limb `d` signs). It is replaced by
  `a_private_scalar_wider_than_the_order_is_refused_at_the_authority_site`.

### 20.4 Tests and mutations

New test, two five-limb values (`2n`, `2^256`), for each:

1. `EC_KEY_set_private_key` and `EC_KEY_set_public_key` return 1 and raise
   nothing (import unchanged; a check moved to import fails here).
2. `ECDSA_do_sign_ex` and `ECDSA_do_sign` return NULL, `ERR_peek_error()` is
   `0x08080003`, and `ERR_get_error_all` reports lib 16 / reason 524291 / line
   362 / `ossl_ecdsa_simple_sign_sig` / the authority's file path; a second
   `ERR_get_error()` is 0, so there is exactly one record.
3. `in_r`, `in_kinv`, the stored private key (pointer and value) and the public
   key are unchanged.
4. `ECDSA_sign` returns 0, writes `*siglen = 0`, and leaves all 144 output bytes
   at their sentinel value.
5. `typed_kinv_count` and `sign_count` are unchanged, so the refusal is on the
   generic `BIGNUM` sequence and not in the typed arm.

The unchanged-domain halves are asserted by the existing tests, which pass in the
same run: `a_four_limb_private_scalar_at_or_above_the_order_takes_the_typed_arm`
(`n`, `n + 1`, `2^256 - 1` against the measured authority `s` values) and
`the_typed_scalar_path_matches_the_generic_sequence_at_or_above_the_order`.

**Mutations, measured, not asserted on paper.**

| mutation | observed result |
|---|---|
| the width check is disabled (`if false && private_words > order_words`) | the new test fails at `2n: do_sign_ex must refuse` — the call signs, so the assertions are not vacuous |
| the raise site is moved to `ECDSA_OSSL_366` (same lib/reason, line 366) | the new test fails at `2n: ecdsa_ossl.c:362` (`left: 366, right: 362`) — the line is asserted, not just the reason |
| the comparison is `>=` instead of `>` | `ec::p384::tests::p384_ecdsa_sign_and_verify_take_the_fast_arm` and the P-521 counterpart fail: a valid key's scalar has exactly `order_words` words, so the boundary is `>` and not `>=` |
| the check is moved to key import | the `EC_KEY_set_private_key == 1` assertion is where it would fail (the test asserts the authority's accepting import) |

All three applied mutations were reverted; the tree under test is the unmutated
one, and the gate below ran after the reverts.

The four-limb non-canonical cases (`n`, `n + 1`, `n + 2`, `2^256 - 1`) are
unchanged **by construction**: `adopts_scalar` admits a four-limb non-negative
scalar, so it takes the typed arm and never reaches the generic-arm check. The
existing `a_four_limb_private_scalar_at_or_above_the_order_takes_the_typed_arm`
asserts the typed arm ran and reproduces the measured authority `s` values; its
own documented mutations (feeding the unreduced `d`, or silently falling back to
the generic path) remain the controls for that case. The `>=` mutation above
shows the same boundary on a valid *generic-arm* key (P-384/P-521): a valid
scalar has exactly `order_words` words, so the comparison must be `>`.

### 20.5 Gate

- `cargo fmt --all -- --check`: exit 0.
- `cargo clippy --all-targets -- -D warnings`: exit 0
  (`CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0`).
- focused `cargo test --lib ec:: -- --test-threads=4`: **147 passed / 0 failed /
  1 ignored** (the ignored test is pre-existing).
- focused `cargo test --lib bn:: -- --test-threads=4`: **209 passed / 0 failed /
  2 ignored**.
- full `cargo test --lib -- --test-threads=4`: **2660 passed / 0 failed / 56
  ignored** — the same floor as §19, one test replaced by one, none removed and
  none newly ignored.

**Allocation statement (the "cannot have moved" branch).** The check is a
comparison of two `usize` values and adds no allocation on either path. On the
refusal path it returns before `BN_mod_mul_montgomery`, which is exactly where
the authority returns (before `BN_CTX_start` in `bn_mul_mont_fixed_top`); the
only allocation that precedes it is `BN_to_montgomery`'s write into `s`, which
the authority performs too and which occurs on the success path as well. No
allocator seam, `unsafe` block count or `#[repr(C)]` layout changed, so no
allocation site can have moved; the census and every-allocation-failure tests
pass in the full suite above.

### 20.6 Divergence entry

The residual recorded at §13.7 ("A five-limb `d` (`2n`) stays on the generic
sequence. The authority refuses it ... not repaired here"), at §14.9 ("A
five-limb `d` stays on the generic sequence and the pre-existing authority
divergence (§3.7) remains") and at the end of `LEAKAGE-MODEL.md` §3.7 is now
**resolved**: the two, five- and six-limb classes are refused at the authority's
semantic point with the authority's error record, and the four-limb class —
canonical and non-canonical — is unchanged. The model's §3.7 sentence is marked
superseded and §3.11 records the measurement, the branch classification and the
residuals.

### 20.7 Obligations not discharged

- **The public BN surface is not fully matched.** `BN_mod_mul_montgomery` and
  `BN_to_montgomery` still accept an operand wider than the modulus where the
  authority returns 0. The signing entry now refuses, but a direct caller of
  those BN entries observes a difference. Recorded, not repaired here.
- **Caller-supplied `r`/`kinv` wider than the modulus are deliberately not
  matched.** The authority refuses them at `:362`/`:375`; the crate's generic
  sequence would still process them (code reading). Those operands are
  nonce-derived, so reproducing the bound would branch on a nonce-derived length,
  the channel `LEAKAGE-MODEL.md` §2/§3.10 prohibits. This is a recorded,
  intentional compatibility consequence, not an omission.
- **A fixed-top padded private scalar is not representable on the import path.**
  The authority's `BN_dup` preserves a padded `top`; the crate's normalises, so a
  caller-supplied fixed-top five-limb value whose magnitude fits would be
  accepted by the crate and refused by the authority. The crate's public `BN_*`
  surface does not construct that shape; recorded rather than repaired.
- **No timing, cache, branch-predictor or constant-time claim.** The width check
  is classified as a public-invalid representation predicate; this section
  measures a compatibility outcome and reads source-level control flow, not a
  compiled artefact's timing.
- **No release-DSO rebuild and no SEAL evidence.** The subject is the debug test
  binary named in §20.1, not a shipped DSO.

---

## 21. Model amendment — selection is defined by observation, not by instruction (2026-11-30)

Appended after §20. Sections 1–20 are the historical record and are not edited.
This section records the amendment of `LEAKAGE-MODEL.md` §2 and re-checks the
model's own consistency; it reopens no per-context verdict and changes no
production source.

### 21.1 The review

Challenge **C** in `docs/HANDOFF-FRC3-RESIDUALS.md` §3 (P0): "If the model
prohibits any select whose operand is secret, it is too broad and would prohibit
legitimate constant-time masking. Amend the model to define the property in
terms of what an observer can distinguish ... not the presence of a conditional
move." The same defect is the `blocked_claims` entry in `docs/CHECKPOINT.json`
and its `invalidated_evidence` item ("settle the model first, then
re-adjudicate"). The amendment is to the model; no source file changes.

### 21.2 The revised definition (normative text at model §2)

- The observer is **computationally bounded** and sees public inputs, the
  published output, and the in-model channels. It does not solve the ECDLP, so
  the published `(r,s)` does not declassify `k`, `d` or an intermediate.
- **In-model channels and granularity:** control flow (basic-block trace);
  memory address (emitted effective address); representation length (the length
  word at install/consume); instruction count/sequence; error/return path;
  allocation; operand-dependent instruction latency.
- **Out of model, explicitly:** cache, speculation/branch prediction,
  EM/power/acoustic/thermal, OS/hypervisor scheduling and remote timing,
  instruction-fetch/alignment and TLB effects.
- **Prohibited** iff the observer's distinguishing advantage under those
  channels is non-negligible (threshold `2^-128`) over the admitted population,
  with a caller-supplied secret treated as **adversarially chosen**.
- **Selection is not a channel.** A masked select/`cswap` that changes none of
  the channels produces no observation, whatever its mask. Two qualifiers: the
  property is **compositional** (a permitted select feeding a secret index,
  length or branch is still prohibited at that use), and it is asserted of the
  **compiled artefact** (a source select lowered to a branch is a control-flow
  observation).

### 21.3 Selection forms, classified

The full table and the per-form argument are in `LEAKAGE-MODEL.md` §2.6.
Summary:

- **Permitted selects:** `constant_time_select` and its `bn` users;
  `select_limbs`/`cswap_limbs`/`fselect` and the `P256Field`/`P256Scalar`
  wrappers; `select_point`'s full-table masked scan (values, not addresses);
  `ct_ge` + `select_limbs` nonce reduction; `P256Ladder::cswap`; the mask
  generators (`sub_borrow`, `add_carry`, `ct_ge`, `ct_is_zero`, `ct_eq_u64`,
  `constant_time_lt_s`/`is_zero_s`/`eq_s`); `add_canonical`'s masked
  subtraction; `ossl_bn_is_word_fixed_top`'s accumulator;
  `P256Scalar::invert`'s public-exponent schedule.
- **Permitted half:** `stage_limbs`'s `limb & present` combine, and
  `normalise_consttime`'s `keep` select.
- **Prohibited by a different channel:** `stage_limbs`'s `index = i & present`
  masked **index** (address channel); `normalise_*`'s `set_len(keep)` (length
  channel); any select the artefact lowers to a branch (control-flow channel).

No form is prohibited because it selects. The two negative rows were also
prohibited under the old clause, but the old clause additionally caught the
permitted rows — the defect this amendment removes.

### 21.4 Consistency verdicts

| exception | verdict | reason |
|---|---|---|
| §3.1–§3.5 predicates | **confirmed** | §3.1–3.3 are `≤2^-254…2^-256`; §3.4 is zero-advantage independence; §3.5 is zero-advantage on the reachable domain. |
| §3.7 `d` canonicality | **confirmed for the removal; wording revised** | the removed magnitude selection would have leaked a definite bit (`d` vs `d+n` give the same signature under a random nonce); the shape test is constant on the valid domain. `neg` qualification below. |
| §3.8 adoption boundary | **revised** | the one-time import read is a prohibited **address** observation; the three conditions make it a bounded residual, not a permission. Status `ACCEPTED — residual risk` (matches `RESIDUALS-FINAL.md` 3a). |
| §3.9 / §3.9.3 `stage_limbs` on `k` | **confirmed** | address channel, per signature, `≈2^-64 > 2^-128`; residual-risk decision stands. |
| §3.10 caller `kinv` | **confirmed** | address channel, per signature, adversarially chosen distribution; `PROHIBITED_OPEN`. |
| §3.11 width refusal | **confirmed** | stored word count only; constant-false on the valid domain; co-varies with the public error outcome for the refused class. |
| §5.2/§5.3 pending-`r` length | **rationale revised** | crypto retry is `≈2^-255`; the unbounded allocation-failure path (§9 assumption 3) is what sustains the rule, now stated as a declassification-authorisation rule. |

### 21.5 Findings recorded, not repaired

1. **§3.8 reclassified.** The import read was described as "not a prohibited
   observation". It is one; the correct status is `ACCEPTED — residual risk`
   under an attacker model that excludes a co-resident observer of key import.
   No source change; the reader enumeration and mutation test are unchanged.
2. **§5.3 rationale revised.** The crypto-retry probability is negligible; the
   prohibition is retained as an authorisation rule whose leakage case is the
   unbounded allocation-failure path. The fixed-width repair of §5.5 remains
   adopted and still removes the observation on the typed path.
3. **Negative-`d` qualification (new).** `adopts_scalar`'s `neg != 0` test is
   constant on the declared non-negative domain, but a negative caller-supplied
   `d` is not refused and the generic Montgomery sequence signs with its
   **magnitude** (`src/bn/mont.rs:814,919,924` ignore the sign). The `neg` arm can
   therefore differ while producing the same signature as the positive magnitude.
   That is contract-invalid metadata with zero advantage over the magnitude, but
   it is **not an error path**, so §2.4's public-invalid-error clause does not
   reach it. Recorded `UNDETERMINED`; repair is either a refusal at the signing
   site or a measured authority comparison for negative `d` (neither done here).
4. **`2^-64` is not `2^-128`.** The 3b/3c residual-risk rows are confirmed as
   decisions, not cleared; the model's threshold is the curve's security level,
   and a `2^-64` address difference is above it. This is consistent with
   `RESIDUALS-FINAL.md`'s own statement that the model grants no negligible-length
   exception.

### 21.6 What the definition does not cover

- It is a **channel model**, not a proof of cycle-level behaviour: it does not
  show that emitted instructions have constant latency, that the cache or branch
  predictor is unaffected, or that a remote observer sees nothing.
- It is **not a constant-time claim**. A "PERMITTED (select)" verdict says the
  in-model channels do not vary; it is neither a measurement nor a proof.
- It inherits §7's instrument limits: ctgrind cannot see the `stage_limbs`
  address (the `value_barrier` is a plausible taint barrier); no
  cache/address-trace/speculation instrument was run (7.9 `NOT_RUN`); no
  release-DSO branch audit of the current candidate exists (7.8 `NOT_RUN`).
- It does not bind a release artefact; machine-level claims remain
  debug-binary/companion evidence until a SEAL rebuild.
- It does not cover non-P-256 paths (`RESIDUALS-FINAL.md` item 5, `BLOCKED —
  scope`), the negative-`d` question above, or compiler instruction selection.

### 21.7 Gate and identity

- No source file changed, so `cargo fmt`/`clippy`/tests are not applicable and
  are `NOT_RUN` for that reason.
- `evidence/frc/PACKAGE.json` regenerated with `--write`; `--check` exits 0.
- `docs/CHECKPOINT.json`: the `blocked_claims` entry "leakage model selection vs
  observation" is removed because the spec defect is resolved by this amendment;
  the accompanying `invalidated_evidence` entry is retained as history.
- Identity: `staging = 377b2174`; model `evidence/frc3/LEAKAGE-MODEL.md` §2;
  this section appended to §§1–20 without editing them.

### 21.8 Obligations retained

- Address-channel **magnitude**: `NOT_RUN` (7.9).
- 3b/3c residual-risk decisions: confirmed as decisions, not cleared.
- Caller-supplied `kinv` address obligation: `PROHIBITED_OPEN`.
- Negative-`d` `neg` arm: `UNDETERMINED`.
- No graduation: no `SAFETY_DISCHARGED`, no `SAFE_COMPATIBLE`, no constant-time
  claim.

---

## 22. Line-resolved ctgrind re-run resolves residuals 6c and 6d (2026-11-30)

This section is appended; §§1–21 are unchanged. It resolves the two contexts
`RESIDUALS-FINAL.md` §1 carried as `BLOCKED` because the debug=0 runs had no
line tables. Raw evidence: `evidence/frc3/ctgrind-lineinfo/` (`RECEIPT.md` plus
`sign|control|ex.{xml,out}`).

### 22.1 Identity and memory

| | value |
|---|---|
| source | `staging = 0570541e4690d96f389e243c24cb5c81faff054b` |
| test binary | `target/debug/deps/openssl_rs-eda3e65b464cce3f` |
| sha256 / size | `64760f7e0759043043befc0cc43cd503181842bce9d83488456ec7c1e2b5cd0b` / 86 128 136 B |
| profile | test, opt-level 0, `CARGO_PROFILE_TEST_DEBUG=1`, `CARGO_INCREMENTAL=0`, `CARGO_BUILD_JOBS=2` |
| valgrind | 3.19.0, `--error-limit=no --track-origins=yes --num-callers=40 --xml=yes` |
| court | `openssl-rs-court-tools:1`, cgroup cap 4g, `memory.peak = 3 558 105 088 B`, `oom 0`, `oom_kill 0` |

`free -g` before the build: available 30 GiB; §24.4 cap `min(4g, 30−8)=4g`,
floor met; §6.1 floor `4+24=28 ≤ 30` met. One heavy command at a time; the two
other courts were idle. The tools image's registry was empty, so the build ran
without `--offline` to fetch the `cfg(loom)` index entry; no source changed.

### 22.2 Resolution — 6c (`f582f9f7f2f5ba68`)

The line-resolved run reports the two `ecdsa_sign_setup` decisions separately:

- `src/ec/ecdsa_ossl.rs:617` — `if k_scalar.is_zero_mask() != 0 { continue; }`,
  the typed `k == 0` redraw.
- `src/ec/ecdsa_ossl.rs:633` — `if r_typed.is_zero_mask() != 0 || forced_zero {
  continue; }`, the typed `r == 0` redraw.

Both branch on the final all-ones mask (`is_zero_mask` = `ct_is_zero`). The
historical `f582…` was a **generic-arm** branch. The `k == 0` callee is
separately `dbe87599…`, so `f582…` is the **`r == 0`** rejection. The line
tables cannot byte-relabel the old id: the generic arm is not reached by this
harness and the original debug=0 binary `96ed8327…` is gone; `addr2line` on that
binary or a `set_typed_disabled(true)` run (a source edit) would settle it.

**Adjudication: permitted.** `r == 0` is §3.2 (≤4/n ≈ 2⁻²⁵⁴); `k == 0` is §3.1
(≤1/n ≈ 2⁻²⁵⁶). Both are below 2⁻¹²⁸, and the branch is on the final mask, the
form §3.1/§3.2 admit. The attribution is recorded as `r == 0` with the
byte-level caveat.

### 22.3 Resolution — 6d (`764be2ff2f22f427`)

- Site: `src/bn/limbs.rs:382`, `match a[i].cmp(&b[i])` in `limbs::cmp` (old
  offset `+0x386`; disassembly at that offset is `shl $0x3; add base; call
  u64::cmp`).
- Operand: **secret**. Origin stack `valgrind_make_mem_undefined` ←
  `taint_magnitude` ← `ctgrind_ecdsa_sign_taints_nonce_and_key`;
  `taint_magnitude` marks only the private key's limb values, not a length word
  and not public data.
- Caller chain: unrecoverable. The frame above `cmp` is `fn=None, obj=None,
  ip=0x50589C7` (twin `ip=0x3`) — a garbage return address consumed by the
  unwinder, so no line table can symbolise it. The only `cmp` callers in the
  same population are `divide_fallible` (via `BN_nnmod`) and `BN_ucmp`, both on
  a secret-derived operand against the public order.

**Adjudication: prohibited, with the repair.** `limbs::cmp` trims and
early-returns on limb values, so on a secret it is a control-flow /
representation-length observation with no §3 exception. The repair is the typed
fixed-width nonce pipeline (§§17–18), which removes the generic comparison on
the measured route; the current run reports zero `limbs::cmp` contexts in
sign/control/ex. **Retained scope:** the generic `ECDSA_sign_setup` arm
(`typed_setup == NULL`, non-admitted keys/curves) still reaches
`divide_fallible`/`BN_ucmp` → `cmp` on the secret-derived `x`; not exercised
here, same scope as 7.2.

### 22.4 Control and population

| run | errors | `UninitCondition` | `UninitValue` |
|---|---:|---:|---:|
| sign | 33 | 5 | 0 |
| control | 34 | 6 | 0 |
| ex | 28 | 1 | 0 |

The control adds exactly one context / one error, at `ecdsa_ossl.rs:4954` in
the test's deliberate branch; there are no sign-only contexts. The negative
control **fires**. The population is **identical** to the recent debug=0
`ctgrind-post` run at the same post-fix candidate; the only profile effect is
the line tables (1674 `<line>` entries vs 67). The much larger `t12` population
(where `f582…`/`764b…` were first seen) is a candidate/source difference already
visible in `ctgrind-post`, **not** a before/after of this rebuild; no fix is
claimed from it.

### 22.5 Obligations retained

- The exact caller function of the historical `764b…` context (operand class is
  established by the taint origin; the caller is not).
- A byte-level relabel of the historical `f582…` id.
- The generic-arm `cmp`/secret-division residual on the public
  `ECDSA_sign_setup` ABI (7.2 scope; `NOT_RUN`).
- Release-DSO / SEAL binding (7.8; `NOT_RUN`). This is debug-binary evidence,
  not a timing result and not a constant-time proof.
- No graduation: no `SAFETY_DISCHARGED`, no `SAFE_COMPATIBLE`, no constant-time
  claim.

---

## 23. Post-fix — the negative-`d` `neg` arm is measured and eliminated (2026-11-30)

This section supersedes §21.5 item 3 ("Negative-`d` qualification") and the
negative-`d` bullet of §21.8. No earlier verdict is edited.

### 23.1 Identity

| | value |
|---|---|
| source | `staging` = `f9de3640` plus the uncommitted change (`src/ec/ecdsa_ossl.rs`, `src/ec/key.rs`, `src/ec/p256/fixed_base.rs`, `src/bn/bignum.rs`, `evidence/frc3/negd/`, `evidence/frc3/LEAKAGE-MODEL.md`, this section) |
| authority | OpenSSL 3.6.4, `forensics/authorities/prefix/openssl-3.6.4-production` (`libcrypto.so.3` sha256 `611e511d…`, `bin/openssl` sha256 `8f7c39ca…`) |
| probe | `evidence/frc3/negd/probe.c`, source sha256 `c723bcb4…`, binary sha256 `0a5ebde7…` |
| transcript | `evidence/frc3/negd/authority-transcript.txt` (verbatim) |

### 23.2 The measured authority behaviour

With `k = 0x11…11`, `m = 0x5a…5a`, `r = x(kG) mod n`, `kinv = k⁻¹ mod n`:

| `d` | import | stored | sign | `s` vs positive magnitude | verify `Q = |d|·G` | verify `Q = d·G` |
|---|---|---|---|---|---|---|
| `-1` | 1, empty queue | `-01` | signature, empty queue | equal | 1 | 0 |
| `-(n - 1)` | 1, empty queue | `-FFFF…2550` | signature, empty queue | equal | 1 | 0 |
| `-n` | 1, empty queue | `-FFFF…2551` | signature, empty queue | equal | 1 | 1 (both infinity) |
| `-(n + 1)` | 1, empty queue | `-FFFF…2552` | signature, empty queue | equal | 1 | 0 |
| `-(2^255 + 7)` | 1, empty queue | `-8000…0007` | signature, empty queue | equal | 1 | 0 |

The authority **accepts** the negative scalar, **preserves its sign**, and
**signs its magnitude**; the signature verifies against the magnitude's public
point and not against the point `EC_POINT_mul` derives from the signed value.
The error queue is empty after import and after signing. On the DER encoding of
the same signature, `ECDSA_verify` returns the same 1 / 0 as the table's
`ECDSA_do_verify` columns.

### 23.3 The measured crate behaviour

Before the repair, `EC_KEY_set_private_key` preserved the sign and
`stage_private_scalar`'s `value.neg != 0` test sent the scalar to the generic
Montgomery arm (`sign_count` did not advance); that arm also signs the
magnitude, so the published `s` was already the authority's. The defect was the
**arm**, not the signature: the `neg` arm was a control-flow observation on a
contract-invalid flag that is not an error path, so §2.4's public-invalid-error
clause did not cover it.

After the repair, the same inputs import with `1` and an empty queue, store the
sign at the fixed four-limb width, take the typed arm (`sign_count` advances),
produce the authority's `s`, verify `1` under `Q = |d|·G` and `0` under
`Q = d·G` (`ECDSA_do_verify`, and `ECDSA_verify` on the DER encoding). This is
asserted by
`ec::ecdsa_ossl::tests::a_negative_private_scalar_takes_the_typed_arm_and_signs_its_magnitude`.

### 23.4 Decision and reasoning

**Accept it, store the sign, sign the magnitude — match the authority.** The
authority has defined behaviour here (import 1, sign succeeds, empty queue), so
refusing at import or at signing would narrow the accepted domain and be a
compatibility break for a contract-invalid input that the authority does not
refuse. Because the crate now reproduces the authority's signature and import
observables exactly, this is not a §17 divergence in the public behaviour; the
caller-visible consequence (the signature does not verify under the public point
derived from the signed scalar) is recorded rather than "fixed", because it is
also the authority's.

### 23.5 How the arm is removed

The sign is stored as **data** and never selects a path:

- `new_fixed_width_private` and `establish_private_scalar_storage` stage with a
  new sign-agnostic `stage_magnitude` and keep the operand's `neg` on the
  fixed-width object; a negative scalar is no longer sent to the `BN_dup`
  fallback for its sign (only a wider-than-four-limb magnitude is).
- `stage_private_scalar` reads only `d.len() == LIMBS`; it does not read `neg`.
- `adopts_scalar` therefore has no `neg` term. Its only remaining predicate is
  the fixed width, and every admitted P-256 private scalar — positive or
  negative — has that width. The `neg` arm is **unreachable by construction**,
  not relocated, and no probability or public-invalid-error argument is used.
- `private_scalar_kdf_input` still consumes the magnitude, matching the
  authority's `BN_bn2binpad(d, 96)`; the probe measures that `BN_bn2binpad`
  writes the same 96 bytes for `d` and `-d` (transcript's final block).
- The §3.11 five-limb refusal is unchanged: a five-limb negative magnitude is
  stored with `BN_dup` and refused by the generic width check at the authority's
  coordinate.

### 23.6 Tests, mutation, gate

- New: `a_negative_private_scalar_takes_the_typed_arm_and_signs_its_magnitude`
  (authority constants, preserved sign, four-limb storage, empty error queue,
  typed arm, both `ECDSA_do_verify` and `ECDSA_verify` outcomes).
- New: `ec::p256::fixed_base::tests::magnitude_staging_ignores_the_sign`.
- Extended: `fixed_width_private_storage_preserves_the_value`,
  `establish_private_storage_widens_in_place` (negative cases and sign
  preservation).
- **Mutation demonstrated:** reinstating `value.neg != 0` in
  `stage_private_scalar` fails the new test at the `sign_count` assertion
  (`left: 0`, `right: 1`), i.e. the scalar falls back to the generic arm. The
  mutation was applied, run, and reverted.
- `cargo fmt --all -- --check`: 0.
- `cargo clippy --all-targets -- -D warnings`: 0.
- `cargo test --lib ec::`: 151 passed / 0 failed / 1 ignored.
- `cargo test --lib -- --test-threads=4`: **2674 passed / 0 failed / 56
  ignored** (floor 2672 / 0 / 56; the two new tests account for the +2).
- `forensics/tools/frc_package.py --write`, then `--check`: 0.

The test profile used no test debuginfo and no incremental build
(`CARGO_PROFILE_TEST_DEBUG=0`, `CARGO_INCREMENTAL=0`, `CARGO_BUILD_JOBS=2`) after
the court first reached its 4 GiB cgroup ceiling during a default-profile build
(`memory.peak` 4,294,967,296; `oom_kill` 0). That failure is a build-profile
memory limit, not a test result; the reduced profile is the one reported above.

### 23.7 What remains undetermined

- No timing, cache, branch-predictor or constant-time claim is made. This is a
  control-flow and compatibility result on one candidate, one authority, one
  compiler and one build.
- The import-time masked length read of §3.8 remains; the sign is no longer part
  of it.
- No `SAFETY_DISCHARGED` or `SAFE_COMPATIBLE` promotion.
