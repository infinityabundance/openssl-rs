# MECH-01 design — fixed-width secret scalars and the remaining `i < len` ingress

Subject: the obligation MECH-03 left open — `import_scalar`'s presence test
`i < d.len()` in `src/ec/p256/fixed_base.rs`, and the same mechanism at the two
other BIGNUM→`[u64;4]` staging sites.

Named `MECH01-DESIGN` because the mechanism is the **MECH-01** variable-length
storage mechanism (`CLASSIFICATION.md` §4, MECH-01), not the MECH-03 arithmetic
that was repaired. This is a **contract-analyst** document (§15): it changes no
source file and asserts no safety graduation. It is a design note, not a receipt.

| item | value |
|---|---|
| source identity | `staging` = `8abb5238` (as handed to this task) |
| evidence identity | `classification-post-mech03.json`, subject `openssl_rs-5db681622f212b68`, sha256 `bf4fcae2…`, **debug test binary, NOT the shipped DSO** |
| release evidence | `classification-post-mech03-release.json`, subject `openssl_rs-dadbbb71ae3eb5b7`, sha256 `1fd60469…`, **release test binary, still NOT the shipped DSO** |
| shipped DSO | `artifacts/phase2/install/lib/libcrypto.so.3` `6188dbdc…` — not measured here and not addressed by this design |
| method | read-only source and evidence review. No build, no test, no valgrind, no Miri was run by this task. All numeric claims are quoted from the committed JSON, all source claims carry `file:line` |
| AGENTS.md sections applied | §0–§3 (ownership, valid values, fallible arithmetic), §5 (secret-bearing memory), §7 (graduation), §9 (safe abstractions), §10 (aliasing/layering), §15 (roles), plus §8/§11/§12 for the evidence axes |

Where a statement is an **inference** from source rather than a measurement, it
is labelled `[inference]`. The evidence set has no DWARF and no Rust source
lines (`classification-post-mech03.json` `subject.debug_info`, `top.source_line:
null`), so source attribution is by symbol and by the classifier's `phase`
field, never by line.

---

## 0. Why this document exists

The independent review (`REVIEW-mech03.md` §4, §8, D5) confirmed that
`import_scalar` is **memory-safe** — `slice::get` cannot read out of bounds and
`src.len() > LIMBS` refuses a wide operand — but that the ingress still branches
on a **secret-derived length**. The review declined to close the obligation:

> "the presence test `i < d.len()` inside `slice::get` (plus the `src.len() >
> LIMBS` branch and the `len` operand of `constant_time_lt_s`). … the branch,
> not the mask, is what depends on the secret-derived length."
> — `REVIEW-mech03.md:190-196`

The question this document answers is therefore **not** "is it UB" (it is not)
but **which representation change makes a secret scalar's length stop being a
function of its value**, at what cost, and with which residual.

---

## 1. What the evidence actually shows (and one correction to the framing)

### 1.1 The two new sign-final contexts

The post-MECH-03 classification attributes to MECH-10 ("unattributed
uninitialised-value use") two contexts on the reachable sign path, both new
relative to `classification.json`:

| context | top frame | stack above it | runs | phase | weight |
|---|---|---|---|---:|---:|
| `240fc233f676ea94` (L10393-10497) | `openssl_rs::ec::p256::fixed_base::import_scalar` (offset `0xc1`) | `try_sign_scalar` → `ossl_ecdsa_simple_sign_sig` → `ECDSA_do_sign_ex` | sign 2 / control 2 | `sign-final` | 2 |
| `b8af84a47d0f2d3e` (L11402-11510) | `<usize as SliceIndex<[u64]>>::get` (offset `0x1c`) | `<[u64]>::get::<usize>` → `import_scalar` → `try_sign_scalar` → … | sign 2 (8 errors) / control 2 | `sign-final` | 8 |

These are the **only** new sign-interior occurrences. The other 14 MECH-10
contexts are `try_inverse_order` / `checked_sub` / `memmove` /
`copy_from_slice` contexts whose classifier `phase` is `verify` or `sign-setup`
and whose `prohibited` is `no` (sampled: `0350972afedc9bda` L9947-10052,
`06f1af145ffd27d6` L10053, `391cd64a7d3e82ed` L10498-10590,
`a2f2fdfecf7e47a4` L11046-11126, `cde86220360ba100` L11512-11590; §8.7).
They are the **same** `try_inverse_order` staging copy (`fixed_base.rs:721`)
reached from `ECDSA_do_verify`, i.e. public-data staging under the harness's
un-declassified-public-key over-taint (`CLASSIFICATION.md` §4 MECH-04/MECH-10),
not new secret-interior leaks. That is why the *same code* appears at both
classifications: the mechanism is length-shaped on both paths; only the secrecy
of the operand differs.

**So "MECH-10 1→16 contexts, weight 2→36" is not 16 new leaks.** The
secret-interior subset is 4 contexts / 10 of the 23 sign weight
(`import_scalar` 2 + `get` 8). The remaining 13 sign + 13 `_ex` weight is
verify/setup staging on data the harness left tainted. The growth is real; its
attribution is narrower than the headline number.

### 1.2 Why a length read is an *undefined-value use* `[inference]`

`taint_magnitude` taints only the **limbs**, never the `Vec` length
(`src/ec/ecdsa_ossl.rs:1147-1180`, `d.len() * 8` starting at `d.as_ptr()`). So a
`len` that came from `normalise`'s branch (`src/bn/limbs.rs:41-45`) is a
*defined* number (its value was decided by control flow, and valgrind tracks
data flow, not control dependence). A `len` that came from

```rust
let nonzero = ((limb | limb.wrapping_neg()) >> 63) as usize;
keep = nonzero * (i + 1) + (1 - nonzero) * keep;
...
unsafe { v.set_len(keep) };
```

— `src/bn/limbs.rs:63-77` (`normalise_branchless`) — is a **data-flow function of
the tainted limbs**, so the stored length word itself is tainted. The same is
true of `normalise_consttime` (`src/bn/limbs.rs:241-277`), whose own doc says
"the length remains observable to a caller that asks for it" (`:234-238`).

Consequence: for any secret BIGNUM written through `store_coordinate`
(`src/ec/smpl.rs:2643-2659` → `normalise_branchless` at `:2656`), every later
`d.len()` is a use of an undefined value. That is the mechanism behind:

* MECH-01's allocator/memmove contexts (`parts_fallible` clones by `len`,
  `src/bn/bignum.rs:310-315`; `try_assign_limbs`, `:277-295`);
* the new `SliceIndex::get` context (the bounds test `i < len`,
  `src/ec/p256/fixed_base.rs:781`);
* the `checked_sub`/`RangeTo::index_mut` contexts at `try_inverse_order`
  (`src/ec/p256/fixed_base.rs:721`), because `[..operand.d.len()]` on `[u64;4]`
  lowers to `checked_sub(len, 0)`.

`r` and `s` are re-stored through `BN_nnmod`→`store`→`normalise`
(`src/bn/arith.rs:545-591`, `src/bn/bignum.rs:409-421`), so *their* lengths are
defined-but-value-derived; `k⁻¹` is written through `store_coordinate`, so its
length is tainted. That asymmetry is why `import_scalar(kinv)` is the operand
that fires the new context while `import_scalar(d)` does not, even though both
are "secret-derived lengths" at source level.

This is exactly what MECH-01's `route_evidence` records:
`"src/bn/limbs.rs:63-77 (normalise_branchless: value-derived length installed by
set_len)"` (`classification-post-mech03.json:11746`). The design must therefore
address the **producer of the length**, not only the consumer.

### 1.3 Count movement, attributed

| mechanism | pre contexts | post contexts | pre weight (sign) | post weight (sign) | attribution |
|---|---:|---:|---:|---:|---|
| MECH-01 (variable-length storage) | 12 (`CLASSIFICATION.md:73`) | 15 (`classification-post-mech03.json:11775`) | 110 | 100 sign + 17 ex (`:11776-11781`) | `store_coordinate`'s tainted `len` reaches clone/alloc/copy/teardown; the count moved because MECH-03 added new typed write-backs and re-ordered the path |
| MECH-05 (predicates) | 6 (`CLASSIFICATION.md:77`) | 12 (`:11954`) | 17 | 26 sign + 13 ex (`:11955-11960`) | the new contexts include the `i < len` and `len > LIMBS` predicates on a tainted `kinv` length; the rest is the pre-existing `k==0`/`r==0`/`BN_ucmp` set |
| MECH-10 (unattributed) | 1 (`CLASSIFICATION.md:82`) | 16 (`:12187`) | 2 | 23 sign + 13 ex (`:12188-12193`) | §1.1: 4 contexts / 10 sign weight are sign-final; the rest are verify/setup staging |

Context ids are not stable across rebuilds (`REVIEW-mech03.md:357-371`; the
post set has 93 merged vs 112 pre with no shared ids), so only mechanism labels
and weights are usable — not membership.

---

## 2. Q1 — Trace of every secret-bearing scalar on the P-256 signing path

`LIMBS = 4` and the moduli are `src/ec/p256.rs:122-128`. `P256Scalar`,
`SecretLimbs4`, `Canonical4` are fixed `[u64; 4]` with volatile wipe on `Drop`
(`src/ec/p256.rs:196-247`, `:299-324`, `:1345-1347`). A `P256Scalar` **has no
length field at all**.

The path is: `ECDSA_do_sign[_ex]` → `ossl_ecdsa_simple_sign_sig`
(`src/ec/ecdsa_ossl.rs:594-843`) → `ecdsa_sign_setup` (`:340-508`) and
`try_sign_scalar` (`src/ec/p256/fixed_base.rs:818-863`). `setup` is also behind
the public `ECDSA_sign_setup` (`src/ec/ecdsa.rs:192-202` → method table →
`ossl_ecdsa_simple_sign_setup`, `src/ec/ecdsa_ossl.rs:551-572`).

### 2.1 Trace table

`len` = `BigNum.d.len()` (significant limbs). `cap` = `Vec::capacity()`
(allocation extent). Both are distinguished because different reads depend on
them (§2.2).

| # | value | step | holder / type | allocated at | `len` derived from the secret? | `cap` derived? | other notes |
|---|---|---|---|---|---|---|---|
| S1 | `d`, private scalar | key object | `EcKey.priv_key: *mut BigNum`, `BN_FLG_SECURE` | `BN_secure_new` `src/ec/key.rs:558` | **yes**, value-derived, **defined** (via `BN_priv_rand_range_ex` `:624` → `store`→`normalise` `bignum.rs:409-421`) | yes, growth history | import path also `EC_KEY_set_private_key` `key.rs:1377+`, `ossl_ec_key_fromdata` `backend.rs:628+`, dup `backend.rs:957` |
| S2 | `d` typed | sign ingress | `P256Scalar { limbs: SecretLimbs4([u64;4]) }` | stack, `import_scalar(d)` `fixed_base.rs:844` | **no** (no length exists); the *copy* into it reads S1's `len` (`:769-783`) | n/a | wiped on drop `p256.rs:220-247` |
| S3 | `k`, nonce | draw | `*mut BigNum`, `BN_FLG_SECURE` | `BN_secure_new` `ecdsa_ossl.rs:395` | **yes**, value-derived, **defined** (`store`→`normalise` after `ossl_bn_mask_bits_fixed_top` `bignum.rs:2211`, `:2188-2216`) | yes (≥5: `BN_bin2bn` of 33 B, `rand.rs:1080`) | deterministic branch `rand.rs:905-1132`; random branch `:788-856`; `0xff` top byte `:961`; mask `:1098` |
| S4 | `k` staging | kG and inverse | `[u64;4]` local | `try_fixed_base_mul` `fixed_base.rs:632-633` and `try_inverse_order` `:715-721` | **no** destination len; the **copy** is `k[..scalar.d.len()]` / `ordinary[..operand.d.len()]` — S3's `len` | n/a | two separate length-sized copies of the same secret |
| S5 | `k⁻¹` typed | inverse interior | `P256Scalar inverse` + `Canonical4 canonical` | stack, `try_inverse_order` `fixed_base.rs:724-726` | **no** | n/a | `P256Scalar::invert` uses public exponent `ORDER_MINUS_2` with a fixed 256-iteration loop (`p256.rs:1441-1456`) |
| S6 | `k⁻¹` BIGNUM | inverse output | same `k` object (in-place `ossl_ec_group_do_inverse_ord(group,k,k)`) `ecdsa_ossl.rs:490` | `store_coordinate(r=k, …)` `fixed_base.rs:727` → `smpl.rs:2643-2659` | **yes, and the length word is data-flow *tainted*** (`normalise_branchless`, `limbs.rs:63-77`) | unchanged from S3 (≥5) | this is the operand behind the new `import_scalar`/`get` contexts |
| S7 | `r` BIGNUM | `r = x(R) mod n` | `*mut BigNum` (`BN_new`) | `ecdsa_ossl.rs:396`; written by `BN_nnmod(r,x,order)` `:479` → `arith.rs:545-591` → `store`→`normalise` | **yes**, value-derived, **defined** | yes | `x` came from `EC_POINT_get_affine_coordinates` `:473` (which wrote through `store_coordinate`) |
| S8 | `r` typed / published | typed arm + output | typed: `P256Scalar` from `import_scalar(r)`; output: `(*ret).r` `ecdsa_ossl.rs:638/710/729` | stack / `BN_new` | no (typed) / yes (BIGNUM, public output) | — | `r` becomes public when the signature is published; declassification test `declare_signature_public` `ecdsa_ossl.rs:1183-1197` |
| S9 | `t = r·d`, `u = t+m`, `out = u·k⁻¹` | typed arithmetic | `P256Scalar` ×3 | `fixed_base.rs:848-854` | **no** | n/a | all kernel ops fixed-pattern over `[u64;4]` (`p256.rs:1390-1396`) |
| S10 | `s` | output | `(*ret).s: *mut BigNum` `ecdsa_ossl.rs:638`; written by `declassify_coordinate` `fixed_base.rs:856` → `smpl.rs:2673-2677` | `BN_new` `:639` | yes, **tainted** `len` (same `normalise_branchless`) | yes | `s` is the published output; `BN_is_zero(s)` rejection `:815` is permitted (MECH-05) |
| S11 | KDF intermediates | nonce derivation | `random_bytes [u8;64]` `rand.rs:926`; `digest [u8;64]` `:927`; `private_bytes [u8;96]` `:932`; `k_bytes: OwnedBuf(num_k_bytes)` `:945`; `i: u8` `:1012`; `done: usize` `:1013` | stack / owned buffer | **no** — every buffer length is a public constant or `bytes(public order)+1` (`:931`) | n/a | **but the copies that fill them read `len`**: `BN_bn2binpad(priv_)` `:966-972` → `padded_bytes` `bignum.rs:1503-1521` (`bit_len(d)`, `div_ceil`) and `to_bytes` `:1296-1305` (`v.get(...)`) |

### 2.2 `len` versus capacity

* **`len`** is the secret-derived significant-limb count. Reads that depend on
  `len`: `slice::get`/`RangeTo` bounds tests (`fixed_base.rs:721`, `:781`), the
  `len > LIMBS` refusals (`:718`, `:770`), `constant_time_lt_s(i, n)`
  (`:780`), `bit_len`'s scan bound (`limbs.rs:350-355`, bounded by `len`),
  `to_bytes`'s `v.get` (`bignum.rs:1296-1305`), `try_clone_slice(&b.d)`
  (`:310-315`), `try_assign_limbs`' copy and reservation (`:277-295`),
  `BN_is_one`'s `d.len() == 1` (`:916-924`), `limbs::cmp`'s trim loop
  (`limbs.rs:328-347`).
* **`cap`** is the allocation extent. It is not a value read, but it is
  **secret-sized**: it results from growth sized by past `len`-sized stores
  (`reserve_cleansed`, `limbs.rs:123-136`; `grow_cleansed`, `:144-153`). Its one
  consumer is the wipe bound `cleanse_storage` (`limbs.rs:92-101`, loop over
  `capacity()`), reached from `cleanse_replaced` (`bignum.rs:363-370`) and
  `BN_clear_free`/`BN_free` (`:659-663`, `:682+`). That is MECH-01's teardown
  context `78b650…` (`CLASSIFICATION.md:116-119`) and `REVIEW-mech03.md` D6.
* The **typed** holders (S2, S5, S9) have **no** length and **no** capacity:
  their extent is the compile-time constant `LIMBS`, which is public geometry.

There is also a third object: the `OwnedBuf`/`Vec` **allocation pointer**, which
is a function of allocation history, not of the value directly, and is not read
by the secret arithmetic except through `cap` at teardown.

### 2.3 Nonce-derivation intermediates

`ossl_bn_gen_dsa_nonce_fixed_top` (`src/bn/rand.rs:905-1132`) is
`SHA512(i ‖ d_padded ‖ message ‖ random)` with rejection below the order. Its
buffers are deliberately fixed-width (S11), which is correct: the *public
lengths* are 64/64/96/33 bytes. The residual is that **filling** `private_bytes`
goes through `BN_bn2binpad`, whose pre-check is `bit_len(d).div_ceil(8) >
tolen` (`bignum.rs:1509`) and whose write is `to_bytes`'s per-byte
`v.get(bitpos/64)` (`:1296-1305`). Both are value-dependent in `d`, which is
MECH-06 and is *not* fixed by any of the three designs below unless `d` is made
typed or fixed-top (step 4 / design A).

---

## 3. Q2 — Every consumer that reads a secret-derived length

Reachability is relative to the **default P-256 ECDSA sign** path
(`ECDSA_do_sign`/`ECDSA_do_sign_ex`, standard group).

| # | consumer | file:line | reads | on sign path? | observation |
|---|---|---|---|---|---|
| C1 | `import_scalar` | `fixed_base.rs:769-783` | `len > LIMBS`, `constant_time_lt_s(i,n)`, `get(i)` | **yes** (r,d,kinv,m) | the open obligation; safe, but length-shaped |
| C2 | `try_inverse_order` | `fixed_base.rs:718-721` | `operand.d.len() > LIMBS`, `ordinary[..len]` | **yes** (k); also verify (public s) | second staging site; `checked_sub`/`RangeTo` contexts |
| C3 | `try_fixed_base_mul` | `fixed_base.rs:629-633` | `scalar.d.len() > LIMBS`, `k[..len]` | **yes** (k → kG); keygen/pubkey | third staging site |
| C4 | `store_coordinate` | `smpl.rs:2643-2659` | writes `normalise_branchless`; `reserve_cleansed(src.len())` | **yes** (k⁻¹, R.x/y/z, s) | *producer* of the tainted length; the `reserve` width is the caller's public constant (4 for a canonical scalar, 1 for the `z` flag at `fixed_base.rs:669`) |
| C5 | `normalise` | `limbs.rs:41-45` | `while v.last()==0` | **yes** (k,d,r,m via `store`) | value branch; produces a *defined* length |
| C6 | `normalise_branchless` | `limbs.rs:63-77` | value→`set_len(keep)` | **yes** (C4) | produces a **tainted** length |
| C7 | `normalise_consttime` | `limbs.rs:241-277` | value→`set_len(keep)`, public `width` | no (exponentiation paths; `arith.rs:1664-1677`) | same class; not on ECDSA sign |
| C8 | `BN_is_zero`→`limbs::is_zero` | `bignum.rs:900-908`, `limbs.rs:323-325` | `all(l==0)`, short-circuit | **yes** (`k==0` indirectly, `r==0`, `s==0`, keygen) | MECH-05; value predicate, loop bounded by `len` |
| C9 | `BN_ucmp`→`limbs::cmp` | `arith.rs:1338-1349`, `limbs.rs:328-347` | trim loops + early return | **yes** (nonce rejection `rand.rs:1102`) | MECH-05/MECH-06 |
| C10 | `BN_is_one` | `bignum.rs:916-924` | `d.len() == 1 && d[0] == 1` | **yes** (affine `Z==1`, `smpl.rs:891-917`) | length *and* value; assumes normalisation |
| C11 | `BN_is_word` | `bignum.rs:932-940` | `b.d == limbs::from_u64(w)` (Vec equality includes `len`) | not in sign (tests/other) | assumes normalisation |
| C12 | `ossl_bn_is_word_fixed_top` | `bignum.rs:2234-2249` | `is_empty` branch, `d[0]`, loop over `d[1..]` | **yes** (`k==0`, `ecdsa_ossl.rs:461`) | MECH-05; assumes non-empty means non-zero-value limbs present |
| C13 | `padded_bytes` / `BN_bn2binpad` | `bignum.rs:1503-1521`, `:1530-1535` | `bit_len(d)`, `div_ceil` | **yes** (`d` in nonce KDF, `rand.rs:966`) | MECH-06 |
| C14 | `to_bytes` | `bignum.rs:1296-1305` | `v.get(bitpos/64)` per output byte | **yes** (via C13) | loop bound public, per-byte branch on `len` |
| C15 | `BN_num_bits` | `bignum.rs:852-860`, `limbs.rs:350-355` | `rposition` over limbs | **yes** (order/`d` bit lengths; `ecdsa_ossl.rs:418`, `:666`, `rand.rs:814`, `:931`) | value scan; bounded by `len` |
| C16 | `parts_fallible`→`try_clone_slice` | `bignum.rs:310-315` | clone size = `len` | only on the **generic fallback** (`mont.rs:793`) | allocation sized by secret `len`; MECH-03 fallback |
| C17 | `try_assign_limbs`/`BN_copy` | `bignum.rs:277-295`, `:798-808` | reserve/copy = `src.len()` | **yes** (`BN_copy((*ret).r, in_r)` `ecdsa_ossl.rs:733`) | copy sized by `len` |
| C18 | `cleanse_storage` | `limbs.rs:92-101` | loop over `capacity()` | **yes** (teardown of `k`, `s`, `d`) | MECH-01 teardown |
| C19 | `magnitude`/`parts`/`parts_borrowed` | `bignum.rs:302-330`, `:344-349` | borrow whole slice | yes, as inputs to C8/C9/C15/C16 | no length read themselves; the *consumer* reads it |
| C20 | `bn_get_top` | `bignum.rs:2127-2133` | `len` → `c_int` | no (key import, `backend.rs:689`) | ABI helper |
| C21 | `BN_num_bits` on `d` in key export / `i2d` | `ec/asn1.rs`, `ec/backend.rs` | value-based | no | not sign |

**Reachable sign-path set:** C1, C2, C3, C4, C5, C6, C8, C9, C10, C12, C13,
C14, C15, C17, C18. The *secret-interior* subset (value is secret at the time of
the read) is C1–C6, C12 (on `k`), C13/C14 (on `d`), C17 (on `r`), C18 (on
`k`/`s`/`d`). C8/C9/C10 on public operands are permitted; C16 is fallback-only.

---

## 4. Q3 — Three designs

All three preserve `BigNum`'s `#[repr(C)]` layout (`bignum.rs:91-99`) and every
exported symbol; none proposes an ABI-signature change. They differ in **which
representation stops carrying a value-derived length** and therefore in what
becomes inexpressible.

### 4.1 Design A — fixed-width secret-scalar storage in `BigNum`

**Shape.** Give `BN_FLG_FIXED_TOP` real storage semantics: for a flagged
`BIGNUM`, `d.len()` is the caller-declared **public width** (4 for a P-256
scalar) and trailing zero limbs are retained; every `store` targeting a flagged
`BigNum` preserves the width instead of trimming. This is the authority's own
`top = dmax` convention (`bignum.rs:2170-2179`), which the crate currently
models as a *marker only* ("No behaviour here branches on them yet",
`bignum.rs:1140-1142`). Producers mark `d`, `k`, `k⁻¹` fixed-top at the point
they are written. No field is added; the flag already exists, so the `repr(C)`
layout is untouched.

**What happens to `i < len`.** For a flagged value it **disappears**: `len` is
the constant 4, the loop bound is public, `get`/`[..len]` are always in bounds,
and the refusal `len > LIMBS` is structurally impossible. It is *eliminated* for
every value the crate produces. It survives only for an **unflagged external**
`BIGNUM` supplied by an application through `ECDSA_do_sign_ex` (the caller's
`kinv`/`r`), which cannot be controlled by this representation change.

**Public metadata that remains.** The fixed width (4) and the allocation extent.
The value's bit length is still computable by `BN_num_bits` (value-based,
unchanged) and is legitimately public for published `r`/`s`. For `d`, the key's
bit length is already exposed by the public `BN_num_bits` API; the change is
that the **signing interior stops reading it**, not that it becomes secret.

**ABI / `repr(C)` / generic semantics.** Layout: preserved (flag only). Exported
symbols: unchanged. **Generic `BIGNUM` semantics: changed by design.** The
"no trailing zero limbs" invariant (`limbs.rs:10-12`) becomes conditional on the
flag; every consumer that tests the *representation* rather than the value must
become flag-aware — at minimum `BN_is_one` (`bignum.rs:916-924`), `BN_is_word`
(`:932-940`), `ossl_bn_is_word_fixed_top`'s `is_empty` (`:2241`), and any
`d.len()`-sized allocation in `arith`/`mont`/`exp`. Consumers that are already
value-based survive trailing zeros: `bit_len` (`limbs.rs:350-355`), `cmp`
(`:328-347`), `is_zero` (`:323-325`), `to_bytes` (`bignum.rs:1296-1305`).

**Cost / blast radius.** ~12 files: `bn/{bignum,limbs,arith,mont,exp,rand}.rs`,
`ec/{smpl,key,lib,ecdsa_ossl}.rs`, `ec/asn1.rs`, `ec/backend.rs`, plus the full
test suite. High semantic risk; needs BOUNDARY-level independent audit and a
SEAL for the shipped DSO. It also *creates* the two-representations state during
migration (flagged in `bn`, unflagged at some boundaries), which §5 of the brief
names as a refusal condition unless the migration lands atomically.

**Verdict.** The only *complete* elimination. Rejected **for this batch**:
blast radius, generic-semantics change, and a migration that is not obviously
atomic. It is the right end state for `d` if the residual must reach zero.

### 4.2 Design B — keep the scalar in `P256Scalar` from generation onward

**Shape.** The nonce pipeline becomes typed end to end: the nonce draw produces
a `P256Scalar` (from the KDF bytes, same mask and `< n` rejection); `k·G` uses a
typed entry to the existing comb (which already consumes `[u64;4]`, see
`fixed_base.rs:632-652`); `r = x mod n` is
`P256Scalar::from_canonical_reduced(&x_limbs)` (`p256.rs:1362-1366`) instead of
`BN_nnmod`; `k⁻¹` is `P256Scalar::invert` (`p256.rs:1441-1456`); the final
arithmetic is the existing typed arm. `BIGNUM`s are produced only for the ABI:
the published `r` and `s`, and `kinv` only when the public `ECDSA_sign_setup` is
actually called. On the default `ECDSA_do_sign` path, `kinv` is **never a
BIGNUM**.

**What happens to `i < len`.** **Eliminated** for `k`, `r` and `k⁻¹` on the
default P-256 path: those values have no length field. It remains **exactly
once per genuinely BIGNUM operand** — `d` from the key object, and
caller-supplied `in_kinv`/`in_r` — at a single contracted adoption boundary
(design C below). That is a reduction from four `import_scalar` operands plus
two other staging sites to one boundary read per external operand.

**Public metadata that remains.** None new. `r`/`s` are published; `kinv` is
exported only by the `ECDSA_sign_setup` ABI; `d`'s `BigNum` is untouched, so
`BN_num_bits(d)`/serialisation are byte-identical.

**ABI / `repr(C)` / generic semantics.** All preserved. No change to `BigNum`.
The one dual representation is typed `r` for the arithmetic plus the `BIGNUM` `r`
that is the published component — a **one-way declassification**, not a
conversion in the hot path, and the BIGNUM is never read back into the typed
interior. `kinv` has no dual representation on the internal arm.

**Cost / blast radius.** `src/ec/ecdsa_ossl.rs`, `src/ec/p256.rs`,
`src/ec/p256/fixed_base.rs`, `src/bn/rand.rs` (4 files; `ec/mult.rs` if the
typed comb entry is exposed there). The typed nonce draw must reproduce the
authority's KDF and rejection exactly — the expensive part, and the one that
needs differential evidence.

**Verdict.** Recommended. It eliminates the mechanism for every secret the crate
owns, without touching generic `BIGNUM` semantics, and confines the residual to
one auditable boundary.

### 4.3 Design C — sidecar fixed-width representation produced at the boundary

**Shape.** One `SecretScalar`/`FixedScalar4` type with a single
`from_bignum(&BigNum) -> Option<Self>` adoption that contains today's
four-iteration loop and `len ≤ LIMBS`/`neg` refusals. All three staging sites
(`import_scalar`, `try_inverse_order`, `try_fixed_base_mul`) use it. `BigNum`
untouched.

**What happens to `i < len`.** It **remains, once per operand**, and is
centralised. This is **relocation, not elimination.** It also does not change
the *producer*: `store_coordinate` still installs a tainted length in `kinv`, so
the `SliceIndex::get` context in §1.1 persists unchanged. C alone therefore
cannot close the obligation the review left open.

**Public metadata / ABI / semantics.** Unchanged. `repr(C)`, exported ABI and
generic semantics all preserved trivially because nothing outside the typed
module changes.

**Cost / blast radius.** `src/ec/p256.rs` + `src/ec/p256/fixed_base.rs`
(2 files), behaviour-identical.

**Verdict.** Necessary as **B's ingress contract**; insufficient alone; must
never be reported as `SAFETY_DISCHARGED` or as a reduction.

### 4.4 Comparison

| property | A (fixed-top `BigNum`) | B (typed from generation) | C (boundary sidecar) |
|---|---|---|---|
| `i < len` for `k`, `k⁻¹`, `r` on the default path | eliminated | eliminated | **retained** (relocated) |
| `i < len` for `d` | eliminated for a flagged key | one boundary read | one boundary read |
| `i < len` for caller-supplied `kinv`/`r` | one read (unflagged) | one boundary read | one boundary read |
| removes the tainted length installed by `store_coordinate` | yes | yes (kinv no longer written) | **no** |
| removes `BN_nnmod` for `r` (MECH-02) | no (unless store changes) | yes | no |
| fixes MECH-06 (`bit_len(d)`/`Bytepad`) | only if stores change | yes if `d` is typed (step 4) | no |
| changes generic `BIGNUM` semantics | **yes** | no | no |
| `repr(C)` layout | preserved (flag only) | preserved | preserved |
| exported ABI | preserved (semantics of `BN_is_one`/`is_word` change) | preserved | preserved |
| two representations live | yes (during/after migration) | once, one-way declassification of published `r` | no |
| files touched | ~12 | ~4 | ~2 |
| verification level needed | BOUNDARY + SEAL | BATCH + BOUNDARY | FAST + BATCH |

---

## 5. Q4 — Recommendation

**Recommend Design B, realised with Design C as its ingress contract.**

### 5.1 Against the AGENTS.md standard

* **Eliminate vs relocate.** B *eliminates* the length assumption for every
  secret the crate produces: `P256Scalar` has no length, so "the loop bound is a
  secret" becomes inexpressible rather than merely unreachable. B *relocates*
  the residual for the two operands whose storage the crate does not own —
  `d` (inside the ABI-visible `EC_KEY`) and an application-supplied
  `kinv`/`r` — into one `SecretScalar::from_bignum` boundary with a stated
  contract. C alone is relocation only and does not remove the tainted length
  that produces the new contexts; it is not offered as the fix.
* **Hidden must be zero.** The obligations B retains are enumerated in §5.2 and
  each has a named site and a verification; none is unreported. In particular
  the `len ≤ LIMBS`/`neg` refusals and the single `get(i)` bounds test are part
  of the boundary contract, not assumptions left to callers.
* **§5 secret memory.** B keeps the secret classification explicit: `r`/`s` are
  `PUBLIC_DATA` after declassification; `k`, `k⁻¹`, `d`, and the intermediates
  are `SECRET_DATA` in fixed-width owners with volatile `Drop`
  (`p256.rs:220-247`, `:319-324`); `kinv` is not materialised as a
  `CLEANSING_REQUIRED` heap object on the default path at all.
* **§9 safe abstractions.** `P256Scalar` can only be constructed from a
  fixed-width source or through the one adoption boundary, so a new caller
  cannot reintroduce a length-dependent read without changing the type.
* **§10 layering.** The C ABI façade stays raw-pointer; the ownership layer is
  the owner types; the interior is `[u64;4]` safe Rust.

### 5.2 Eliminated / relocated / hidden

| category | item |
|---|---|
| **eliminated** | `import_scalar(kinv)` and `import_scalar(r)` on the default path; `try_inverse_order`'s `operand.d.len()` staging of `k`; `try_fixed_base_mul`'s `scalar.d.len()` staging of `k`; the `store_coordinate` write-back of `k⁻¹` into a `BIGNUM`; `BN_nnmod(r, x, order)` for `r` (MECH-02's nonce-independent half) |
| **relocated** | one secret-derived length read and `neg`/`len > LIMBS` refusal per **external** operand (`d`, caller-supplied `kinv`/`r`), inside `SecretScalar::from_bignum` |
| **hidden** | **none**: the boundary contract names the read, the refusal semantics, and the caller's obligation; the declassification of `r`/`s` is named at `store_coordinate`/`declassify_coordinate`; the teardown wipe of any remaining secret `BIGNUM` (`kinv` via the ABI, `d` in the key) is named at `BN_clear_free`/`cleanse_storage` |
| **retained, documented** | the generic fallback for non-P-256 groups; MECH-05's `k==0` predicate; MECH-06 unless step 4 is taken; `cleanse_storage(capacity)` at teardown; MECH-08's release-kernel question; MECH-04's verify over-taint |

### 5.3 Ordered migration

| step | change | files | reduces the mechanism? |
|---|---|---|---|
| **0** | `SecretScalar`/`FixedScalar4` + one `from_bignum` adoption; route `import_scalar`, `try_inverse_order`, `try_fixed_base_mul` through it. Behaviour-identical. | `ec/p256.rs`, `ec/p256/fixed_base.rs` | **no** — enabling refactor; report it as such |
| **1** | **Typed `k⁻¹` hand-off**: adopt `k` once via the boundary, compute `P256Scalar::invert`, and pass the typed value into `try_sign_scalar`; the internal arm stops allocating/writing a `BIGNUM` `k⁻¹`; `ECDSA_sign_setup` materialises one only for its ABI callers. | `ec/p256/fixed_base.rs`, `ec/ecdsa_ossl.rs` | **yes** — first reduction |
| **2** | **Typed `k·G` and typed `r`**: add a `[Limb;4]`/`P256Scalar` entry to the comb; compute `r` by `P256Scalar::from_canonical_reduced` instead of `BN_nnmod`; the `BIGNUM` `r` is written only as the published component. | `ec/p256/fixed_base.rs`, `ec/p256.rs`, `ec/ecdsa_ossl.rs` | yes — removes MECH-02's `BN_nnmod` for `r` |
| **3** | **Typed `try_sign_scalar`**: typed operands for `r`/`kinv`; `d` and `m` via the boundary. Both arms complete (typed or generic), never mixed. | `ec/p256/fixed_base.rs`, `ec/ecdsa_ossl.rs` | yes — residual becomes `d` + external |
| **4** | **Typed `d` into the nonce KDF** (optional, separate mechanism): serialise `d` as fixed-width 4-limb bytes so `padded_bytes`' `bit_len(d)` is never read; fixes MECH-06. | `bn/rand.rs`, `ec/ecdsa_ossl.rs` | yes (MECH-06), not this mechanism |
| **5** | **Design A** (only if `d`'s residual must be zero): fixed-top storage for the key's scalar. Separate batch, BOUNDARY + SEAL. | ~12 files | yes — complete elimination |

### 5.4 Verification per step

All commands in the court, one heavy command at a time, `CARGO_BUILD_JOBS<=4`,
`cargo test --lib -- --test-threads=4`, after the `free -g` cap check (§6.1/§24).

* **Step 0:** `cargo fmt --check`, `cargo clippy --all-targets -D warnings`,
  full library suite (the review measured 2614/0/56 at `9402e2ce`,
  `REVIEW-mech03.md:67`; re-record the floor at the implementing candidate — §6
  forbids unexplained removals, not a frozen literal), plus a new
  structural test asserting that no `.d.len()`/`.d.capacity()` reader remains
  under `src/ec/p256` outside the adoption, and adversarial shape tests
  (1/3/4/5-limb, negative, ≥ n) at the boundary. Reconciled count: **no change**
  is expected; a change here means the refactor was not behaviour-identical.
* **Step 1:** probe counts (`probe::sign_count`, `fixed_base.rs:579-589`) plus a
  new per-operand counter proving `import_scalar` is called only for `r`, `d`
  and `m` on the default path (and only `d`, `m` once step 2 lands); the
  `import_scalar`/`SliceIndex::get` sign-final contexts
  must drop by the `kinv` contribution; the must-fire control
  (`ecdsa_ossl.rs:1270-1279`) must still fire; the equivalence tests
  (`ecdsa_ossl.rs:1305`, `:1456`, `:1522`) and the four P-256 sign/verify
  differential tests must pass. Record any count *unchanged* as `NOT_RUN`/not
  discharged, not as pass.
* **Step 2:** differential `r` typed-vs-`BN_nnmod` over `x` in `[0,p)`,
  including `x ≥ n`; MECH-02 context count for `r` must drop; no change to the
  `P-384`/`P-521` generic fallback tests.
* **Step 3:** both arms (typed internal, generic caller-supplied) exercised;
  a probe asserts exactly which arm ran (the existing `probe` mechanism);
  `s` equality typed-vs-generic for `r,d,kinv` in `[n, 2^256)` (closes
  `REVIEW-mech03.md` D1); the residual `d` boundary must appear as **exactly
  one** stack signature, with the review's `get` context reduced to that one.
* **Step 4:** vary `d`'s top-bit position (1, 2⁶⁴, 2²⁵⁵) and require an
  identical trace (MECH-06's own control, `CLASSIFICATION.md:308-310`); the
  nonce KDF is additionally differentially checked against the authority, since
  a nonce derivation error is catastrophic (nonce reuse).
* **Step 5:** BOUNDARY audit by a reviewer who is not the author; independent
  caller/dependency-closure audit; release-DSO measurement; compatible-behaviour
  differential for `BN_num_bits`/`BN_bn2bin`/`BN_is_one`/`BN_is_word`/serialise.

**Independently verifiable:** step 0 (pure refactor against the full suite),
step 1 (probe count + context delta, one call site), step 4 (the KDF's own
differential). Steps 2/3 need the equivalence tests extended first (D1).

### 5.5 The smallest first reducing step

**Step 1 (typed `k⁻¹` hand-off).** It is self-contained: `k` is adopted once
through the boundary, inverted in the typed kernel that already exists
(`fixed_base.rs:724-726`), and handed to `try_sign_scalar`; the internal arm's
`BIGNUM` `k⁻¹` — and therefore `import_scalar(kinv)` and the
`store_coordinate` tainted-length write-back — disappear. There is no
half-landed state: either the typed `k⁻¹` is available (typed arm) or the
generic path runs exactly as today (caller-supplied arm). It does not require
a typed KDF or a typed `d`, and it is measurable with one probe counter and one
context delta.

Step 0 is its prerequisite but is **not** a reduction and must not be reported
as one.

---

## 6. Q5 — What would make me refuse

I would refuse to proceed, or stop at the last verified step, under any of:

1. **A public-contract change.** If the change made `ECDSA_sign_setup`'s
   returned `k⁻¹` reflect a different `BN_num_bits`/`BN_bn2bin` result, or
   changed `BN_is_one`/`BN_is_word`/`BN_num_bits` observably for a value the
   ABI can see, that is a compatibility regression. (B avoids this; A must
   prove it.)
2. **A nonce-derivation divergence.** If the typed nonce draw cannot be shown
   byte-identical to `ossl_bn_gen_dsa_nonce_fixed_top` across the mask,
   the `< range` rejection and the retry bound, refuse step 2/4. A nonce error
   is key compromise, not a correctness bug.
3. **A stale typed copy of `d`.** If eliminating `d`'s residual requires a
   cached `P256Scalar` in `EcKey` invalidated by hand on
   `EC_KEY_set_private_key`, `ossl_ec_key_fromdata`, `ossl_ec_key_dup` and any
   `BN_*` mutation, refuse unless invalidation is structural (ownership makes
   staleness unrepresentable). A manually-invalidated cache is a hidden
   obligation and a correctness hazard.
4. **Two live representations with a hot-path conversion.** If the only viable
   arrangement keeps both a typed and a `BIGNUM` form of the *same secret* live
   and converts between them per signature (e.g. re-serialise `d` to bytes and
   re-parse it every sign), refuse: that is the unstable intermediate the
   brief names, and it adds a new parse/length surface. The permitted dual is a
   **one-way declassification of a published output** (`r`, `s`), not a
   round-trip of a secret.
5. **An ABI or layout change.** Any exported symbol/signature change, any
   `#[repr(C)]` layout change (including adding a field to `BigNum`), or any
   weakening of the `unsafe_op_in_unsafe_fn` / `undocumented_unsafe_blocks` /
   `missing_safety_doc` lints, is a refusal.
6. **An unmeasurable residual.** If the remaining boundary read cannot be
   observed as a bounded, enumerated set of contexts (no probe / no ctgrind
   delta), refuse to claim a reduction; record `NOT_RUN`.
7. **A secret-derived branch that cannot be contracted** — e.g. inside an
   application callback, a BIO/provider hook, or a release-lowered overflow
   check in the typed kernel. If the only way to keep the ABI is to leave such
   a branch unenumerated, refuse.
8. **Evidence from the wrong subject.** A claim about this change that rests on
   the shipped DSO or on a release build not bound to the exact candidate `S`
   (§22) is refused.

---

## 7. What this does not fix

* **Not a constant-time result.** Removing or relocating length oracles is not
  a timing measurement. There is no dudect sample and no optimised-code review
  for the new typed path; §8/§11 apply. The review already declined to make a
  constant-time claim (`REVIEW-mech03.md:278-305`, §8).
* **The shipped DSO.** All counts are from the **debug test binary**
  `openssl_rs-5db681622f212b68` (and the release test binary
  `openssl_rs-dadbbb71ae3eb5b7`). `libcrypto.so.3` `6188dbdc…` is neither built
  nor measured here; no release `.dynsym`/behaviour diff is offered.
* **The release profile.** `[profile.release] overflow-checks = true` remains.
  PFP-2's compiler-introduced branch in `mont_reduce_into` is bound to source
  identity `d2d93c7d1` and is **unmeasured at HEAD** (`CLASSIFICATION.md`
  MECH-08, §8). The release test-binary classification does contain
  `import_scalar` sign-final contexts, but that is still a test binary, not the
  DSO.
* **Non-P-256 groups and the generic fallback.** The generic Montgomery,
  division and comparison paths remain variable-time. B only changes the
  standard P-256 path.
* **MECH-05, MECH-06, MECH-08, MECH-04.** The `k==0` predicate, the `d`
  serialisation (`bit_len`/`padded_bytes`), the typed kernel's release
  behaviour, and the verify-path over-taint are separate mechanisms. Step 4
  touches MECH-06 only; the others remain open.
* **Memory safety.** `import_scalar`'s `get` is already memory-safe; nothing
  here fixes a UB defect, because none was found (`REVIEW-mech03.md` §5). The
  change is about secret-dependent control flow, not soundness.
* **The teardown wipe bound.** `cleanse_storage`'s loop over `capacity()`
  (`limbs.rs:92-101`) remains secret-sized for any secret `BIGNUM` that still
  exists (`d` in the key; `kinv` when the setup ABI is used). B does not remove
  it; only A would make the extent public geometry.
* **MECH-10's verify/setup contexts.** Most of the 16 are public-data staging
  under the harness's un-declassified public key; this design neither fixes nor
  claims them. Declassifying `Q` in the harness is the correct separate change.
* **Nonce-rejection timing.** The test population does not exercise the
  rejection/redraw path (`CLASSIFICATION.md:450-451`); neither does this design.

---

## 8. What I could not determine

1. **Whether `d`'s length is data-flow defined in valgrind's model.** `[inference]`
   from `normalise` (branch) vs `normalise_branchless` (`set_len(keep)`); the
   XML has no lines and no origin tracking that distinguishes them. The
   *source-level* dependence is certain; the taint classification is inferred.
2. **The exact instruction at `import_scalar+0xc1` and `get+0x1c`.** No DWARF
   and no `<line>` for Rust frames; the classifier used derived offsets.
3. **Whether the release optimiser lowers the residual boundary as intended.**
   No optimised-code inspection or timing measurement exists.
4. **The complete set of consumers that assume the "no trailing zeros"
   invariant.** §3 samples the ones relevant to the sign path; Design A needs a
   total audit of `arith`/`mont`/`exp`/`asn1`/`ec` before it can be admitted.
5. **Whether a typed nonce draw can reproduce the authority's KDF byte-for-byte,
   including the retry bound and the `0xff` top byte.** Not implemented; the
   existing BIGNUM KDF is the only evidence.
6. **Whether the public `ECDSA_sign_setup` callers in the wild depend on
   `BN_num_bits(kinv)`**; that determines whether `kinv` could ever be fixed-top
   (it is irrelevant to B, which keeps the BIGNUM normalised).
7. **The sign/verify split of MECH-10's 16 contexts.** I used the classifier's
   `phase` field and read four of them directly; I did not re-derive all 16.

---

## Appendix A — Source map (all citations)

`src/ec/p256/fixed_base.rs` 611-679 (`try_fixed_base_mul`), 629-633 (k staging),
698-732 (`try_inverse_order`), 715-726 (staging, typed inverse), 727 (write-back),
763-785 (`import_scalar`), 769-783 (length reads), 818-863 (`try_sign_scalar`),
843-846 (operand imports), 848-854 (typed arithmetic), 856 (declassification).
`src/ec/p256.rs` 122-128 (`LIMBS`/moduli), 196-247 (`SecretLimbs4`),
299-324 (`Canonical4`), 1345-1465 (`P256Scalar`: `from_canonical_reduced` 1362,
`admit_be_bytes` 1370, `to_canonical` 1379, `mul/add` 1390/1394, `invert` 1441).
`src/ec/ecdsa.rs` 93-103 (`ECDSA_do_sign_ex`), 192-202 (`ECDSA_sign_setup`).
`src/ec/ecdsa_ossl.rs` 340-508 (`ecdsa_sign_setup`), 551-572
(`ossl_ecdsa_simple_sign_setup`, the setup ABI body), 395-397 (allocations),
461 (`k==0`), 467 (kG), 473 (affine), 479 (`BN_nnmod` r), 484 (`r==0`),
490 (inverse), 497-506 (hand-off), 594-843 (`ossl_ecdsa_simple_sign_sig`),
701 (public digest reduce), 706-838 (loop), 755-762 (typed call),
785-810 (generic fallback), 815 (`s==0`), 869 (`BN_clear_free(kinv)`),
1147-1197 (taint/declassification helpers), 1270-1279 (control).
`src/ec/lib.rs` 2398-2459 (`ec_field_inverse_mod_ord`), 2418 (typed arm),
2471-2485 (`ossl_ec_group_do_inverse_ord`).
`src/ec/smpl.rs` 2643-2659 (`store_coordinate`), 2656 (`normalise_branchless`),
2673-2677 (`declassify_coordinate`), 850-917 (affine/`Z==1`).
`src/ec/key.rs` 558 (`BN_secure_new`), 624 (`BN_priv_rand_range_ex`),
635 (`BN_is_zero`), 658 (kG), 1377+ (`EC_KEY_set_private_key`).
`src/bn/bignum.rs` 91-99 (`BigNum`, `repr(C)`), 144-154 (`try_new_owned`),
277-295 (`try_assign_limbs`), 302-349 (`parts*`, `magnitude`), 363-370
(`cleanse_replaced`), 409-421 (`store`), 443-475 (`store_consttime`),
616-624 (`BN_secure_new`), 659-663/682+ (`BN_free`/`BN_clear_free`),
798-808 (`BN_copy`), 852-860 (`BN_num_bits`), 900-940 (`BN_is_zero/one/word`),
1140-1142 (fixed-top note), 1296-1305 (`to_bytes`), 1475-1495 (`BN_bn2bin`),
1503-1535 (`padded_bytes`/`BN_bn2binpad`), 2127-2133 (`bn_get_top`),
2188-2216 (`ossl_bn_mask_bits_fixed_top`), 2234-2249 (`is_word_fixed_top`).
`src/bn/limbs.rs` 10-12 (normalised invariant), 41-45 (`normalise`),
63-77 (`normalise_branchless`), 92-101 (`cleanse_storage`), 123-153
(`reserve_cleansed`/`grow_cleansed`), 234-277 (`normalise_consttime`),
323-347 (`is_zero`/`cmp`), 350-374 (`bit_len`), 589-615 (`mul`), 772-782
(`rem`), 810-900 (`divide`).
`src/bn/arith.rs` 545-591 (`BN_nnmod`), 1338-1349 (`BN_ucmp`),
1604-1609 (`pad_to`), 1652-1677 (`stage_fixed_width_exponent`).
`src/bn/mont.rs` 784-810 (`BN_to_montgomery`, `parts_fallible`).
`src/bn/rand.rs` 788-856 (random nonce), 905-1132 (`ossl_bn_gen_dsa_nonce_fixed_top`),
926-932 (fixed buffers), 931 (`num_k_bytes`), 945 (`OwnedBuf`), 961 (`0xff`),
966-972 (`BN_bn2binpad(d)`), 1011-1077 (digest loop), 1080 (`BN_bin2bn`),
1098 (`mask_bits_fixed_top`), 1102 (`BN_ucmp`).

## Appendix B — Evidence map

* `evidence/frc3/classification-post-mech03.json`: subject L3-8; runs L24-76;
  `symbol_resolution_mismatches` L86-152; contexts L153-11739; mechanisms
  L11740-12211. New sign-final contexts: `240fc233…` L10393-10497,
  `b8af84a4…` L11402-11510. MECH-01 L11742-11807; MECH-05 L11926-11986;
  MECH-10 L12159-12209.
* `evidence/frc3/classification-post-mech03-release.json`: subject L3-8;
  `import_scalar` sign-final context L2978-3041.
* `evidence/frc3/REVIEW-mech03.md`: verdict L29-46; `import_scalar` L161-200;
  soundness L202-233; secret lifetime L234-262; timing L278-305; defects
  D1-D6 L309-355.
* `evidence/frc3/CLASSIFICATION.md`: method L22-65; queue L66-87; MECH-01
  L90-141; MECH-02 L143-172; MECH-03 L174-218; MECH-05 L237-276; MECH-06
  L278-310; MECH-07 L312-335; MECH-08 L337-366; MECH-10 L377-382; what the
  measurements do not establish L410-456.

---

*Contract analyst note (§15): the author of this design is not the author of
MECH-03 and did not write the code under discussion. Nothing in this document is
a safety or constant-time adjudication; it is a requirement/design analysis for a
conversion engineer to implement and an independent reviewer to adjudicate.*
