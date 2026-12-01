# FRC-3 residual decisions — the open items, decided

**Subject candidate:** `staging = 44990410` (source
`44990410531a2450e48fa14e287595e8792d0ca2`, `HEAD` at the time of writing).
**Model of record:** `evidence/frc3/LEAKAGE-MODEL.md` (through §3.11/§5.6/§9).
**History:** `evidence/frc3/ADJUDICATION-1d3aac93.md` §§1–20. Those sections are
the historical record and are **not edited** by this document. This document does
not re-open a verdict; it takes the residuals those sections left open and puts
each into one of three states.

**Normative references:** `AGENTS.md` §7 (graduation), §8 (three evidence axes),
§12 (secret classification), §17 (divergence), §22 (candidate identity), §23
(earned trust, articles 1–11). Where this document is silent the stricter
reading governs.

> **This is not a safety or cryptographic graduation.** Nothing here promotes a
> mechanism to `SAFETY_DISCHARGED` or a family to `SAFE_COMPATIBLE`. §23 article
> 3 applies to every row below: a residual that is decided `ACCEPTED` is still a
> residual; it is not `FIXED`, and it does not become `PASS`.

---

## 0. The three states, and how this document uses them

| state | meaning in this document |
|---|---|
| **FIXED** | The observation no longer exists on the stated path. The row names the change, the test, and the evidence that the context is gone. *A `FIXED` row must be falsifiable by re-running the named evidence.* |
| **ACCEPTED** | The observation (or the divergence) **exists**, and this document records an explicit, falsifiable decision about it. The row states the attacker model, the exact condition under which the observation occurs, what an attacker gains, and what would make it unacceptable. An `ACCEPTED` observation is not a `FIXED` one. |
| **BLOCKED** | The item is not decided because a specific external constraint (an ABI shape, a caller-owned object, an unavailable instrument, a missing attribution) prevents either removal or an honest acceptance. The row names the constraint and what would remove it. `BLOCKED` is never `PASS`. |

Two sub-labels are used under `ACCEPTED`, because they are different
decisions:

- **`ACCEPTED — permitted`**: the observation is on `PUBLIC_DATA` or on an
  interchangeable public output under model §4/§5, so it is not a secret
  observation. The argument is the model's permission rule, not a risk
  judgement.
- **`ACCEPTED — residual risk`**: the observation is on a secret, and this
  document asserts it is tolerable under a *stated, bounded* attacker model.
  This is the kind that can be wrong; it is written so a reviewer can overturn
  it.

`§12` secret tags (`PUBLIC_DATA`, `SECRET_DATA`, `SECRET_DEPENDENT_CONTROL`,
`CLEANSING_REQUIRED`) are attached to each operand.

---

## 1. The decision table

| # | item | state | one-line argument |
|---|---|---|---|
| 1 | caller-supplied `kinv` address read on `ECDSA_do_sign_ex` | **BLOCKED** | The per-call masked-index read exists and is a `SECRET_DATA` observation. Under a uniform-inverse premise it carries `≈2^-58` bits/observation and `≈2^66` signatures exhaust 256 bits of key-search space, with no generic gain over `2^128` ECDLP; the premise is unenforceable and the adversarial 1-limb case is a `2^64` search. Removal needs fixed-top storage (Design A) or an ABI change; realisability and an inverse-range solver remain open. See `NONCE-INVERSE-RISK.md`. |
| 2 | caller-supplied `r` at the same instruction | **ACCEPTED — permitted** | Same instruction, but the operand is the caller's public first component, not crate-secret-derived, and this arm never redraws. |
| 3a | `stage_limbs` on the caller's `d` at import | **ACCEPTED — residual risk** | One-time adoption-boundary read under §3.8; a test proves no per-signature re-read. |
| 3b | `stage_limbs` on a crate-owned `d` at key setup | **ACCEPTED — residual risk** | One observation per key operation; the address differs only when `d < 2^192` (≈2⁻⁶⁴); an attacker cannot steer `d`. |
| 3c | `stage_limbs` on the nonce `k` in `try_inverse_order` | **ACCEPTED — residual risk** | Per-signature crate nonce; address differs only when `k < 2^192` (≈2⁻⁶⁴); unsteerable; public on the verify path. |
| 3d | `stage_limbs` on the digest `m` | **ACCEPTED — permitted** | `m` is `PUBLIC_DATA`; the read is a §4 public-data observation. |
| 3e | `try_inverse_order`'s secret-length **copy** | **FIXED** | §18 replaced `copy_from_slice(..len)` with a fixed four-iteration staging read; the copy size no longer depends on the secret. |
| 4 | five-limb `r`/`kinv` divergence | **ACCEPTED — deliberate divergence** | Matching the authority's width refusal would branch on a nonce-derived length; the crate is more permissive and leaks nothing. |
| 5 | non-P-256 variable-length BIGNUM arithmetic | **BLOCKED — scope** | Every guarantee here is P-256-typed; the generic path is unchanged for every other curve. Not fixed. |
| 6a | MECH-05 typed `k==0` / `r==0` / `s==0` | **ACCEPTED — permitted exception** | Branch on the final all-ones mask; §3.1/§3.2/§3.3. |
| 6b | MECH-05 generic `ossl_bn_is_word_fixed_top(k, 0)` | **ACCEPTED — permitted exception** | `is_empty` is constant-false for a pre-grown nonce; the limb walk is fixed-bound; the final branch is the `k==0` exception. |
| 6c | MECH-05 `f582…` `sign_setup` branch (line-resolved) | **RESOLVED — permitted** | Line tables separate `k==0` (`ecdsa_ossl.rs:617`) and `r==0` (`:633`); `f582…` is the `r==0` arm; both §3.1/§3.2 in final-mask form. Byte-level relabel of the old id is not provable (binary gone). |
| 6d | MECH-10 `764b…` `limbs::cmp` `UninitValue` (line-resolved) | **RESOLVED — prohibited; repair on measured path, generic arm retained** | Site `limbs.rs:382` (`a[i].cmp(&b[i])`); operand secret (`taint_magnitude(priv_key)`); typed path removes it (0 `cmp` contexts); caller function unrecoverable (garbage return address); generic `ECDSA_sign_setup` arm still reaches it (7.2 scope). |
| 7.1 | MECH-01 typed `r`/`s` pre-publication length | **FIXED** | Fixed-width publication; ctgrind `normalise_branchless` frames 9→0 (sign) and 5→0 (`ex`). |
| 7.2 | MECH-01 generic `r`/`s` pre-publication length | **BLOCKED — scope** | Non-admitted / non-P-256 path still reduces through the normalising `store`. |
| 7.3 | MECH-06 nonce-KDF `bit_len(d)` on the generic path | **BLOCKED — scope** | Typed P-256 KDF passes raw four limbs; the generic KDF is unchanged for other curves / non-admitted `d`. |
| 7.4 | caller's own public `BN_bin2bn(d)` trim | **ACCEPTED — residual risk** | The application's own call on its own bytes, before the value reaches the key. |
| 7.5 | public `BN_mod_mul_montgomery`/`BN_to_montgomery` width | **ACCEPTED — compatibility** | They accept an operand wider than the modulus where the authority returns 0; the signing entry refuses. |
| 7.6 | fixed-top padded private scalar at import | **ACCEPTED — compatibility** | The crate normalises; the public `BN_*` surface does not construct the padded shape. |
| 7.7 | unchecked `i2d_ECDSA_SIG` return in the deterministic and low-level sign entries | **FIXED — deliberate divergence** | Encoder refusal now returns 0 with `*siglen = 0`; the authority returns success with `UINT_MAX` (measured against the pinned prefix). |
| 7.8 | release-DSO / SEAL evidence on the post-§20 candidate | **BLOCKED — evidence gap** | No release DSO measurement of this candidate; a SEAL rebuild binds it. |
| 7.9 | the *magnitude* of every address observation | **MEASURED — address trace; silicon cache NOT_RUN** | Lackey trace of the release DSO `2ec587d7…`: the `kinv` staging loads read `(0,8,16,24)` / `(0,8,16,0)` / `(0,0,0,0)` for 4 / 3 / 1 limbs at equal instruction counts. At 64 B the difference is 0 or 1 bit by `base mod 64` (both observed); at 8 B the limb-count alphabet survives. Native placement, load attribution and silicon cache remain open (`EFFECTIVE-ADDRESS.md`). |

---

## 2. Item 1 — caller-supplied `kinv` on `ECDSA_do_sign_ex`

**State: BLOCKED.**

**What exists.** On the caller-supplied `(kinv, r)` arm, `sign_sig_impl` copies
`in_r` into the signature and leaves `typed_setup` `None`
(`src/ec/ecdsa_ossl.rs:1114-1121`), then dispatches to
`try_sign_scalar` (`:1147-1156`). That function stages the inverse through
`import_scalar(kinv)` → `stage_limbs`
(`src/ec/p256/fixed_base.rs:1516`, `:1287`, `:935`). `stage_limbs` loads limb `i`
at `base + 8*(i & present)`, where `present` is derived from the operand's
**normalised limb count**
(`src/ec/p256/fixed_base.rs:961-971`; disassembly `ADJUDICATION-1d3aac93.md`
§15.5). The four loads are issued in every class; the addresses are `{0}`,
`{0,8}`, `{0,8,16}` and `{0,8,16,24}` for normalised limb counts 1–4. This is a
per-call, `P-256`-only (`admits`) memory-**address** observation of `kinv`'s
normalised length. It exists; it is not fixed. *The bound below was produced at
`staging = bb21ec29`; the rest of this document's subject remains `44990410`.*

**The bounded statement (replaces the alphabet description).**
The observation's alphabet is the normalised limb count `c ∈ {1,2,3,4}` — four
symbols, `log2 4 = 2` bits. That is an alphabet size, not a risk bound. Let
`u = kinv mod n`, and let **U** be the premise that the caller supplies a
uniform, fresh, canonical inverse on `[1,n)` (equivalently, draws a uniform
nonce and inverts it correctly). Then:

| quantity | under U | with an adversarial population |
|---|---|---|
| expected information about the inverse per call | `≈ 65.4·2^-64 ≈ 2^-58` bits | `≤ 2` bits (and 0 if the class is constant and known) |
| key-search space loses 256 bits | `≈2^66` signatures | `≈4/(4−c)` for a supplied constant class `c` (the population, not the observation, supplies the constraint) |
| key-search space after one short observation | class 1/2/3: `2^64`/`2^128`/`2^192` candidates | the caller chooses the class |
| best generic route | `≈2^128` signatures + work (2-limb inverse); no gain over the `2^128` generic ECDLP | `2^64` / `2^128` / `2^192` work for a 1-/2-/3-limb inverse |
| lattice threshold | `t≈4–10` only for an interval on `k` with 64 known bits — a counterfactual, not this observation | same caveat; the inverse-range threshold is unestablished |

The `2^-64` figure is `P(c<4)` under U only. It is a frequency, not an
advantage: for `P0 = U` and `P1` = always-1-limb, one observation distinguishes
them with advantage `≈1`. It is not an entropy: the short event carries 64 bits
when it occurs, and `64·2^-64 ≈ 2^-58` bits on average. It is not an
exploitability threshold: the best generic route under U is the `2^128` 2-limb
route, and the `2^66` figure is information-theoretic exhaustion, not an
algorithm. Under U the observation gives no generic advantage over the curve's
`2^128` discrete logarithm; without U, a 1-limb inverse gives one signature and
`2^64` work, a 2-limb inverse `2^128`, a 3-limb inverse `2^192`, and four
3-limb observations pin the key information-theoretically with no efficient
inverse-range algorithm established. The derivation, the cache-line
realisability inference (at most one bit, often zero) and the gap register
G1–G7 are in `NONCE-INVERSE-RISK.md`; nothing there is measured.

**Class.** `kinv` is `SECRET_DATA` (model §1.1: the nonce inverse). The channel
is the §2 `address` channel under `SECRET_DEPENDENT_CONTROL`.

**Why it is not `ACCEPTED`.**
§3.8's adoption-boundary exception is the only candidate justification, and it
fails: condition 1 holds (the value is the caller's), but conditions 2
(one-time) and 3 (no per-signature read of the caller's variable-length object)
fail — the read happens on every `ECDSA_do_sign_ex` call and the caller may
supply a fresh inverse each time. §3.10 additionally records that the observer
of the address channel is a co-resident party, not necessarily the caller:
same-process caller knowledge is not same-domain *observer* knowledge. The
model therefore forbids it, and §6 forbids clearing it because the authority
makes the same read. **Compatibility is not permission.**

The bound above is conditional on U, a caller obligation the public ABI cannot
enforce (`NONCE-INVERSE-RISK.md` §2.3, §8). It therefore does not make item 1
`ACCEPTED`: the adversarial-population advantage of model §2.4 is `≈1`, and the
model's `2^-128` threshold is not met even under U.

**The blocker (specific external constraint).**

1. **ABI shape.** The public entry takes `const BIGNUM *kinv`. The crate may not
   mutate a caller `const` object (observable, and unsafe for
   `BN_FLG_STATIC_DATA`).
2. **Caller-owned object.** The crate may not read the object's spare
   capacity up to four limbs, because the spare limbs are uninitialised
   (`AGENTS.md` §2 forbids reading uninitialised storage).
3. **Public contract.** Making the read fixed-address by requiring callers to
   pre-establish a wide top is a public-contract change: `BN_bin2bn`, the
   ordinary way a caller builds an inverse, produces a normalised value.

**What would remove it.** One of:
(a) real fixed-top `BIGNUM` storage semantics (Design A:
`MECH01-DESIGN.md` §4.1) so that a `BIGNUM`'s limb count is a *public constant*
for a value adopted at a fixed-width boundary — a roughly twelve-file
representation change with its own court;
(b) a new API that accepts a fixed-width inverse (which does not remove the
existing ABI); or
(c) a documented caller obligation to pass a pre-widened value, with a refusal —
which changes the public contract.

None is in this campaign's P-256 scope, so the item stays blocked, not accepted.

**Where the evidence lives.** `LEAKAGE-MODEL.md` §3.8, §3.9, §3.10;
`ADJUDICATION-1d3aac93.md` §15.5 (staging disassembly) and §16.9 (the
adjudication that the §3.8 analogy fails); `NONCE-INVERSE-RISK.md` (premise U,
the per-observation and aggregate bounds, entropy versus exploitability, and
gaps G1–G7); source at the lines above.

---

## 3. Item 2 — caller-supplied `r` at the same instruction

**State: ACCEPTED — permitted.**

**What exists.** The *same* masked-index read stages `r`
(`import_scalar(r)`, `src/ec/p256/fixed_base.rs:1514`). It has the same
machine shape as item 1. The difference is the operand's provenance, and that
difference is the whole decision.

**Class: `PUBLIC_DATA`.** On the `_ex` arm, `r` is not derived from any crate
secret. The crate has no nonce on this arm; it copies the caller's `in_r`
verbatim into the signature's first component
(`BN_copy((*ret).r, in_r)`, `src/ec/ecdsa_ossl.rs:1087`), and `nonce_fixed` is
true because both `in_kinv` and `in_r` are non-NULL (`:932`), so there is **no
redraw** that could discard a fresh `r`. The length of the caller's `r` is the
length of the signature's first component — public by definition of the
operation. The model's own §3.9 row says this operand is "not `SECRET_DATA`";
the MECH-01 length concern is about the *setup-generated* `r` being discarded by
a retry (`§6.3`), which cannot happen here because a fixed nonce is never
redrawn.

**The argument (§4 / §5.2).** No input to the observation is secret. The value
is the operation's public first component and, even before the ABI return, is
determined by the caller, not by a crate secret. The non-return paths are the
named `s == 0` refusal (`§3.3`, `src/ec/ecdsa_ossl.rs:1285-1295`) and an
allocation failure; the allocation-failure path makes `r` *unreturned*, not
*secret*. The read is permitted.

**When this decision would be wrong (for the reviewer).** It depends on the
signature being public output. If a consumer treats the signature as secret
until it publishes it, the length of `r` becomes a secret-length observation and
this row must be re-adjudicated to `BLOCKED` (model §9 assumption 2). It also
depends on `r` being copied verbatim; a future change that staged `r` before the
caller arm, or that recomputed it from a crate nonce, would invalidate it.

**Where the evidence lives.** Source dispatch `src/ec/ecdsa_ossl.rs:1085-1091`,
`:932`, `:1118-1157`; `LEAKAGE-MODEL.md` §3.9 (the `r` row), §5.3;
`ADJUDICATION-1d3aac93.md` §4, §6.3.

---

## 4. Item 3 — `stage_limbs`' residual addressing on whatever still reaches it

**State: mixed by reader — see the table.** The instruction is real for every
reader; the decision turns on the operand's class and frequency. What is
`FIXED` is the secret-*length copy*, not the address.

`stage_limbs` has exactly six production callers
(`src/ec/p256/fixed_base.rs`): `new_fixed_width_private` (`:1057`),
`establish_private_scalar_storage` (`:1090`), and `import_scalar` (`:1287`),
which serves `try_sign_scalar`, `try_sign_scalar_with_typed_inverse`,
`try_sign_scalar_typed`, and `try_inverse_order` (`:848`).

| reader | operand | class | frequency | address varies? | state |
|---|---|---|---|---|---|
| `new_fixed_width_private` | caller `d` | `SECRET_DATA` (caller's) | once, at import | yes, with the caller's normalised length | **ACCEPTED — residual risk** (§3.8 adoption boundary) |
| `establish_private_scalar_storage` | crate `d` | `SECRET_DATA` (crate's) | once per key operation | only when `d < 2^192` (≈2⁻⁶⁴ for a uniform key) | **ACCEPTED — residual risk** (bounded, unsteerable) |
| `import_scalar(k)` in `try_inverse_order` | nonce `k` | `SECRET_DATA` (crate's) | per signature on the public `ECDSA_sign_setup` arm, or when `d` is non-admitted | only when `k < 2^192` (≈2⁻⁶⁴) | **ACCEPTED — residual risk** (bounded, unsteerable) |
| `import_scalar(r)` in `try_sign_scalar*` | `r` | `PUBLIC_DATA` | per call | yes | **ACCEPTED — permitted** (item 2) |
| `import_scalar(kinv)` in `try_sign_scalar` | `kinv` | `SECRET_DATA` (caller's) | per call | yes | **BLOCKED** (item 1) |
| `import_scalar(m)` in `try_sign_scalar*` | `m` (digest) | `PUBLIC_DATA` | per call | yes | **ACCEPTED — permitted** (§4) |

**3a — caller `d` at import (ACCEPTED — residual risk).** The only public entry
that adopts a caller-owned `const BIGNUM *` as the private scalar is
`EC_KEY_set_private_key`. It reads it once through `new_fixed_width_private` →
`stage_limbs` and stores a **new**, fixed-width (or `BN_dup`-copied) object; the
caller's object is never retained. Every per-signature read is of the stored
copy at the constant offsets `0, 8, 0x10, 0x18` through `stage_private_scalar`.
Attacker model: a co-resident observer learns the normalised length of a value
the **caller supplied and already knows**, once, at import; a signature cannot
re-observe it. What would make it unacceptable: any per-signature path that
re-read the caller's object (the mutation test
`the_sign_path_reads_the_key_owned_scalar_not_the_callers_bignum` demonstrates
the property this rests on), or a crate-generated value admitted under the same
exception (see 3b, which is **not** admitted under §3.8).

**3b — crate `d` at key setup (ACCEPTED — residual risk).**
`establish_private_scalar_storage` stages a crate-produced, normalised `d` once
at keygen / DHKEM / octet import / `EC_KEY_copy` / provider dup. This is **not**
covered by §3.8 (the caller did not supply the value), so it is not
`permitted`. The observation is one per key operation, never per signature.
For a uniformly generated P-256 scalar, the normalised length is four limbs
unless the top limb is zero, i.e. unless `d < 2^192`, which has probability
≈2⁻⁶⁴. In the overwhelmingly common case the four loads are at fixed offsets
and the attacker learns nothing; in the rare case it learns that the key is
64 bits shorter, once, and cannot steer the event (it does not choose `d`). What
would make it unacceptable: repetition per signature; a caller-controlled `d` on
a crate-generated path; or a requirement of zero-tolerance for key-length
metadata regardless of probability — in which case it becomes `BLOCKED` pending
fixed-width ingress for crate-produced scalars.

**3c — nonce `k` in `try_inverse_order` (ACCEPTED — residual risk).** This is the
remaining per-signature secret `stage_limbs` read that is **not** caller-owned.
It is reached from `ec_field_inverse_mod_ord`
(`src/ec/lib.rs:2418`) on the standard P-256 group, which is the generic order
inverse used by the public `ECDSA_sign_setup` entry (typed slot NULL, so the
nonce is drawn as a `BIGNUM` and inverted generically:
`src/ec/ecdsa_ossl.rs:768-775`) and by the internal path when `d` is not admitted
(a negative four-limb scalar). The operand `k` is a **crate-drawn** secret.

The staging address differs from the constant pattern only when the normalised
nonce length is below four limbs. For a uniformly drawn 256-bit nonce that is
the event `k < 2^192`, probability ≈2⁻⁶⁴; the top-limb-zero event is the only
observable. The attacker cannot steer `k` on the public `ECDSA_sign_setup`
entry (the draw there is `ossl_bn_priv_rand_range_fixed_top`, no digest, no
caller nonce). A single observation of `k < 2^192` is a 64-bit statement about
one nonce (`k` still has ≥192 unknown bits) and is not by itself sufficient for
key recovery; over any realistic signature count the expected number of such
observations is negligible. **This is a bounded residual, not a pass.** What
would make it unacceptable: a caller-influenced nonce on this arm; a channel
that reveals more than the top-limb-zero bit (not measured — see 7.9); or a
review that rejects probability-bounded acceptance of a per-signature secret.

Note the same function is also used on the **verification** path
(`ossl_ec_group_do_inverse_ord(group, u2, sig->s, ...)`,
`src/ec/ecdsa_ossl.rs:1496`). There the operand is the public signature
component `s`; the read is a §4 public-data observation and no residual.

**3d — digest `m` (ACCEPTED — permitted).** `m` is the reduced message digest,
`PUBLIC_DATA`. Its variable-length staging is a public-data observation (§4),
outside the secret channel.

**3e — the secret-length copy (FIXED).** Before §18, `try_inverse_order` copied
`operand.d.len()` limbs with `copy_from_slice` — a `memcpy`/`rep movs` whose
**size** was a function of the secret nonce length. §18.3 replaced it with the
fixed four-iteration `stage_limbs`/`import_scalar` read
(`src/ec/p256/fixed_base.rs:841-848`), and §18.5's disassembly of the
`16ce09fb…` companion shows four masked-index loads and **no `memcpy`/`rep
movs`**. The copy **size** is now the public constant four. This is `FIXED`;
the load **address** residual (3c) is a separate, weaker observation and is not
claimed fixed. Evidence: `ADJUDICATION-1d3aac93.md` §18.3, §18.5;
`LEAKAGE-MODEL.md` §3.9.3.

**Where the evidence lives.** `LEAKAGE-MODEL.md` §3.8, §3.9, §3.9.3, §7
(the address blind spot); `ADJUDICATION-1d3aac93.md` §§12.4, 14.3, 14.4, 15.5,
18.3, 18.5; source at the lines above.

---

## 5. Item 4 — the five-limb `r`/`kinv` divergence

**State: ACCEPTED — deliberate divergence.**

**What exists.** A caller-supplied `r` or `kinv` with more than four limbs
(value ≥ 2^256) is admitted by neither typed entry (`stage_limbs` refuses
`src.len() > LIMBS`, `src/ec/p256/fixed_base.rs:942-944`), so
`try_sign_scalar` returns `None` and the generic `BIGNUM` sequence runs
(`src/ec/ecdsa_ossl.rs:1178-1213`). The authority refuses those operands at its
Montgomery word-count bound (`ecdsa_ossl.c:362` for `r`, `:375` for `kinv`,
per `LEAKAGE-MODEL.md` §3.11 residual (b) and §20.7). The crate is therefore
**more permissive**. This was recorded as deliberate in the last commit
(`44990410`, commit body: "Caller-supplied five-limb r/kinv still take the
generic sequence where the authority refuses, because matching would branch on
a nonce-derived length").

**Why accept the divergence rather than match it.** Reproducing the authority's
refusal requires a predicate on the operand's stored word count. On this arm the
operand is a nonce-derived secret (`kinv`) or a value tied to the nonce (`r`),
so that predicate is a length observation of a secret — the §2 channel §3.10
already records as prohibited. Under `AGENTS.md` §17, a standards/authority
divergence whose reproduction would *introduce* a prohibited observation is
resolved by preferring the security property and recording the compatibility
consequence. That is what is done here.

**Attacker model and gain.** The divergence itself reveals nothing: it is a
control-flow difference on caller-supplied input, and the signature (when
produced) is public output. A caller that supplies a >4-limb inverse gets a
signature computed over the operand reduced modulo `n` by the Montgomery
sequence, or an invalid signature — not NULL. Neither outcome discloses `d` or
the nonce. What would make it unacceptable: if the permissive arm could produce
a *valid* signature that discloses nonce or key material; if it were reachable
with a crate-generated inverse (it is not — the crate's typed inverse is a
`P256Scalar`, ≤4 limbs); or if a consumer relied on the authority's NULL to
reject attacker-chosen input for a security decision. A reviewer who requires
byte-identical acceptance semantics would overturn this to `BLOCKED`, at the
cost of adding the prohibited length branch.

**Where the evidence lives.** Last commit `44990410`; `LEAKAGE-MODEL.md` §3.11
residual (b), §20.7 bullet 2; `ADJUDICATION-1d3aac93.md` §20.7.

---

## 6. Item 5 — non-P-256 variable-length BIGNUM arithmetic

**State: BLOCKED — scope boundary. Stated so it cannot be read as fixed.**

**What it is.** Every safety argument in `LEAKAGE-MODEL.md`, in
`ADJUDICATION-1d3aac93.md` §§12–20, and in this document applies to the **typed
P-256 interior**. That interior is gated by `admits` (standard P-256 field,
order, `a`, `b`, cofactor, generator constants, the plain method, and the
ladder-step identity) and, for signing, by `adopts_scalar`'s fixed-width shape
test. For every other curve — P-384, P-521, the binary curves, any custom
group — and for a non-admitted P-256 key (a negative four-limb `d`), the
unchanged generic `BIGNUM` sequence runs: variable-length Montgomery
arithmetic, variable-time division/reduction, and the generic nonce KDF. On
that path MECH-01/02/03/06 apply per signature exactly as the T12
classification recorded them.

**Why this cannot be read as fixed.** The typed path is not merely "not yet
converted" for those curves; it is **unreachable** for them by construction
(`admits` returns false). The generic path is retained deliberately so that
behaviour is preserved. No measurement, no constant-time result, and no
address fixed-width guarantee is asserted for it.

**The constraint and what would remove it.** The constraint is scope: there is
no fixed-width interior, and no court or timing evidence, for any curve other
than P-256. Removal would require, **per curve**: a typed fixed-width interior
for the nonce, inverse and scalar arithmetic; a representation-invariance court
like `src/bn/invariance.rs`; and ctgrind/dudect evidence against that curve's
candidate — a BOUNDARY+SEAL batch per curve. Until then this is a declared
boundary, not a discharged obligation.

**Where the evidence lives.** `LEAKAGE-MODEL.md` §8 scope ("the P-256 ECDSA
signing operation … applies to any other curve or signing entry only where that
entry is explicitly named"); `ADJUDICATION-1d3aac93.md` §15.4, §17.8, §18.4,
§18.9 ("Non-P-256 variable-length BIGNUM arithmetic … remains a separate named
obligation"); `CLASSIFICATION.md` §4 (MECH-01/02/03/06).

---

## 7. Item 6 — MECH-05's remaining predicates and MECH-10's unattributed context

### 7.1 MECH-05 — typed `k == 0` / `r == 0` / `s == 0` (ACCEPTED — permitted exception)

The typed draw branches on `k_scalar.is_zero_mask()` (`src/ec/ecdsa_ossl.rs:588`)
and `r_typed.is_zero_mask()` (`:604`); `is_zero_mask` is branchless and the
branch is on the **final all-ones mask**, not on a limb count or magnitude. These
are the model's §3.1 and §3.2 named exceptions (`P(k=0)=1/n≈2⁻²⁵⁶`,
`P(r=0)≤4/n≈2⁻²⁵⁴`); on the true path the nonce is discarded and redrawn and no
derived value is output. `s == 0` is the permitted public-output predicate
(§3.3/§5.3). These exist and are permitted; they are not "fixed" and need no
fixing. Evidence: `ADJUDICATION-1d3aac93.md` §2 #2/#4/#5/#6, §1.4;
`LEAKAGE-MODEL.md` §3.1–§3.3, §5.3. The typed-vs-generic selection on `d` was
`FIXED` by §13 (no `d < n` predicate remains; `adopts_scalar` is a fixed-width
shape test, `src/ec/p256/fixed_base.rs:888-891`).

### 7.2 MECH-05 — generic `ossl_bn_is_word_fixed_top(k, 0)` (ACCEPTED — permitted exception)

On the generic (non-typed) setup arm the inner redraw tests
`ossl_bn_is_word_fixed_top(k, 0) == 0`
(`src/ec/ecdsa_ossl.rs:647`, definition `src/bn/bignum.rs:2370`). The
classification flagged its `is_empty` guard as "a real length predicate on `k`"
(`CLASSIFICATION.md`, MECH-05, context `dbe87599…`). **On this path the guard is
constant-false**: `k` is `BN_secure_new()` followed by
`BN_set_bit(k, order_bits)` (`src/ec/ecdsa_ossl.rs:514, 541`) before the draw, so
`k.d` is non-empty for every reachable `k`. The remaining body is a fixed-bound
limb walk with a constant-time select (`bignum.rs:2380-2383`), and the branch on
its result is exactly the §3.1 `k == 0` predicate. So the observation class is
the named exception plus a domain lemma (constant on the reachable domain,
precondition: the pre-grown fixed-top nonce). It is `ACCEPTED — permitted`, with
the qualification that the lemma is **source-level** and unmeasured, and that a
future caller passing a non-pre-grown `BIGNUM` would break the constant-false
claim. This is a correction to the classification's §4 reading for the ECDSA
path (see §11).

### 7.3 MECH-05 — `f582…`, the `sign_setup` branch (RESOLVED — permitted)

Resolved 2026-11-30 by a line-resolved rebuild (`CARGO_PROFILE_TEST_DEBUG=1`,
binary `64760f7e…`; `evidence/frc3/ctgrind-lineinfo/`). The two `sign_setup`
decisions that were previously indistinguishable are reported separately:
`src/ec/ecdsa_ossl.rs:617` (`if k_scalar.is_zero_mask() != 0`, the typed
`k == 0` redraw) and `:633` (`if r_typed.is_zero_mask() != 0 || forced_zero`,
the typed `r == 0` redraw), both branching on the final all-ones mask
(`P256Scalar::is_zero_mask` = `ct_is_zero`). The historical single id `f582…`
was a **generic-arm** branch; the `k == 0` callee is separately `dbe87599…`
(`ossl_bn_is_word_fixed_top(k, 0)`), so `f582…` is the **`r == 0`** rejection.
Both readings are permitted: §3.2 (`r == 0`, ≤4/n ≈ 2⁻²⁵⁴) and §3.1 (`k == 0`,
≤1/n ≈ 2⁻²⁵⁶). The old id cannot be relabelled byte-for-byte: the original
debug=0 binary `96ed8327…` is absent and the generic arm is not reached by this
harness. What would settle it directly: `addr2line -e <96ed8327…> 0x1AC2557`
(after the PIE bias), or a `set_typed_disabled(true)` ctgrind run (a source
edit, not made). Either way the disposition is **permitted**.

### 7.4 MECH-10 — `764be2ff…`, `limbs::cmp` `UninitValue` (RESOLVED — prohibited, repair applied)

Resolved 2026-11-30 by the same line-resolved rebuild. The context is
`src/bn/limbs.rs:382`, `match a[i].cmp(&b[i])` in `limbs::cmp` (old function
offset `+0x386`; the disassembly there is `shl $0x3; add base; call u64::cmp`).
The `--track-origins` stack is `valgrind_make_mem_undefined` ← `taint_magnitude`
← `ctgrind_ecdsa_sign_taints_nonce_and_key`; `taint_magnitude` marks only
`(*b).d.as_ptr()..d.len()*8` (the private key's limb values), so the operand is
**secret** — not a length and not public. The caller chain is unrecoverable:
the frame above `cmp` is `fn=None, obj=None, ip=0x50589C7` (dedup twin `ip=0x3`),
a garbage return address from an uninitialised unwind, not a symbolisable
frame. In the same population the only `cmp` callers are `divide_fallible`
(via `BN_nnmod`) and `BN_ucmp`, both on a secret-derived operand against the
public order.

`limbs::cmp` trims trailing zero limbs (a branch on a limb) and compares
lengths/limbs with early returns, so for a secret it is a control-flow /
representation-length observation with no §3 exception — **prohibited**. The
repair is the typed fixed-width nonce pipeline (§§17–18), which removes the
generic comparison on the measured route; the current run reports zero
`limbs::cmp` contexts in sign/control/ex. **Retained scope:** the generic arm
(public `ECDSA_sign_setup` with `typed_setup == NULL`, non-admitted keys/curves)
still reaches `divide_fallible`/`BN_ucmp` → `cmp` on the secret-derived `x`;
that arm is not exercised here and is the same scope limitation as 7.2.

---

## 8. Item 7 — other items the twenty sections left open

### 7.1 MECH-01 typed `r`/`s` pre-publication length — FIXED (typed path only)

`ecdsa_sign_setup` publishes `r` and `sign_adopted` publishes `s` through
`store_coordinate_fixed`, which writes the whole four-limb `Canonical4` and
installs the public constant length `4`, inspecting no limb
(`LEAKAGE-MODEL.md` §5.5; `ADJUDICATION-1d3aac93.md` §17.4). ctgrind on the debug
test binary shows `normalise_branchless` frames fall 9→0 (sign) and 5→0 (`ex`)
and the debug `set_len` contexts 2→0, with the control still firing (§17.5).
A pending output therefore carries no value-derived length on the typed path.
**Scope:** this is a debug-test-binary ctgrind result plus the source mechanism,
not a release-DSO timing result; and it does not extend to the generic path.

### 7.2 MECH-01 generic `r`/`s` pre-publication length — BLOCKED (scope)

On the non-admitted / non-P-256 path, `r` is produced by `BN_nnmod` and `s` by
the generic Montgomery sequence, whose normalising `store` installs the value's
own length. §17.8 states this is "not claimed"; it is inside the item-5 scope
boundary. Removal is the per-curve typed interior of item 5. `BLOCKED`.

### 7.3 MECH-06 nonce-KDF `bit_len(d)` — BLOCKED (scope)

The typed P-256 nonce KDF passes the **raw four limbs**
(`private_scalar_kdf_input`, `src/ec/p256/fixed_base.rs`), so no `bit_len` of a
secret is computed on that path. The generic KDF
(`ossl_bn_gen_dsa_nonce_fixed_top(..., priv_key, ...)`) still serialises `d`
through `BN_bn2binpad`, whose `bit_len(d)` is a value-dependent early exit —
per signature on non-P-256 and on a non-admitted P-256 key
(`ADJUDICATION-1d3aac93.md` §12.8, §14.9, `CLASSIFICATION.md` MECH-06). It is
part of the item-5 boundary. `BLOCKED`.

### 7.4 Caller's own `BN_bin2bn(d)` trim — ACCEPTED — residual risk

The remaining P1b construction context is the **caller's** public `BN_bin2bn`
building `d` before it reaches the key (§12.3, §12.8). The trim's trip count is
a function of the caller's bytes, in the caller's own call, producing the
caller's own object; the crate cannot know the value is a secret. Attacker
model: a co-resident observer learns the length of the caller's scalar once, in
a call the caller made. What would make it unacceptable: a crate-internal
per-signature use of `BN_bin2bn` on a secret (there is none on the typed path;
the typed KDF uses the fixed-width four limbs), or a public-contract expectation
that `BN_bin2bn` normalise branchlessly for secrets. Changing it would alter all
`BN_bin2bn` callers, so it is recorded, not fixed.

### 7.5 Public `BN_mod_mul_montgomery` / `BN_to_montgomery` width — ACCEPTED — compatibility

These public entries still accept an operand wider than the modulus where the
authority returns 0 (`LEAKAGE-MODEL.md` §3.11 residual (a); §20.7 bullet 1). The
signing entry now refuses a private scalar wider than the order at the
authority's coordinate (commit `44990410`), so the signing path does not diverge;
a direct caller of the BN entries observes a difference. This is a
**compatibility** residual, not a safety one: there is no secret observation and
no memory-safety consequence established. What would make it unacceptable: a
consumer whose security depends on the authority's refusal in a direct BN call.
Reproduction would require a signed/unsigned width predicate at the BN entry;
that is a separate public-BN change with its own court.

### 7.6 Fixed-top padded private scalar at import — ACCEPTED — compatibility

The authority's `BN_dup` preserves a padded `top`; the crate's import normalises,
so a caller-supplied fixed-top five-limb value whose magnitude fits would be
accepted by the crate and refused by the authority (§3.11 residual (c); §20.7
bullet 3). The crate's public `BN_*` surface does not construct that shape (only
the internal fixed-width four-limb storage does), so it is a compatibility
residual with no reachable producer. Recorded, not repaired.

### 7.7 Unchecked `i2d_ECDSA_SIG` return in the sign entries — FIXED — deliberate divergence

**Call sites.** `i2d_ECDSA_SIG` is called from six places. Only two passed its
return straight into a caller-visible length without checking it:

| site | public entry | on failure |
|---|---|---|
| `ossl_ecdsa_sign` (`ecdsa_ossl.rs:239`) | `ECDSA_sign`/`ECDSA_sign_ex` → `EC_KEY_METHOD.sign` | authority: `ret = 1`, `*siglen = 0xFFFFFFFF`, output buffer untouched, `ERR_R_MALLOC_FAILURE` queued |
| `ossl_ecdsa_deterministic_sign` (`ecdsa_ossl.rs:397`) | EVP provider signature with nonce type ≠ 0 → `ecdsa_sig.c` `ecdsa_sign_directly` | authority: `ret = 1`, `*siglen = 0xFFFFFFFF`, then the provider forwards it as the signature length |
| `ossl_ecdsa_verify` (`:1415`) | `ECDSA_verify` | checked: `derlen != sig_len` refuses (positive `sig_len`) |
| `ossl_sm2_internal_sign` (`sm2/sign.rs:615`) | SM2 sign | checked: `sigleni < 0` raises `SM2_SIGN_490` |
| `ossl_sm2_internal_verify` (`sm2/sign.rs:669`) | SM2 verify | checked: `derlen <= 0` refused |
| `ECDSA_size` (`asn1.rs:557`) | `ECDSA_size` | checked: `ret < 0` becomes 0 |

The failure is reachable even when the caller supplied an output buffer: the
crate's encoder reserves its output through the fallible
`runtime::alloc::try_reserve` (`asn1.rs:206/244/292/299`), so a refused allocation
makes `i2d_ECDSA_SIG` answer `-1` rather than abort.

**Authority measurement.** A linked probe against the pinned
`forensics/authorities/prefix/openssl-3.6.4-production` installed a counting
allocator with `CRYPTO_set_mem_functions` and swept the failure index. On the
same failure both caller-visible entries answered `ret = 1` with
`*siglen = 0xFFFFFFFF` and `ERR_R_MALLOC_FAILURE` (`0x078C0100`) queued:
`ECDSA_sign` exercised `ossl_ecdsa_sign`/`ecdsa_ossl.c:90`; the EVP deterministic
path (`OSSL_SIGNATURE_PARAM_NONCE_TYPE = 1`) exercised
`ossl_ecdsa_deterministic_sign`/`ecdsa_ossl.c:123`. This is the authority's exact
behaviour, not an inference from source.

**Decision.** Report the refusal. Both entries now test the encoder's return and,
when it is negative, set `*siglen = 0` and return 0. This is a deliberate
divergence per `AGENTS.md` §17: a bogus `UINT_MAX` output length on an
allocation-failure path is a known-vulnerability mechanism, and compatibility is
not permission to reproduce it. Caller consequence: a caller that previously
received success and `UINT_MAX` (and would then read or copy four gigabytes out of
an `ECDSA_size`-sized buffer) now receives failure and `*siglen = 0`. The output
buffer is untouched in both behaviours, and the error queue is unchanged: the
allocator seam already raised `ERR_R_MALLOC_FAILURE`, which the authority also
leaves queued. No success path changes.

**Tests and mutation.** `the_deterministic_entry_reports_an_encoder_allocation_failure`
and `the_low_level_sign_entry_reports_an_encoder_allocation_failure` record the
encoder's seam sites, fail each one, and require `return 0`, `*siglen == 0`, and
the authority's `ERR_R_MALLOC_FAILURE` record. The stated mutation — restoring the
unchecked `*siglen = i2d_ECDSA_SIG(...) as c_uint;` — was demonstrated: the
encoder-site arm then returned 1 with `*siglen == 0xFFFFFFFF` and the test failed
at `src/ec/asn1.rs:244`; reverting the check restored the pass.

**Gate.** `cargo fmt --all -- --check` clean; `cargo clippy --all-targets -- -D
warnings` clean; focused `ec::` and the full library pass (2672 passed, 0 failed,
56 ignored); `evidence/frc/PACKAGE.json` regenerated and `--check` exits 0.

### 7.8 Release-DSO / SEAL evidence on the post-§20 candidate — BLOCKED — evidence gap

§§12–20 bind their machine-level claims to debug test binaries and to locally
linked companions (`f45a4791…`, `a80456da…`, `16ce09fb…`), not to a shipped,
stripped release DSO of the current candidate. The ctgrind populations, the
`normalise_branchless` 9→0 result, and the address disassemblies are therefore
**debug/companion** evidence. A SEAL rebuild of `44990410` is required to bind
them to `S` (§22). This is a verification gap, not a residual observation;
§23 article 3 forbids reporting it as pass.

### 7.9 The magnitude of every address observation — MEASURED — address trace; silicon cache NOT_RUN

**Was.** Every address decision in this document was source-level. §7 of
`LEAKAGE-MODEL.md` recorded that no cache, address-trace, branch-predictor,
speculation, EM or power instrument was run, and ctgrind cannot see the
`stage_limbs` address (the `value_barrier`/`black_box` is a plausible memcheck
taint barrier, and the exact reason the run was quiet is not established).

**Measured (2026-11-30, `evidence/frc3/EFFECTIVE-ADDRESS.md`).** A Valgrind
Lackey `--trace-mem` run of the same harness and class population, on a release
DSO built from `628cd343` (`2ec587d7…`, build-id `9ec9249d…`), with the region
located positionally (6 sign / 6 free entries in all 20 runs):

* the `stage_magnitude` copy that consumes the caller's `kinv` executes the same
  four loads in every class and reads offsets `(0,8,16,24)` for four limbs,
  `(0,8,16,0)` for three and `(0,0,0,0)` for one — the source-documented
  absent-limb rule, now measured, with equal per-site counts;
* at **8-byte** granularity the limb-count class survives (1/3/4 distinct units;
  298 distinct units in the region for four limbs, 295 for one);
* at **64-byte** granularity the difference is **0 or 1 bit**, decided by
  `base mod 64`: `≡ 0` gives one line for 1, 3 and 4 limbs (zero bits, measured
  for `nonce_2`/`nonce_3`/`nonce_4`), `≡ 48` gives two lines for three and four
  limbs and one for one or two (measured for `nonce_0`/`nonce_1`, four limbs).
  §5 of `NONCE-INVERSE-RISK.md` predicted
  exactly this; the straddle is now observed, not inferred; the measured short
  operands were aligned, so the shape and alignment effects are not separated in
  that contrast.
* raw cache-line sets differ across most pairs, but the differences are
  dominated by heap-layout shifts from the caller's pre-region allocation sizes
  (G4); the only subject-internal offsets that differ are the four staging
  loads. Calibration (P-256 vs P-384) differs (3,106 instruction addresses,
  86 lines); the negative control and a repeated run are identical.

**Still not measured.** This is a Valgrind client-address trace, not a silicon
cache or Intel-PT measurement; the native allocator's placement distribution
(valgrind's heap alignment is what is observed); and whether a co-resident
observer can attribute the operand's line among the ~103 touched per region
(G5). Removal of those is a hardware court and the G5 trace, not a rebuild.
The *existence* of the channel remains decided under §2.2 and its in-model
verdict is unchanged: the byte-granular effective address is in the model and
prohibited. No exploitability follows from the line-level result.

---

## 9. Residual-risk statement — the P-256 signing path

An attacker who can observe the address channel of a caller-supplied nonce
inverse learns, per `ECDSA_do_sign_ex`/`ECDSA_sign_ex` call, the **normalised
limb-count class** of the caller's `kinv` — four symbols, about two bits of
alphabet. That is an alphabet size, not a risk bound. Under the premise that the
caller's inverse is uniform on `[1,n)` (a uniform nonce inverted correctly, the
shape `ECDSA_sign_setup` produces), the per-call information about the inverse
is `≈65.4·2^-64 ≈ 2^-58` bits in expectation (64 bits conditional on the `2^-64`
short event), the aggregate is `≤ t·2^-58` bits and the key-search space loses
256 bits at `≈2^66` signatures, and the best generic route is `≈2^128`
signatures and work via a 2-limb inverse — no gain over the `2^128` generic
discrete logarithm. The premise is not enforceable by the ABI: a caller that
supplies a 1-limb inverse makes the observation a definite bit and one signature
a `2^64` search, a 2-limb inverse a `2^128` search, a 3-limb inverse a `2^192`
search; four 3-limb observations reduce the expected candidate set to `≈1`, with
no efficient inverse-range algorithm established. The full bound and its gaps
are in `NONCE-INVERSE-RISK.md`; the channel's *magnitude* is now measured as an
address-trace projection (`EFFECTIVE-ADDRESS.md`): byte and 8-byte granularity
carry the limb-count class, 64-byte granularity carries 0 or 1 bit by alignment,
and no silicon-cache or load-attribution result exists. The observation
becomes materially more
interesting only when the caller supplies a **low-entropy or deliberately small**
inverse: then the attacker learns that the inverse is small, which — combined
with the public `(r, s)` — narrows the key search to the class window
(`2^64`/`2^128`/`2^192` for a 1-/2-/3-limb inverse); four 3-limb observations
reduce the expected candidate set to `≈1`, though the standard HNP lattice does
not apply to a range on `k⁻¹` and no efficient inverse-range algorithm is
established (`NONCE-INVERSE-RISK.md` §3.5, §4.5). The channel itself is
established at source level; whether it is measurable in cache timing at
64-byte-line granularity, and therefore how many bits a passive co-resident
attacker can actually recover, was **measured** on the release DSO as an
address-trace projection (§7.9): 0 or 1 bit at 64-byte granularity, depending on
the operand's alignment, from measured offsets and measured placements. That is
not a silicon cache measurement, and no exploitability claim is made.
The operational guidance follows directly: **prefer the API that
does not take caller-supplied nonce material** — `ECDSA_do_sign`/`ECDSA_sign`,
or the provider/EVP deterministic signing entry, draw the nonce and its inverse
inside the typed fixed-width interior and never stage a caller `BIGNUM`; if
`ECDSA_do_sign_ex`/`ECDSA_sign_ex` must be used with a caller-computed inverse,
ensure the inverse is a full-width, uniformly distributed value exactly as
`ECDSA_sign_setup` produces, never a small or low-entropy integer, and do not
assume the API is safe against a co-resident observer that can measure cache or
address timing.

---

## 10. Proposals (recorded, deliberately not landed)

These are low-risk or evidence-only changes this pass identified. None is landed
(a subagent does not modify production source), and each needs its own FAST gate
and, where it touches a published representation, a representation-invariance
court.

1. **Preserve the fixed top through the nonce mask.** `ossl_bn_mask_bits_fixed_top`
   sets `BN_FLG_FIXED_TOP` (`src/bn/bignum.rs:2350`) but writes through `store`,
   which **normalises** (`src/bn/bignum.rs:504-505`). Consequently a drawn nonce
   `k` is normalised even though its authority counterpart stays fixed-top. A
   width-preserving store for this helper would make the generic setup's `k` four
   limbs, turning item 3c's variable address into a constant one and making the
   crate *more* faithful to the authority's fixed-top semantics. Caveat: it
   changes the representation of an intermediate `BIGNUM` (`k`, later inverted
   and published as `kinv`); the inverse is written normalised by
   `store_coordinate`, so the published `kinv` would be unchanged, but this must
   be proved with the `bn::invariance` court before landing.

2. **Match the authority's width bound at the public Montgomery entries**
   (item 7.5), if a consumer is found whose security depends on it. Would be a
   public-BN batch with its own court.

3. **Measure the address-channel magnitude** (item 7.9) on the length classes of
   `kinv`/`r`/`k`, so the `ACCEPTED — residual risk` rows become measured rather
   than source-level probabilities. **Done for the address trace**
   (`EFFECTIVE-ADDRESS.md`, 2026-11-30): offsets and their 64-byte/8-byte
   projections are measured on the release DSO; the `ACCEPTED — residual risk`
   rows keep their status because the cache channel, native placement and
   load attribution are still unmeasured.

4. **The unchecked `i2d_ECDSA_SIG` return** (item 7.7) — decided and landed:
   both caller-visible sign entries report the encoder refusal (see §7.7).

---

## 11. Found during this pass (not previously recorded)

1. **`r` and `kinv` at the same instruction are different data classes.** The
   earlier documents grouped them as "the `stage_limbs` masked-index address
   pattern persists for caller-supplied `kinv`/`r`" (e.g. `ADJUDICATION-1d3aac93.md`
   §12.8, §17.8). That grouping is correct about the *instruction* and wrong
   about the *decision*: `r` on the `_ex` arm is the caller's public first
   component, never redrawn (`nonce_fixed`), and is a §4 public-data observation;
   only `kinv` is `SECRET_DATA`. This is the basis of item 2's
   `ACCEPTED — permitted` versus item 1's `BLOCKED`.

2. **The normalised length of a *drawn* nonce or scalar makes the variable
   address a ≈2⁻⁶⁴ event, not a routine one.** The documents said "the load
   address can vary with the caller's normalised length" / "the address still
   varies with the secret length" without quantifying that for a uniformly drawn
   256-bit value the top limb is non-zero with probability 1−2⁻⁶⁴, so the
   non-constant pattern is negligible-probability. This does not clear the
   observation (the model has no negligible-length exception) but it bounds it,
   and it is the basis of the `ACCEPTED — residual risk` rows 3b/3c.

3. **`try_inverse_order` is also a verification reader.** The same function is
   reached from `ECDSA_do_verify`'s `u2 = s⁻¹` (`src/ec/ecdsa_ossl.rs:1496`),
   where the staged operand is the public `s`. The earlier record presents the
   function only as a signing reader; on the verification path it is a public
   observation.

4. **MECH-05's generic `is_empty` guard is constant-false on the ECDSA path.**
   `CLASSIFICATION.md` calls it "a real length predicate on `k`". It is, in the
   source; on the reachable ECDSA domain `k` is pre-grown by `BN_set_bit` before
   the draw, so the guard never takes its true arm. Recorded as a correction to
   the classification's §4 reading, not as a verdict change.

5. **The mix arm `try_sign_scalar_with_typed_inverse` is retained and is not
   production-reachable** (§16.3 recorded the unreachability; the source still
   contains the arm). If it were re-reached it would stage `(*ret).r` — the
   crate's published first component, `PUBLIC_DATA`, the same argument as item 2,
   with the allocation-failure caveat that applies to any pending-public-output
   read. Not a residual today; recorded so a re-reachability does not go
   unnoticed.

---

## 12. What a reviewer should challenge

- **Item 2's premise.** `ACCEPTED — permitted` for caller-supplied `r` rests on
  the signature being public output and on `r` being copied verbatim. A consumer
  threat model that treats signatures as secret (model §9 assumption 2) flips it
  to `BLOCKED`. Ask whether any supported consumer does that.
- **The 2⁻⁶⁴ arguments (3b, 3c).** They are *probability-bounded acceptance of a
  secret-length address observation*. The model has no negligible-length
  exception, so this is a decision this document makes, not one the model grants.
  A reviewer who rejects probability-bounded acceptance should move both to
  `BLOCKED` pending the item-5/per-curve work or proposal 1.
- **Item 4's rationale.** Accepting a compatibility divergence on the grounds
  that matching would add a prohibited branch is defensible only if the
  divergence has no security consequence. Challenge the claim that a >4-limb
  `kinv` cannot yield a valid signature that leaks key material.
- **Item 7.7.** The unchecked `i2d_ECDSA_SIG` return is now fixed as a recorded
  deliberate divergence: both sign entries return 0 with `*siglen = 0` on an
  encoder refusal, where the authority returns success with `UINT_MAX`. A
  reviewer should confirm that the divergence is acceptable under §17 (it removes
  a reachable bogus output length) and that no consumer depended on the
  authority's success return on this allocation-failure path.
- **Item 5's boundary.** Confirm that no downstream code path relies on a
  fixed-width or constant-time guarantee for a non-P-256 curve. The typed path is
  unreachable there by construction, but the compatibility courts may exercise
  it.
- **The address-channel magnitude (7.9).** Measured for the address trace
  (2026-11-30): the in-model byte/8-byte channel carries the limb-count class;
  the 64-byte projection gives 0 or 1 bit by alignment. The silicon cache and
  the native allocator's placement remain unmeasured, so the acceptances are
  stronger only for the aligned case and are not cleared by this result.
- **Item 1's premise U.** The `≈2^-58`-bit average and the "no generic gain over
  `2^128` ECDLP" conclusion are both conditional on the caller supplying a
  uniform, canonical, fresh inverse. The ABI cannot enforce that. Confirm the row
  stays `BLOCKED` on the premise and on G1–G3, not cleared by the average.
- **The inverse-range solver gap (G2).** The document states an
  information-theoretic uniqueness count (four 3-limb observations) but no
  lattice/small-inverse algorithm. Challenge any later claim that the
  `t≈4–10` HNP figure applies to this observation; it applies to an interval on
  `k`, not to a range on `k⁻¹`.

---

## 13. Evidence identity and deferred gates

| | value |
|---|---|
| candidate | `staging = 44990410` (`44990410531a2450e48fa14e287595e8792d0ca2`) |
| model | `evidence/frc3/LEAKAGE-MODEL.md` (through §3.11, §5.6, §9) |
| history | `evidence/frc3/ADJUDICATION-1d3aac93.md` §§1–20 (unedited) |
| machine record | `evidence/frc3/ADJUDICATION-1d3aac93.json` |
| classification | `evidence/frc3/CLASSIFICATION.md` (T12 debug-test binary) |
| item-1 bound | `evidence/frc3/NONCE-INVERSE-RISK.md` (produced at `bb21ec29`; premise U, `≈2^-58` bits/observation, `≈2^66` exhaustion, `≈2^128` generic route; gaps G1–G7) |
| source citations | `src/ec/p256/fixed_base.rs` (`stage_limbs` 935, `import_scalar` 1287, `try_inverse_order` 826/848, `try_sign_scalar` 1486/1514-1517); `src/ec/ecdsa_ossl.rs` (setup inverse 768-775, typed `k==0` 588, `r==0` 604, generic `is_word` 647, `nonce_fixed` 932, `r` copy 1087, `s==0` 1285, dispatch 1118-1157, verify inverse 1496); `src/bn/bignum.rs` (`store` 504, `ossl_bn_mask_bits_fixed_top` 2319, `ossl_bn_is_word_fixed_top` 2370); `src/ec/lib.rs` (`try_inverse_order` call 2418) |
| `FIXED` rows' evidence | §13 (selection), §17.4/§17.5 (MECH-01 typed), §18.3/§18.5 (copy length) |
| **NOT_RUN** | release-DSO ctgrind/timing on `44990410`; cache/address-trace magnitude; specialised Montgomery kernels; `BN_mod_exp_mont*` ladders; even-degree `BN_GF2m_mod_solve_quad`; Miller–Rabin-only composites; the non-P-256 per-curve courts |
| graduation effect | **none.** No `SAFETY_DISCHARGED`, no `SAFE_COMPATIBLE`, no constant-time claim. |

Deferred is not pass (§23 article 3). Every `BLOCKED` row names the gate that
would close it; every `NOT_RUN` entry is recorded as not run, not as clean.
