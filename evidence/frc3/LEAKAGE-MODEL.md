# FRC-3 leakage model — ECDSA signing on the canonical candidate

**Status:** model of record for adjudicating FRC-3 contexts on the stripped
deployment DSO. It states the standard the classification was implicitly using,
so a context can be called *permitted* or *prohibited* against a written rule
rather than against a measurement result.

**Change note (2026-11-30, selection vs observation).** §2 is rewritten. The
former clause prohibited "a conditional move or `select` whose condition or
selected value is a function of a secret". That is too broad: constant-time
masking and conditional-move selection are how correct constant-time code is
built, and this crate uses them. A specification that forbids the
implementation's own technique cannot verify it. The property is now defined by
**what an observer can distinguish under the declared channels** (§2.1–§2.4),
not by the presence of an instruction; §2.5 states the revised clause and §2.6
classifies every selection form this crate uses. The review that prompted it is
Challenge **C** in `docs/HANDOFF-FRC3-RESIDUALS.md` §3 (P0) and the
`blocked_claims` / `invalidated_evidence` entries in `docs/CHECKPOINT.json`
("settle the model first, then re-adjudicate"). The amendment does not clear any
prohibited observation, does not make anything constant-time, and is not a
safety or cryptographic graduation.

**Scope:** the P-256 ECDSA signing operation implemented by the candidate
`1d3aac93` (source `6834d9e8`, GNU build-id `93245d13…`). It applies to any
other curve or signing entry only where that entry is explicitly named. It is a
model of **observations**, not a claim that any observation is exploitable.

**Normative references:** `AGENTS.md` §5 (secret-bearing memory), §7
(graduation), §8 (three evidence axes), §11 (instruments), §12 (secret
classification), §17 (divergence), §22 (candidate identity), §23 (earned trust,
articles 1–11). Where this model is silent, the stricter AGENTS.md reading
governs.

---

## 1. The data classes

### 1.1 `SECRET_DATA`

The following are secret for the lifetime of the operation, including
intermediate representations and copies:

| value | why |
|---|---|
| `d`, the private scalar | recovers the key |
| `k`, the nonce | with `d`, recovers the key from `(r,s)` |
| `k⁻¹`, the nonce inverse | same |
| the nonce-derivation transcript and state | `SHA-512(i ‖ d_padded ‖ m ‖ random)`, the candidate bytes, the accepted candidate, `k_bytes`, `private_bytes`, the SHA-512 chaining state and digest blocks that depend on `d` or on the raw randomness |
| the raw randomness (`RAND_priv_bytes_ex` output) | the nonce is a deterministic function of it |
| the pre-reduction coordinates `x(R)`, `y(R)`, `z(R)` and every projective/intermediate field or order element | `r = x(R) mod n` is public, but `x(R)` itself is not: `p > n`, so the top bit and the multiple of `n` are not implied by `r`. `y(R)` is never published |
| the pre-reduction `r·d`, `m + r·d`, `s` intermediates | the final `s` is public; the operands and the intermediate products are not |
| the `P256Scalar`/`SecretLimbs4`/`Canonical4` storage holding any of the above | representation of a secret |

### 1.2 `PUBLIC_DATA`

| value | notes |
|---|---|
| the message `m` and its digest `H(m)` | the standard treats the message as public; the digest is public even when the message is not |
| the signature components `r`, `s` | **once the signing operation returns them**; see §2 |
| the curve, field prime `p`, group order `n`, generator `G`, cofactor, domain parameters | public geometry |
| the public key `Q = d·G` | public |
| the fact that a signature was produced, its success/error status, the returned `(r,s)` encoding | public unless the error explicitly depends on a secret |
| the representation length of a published value (e.g. the number of significant limbs of the returned `r` or `s`) | public metadata of a public value, **after** the value is published; not before |

### 1.3 `SECRET_DEPENDENT_CONTROL`

A branch, mask, index, loop bound, allocation size, length, error path or
instruction count whose value is a function of `SECRET_DATA`. It is not a
separate data class; it is the class of *observations* the model regulates.

### 1.4 `CLEANSING_REQUIRED`

Any storage that held `SECRET_DATA`, including copies, spare capacity, stack
temporaries and failure paths. Cleansing is a lifetime obligation, not a
constant-time obligation, and is outside the scope of this document except
where a context's timing depends on the cleansing bound.

### 1.5 The declassification boundary

The **security declassification boundary** is the successful return of the
signing operation to its caller: `ECDSA_do_sign`/`ECDSA_do_sign_ex` returning a
non-NULL `ECDSA_SIG` whose `r` and `s` are the operation's output. At that
return, `r` and `s` are `PUBLIC_DATA`; before it, they are pending output.

> `src/ec/smpl.rs`'s `declassify_coordinate` is a **representation boundary**,
> not a security declassification. It converts a fixed-width typed value into
> the exported `BIGNUM` representation, and in doing so installs the value's
> limb count in `Vec::len`. The name is a hazard: the function does **not**
> make a value public, and it does not authorise an observation of that value's
> representation. Only the ABI return does. This document uses
> "representation boundary" for `declassify_coordinate` and reserves
> "declassification" for the ABI return.

A measurement harness's `declare_signature_public`/`verify_returned` is a
**test declassification** of a returned signature. It may be used to stop the
*harness* reporting the publication itself; it must not be used to justify a
production observation that happens before the ABI return.

This matters for two reasons:

1. A value can be designated public output and still be **discarded** before it
   is returned (a rejected nonce, a retried signature, a failed allocation).
   The observation of a discarded output candidate is an observation of a
   secret-derived value, not of public data.
2. A measurement that declassifies the returned `(r,s)` cannot clear a context
   inside the signing call. The declassification is downstream of the context.

---

## 2. Prohibited observations

This section defines the property by **what an observer can distinguish under
the declared leakage model**, not by the presence of a particular machine
instruction. It replaces the former clause that named "a conditional move or
`select` whose condition or selected value is a function of a secret" as
prohibited; that clause conflated correct constant-time masking, which this
crate uses, with a leak. See the change note at the head of the document.

### 2.1 The observer

The model's observer is **computationally bounded** and sees, for one signing
execution:

1. the **public inputs** — the message/digest, the curve and public key, and
   any caller-supplied operand that §1.2 makes public;
2. the **published output** — the returned signature, or the returned error
   status and record, at the ABI return of §1.5; and
3. the **in-model channel view** of §2.2.

The observer does not solve the elliptic-curve discrete logarithm. It therefore
cannot recover `k`, `d`, or an intermediate of §1.1 from `(r,s)` and the public
key. It follows that publishing `(r,s)` does **not** authorise an observation of
`k` or `d`: for this observer those values stay secret after the signature is
published. Only the published components themselves (`r`, `s`, their returned
representation) cross the declassification boundary of §1.5.

### 2.2 In-model channels and their granularity

| channel | what is observed | granularity |
|---|---|---|
| control flow | the sequence of taken/not-taken branches and indirect-branch targets | the basic-block trace (per branch decision), per execution |
| memory address | the effective address of every load and store | the emitted effective address (byte granularity); the model does not coarsen to cache lines, because cache is out of the model |
| representation length | a length/count word: a `BIGNUM`'s stored top/`len`, a `Vec::len`/capacity, a byte, limb or padding count, a serialised length | the value of the length word, at the point it is installed or consumed |
| instruction count/sequence | the number and order of executed instructions, loads and stores; loop trip counts | the executed instruction stream, per execution |
| error/return path | the returned status, error code and record, retry count, and function-call sequence | per call and per raised record |
| allocation | allocation size, count and ordering; allocator call sites | per allocation event |
| instruction latency | an instruction's **operand-dependent** latency (for example a variable-latency divide) | per instruction |

Wall-clock latency is observed only through the channels above plus
operand-dependent instruction latency; cache and speculation contributions to
latency are out (§2.3). The five channels this revision is required to name are
control flow, memory address, representation length, instruction count and
error/return path; allocation and instruction latency are retained from the
earlier model.

### 2.3 Out-of-model channels (stated, not assumed away)

None of the following is in the model, and none was measured (§7):

- **cache** — data/instruction cache, cache-line/set/way effects, prefetch;
- **speculation** — transient execution, branch-predictor state, return-address
  stack;
- **EM / power / acoustic / thermal / photonic**;
- OS/hypervisor scheduling, interrupts, migration, shared-core contention,
  remote or network timing;
- instruction-fetch/alignment and page-table/TLB effects.

The address channel is in-model at emitted-address granularity, but whether an
address difference is *observable* at cache granularity, or through an address
trace, is `NOT_RUN` (`RESIDUALS-FINAL.md` §7.9). Nothing here is a claim about
those channels.

### 2.4 The prohibition

Let `V(s)` be the channel view of §2.2 for an execution on secret `s` (the §1.1
values) with fixed public inputs, and let `P` be the secret population the
operation admits: the protocol's distribution for a crate-drawn value, and an
**adversarially chosen** distribution for a caller-supplied one. The observer's
distinguishing advantage is

```text
Adv(A) = | Pr[A(V(s), aux) = 1 | s ~ P0] - Pr[A(V(s), aux) = 1 | s ~ P1] |
```

for any observer `A`, public auxiliary `aux`, and any two valid sub-populations
`P0`, `P1`.

A context commits a **prohibited observation** when `Adv(A)` is
**non-negligible** for some `A` under the channels of §2.2. Negligible is fixed
at **2^-128** for the P-256 candidate (the curve's security level); a structural
zero (`Adv = 0` on the whole valid domain) is preferred to any probability
bound.

Operationally: an in-model channel is prohibited when its value is a function of
a §1.1 value that is not a published output component — that is, when the
channel view is not constant across the valid secret population for fixed
public inputs — except where §3 admits the variation as a genuinely
negligible-probability or zero-advantage predicate.

The prohibition is independent of:

- the probability of the value, except where the advantage is genuinely
  ≤2^-128 (§3.1–§3.3) or exactly zero by independence (§3.4);
- whether the value is constant for correctly generated keys;
- whether the same observation is made by the OpenSSL authority (§6);
- whether a particular instrument reported it;
- the *cardinality* of the leak: a definite bit about a secret is
  non-negligible however few bits it is when the secret's distribution is
  adversarially chosen.

**A same outcome on a domain is not, by itself, an exception.** A channel whose
value is constant on the contract-valid domain and differs only on a
**public-invalid error path** has zero advantage over the valid secret
population and is not a prohibited observation; but the variable path must
actually be an error path (the observer must receive a different public
outcome). A contract-invalid input that is *not* refused, and that produces the
same public output as a valid one, is not covered by this clause.

### 2.5 Selection is not a channel (the revised clause)

There is **no channel called "selection"**. A conditional move, masked select
or `cswap` writes one of two register-resident values and changes none of: the
control-flow trace (it is not a branch), the address of any access (its operands
are values, not indices), the instruction count (both operands are computed and
every destination limb written), a length word, an error/return path, or an
allocation. When it does so **in the compiled artefact**, it produces **no
in-model observation**, whatever its operand or mask. A masked select executed
in constant time on the in-model channels is therefore **permitted by
construction**: the model regulates the channels, and the select does not touch
them.

Two qualifiers are part of the clause, not footnotes:

1. **The property is compositional, not local to the select.** A permitted
   select may still feed a *use* that is a channel — a memory index, a branch
   condition, a loop bound, a length, an allocation size or an error decision.
   That *use* is a separate observation and is judged separately. The select is
   permitted; the consumer must be too.
2. **The property is asserted of the compiled artefact** (§22 identity, §9
   assumption 4). A source-level masked select may be lowered to a branch — this
   happened to `mont_reduce_into` at release (§7) — and then the control-flow
   channel is touched and the context is prohibited. Source branchlessness is
   necessary but not sufficient; the per-artefact branch audit and ctgrind are
   the evidence, and both are `NOT_RUN` for a release DSO of the current
   candidate (`RESIDUALS-FINAL.md` §7.8).

The distinction the model draws is therefore: a **branch whose condition is
secret** is a control-flow observation; a **select whose mask is secret** is not,
provided none of the other channels varies. The model names the channel, never
the instruction.

### 2.6 The selection forms this crate uses, classified

The table classifies every selection idiom on the P-256 signing path. "Channel
not touched" names what makes a select permitted; "channel" names what makes a
non-select use prohibited. No row is prohibited *because it selects*.

| form | where | argument under §2.4–§2.5 | status |
|---|---|---|---|
| `constant_time_select(mask,a,b)` = `(mask & a) \| (!mask & b)` through `value_barrier` | `src/runtime/constant_time.rs:128`; `src/bn/arith.rs:1916,2032,2125,2763` (`redc_into`, `mont_mul_cios_into/fixed`, `run_mont_ladder`); `src/bn/bignum.rs:2382`; `src/bn/limbs.rs:266` | No branch, no address (register operands), fixed instruction count, no length/error/allocation. The mask is secret; that is not an observation because none of the §2.2 channels reads it. Compiled branchlessness is the check `the_select_family_is_branchless_in_optimised_machine_code`. | **PERMITTED (select)**; artefact confirmation `NOT_RUN` for a release DSO |
| `select_limbs` / `cswap_limbs`, `fselect`, `P256Field::select/cswap`, `P256Scalar::select/cswap` | `src/ec/p256.rs:541,550`; the `Mont`, `Solinas`, `Arch` kernels (`:847,905,1033`); `src/ec/p256/fixed_base.rs:141` | Same channels: operands are `[Limb; 4]` values at fixed offsets, the loop is the public width `LIMBS`. `mask_barrier` is best-effort. | **PERMITTED (select)**; same artefact caveat |
| `select_point` comb-table scan | `src/ec/p256/fixed_base.rs:403-423` | Scans **every** `TABLE_LEN` entry at fixed addresses and folds the match with a mask; the secret `col` selects values, never addresses. The bound is a public constant. This is exactly the form that would be an address-channel observation if written `table.q[col]`; it is not. | **PERMITTED (select)** |
| `ct_ge` + `select_limbs` for `k mod n` | `src/ec/p256/fixed_base.rs:771-780` | `ct_ge` is a borrow chain (no predicate); the select is branchless; no length or address varies. This is the nonce reduction, not the removed `d < n` validity predicate (§3.7). | **PERMITTED (select)** |
| `P256Ladder::cswap` on a scalar bit | `src/ec/p256.rs:1616-1620`; `step` uses a fixed public formula (`:1623-1679`) | `mask = bit.wrapping_neg()`; the swapped fields are struct members at fixed offsets. | **PERMITTED (select)** |
| `sub_borrow`, `add_carry`, `ct_ge`, `ct_is_zero`, `ct_eq_u64`, `constant_time_lt_s`/`is_zero_s`/`eq_s` | `src/ec/p256.rs:488,501,523,534`; `src/ec/p256/fixed_base.rs:378`; `src/runtime/constant_time.rs` | These **generate** an all-ones/all-zero mask and touch no §2.2 channel. `sub_borrow`'s comment records why the borrow is read from a 128-bit high half: a comparison predicate on a secret limb can be lowered to a branch. | **PERMITTED (mask generation)**; a branch on the mask is judged by §3, not here |
| `value_barrier` + `*dst = limb & present` (absent limbs) | `src/ec/p256/fixed_base.rs:961-972` | The **mask-and-combine** is a select: destination offsets and iteration count are fixed. The barrier stops the optimiser predicating the load on `i < n`. | **select half PERMITTED** |
| `index = i & present; src.get(index)` (the masked **index**) | `src/ec/p256/fixed_base.rs:970-971` | This makes the **load address** a function of the operand's normalised length: an absent limb loads `d[0]` instead of its own slot. That is the §2.2 **address** channel, and the barrier does **not** remove it: the barrier fixes the instruction *count*, not the *address*. For a secret operand it is prohibited unless §3.8/§3.9 scopes it. | **PROHIBITED (address channel)** for a secret; §3.8 scope / retained residual |
| `normalise_consttime`/`normalise_branchless`: `keep = constant_time_select(...); set_len(keep)` | `src/bn/limbs.rs:240-270`; §5.4/§5.5 | The select is branchless, but `set_len(keep)` **installs a secret-derived representation length**. That is the §2.2 **length** channel, independent of the select. | **select PERMITTED; installed length PROHIBITED** for a secret unless public (§4/§5) |
| `P256Scalar::invert` schedule branch on `ORDER_MINUS_2` | `src/ec/p256.rs:1473-1488` | The branch is on a compile-time **public constant** (the exponent `n - 2`); the executed schedule is public. §4 public-data observation. | **PERMITTED (public-data control flow)** |
| `ossl_bn_is_word_fixed_top` accumulator + final branch | `src/bn/bignum.rs:2370-2383` | The `constant_time_select` accumulation is a permitted select; the branch on the final predicate is the §3.1 `k == 0` exception. | **select PERMITTED; branch §3.1** |
| `add_canonical` masked conditional subtraction | `src/ec/p256.rs:582-586` | `mask_barrier(borrow - 1)` then a masked combine; no branch, address or length varies. | **PERMITTED (select)** |

**Why the two negative rows are separate from the selects.** `stage_limbs`
contains a permitted select (`*dst = limb & present`) and a prohibited use
(`index = i & present; src.get(index)`) in the same loop. The barrier makes the
*instruction count* secret-independent; it cannot make the *address*
secret-independent, because an absent limb genuinely reads a different slot.
That is the §2.2 **address** channel, and §3.8/§3.9 scope it; they do not turn
it into a select. Likewise `normalise_consttime`'s `set_len(keep)` is a
**length** observation even though the `keep` computation is a permitted select.

**Artefact status.** Every "PERMITTED (select)" row is permitted *by the model's
channels*; that is a statement about what would have to be shown, not a
measurement. The compiled forms are checked by
`the_select_family_is_branchless_in_optimised_machine_code` and by the branch
audit on the recorded debug binaries; no release-DSO branch audit of the current
candidate exists (`RESIDUALS-FINAL.md` §7.8, `NOT_RUN`).

### 2.7 Negligibility and the existing residual-risk rows

The 2^-128 threshold is deliberate. For a uniformly drawn 256-bit nonce the
"top limb is zero" event has probability ≈2^-64, which is **above** 2^-128 and
therefore **not** negligible. The 3b/3c rows of `RESIDUALS-FINAL.md` (key-setup
and nonce staging) therefore remain `ACCEPTED — residual risk` — decisions under
a stated attacker model, not permissions granted by this model. This confirms
the residuals document's own statement that "the model has no negligible-length
exception". By contrast §3.1–§3.3 (2^-254…2^-256) are below the threshold, and
§3.4 is a zero-advantage independence argument, so both are admitted.

### 2.8 Consistency with the recorded exceptions

| exception | verdict | reason |
|---|---|---|
| §3.1 `k == 0` | **confirmed** | `1/n ≈ 2^-256 ≤ 2^-128`; the taken path discards the value and reveals only the predicate. |
| §3.2 `r == 0` | **confirmed** | `≤ 4/n ≈ 2^-254`. |
| §3.3 `s == 0` | **confirmed** | `≤ 2/n ≈ 2^-255`; on the other path `s` is the published output. |
| §3.4 KDF range | **confirmed** | the rejection count is independent of the *accepted* candidate under the KDF's hash assumption (zero advantage); rejected candidates are discarded. |
| §3.5 infinity predicate | **confirmed** | false on the entire reachable domain; zero advantage. |
| §3.7 `d` canonicality | **confirmed for the removal; wording revised** | The removed `ct_ge(d, n)` magnitude selection would have been prohibited: under a random nonce `d` and `d + n` produce the same `(r,s)` but took different arms, a definite bit beyond the output. The retained shape test is constant on the admitted domain (`len != LIMBS` only for the ≥5-limb class, which §3.11 refuses; `neg != 0` constant on the declared non-negative domain). Qualification on `neg`: see §3.7. |
| §3.8 adoption boundary | **revised** | The import read is an **address** observation, not a select. Under §2.4 it is prohibited: a caller-supplied uniform `d` gives a ≈2^-64 advantage and a small `d` a definite bit, and §3.10 already holds that caller knowledge is not observer knowledge. The three conditions bound it to one observation per import; they do not make it permitted. Status is `ACCEPTED — residual risk` under an attacker model that excludes a co-resident observer of key import (as `RESIDUALS-FINAL.md` item 3a already labels it), not "not prohibited". §3.8's wording is amended. |
| §3.9 / §3.9.3 (`stage_limbs` on `k`) | **confirmed** | Address channel, per signature, ≈2^-64 > 2^-128 → non-negligible; the residual-risk decision stands. The `& present` combine is permitted; the masked index is the prohibition. |
| §3.10 caller `kinv` | **confirmed** | Address channel, per signature, adversarially chosen distribution → definite bit → `PROHIBITED_OPEN`. |
| §3.11 width refusal | **confirmed** | Reads only the stored word count; constant-false on the valid domain; the taken arm is the ≥5-limb class that the authority and the crate refuse, so it co-varies with the public error outcome. |
| §5.2/§5.3 pending-`r` length | **rationale revised** | Under the channel definition the pending length is a function of a value published on the normal path; the `s == 0` retry is ≈2^-255 and negligible. §5.2 is therefore retained as a **declassification-authorisation** rule (only the ABI return declassifies) whose leakage case rests on the *unbounded allocation-failure* path (§9 assumption 3), not on the crypto retry. The fixed-width repair of §5.5 removes it on the typed path regardless. It does not clear `RESIDUALS-FINAL.md` item 7.2 (generic path, scope). |

---

## 3. The named exceptions

The following are the standard's own rejection predicates. A branch on the
**final predicate result** is admissible when the taken path is the predicate
itself, for the reasons below. The exception covers the predicate, not an
arbitrary value-shaped implementation of it: an implementation that leaks the
magnitude, the limb position or the representation length *in addition to* the
predicate is a separate observation and must be justified separately.

### 3.1 `k == 0`

`k` is drawn uniformly from `[0, n)` (the authority accepts zero in the draw
and the caller redraws). `P(k = 0) = 1/n ≈ 2^-256`. The branch reveals only
whether `k` is exactly zero; on the true path the nonce is discarded and
redrawn, and no value derived from the zero `k` is output. The predicate is the
standard's own `do { … } while (k == 0)` re-draw. The taken path is admissible
because it has negligible probability and reveals only the predicate. The
branch must be on the **final zero mask**, not on a magnitude or a limb count;
`P256Scalar::is_zero_mask` is branchless and produces an all-ones mask.

### 3.2 `r == 0`

`r = x(k·G) mod n`. For the admitted P-256 group and `k ∈ [1, n-1]`,
`P(r = 0) ≤ 4/n ≈ 2^-254` (at most four group elements: two with `x = 0` and
two with `x = n`; `p < 2n`, so `x mod n = 0` only for those two x values). The
branch reveals only `r == 0`; on the true path the nonce is discarded and
redrawn; on the false path `r` is the published first component. The predicate
is the standard's own `if (BN_is_zero(r)) continue`. The taken path is
admissible for the same negligible-probability reason. The branch must be on the
final zero mask, not on a magnitude.

### 3.3 `s == 0`

`s = k⁻¹(m + r·d) mod n`. For fixed `m`, `d` and a random `k`, `s = 0` iff
`m + r·d ≡ 0 (mod n)`, probability `≤ 2/n ≈ 2^-255` over `k` (at most the two
`k` values that map to the `r` making the sum zero). The predicate is the
standard's own `if (BN_is_zero(s))` retry/reject. On the true path no signature
is output; on the false path `s` is the published second component. The taken
path is admissible by the negligible-probability argument.

`s` is also `PUBLIC_DATA` on every path that reaches the check with `s ≠ 0`:
the value is the operation's second output component and is returned unchanged.
A value-shaped predicate on `s` that leaks its representation length therefore
observes public metadata of a public output, and is **permitted as a
public-data observation**, not merely by the exception. The exception is still
needed for the `s == 0` path, where the value is not output. See §5.3 for the
timing rule: the value must be irrevocably determined to be the output before
its length may be treated as public.

### 3.4 The nonce-KDF candidate-range test

The KDF candidate is a 256-bit value from `SHA-512(i ‖ d_padded ‖ m ‖ random)`.
The acceptance test is `candidate < n`. Because
`2^256 - n = 0xffffffff00000000… ≈ 2^224`, the rejection probability is
`(2^256 - n)/2^256 ≈ 2^-32.0000000003`. The branch reveals only
accept/redraw; on rejection the candidate is discarded and the next transcript
is tried; on acceptance the candidate is in `[0, n)`, which is the intended
range. The number of draws leaks the rejection count, whose probability of
being nonzero is `≈ 2^-32`; the leak is the count, not the candidate's
magnitude beyond the range. The KDF's 64-candidate bound and the range draw's
100-iteration bound are public constants; the loop *trip count* up to those
bounds is a function of the accept/reject sequence and is covered by this
exception. `be32_lt` is a full-width borrow chain with no early exit, so the
comparison itself reveals nothing beyond its boolean.

### 3.5 The impossible infinity predicate (a lemma, not an exception)

`typed_base_mul_x` checks `affine.infinity != 0` after `k·G`. The caller has
already rejected `k == 0`, and the P-256 group order is prime, so for every
admitted `k ∈ [1, n-1]` the result is finite and the predicate is **false on
the entire reachable secret domain**. There is no taken path to observe and
the instruction executes identically for every admitted `k`. This is not a
probabilistic exception: it is a proof that the observation is constant on the
reachable domain. It becomes prohibited if the `k != 0` precondition is removed
or if the group is not of prime order; the model therefore records the
precondition with the permission.

### 3.6 What the exceptions do **not** cover

- A branch on a secret-derived **length**, **limb position** or **magnitude**
  is not covered by the `k == 0`/`r == 0`/`s == 0` exceptions. Only the final
  predicate is.
- A length installed by `normalise_branchless` before publication is not
  covered by the `r == 0`/`s == 0` exceptions.
- A rejection predicate on a value that is **not** zero is not covered.
- The KDF exception covers the candidate-range decision, not a leak of the
  private scalar's length in the KDF transcript (`BN_bn2binpad(d)`'s
  `bit_len(d)`), which is a separate observation on `d` (MECH-06).
- An observation made by the OpenSSL authority is **compatible**, not thereby
  permitted. Compatibility is a §8 axis; it cannot justify a prohibited
  observation.

### 3.7 The private-scalar canonicality predicate — measured and removed

This section previously admitted a typed-vs-generic selection on the ECDSA
private scalar `d` at `src/ec/ecdsa_ossl.rs:439` and `:1027` as a validity
predicate. The admission rested on the belief that the typed arm reduced `d`
modulo `n` while the generic `BIGNUM` Montgomery sequence did not, so that a
non-canonical `d` had to stay on the generic path to reproduce the authority.

**That belief is false, and it was settled by measurement, not argument.** On the
pinned authority (OpenSSL 3.6.4, `forensics/authorities/prefix/openssl-3.6.4-production`;
probe `court/authority-dsign-measure/authority_dsign.c`), `ECDSA_do_sign_ex` was
given a fixed `k = 0x11…11`, `r = x(kG) mod n`, `kinv = k⁻¹ mod n`,
`m = 0x5a…5a` and a caller-supplied private scalar. The authority's `s` is
`k⁻¹(m + r·(d mod n)) mod n` for every four-limb `d`, including `d ≥ n`:

| `d` | limbs | authority `s` | equals `k⁻¹(m + r·(d mod n))` | equals `k⁻¹(m + r·d)` |
|---|---|---|---|---|
| `n - 1` | 4 | `0146910418B76C482597396315F4519221D52BCD44C996B9DE7BF80D605819AD` | yes | yes |
| `n` | 4 | `D2D2D2D200000000D2D2D2D2D2D2D2D29B910AAD2031919AAA9901554851A648` | yes | yes |
| `n + 1` | 4 | `A45F14A0E74893B8800E6C428FB154135865EEDF5481EDF682FC3FDA33E80D92` | yes | yes |
| `n + 2` | 4 | `75EB566FCE9127702D4A05B24C8FD554153AD31188D24A525B5F7E5F1F7E74DC` | yes | yes |
| `2^256 - 1` | 4 | `F2394E391AADFF5A2D243CA5D31B035406349FEAB248FAFBC1A0771D6DFC202B` | yes | yes |
| `2n` | 5 | **error** (`ecdsa_ossl.c:362`, BN lib) | — | — |

The authority's Montgomery product (`bn_mul_mont_fixed_top`) reduces modulo `n`;
the two right-hand columns agree because the product is modular. A five-limb `d`
exceeds the fixed word count and the authority refuses it (`a->top + b->top >
2·num`), so it is not a typed-admissible operand and stays on the generic
sequence by its **shape**, not by its magnitude.

**The range predicate is removed.** `adopts_scalar`
(`src/ec/p256/fixed_base.rs:890`) now tests only the fixed-width shape
(`d.len() == LIMBS`; the `neg == 0` term was removed by the measurement in
§3.12); the `ct_ge(d, n)` comparison is gone. The
selection is therefore a branch on public-invalid representation metadata, never
on the scalar's magnitude, and the typed arm is taken for every admitted P-256
key. Two properties make this sound:

1. **Arithmetic.** The typed entry's reduction `d mod n` is exactly the
   authority's Montgomery reduction (table above).
2. **Nonce KDF.** The KDF still consumes the **raw** four-limb `d` — the bytes
   `BN_bn2binpad(d, 96)` produces — not the reduction, through
   `private_scalar_kdf_input` (`src/ec/p256/fixed_base.rs:1435`). So even the
   deterministic nonce stream of a non-canonical key is unchanged.

**Status.** The three `PROHIBITED_OPEN` contexts of the `1d3aac93` adjudication
(P1/P1b at `:439`, P2b at `:1027`) are **eliminated**: there is no
value-dependent selection left, not merely a relocated one. The only remaining
predicate is the fixed-width shape, a public-invalid representation class under
§2. The earlier probability argument (`P(d >= n) ≈ 2^-32`) is no longer part of
the justification; it is retained only in the adjudication's history, which this
section supersedes for the selection item.

**Residual, recorded rather than hidden.** A five-limb `d` (`2n` and larger) is
outside the fixed width and stays on the generic sequence. The authority refuses
it; the crate's generic `BIGNUM` path currently succeeds. That is a
**pre-existing** divergence, unrelated to the selection, and it is not repaired
here. It is recorded as an open compatibility item, not a pass.

> **Resolved (2026-11-30).** The paragraph above is the pre-fix record. The
> authority's refusal and the crate's matching refusal are measured and
> implemented in §3.11; the divergence is no longer open.

**Consistency with §2 (2026-11-30).** The observer definition **confirms the
removal** and gives it a sharper reason. The deleted predicate selected the
typed versus generic arm on `d >= n`; under a random nonce, `d` and `d + n`
produce the **same** signature (both reduce modulo `n`), so that branch would
have revealed a definite magnitude bit beyond the published output — a prohibited
control-flow observation under §2.4, not merely a stylistic choice. The retained
shape test is of two parts. `d.len() != LIMBS` is constant on the admitted
domain; only the ≥5-limb class takes the false arm, and §3.11 refuses that class
at the signing site, so the difference co-varies with the public success/error
outcome. `neg != 0` is constant on the declared non-negative key domain. **One
qualification is recorded, not cleared:** a negative caller-supplied `d` is
*not* refused, and the generic Montgomery path signs with its **magnitude**
(`src/bn/mont.rs:814,919,924` read `parts_fallible(x).0` and ignore the sign),
so the `neg` arm can differ while producing the same signature as the positive
magnitude. That is contract-invalid metadata with zero advantage over the
magnitude, but it is **not an error path**, so the "public-invalid error path"
clause of §2.4 does not apply to it; the authority's negative-`d` behaviour is
unmeasured (`NOT_RUN`). Recorded as `UNDETERMINED` for the `neg` arm; the
repair is either a refusal at the signing site or a measured authority
comparison.

### 3.8 Caller-supplied representation metadata at an adoption boundary

`EC_KEY_set_private_key(key, priv_key)` reads the caller's `BIGNUM` exactly once,
in `new_fixed_width_private` → `stage_limbs` (`src/ec/p256/fixed_base.rs`), and
that read loads limb `i` at `d[i & present]` where `present` is derived from the
operand's **normalised limb count**. The load address therefore depends on the
caller's representation length at the import. §2 lists an address that is a
function of a secret as prohibited. This subsection records a **scope decision**
about that one read; it does not claim the address is constant.

The import-time read is **not a select, and not permitted by §2**. Under §2.4 it
is a **prohibited address observation** of a caller-supplied secret; the caller's
own knowledge does not discharge it, because §3.10 already holds that
same-domain caller knowledge is not same-domain observer knowledge. It is
**admissible only as a bounded residual**, under a declared attacker model that
excludes a co-resident observer of key import, when all three of the following
hold; each is an obligation that must be discharged rather than assumed:

1. **The value is the caller's.** The observed object is supplied by the caller,
   remains owned by the caller, and the caller already possesses both its value
   and its length. The read reveals no representation fact to the caller that the
   caller did not already know; it is not a crate-generated secret.
2. **The read is one-time and at the adoption boundary.** The crate copies the
   scalar into **distinct crate-owned fixed-width storage** and retains no
   reference to the caller's object. The observed metadata is not carried into the
   per-signature interior.
3. **No per-signature path reads the caller's variable-length object.** Every
   later read of the private scalar is of the crate-owned fixed-width copy, at a
   constant limb offset. This is the reading that makes an attacker's repeated
   observations uninformative: a signature cannot re-observe the caller's length.

This does **not** reclassify `d`: it remains `SECRET_DATA` under §1.1 for its
whole lifetime, including the crate's copy. The decision scopes one observation
to the import boundary under the stated attacker model, and it is conditional on
the per-signature interior remaining fixed-address; it is not a public-data claim.
**Status: `ACCEPTED — residual risk`** (the label `RESIDUALS-FINAL.md` item 3a
already uses), not `PERMITTED`; if the attacker model does not exclude a
co-resident observer at import, the status is `PROHIBITED_OPEN`.

**Discharged read-site enumeration.** `EC_KEY_set_private_key`
(`src/ec/key.rs:1405`) is the only public entry that adopts a caller-owned
`const BIGNUM *` as the private scalar. It calls `new_fixed_width_private`
(`src/ec/p256/fixed_base.rs:1057`) or `BN_dup` and stores the resulting **new**
object at `(*key).priv_key` (`key.rs:1480`); `EC_KEY_get0_private_key` returns
that stored object (`key.rs:1379`). The import read is `stage_limbs`
(`fixed_base.rs:937`), called from `new_fixed_width_private` only for a
caller-supplied scalar. Every per-signature read is one of:

| reader | site | what it loads |
|---|---|---|
| `adopts_scalar` | `fixed_base.rs:890` | shape only (`neg`, `d.len() == 4`); no limb load |
| `admit_private_scalar` → `import_private_scalar` → `stage_private_scalar` | `fixed_base.rs:1433`, `1024`, `997` | limbs at fixed offsets `0, 8, 0x10, 0x18` |
| `private_scalar_kdf_input` → `stage_private_scalar` | `fixed_base.rs:1453`, `997` | the same four fixed offsets |
| `try_sign_scalar`, `try_sign_scalar_with_typed_inverse`, `try_sign_scalar_typed` | `fixed_base.rs:1572`, `1628`, `1684` | `d` through `import_private_scalar` (or the already-typed `typed_d`) |

The generic nonce KDF on the non-typed arm
(`ossl_bn_gen_dsa_nonce_fixed_top(..., priv_key, ...)`, `src/ec/ecdsa_ossl.rs:565`)
reads `(*key).priv_key`, the stored copy, through `BN_bn2binpad`; it does not
reach the caller's object. Its value-shaped `bit_len(d)` is MECH-06, a separate
observation. Keygen, octet import, `EC_KEY_copy` and the DHKEM draw call
`establish_private_scalar_storage` on a **crate-owned** object once per key
operation; that is a one-time setup read, not the caller-boundary class above and
not per-signature.

**What this exception does not cover.**

- A **crate-generated** secret at a one-time ingress (keygen, DHKEM, octet
  import): the caller did not supply the value, so condition 1 fails. The masked
  index there remains a one-time setup observation, recorded and not claimed as
  eliminated.
- A caller-supplied operand read **per signature** (`in_kinv`, `in_r` on
  `ECDSA_do_sign_ex`): condition 2 fails. Those are the retained external-operand
  address obligation, not this exception. The nonce `k` adopted by
  `adopt_typed_nonce` is likewise a per-signature adoption of a crate-owned
  secret.
- Any widening to public APIs that read caller memory at secret-dependent
  addresses on more than an adoption boundary.

The physical address channel is real and is reported as such: the unstripped
release companion shows `and (%rax,%r9,8)` (and the two other masked-index loads)
in `stage_limbs`/`new_fixed_width_private`, with `%r9` derived from
`d.len()`. The decision is about acceptable scope, not about a constant address;
the evidence and the per-signature fixed-offset disassembly are in
`ADJUDICATION-1d3aac93.md` §14.

### 3.9 Per-signature reads through `stage_limbs` — classification

`stage_limbs` also remains the reader for every operand that is **not** the
fixed-width private scalar. This subsection fixes the class of each such reader
and whether §3.8 reaches it. It narrows §3.8's restatement of the exclusion; it
does not widen the exception. Under §2.4, every `stage_limbs` masked-index read
of a secret is an **address** observation and is prohibited; the `& present`
combine is a permitted select (§2.6). The "§3.8 applies?" column therefore
records whether the read is *scoped*, not whether it is a select.

| reader | operand | operand class | frequency | §3.8 applies? |
|---|---|---|---|---|
| `import_scalar(r)` (`try_sign_scalar`, `try_sign_scalar_with_typed_inverse`) | `r` | pending output — the published component **before** the ABI return of §1.5 | per signature | no: not `SECRET_DATA`. Its variable length is the MECH-01 length observation, not a secret-value channel |
| `import_scalar(kinv)` (`try_sign_scalar`) | `kinv` | `SECRET_DATA`; supplied by the caller to `ECDSA_do_sign_ex`/`ECDSA_sign_ex` (including a value the caller first obtained from `ECDSA_sign_setup`) | per signature | **no**: condition 2 fails — a per-signature operand is not one-time, so a fresh secret could be supplied for every signature |
| `import_scalar(m)` (`try_sign_scalar*`) | `m` | `PUBLIC_DATA` (the message digest) | per signature | not regulated: a public length, §4 |
| `import_scalar(k)` (`adopt_typed_nonce`) | `k` | `SECRET_DATA`, crate-drawn nonce | **eliminated 2026-11-30** — the mixed arm never produced a consumed typed nonce and is removed (§3.9.1) | n/a — no reader remains |
| `stage_limbs` (`new_fixed_width_private`) | caller `d` | `SECRET_DATA` | once, at import | **yes** — the decision in §3.8 |
| `stage_limbs` (`establish_private_scalar_storage`) | crate `d` | `SECRET_DATA` | once, at crate key setup | no: recorded as retained, not per-signature |

**The fully typed nonce path does not reach `stage_limbs` for a secret.** When
`typed_private` is `Some` (the shipped arm for every group `admits`), `k` is
drawn as a `P256Scalar`, `k⁻¹` is `k.invert()`, `r` is `x(k·G) mod n` as a
`P256Scalar`, and `try_sign_scalar_typed` stages only `m` (public) while reading
`d` through the fixed-offset `stage_private_scalar`. None of `k`, `k⁻¹` or `r` is
staged.

**The mixed `adopt_typed_nonce` arm is latent, not reachable in the shipped
configuration.** `adopt_typed_nonce` runs only when `typed_nonce_admits` is
false while `admits` is true. `typed_nonce_admits` additionally requires no
method-provided `mul`, no `field_inverse_mod_ord`, and the Montgomery field
kernel. The standard P-256 method has `mul = None` and
`field_inverse_mod_ord = None` (`src/ec/nist.rs`), and `default_kernel_id()` is
the constant `Mont` (`src/ec/p256.rs`), so every group `admits` also satisfies
`typed_nonce_admits`; `typed_private` is `Some` and `adopt_typed_nonce` is not
called. A group with a different method or a non-Montgomery kernel would have to
pass `admits`'s exact-parameter and ladder-identity checks first. The arm is
recorded open and latent, not claimed eliminated.

**Post-fix (2026-11-30): eliminated, not merely latent.** The arm is removed.
`adopt_typed_nonce` could produce a typed `r` only when `mul.is_none()`, but that
same condition makes `typed_nonce_admits` true, so the fully typed draw is taken
and the function is not called. Every call that reached its staging read had
`mul.is_some()` (or a non-Montgomery kernel) and returned `r = None`, which the
caller never consumed. It was therefore an observation with no effect on the
signature; §3.9.1 records the proof and the evidence.

**The deterministic entry read a crate-produced `kinv` per signature — eliminated 2026-11-30.**
Historically `ossl_ecdsa_deterministic_sign` called `ecdsa_sign_setup` with a
NULL typed hand-off (so the inverse was a normalised `BIGNUM`) and then re-entered
through `ECDSA_do_sign_ex`; `try_sign_scalar` read that crate-produced `kinv`
through `stage_limbs`. The provider takes this branch for any `nonce_type != 0`
(`src/provider/ecdsa_sig.rs`), the parameter is not range-checked, and setup's
`nonce_type == 1` arm is the only one the crate refuses (D333), so
`nonce_type ∉ {0,1}` reaches the sign. §3.8 condition 1 failed (the crate
produced the value), so it was `PROHIBITED_OPEN`. The entry now threads the
**same typed hand-off** `ossl_ecdsa_simple_sign_sig` already consumed, so the
inverse never becomes a `BIGNUM` and is never staged. §3.9.2 records the proof,
the two constraints the earlier analysis named, and how each is preserved.

**The public fast path is the same read without the internal re-entry.**
`ECDSA_sign_setup` followed by `ECDSA_do_sign_ex` with the returned `(kinv, r)`
is the documented API: the `kinv` value is crate-produced but crosses the ABI as
a caller-owned `const` object and is read back per signature. §3.8 condition 1
holds (the caller owns and knows the value and its length), but condition 2
fails: the operand is not one-time across signatures, so a caller can supply a
fresh secret each time and a co-resident observer learns each normalised
length. This read is **not** admitted by §3.8 and remains the named
external-operand address obligation. It cannot be eliminated without mutating
the caller's `const BIGNUM` or reading uninitialised spare capacity, both
refused by AGENTS.md §2 and `MECH01-DESIGN.md` §6.

The per-function disassembly (which load, which addressing mode, and which index
register can vary with a secret) is in `ADJUDICATION-1d3aac93.md` §15.5.

### 3.9.1 Post-fix — the mixed `adopt_typed_nonce` arm is eliminated (2026-11-30)

The row above is a historical classification; the arm no longer exists. The
reachability proof, from the shipped configuration:

1. `ecdsa_sign_setup` enters the typed nonce path only when
   `typed_private.is_some()`, where
   `typed_private = want_typed && typed_nonce_admits(group)` and
   `want_typed = typed_setup != NULL && !test-disabled && adopts_scalar(d)`.
2. When `typed_private` is `Some`, the loop takes the typed draw and never calls
   the mixed adoption.
3. So the adoption ran only when `want_typed && !typed_nonce_admits(group)`.
   `typed_nonce_admits` = `admits` ∧ no method `mul` ∧ no method
   `field_inverse_mod_ord` ∧ `mont_data != NULL` ∧ the Montgomery kernel; in the
   shipped build the kernel is the constant `Mont` (`default_kernel_id()` returns
   `KernelId::Mont`).
4. `adopt_typed_nonce` returned early before staging for `!admits`, for a method
   `field_inverse_mod_ord`, and for a null `mont_data`. After those gates, the
   only `typed_nonce_admits` condition that could still be false is
   `mul.is_some()` (the non-Montgomery kernel is test-only); it then staged `k`
   and returned `r = None`.
5. The caller accepted a nonce only when `r().is_some()`. With `r = None` it
   fell through to the generic `EC_POINT_mul` → `BN_nnmod` sequence and dropped
   the adopted value. The adoption never influenced a signature; its only
   observable effect was the secret-length staging read.

The function and its call site are deleted. `adopt_typed_nonce` is absent from
the rebuilt unstripped companion (build-id `a80456dafcf6f5df694765b1d2781462ee47f05b`),
`ecdsa_sign_setup` contains no `stage_limbs` call and no masked-index load (its
only `(base,index,8)` operations are compiler zero-fill stores), the ctgrind
populations are unchanged at 17/18/7 with the control still firing, and the
direct comb-vs-generic test now builds a `P256Scalar` and calls
`typed_base_mul_x` instead of adopting a `BIGNUM`. This eliminates a path that
was *reachable but observationally inert*; it is not a claim that the path was
unreachable.

A separate, pre-existing reader was `try_inverse_order` (`fixed_base.rs`),
which copied `operand.d.len()` limbs in the generic order inverse. It is **not**
a non-P-256 arm: the function is gated by `admits`, which only the standard
P-256 group passes, so the copy ran only for P-256 (via the public
`ECDSA_sign_setup` entry, the then-unthreaded deterministic entry, or the internal
path when `d` was not admitted). §3.9.3 records the 2026-11-30 repair, which
stages through `stage_limbs` at fixed width instead of a secret-length copy;
the `stage_limbs` load-address residual is the already-recorded MECH-01
obligation, not a new one.

### 3.9.2 Post-fix — the deterministic entry's typed hand-off (2026-11-30)

`ossl_ecdsa_deterministic_sign` now calls `ecdsa_sign_setup` with the typed slot
and, when that produces a `TypedSetup`, hands it straight to the shared signing
body (`sign_sig_impl`) instead of re-entering through `ECDSA_do_sign_ex` with a
`BIGNUM` `kinv`. The body consumes `try_sign_scalar_typed`: `k⁻¹` and `r` are
`P256Scalar`s, `d` is read at fixed offsets, and only the **public** digest `m`
is staged. No `BIGNUM` `k⁻¹` is constructed and no `stage_limbs` read of a
crate-produced secret occurs.

The earlier analysis named two reasons this could not be done through the ABI
body. Both are real *constraints on how to thread it*, not blockers:

1. **Digest length.** The deterministic entry must feed `ecdsa_sign_setup` the
   **raw** `dlen`; `ossl_ecdsa_simple_sign_sig`'s internal-setup call feeds the
   **truncated** `dgst_len` (it truncates before the loop). Reusing that call
   would change the nonce KDF for digests wider than the order. The fix calls
   setup from the deterministic entry with the raw `dlen` and lets the body
truncate only `m`, exactly as the authority does (`ecdsa_ossl.c:95-130` vs
   `:268-409`).
2. **`s == 0`.** The authority raises `EC_R_NEED_NEW_SETUP_VALUES` when a fixed
   `(kinv, r)` yields `s == 0`, instead of redrawing. A pre-computed typed nonce
   is equally fixed, so the body takes a `nonce_fixed` decision that is true for
   the caller-supplied pair **and** for the preset typed hand-off. No retry is
   attempted; the retry path is unchanged for the generating arm.

Gating and equivalence:

- The typed slot is requested only when the `ECDSA_do_sign_ex` dispatch would
  reach `ossl_ecdsa_sign_sig` → `ossl_ecdsa_simple_sign_sig` (function-pointer
  identity of both `EC_KEY_METHOD.sign_sig` and `EC_METHOD.ecdsa_sign_sig`). A
  custom key or curve method keeps the `BIGNUM` re-entry unchanged.
- The typed nonce draw is the same `ossl_bn_gen_dsa_nonce_fixed_top_be32`
  transcript the internal typed path already uses; for `nonce_type ∉ {0,1}` it
  takes the same DSA-style KDF as the generic draw, and `nonce_type == 1` still
  answers the D333 refusal on both arms.
- The published `r` is copied into the signature (the entry keeps ownership),
  exactly as the caller-supplied `in_r` arm copies its operand, so the DER bytes
  are unchanged. A new test pins typed == generic (DER-identical) for a 48-byte
  digest and `nonce_type = 2`, and a second pins the `s == 0` no-redraw
  semantics. `ADJUDICATION-1d3aac93.md` §18 has the disassembly and gates.

**Scope.** This eliminates the deterministic entry's read. The public
`ECDSA_sign_setup` → `ECDSA_do_sign_ex` path (§3.10) still stages a
caller-supplied `kinv`; that external-operand obligation is unchanged.

### 3.9.3 Post-fix — `try_inverse_order` stages at fixed width (2026-11-30)

`try_inverse_order` (`fixed_base.rs`) no longer does
`ordinary[..operand.d.len()].copy_from_slice(&operand.d)`. It calls the same
`import_scalar` → `stage_limbs` ingress every other non-adopted operand already
uses: four limb loads at a fixed iteration count, with the index selected by a
constant-time presence mask and passed through `value_barrier`. A secret `k`'s
normalised length therefore no longer selects the size of a `copy_from_slice`
(a `memcpy`/`rep movs` of `len*8` bytes on the old arm). The **load address**
still varies with the length for an absent limb — that is `stage_limbs`' own
residual, already recorded for MECH-01; it is not claimed fixed here.

**Reachability, stated rather than implied.** The function is gated by `admits`,
which only the standard P-256 group passes, so the arm is **P-256 only**; no
other curve reaches it (they take the generic Fermat ladder, which this batch
does not touch, and variable-length BIGNUM arithmetic there remains a separate
named obligation). On P-256 it was reachable with a secret nonce through the
public `ECDSA_sign_setup` entry, through the then-unthreaded deterministic entry
(now removed from this arm by §3.9.2), and through the internal sign path when
`d` was not admitted (negative or five limbs). The repair therefore removes the
secret-length copy for exactly the P-256 arm it was reachable on.

### 3.10 Caller-supplied `kinv` on `ECDSA_do_sign_ex` — not admitted

`try_sign_scalar` stages a caller-supplied `kinv` through
`import_scalar` → `stage_limbs` once per signature. The question is whether
§3.8's adoption-boundary exception extends to it because the value is the
caller's and is supplied once per call. **It does not**, under this model.

- **Who observes.** The address channel is not an observation the caller makes
  through the API; it is a memory-access pattern visible to a co-resident
  observer of the process (cache, timing, address trace). The caller knows
  `kinv`'s value and length because the caller computed it, but a third-party
  co-resident observer does not, and the model's address prohibition is not
  restricted to the API caller.
- **What §3.8 actually requires.** Condition 1 (the value is the caller's) is
  necessary but not sufficient. Conditions 2 (one-time at the adoption boundary)
  and 3 (no per-signature read of the caller's variable-length object) fail:
  `kinv` is read on every `ECDSA_do_sign_ex` call, and the caller can supply a
  fresh value each time. The one-time condition is what made the import read
  uninformative under repeated observation.
- **Trust boundary.** If the caller is in the same process and the same
  protection domain, the value does not cross a confidentiality boundary on the
  way in. That does not create a boundary around the *observer*: an observer
  that can see our access pattern but not our memory (or the caller's) learns
  the normalized length of a value it did not supply. Same-domain caller
  knowledge is not the same as same-domain observer knowledge.
- **What a hypothetical exception would not cover.** A value produced inside the
  library and read before the caller knows it: the deterministic entry's
  crate-produced `kinv` (§3.9; `ADJUDICATION-1d3aac93.md` §15.4) and any future
  library-generated nonce handed out only after it has been used. Those fail
  condition 1 outright.

**Status: `PROHIBITED_OPEN`**, retained as the named external-operand address
obligation. It is not admitted by analogy to §3.8; the analogy fails at
conditions 2–3 and at the identity of the observer. Under §2.4 the observation is
an **address** channel of a secret with an **adversarially chosen** distribution
(the caller may supply a short inverse), so it is a definite-bit,
non-negligible advantage; the select/composition rule of §2.5 does not help,
because the masked **index** is the observation, not the combine. Removing it
needs the same structural change §3.9 records (read a fixed-width owner, not a
normalised `BIGNUM`'s variable-length storage), which cannot be done without
mutating the caller's `const BIGNUM` or reading uninitialised spare capacity
(`MECH01-DESIGN.md` §6). The deterministic entry's crate-produced `kinv` was a
different case (it failed §3.8 condition 1 outright) and is now eliminated
(§3.9.2); this public fast path is unchanged.

---

### 3.11 A private scalar wider than the order is refused at the authority's own coordinate (2026-11-30)

This subsection closes the compatibility residual §3.7 recorded and re-measures
the authority rather than inferring from its source. It does **not** reopen the
§3.7 selection result: the typed-vs-generic selection remains eliminated.

**The measuring instrument.** `court/frc4/fivelimb/probe.c`, linked against the
pinned production prefix `forensics/authorities/prefix/openssl-3.6.4-production`
(OpenSSL 3.6.4, 25 Aug 2026). It supplies the same fixed nonce as
`court/authority-dsign-measure` (`k = 0x11…11`, `r = x(kG) mod n`,
`kinv = k⁻¹ mod n`, `m = 0x5a…5a`) and drains the error queue after every call
with `ERR_get_error_all`.

| `d` | words | `EC_KEY_set_private_key` | `ECDSA_do_sign_ex` / `ECDSA_do_sign` | records |
|---|---:|---|---|---:|
| `n - 1` | 4 | 1, no error | signature, no error | 0 |
| `n` | 4 | 1, no error | signature, no error | 0 |
| `2n` | 5 | 1, no error | **NULL** | 1 |
| `2n + 1` | 5 | 1, no error | **NULL** | 1 |
| `2^256` | 5 | 1, no error | **NULL** | 1 |
| `2^320` | 6 | 1, no error | **NULL** | 1 |

The single record is identical in every refused case and in queue order (there is
only one):

```text
code=0x08080003 lib=16 reason=524291
file=../../src/openssl-3.6.4/crypto/ec/ecdsa_ossl.c line=362
func=ossl_ecdsa_simple_sign_sig
```

`524291` is `ERR_R_BN_LIB` (`ERR_LIB_BN | ERR_RFLAG_COMMON`), and the record is
the `ERR_raise(ERR_LIB_EC, ERR_R_BN_LIB)` at the authority's Montgomery sequence,
not a key-import error. The queue is empty after the record is drained. On the
same key, `ECDSA_sign` returns 0, writes `*siglen = 0`, and leaves every byte of
the caller's output buffer untouched; `in_r`, `in_kinv`, the stored private key
and the public key are unchanged; a repeated call fails identically, so no
state is cached.

**Why the authority refuses exactly this class.** `bn_to_mont_fixed_top(s,
ret->r, …)` leaves `s` at the modulus' fixed word count `num`
(`bn_from_montgomery_word` sets `ret->top = nl`;
the assembly arm sets `r->top = num`). The following
`bn_mul_mont_fixed_top(s, s, priv_key, …)` returns 0 **before allocating** when
`a->top + b->top > 2 * num` (`crypto/bn/bn_mont.c:56`), which with
`a->top == num` is exactly `priv_key->top > num`. The condition is therefore a
function of the private scalar's word count, not of `r`, not of the nonce and
not of the scalar's magnitude within a given width. Any word count above `num`
refuses; every four-limb value, including the non-canonical `n … 2^256 - 1`, is
accepted.

**The crate.** `src/ec/ecdsa_ossl.rs`'s generic sequence now refuses on the same
condition, at the same coordinate: after the successful
`BN_to_montgomery(s, (*ret).r, …)` and before `BN_mod_mul_montgomery(s, s,
priv_key, …)`, it reads `(*priv_key).d.len()` and, if it exceeds the order's
word count `BN_num_bits(order).div_ceil(64)`, raises `ECDSA_OSSL_362` — the
recorded authority site (lib 16, reason 524291, file, line 362, function) — and
returns through `sign_sig_err`, exactly as the authority's `goto err` frees the
`ECDSA_SIG` and returns NULL. `EC_KEY_set_private_key` still accepts the scalar
and stores it with the authority's `BN_dup` shape, so import is unchanged.

**Why the check is at the signing site and not inside
`BN_mod_mul_montgomery`.** The crate's `BN_mod_mul_montgomery` writes back a
normalised `BIGNUM`, so its first operand is not the authority's fixed-top `s`.
Recomputing `a.top + b.top > 2 * num` from the crate's stored lengths would use
a nonce-derived `r` length, and using significant lengths would miss the case
where the authority's fixed `a.top = num` forces the sum over the bound. The
private scalar's stored word count is the representation metadata the authority's
single varying operand contributes, so the refusal is decided from it and the
stored length is never derived from the nonce.

**The branch is the public-invalid representation class, not a new
secret-dependent branch.** `private_words > order_words` reads the stored limb
count only. No limb value, reduced magnitude, index or nonce-derived length is
read. Every `d < order` has at most `order_words` words, so the predicate is
constant-false on the entire valid domain; the taken arm contains only scalars
wider than the order, which are not valid P-256 order elements. This is the same
class as `adopts_scalar`'s `d.len() != LIMBS` test (§3.7) and as §3.8's
one-time representation observation, not the prohibited length/limb-position
channel of §2. It also cannot reveal a *valid* scalar's word count: the width is
fixed by the import path for every admitted P-256 key.

**Consistency with §2 (2026-11-30).** The observer definition **confirms** this
classification. The predicate reads only the stored word count; it is
constant-false on the valid domain, and the only taken arm is the ≥5-limb class,
which the authority and the crate both refuse, so the branch co-varies with the
**public error outcome** the observer already receives. Advantage over the valid
secret population is zero; it is not a length observation of a secret value.

**Domain preservation.** Every `d < n` takes the typed arm exactly as before and
its value is unchanged; the four-limb non-canonical cases (`n`, `n + 1`, `n + 2`,
`2^256 - 1`) still take the typed arm and still produce the authority values of
§3.7, because the check is false for a four-limb scalar. The sentence here in the
2026-11-30 text saying a negative four-limb scalar “keeps its previous generic
behaviour” is superseded by §3.12: after that measurement the negative scalar is
stored at the fixed width and takes the typed arm too, matching the authority.

**Allocation on the refusal path.** The authority allocates nothing inside the
failing `bn_mul_mont_fixed_top` call: it returns at the word-count test before
`BN_CTX_start`. The crate performs the same preceding step
(`BN_to_montgomery` into `s`, whose storage the sequence already grows exactly as
the authority's `bn_to_mont_fixed_top` does) and then returns at the width test
before `BN_mod_mul_montgomery` reaches any allocation. On the internally drawn
arm the nonce setup has already run, as it has on the authority, so the refusal
path does not move an allocator seam.

**Residual, recorded rather than hidden.** (a) The public
`BN_mod_mul_montgomery` / `BN_to_montgomery` entries still accept an operand
wider than the modulus where the authority returns 0; only the signing entry
reproduces the bound. This is a BN-surface compatibility residual, not reachable
through the signing path fixed here. (b) A caller-supplied `r` or `kinv` wider
than the modulus still follows the crate's generic sequence (code reading, not
measured) where the authority refuses (at `:362` for `r`, at `:375` for
`kinv`); those operands are nonce-derived, so reproducing their word-count bound
would branch on a nonce-derived length — the §2 channel §3.10 already records as
prohibited — and is therefore deliberately not reproduced, not overlooked. (c) A caller-supplied `BIGNUM` whose stored width exceeds the
order but whose *value* fits (a fixed-top padded value) is normalised by the
import path's `BN_dup`, so the crate stores its value word count and does not
refuse it, whereas the authority's `BN_dup` preserves the padded top and would.
The crate's public `BN_*` surface does not construct that shape (only the
crate-internal fixed-width four-limb storage does), so it is recorded rather
than repaired. (d) No constant-time, cache, branch-predictor or timing claim is
made; this section is a compatibility and control-flow classification, not a
timing measurement.

---

### 3.12 The private-scalar sign predicate — measured and removed (2026-11-30)

This subsection closes the `UNDETERMINED` item of
`ADJUDICATION-1d3aac93.md` §21.5(3): a caller-supplied private scalar with the
**negative** flag set. It does not reopen §3.7 or §3.11: the typed-vs-generic
selection on magnitude and on width stays as they established it.

**Authority measurement.** `evidence/frc3/negd/probe.c`, linked against the
pinned production prefix `forensics/authorities/prefix/openssl-3.6.4-production`
(OpenSSL 3.6.4, 25 Aug 2026), with the same fixed nonce as §3.7/§3.11. The
verbatim transcript is `evidence/frc3/negd/authority-transcript.txt`; the
observations that decide the crate's behaviour are:

| case | `EC_KEY_set_private_key` | stored | `ECDSA_do_sign_ex` | `s` | verify `Q = |d|·G` | verify `Q = d·G` |
|---|---|---|---|---|---|---|
| `-1` | 1, no error | `-01` | signature, no error | `A45F…0D92` (same as `+1`) | 1 | **0** |
| `-(n - 1)` | 1, no error | `-FFFF…2550` | signature, no error | `0146…19AD` (same as `+(n - 1)`) | 1 | **0** |
| `-n` | 1, no error | `-FFFF…2551` | signature, no error | `D2D2…A648` (same as `+n`) | 1 | 1 (both points are infinity) |
| `-(n + 1)` | 1, no error | `-FFFF…2552` | signature, no error | `A45F…0D92` (same as `+(n + 1)`) | 1 | **0** |
| `-(2^255 + 7)` | 1, no error | `-8000…0007` | signature, no error | `0621…C8D` (same as `+(2^255 + 7)`) | 1 | **0** |

The authority therefore **accepts** the negative scalar, **stores its sign**,
and **signs its magnitude**: the Montgomery sequence ignores the sign, so the
signature is the positive magnitude's. The point obtained from the signed value
is the negation, so the magnitude's signature does not verify against it. The
error queue is empty after import and after signing in every case. On the DER
encoding of the same signature, `ECDSA_verify` returns the same values as the
table's `ECDSA_do_verify` columns (1 under `Q = |d|·G`, 0 under `Q = d·G`), also
with an empty error queue.

**The crate before the fix.** `EC_KEY_set_private_key` preserved the sign (the
`new_fixed_width_private` refusal fell back to `BN_dup`, whose normalised width
is the magnitude's significant limbs), and `stage_private_scalar` rejected
`neg != 0`, so `adopts_scalar` was false and the generic sequence signed with the
magnitude. The observable signature was already the authority's, but the
`neg` arm was a control-flow observation on a contract-invalid flag that is not
an error path, which §2.4's public-invalid-error clause does not cover.

**The crate after the fix.** The sign is preserved as **data** and no longer
selects a path: `new_fixed_width_private` and
`establish_private_scalar_storage` stage the magnitude with
`stage_magnitude` and store the caller's `neg` on the fixed-width object, and
`stage_private_scalar` reads only `d.len() == LIMBS`. A negative scalar is
therefore stored at four limbs, admitted by `adopts_scalar`, and signed by the
typed arm with its magnitude; `private_scalar_kdf_input` also consumes the
magnitude, which is what the authority's `BN_bn2binpad` does (measured: it
writes the same 96 bytes for `d` and `-d`; transcript's final block). The width
check of
§3.11 is unchanged, so a five-limb negative magnitude is still refused at the
same coordinate.

**Model consequence.** The `neg` arm is **unreachable by construction**, not
relocated: for every admitted P-256 private scalar — positive or negative — the
import path establishes the same four-limb shape and the signing ingress never
reads the sign. The only observation on a caller-supplied scalar remains the
one-time masked length read of §3.8. No §2.4 exception is invoked and no
“negligible probability” argument is made: the branch is gone.

**Test and mutation.**
`ec::ecdsa_ossl::tests::a_negative_private_scalar_takes_the_typed_arm_and_signs_its_magnitude`
pins the authority constants above, the preserved stored sign, the four-limb
storage, an empty error queue, `sign_count` advancing (the typed arm),
`ECDSA_do_verify` = 1 under `Q = |d|·G` and 0 under `Q = d·G`, and the same two
answers from `ECDSA_verify` on the DER encoding.
Reinstating `value.neg != 0` in `stage_private_scalar` makes the test fail at the
`sign_count` assertion (`left: 0`, `right: 1`); the mutation was applied, run and
reverted. `ec::p256::fixed_base::tests::magnitude_staging_ignores_the_sign` and
the extended `fixed_width_private_storage_preserves_the_value` /
`establish_private_storage_widens_in_place` cover the storage half.

**Gate (reduced test profile: no test debuginfo, no incremental build).**
`cargo fmt --all -- --check` 0; `cargo clippy --all-targets -- -D warnings` 0;
`cargo test --lib ec::` 151 passed / 0 failed / 1 ignored;
`cargo test --lib` 2674 passed / 0 failed / 56 ignored. No earlier verdict is
edited; §21.5(3) and §21.8's negative-`d` item in the adjudication are
superseded by this measurement.

**Residual.** The sign is still returned by `EC_KEY_get0_private_key` (as the
authority returns it), and a caller-supplied negative scalar still produces a
signature that does not verify against the public point derived from the signed
value — the authority's caller-visible behaviour, recorded rather than
“fixed”. No constant-time or timing claim is made.

---

## 4. Public-data observations

An observation is permitted as a public-data observation when **all** of these
hold:

1. every input it depends on is `PUBLIC_DATA` (§1.2), or is a secret that has
   already crossed the declassification boundary of §1.5;
2. the observed value is not a pre-reduction or intermediate representation of
   a secret;
3. the observation is not used to choose a secret-dependent path **before** the
   public value is fixed;
4. if the value is an output component, it is irrevocably the output on every
   path that reaches the observation, or the only paths on which it is not are
   the named exceptions of §3.

Condition 4 is the reason `s` is permitted and the `r` representation written
during setup is not: `s` is returned unchanged on every path that reaches it
with `s ≠ 0`; `r` can be discarded by a later retry or failure, so at the
moment its length is installed it is not yet irrevocably the output.

The message digest is public even though it seeds the nonce KDF. An
observation of the digest's own reduction (`BN_bin2bn`, `BN_nnmod`,
`divide_fallible`, `normalise`) depends only on the digest; it is permitted.
The fact that the same digest also influences `k` does not make the digest
reduction a secret observation, and it does not make the nonce observation a
public one.

---

## 5. The publication rule (MECH-01)

This is the rule the earlier bulk claim ("the 136 occurrences are the public
`r`/`s` publication writes") must satisfy per context.

### 5.1 Three states for a value at an observation

- **`ALREADY_PUBLIC`** — the value is `PUBLIC_DATA` at the observation (e.g.
  the digest, a caller-supplied `r`, a returned signature that the caller has
  already received).
- **`BECOMES_PUBLIC_LATER`** — the value is the operation's output, but the
  observation happens before the ABI return.
- **`NEVER_PUBLIC`** — the value is an intermediate or a discarded output
  candidate.

### 5.2 The rule

- `ALREADY_PUBLIC`: permitted if §4 holds.
- `NEVER_PUBLIC`: prohibited (a secret-derived intermediate).
- `BECOMES_PUBLIC_LATER`: permitted **only if** the value is guaranteed to be
  returned on every path that reaches the observation, or every path on which
  it is not returned is a §3 named exception. Otherwise `PROHIBITED_OPEN`: the
  early observation cannot be justified by the eventual publication, because
  the publication is not guaranteed at the observation point.

### 5.3 Why `s` passes and `r` does not (on the fully typed path)

- `s` is written by `sign_adopted` after the final arithmetic, before the
  `s == 0` check. If `s ≠ 0` the operation returns it; if `s == 0` the check is
  the §3.3 exception. There is no other path from the write to the return that
  discards a nonzero `s`. The representation length is therefore a function of
  a value that is irrevocably the output or is the named exception:
  `BECOMES_PUBLIC_LATER` with an admissible exception, permitted.
- `r` is written by `ecdsa_sign_setup` before the signature is computed. A
  later `s == 0` retry calls setup again and computes a fresh `r` from a fresh
  nonce, so the first `r` is discarded; a
  later allocation failure returns an error. The first `r` is then
  `NEVER_PUBLIC`. The non-publication path is not a §3 predicate (the `s == 0`
  case is a predicate, but the *r length observation* is not the predicate;
  it happens before the predicate is evaluated). The early observation is
  therefore not justified by the eventual publication and is
  therefore `PROHIBITED_OPEN` under this model. The `s == 0` probability is
  `≤ 2/n ≈ 2^-255`, which is negligible under §2.4; the **allocation-failure**
  path is environmental and the model does not bound its probability (§9
  assumption 3), so under an adversarial environment the pending-length advantage
  is not bounded by `2^-128`. The rule of §5.2 is therefore retained as a
  **declassification-authorisation** rule — only the ABI return declassifies a
  value (§1.5), and an early observation cannot be justified by an eventual
  publication — rather than as a consequence of the crypto-retry probability.
  The fixed-width repair of §5.5 removes the observation on the typed path
  regardless. See §2.8.

The `declassify_coordinate` name does not change this: it is a representation
boundary, and the value it writes is not declassified until the ABI return.

### 5.4 The fixed-width publication repair is not observationally identical (measured 2026-11-30)

The candidate repair in `ADJUDICATION-1d3aac93.md` §8 was to publish `r` and `s`
at fixed width, so that no value-derived length is installed while the value is
still pending. After the value-based repairs to `BN_num_bits` and the word
predicates, that looked sufficient. It is not: a caller can apply *arithmetic*
to the returned component, and the generic division path assumes a normalised
divisor.

A temporary `#[cfg(test)]` probe on `staging = e369f05e` compared public `BN_*`
operations on a normalised value and on the same value padded to four limbs
(`[v,0,0,0]`), for `v` of one, two and three limbs and zero. Predicates,
`BN_num_bits`, `BN_cmp`/`BN_ucmp`, the byte/hex/dec/MPI encoders,
`BN_add`/`BN_sub`/`BN_mul`, the word operations, the shifts, `BN_gcd` and
`BN_mod_inverse` agreed. The following disagreed:

| operation | normalised | fixed width | mechanism |
|---|---|---|---|
| `BN_div(q, r, a, v, ctx)`, `v` the divisor | quotient/remainder | `0` (failure) | `divide_fallible` assumes the divisor's top limb is non-zero: `shift = b[last].leading_zeros()` is 64, `l << shift` overflows (caught by `guard_ffi`), and `a.len().checked_sub(n)` can underflow |
| `BN_nnmod(r, a, v, ctx)`, `v` the modulus | remainder | `0` | the same division path |
| `BN_mod_add`/`BN_mod_sub`/`BN_mod_mul`/`BN_mod_sqr`, `v` the modulus | result | `0`; the output holds the unreduced intermediate | the same reduction |
| `BN_mod_exp(r, a, p, v, ctx)`, `v` the modulus | result | `0` (one-limb population) | the same reduction |
| `BN_mask_bits(v, n)` | `0` | `1` | the function branches on the representation length (`n / 64` against `d.len()`) |

So a fixed-width `r`/`s` would move the top-limb-zero event from a length
observation to a functional failure in the public arithmetic, in exactly the
event the length channel was hiding. **The repair is not adopted**; MECH-01's
`r` context remains `PROHIBITED_OPEN`.

Two consequences are recorded rather than hidden:

- **Pre-existing, same class.** The private scalar is already stored fixed-width
  (`d.len() == LIMBS`). `EC_KEY_get0_private_key` returns that object, so an
  application that passes it to `BN_div`/`BN_mod_*` as the divisor/modulus hits
  the same failure when `d`'s top limb is zero (`~2^-64` for a generated key;
  deterministic for a caller-set small `d`). This is a compatibility/behaviour
  defect introduced by the fixed-width private storage and is not repaired here.
  The signing interior does not call these entry points on `d`.
- **A sound alternative.** Either make the division path value-based for a
  leading-zero divisor (a generic-arithmetic change that also removes the
  pre-existing consequence), or keep `r`/`s` fixed-width while pending and
  install the value-derived length only once the output is irrevocably
  committed (the second candidate in `ADJUDICATION-1d3aac93.md` §8). The
  latter is permitted by §5.2 because the observation then happens on the return
  path, not at the setup write; it does not make the `normalise_branchless`
  context disappear, it moves it to a permitted point.

### 5.5 Post-fix — the divergence is removed and the fixed-width repair is adopted (2026-11-30)

§5.4 is the historical measurement on `staging = e369f05e`; it is not edited.
Two changes make its conclusion stale:

1. **The arithmetic is value-based.** `limbs::significant_len` gives the
   divisor's value length, and `divide_fallible`, `BN_mask_bits`, the
   `BN_mod_*` reduction family, `BN_mod_exp`'s special cases, `BN_mod_sqrt`'s
   small-modulus predicates and `limbs::mod_inverse` now use it. The operations
   §5.4 lists as disagreeing — `BN_div`, `BN_nnmod`, `BN_mod_add/sub/mul/sqr`,
   `BN_mod_exp`, `BN_mask_bits` — agree for a normalised value and the same
   value padded to four limbs. The enumeration is
   `evidence/frc3/FIXED-WIDTH-ENUMERATION.txt`; the resulting compatibility
   limits are recorded in `ADJUDICATION-1d3aac93.md` §17.8.
2. **The fixed-width publication is adopted on the typed signing path.**
   `store_coordinate_fixed` writes the engine's four-limb `Canonical4` without
   trimming, so the installed `Vec::len` is the public constant `4`, not the
   position of `r`'s or `s`'s highest non-zero limb. `ecdsa_sign_setup`
   publishes `r` through it and `sign_adopted` publishes `s` through it.

A pending output therefore carries no value-derived length between its write
and the ABI return. ctgrind on the debug test binary shows the
`normalise_branchless` and debug `set_len` contexts through `store_coordinate`
fall to zero in both the `sign` and `ex` populations, control still firing
(`17/18/7` → `5/6/1`; `ADJUDICATION-1d3aac93.md` §17.5). This removes the
observation §5.4 identified; it is not a claim that the returned fixed-width
representation is observationally identical for the families §17.8 lists as
**NOT_RUN**, nor a constant-time result.

### 5.6 Post-fix — the `NOT_RUN` families are run, and seven representation defects repaired (2026-11-30)

§5.5 left the families `ADJUDICATION-1d3aac93.md` §17.8 lists as **NOT_RUN**
outside the representation-compatibility claim. They are no longer unexercised.
`src/bn/invariance.rs` is a permanent court in `cargo test --lib`: it executes
each operation once with every operand normalised and once per operand position
with only that position padded, and compares the return value, every output
value, the error queue and each operand's mutation.

It covers primality (`BN_is_prime_ex`, `BN_is_prime_fasttest_ex`,
`BN_check_prime`, the deprecated spellings and the Miller–Rabin helper), the
GF(2^m) family, the NIST reductions and `BN_nist_mod_func`, the Montgomery
context/conversion/multiply entries, `BN_reciprocal` and the reciprocal family,
the variable-time, flagged and strict constant-time inverses, `BN_mod_sqrt`, the
word and shift forms, `BN_kronecker`, `BN_gcd`, `BN_nnmod`, and every operand
position of the division/reduction family.

The first run found six disagreements; exercising an odd Montgomery modulus then
surfaced the radix-width defect, whose repair exposed the prepared-context
validation:

- `BN_kronecker` keyed its zero/one tests on the stored length (padded `a=1,b=0`
  answered `0`, padded `a=0` reached `rem` with an empty divisor and answered
  `-2` through the panic boundary);
- `BN_RECP_CTX_set` accepted a padded zero divisor (`set=1`);
- `BN_mod_exp_recp`'s zero-exponent `|m| == 1` test used the stored length;
- `BN_MONT_CTX_set` raised `BN_R_NO_INVERSE` for a padded zero modulus;
- `mont_set` derived `R` from the stored limb count, so a padded modulus built a
  different domain (`R = 2^320` instead of `2^128`) and `BN_to_montgomery`,
  `BN_from_montgomery` and `BN_mod_mul_montgomery` disagreed; `context_matches`
  then refused the padded operand at the prepared-domain check;
- `BN_nist_mod_func` compared stored limbs, so a padded P-256 selected no
  reducer.

All seven are repaired by value-based tests (`significant_len`, `limbs::cmp`,
`limbs::is_word`, one normalising trim from `parts`), and the court is clean.
The repairs allocate nothing on a normalised-input path: `significant_len`
equals `m.len()` for every normalised modulus, so the Montgomery sizes and order
are unchanged; only a padded modulus changes. The full record, coverage matrix,
the two demonstrated mutations (reverting the divisor's value length gives 21
disagreements; reverting `mont_set`'s value width gives 34) and the remaining
`NOT_RUN` entries (specialised Montgomery kernels, the `BN_mod_exp_mont*`
ladders, even-degree `BN_GF2m_mod_solve_quad`, Miller–Rabin-only composites) are
in `evidence/frc3/REPRESENTATION-INVARIANCE.md`.

This is representation **compatibility**, not a constant-time or timing result,
and it does not alter §5.4/§5.5's conclusion about the pending `r`
representation; it removes the "`NOT_RUN` families" caveat from the
compatibility half.

---

## 6. Compatibility is not a security justification

OpenSSL's authority is the **compatibility** reference, not the **security**
standard. An observation the authority also makes is *compatible*; it is not
thereby *permitted* under this model. Compatibility is one of the three
independent axes of §8 and cannot stand in for the safety or cryptography
axes.

Two consequences used in the adjudication:

- "The authority's `BN_is_zero(s)` is also value-shaped" does not permit a
  secret-dependent `s` observation; the `s` contexts are permitted only by the
  public-output argument of §4/§5.
- "The authority redraws on `k == 0`/`r == 0`/candidate `≥ n`" is a
  compatibility fact; the permission comes from the probability and predicate
  argument of §3, not from the authority's behaviour. If the authority's
  predicate were prohibited under §2, reproducing it would still be
  prohibited.

---

## 7. What the instruments can and cannot see

| instrument | sees | does not see | used on `1d3aac93`? |
|---|---|---|---|
| ctgrind (Valgrind memcheck + `MAKE_MEM_UNDEFINED`) | conditional jumps/moves on tainted values; some tainted uses at loads/compares (the P3 `UninitValue` contexts); taint propagation through ordinary integer operations | variable-latency arithmetic with no branch; cache/branch-predictor/speculation/EM; taint through an inline-asm or `black_box` barrier (the value can become "defined" to the instrument); an address that is tainted but not used in a reported context | yes; 28 runs, all rc=0 |
| callgrind | executed instruction counts, call counts, inclusive/exclusive Ir; selection of the typed path | latency; cache misses; branch prediction; speculation; the *value* of an instruction operand | yes, for path selection; not used as a timing instrument |
| dudect | statistical timing difference between two input classes; the canaries | which value or instruction causes the difference; cache/speculation/EM; a constant-time proof; a calibrated p-value from the max-over-tests statistic | yes, message-class and key-class experiments |
| Miri / ASan / Loom | undefined behaviour in the tested model; memory errors; concurrency interleavings | timing/leakage; the release compiler's actual lowering; the C ABI caller's obligations | **no** on the DSO |
| cache / branch-predictor / speculation / EM / power | — | — | **not measured** |

**The address blind spot.** `stage_limbs` in `src/ec/p256/fixed_base.rs`
computes `index = i & (present as usize)` and loads `src.get(index)`. The
presence bit passes through `value_barrier` (`core::hint::black_box`), which is
an optimisation barrier and a plausible taint barrier for memcheck: the
instrument may treat the presence value as defined, so it would not report the
length-dependent address. The exact reason the candidate's run was quiet is
**not established**; the measured fact is that it was quiet, and the source and
disassembly show the address depends on the length. The disassembly of the
candidate (`stage_limbs`, function-relative `+0x6c`, `+0x9f`, `+0xd2`) shows the
loads `and (%rax,%r9,8),…` with the index in a register derived from the length;
the address pattern is a real, open channel. A quiet ctgrind run is not
evidence that it is absent.

**Post-fix status (MECH-01 ingress, candidate `44ed26db`).** The private
scalar's signing ingress is now a separate reader, `stage_private_scalar`, which
requires the fixed-width storage established at key import (`d.len() == LIMBS`,
high limbs zero) and loads all four limbs at the constant displacements
`0, 8, 0x10, 0x18` from the limb-array base; no index register is derived from
the value or its length (see `ADJUDICATION-1d3aac93.md` §12). This **discharges
the address obligation for `d`**. `stage_limbs` remains for the caller-supplied
`kinv`/`r` operands and the public digest `m`: for `kinv`/`r` the crate does not
own the caller's `BIGNUM` and cannot establish a fixed-width spare region
without reading uninitialised storage, so the masked-index address pattern is
**retained** for those external operands and is a named obligation, not a pass.
For `m` the observation is on public data (§4). The instrument blindness above
is unchanged. The **one-time import staging** of the caller's `BIGNUM` still uses
the masked-index read (its source is not ours), so the import read retains an
address component; only the stored representation and the per-signature signing
ingress are fixed. That residual is named in `ADJUDICATION-1d3aac93.md` §12.8.

**Post-fix scope (2026-11-29).** §3.8 now states the decision that governs that
one-time read and its proof obligation: it is admissible only because the object
is the caller's own, the read is at the adoption boundary, and the crate retains a
distinct fixed-width copy that every per-signature reader uses. The read-site
enumeration, the disassembly of both readers, and the test that overwrites the
caller's object after import are in `ADJUDICATION-1d3aac93.md` §14. It remains a
real address-channel instruction at import; it is scoped, not eliminated.

**The release-store blind spot.** `normalise_branchless`
(`src/bn/limbs.rs:63-77`) installs a value-derived `Vec::len` with no branch.
The debug test binary reports its `set_len` precondition check (a debug-only
branch); the release DSO compiles that check out, and the length word is
consumed only at the public serialization, which the harness declassifies and
suppresses. A zero context count in the release secret populations is a
**detector-coverage** result, not a clean length result. The tainted length is
still produced; its first release consumer is `UNDETERMINED` unless separately
traced.

**No instrument sees cache, speculation, EM or a variable-latency arithmetic
operation without a branch.** No such measurement was made. Nothing in this
model or the adjudication is a constant-time claim for the typed arithmetic.

---

## 8. Status vocabulary

| status | meaning |
|---|---|
| `PERMITTED` | every input is public, or the value is an interchangeable public output under §4; the argument is written out |
| `PERMITTED_EXCEPTION` | a branch on a secret, admitted only by a named §3 predicate (probability + taken-path argument) |
| `PROHIBITED_OPEN` | a secret-dependent observation under §2, not repaired in the candidate; a candidate repair is named. This includes contexts where an early-publication argument fails (§5.2) and the address-channel obligation (§7) |
| `UNDETERMINED` | provenance, reachability or the consuming instruction cannot be established from the retained evidence; the evidence that would resolve it is named. **Unknown is never permitted** |
| `OUT_OF_SCOPE_INSTRUMENTATION` | a test harness/probe/control context, not production signing; retained for completeness and not used to clear or condemn a production site |

`PROHIBITED_OPEN` is not a pass and not a `SAFETY_DISCHARGED` state. It is the
correct status for a mechanism that remains a retained obligation.

---

## 9. Assumptions and limits

1. **Valid key domain.** The API `EC_KEY_set_private_key` accepts a
   non-negative `d` of any width and does not enforce `d < n`. A four-limb
   `d >= n` key is therefore a reachable public-API input, not a contract
   violation. Measurement (§3.7) shows the authority reduces `d mod n` in the
   signing arithmetic, so the typed path now handles every four-limb `d` with
   the authority's value; there is no canonicality predicate. A five-limb `d`
   stays on the generic sequence (the authority itself refuses it).
   `private_scalar_kdf_input` keeps the nonce KDF's raw `d`, so the nonce stream
   is unchanged too.
2. **Signature output is public.** The model treats a returned `(r,s)` as
   public. If a consumer's threat model treats the signature as secret until
   the consumer publishes it, the `s` public-output argument must be
   re-adjudicated; the `s` contexts would then be `PROHIBITED_OPEN` under §5.2.
3. **Allocation failure is a real path.** The model does not assume an
   inexhaustible allocator. A failed allocation after an `r` write, or before
   an `s` write, is a path in the analysis; it is not ignored as environmental.
4. **One CPU, one compiler, one profile.** The measurements are x86-64,
   rustc 1.98.1, release `debug=2` with `overflow-checks = true`. The model's
   machine-level claims are for that candidate. A different compiler may lower
   a source-level branchless construct into a branch; the model's prohibition
   is on the source-level secret dependence, and the machine check is
   additional evidence, not a substitute.
5. **The authority is not the security standard** (§6).
6. **No exploitability claim.** A `PROHIBITED_OPEN` observation is a leakage
   channel under the model; no key-recovery or exploitability is claimed.
7. **The fixed-width private-scalar representation's word-predicate consequence
   is repaired.** The key stores `d` with `d.len() == LIMBS`, so a scalar whose
   top limb is zero is not in the crate's normalised form. `BN_num_bits`,
   `BN_bn2bin`/`BN_bn2binpad`, `BN_cmp`/`BN_ucmp` and the generic arithmetic are
   value-based and unchanged; `bn_get_top` is length-based but is applied to the
   order/field, never to `d`. `BN_is_one`, `BN_is_word`/`BN_abs_is_word` and
   `BN_get_word` now compare the trimmed magnitude (`limbs::is_word` /
   `limbs::word_value`), so a zero-top-limb fixed-width scalar answers exactly as
   the authority's normalised `BIGNUM` for non-negative values. The repair, its
   constant-time consequence and its demonstrated mutation are recorded in
   `ADJUDICATION-1d3aac93.md` §14.5.1; the characterisation test is now
   `the_fixed_width_storage_is_invisible_to_the_word_predicates`. The remaining
   `BN_is_one`/`BN_is_word` sign-handling difference from the authority is
   pre-existing and reported there, not introduced by the storage.

---

## 10. Decision procedure (used by the adjudication)

For a retained ctgrind context:

0. **Ask which channel varies, if any.** A conditional move, masked select or
   `cswap` whose operands are secret is not itself an observation. Identify the
   §2.2 channel — control flow, address, length, instruction count/sequence,
   error path, allocation, instruction latency — that actually varies in the
   compiled artefact. If none varies, the context is not an observation (§2.5).
1. **Identify the value** the faulting instruction observes, from the DWARF
   inline chain and the source. If it cannot be identified, `UNDETERMINED`
   with the resolving evidence named.
2. **Classify the value** by §1. If it is a secret-derived length, address,
   index, loop bound or instruction count, it is §2.
3. **Check the channel** against §2.2 and §2.4. A branch on a final §3 predicate
   is `PERMITTED_EXCEPTION`; a public value is `PERMITTED`; everything else on
   a secret is `PROHIBITED_OPEN` unless a §4/§5 guarantee applies.
4. **State the argument**, not a label. A probability argument must name the
   distribution and the event. A public-output argument must name the return
   path. A domain argument must name the contract-valid domain and the
   reachable invalid path.
5. **If prohibited**, name the mechanism and a candidate repair that removes
   the observation (not merely one that renames it). If the repair is not
   known, say so.
6. **Do not** clear a context because the authority makes it, because a
   measurement was quiet, because the value is public *later*, or because the
   compiler happened to lower it branchlessly on this build.

---

## 11. References

- `evidence/frc3/ADJUDICATION-1d3aac93.md` and
  `evidence/frc3/ADJUDICATION-1d3aac93.json` — every retained context under
  this model. Its §12–§14 are post-fix sections; §14 covers the import-boundary
  decision of §3.8.
- `evidence/frc4/CANDIDATE-1d3aac93.md` — candidate and measurement identity.
- `evidence/frc3/dso/REPORT.md` — the deployment-DSO populations.
- `evidence/frc3/dso/KEYCLASS.md` — the fixed-nonce key-class timing result.
- `evidence/frc3/CLASSIFICATION.md` — the debug-test mechanism queue.
- `evidence/frc3/MECH01-DESIGN.md` — the MECH-01 length analysis.
- `evidence/frc3/REVIEW-mech03.md` — the ingress length/address residual.
- `evidence/frc3/REVIEW-typednonce.md` — the typed nonce acceptance branch.
- `court/frc4/mech01fix/ctgrind/attribution.json` — the fixed-width candidate's
  28 ctgrind runs (source `9d90f09f` + the fixed-width ingress; stripped DSO
  `e44afcdb…`, build-id `7678ec50…`), and
  `court/frc4/mech01fix/keyclass/summary.md` / `keyclass2/summary.md` for the
  `limb2`/`len` re-run.
- `court/frc4/mech01import/candidate/libcrypto.so.3` (unstripped, sha256
  `228e32c3…`, build-id `f45a4791…`, source `f09ee499` plus the comment/test-only
  working tree) and `court/frc4/mech01import/ctgrind-debug/` (the 17/18/7
  debug-binary populations of §14.7).
