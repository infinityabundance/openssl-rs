# FRC-3 leakage model — ECDSA signing on the canonical candidate

**Status:** model of record for adjudicating FRC-3 contexts on the stripped
deployment DSO. It states the standard the classification was implicitly using,
so a context can be called *permitted* or *prohibited* against a written rule
rather than against a measurement result.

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

A context is **prohibited** when the operation's observable behaviour (the
taken branch, the memory address, the loop/instruction count, the length, the
allocation size, the error path, the number or ordering of operations) is a
function of `SECRET_DATA`, unless §3 names an exception. The prohibition is
independent of:

- the **probability** of the value (except where §3 explicitly uses a
  negligible-probability argument);
- whether the value is constant for correctly generated keys;
- whether the same observation is made by the OpenSSL authority;
- whether a particular instrument reported it.

The prohibited channel list is:

| channel | prohibited observation |
|---|---|
| branch | a conditional branch, conditional move or `select` whose condition or selected value is a function of a secret |
| address | a memory address (load or store) that is a function of a secret, including an index into a limb array and an address chosen by a secret-derived mask |
| length | a data length, limb count, `Vec::len`, capacity, byte count, padding length or serialized length that is a function of a secret, **including the representation length of a secret-derived value** |
| loop/instruction | a loop bound or trip count, or the number of executed instructions/loads/stores, that is a function of a secret |
| allocation | an allocation size, number of allocations or allocation ordering that is a function of a secret |
| control flow | an error code, error path, retry count or function-call sequence that is a function of a secret |
| timing | any of the above observed as latency, including variable-latency arithmetic with no branch |

The "representation length" clause is deliberate. A value can be stored in a
form whose `len` word encodes its highest nonzero limb even when no branch is
executed; that length is a secret-dependent observation if any consumer
allocates, copies, compares, serialises or branches on it. `normalise` and
`normalise_branchless` both *install* such a length; `normalise_branchless`
removes the **branch**, not the **length**.

A branch that is a function of a secret but has the same outcome for every
input in a well-defined domain is still prohibited **unless the domain is a
contract-valid public domain and the variable path is a public-invalid error
path**. This is why the typed-vs-generic selection on `d` (§4 of the
adjudication) cannot be cleared merely because correctly generated keys are
canonical: the public API accepts a `d ≥ n` key and the generic path signs with
it, so the non-canonical path is reachable with a secret.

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

### 3.7 The private-scalar canonicality predicate (the fixed-width admission)

This exception covers the typed-vs-generic selection on the ECDSA private scalar
`d` at `src/ec/ecdsa_ossl.rs:439` and `:1027`. The predicate is **`d < n`** — a
canonical P-256 order element. Its false branch keeps the whole sign on the
legacy generic `BIGNUM` sequence, whose `BN_mod_mul_montgomery` consumes `d`
unreduced, so a `d >= n` key produces exactly the value the OpenSSL authority
produces. The branch cannot be removed by reducing `d` modulo `n`: that would
change the observable `s` for a non-canonical key.

The observation is a branch on the **final predicate result**, not on a
magnitude, a limb position or a representation length. Since the fixed-width
ingress (§7) the operand is read at four constant offsets and compared with the
full-width borrow chain `ct_ge`, which has no early exit. The taken
(non-canonical) path means the key is **not a valid typed P-256 scalar**; it is
handled by the compatibility path, and the caller-visible result is unchanged.

**Probability.** Correctly generated P-256 keys lie in `[1, n-1]` and always
take the canonical branch, so the predicate is constant for every key produced
by keygen or a standards-conforming importer. For an arbitrary 256-bit magnitude
drawn uniformly,

```text
P(d >= n) = (2^256 - n) / 2^256 = 2.3283064359965952e-10   (log2 = -32.0000000003)
```

which is the same bound §3.4 accepts for the nonce candidate-range test. A
magnitude wider than four limbs or negative is public-invalid and is sent to the
same generic path by the shape half of the predicate; its probability is zero for
a generated key, so it is a public-invalid class rather than a secret-magnitude
observation.

**Why this is now the only observation on `d`.** Before the fix the admission
read `d`'s normalised limb count (`stage_limbs` → `slice::get`) and selected the
load address from the presence mask, adding a length and an address channel on
`d`. The fixed-width ingress (§7) stores `d` with `d.len() == LIMBS` and reads it
at four fixed offsets; the remaining branch is the final `< n` result above. The
shape checks `neg != 0` and `d.len() != LIMBS` are branches on public-invalid
representation classes, not on the magnitude.

**Scope of the exception.** It is narrower than §3.1–§3.4: the non-canonical key
is *used* on the generic path rather than discarded, so this is a key-validity
argument, not a discarded-candidate argument. It is recorded as a model decision
and remains open to the stricter reading that a `d >= n` key is contract-valid
under §9.1; under that reading the branch would return to `PROHIBITED_OPEN`. The
converted candidate does not claim it as an eliminated observation.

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
  `PROHIBITED_OPEN` under this model. The probability is small
  (`P(s == 0) ≤ 2/n ≈ 2^-255`, plus environmental allocation failure), but the model
  does not admit a negligible-non-publication exception; a future model may
  propose one with a stated bound, but it is not part of this standard.

The `declassify_coordinate` name does not change this: it is a representation
boundary, and the value it writes is not declassified until the ABI return.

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
   non-negative `d` of any width and does not enforce `d < n`; the generic
   sign path consumes such a `d`. A `d >= n` key is therefore a reachable
   public-API input, not a contract violation. The typed-vs-generic selection
   on `d` is admitted as the validity predicate of §3.7, which is exactly why
   the non-canonical key must keep its generic result rather than be refused.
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

---

## 10. Decision procedure (used by the adjudication)

For a retained ctgrind context:

1. **Identify the value** the faulting instruction observes, from the DWARF
   inline chain and the source. If it cannot be identified, `UNDETERMINED`
   with the resolving evidence named.
2. **Classify the value** by §1. If it is a secret-derived length, address,
   index, loop bound or instruction count, it is §2.
3. **Check the channel** against the §2 list. A branch on a final §3 predicate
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
  this model.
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
