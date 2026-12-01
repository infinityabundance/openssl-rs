# Nonce-inverse (`kinv`) address observation — the bound, its premises, and the gaps

This document answers the review challenge recorded in
`docs/HANDOFF-FRC3-RESIDUALS.md` §3, P0-A: the caller-supplied `kinv` address
observation was described by its **alphabet** (about two bits of length class,
with a `2^-64` argument for drawn scalars). That is not a cryptographic bound.
This document states the premise, models the composition of a sequence of
observations with the public `(r,s)`, derives the per-observation and aggregate
bounds, separates entropy from exploitability, and names what is still missing.
It does **not** clear the obligation.

| item | value |
|---|---|
| source identity | `staging` = `bb21ec29` (`bb21ec2995b586ebc1664691173c71fea1ae3014`); working tree clean when read |
| model of record | `evidence/frc3/LEAKAGE-MODEL.md` §2.1–§2.4, §3.8–§3.10, §4, §7, §9 |
| residual | `evidence/frc3/RESIDUALS-FINAL.md` item 1 (`BLOCKED`) |
| method | read-only source and evidence review for §§1–4 and §6.3. **No solver was run.** The address-channel measurement added 2026-11-30 (§5.1) ran a Valgrind Lackey address trace on the release DSO `2ec587d7…`; `EFFECTIVE-ADDRESS.md` is its record. Every number in §§2–4 is **derived** from the stated model or **inferred** from the source, not measured; the §5.1 numbers are measured. |
| AGENTS.md applied | §7 (graduation), §8 (three axes), §11 (instruments), §12 (secret classification), §17 (divergence), §23 (earned trust), §24.3 (bounded work) |
| status | **BLOCKED** — a bound with named premises and named gaps, not a clearance. G1 is answered at address-trace level; G2, G3, G4, G5 remain. |

Where a statement is an inference from source rather than a measurement it is
labelled `[inference]`. Where a number is derived from the event probabilities
rather than measured it is labelled `[derived]`. Nothing here promotes item 1,
changes the model's `PROHIBITED_OPEN` verdict, or asserts a constant-time or
key-recovery result.

---

## 0. Summary

1. **Alphabet.** The observation has four symbols: the caller's `kinv` has
   normalised limb count `c ∈ {1,2,3,4}`. That is `log2 4 = 2` bits of alphabet,
   and it is where the "about two bits" description came from.
2. **Premise U.** The `2^-64` figure is `P(c < 4)` **only if** the caller's
   inverse is uniform on `[1, n)`, i.e. the caller draws a uniform nonce and
   inverts it correctly. Under U the observation is almost always the constant
   "four limbs". The premise is not enforceable by the ABI: the operand is a
   caller-owned `const BIGNUM`.
3. **Per-observation bound.** Under U the mutual information between the class
   and the nonce inverse is `I(u; c) = H(c) ≈ 65.4 · 2^-64 ≈ 2^-57.97` bits in
   expectation; the unconditional alphabet bound is 2 bits. Conditional on the
   rare short event the observation carries 64, 128 or 192 bits about that
   inverse, but with probability `2^-64`, `2^-128` or `2^-192` respectively.
4. **Aggregate bound.** For `t` independent signatures under U,
   `I(u^t; c^t) ≤ t · 2^-57.97` bits about the inverse vector, and the induced
   key-search space shrinks by the same expected amount: 256 bits after
   `≈2^66` signatures.
5. **Exploitability is a different number.** The best generic route we can
   identify under U waits for a **2-limb** inverse (`≈2^128` signatures) and then
   searches `2^128` candidates: `≈2^128` work, which does **not** improve on the
   `2^128` generic elliptic-curve discrete logarithm. The `2^66` entropy figure
   is information-theoretic exhaustion, not an algorithm. Under an adversarial
   caller the picture changes: a 1-limb inverse gives one signature and `2^64`
   work; a 2-limb inverse `2^128`; a 3-limb inverse `2^192`; four 3-limb
   observations reduce the expected candidate set to `≈1`, but no efficient
   inverse-range algorithm is established.
6. **Status.** **BLOCKED.** The bound under U is conditional on a premise the
   public ABI cannot enforce, and the model's §2.4 adversarial-population rule
   is unaffected by a `2^-58` average. The specific gaps are: realisability at
   any observable channel (§7.9 / G1), the absence of a computational threshold
   for the inverse-range problem (G2), and the absence of a caller population
   (G3). **Update 2026-11-30:** G1 is answered for the address trace (§5.1,
   `EFFECTIVE-ADDRESS.md`) — the limb-count class is present in the emitted
   addresses and survives to 8-byte granularity, while at 64 bytes it is 0 or 1
   bit depending on alignment. G2 and G3 are unchanged.

---

## 1. What is actually observed

### 1.1 The source path

On the caller-supplied arm of `ECDSA_do_sign_ex`, `sign_sig_impl` copies `in_r`
into the signature and leaves `typed_setup` `None`
(`src/ec/ecdsa_ossl.rs:1114-1121`). It then dispatches to `try_sign_scalar`
(`src/ec/ecdsa_ossl.rs:1147-1156`), which stages the inverse through
`import_scalar(kinv)` (`src/ec/p256/fixed_base.rs:1516`) →
`stage_limbs` (`:1287`, `:935-975`). The `kinv = NULL` arm is different on the
**admitted P-256 path**: the crate draws the nonce and hands a typed
`P256Scalar` inverse to the typed entry, so no `BIGNUM` inverse is staged
(`src/ec/ecdsa_ossl.rs:1075-1086`, `:1147-1157`; `LEAKAGE-MODEL.md` §3.9.2).
On a non-admitted group or a refused private-scalar shape the generic sequence
stages a crate-produced inverse instead; that is a different operand class, not
the caller-supplied case below. The observation in this document therefore
requires the **caller** to supply `kinv`.

`stage_limbs` reads

```text
n      = src.len()                       // normalised limb count, 1..4
for i in 0..4:
    present = (i < n) ? all-ones : 0     // via value_barrier(ct_lt(i,n)&1)
    index   = i & present
    limb    = src.get(index).copied().unwrap_or(0)
```

so the four load addresses are `base + 8·(i if i < n else 0)`, where `base` is
the magnitude's allocation start. All four loads are issued in every case; the
`value_barrier` keeps the instruction count fixed, and the **address** is the
observation. `[inference]` from the source; the staging disassembly is recorded
in `ADJUDICATION-1d3aac93.md` §15.5.

### 1.2 The alphabet

| class `c` | the caller's integer `u_rep` | range `I_c` | four load offsets | `P(c)` under U |
|---|---|---|---|---|
| 1 | 1..2^64−1 | `[1, 2^64)` | 0, 0, 0, 0 | `≈2^-192` |
| 2 | 2^64..2^128−1 | `[2^64, 2^128)` | 0, 8, 0, 0 | `≈2^-128` |
| 3 | 2^128..2^192−1 | `[2^128, 2^192)` | 0, 8, 16, 0 | `≈2^-64` |
| 4 | 2^192..n−1 | `[2^192, n)` | 0, 8, 16, 24 | `≈1 − 2^-64` |

The zero magnitude has all four loads on the same `get(0)`-on-empty path; it is
public-invalid as a nonce inverse and is not a class of the secret population
(`src/ec/p256/fixed_base.rs:924-926`).

### 1.3 Representation and residue

The library uses `u = u_rep mod n` (`src/ec/p256/fixed_base.rs:1287-1291`; one
subtraction, because `u_rep < 2^256 < 2n`). The class is a property of the
**representation** the caller built:

- if `u_rep < n`, `c = class(u_rep) = class(u)`;
- if `u_rep ≥ n`, the residue is `u_rep − n < 2^256 − n ≈ 2^224`, so a class-4
  representative can hide a residue shorter than 224 bits. A short class is
  **truthful**: `c < 4 ⇒ u_rep < 2^192 < n ⇒ u = u_rep`.

This matters for the premise: U is a statement about the caller's
representation, not merely about the signature's arithmetic.

---

## 2. Premise U — uniform inverse, and what `2^-64` is worth

### 2.1 The premise, stated

> **U.** For every signing call that supplies `kinv`, `u_rep` is an independent
> draw from the uniform distribution on `{1, …, n−1}`. Equivalently, the caller
> draws `k` uniformly from `{1, …, n−1}`, computes `u = k⁻¹ mod n` correctly,
> passes the canonical representative (`u_rep = u < n`), and uses a fresh draw
> for each signature.

The equivalence holds because inversion is a permutation of the non-zero
residues: a uniform `k` gives a uniform `u`, and a uniform `u` gives a uniform
`k`. "Uniform `kinv`" is therefore the faithful statement when the caller does
the ordinary thing. It is not enough that the caller *intended* a uniform `k`;
a biased inverse computation, a truncated representative, or a reused nonce all
break U. The common `ECDSA_sign_setup` → `ECDSA_do_sign_ex` flow satisfies U if
the setup's nonce draw is uniform: the caller then holds a crate-produced,
full-width inverse, and the observation below stages that value.

Under U `[derived]`:

```text
P(c = 1) = (2^64  − 1)        / (n − 1)  ≈ 2^-192
P(c = 2) = (2^128 − 2^64)     / (n − 1)  ≈ 2^-128
P(c = 3) = (2^192 − 2^128)    / (n − 1)  ≈ 2^-64
P(c = 4) = (n     − 2^192)    / (n − 1)  ≈ 1 − 2^-64
P(c < 4) = (2^192 − 1)        / (n − 1)  ≈ 2^-64 · (1 + 2^-32 + …)
```

The `2^-64` in the residual document is exactly `P(c < 4)` under U. It is a
**frequency**, not an advantage, not an entropy, and not a security level.

### 2.2 What the premise is worth when it fails

The model's §2.4 defines advantage over two valid sub-populations `P0`, `P1`.
Take `P0 = U` and `P1 =` uniform on `I_1` (the caller always supplies a 1-limb
inverse). On a single signature the observer sees `c = 1` with probability
`2^-192` under `P0` and with probability 1 under `P1`; the distinguishing
advantage is `≈1 − 2^-192`. **One observation separates the populations.** The
`2^-64` frequency has no bearing on that advantage. This is precisely the
model's own clause that cardinality is not risk when the population is
adversarially chosen.

Failure modes, recorded separately because they are different populations:

| mode | what fails | consequence |
|---|---|---|
| **F1** deterministic short | `u` is always in one `I_c`, `c < 4` | If the attacker knows the scheme, the class is constant and the observation adds no Shannon information; the caller's population is itself the vulnerability. A co-resident observer who does **not** know the scheme learns `c` from the first signature: a definite bit. `u = 1` gives `s = m + r·d`, so `d = (s−m)·r⁻¹` from one signature; `u_rep = n+1` reduces to the same residue. |
| **F2** mixed classes | the caller mixes `I_c` | `H(c) ≤ 2` bits; the observation reveals which branch each call used; the attacker can wait for or be served the weak branch. This is the case in which the alphabet size is genuinely the only new information. |
| **F3** non-canonical representative | `u_rep ≥ n` | `c = 4` can hide a residue below `2^224`; the observation under-reports smallness in that branch. Short classes remain truthful. |
| **F4** reused inverse | `u` is the same across signatures | Nonce reuse. Two signatures with the same `u` recover `k = (m₁−m₂)/(s₁−s₂) mod n` (for `m₁ ≠ m₂`) and then `d`; the class observation is irrelevant and the hazard is far larger. This is a caller contract violation outside this bound. |
| **F5** biased but not deterministic | `u` has less than full entropy | The bound becomes a function of the population's entropy, not a universal constant; the observation may reveal which branch was drawn. |
| **F6** incorrect inverse | `u ≠ k⁻¹` | The signature is invalid; this document assumes a valid signature. |

The library cannot enforce U. The public signature is
`ECDSA_do_sign_ex(const BIGNUM *kinv, const BIGNUM *rp, …)` with a caller-owned
object; the crate may not reshape, widen, or inspect the caller's distribution,
and `LEAKAGE-MODEL.md` §3.10 already records why same-domain caller knowledge is
not same-domain observer knowledge.

### 2.3 What the `2^-64` argument is worth

- **As a probability:** correct, under U, for the event "the inverse is shorter
  than four limbs".
- **As an advantage:** worth nothing. The model's §2.4 advantage can be 1 for an
  adversarial `P1`; §2.7 records that `2^-64 > 2^-128`, so even under U the
  observation is above the model's negligibility threshold.
- **As an entropy:** misleading. The event carries 64 bits about that inverse
  when it happens; its average contribution is `64 · 2^-64 ≈ 2^-58` bits.
- **As an exploitability claim:** not one. Section 4.4 shows that under U the
  best generic route we can identify does not improve on the `2^128` generic
  discrete logarithm; the residual document's "learns nothing in any realistic
  deployment" is a statement about that route, not a proof, and it is
  conditional on U.

---

## 3. The composition model

### 3.1 Notation

Let `n` be the P-256 group order (`2^255 < n < 2^256`, `n ≈ 2^256`), `G` the
generator, `d ∈ [1, n−1]` the private key, `Q = dG` the public key, and for
signature `i`:

```text
m_i   = H(message_i) mod n                         (public)
u_i   = kinv_i ∈ [1, n−1]                          (caller-supplied, secret)
k_i   = u_i⁻¹ mod n                                (the nonce, secret)
r_i   = x(k_i · G) mod n                           (published)
s_i   = u_i · (m_i + r_i · d) mod n                (published)
```

The model assumes a **valid** signature: `r_i ≠ 0`, `s_i ≠ 0`, and `r_i` is the
first component of `k_i·G`. The `s = 0` retry is the model's `≈2^-255`
exception (`LEAKAGE-MODEL.md` §3.3) and is not a source of observations here.
A caller that supplies an `r` inconsistent with its `kinv` produces an invalid
signature; that is outside this model.

### 3.2 The observer

The observer is the §2.1 observer: computationally bounded, sees the public key
`Q`, every `(m_i, r_i, s_i)`, the class `c_i` (the §2.2 address channel, at
emitted-address granularity), and the other in-model channel views. It does not
solve the elliptic-curve discrete logarithm, and it does not see `u_i`, `k_i` or
`d` directly. For the address channel it is a **co-resident** party, not
necessarily the API caller (§3.10).

Two attribution assumptions are part of the model, not measurements:

- the observer can attribute the four `stage_limbs` loads to `kinv` rather than
  to the adjacent `r` and `m` imports in the same function (G5);
- the observer knows the allocation alignment needed to interpret the addresses
  (G1).

### 3.3 What one observation contributes

The class `c_i` restricts the **inverse**:

```text
u_i ∈ I_{c_i},    |I_c| ≈ 2^{64c}   (c < 4);   |I_4| ≈ n.
```

Equivalently it restricts the nonce to the preimage

```text
k_i ∈ K_{c_i} = { v⁻¹ mod n : v ∈ I_{c_i} },    |K_{c_i}| = |I_{c_i}|.
```

`K_c` is **not an interval**. This is the technical difference from the standard
hidden-number-problem (HNP) model, and it is why the standard lattice threshold
does not transfer (section 3.5).

Given the public `(r_i, s_i, m_i)`, the map

```text
d'  ↦  u_i(d') = s_i · (m_i + r_i · d')⁻¹ mod n
```

is a bijection on `Z_n` minus one point (`r_i = 0` is the `≈4/n` exception).
Therefore the observation restricts the **key** to

```text
D_i(c_i) = { d' : u_i(d') ∈ I_{c_i} },    |D_i(c_i)| ≈ |I_{c_i}| ≈ 2^{64c_i}.
```

This is the search-space reduction per observation, conditional on the event;
it is not the expected Shannon information (section 4.1).

### 3.4 The sequence

For a transcript `T = (m_i, r_i, s_i, c_i)_{i=1..t}` the candidate-key set is

```text
D(T) = ⋂_i D_i(c_i).
```

For independent signatures and a true key `d`, each further signature selects a
`≈|I_{c_i}|/n` fraction of the remaining candidates, so `[derived]`

```text
E|D(T)| ≈ 1 + (n − 1) · Π_i (|I_{c_i}| / n)
        ≈ 1 + n · 2^{−Σ_i 64(4 − c_i)}.
```

Bits eliminated per observation (leading order): `64(4 − c_i)` for `c_i < 4`;
class 4 eliminates `≈2^-58` bits (the `2^-64` fraction outside `I_4`), not zero.

The information-theoretic uniqueness condition is `Σ_i 64(4 − c_i) ≥ 256`, i.e.
`Σ_i (4 − c_i) ≥ 4`: four 3-limb observations, two 2-limb observations, or two
1-limb observations. **Uniqueness of the candidate is not an algorithm for
finding it** (section 4.5).

### 3.5 HNP, and what may and may not be cited

The standard hidden-number-problem lattice attack applies when each signature
gives an **affine** constraint on the nonce, e.g. the high `l` bits of `k_i` are
known. Write `k_i = K_i + x_i` with `K_i` the known part; then
`s_i x_i = m_i + r_i d − s_i K_i` is linear in `(x_i, d)`, which is the lattice
form. The standard results are:

- D. Boneh and R. Venkatesan, *Hardness of computing the most significant bits
  of secret keys in Diffie–Hellman and related schemes*, CRYPTO 1996 — the
  hidden-number problem;
- N. A. Howgrave-Graham and N. P. Smart, *Lattice attacks on digital signature
  schemes*, Designs, Codes and Cryptography 23(3), 2001;
- P. Q. Nguyen and I. E. Shparlinski, *The insecurity of the digital signature
  algorithm with partially known nonces*, Journal of Cryptology 15(3), 2002.

Those results establish lattice attacks when a non-negligible fraction of each
nonce is known, with the number of signatures scaling as the nonce size divided
by the known-bit count; the planning heuristic is `t ≈ ⌈256/l⌉` with a small
margin (`l = 64 → t ≈ 4–10`; `l = 2 → t ≈ 128`). **Citing that is not measuring
it**, and it is not establishing this observation: here the constraint is on
`u_i = k_i⁻¹`, not on `k_i`. The equation

```text
s_i = u_i · m_i + u_i · r_i · d    (mod n)
```

is bilinear in `(u_i, d)`; multiplying by a known high part of `u_i` does not
linearise it, because a short inverse has no non-zero known high part — its top
bits are zero. The nearest named machinery is Coppersmith's method for modular
equations (D. Coppersmith, *Small solutions to polynomial equations, and low
exponent RSA vulnerabilities*, Journal of Cryptology 10(4), 1997) and the
small-inverse problem (D. Boneh and G. Durfee, *Cryptanalysis of RSA with private
key d less than N^0.292*, IEEE Transactions on Information Theory 46(4), 2000).
Those are stated for different unknown shapes and bounds; this document has not
found, and does not assert, a published `t`-signature threshold for the system
above. **That absence is gap G2.**

---

## 4. Bounds

### 4.1 Per-observation information

Let `u` be the caller's (canonical) inverse and `c` its class. Because `c` is a
deterministic function of `u`, `[derived]`

```text
I(u; c) = H(c) − H(c | u) = H(c) ≤ log2 4 = 2 bits,
```

and under U

```text
H(c) = −Σ_c p_c log2 p_c
     ≈ 64·2^-64 + 1.44·2^-64 + 128·2^-128 + 192·2^-192
     ≈ 65.44 · 2^-64
     ≈ 3.55 × 10^-18 bits
     ≈ 2^-57.97 bits.
```

So the per-observation bound is:

| quantity | bound | status |
|---|---|---|
| alphabet | `≤ 2` bits | exact (`log2 4`) |
| `I(u; c)` under U | `≈ 2^-57.97` bits (expectation) | `[derived]` |
| entropy reduction `H(u) − H(u | c = 3)` | `64` bits about that inverse | `[derived]` |
| entropy reduction `H(u) − H(u | c = 2)` | `128` bits | `[derived]` |
| entropy reduction `H(u) − H(u | c = 1)` | `192` bits | `[derived]` |

The conditional figures are not a contradiction of the average: they occur with
probability `2^-64`, `2^-128`, `2^-192`. The average is the probability-weighted
sum, which is `≈2^-58` bits. This is the first place where "two bits" is the
wrong number: the alphabet is 2 bits, the average information is `≈2^-58` bits,
and the conditional information is 64–192 bits. They are three different
objects.

### 4.2 Aggregate bound for `t` signatures

For independent, fresh inverses under U, the chain rule and `H(c_i | u_i) = 0`
give `[derived]`

```text
I(u_1..u_t ; c_1..c_t) = H(c_1..c_t) ≤ Σ_i H(c_i) ≈ t · 2^-57.97 bits.
```

This is information about the inverse vector, not a Shannon entropy of the key:
the public key `Q` already fixes `d` information-theoretically, so the relevant
measure for recovery is the **key-search space**, not `H(d | Q)`. To leading
order the same count gives the search-space reduction (§3.4):

```text
E log2 |D(T)| ≈ 256 − t · 2^-57.97,
```

so the key-search space has lost 256 bits after

```text
t ≈ 256 / 2^-57.97 = 2^65.97 ≈ 2^66 signatures.
```

This is an exhaustion count for that space, not an algorithm (section 4.4).
Under a non-uniform population the Shannon and search-space measures diverge
(section 4.4). The bound assumes freshness; nonce reuse (F4) is a different and
larger hazard.

### 4.3 Search-space per observation and brute-force cost

Conditional on observing class `c`, one signature restricts the key to
`≈2^{64c}` candidates, so direct enumeration costs `≈2^{64c}` candidate tests
(one modular inverse and one signature-equation check per candidate; a scalar
multiplication is needed only for the final verification):

| class | candidate keys `|D_i|` | enumeration work | probability under U | expected signatures to one |
|---|---|---|---|---|
| 1 | `≈2^64` | `≈2^64` | `≈2^-192` | `≈2^192` |
| 2 | `≈2^128` | `≈2^128` | `≈2^-128` | `≈2^128` |
| 3 | `≈2^192` | `≈2^192` | `≈2^-64` | `≈2^64` |
| 4 | `≈2^256` | no bound | `≈1−2^-64` | 1 |

Under U the attacker cannot choose the class; it can only wait. The routes are:

| route | signatures needed | work | max resource |
|---|---|---|---|
| one class-1 | `≈2^192` | `≈2^64` | `≈2^192` |
| one class-2 | `≈2^128` | `≈2^128` | **`≈2^128`** |
| one class-3 | `≈2^64` | `≈2^192` | `≈2^192` |
| four class-3 (uniqueness) | `≈2^66` | `≈2^192` (enumeration) | `≈2^192` |
| class-4 | 1 | no restriction (naive `2^256` key search) | no useful route |

So the best generic route we can identify **under U** is `≈2^128` signatures
and `≈2^128` work, via a 2-limb inverse. That is the curve's own generic
security level, and it is **not** an improvement over the `2^128` discrete
logarithm, which needs no signatures at all. Under U the observation therefore
gives no generic advantage.

Under an **adversarial** caller the wait collapses to one call for the chosen
class, and the cost is the enumeration:

| caller supplies | signatures | work | relation to generic ECDLP (`2^128`) |
|---|---|---|---|
| 1-limb inverse | 1 | `≈2^64` | **breaks** below generic |
| 2-limb inverse | 1 | `≈2^128` | equals generic |
| 3-limb inverse | 1 | `≈2^192` | worse than generic |
| four 3-limb | 4 | uniqueness; no efficient algorithm established | unknown (G2) |

This is the correct role of the observation: it is a **disclosure channel for
the caller's inverse population**, not an independent two-bit key leak. Under U
the population is not weak and the channel gives nothing generic; under F1/F2
the population is weak and the channel makes the weakness externally visible.

### 4.4 Why `2^66` is not the exploitability threshold

The `2^66` figure answers: *how many observations until the induced
key-search space has lost 256 bits?* Under U that is also when the expected
aggregate information about the inverse vector reaches 256 bits. It is an
exhaustion count, not an algorithm. It is not:

- the number of signatures an algorithm needs (an algorithm must also find the
  candidate; the enumeration route needs `2^192` work);
- the best attack cost (the best generic route waits for a 2-limb inverse, at
  `2^128` signatures, because that observation reduces the search by 128 bits —
  exactly matching its rarity);
- a claim that the key can be recovered in `2^66` operations.

The measures that are often conflated are:

| quantity | under U | with an adversarial population |
|---|---|---|
| alphabet | 2 bits | 2 bits |
| expected Shannon information per observation about `u` | `≈2^-58` bits | `≤2` bits (and 0 if the class is constant and known) |
| Shannon exhaustion of 256 bits about the inverse vector | `≈2^66` signatures | `≤128` signatures at 2 bits each (mixed classes) |
| key-search reduction per observation | `≈2^-58` bits expected | `64(4−c)` bits for a supplied class `c` |
| signatures to expected candidate set `≈1` | `≈2^66` | `≈4/(4−c)` for a constant class `c` (4 for `c = 3`) |
| best generic route | `≈2^128` signatures + `2^128` work; no gain over ECDLP | `2^64` / `2^128` / `2^192` for `c = 1/2/3` |
| lattice threshold | `t ≈ 4–10` **only** for an interval on `k` with `l = 64` (counterfactual) | same caveat; the actual inverse-range model is unestablished (G2) |

Under a constant class the Shannon column is 0 — the observation says nothing
new once the scheme is known — while the search-space column is `64(4−c)` bits
per observation, because the population, not the observation, supplies the
constraint. If the scheme is not known, the first observation also reveals the
class: a definite bit over the two populations. Under U the two exhaustion
counts coincide (`≈2^66`); under an adversarial population they differ, which
is why a Shannon average cannot be used as the risk bound.

The entropy figure (`2^66`) is *smaller* than the best generic route
(`2^128`), which is the reverse of the usual intuition: the entropy count
describes the average, while the optimal route waits for a rarer, more
informative observation. Neither is a security proof.

### 4.5 Lattice plausibility: what can and cannot be said

If the observation were an **affine** leak of `l` bits of `k_i` per signature,
the standard result gives a plausible lattice attack at `t ≈ 256/l` (with a
margin): `l = 64` → `t ≈ 4–10`; `l = 2` → `t ≈ 128`. That is the number a
reviewer might expect from "two bits per signature", and it is why the
distinction matters. But:

1. the actual observation is on `u_i = k_i⁻¹`, not on `k_i`; the constraint set
   `K_c` is a Möbius image of an interval, not an interval;
2. a short inverse has **zero** known high bits, so there is no known affine
   part to multiply by;
3. the signature equation is bilinear in `(u_i, d)`;
4. the nearest standard machinery (Coppersmith / small inverse) is stated for
   different unknown shapes, and no `t`-signature threshold for this system is
   established in this document.

The information-theoretic count (four 3-limb observations pin the key) is
therefore the only threshold this document can state, and it is **not** a
lattice-attack threshold. Section 6.3 names the experiment that would produce
one.

### 4.6 What is bounded, and what is not

**Bounded here:**

- the alphabet: four classes, 2 bits;
- the per-observation information about the inverse under U: `≈2^-58` bits
  (expectation), 64–192 bits conditional on a short class;
- the aggregate information under U: `≤ t · 2^-58` bits; 256 bits at `≈2^66`;
- the key-search reduction per short observation: `|D_i| ≈ 2^{64c}`;
- the best **generic** route we can identify under U: `≈2^128` signatures and
  work, no gain over generic ECDLP;
- the adversarial-population search costs: `2^64`/`2^128`/`2^192` for
  `c = 1/2/3`;
- the information-theoretic uniqueness count: `Σ(4 − c_i) ≥ 4`.

**Not bounded here:** the realisability of the address observation at a
**hardware** channel (G1; the address trace is now measured, §5.1, but no
silicon cache, attribution or native placement is); the existence of a
sub-`2^192` algorithm for the inverse-range system, or of a sub-`2^128` one for
four 3-limb observations (G2); the caller population (G3); the allocation-size
channel and the caller's own `BN_bin2bn` (G4); the attribution of loads to
`kinv` (G5); the shipped release artefact (G6).

---

## 5. Cache-line realisability — the structural bound, and its measurement

> **Measured 2026-11-30.** The structural argument below is now confirmed at
> address-trace level on a release DSO built from `628cd343`; see §5.1 and
> `EFFECTIVE-ADDRESS.md`. The instrument is Valgrind Lackey (client addresses),
> not silicon cache, and no load-attribution result exists (G5).

The model's address channel is at **emitted effective address** granularity
(`LEAKAGE-MODEL.md` §2.2). A cache observer sees **lines**, not offsets. The
four classes issue their four loads at offsets `{0}`, `{0,8}`, `{0,8,16}`,
`{0,8,16,24}` from the magnitude base; all are inside the same 32-byte object.
`[inference]` from the source and the `Vec<Limb>` representation
(`src/bn/bignum.rs:92-99`), and assuming the usual 64-byte line and a 16-byte
aligned magnitude base:

| `base mod 64` | lines touched by `c = 1,2,3,4` | distinguishable classes |
|---|---|---|
| 0, 16, 32 | one line in every class | none (0 bits) |
| 48 | one, one, two, two | `c ≥ 3` vs `c ≤ 2` (1 bit) |

With 8-byte alignment the same calculation gives `b = 40` → `c = 4` only;
`b = 48` → `c ≥ 3`; `b = 56` → `c ≥ 2`; and `b = 0,8,…,32` → none. So at
cache-line granularity the alphabet collapses to **at most one bit**, and for
most placements to **zero**. A 32-byte-sector cache has the same structure.

Two consequences:

1. The model's prohibition remains a prohibition: the byte-granular address
   channel is in the model, and the observation exists at source level. The
   cache-line calculation is a statement about the *magnitude* of one
   out-of-model channel, not a permission.
2. §7.9's `NOT_RUN` is now sharper: the experiment has a falsifiable prediction.
   If a cache-line observer shows a difference for a non-straddling 16-byte
   aligned allocation, the prediction is wrong; if it shows none, the cache
   magnitude for this channel is zero. A byte-granular address trace (Intel PT
   or equivalent) is the instrument that could see the full 4-symbol alphabet;
   whether it is available in this venue is unverified.

The caller's **allocation size** for the `BIGNUM` magnitude also varies with the
class (a 1–3-limb `BN_bin2bn` result and a 4-limb result can land in different
allocator size classes). That is an allocation-channel observation made by the
caller's own construction, not by `stage_limbs`; it is named as G4 and is not
folded into this bound.

### 5.1 Measurement (2026-11-30)

One release DSO (`2ec587d7…`, build-id `9ec9249d…`, source `628cd343`), the
unmodified MRT harness, the same 20-class population, `K = 5`, Valgrind 3.19
Lackey `--trace-mem=yes`, region located positionally by external entries into
`ECDSA_do_sign_ex`/`ECDSA_SIG_free` (6 + 6 in every run). The staging copy that
consumes the caller's `kinv` executes four loads in every class; the measured
offsets from the magnitude base are:

| `kinv` limbs | offsets | `base mod 64` observed | 64-B lines | relative lines |
|---|---|---:|---:|---|
| 4 (`limbs`, `weight`, `digest`, `negctl`, `calib_0`) | (0,8,16,24) | 16 | 1 | {0} |
| 4 (`nonce_0`, `nonce_1`) | (0,8,16,24) | **48** | 2 | **{0,1}** |
| 4 (`nonce_2`) | (0,8,16,24) | 0 | 1 | {0} |
| 1 (`nonce_3`) | **(0,0,0,0)** | 0 | 1 | {0} |
| 3 (`nonce_4`) | **(0,8,16,0)** | 0 | 1 | {0} |

So: the limb-count class is present in the emitted addresses (the source-level
theory, confirmed), the 8-byte projection preserves it, and the 64-byte
projection gives **0 bits** at `base ≡ 0` (1, 3 and 4 limbs share one line) and
**1 bit** at `base ≡ 48` (three- and four-limb operands straddle, one- and
two-limb operands do not). Both placements occurred in the same matrix; the
measured short operands were at `base ≡ 0`, so the observed contrast between
`nonce_0` and `nonce_3`/`nonce_4` combines the alignment difference with the
shape difference, and the shape difference alone is the offset table above.
Three and four limbs are **not** separable at 64 bytes in the measured
placements. The 16-byte-aligned base assumed in §5 is not a guarantee: the
crate's `Vec<u64>` has alignment 8 and valgrind returned 8-aligned blocks for
the `r` staging here, so `a = 40` — the one placement that *would* separate three
from four limbs — is reachable, though it was not observed for `kinv`. Calibration (P-256 vs P-384) differs;
the negative control and a repeat run are identical. The raw cache-line sets of
the region differ across many pairs, but those differences are dominated by
heap-layout shifts from the caller's pre-region allocation sizes (G4); the only
subject-internal differing offsets are these four loads.

Not measured: silicon cache behaviour, the native allocator's placement
distribution, and whether an observer can attribute the operand's line among the
~103 touched per region (G5). The in-model verdict is unchanged — the
byte-granular effective address is in §2.2 and prohibited.

---

## 6. What would settle it empirically

None of the following was run in this batch. They are ordered by what they
would change.

### 6.1 Realisability of the observation (G1)

**Question.** At which physical channel, if any, do the four classes differ?
This is item 7.9's missing half.

**Status 2026-11-30: answered for the address trace** (§5.1,
`EFFECTIVE-ADDRESS.md`): the emitted effective addresses differ as the limb
count dictates, the 8-byte projection preserves the class, and the 64-byte
projection gives 0 or 1 bit by alignment. What remains of this design is the
hardware part — (b) `perf mem`/hardware cache counters and (c) a byte-granular
trace on silicon — plus the alignment control at each `base mod 64`, which was
observed opportunistically here (0, 16, 32, 48 all occurred; a short operand at
48 did not).

**Design.**

- Fix the key, message, and all public inputs. Construct `kinv` values in each
  class (e.g. random 32-, 96-, 160- and 224-bit values below `n`), with a
  matching `r` computed by the caller, and call `ECDSA_do_sign_ex`.
- Pin the magnitude allocation, or sweep the base offset mod 64, so the
  straddling prediction of section 5 can be tested.
- Measure, in order of increasing instrument strength: (a) `Flush+Reload` or
  `Prime+Probe` on the cache set(s) containing the magnitude; (b) `perf mem` /
  hardware cache counters; (c) a byte-granular address trace (Intel PT or the
  platform equivalent), if available.
- Controls: a **positive control** with two magnitudes in different lines (the
  instrument must fire); a **negative control** with the same class repeated
  (the instrument must stay quiet); an **alignment control** at each
  `base mod 64` value.

**Prediction from section 5.** At 64-byte-line granularity, no difference for a
non-straddling 16-byte aligned magnitude, and at most one bit for the
straddling placements. A cache-line experiment can therefore produce a
well-defined **negative** result for the common case.

**Cost and feasibility.** One small C/Rust harness, an allocator-grooming
routine, and one instrumented run; without a rebuild of the library this is a
few hours of engineering and one bounded command. The **address-trace** half was
done this way on 2026-11-30 (Valgrind Lackey, §5.1); what remains is the
**hardware** half (a cache counter or `perf mem` measurement, and a silicon
allocation-placement sweep), which this venue has not run.

**What it changes.** The *magnitude* and the residual-risk decision, not the
model's prohibition. A negative cache-line result makes the practical co-resident
risk lower; it does not make the source-level address channel disappear.

### 6.2 The caller population (G3)

**Question.** What is the distribution of `u_rep` for actual callers of
`ECDSA_do_sign_ex` / `ECDSA_sign_ex`? U is a claim about that population, and the
ABI cannot enforce it.

**Design.** Instrument a corpus of consumers that use the caller-supplied
inverse (not the `NULL` arm), record the normalised limb count and whether the
value is canonical, and report the class histogram. If no real consumer uses the
arm, the population is empty and U is vacuous for supported consumers; that is a
useful result, not a clearance, because the public ABI still admits the
adversarial case.

**Cost.** Depends entirely on obtaining consumers and their build/test
environments; not available in this venue. This is the gap that no amount of
cryptanalysis closes.

### 6.3 A solver for the inverse-range system (G2)

**Question.** Does a sequence of class observations plus `(r,s)` admit an
efficient key-recovery algorithm below direct enumeration?

**Design.** On synthetic keys:

1. generate `u_i` in controlled classes, compute `k_i = u_i⁻¹`, `r_i`, `s_i`;
2. **baseline / positive control:** implement the standard HNP lattice for the
   *counterfactual* interval-on-`k` model (`l = 64`) with a lattice library, and
   confirm it recovers `d` at `t ≈ 4–10`. This validates the harness and makes
   the "standard result" concrete;
3. **subject:** attempt the inverse-range system — a Coppersmith/bivariate
   formulation of `s_i − u_i m_i − u_i r_i d ≡ 0` with `u_i < 2^192`, or a
   meet-in-the-middle/intersection method — and record the smallest `t` at which
   it recovers `d`, or that it does not;
4. report the `(t, class, work)` curve, with the direct-enumeration
   `2^{64c}` line as the reference.

**Acceptance.** Either a measured `t*` for the inverse-range system, or a
proof/citation that no sub-`2^192` (and no sub-`2^128`) algorithm exists at
these parameters. An unsuccessful search is a valid negative result, not a
bound.

**Cost.** The HNP baseline is a few hundred lines plus a lattice library (if
present); the inverse-range solver is research-grade — the Coppersmith
multivariate bounds are not known to cover this shape, and it may not converge.
This is the step that could turn G2 from "unestablished" into "measured", and it
is the reason the item cannot honestly be moved past `BLOCKED` by analysis
alone.

### 6.4 What no experiment can change

No measurement can move the observation from `PROHIBITED_OPEN` to permitted
under `LEAKAGE-MODEL.md` §2.4: the class is a function of a `SECRET_DATA`
operand, and the population is caller-chosen. The only changes that remove the
obligation are source/ABI changes:

- **Design A** fixed-top `BIGNUM` storage, so the limb count is a public
  constant at the fixed-width boundary (`MECH01-DESIGN.md` §4.1);
- a new API accepting a fixed-width inverse (does not remove the existing ABI);
- a documented caller obligation with a refusal (a public-contract change).

The experiments change the *severity* and the *residual-risk decision*, not the
verdict.

---

## 7. Gap register

| id | gap | why it blocks a bound | what closes it |
|---|---|---|---|
| **G1** | realisability at a physical channel | **answered for the address trace (2026-11-30):** `stage_magnitude` reads offsets (0,8,16,24)/(0,8,16,0)/(0,0,0,0) for 4/3/1 limbs at equal instruction counts; 8-byte granularity keeps the alphabet; 64-byte granularity is 0 or 1 bit by `base mod 64`, both observed. Still open: **hardware** cache measurement, native allocator placement, and attribution (G5) | §6.1; `EFFECTIVE-ADDRESS.md`; `RESIDUALS-FINAL.md` §7.9 |
| **G2** | no computational threshold for the inverse-range system | the standard HNP result needs an affine constraint on `k`; the actual constraint is on `k⁻¹`; the nearest machinery (Coppersmith / small inverse) is for different shapes; only brute force (`2^{64c}`) and information-theoretic uniqueness (`Σ(4−c_i) ≥ 4`) are established | 6.3 |
| **G3** | no caller population | U is a premise about the caller's distribution, and the ABI cannot enforce it; §2.4's adversarial-population advantage is 1 | 6.2 |
| **G4** | the caller's allocation-size channel | the `BIGNUM` magnitude allocation may differ by class; it is the caller's `BN_bin2bn`, not `stage_limbs`, and is not in this bound | a separate allocation-channel analysis and measurement |
| **G5** | load attribution | the four classes are visible only if the observer can attribute the `kinv` loads among the adjacent `r`/`m` imports | a trace with instruction/operand attribution |
| **G6** | release-artefact identity | the analysis is source-level on `bb21ec29`; no release DSO of this candidate was measured (`RESIDUALS-FINAL.md` §7.8) | a SEAL rebuild bound to `S` |
| **G7** | non-canonical representatives | a class-4 representative can hide a residue below `2^224`; U as stated is about canonical inputs | a caller-population rule and a refusal or documented obligation |

Deferred is never pass (`AGENTS.md` §23 article 3). Every gap names the gate
that would close it.

---

## 8. Disposition

**Item 1 stays `BLOCKED`.**

The bounded statement that replaces the alphabet description is:

> Under the premise that the caller's inverse is uniform on `[1, n)`, the
> observation has a four-symbol alphabet (2 bits), carries `≈2^-58` bits of
> information about the inverse per call in expectation (64–192 bits
> conditional on the `2^-64`/`2^-128`/`2^-192` short events), and the aggregate
> over `t` signatures is `≤ t·2^-58` bits, so the induced key-search space loses
> 256 bits at `≈2^66` signatures. The best generic route under that premise is
> `≈2^128` signatures and work via a 2-limb inverse, which does not improve on
> the `2^128` generic discrete logarithm. The premise is not enforceable by the
> ABI. Without it, a 1-limb inverse gives one signature and `2^64` work, a
> 2-limb inverse `2^128`, a 3-limb inverse `2^192`, and four 3-limb observations
> reduce the expected candidate set to `≈1`, with no efficient inverse-range
> algorithm established.

It is not `ACCEPTED` because:

1. the only quantitative argument that makes the observation look harmless is
   conditional on U, and U is the caller's obligation at a public ABI that
   accepts an adversarially chosen operand;
2. the model's §2.4 advantage for an adversarial `P1` is `≈1` on one signature,
   independent of the `2^-58` average and of the 2-bit alphabet;
3. the `2^-64`/`2^-58` figures are above the model's `2^-128` threshold even
   under U, so the model does not admit the observation on probability grounds
   (`LEAKAGE-MODEL.md` §2.7);
4. severity itself is not established: G1 now has an address-trace answer but
   no hardware or load-attribution result, and G2/G3 are open.

**What would remove the obligation:** Design A fixed-top storage, a fixed-width
API, or a documented and refused caller obligation (the same three options as
`RESIDUALS-FINAL.md` item 1). **What would change its severity but not its
verdict:** the realisability measurement (G1 — done for the address trace in
§5.1; the hardware and attribution parts remain), the caller population (G3),
and the inverse-range solver study (G2).

---

## 9. References

Bibliographic only. **None of these was read in this venue for this document**;
the titles and venues are given so a reviewer can check them. The `t ≈ 256/l`
planning figure is the commonly stated consequence of the HGS/NS results
(items 2–3) and is a heuristic; it is not a theorem about the observation in
this document and it is not measured here.

1. D. Boneh and R. Venkatesan. *Hardness of computing the most significant bits
   of secret keys in Diffie–Hellman and related schemes.* CRYPTO 1996.
2. N. A. Howgrave-Graham and N. P. Smart. *Lattice attacks on digital signature
   schemes.* Designs, Codes and Cryptography 23(3):283–290, 2001.
3. P. Q. Nguyen and I. E. Shparlinski. *The insecurity of the digital signature
   algorithm with partially known nonces.* Journal of Cryptology
   15(3):151–176, 2002.
4. D. Coppersmith. *Small solutions to polynomial equations, and low exponent
   RSA vulnerabilities.* Journal of Cryptology 10(4):233–260, 1997.
5. D. Boneh and G. Durfee. *Cryptanalysis of RSA with private key d less than
   N^0.292.* IEEE Transactions on Information Theory 46(4):1339–1349, 2000.

Internal references: `LEAKAGE-MODEL.md` §2.1–§2.4, §2.7, §3.8–§3.10, §4, §7;
`RESIDUALS-FINAL.md` item 1, §7.8, §7.9, §9; `ADJUDICATION-1d3aac93.md` §15.5,
§16.9, §21.5; `MECH01-DESIGN.md` §4.1; source
`src/ec/ecdsa_ossl.rs:1075-1157`, `src/ec/p256/fixed_base.rs:935-975,
:1287-1291, :1486-1520`, `src/bn/bignum.rs:92-99`.
