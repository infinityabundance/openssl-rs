# REDC congruence — decomposed into named lemmas

Status: **DECOMPOSED**. The full-width REDC value congruence is not decided by
CBMC as one theorem, and the reason is measured: the single 64-bit modular
multiply identity `x·n0·m0 + x ≡ 0` produced **no verdict in 600 s**
(`P256-INVARIANTS.md` §3, rows I1a‴). This document treats that as a
**decomposition problem**, not a solver-budget problem. It names six lemmas,
closes each with the instrument fitted to it, and states exactly which step is a
theorem and which is an argument.

The result of the decomposition is that the per-limb identity and the masked
correction leave the solver's path entirely; the **only** width-sensitive
obligation that remains is the exact accounting of one 4-limb product, and that
is the one item to move to a proof assistant. As a witness that the decomposition
is logically complete, the **same algorithm at `B = 2^8`, `LIMBS = 2`** is proved
end-to-end — exact division, accounting, bound, congruence and canonical range —
in 6 s of CBMC (`04_redc_smallwidth_full.rs`, this worktree).

- Candidate source: `staging` = `960794f5fde118167e790e1d24fad8b984fd20e8`
  (`src/ec/p256.rs`: `mont_reduce_into` L724-770, `wide_mul_into` L623-633,
  `add_carry` L501-506, `sub_borrow` L488-493, `mask_barrier` L517-519,
  constants L128-192, `invert` L1473-1488).
- Tool: standalone Kani `0.68.0`, CBMC `6.11.0`, rustc
  `nightly-2026-08-21-x86_64-unknown-linux-gnu`. Digests verified with
  `sha256sum` on this venue:

  | binary | sha256 |
  |---|---|
  | `kani-driver` | `a0f84272664e45a6b9f1ad7671c2e20aa4523676fb57f5310c18b0a359278a6d` |
  | `cbmc` | `01ae2ae74a9dc5673631e42256f780393081650f4a22d6f4220566c0deb1643a` |
  | `kani-compiler` | `6edc7d6198e86ac2b84742662999f64a4ede56bb412b9532c03888c05ed13272` |

## 0. What kind of claim this is

Three kinds of claim appear below and are labelled every time:

- **Symbolic** — a polynomial/ring identity in `Z[x]`, decided by
  `forensics/tools/ring_identity.py`. It holds in every commutative ring, hence
  in `Z/2^64`; it is a proof about the *expression*, not a Kani query about the
  Rust function.
- **Kani at width** — a CBMC verdict over a harness that bit-blasts the named
  code. At production width (`Limb = u64`, `LIMBS = 4`) this is a proof about a
  **model of the Rust source at `960794f5`**.
- **Kani at model width** — a CBMC verdict over the *same algorithm* at
  `B = 2^8`, `LIMBS = 2`. It is a proof about a reduced-width model; it transfers
  to production width only through the structural argument named with it.

No verdict here is about the compiled object code; source↔binary correspondence
is FRC-4 and is `NOT_ESTABLISHED`. `mask_barrier` is the identity in the
harnesses (its value is its argument; its codegen effect is FRC-3/FRC-4 scope).

## 1. Notation and the algorithm

Let `B = 2^64`, `L = LIMBS = 4`, `R = B^L = 2^256`. For a limb array `x`,
`val(x) = Σ x[k]·B^k`. Let `M` be the modulus, `m0 = M mod B = M[0]`, and
`n0` the constant with **`n0·m0 ≡ −1 (mod B)`** (field `n0 = 1`, order
`n0 = 0xCCD1C8AAEE00BC4F`; both satisfy `n0·m0 = B−1` limb-wise, I6). Input
`T = val(t)` (`t` has `2L+1 = 9` limbs), and `A` denotes the post-loop value in
`t[L..2L]` (`val(t[4..9])`).

The reduction is (source L724-770):

```
for i in 0..L:
    u_i = t[i]·n0 mod B                       # fold coefficient
    carry = 0
    for j in 0..L:                            # add u_i·M·B^i to the accumulator
        v = u_i·M[j] + t[i+j] + carry
        t[i+j] = v mod B;  carry = v div B
    for k in i+L .. 2L+1:                     # propagate carry upward
        (t[k], carry) = add_carry(t[k], carry, 0)
for _ in 0..subtractions:  <masked conditional subtraction of M>   # L750-767
out = t[L..2L]
```

The quotient is `Q = Σ u_i·B^i` (the task writes this quotient as `m` in
"`T + m·M`"; this document uses `Q` to avoid colliding with the modulus).

## 2. Lemma map

| id | lemma | class | instrument | width |
|---|---|---|---|---|
| **L1** | per-limb identity: `u=(x·n0 mod B)` ⇒ `(u·m0 + x) mod B = 0` | **PROVED** | `ring_identity.py` (symbolic `Z[x]`) + integer divisibility | **all widths** |
| **L2a** | lane headroom: `u·M[j]+t+c ≤ B²−1`, carry `≤ B−1` | **PROVED** | Kani | `u64` (64) |
| **L2b** | `add_carry` exact, carry out ∈ {0,1} | **PROVED** | Kani | `u64` (64) |
| **L2c** | `sub_borrow` exact, borrow out ∈ {0,1} | **PROVED** | Kani | `u64` (64) |
| **L2d** | accounting `R·A = T + Q·M`, `Q < R` | **ARGUED** (induction) | — | production; **PROVED at `B=2^8,L=2`** (04) |
| **L3** | exact divisibility `R \| (T + Q·M)` | **ARGUED** (index generalisation) | L1 per-limb, all width | production; **PROVED at `B=2^8,L=2`, all T** (04) |
| **L4a** | bound `A < 2M` (and `A < 3M` for 512-bit `reduce`) | **ARGUED** (algebra) | Q<R, T<RM (+ M>2^255 for wide) | production; **PROVED at `B=2^8,L=2`** (04) |
| **L4b** | correction: `A<2M`/`A<3M` ⇒ `out<M`, `out≡A (mod M)` | **PROVED** | Kani | `u64` (64), both domains |
| **L5** | composition ⇒ `out ≡ T·R⁻¹ (mod M)`, `out < M` | **ARGUED** (assembly) | composes L1–L4, L4b, gcd | production; **PROVED at `B=2^8,L=2`** (04) |
| **L6a** | exponent is `n−2` (public constant) | **PROVED** | Kani + arithmetic | value/0-width |
| **L6b** | ladder computes `x^e` (schedule invariant) | **ARGUED** (1-step induction) | — | production; **PROVED at `B=2^8, M=31`** (07) |
| **L6c** | Fermat: `x^{n−1}=1` for prime `n`; `n` prime | **OPEN** | — | — |

`subtractions = 1` covers the product path (`T < R·M`); `= 2` covers the 512-bit
`reduce` (`T < R²`). L4b is proved for both (`A<2m` and `A<3m`).

## 3. The lemmas

### L1 — per-limb identity (PROVED, all widths)

**Hypothesis.** `n0·m0 ≡ −1 (mod B)`.

**Statement.** For every integer `x`, with `u = (x·n0) mod B`, the limb the code
writes at the fold's first lane is zero: `(u·m0 + x) mod B = 0`. This is exactly
`redc_zero_step(x, n0, m0)` in `01x_redc_arith.rs`.

**Proof, three steps.**
1. *Ring identity* (symbolic, `ring_identity.py`): `x·n0·m0 + x` and
   `x·(n0·m0 + 1)` expand to the same polynomial in `Z[x]`. It therefore holds in
   every commutative ring, in particular `Z/B`, where wrapping arithmetic *is*
   the ring operation. Concretely the tool decided
   `"x*18446744073709551615 + x" == "x*18446744073709551616"` (field, `n0·m0+1 =
   2^64`) and `"x*14758798090332847183*17562291160714782033 + x" ==
   "x*259198309244626767243276432436143063040"` (order).
2. *Divisibility* (exact integer arithmetic, `check_constants.py` class):
   `n0·m0 + 1` is a multiple of `B`. Field `n0·m0+1 = 2^64 = 1·B`; order
   `n0·m0+1 = 14051168499379697440·B`. Hence `x·(n0·m0+1) ≡ 0 (mod B)`.
3. *Truncation* (one line): `u ≡ x·n0 (mod B)`, so `u·m0 ≡ x·n0·m0 (mod B)`, and
   adding `x`, `u·m0 + x ≡ x·n0·m0 + x ≡ 0 (mod B)`. Therefore
   `(u·m0+x) mod B = 0`.

**Class covered.** Polynomial identities in `Z[x]` (the `+`, `−`, `·` fragment),
valid in `Z/B`; plus the integer divisibility of step 2 and the congruence
preservation of step 3. The truncation `u = x·n0 mod B` is *inside* the class
because reduction mod `B` commutes with ring multiplication.

**Class excluded — carries.** Anything containing a **carry** (the high lane
`v div B`), a comparison, a shift, a division, or a *different* limb. L1 says
only "the **low** limb written this step is zero"; the high lane (`carry`) is
outside the polynomial class and is the subject of L2. This is why L1 is
width-free and why CBMC's bit-blast of `n0·m0` was never needed: the identity is
decided symbolically, not queried.

### L2 — carry conservation

**L2a headroom (PROVED, Kani, width 64).** For all 64-bit `u, m_j, t, c`,
`u·m_j + t + c ≤ (B−1)² + 2(B−1) = B²−1 < 2^128`, so the exact sum fits `u128`
and the carry `v div B ≤ B−1` **is a limb** (no truncation). Harness
`05_redc_carry_domain.rs::carry_step_headroom_and_carry_is_a_limb`, `0 of 28
failed`; independently `03_mul_composition.rs::wide_mul_accumulator_has_headroom`,
`0 of 15 failed`.

**L2b, L2c exact add/sub (PROVED, Kani, width 64).** For `a,b: u64` and
`c ∈ {0,1}`, `add_carry` returns `(s, co)` with `co ∈ {0,1}` and `a+b+c = s +
co·B`; `sub_borrow` returns `(s, bo)` with `bo ∈ {0,1}` and `a = b + borrow + s −
bo·B`. Harnesses `add_carry_is_exact_single_bit`, `sub_borrow_is_exact_single_bit`.
These justify the carry-propagation loop as **exact upward addition**.

**L2d accounting (ARGUED at production width; PROVED at `B=2^8,L=2`).**
*Claim:* `R·A = T + Q·M`, with `0 ≤ Q < R`.
*Argument (induction over `i`).* Keep the invariant that after step `i` the
accumulator value is `V_i = T + (Σ_{k<i} u_k B^k)·M`. The inner loop adds
`u_i·M·B^i` lane by lane; by L2a every lane sum fits and the write
`t[i+j] = v mod B` with `carry = v div B` preserves the value; the propagation
loop is exact upward addition by L2b. Hence `V_{i+1} = V_i + u_i·M·B^i`. After
`L` steps, `V_L = T + Q·M`. The only extra assumption is that **no carry leaves
limb `2L`**: under `T < R·M` and `Q < R`, `V_i ≤ 2R·M < B^{2L+1}`, so it fits the
`2L+1` limbs and nothing is lost. The low `L` limbs being zero (L3) then gives
`V_L = R·A`.
*Machine witness:* `04_redc_smallwidth_full.rs::model_redc_accounting_is_exact`
proves the literal loop satisfies `R·A = T + Q·M`, `Q < R`, at `B=2^8, L=2`
(4/4, `0 of 62 failed`). The lift to `L=4` is the structural claim that the same
lane/`carry` bookkeeping holds for four limbs; it is *not* machine-checked at
width because every instantiation is a 4-limb symbolic product.

### L3 — exact divisibility (ARGUED at production width; PROVED at model width, all T)

*Claim:* `R | (T + Q·M)` — i.e. `t[0]=t[1]=t[2]=t[3]=0` after the loop.
*Induction and what is assumed at each step.* Maintain "limbs `0..i−1` are zero"
at the start of step `i` (base: nothing).
1. Limb `i` of the accumulator is `x = t[i]`. The fold computes `u_i = x·n0 mod B`,
   then its **`j=0` lane** writes `t[i] = (u_i·M[0] + x + 0) mod B`, which is `0`
   by **L1** applied to this `x`.
2. The remaining lanes write `t[i+j]` for `j ≥ 1` (indices `> i`); the propagation
   loop writes `t[k]` for `k ∈ [i+L, 2L]` (indices `> i`, by L2b exact upward
   addition). Nothing at index `≤ i` is written again.
3. Hence after step `i`, limbs `0..i` are zero and limbs `< i` were already zero,
   so `0..i` are zero. After `L` steps, `0..L−1` are zero.
*Assumptions.* (a) the lane `j=0` write is exactly L1's expression — a source
fact about the loop; (b) the write/carry index ranges are upward — a source
index fact; (c) no value overflow is needed for the *zeroing* itself, so L3 holds
for **every** `T` (the overflow assumption of L2d is only for reading `V_L` as an
integer).
*Machine witness:* `04_...::model_redc_zeroes_low_limbs` proves low-limb zeroing
for **all** `T` at `B=2^8, L=2`. The lift to `L=4` is the same index
generalisation as L2d. Because the per-limb content is L1 (all widths) and the
composition is a finite index argument, no full-width multiply is on this path.

### L4 — result bound, and the conditional correction

**L4a bound (ARGUED at width; PROVED at model width).** `Q < R` (L2d) and
`T < R·M` give `T + Q·M < 2R·M`, hence `A = (T+Q·M)/R < 2M`. For the 512-bit
`reduce` (`subtractions = 2`, `T < R²`): `A < (R² + R·M)/R = R + M < 3M`, using
`M > 2^255` (PROVED for both moduli, I6/`check_constants.py`) so `R = 2^256 < 2M`.
Harness `04_...::model_redc_result_below_twice_modulus` proves `A < 2M` at model
width.

**L4b correction (PROVED, Kani, width 64).** Given `A<2M` (k=1) or `A<3M` (k=2),
the masked loop leaves `out < M` and `out ≡ A (mod M)` as the exact five-limb
disjunction `A ∈ {out, out+M[, out+2M]}` — `01c_redc_correction.rs`, `0 of 226
failed`, both domains (`field_*` and `order_*`, k=1 and k=2).

**How L4a and L4b compose.** L4a supplies the *range precondition* L4b consumes:
`T < R·M ⇒ A < 2M`, which is exactly `subtractions = 1`'s domain; `T < R² ⇒ A <
3M`, exactly `subtractions = 2`'s. The correction is a theorem about its domain;
the bound is the argument that the domain is entered.

### L5 — composition to the congruence and the canonical range

**Claim.** `out ≡ T·R⁻¹ (mod M)` and `out < M`.

**Assembly.**
1. `R·A = T + Q·M` (L2d) ⇒ `R·A ≡ T (mod M)`.
2. `out ≡ A (mod M)` and `out < M` (L4b).
3. Therefore `R·out ≡ R·A ≡ T (mod M)`.
4. `gcd(R, M) = 1` because `M` is odd (PROVED for both moduli: `M[0]` odd, I6 /
   `check_constants.py`), so `R` is invertible mod `M`; multiply by `R⁻¹`:
   `out ≡ T·R⁻¹ (mod M)`.

**Which step is a theorem, which an argument.**
- *Theorems (machine-checked or symbolic):* L1 (all width), L2a/L2b/L2c (width
  64), L4b (width 64), `gcd(R,M)=1` (width 64 / arithmetic). Step 3 and step 4
  are elementary modular arithmetic; they are not separately machine-checked.
- *Arguments:* L2d accounting induction, L3 index generalisation, L4a bound.
- *Model witness:* `04_...::model_redc_value_congruence` proves the entire
  assembly at `B=2^8, L=2`: `out < M`, `(out·R) mod M = T mod M`, and
  `out = T·R⁻¹ mod M` against an explicit inverse constant (`0 of 62 failed`,
  the same run).

So L5 is **ARGUED at production width** — it is the assembly of three proved
lemmas around two argued inductions — and **PROVED at model width**. It is *not*
OPEN in the sense of missing an idea; what is missing at width is machine
establishment of the two inductions, both of which reduce to the same 4-limb
product accounting.

### L6 — Fermat inversion (the 256-step ladder)

`invert` (L1473-1488) computes `self^(n−2)` by fixed-width MSB-first
square-and-multiply over the **public compile-time constant** `ORDER_MINUS_2`.
`sqr`/`mul` are `wide_mul_into` + `mont_reduce_into` (i.e. L5's REDC).

**What composition of the same lemmas would be needed.**
1. **L5 at width** — each `sqr`/`mul` is a correct Montgomery multiply, so
   `mont_mul(enc(a), enc(b)) = enc(a·b)` for reduced residues.
2. **L6b ladder invariant** — after processing the processed prefix of `n−2`,
   `result = enc(x^{prefix})`; each step squares (and conditionally multiplies by
   `enc(x)`), preserving the invariant by (1). This is a **one-step induction**,
   the same shape as L2d/L3: prove the step once, and the 256 iterations follow.
3. **L6c Fermat** — for `n` prime and `x ≢ 0`, `x^{n−1} ≡ 1 (mod n)`, hence
   `x^{n−2} ≡ x⁻¹`. This is a number-theoretic theorem, and it needs `n` **prime**
   — which `check_constants.py` establishes only as **probable** (Miller–Rabin,
   bases 2,3,5,7,11), not proved.

**Does the public-exponent schedule let the ladder be argued structurally? Yes.**
`ORDER_MINUS_2` is a fixed public constant (L6a, PROVED = `n−2`, I6/I4a). The
loop runs exactly 256 iterations and branches on a bit of that constant, so the
control flow is data-independent and the exponent is not secret; the *value*
correctness is the one-step induction (2), which is parametric in a correct
multiply. The 256 steps therefore do **not** multiply the solver cost — they are
one symbolic induction. The only genuinely unproved inputs are L5 at width and
L6c. (The timing constancy of the schedule is a separate claim, FRC-3; it is not
made here.)

**Machine witness (schedule only).** `07_fermat_ladder_model.rs` proves, at
`B=2^8`, `M=31`: the MSB-first ladder equals the *definition* `x^e` for `e<16`,
and equals an independent **LSB-first** schedule for all `e ∈ 0..=255` (`0 of 13
failed`, 2 harnesses). This is a model of the *schedule*, with a correct
`mulmod` supplied; it does not model the Montgomery domain.

**Class.** L6b **ARGUED** (one-step induction), **PROVED** at model width; L6a
**PROVED**; L6c **OPEN**.

## 4. The decomposition composes — model-width end-to-end result

`04_redc_smallwidth_full.rs` runs the **literal loop** at `B = 2^8`, `LIMBS = 2`,
`M = 31`, `N0 = 33` (`33·31 = 1023 = 4·256 − 1 ≡ −1 mod 256`), with `T` and
`A` tracked as exact integers in `u64`:

| harness | lemma | verdict |
|---|---|---|
| `model_redc_zeroes_low_limbs` | L3 (all `T`) | **SUCCESSFUL** |
| `model_redc_accounting_is_exact` | L2d | **SUCCESSFUL** |
| `model_redc_result_below_twice_modulus` | L4a | **SUCCESSFUL** |
| `model_redc_value_congruence` | L5 (canonical + congruence) | **SUCCESSFUL** |

`Complete - 4 successfully verified harnesses, 0 failures, 4 total` (the final
harness, `model_redc_value_congruence`, reported `0 of 62 failed` on its own
checks); wall **6 s**, cgroup peak **367,456,256 B**. The negative controls
`04x_redc_smallwidth_mutants.rs` all fail as required — wrong `N0` breaks
zeroing, skipping the correction breaks `out<M`, forcing a subtraction underflows
— `Complete - 0 successfully verified harnesses, 3 failures, 3 total`, exit 1,
0 s (the shown harness reported `1 of 60 failed`).

This is the key point of the review, made concrete: the *same* algorithm's full
congruence is decidable as soon as the bit-width no longer forces CBMC to
bit-blast a 64×64 multiply. The production-width timeout is therefore a statement
about the **width of the multiply**, not about the correctness argument.

## 5. Composition graph

```mermaid
graph TD
    L1[L1 per-limb identity<br/>PROVED symbolic, all width]
    L2a[L2a headroom<br/>PROVED Kani u64]
    L2b[L2b add_carry exact<br/>PROVED Kani u64]
    L2c[L2c sub_borrow exact<br/>PROVED Kani u64]
    L2d[L2d accounting R·A=T+Q·M<br/>ARGUED / model PROVED]
    L3[L3 exact divisibility R divides T+Q·M<br/>ARGUED / model PROVED]
    L4a[L4a bound A below 2M and 3M<br/>ARGUED / model PROVED]
    L4b[L4b correction out below M, out ≡ A<br/>PROVED Kani u64]
    gcd[gcd R,M = 1<br/>PROVED M odd]
    L5[L5 out ≡ T·R⁻¹ mod M, out below M<br/>ARGUED / model PROVED]
    L6a[L6a exponent = n−2<br/>PROVED]
    L6b[L6b ladder invariant<br/>ARGUED / model PROVED]
    L6c[L6c Fermat + n prime<br/>OPEN]
    L1 --> L3
    L2a --> L2d
    L2b --> L2d
    L2c --> L2d
    L2d --> L3
    L2d --> L4a
    L3 --> L4a
    L4a --> L4b
    L3 --> L5
    L2d --> L5
    L4b --> L5
    gcd --> L5
    L5 --> L6b
    L6a --> L6b
    L6b --> L6c
```

## 6. What remains open, and what closes it

| open item | why it is open here | what would close it |
|---|---|---|
| L2d + L3 at width 64 as one machine theorem (the `R·A = T + Q·M` accounting over 4 limbs) | every instantiation is a 4-limb symbolic product; CBMC times out on **one** 64-bit modular multiply (600 s, no verdict) | a proof assistant (Lean/Coq/F*/Isabelle) with integer + `Z/2^64` tactics over the extracted function, an exact-integer loop invariant, and a refinement link; **or** a non-bit-blasting SMT encoding of modular multiply; **or** a verified bignum (fiat-crypto style) refined to `src/ec/p256.rs`. **Not** by raising the Kani timeout. |
| L6c Fermat at width | needs L5 at width, a *proof* that `n` is prime (Miller–Rabin is only probable), and `x^{n−1}=1` for prime `n` | the same assistant, with a primality proof and Fermat's little theorem; or a verified finite-field library refined to the source |
| any verdict → the shipped DSO | source-level only | FRC-4 object-code correspondence (translation validation / machine-code proof) |

**What the decomposition already removes from the solver's path.** L1 (the
per-limb identity that was the named 600 s timeout) is now a symbolic identity
with no CBMC query. L4b (the correction) is Kani-fast at width. L2a/L2b/L2c are
Kani-fast at width. The single residual width-sensitive obligation is L2d/L3 —
one 4-limb exact-integer accounting — and that is the one item an assistant must
take. This is the decomposition the review asked for: one hard step, isolated,
instead of the full congruence posed as one bit-blasted theorem.

## 7. Reproduction

All runs use `evidence/frc/p256-harnesses/run.sh` inside a fresh memory-capped
court. `available` was **24 GiB** immediately before each run, so the operative
§24.4 cap was `min(4g, 24−8g) = 4g`; one heavy command at a time (the two other
`openssl-rs-*` containers were idle at `0.00%` CPU; `/proc/pressure/io` ≈ 0).

```sh
COURT='docker run --rm --memory=4g --memory-swap=4g --cpus=4 --pids-limit=2048 \
  -e KANI_TIMEOUT=420 \
  -v /tmp/kani-dl:/kani:ro -v /tmp/kanienv:/kanienv:ro \
  -v /home/user/.rustup/toolchains/nightly-2026-08-21-x86_64-unknown-linux-gnu:/home/user/.rustup/toolchains/nightly-2026-08-21-x86_64-unknown-linux-gnu:ro \
  -v /home/user/.cargo:/home/user/.cargo:ro -v /home/user/openssl-rs:/work -w /work \
  openssl-rs-court:1 sh evidence/frc/p256-harnesses/run.sh'

$COURT evidence/frc/p256-harnesses/04_redc_smallwidth_full.rs     # 4/4 harnesses
$COURT evidence/frc/p256-harnesses/05_redc_carry_domain.rs        # 3/3 harnesses
$COURT evidence/frc/p256-harnesses/07_fermat_ladder_model.rs      # 2/2 harnesses
# negative controls (must FAIL, exit 1):
$COURT evidence/frc/p256-harnesses/04x_redc_smallwidth_mutants.rs # 3/3 FAILED
# symbolic L1 (host arithmetic, no CBMC):
python3 forensics/tools/ring_identity.py "x*18446744073709551615 + x" "x*18446744073709551616"
python3 forensics/tools/ring_identity.py "x*14758798090332847183*17562291160714782033 + x" "x*259198309244626767243276432436143063040"
```

| run | verdict | wall | cgroup peak |
|---|---|---|---|
| `04_redc_smallwidth_full.rs` | 4/4 harnesses, 0 failures | 6 s | 367,456,256 B |
| `04x_redc_smallwidth_mutants.rs` | 3/3 **FAILED** (required), exit 1 | 0 s | 56,807,424 B |
| `05_redc_carry_domain.rs` | 3/3 harnesses, 0 failures | 40 s | 63,823,872 B |
| `07_fermat_ladder_model.rs` | 2/2 harnesses, 0 failures | 27 s | 32,870,400 B |

`--ulimit data=…` is refused by this host's runC (as recorded in
`P256-INVARIANTS.md` §2); the cgroup memory cap is the operative bound.

## 8. Harness identities (sha256, this worktree, staging `960794f5`)

| file | sha256 |
|---|---|
| `04_redc_smallwidth_full.rs` | `5b8521c86b5fa1cf1fe266587a39804894d8fe8ea8a6c1801320cda02dbfdf10` |
| `04x_redc_smallwidth_mutants.rs` | `4701a95237dbffcbde2c8183902a8bc6dbd975486a16c5c852e7531f3a451007` |
| `05_redc_carry_domain.rs` | `e77e390b0f281e72d426af0a72a4a311f3d82646b3ac764d3e06eaaa6b957bc1` |
| `07_fermat_ladder_model.rs` | `a01fe775ee024f3cad1e8bd4cb1138536af6e4f6a03a98b6a36407ddc1a29e24` |

## 9. What this does and does not upgrade

- It does **not** upgrade FRC-1 to DONE: the production-width value congruence
  and L6 are still `ARGUED`/`OPEN`, and no verdict names the shipped DSO.
- It **does** replace "the per-limb identity has no verdict in 600 s" with a
  proved symbolic lemma (L1), and it records the small-width end-to-end proof as
  the witness that the decomposition is complete in logic.
- The production residual is now one named obligation (L2d/L3 accounting of one
  4-limb product), not the whole congruence.
