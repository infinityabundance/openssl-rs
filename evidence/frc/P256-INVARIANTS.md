# P-256 arithmetic invariants — machine-proof attempt (Kani 0.68.0 / CBMC 6.11.0)

Status: **PARTIAL**. Three invariants are machine-checked (add/sub, the REDC
correction, and the wide-multiply accumulator headroom), four structural
properties are machine-checked, and the REDC *exact-division* step is decided as a
polynomial identity. The full-width REDC **value** congruence, the full
multiply-product exactness, the full 512-bit reduction bound and the Fermat
inversion are **not** machine-checked: they are infeasible for CBMC at this
width, and the reason is measured, not asserted. Nothing below upgrades
FRC-0/FRC-1 beyond what was proved.

- Candidate source: `staging` = `d0a1c551119bb1221dafe37aabae77624fef2a70`
  (`src/ec/p256.rs`).
- Tool: standalone Kani `0.68.0`, CBMC `6.11.0`, rustc
  `nightly-2026-08-21-x86_64-unknown-linux-gnu`. Digests (verified with
  `sha256sum`):

  | binary | sha256 |
  |---|---|
  | `kani-driver` | `a0f84272664e45a6b9f1ad7671c2e20aa4523676fb57f5310c18b0a359278a6d` |
  | `cbmc` | `01ae2ae74a9dc5673631e42256f780393081650f4a22d6f4220566c0deb1643a` |
  | `kani-compiler` | `6edc7d6198e86ac2b84742662999f64a4ede56bb412b9532c03888c05ed13272` |

  `cargo kani` is broken on this venue (spawns an embedded
  `/home/runner/.../cargo`); every result below uses standalone
  `kani-driver <file>` via `evidence/frc/p256-harnesses/run.sh`.

## 0. What kind of claim this is

Every `PROVED` in the Kani rows is **a proof about a model of the Rust source at
`d0a1c551`**, under a tool that bit-blasts the control flow and compares exact
bitvectors. It is **not** a proof about the compiled object code; source↔binary
correspondence is FRC-4 and is `NOT_ESTABLISHED` here. The `PROVED` in the
`ring_identity.py` rows is a proof about a **polynomial extracted from the source
statement**, valid in every commutative ring (hence in `Z/2^64`); it is not a Kani
proof about the Rust function. Both kinds are labelled where they appear.

`mask_barrier` (`core::hint::black_box`) is replaced by the identity in the
harnesses. `black_box` is an optimisation barrier whose value-level result is its
argument; replacing it leaves the *value* function unchanged. Its effect on
generated code (whether the barrier actually survives optimisation) is FRC-3/FRC-4
scope and is not claimed here.

## 1. The invariants, stated concretely

Let `Limb = u64`, `LIMBS = 4`, `R = 2^256`, and for a limb array `x`,
`val(x) = Σ x[i]·2^(64i)`. Let `m` be a modulus, `m0 = m[0]`, and
`n0 = -m0^-1 (mod 2^64)`. Montgomery encoding is `enc(x) = x·R mod m`.

**I1 — `mont_reduce_into` (REDC).** For `T = val(t)` with `T < R·m`, the call
`mont_reduce_into(out, &mut t, m, n0, 1)` produces `out` with
`val(out) ≡ T·R^-1 (mod m)` and `val(out) < m`, and the division is exact:
the accumulator's low four limbs become zero.

**I2 — `P256Scalar::add` / `sub`.** For `a, b < m`,
`val(add(a,b)) = (val(a)+val(b)) mod m` and
`val(sub(a,b)) = (val(a)-val(b)) mod m`; each is reduced (`< m`), and the masked
correction is taken **exactly** when the mathematical condition holds
(`a+b ≥ m` for add, `a < b` for sub).

**I3 — `P256Scalar::mul` composition.** `mul` is `wide_mul_into` (the schoolbook
product into a 9-limb accumulator) followed by `mont_reduce_into(.., 1)`. The
composition is correct if (i) `wide_mul_into` yields the exact 8-limb product and
(ii) REDC is correct (I1). The step at which an accumulator overflow would appear
is the inner `u128` accumulation
`v = (a[i] as u128)·(b[j] as u128) + t[i+j] + carry`.

**I4 — `P256Scalar::invert`.** For `x ≢ 0 (mod n)`, `val(x·invert(x)) ≡ 1 (mod n)`.
The implementation is Fermat: `x^(n-2)` over a public, compile-time exponent.

**I5 — `reduce_wide`.** For any 512-bit `W`, `Mont::reduce` with
`subtractions = 2` produces `W·R^-1 mod n` (or mod p for the field kernel),
canonically reduced.

**I6 — domain separation.** The scalar kernel carries the order's constants
`(n, n0(n), R² mod n, n−2)`; the field kernel carries
`(p, n0(p), R² mod p)`; the two are distinct.

## 2. Venue and memory (§6.1 / §24.4)

Every run is inside a fresh `docker run` of `openssl-rs-court:1` with
`--memory`/`--memory-swap` equal to the §24.4 cap, `--cpus=4`, `--pids-limit=2048`,
the Kani tree mounted read-only, and one heavy command at a time (`docker ps`
checked; the two other `openssl-rs-*` containers were idle at `0.00%` CPU).

- `available` was 11 GiB at the fast runs → cap `min(4g, 11−8g) = 3g`.
- `available` was 10 GiB at later runs → cap `min(4g, 10−8g) = 2g`; those used 2g.
- **Recorded miscalibration:** the 600 s single-step run measured `available = 10`
  and was launched at 3g (1g above the derived 2g cap). Its observed cgroup peak
  was under 0.24 GiB and no OOM occurred; the cap was corrected to 2g for every
  subsequent run. This is a deviation, recorded rather than hidden.
- `--ulimit data=…:…` is **refused** by this host's runC (`error adding seccomp
  filter rule … cannot allocate memory`), so these runs were bounded by the
  cgroup memory cap only, not by `RLIMIT_DATA`. The cgroup cap is the operative
  bound; the per-process `RLIMIT_DATA` half of §6.1 could not be applied here.
- Observed cgroup peaks: I2 `214,413,312 B`; I3 `58,056,704 B`; I1c
  `236,167,168 B`; I6 `151,359,488 B`; mutants `103,186,432 B`. All well under
  the 2–3 GiB caps.

## 3. Results

`COURT` below abbreviates:

```sh
COURT='docker run --rm --memory=2g --memory-swap=2g --cpus=4 --pids-limit=2048 \
  -v /tmp/kani-dl:/kani:ro -v /tmp/kanienv:/kanienv:ro \
  -v /home/user/.rustup/toolchains/nightly-2026-08-21-x86_64-unknown-linux-gnu:/home/user/.rustup/toolchains/nightly-2026-08-21-x86_64-unknown-linux-gnu:ro \
  -v /home/user/.cargo:/home/user/.cargo:ro -v "$PWD":/work -w /work \
  openssl-rs-court:1 sh evidence/frc/p256-harnesses/run.sh'
```

| # | claim | artefact / harness | key flags | unwind | verdict | wall | peak |
|---|---|---|---|---|---|---|---|
| I6 | field and order moduli differ; each N0 negates its own low limb; both odd and >2^255; R² differ; `ORDER_MINUS_2 = n−2` | `06_domain_separation.rs` (4 harnesses) | — | default | **PROVED** (4/4) | 0 s | 151 MB |
| I2 | add/sub are modular and the correction is taken exactly when needed, for **symbolic** `m`, `a<m`, `b<m` | `02_add_sub.rs` (2 harnesses) | `--unwind 8` | 8 | **PROVED** (2/2, `0 of 211 failed`, 4 unreachable) | 15 s | 214 MB |
| I3 | wide-multiply `u128` accumulator never overflows | `03_mul_composition.rs` | — | default | **PROVED** (`0 of 15 failed`) | 29 s | 58 MB |
| I1c | REDC correction: `out<m` and `A ≡ out (mod m)`, k=1 with `A<2m`, k=2 with `A<3m`, both domains | `01c_redc_correction.rs` (4 harnesses) | `--unwind 10/12` | 10,12 | **PROVED** (4/4, `0 of 226 failed`, 1 unreachable) | 9 s | 236 MB |
| I1a′ | REDC exact division, **per-limb step**, all `x` | `ring_identity.py` | — | n/a | **PROVED** (polynomial) | <1 s | n/a |
| I1a | REDC exact division, **literal production function**, symbolic 9-limb `t` | `01_mont_reduce_into.rs --harness field_redc_low_limbs_are_zero` | `--no-memory-safety-checks --no-unwinding-checks` | 14 | **TIMEOUT** (no verdict) | ≥600 s (killed at 700) | n/a |
| I1a″ | same, **transcribed loop** (slice iteration → index loop) | `01x_redc_arith.rs --harness order_redc_loop_zeroes_low_limbs` | — | 10 | **TIMEOUT** | ≥340 s (killed at 400) | n/a |
| I1a‴ | the single `x·n0·m0 + x ≡ 0` step, all `x` | `01x_redc_arith.rs --harness field_redc_step_zeroes_limb` | `--no-memory-safety-checks --no-unwinding-checks` | n/a | **TIMEOUT** | ≥600 s (killed at 700) | n/a |
| I1b | REDC result `< m` for `T < R·m` | `01_mont_reduce_into.rs` (2 harnesses) | — | 14 | **NOT_ATTEMPTED** (no separate run; the bound needs the same 4-limb products as I1a‴, which time out) | — | — |
| I1* | full REDC value congruence `out ≡ T·R^-1 (mod m)` as one theorem | — | — | — | **INFEASIBLE** | — | — |
| I3′ | `wide_mul_into` exact 8-limb product | — | — | — | **INFEASIBLE** | — | — |
| I4a | Fermat exponent is `n−2` (structural) | `06_domain_separation.rs --harness scalar_exponent_is_order_minus_two` | — | default | **PROVED** | 0 s | 151 MB |
| I4 | `x·x^-1 ≡ 1 (mod n)` | — | — | — | **INFEASIBLE** | — | — |
| I5a | zeroing for the 512-bit `reduce` | same polynomial identity as I1a′ (independent of `subtractions`) | — | n/a | **PROVED** (zeroing only) | <1 s | n/a |
| I5b | correction for the 512-bit `reduce`, `A<3m` | `01c_redc_correction.rs` k=2 harnesses | `--unwind 12` | 12 | **PROVED** | (9 s total) | 236 MB |
| I5 | `reduce_wide` full 512-bit value correctness | — | — | — | **INFEASIBLE** | — | — |
| — | negative controls | `mutants.rs` (3 mutants) | — | — | **3/3 FAILED as required** | 2 s | 103 MB |
| — | constants (p, n, N0, R², n−2, primality) | `check_constants.py` | — | — | **17/17 PASS** (arithmetic) | <1 s | n/a |

## 4. What each result establishes — and does not

### I6 — PROVED (Kani + arithmetic)
`06_domain_separation.rs` proves, with no symbolic inputs, that
`FIELD_MODULUS ≠ ORDER_MODULUS`, that `p0·FIELD_N0 = n0·ORDER_N0 = 2^64−1`, that
both moduli are odd and above `2^255`, that the `R²` constants differ, and that
`ORDER_MINUS_2 = ORDER_MODULUS − 2` (limb-wise with borrow). `check_constants.py`
additionally establishes, by big-integer arithmetic, that `FIELD_MODULUS` is
exactly `2^256−2^224+2^192+2^96−1`, that `ORDER_MODULUS` is the published order,
that each `R²` is `2^512 mod m`, and that both are probable primes (Miller–Rabin,
bases 2,3,5,7,11 — **probable**, not a primality proof).
*Does not establish:* that `Mont<OrderDomain>` is the type `P256Scalar` instantiates
(that is a source fact at `d0a1c551` L1365-1367, recorded by inspection, not by
the harness), nor that the field kernel cannot be called with the order's
constants through a generic path (that is a type/API question, outside this
harness).

### I2 — PROVED (Kani)
Each function is proved over **all** `a, b, m` with `a<m` and `b<m` — stronger
than the production call, which fixes `m` to `p` or `n`. The specification is an
independent 5-limb exact-integer reference: the expected result is computed from
the mathematical condition (`a+b ≥ m`, `a<b`), not from the function's borrow
chain, so the equality of `out` to it checks *both* modular correctness *and* that
the masked correction fires exactly when the condition holds. `out<m` is checked
separately.
*Does not establish:* constant-time execution of the mask (the `black_box` barrier
is removed here); the value is correct, the timing is FRC-3.

### I3 — PROVED (headroom only)
The inner accumulation is proved to fit `u128` for all 64-bit `a,b,t,carry`:
`(2^64−1)^2 + 2(2^64−1) = 2^128−1`. This is FRC-11's `mul_add_carry` bound
instantiated as the `wide_mul_into` step, and it is exactly where a composition
overflow would surface.
*Does not establish:* that `wide_mul_into` computes the exact product for all
`a,b` (that needs sixteen symbolic 64-bit multiplies and is infeasible, §5), nor
the Montgomery composition, which reduces to I1.

### I1 — PARTIAL, decomposed
Three links:
1. **Exact division (I1a′), PROVED as a polynomial identity.** The per-limb step
   after folding `u = x·n0` is `low64(u·m0 + x)`. In `Z/2^64`, `low64` is the
   identity on the ring element, so the step is `x·n0·m0 + x = x·(n0·m0+1)`. For
   the field, `x·(2^64−1) + x = x·2^64`, decided by
   `ring_identity.py "x*18446744073709551615 + x" "x*18446744073709551616"` →
   equal as polynomials over `Z`, hence zero in `Z/2^64`. For the order,
   `ring_identity.py "x*14758798090332847183*17562291160714782033 + x"
   "x*259198309244626767243276432436143063040"` → equal, and that coefficient is
   divisible by `2^64` (checked: `n0·m0+1 = 14051168499379697440·2^64`), hence
   zero in `Z/2^64`.
   *Composition to all four limbs* — that after step `i` limb `i` is zero and no
   later step rewrites it — is an **index argument by inspection**: step `i`
   writes `t[i..i+4]` and its carry loop writes `t[i+4..9]`, so `t[i]` is written
   last by step `i`. That composition is not machine-checked.
2. **Accounting** — that step `i` adds `u_i·m·2^(64i)` to the accumulated integer,
   so after the loop `A = (T + Q·m)/R` with `Q = Σ u_i·2^(64i) < 2^256` — is an
   algebraic inspection of the same loop, **not** machine-checked.
3. **Correction (I1c), PROVED.** Given the post-loop five-limb `A` with
   `A<2m` (k=1) or `A<3m` (k=2), the production masked-subtraction loop leaves
   `out<m` and `out ≡ A (mod m)` (as an exact 5-limb disjunction
   `A ∈ {out, out+m[, out+2m]}`), in both domains. This is add/sub only and
   proves in 9 s.
   The *range* assumptions `A<2m` / `A<3m` are the bound I1b, which follows from
   the accounting (link 2: `T<R·m`, `Q<R` ⇒ `A<2m`) but is not machine-checked.

So the exactness is decided at the step by polynomial normalisation and at the
correction by Kani, while the two links that glue them (index composition,
accounting) are reasoned by inspection. The **single-theorem** value congruence is
not machine-checked.

### I4 — INFEASIBLE
`invert` performs 256 squarings plus one conditional multiply per set bit of
`n−2` (≈128 more), each a 4-limb Montgomery multiply (sixteen symbolic 64-bit
multiplies). That is ≳ 6·10³ symbolic multiplies. The measured baseline is that
**one** 64-bit modular-multiply identity does not close in 600 s (§5), so this is
infeasible by a wide margin, not merely expensive. The structural part that *is*
proved is that the exponent equals `n−2` (I6) — hence the schedule is a public
constant and the branches reveal nothing about `x` (a source-level timing
statement, not a constant-time measurement).

### I5 — PARTIAL
`reduce_wide` is the same REDC loop with `subtractions = 2` over a 512-bit input.
The zeroing (I5a) is the same polynomial identity and does not depend on
`subtractions`. The correction for `A<3m` (I5b) is proved. What is not proved is
the bound `A<3m` from `T<2^512` (the level argument `A < (R² + R·m)/R = R + m <
3m`, using `m>2^255`), and the full value congruence; both inherit I1's
infeasibility.

## 5. Method: which technique closed which invariant

| technique | what it closed | why it worked / failed |
|---|---|---|
| Kani over adds/subs only | I2, I1c, I6 | no symbolic multiplication; CBMC decides borrow chains in seconds |
| Kani over one `u128` *bound* | I3 headroom | a range fact on one product, not a modular identity; decided in 29 s |
| Polynomial normalisation (`ring_identity.py`) | I1a′ step | the step is an identity in `Z/2^64`; normalising over `Z` decides it completely for the polynomial class |
| Kani over a 64-bit modular multiply identity | — | **TIMEOUT ≥600 s**; this is the wall all full-width value claims hit. It reproduces FRC-1's finding (`mont_n0` u16/u64 timeouts): CBMC bit-blasts the multiplier instead of reasoning about it |
| Kani over 4-limb symbolic products | — | **TIMEOUT**; strictly harder than the single multiply |

The negative controls confirm the positive harnesses are not vacuous: with the
add correction made unconditional, with REDC forced never to subtract, and with
the order domain given the field's `N0`, Kani reports `VERIFICATION FAILED` at
the exact assertions (`mutants.rs`, 3/3 failed; 2 s).

## 6. What remains infeasible, and what would close it

| gap | why infeasible here | what would close it |
|---|---|---|
| I1 exact division as *one* machine-checked theorem about the Rust function | the step is a 64-bit modular multiply identity; ≥600 s, no verdict | a proof assistant with integer/`Z/2^64` tactics over the extracted function (Lean/Coq/F*), or a non-bit-blasting SMT encoding of modular multiplication |
| I1 accounting + bound `A<2m` | needs the same loop with quotient tracking; every step is a 4-limb product | same as above, with a loop invariant over exact integers (not `u64` lanes) |
| I1 full value congruence | composition of the above | same; or a verified REDC development (e.g. fiat-crypto-style) with a refinement link to this source |
| I3 exact product, I5 bound | sixteen symbolic 64-bit multiplies | a computer-algebra/assistant proof of schoolbook product exactness, or a verified bignum library |
| I4 inversion | ≳6·10³ symbolic multiplies plus a Fermat step | a field/integer library proof (`x^(n−1)=1` for prime `n`) in an assistant, composed with I1's correctness |
| any result → the shipped binary | FRC-4 | object-code correspondence / translation validation over the exact artefact |

## 7. Reproduction

```sh
# fast, all PROVED:
$COURT evidence/frc/p256-harnesses/06_domain_separation.rs
$COURT evidence/frc/p256-harnesses/02_add_sub.rs
$COURT evidence/frc/p256-harnesses/03_mul_composition.rs
$COURT evidence/frc/p256-harnesses/01c_redc_correction.rs
# negative controls (must FAIL):
$COURT evidence/frc/p256-harnesses/mutants.rs \
  --harness mutant_add_correction_is_unconditional \
  --harness mutant_redc_never_subtracts \
  --harness mutant_order_uses_field_n0
# arithmetic:
python3 evidence/frc/p256-harnesses/check_constants.py
python3 forensics/tools/ring_identity.py "x*18446744073709551615 + x" "x*18446744073709551616"
# timeout baselines (no verdict within the box):
$COURT evidence/frc/p256-harnesses/01_mont_reduce_into.rs \
  --harness field_redc_low_limbs_are_zero \
  --no-memory-safety-checks --no-unwinding-checks
$COURT evidence/frc/p256-harnesses/01x_redc_arith.rs \
  --harness field_redc_step_zeroes_limb \
  --no-memory-safety-checks --no-unwinding-checks
```

## 8. Harness identities (sha256, this worktree, staging `d0a1c551`)

| file | sha256 |
|---|---|
| `01_mont_reduce_into.rs` | `04132224fd46a761cb44ef87c6638e2aba250192f99044bbbc0b02ed1a9ecb9c` |
| `01x_redc_arith.rs` | `7ec1d4237ebf98387f9c132f7246ee5bdba18a7365d94e847d5a6a512535154b` |
| `01c_redc_correction.rs` | `9508a8f8388b51ca12011dddb0c934fde5de9b916e1beb1a11297274d08682ad` |
| `02_add_sub.rs` | `8b6dda74d3fafec6a0324c6e99698a817f05342ebcdd3b5d13e7b85bb28a620a` |
| `03_mul_composition.rs` | `104ccbd4c9a4517b3801db88bfca78997c8442706009ef7c00fe468fef5e02a2` |
| `06_domain_separation.rs` | `dd55753d415634c69b5a90638f83d851bef33cf9a2f844b1ff3fb0d4b27088d4` |
| `mutants.rs` | `3325c03f6d7caa58547ea6e4191e8c3e5bf32595e6f2d4b579a9d0ccaf75e87a` |
| `check_constants.py` | `0ea7215e6b6f1332ae98a00efb9a88c40795c0f81bf009521819a72f3ed7a9dd` |
| `run.sh` | `bb20694712b83c8619b1663b7a85385c6fe4e275a3105ba8bb190ea2fe5a0395` |
