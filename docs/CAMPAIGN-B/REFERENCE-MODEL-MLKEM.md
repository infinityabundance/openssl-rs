# ML-KEM (FIPS 203) independent reference model and constant-identity check

**Scope:** Campaign B — cryptography-axis assurance, ML-KEM core arithmetic.
**Nature:** build-free, standard-library Python only. No `cargo`/`rustc`, no `src/`
change, no commit. This is a **spec-model and constant** check, not a runtime
differential against the crate.

Evidence:

| item | path |
|---|---|
| reference model | `forensics/reference/mlkem_ref.py` |
| tests | `forensics/reference/test_mlkem_ref.py` |
| run log | `forensics/reference/mlkem-ref.log` |
| command | `python3 -m unittest forensics.reference.test_mlkem_ref -v` |
| result | `Ran 13 tests ... OK` (exit 0) |

## 1. What this establishes

1. **Spec-model correctness (self-consistent).** From the FIPS 203 definitions
   alone — no table, generator, or code path shared with `src/ml_kem` — the
   model proves `ζ = 17` has **exact multiplicative order 256** modulo
   `q = 3329`, and implements the incomplete 7-layer NTT and its inverse such
   that `inv_ntt(ntt(x)) == x` for 2005 deterministic vectors (all-zero,
   all-max, ramp, pattern, and 2000 seeded pseudorandom). The inverse scaling is
   `128⁻¹ ≡ 3303 (mod q)`.
2. **Constant identity / drift detection.** The three 128-entry zeta tables the
   crate embeds in `src/ml_kem/tables.rs` are recomputed from first principles
   and asserted **equal entry-for-entry** (all 384 values). This is a real drift
   detector: an edited literal is caught with the first mismatching index,
   expected value, and actual value.
3. **Metamorphic / mutation sensitivity.** `test_zeta_mutation_control` flips
   one generated value in memory and asserts the comparator reports a mismatch
   at that index — proving the detector is sensitive rather than vacuous. The
   compression test does the same for the roundtrip bound: a plausible
   truncation bug is shown to violate the FIPS 203 error bound for every `d`.

## 2. Constants, and where they were confirmed in source

| constant | value | source witness |
|---|---|---|
| `q` (`ML_KEM_PRIME`) | 3329 (`13·256+1`, prime) | `src/ml_kem/tables.rs:17`, `mod.rs:56` |
| `n` (`ML_KEM_DEGREE`) | 256 | `src/ml_kem/mod.rs:51` |
| root of unity `ζ` | 17 | FIPS 203; order proven in test |
| `LOG2PRIME` / `BARRETT_SHIFT` | 12 / 24 | `mod.rs` (`2·LOG2PRIME`) |
| `KBARRETT_MULTIPLIER` | `⌊2²⁴/q⌋ = 5039` | `mod.rs` (`(1<<24)/q`) |
| `KHALFPRIME` | `(q−1)/2 = 1664` | `mod.rs` |
| `INVERSE_DEGREE` | `q−2·13 = 3303 = 128⁻¹ mod q` | `mod.rs` |
| compression widths `d` | `{1,4,5,10,11}` | `mod.rs` `DU`/`DV` for 512/768/1024 |
| Montgomery | **absent** in `src/ml_kem/` | `grep -rin mont src/ml_kem/` → none |

The source uses **Barrett reduction only** (`reduce`/`reduce_once`). The
reference nonetheless models `montgomery_reduce` (R = 2¹⁶, `q⁻¹ mod R = 62209`,
independently derived) so that its `R⁻¹` semantics are verified against exact
integer division; this confirms the *reference*, and records that the crate does
not depend on Montgomery arithmetic.

## 3. The exact transformation used to compare the inverse table

`KNTT_ROOTS` and `KMOD_ROOTS` are compared **directly** to the natural-order
generations:

```
KNTT_ROOTS[i] = 17^bitrev7(i)        (i = 0..127)
KMOD_ROOTS[i] = 17^(2·bitrev7(i)+1)  (i = 0..127)
```

`KINVERSE_NTT_ROOTS` is **not** in natural order; the authority lists it in the
inverse NTT's *consumption order*. The reference generates the natural inverse
roots and then re-indexes them with a permutation reconstructed from the stated
consumption order (not copied from the literal):

```
natural[i] = 17^(−bitrev7(i) mod 256)
seq        = [0] + [64,128) + [32,64) + [16,32) + [8,16) + [4,8) + [2,4) + [1]
KINVERSE_NTT_ROOTS[k]  ==  natural[seq[k]]
```

The test also asserts `sorted(generated) == sorted(natural)` so a mismatch cannot
pass as "just a permutation". **Result: MATCH for all three tables.**

## 4. Non-claims (explicit)

This work **does not** establish, and must not be cited as establishing:

- that the **Rust functions compute correctly** — that needs a build-time
  differential against these reference values;
- **constant-time** behaviour of any routine;
- **Rust↔model behavioural correspondence** — none is measured here;
- agreement of the Rust **inverse NTT intermediate convention** with the
  reference. The reference implements FIPS 203 Algorithm 10 with the
  forward-root table; the crate's `scalar_inverse_ntt` uses the inverse-root
  table (`KINVERSE_NTT_ROOTS`) and a Gentleman–Sande form
  (`c[peer] = reduce(ζ·(even−odd+q))`). Both are inverse to the same forward
  transform up to the documented normalization, but bit-identical intermediate
  agreement is **not** claimed without a build. What *is* verified is the
  **constant identity** of the tables those routines read.

It is a **spec-model and constant** result only. Cryptography-axis grading of the
crate requires Wycheproof/ACVP and a runtime differential (both remain
`NOT_RUN`, §24.4 memory floor, no build).

## 5. How a future build window consumes these values

When a build is admissible:

1. Port `mlkem_ref.ntt`, `inv_ntt`, `compress`, `decompress`, `barrett_reduce`,
   `montgomery_reduce` expected outputs for a fixed, seeded vector set into a
   Rust test or a small FFI probe against the crate's `scalar_ntt`,
   `scalar_inverse_ntt`, `compress`, `decompress`, `reduce` (using the model as
   the oracle for inputs it can express in each routine's domain).
2. Keep the axes separate (§8): the constant-identity result above stays valid
   for this source identity; the behavioural differential is a **new**
   compatibility/safety observation and is `NOT_RUN` until executed.
3. Preserve the identity binding (§22): record the candidate commit and the
   hash of `src/ml_kem/tables.rs`; a changed table invalidates the match.

## 6. Receipt

- Mechanism **eliminated**: reliance on a single (crate-generated) derivation for
  the constant tables — the values are now independently re-derived from the
  documented mathematical definition and proven to agree.
- Mechanism **relocated**: none (no unsafe in this lane).
- **Hidden obligations:** 0 in this lane; the open item is the build-time
  behavioural differential, explicitly `NOT_RUN` (not `PASS`).
- Memory: `free -g` showed 6 GiB available; this lane runs no compiler and no
  heavy command (Python stdlib, <1 s, small memory), so no court cap was needed.
- `src/` unmodified, no build, no commit.
