# ML-DSA (FIPS 204) independent reference model and constant-identity check

**Scope:** Campaign B — cryptography-axis assurance, ML-DSA core arithmetic.
**Nature:** build-free, standard-library Python only. No `cargo`/`rustc`, no
`src/` change, no commit. This is a **spec-model and constant** check, not a
runtime differential against the crate.

Evidence:

| item | path |
|---|---|
| reference model | `forensics/reference/mldsa_ref.py` |
| tests | `forensics/reference/test_mldsa_ref.py` |
| run log | `forensics/reference/mldsa-ref.log` |
| command | `python3 -m unittest forensics.reference.test_mldsa_ref -v` |
| result | `Ran 11 tests ... OK` (exit 0) |

## 1. What this establishes

1. **Spec-model correctness (self-consistent).** From the FIPS 204 (Dilithium)
   definitions alone — no table, generator, or code path shared with
   `src/ml_dsa` — the model proves `ζ = 1753` has **exact multiplicative order
   512** modulo `q = 8380417` (`ζ^256 ≡ -1`, `ζ^512 ≡ 1`, and no proper divisor
   of 512 gives 1), and implements the forward/inverse NTT such that
   `inv_ntt(ntt(x)) == x·R mod q` for **2005 deterministic vectors** (all-zero,
   all-one, ramp, all-`q-1`, affine pattern, and 2000 seeded pseudorandom). The
   net round-trip scaling is exactly `R = 2^32 mod q = 4193792`.
2. **Constant identity / drift detection.** The 256-entry Montgomery zeta table
   the crate embeds in `src/ml_dsa/tables.rs` is recomputed from first
   principles and asserted **equal entry-for-entry** (all 256 values:
   MATCH, 0 mismatches). This is a real drift detector: an edited literal is
   caught with the first mismatching index, expected value, and actual value.
3. **Reduction, decomposition and hint properties.** `montgomery_reduce`
   satisfies `REDC(a) ≡ a·R^{-1} (mod q)` against exact integer arithmetic
   (exhaustive over `a < 2^16`, plus 20000 deterministic samples over
   `[0, q·R)`); `Decompose`/`Power2Round` reconstruct their input modulo `q`
   and meet the FIPS bounds; `UseHint(MakeHint(z,r), r+z) == HighBits(r)` for
   40000 deterministic samples plus boundary cases.
4. **Metamorphic / mutation sensitivity.** `test_zeta_mutation_control` flips
   one generated value in memory and asserts the comparator reports a mismatch
   at exactly that index — proving the detector is sensitive rather than
   vacuous.

## 2. Constants, and where they were confirmed in source

| constant | value | source witness |
|---|---|---|
| `q` (`ML_DSA_Q`) | 8380417 = `2²³−2¹³+1` (prime) | `src/ml_dsa/mod.rs:112` |
| `n` (`ML_DSA_NUM_POLY_COEFFICIENTS`) | 256 | `src/ml_dsa/mod.rs:126` |
| root of unity `ζ` | 1753 (exact order 512; order proven in test) | FIPS 204; table derivation `src/ml_dsa/tables.rs:8` |
| `R` (`2³² mod q`) | 4193792 | derived (also `zetas[0]`) |
| `R²` (`2⁶⁴ mod q`) | 2365951 | derived |
| `QINV` (`ML_DSA_Q_INV`, `q⁻¹ mod 2³²`) | 58728449 | `src/ml_dsa/mod.rs:118` |
| `Q_NEG_INV` (`ML_DSA_Q_NEG_INV`) | 4236238847 | `src/ml_dsa/mod.rs:120` |
| inverse-NTT scale `f = R²·n⁻¹ mod q` (`ML_DSA_DEGREE_INV_MONTGOMERY`) | 41978 | `src/ml_dsa/mod.rs:122` |
| `d` (`ML_DSA_D_BITS`) | 13 | `src/ml_dsa/mod.rs:124` |
| `γ1` (`ML_DSA_GAMMA1_*`) | `2¹⁹` = 524288, `2¹⁷` = 131072 | `src/ml_dsa/mod.rs:143-145` |
| `γ2` (`ML_DSA_GAMMA2_*`) | `(q−1)/32` = 261888, `(q−1)/88` = 95232 | `src/ml_dsa/mod.rs:147-149` |
| hint capacity `ω` | ML-DSA-44 = 80, ML-DSA-65 = 55, ML-DSA-87 = 75 | `src/ml_dsa/mod.rs:259,276,293` |

Notes on constants that need care:

* **`QINV` vs `Q_NEG_INV`.** The model derives `QINV = q⁻¹ mod 2³²`
  independently (`pow(q, -1, 2**32)`) and confirms `q·QINV ≡ 1 (mod 2³²)`; the
  REDC multiplier the crate uses is `Q_NEG_INV = 2³² − QINV`. Both match source.
* **`f` is not "`n⁻¹` in Montgomery form" literally.** `n⁻¹ mod q = 8347681`
  and its Montgomery image `n⁻¹·R mod q = 16382`; the value the table is scaled
  by is `f = R²·n⁻¹ mod q = 41978`, which is what makes REDC leave a net factor
  `R` on the round trip. The model derives `f` from `R²` and `n⁻¹` and confirms
  the value `41978`; the source comment's phrasing is not relied on.
* **Hint capacity depends on the parameter set**; `80` is the ML-DSA-44 value
  only (the authority's `params[]` gives 80 / 55 / 75 for 44 / 65 / 87). The
  model records all three; it does **not** assume a single global `ω`.

The source uses `reduce_once` / `mod_sub` in place of the reference
`reduce32` / `caddq` / `csubq`; the model implements those two helpers and
checks them against conditional arithmetic.

## 3. The exact transformation used to compare the zeta table

The authority stores the table in **Montgomery form**. The independent
generation is the natural-order table mapped through the Montgomery radix:

```
natural[k]     = 1753^bitrev8(k) mod q                 (k = 0..255)
stored[k]      = montgomery_reduce(natural[k] · R²)
               = natural[k] · R mod q                   (R = 2³² mod q)
```

`bitrev8` is the 8-bit reversal (`bitrev8(1) = 128`, so `natural[1] =
1753¹²⁸ mod q = 4808194` and `stored[1] = 25847`, matching the crate).

The parsed `ZETAS_MONTGOMERY` array (read from `src/ml_dsa/tables.rs`, where
the array literal lives; `src/ml_dsa/ntt.rs` only imports it) is compared
**directly** to `stored`. Note `stored[0] = R = 4193792`, not `0`: the authority
generates index 0 as `ζ^0·R` even though the forward NTT never reads index 0.
The comparison uses that same convention, so index 0 agrees.

Observed result: **256 / 256 MATCH, 0 mismatches** at the examined source.

## 4. Non-claims

This model **does not**:

* prove the Rust functions compute correctly (it does not call them, build them,
  or share their code);
* establish that the Rust and this model agree on **runtime behaviour** — the
  Rust↔model behavioural differential is **NOT_RUN** (build-gated, `AGENTS.md`
  §24.4 floor: `available` ≈ 6 GiB);
* prove constant-time behaviour. `UseHint`'s branches and the constant-time
  `reduce_once` / `mod_sub` are **source-level intent only**; no timing or
  leakage measurement was performed;
* validate ML-DSA signing, verification, sampling (`SampleInBall`,
  `ExpandA`/`ExpandS`/`ExpandMask`), packing, or key derivation;
* validate the FIPS 204 test vectors (Wycheproof/ACVP `NOT_RUN`).

It establishes the **spec model** and the **constant identity** only.

## 5. How a build window consumes the reference values

When a build window is admissible (§24.4 floor met), this model feeds a
Rust↔model differential without being linked into the crate:

1. **Constant identity (already done, cheap):** the parse-and-compare test can
   be re-run at any commit to detect table drift with no build.
2. **Arithmetic differential (build-gated):** a test-only harness evaluates
   `src/ml_dsa`'s `ossl_ml_dsa_poly_ntt`, `..._ntt_inverse`,
   `ossl_ml_dsa_key_compress_{power2_round,decompose,high_bits,low_bits,make_hint,use_hint}`
   and `reduce_montgomery` on the same fixed inputs the model uses and compares
   outputs. The model's scaling convention must be applied: the Rust forward
   NTT is plain and the inverse leaves a net factor `R`, so the harness compares
   `inv_ntt(ntt(x))` to `x·R mod q`. The authority's `power2_round` keeps `r0`
   positive, so the harness compares the **signed** interpretation of the Rust
   `r0` (values `> q/2` treated as `r0 − q`) to the model's centered `r0`.
3. **Hint differential:** compare the authority's specialized
   `make_hint(ct0, cs2, γ2, w)` to `make_hint(z=ct0, r=w−cs2, γ2)` and
   `use_hint(h, r_plus_z + ct0, γ2)` to the model, using the same mapping.

None of step 2-3 is claimed here; only the values and conventions needed to run
it are recorded.
