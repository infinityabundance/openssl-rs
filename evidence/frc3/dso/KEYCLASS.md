# FRC-3 deployment DSO — does signing time depend on the **private key**?

Subject: the committed stripped deployment DSO
`evidence/frc3/dso/lib/libcrypto.so.3`,
sha256 `606b63c33611811accaf030775808f65ef06b928bcedb3b5386c72348d82d348`,
GNU build-id `a01fb20392f806b7bfbf99931d03db9b919bb428`.
Nothing was rebuilt, modified or substituted; the digest and build-id were
checked **before and after** the build, before each run script, and again after
the complete matrix. It is unchanged.

Harness binary: `keyclass/build/keyclass_dudect`, sha256
`5bca388213aff1c4f732fa87d324e5d069ed74d4e026e498b25ac5097c275276`,
linked with `-l:libcrypto.so.3` and loaded from the retained file. All artifacts
are under `evidence/frc3/dso/keyclass/`; per-run detail is in
`keyclass/logs/summary.md`, aggregates in
`keyclass/logs/keyclass_headline.json`, and the independent reduction of every
raw CSV in `keyclass/logs/analysis.json`.

This is the experiment the earlier dudect work did **not** run: the earlier
populations varied the **public message digest**; here the digest is fixed and
the two dudect classes differ only in the **private scalar** (or not at all, in
the controls).

---

## 1. Verdict — negative control first

| question | result |
|---|---|
| Is the harness broken? (**same key in both classes**) | **No.** 20 fixed-nonce runs: **0** dudect fires, robust bulk statistic median −0.041 TSC, Stouffer Z −1.6. 10 random-nonce runs: **0** fires. The negative control does **not** report a difference, so the remaining results are not void. |
| Are the calibration canaries wired correctly? | **Yes.** `cmpcmp` (must not fire): max \|t\| 1.62–1.84, state 1, 3/3 runs. `cmpnaive` (must fire): max \|t\| 3.1e5–4.0e5, state 0, 3/3 runs. |
| Does **fixed-nonce** signing time depend on the private scalar? | **Yes, weakly but reproducibly, on the scalar's normalised limb length.** 4-vs-2 limbs: **20/20** runs, same direction, Stouffer Z +31.4. 4-vs-3 limbs: 16/20 same direction, Z +22.2. Longer scalar ⇒ slower fast-path bulk (strong for 4-vs-2, weaker for 4-vs-3). |
| Does **Hamming weight** at equal bit length matter? | **No detectable effect.** 11/9 sign split, Z −0.4, 0/20 fires. |
| Is it an artefact of using two different key objects? | **No detectable effect** from object identity alone: same `d`, two objects — 12/8 split, median +0.055 TSC, Z ≈ 0 once one transient run is excluded. |
| Does the **production random-nonce** call depend on the key? | **Not established.** 0 dudect fires in all random-nonce runs; the strongest robust signal (`len`, Z −3.7) is not separable from the same-key control (Z −2.3). |
| Is an exploit / key recovery established? | **No.** The fixed-nonce effect is ≈0.5–1.3 TSC ticks in a ≈1.2–1.5k-tick step (~0.03–0.1 %). No attack was attempted. |

**One-sentence answer.** With a caller-supplied fixed nonce, this DSO's typed
fixed-width signing path takes measurably longer for a *longer* private scalar,
reproducibly across 20 runs on 15 distinct cores; the difference is
entirely in the BIGNUM→fixed-width scalar staging (`import_scalar` /
`adopts_scalar` → `stage_limbs`), not in the modular arithmetic, and it does not
depend on Hamming weight. With the production `ECDSA_do_sign` (fresh nonce) no
key-class difference was detectable at these sample sizes.

---

## 2. Why the nonce is fixed, and how

`ECDSA_do_sign_ex(dgst, dlen, kinv, r, eckey)` consumes a caller nonce only when
**both** `in_kinv` and `in_r` are non-NULL
(`src/ec/ecdsa_ossl.rs:942`; the same pairing upstream
`ossl_ecdsa_simple_sign_sig`). Supplying only `kinv` would silently draw a fresh
nonce and defeat the experiment. We therefore compute, once at startup and
outside every timing region:

```
k     = 0x5A5A…5A (32 bytes, < n)
kinv  = k^-1 mod n
r     = x(k·G) mod n = f68b1de0f5ce686192f4bd0fd34163863f2e89d385f8bcfb85979533a57ac9b0
```

and pass the **same `(kinv, r)` pair to every measurement and every key class**.
With the digest also fixed, the two classes differ only in `d`. This is the
stronger, nonce-free experiment. It exercises
`ossl_ecdsa_simple_sign_sig` → `adopts_scalar(d)` → `try_sign_scalar` →
scalar staging (`import_scalar` → `stage_limbs`) → `sign_adopted` (typed P-256
order kernel), because a supplied `(kinv, r)` leaves `typed_setup = None` and a
canonical `d < n` selects the `None if adopts_scalar(priv_key)` arm at
`src/ec/ecdsa_ossl.rs:1027-1036`.

The separate `rand` mode calls the ordinary `ECDSA_do_sign` with fresh randomness
per sample — the realistic production call. It is dominated by nonce draw
(≈412,000 TSC per sign vs ≈1,200–1,500 TSC for the fixed-nonce scalar step), so
it is the more realistic but far less sensitive experiment.

## 3. Key classes and how they were generated

All keys are P-256 (`NID_X9_62_prime256v1`), with `Q = d·G` derived and stored,
and every `d` is canonical (`1 ≤ d < n`). The harness builds each from a
fixed 32-byte big-endian scalar; the scalars are listed verbatim in the run logs
(`keyclass.class0.d=` / `keyclass.class1.d=`).

| exp | class 0 `d` | class 1 `d` | bit length 0/1 | Hamming weight 0/1 | 64-bit limbs 0/1 | what it isolates |
|---|---|---|---|---|---|---|
| `len` | `8000…0001` = 2^255+1 | `0000…0080…0001` = 2^159+1 | 256 / 160 | 2 / 2 | 4 / 3 | bit length, **weight matched** |
| `wt` | `8000…0001` | `D555…5555` | 256 / 256 | 2 / 129 | 4 / 4 | Hamming weight, **length matched** |
| `limb2` | `8000…0001` | `0000…0000 8000…0001` = 2^127+1 | 256 / 128 | 2 / 2 | 4 / 2 | limb-count contrast |
| `objctl` | `8000…0001` | `8000…0001` (separate object) | 256 / 256 | 2 / 2 | 4 / 4 | object identity / heap layout only |
| `negctl` | `8000…0001` | **same EC_KEY object** | 256 / 256 | 2 / 2 | 4 / 4 | harness false-positive control |

The fixed public "digest" is
`030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dc`
(32 bytes, identical in both classes). `d_wt < n` because its top byte `0xD5` is
below the order's `0xFF`.

`negctl` is the mandatory negative control: both classes index the **same
`EC_KEY *`**, so the measured operation and operands are identical. `objctl` is
a stronger follow-up: two separately allocated `EC_KEY` objects wrapping the
same scalar value, which separates a length effect from heap layout/alignment or
object identity.

## 4. What is timed, and what is validated where

`do_one_computation` performs exactly one sign and frees the signature inside the
timing region (`keyclass_dudect.c`). Output validation is **outside** the region:

- `selfcheck` and every run first sign **and verify** one signature per class
  with that class's public key. `keyclass.validate.run class0=1 class1=1` in
  every run log.
- The measured region counts failures; `dudect.ops … failures=0` in all 141
  runs. A non-zero count makes the run exit 3 and the sample is rejected. There
  were **zero in-region failures**.

Raw samples are retained as `(i, class, cycles)` CSV, one file per run with a
per-row `class` column; they are gzip-compressed (`.csv.gz`) to bound repository
size, and the per-class counts `n0`/`n1` for every run are in
`logs/analysis.json` and `logs/summary.md`. The independent reducer applies
dudect's own filter (`i >= 10`, `cycles >= 0`) and reproduces the raw Welch t,
the 100 cropped tests and the second-order test.

## 5. Statistics reported, and their limits

Two dudect statistics are reported:

- **raw t** — Welch t on the uncropped samples.
- **max |t|** — the maximum over the 100 cropped tests and the second-order test.
  This is a **maximum over ~101 correlated tests**, i.e. a multiple-testing
  maximum, **not a p-value**. A single dudect fire is not evidence.

Because the raw mean is dominated by the interrupt-driven right tail (σ typically
≈170–400 TSC, median ≈290, on a ≈1,200–1,500-TSC fixed-nonce sign, with a heavy
right tail), we add two robust, independent reductions that are analysed across
runs rather than within a single run:

- **winsor75 t / diff** — cap each sample at the run's 75th percentile, then
  Welch t (and mean difference in TSC). Insensitive to the interrupt tail.
- **Mann–Whitney z** — tie-corrected rank test. Negative z ⇒ class 1 tends
  smaller (faster); positive z ⇒ class 1 tends larger.

Across runs we report the sign split and a Stouffer Z = Σt/√k. Runs are treated
as independent; this is **indicative, not a calibrated p-value**, and no formal
multiple-testing correction is applied.

This matters in practice: one `objctl` run (identical key both classes) produced
max |t| **98.31** and a winsor t of −103.04 — a whole-run transient. Single-run
fires are therefore reported but never used alone.

## 6. Run matrix, sample counts, cores

All runs pinned with `taskset` to a single core; every run is a separate process.
`N` is the reported batch size; dudect runs one warm-up batch of size `N` first
and discards it, so each run executes `2N` signs.

| set | experiments | runs each | reported-batch N | retained rows/run | cores |
|---|---|---|---|---|---|
| fixed primary | len, wt, negctl, objctl, limb2 | 5 | 60,000 | 59,999 | 2,3,4,5,6 |
| fixed confirmation | len, wt, negctl, objctl, limb2 | 15 | 30,000 | 29,999 | 2…16 |
| rand primary | len, wt, negctl, objctl, limb2 | 3 | 60,000 | 59,999 | 2,6,10 |
| rand confirmation | len, wt, negctl, objctl, limb2 | 2 | 30,000 | 29,999 | 12,14 |
| rand extension | len, negctl | 5 | 30,000 | 29,999 | 16,18,20,22,24 |
| calibration | cmpcmp, cmpnaive | 3 | 30,000 | 29,999 | 2,6,10 |

Totals: **141 runs**, **5,429,859 retained sample rows**, plus the discarded
warm-up batch (≈5.43M more rows) for each run. Fixed-mode experiments: 20 runs
each. `len` and `negctl` random mode: 10 runs each; the other random
experiments: 5 runs each.

Per-run n0/n1 and every statistic are in `keyclass/logs/summary.md`; compact
aggregates in `keyclass/logs/keyclass_headline.json`.

## 7. Results

### 7.1 Negative control (`negctl`, same key both classes) — reported first

| mode | runs | dudect fires | winsor75 +/− | Stouffer Z winsor | Stouffer Z MW | median winsor75 diff |
|---|---:|---:|---:|---:|---:|---:|
| fixed | 20 | **0** | 7 / 13 | −1.6 | +1.4 | −0.041 TSC |
| rand | 10 | **0** | 3 / 7 | −2.3 | +1.8 | −21.9 TSC |

The same key in both classes does not produce a difference, so **the harness is
not broken**. The random-mode −2.3 is a small bias of unknown origin that is
shared with the other random-mode sets (see §7.4), not a class effect.

### 7.2 Calibration in the same harness

| mode | raw t (3 runs) | max \|t\| (3 runs) | dudect state | expected |
|---|---|---|---|---|
| `cmpcmp` (fixed-time `CRYPTO_memcmp`) | −1.168, −0.860, −1.407 | 1.62, 1.72, 1.84 | 1,1,1 | must not fire — **ok** |
| `cmpnaive` (variable-time memcmp) | −1449.6, −1533.8, −1029.1 | 3.5e5, 3.1e5, 4.0e5 | 0,0,0 | must fire — **fires** |

The instrument is present and sensitive on this subject.

### 7.3 Fixed nonce — the key-dependent result

Direction: positive winsor t / negative MW z both mean **class 0 (longer scalar)
is slower**.

| exp | what differs | runs | dudect fires | winsor75 +/− | Stouffer Z winsor | Stouffer Z MW | median winsor75 t | median winsor75 diff |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| `limb2` | 4 vs 2 limbs | 20 | 5 (runs 1,2,6,10,16) | **20 / 0** | **+31.4** | **−32.2** | +6.98 | **+1.265 TSC** |
| `len` | 4 vs 3 limbs | 20 | 6 (runs 3,7,12,16,18,20) | 16 / 4 | +22.2 | −21.9 | +3.02 | +0.495 TSC |
| `wt` | weight 2 vs 129, same length | 20 | 0 | 11 / 9 | −0.4 | +0.2 | +0.07 | +0.008 TSC |
| `objctl` | same d, two objects | 20 | 1 (run 3) | 12 / 8 | −23.0* | +19.4* | +0.33 | +0.055 TSC |
| `negctl` | same object | 20 | 0 | 7 / 13 | −1.6 | +1.4 | −0.36 | −0.041 TSC |

\* `objctl`'s Stouffer Z is dominated by a single transient run (run 3:
raw t −7.36, winsor −103.04, max |t| 98.31) with **identical key values in both
classes**. Excluding that run, Z ≈ 0.04 (winsor) and −0.40 (MW). This is direct
evidence that a whole run can be corrupted by an environmental transient, and
why the conclusion rests on cross-run sign consistency.

The effect scales with the number of missing limbs: 4→2 limbs gives 6 fewer
instructions per sign and ≈1.27 TSC; 4→3 gives 2 fewer and ≈0.50 TSC. The
30,000/60,000-sample `len` runs are near the detection floor, and 4/20 do not
show the direction; the `limb2` runs do not (0/20).

### 7.4 Random nonce (`ECDSA_do_sign`, fresh randomness) — no key effect established

| exp | runs | dudect fires | winsor75 +/− | Stouffer Z winsor | Stouffer Z MW | median winsor75 diff |
|---|---:|---:|---:|---:|---:|---:|
| `len` | 10 | 0 | 2 / 8 | −3.7 | +3.4 | −34.7 TSC |
| `wt` | 5 | 0 | 1 / 4 | −0.8 | +1.1 | −11.2 TSC |
| `negctl` | 10 | 0 | 3 / 7 | −2.3 | +1.8 | −21.9 TSC |
| `objctl` | 5 | 0 | 2 / 3 | −1.3 | +1.6 | −5.9 TSC |
| `limb2` | 5 | 0 | 0 / 5 | −1.3 | +1.5 | −13.8 TSC |

All raw t are within ±2.83 and all max |t| within ±3.89. The strongest signal,
`len` at Z −3.7, is only slightly beyond the **same-key** control's Z −2.3, and
the small negative bias is shared by several random-mode sets (its origin is not
established here). With 10
experiment×mode comparisons and 101 dudect tests each, this is not a key effect.
The fixed-nonce direction (longer slower) is also **opposite** to this weak
random-mode bias, which is further reason not to attribute it to the key.

### 7.5 dudect's own statistics, side by side

Ranges over the runs of each set. `max |t|` is dudect's maximum over ~101
cropped/second-order tests — a **multiple-testing maximum**, not a p-value; its
sign is the sign of the winning bucket. Per-run values are in
`logs/summary.md`.

| exp | mode | runs | raw t range | max \|t\| range | dudect fires |
|---|---|---:|---|---|---:|
| `limb2` | fixed | 20 | −1.21 … +1.91 | +2.14 … +15.57 | 5 |
| `len` | fixed | 20 | −2.51 … +6.73 | −14.69 … +41.77 | 6 |
| `wt` | fixed | 20 | −2.41 … +2.09 | −5.11 … +2.81 | 0 |
| `objctl` | fixed | 20 | −7.36 … +1.64 | −98.31 … +2.70 | 1 (transient) |
| `negctl` | fixed | 20 | −0.94 … +1.86 | −3.57 … +2.15 | 0 |
| `len` | rand | 10 | −2.83 … +0.05 | −3.89 … +1.88 | 0 |
| `wt` | rand | 5 | −1.60 … −0.05 | −3.78 … +2.49 | 0 |
| `negctl` | rand | 10 | −1.92 … +0.46 | −2.35 … +2.42 | 0 |
| `objctl` | rand | 5 | −1.66 … +0.07 | −2.49 … −1.63 | 0 |
| `limb2` | rand | 5 | −1.02 … −0.16 | −2.36 … +2.58 | 0 |

The raw t for the fixed `limb2`/`len` effects is small and sometimes the wrong
sign because the uncropped mean is dominated by the interrupt tail. The
cross-run robust reductions above are the primary evidence; a per-run max |t| is
reported for completeness and, being a multiple-testing maximum that can fire in
either direction, is never used alone. The `objctl` fire is the same-run
transient already discussed.

## 8. Localisation — where the fixed-nonce difference comes from (not guesswork)

Callgrind instruction counts, 5 signs in an instrumented region, fixed nonce
(`keyclass/logs/callgrind/*.data` + `*.annotate.txt`):

| class | total Ir / 5 signs | `import_scalar` | `adopts_scalar` | `sign_adopted` | `P256Scalar::mul` | `mont_reduce_into` |
|---|---:|---:|---:|---:|---:|---:|
| `d_full` 4 limbs (all exps) | 39,672 | 1,360 | 405 | 2,510 | 2,240 | 10,360 |
| `d_short` 3 limbs (`len` c1) | 39,662 | 1,355 | 400 | 2,510 | 2,240 | 10,360 |
| `d_2limb` 2 limbs (`limb2` c1) | 39,642 | 1,345 | 390 | 2,510 | 2,240 | 10,360 |
| `d_wt` weight 129 (`wt` c1) | 39,672 | 1,360 | 405 | 2,510 | 2,240 | 10,360 |
| `objctl` c1 (same d) | 39,672 | 1,360 | 405 | 2,510 | 2,240 | 10,360 |

The **entire** instruction-count difference is in `import_scalar` and
`adopts_scalar`, both of which call `stage_limbs`; the instruction count falls by
≈1–1.5 Ir per missing limb per call. Every arithmetic kernel is instruction
identical across classes, including the weight control. The measured timing
direction (shorter = faster, 20/20 for `limb2`) agrees with the instruction-count
direction (shorter = fewer instructions).

Source: `stage_limbs` (`src/ec/p256/fixed_base.rs:916-938`) writes the
destination exactly four limbs regardless of the operand, but the **source read
is bound to the operand's normalised length**: `src.len()` and the per-limb
`slice::get(i)` presence test. This is the residual the source itself documents:

> "the source binds the operand's usable extent to its own (secret) normalised
> length … That one presence test is irreducible at the generic `BIGNUM` ABI …
> This is a finding, recorded here and in the MECH-03 receipt, not claimed as a
> fully width-independent ingress." (`fixed_base.rs:898-909`)

`adopts_scalar` (`fixed_base.rs:878-887`) makes the same read for the
canonical-range test, and `import_scalar` (`fixed_base.rs:1168-1172`) stages `d`
again for the typed scalar. A shorter `d` therefore executes fewer
presence-test instructions in each of the two calls. This experiment is an
empirical confirmation of that documented residual **on the caller-supplied
`(kinv, r)` path**.

Phases **excluded** by this design: nonce derivation, `k·G` and `k^-1` are not
executed in the fixed-nonce mode. The final scalar arithmetic is executed and is
instruction-identical; only its input staging differs.

## 9. What would attribute it further (queued, not run here)

1. **Limb-step series**: add `3 vs 2` and `2 vs 1` limb classes. A staging-driven
   effect predicts ≈2 Ir/sign and ≈+0.5 TSC per missing limb, monotonically; a
   value-magnitude effect would not.
2. **Isolate the staging**: a harness that calls `import_scalar`/`stage_limbs`
   on `d` alone, with no ECDSA call, timed by the same dudect loop.
3. **Paired ABBA design**: measure class 0 and class 1 back-to-back per trial and
   t-test the paired difference. This cancels slow drift and would resolve the
   ≈0.5–1.3 TSC effect without relying on cross-run Stouffer aggregation.
4. Repeat on a second CPU/compiler/DSO build before generalising.

## 10. What is and is not established

**Established on this subject (this DSO, this host, this build):**

- The harness is qualified: same-key control no fire; `cmpcmp` no fire;
  `cmpnaive` fires; zero in-region failures; every signature verifies outside
  the region.
- Under a caller-supplied fixed nonce, this DSO's typed fixed-width scalar path
  exhibits a small, reproducible bulk timing dependence on the private scalar's
  **normalised limb length**: 4-vs-2 limbs 20/20 runs (Z +31.4, median
  +1.27 TSC); 4-vs-3 limbs 16/20 (Z +22.2, median +0.50 TSC).
- This dependence is **not** Hamming weight (length-matched weight class Z −0.4,
  0/20 fires) and **not** object identity/heap layout (same scalar in two objects
  Z ≈ 0 after excluding one transient).
- Callgrind attributes the difference to `import_scalar` / `adopts_scalar`
  (`stage_limbs`); all modular-arithmetic kernels are instruction-identical.

**Not established:**

- Any key-recovery attack or exploitability. The effect is ≈0.03–0.1 % of the
  fixed-nonce scalar step and ≈0.0003 % of a full random-nonce signature. No
  attack was attempted.
- A key dependence in the **production** `ECDSA_do_sign` path at these sample
  sizes. Absence of a detected difference there is **not** a constant-time proof.
- That the mechanism is limb count *rather than* the scalar's value/magnitude
  profile (the `3 vs 2` / `2 vs 1` series is queued).
- That the fixed-nonce finding applies to the fully typed nonce path
  (`try_sign_scalar_typed`, typed `d` from the KDF): the fixed mode takes
  `try_sign_scalar` with a `BIGNUM d`. The two stages import `d` differently.
- Generality across CPUs, compilers, build profiles or other DSO builds;
  cache/branch-predictor/speculation/EM channels; Miri/ASan; full dependency
  closure or `SAFE_COMPATIBLE`.
- Any claim of constant time from the absence of a detected difference.

## 11. Commands (run inside `docker/openssl-rs-court.sh`, timing-tools image)

```sh
# build (checks subject digest + build-id before and after)
sh evidence/frc3/dso/keyclass/scripts/build_keyclass.sh

# primary matrix (N=60000 key, 30000 calibration)
sh evidence/frc3/dso/keyclass/scripts/run_keyclass.sh

# confirmation: fixed runs 6..20 on cores 2..16; rand runs 4..5
sh evidence/frc3/dso/keyclass/scripts/confirm_keyclass.sh

# extend rand for len + negctl, runs 6..10 on cores 16..24
sh evidence/frc3/dso/keyclass/scripts/rand_extend.sh

# reduce raw CSVs (plain or .csv.gz) and emit summary.md + analysis.json
python3 evidence/frc3/dso/keyclass/scripts/summarize_keyclass.py \
    evidence/frc3/dso/keyclass/raw evidence/frc3/dso/keyclass/logs \
    evidence/frc3/dso/keyclass/logs/analysis.json \
    evidence/frc3/dso/keyclass/logs/summary.md

# compact aggregates
python3 evidence/frc3/dso/keyclass/scripts/headline_stats.py \
    evidence/frc3/dso/keyclass/logs/analysis.json \
    evidence/frc3/dso/keyclass/logs/keyclass_headline.json

# callgrind attribution (per class, fixed nonce)
valgrind --tool=callgrind --instr-atstart=no \
    --callgrind-out-file=/tmp/cg.out \
    evidence/frc3/dso/keyclass/build/keyclass_dudect bench limb2 fixed 0 5
# annotate /tmp/cg.out.1 with callgrind_annotate; retained copies under logs/callgrind/
```

Environment: 13th Gen Intel Core i9-13900K, 30 logical CPUs with single-thread
`thread_siblings_list`; Linux 7.3.5 x86-64; `cc` Debian 12.2.0; valgrind 3.19.0;
court cgroup `memory.max = 4 GiB`, `memory.events oom=0 oom_kill=0`,
`memory.peak = 3,365,355,520 B` (court history). Host `available` was 20–21 GiB
before each heavy command; cap `min(4g, available−8g) = 4g`; one heavy command at
a time.

## 12. Retained evidence

```
evidence/frc3/dso/KEYCLASS.md                      this report
evidence/frc3/dso/keyclass/
  harness/keyclass_dudect.c                        harness (dudect + bench + selfcheck)
  build/keyclass_dudect                            built binary (sha256 5bca3882…)
  scripts/build_keyclass.sh                        build + subject digest checks
  scripts/run_keyclass.sh                          primary matrix
  scripts/confirm_keyclass.sh                      fixed confirmation + rand runs 4-5
  scripts/rand_extend.sh                           len/negctl rand runs 6-10
  scripts/summarize_keyclass.py                    independent reduction → analysis.json
  scripts/headline_stats.py                        aggregates → keyclass_headline.json
  scripts/quantile_probe.py                        quantile diagnostic
  logs/build.identity, build.binary                subject + toolchain + binary identity
  logs/environment.txt                             court/CPU/toolchain/cgroup
  logs/selfcheck.txt                               per-class d and sign+verify validation
  logs/run_index.txt                               every run: exp, mode, core, N, rc, wall, rows
  logs/summary.md                                  per-run and per-experiment tables
  logs/analysis.json                               per-CSV raw t, max|t|, MW z, winsor, split-half
  logs/keyclass_headline.json                      per-experiment aggregates
  logs/quantile_probe.txt                          quantile-by-quantile diagnostic for 4 runs
  logs/callgrind/*.data, *.annotate.txt, *.bench.log   per-class instruction attribution
  raw/<exp>_<mode>_run<r>_cpu<c>.csv.gz            141 raw (i,class,cycles) CSVs
```

Subject digest check (recorded): `606b63c3…` before build, after build, before
each run script, and after the final matrix — unchanged.
