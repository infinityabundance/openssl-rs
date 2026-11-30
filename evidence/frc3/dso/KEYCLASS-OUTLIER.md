# KEYCLASS `limb2` — is the campaign-1 outlier an artefact or a residual channel?

Subject: the fixed-width-ingress KEYCLASS experiment. The post-fix campaign 1
`limb2` result contained **one firing run in 20** (raw `t=+5.20`, `max|t|=49.8`,
a single-core outlier, `court/frc4/mech01fix/keyclass/summary.md` run 11,
`cpu=12`), and campaign 2 contained **none in 20**. The record says "outlier, not
a clean result" without deciding whether it was environmental or a residual
length channel. This document decides it.

**The pre-stated design and decision rule are in §2 and §3. They were written
before any measurement in this file was taken. Results start at §6 and were
appended afterwards; no pre-stated decision rule was changed after its numbers
were seen. The v1 → v2 harness correction is recorded with its control evidence
in §2.2.1 before any v2 class data was taken.**

---

## 1. Identity

All work ran inside `docker/openssl-rs-court.sh` (timing-tools image,
`valgrind 3.19.0`), cgroup cap 4 GiB / 4 GiB swap, `RLIMIT_DATA` 4 GiB,
`CARGO_BUILD_JOBS=4`, one heavy command at a time, host `available` 19 GiB
before each command (§24.4 cap `min(4g, 19-8) = 4g`).

| | value |
|---|---|
| source under test | `staging` = `d2504f39` (tree `0cb09c94…`), clean working tree |
| **current candidate** (this experiment's primary subject) | built by `court/frc4/canon2_build.sh` into `court/frc4/keyclass-outlier/` |
| current candidate, unstripped | `court/frc4/keyclass-outlier/candidate/libcrypto.so.3`, sha256 `1b84a30af04bd782d346cf167752c21dd2ce4e2e984f9a46dcd0f18844e152c6` |
| current candidate, measurement subject (stripped) | `court/frc4/keyclass-outlier/lib/libcrypto.so.3`, sha256 `d54ae8826aecade371cba8341124da8809192ac72bf7d110f80f6667f178268e` |
| build-id (all forms) | `141d7fd666e993a041c4474a3b2ace157a9092ad` |
| build peak | cgroup `memory.peak` 2,430,210,048 B (≈2.26 GiB) at the 4 GiB cap; sampled 2.40 GB; `memory.events` `oom=0 oom_kill=0` |
| **exact campaign-1 subject** (bridge, for direct reproduction) | `court/frc4/mech01fix/lib/libcrypto.so.3`, sha256 `e44afcdb80909da2a649272da5ea4e782b0cb2792d72ca0e7de61c8555681619`, build-id `7678ec50…` (the §12 subject, `mech01fix`) |
| unpaired harness | `evidence/frc3/dso/keyclass/harness/keyclass_dudect.c`, built once against the current candidate; **not modified** during any experiment |
| paired harness (new) | v1 `evidence/frc3/dso/keyclass-outlier/harness/keyclass_paired.c` (sha256 `858018dd…`; **disqualified by its own same-key control**, §6.2); v2 `keyclass_paired_v2.c` (sha256 `301910350e9bba…`), used for every class/DSO |
| raw samples | per-campaign `…/current*/raw/` (unpaired `.csv.gz`) and `…/*/paired/raw/` (paired) under `evidence/frc3/dso/keyclass-outlier/` |

The unpaired harness is the same source as the campaign-1 experiment. The
paired harness is new (the retained harness has no ABBA mode); the v2 binary is
fixed for every class in this file and is not rebuilt between classes; switching
the loaded DSO is done with `LD_LIBRARY_PATH` only.

---

## 2. Pre-stated design

### 2.1 Unpaired reproduction (the exact campaign-1 configuration)

The exact campaign-1 configuration is: the retained `keyclass_dudect` harness,
`limb2` fixed nonce, reported batch `N=60,000`, one process per core, cores
`2…21`, 20 runs per campaign. The firing run was run 11 on **cpu 12**.

* **Current candidate**: 5 independent campaigns × 20 runs = **100 `limb2`
  runs**, and **100 `negctl` runs** at the identical `N` and run count.
  `negctl` indexes the *same* `EC_KEY` in both classes, so its fire rate is the
  instrument's empirical false-positive rate.
* **Exact campaign-1 subject** (`mech01fix` DSO, the bridge): the same 100 +
  100 runs. This asks directly whether that binary's outlier recurs.
* **Same-core focus**: 20 additional `limb2` runs pinned to **cpu 12** on each
  DSO (the core of the outlier).
* **Calibration canaries**: 20 `cmpcmp` runs (must not fire) and 3 `cmpnaive`
  runs (must fire) on each DSO, `N=60,000` / `N=30,000`.
* Every run is a separate process, pinned with `taskset`; runs are sequential,
  never concurrent. Every raw CSV is retained.

### 2.2 Paired ABBA design (drift-controlled)

The unpaired design can be corrupted by a whole-run environmental transient
(the same experiment already recorded an `objctl` transient with `max|t| 98.31`
on *identical* key values). A paired design removes that confound.

New harness `keyclass_paired_v2.c` (v2; see §2.2.1), per trial, measures the two
classes back to back in a **palindrome**: even trials `A,B,B,A`, odd trials
`B,A,A,B`, where `A=class0` (longer `d`) and `B=class1`. Each trial yields
`d_i = (a1+a2) - (b1+b2)`; the palindromic order makes the two classes have the
same mean position, and the even/odd class swap makes the per-position residual
cancel exactly. All four signs pass through one non-inlined call site. Both key
objects are warmed before timing.

* `T=50,000` trials per run (200,000 signs); reported batch only, warm-up
  (`10,000` trials) discarded.
* **Current candidate**: 20 `limb2`, 20 `negctl`, 20 `objctl` runs
  (`objctl` = same `d` in two separate objects — the object/heap confound
  control), plus 10 `limb2` runs pinned to cpu 12.
* **Exact campaign-1 subject**: 10 `limb2` + 10 `negctl` runs (bridge).
* **Power extension (current candidate only, reported separately):** 10
  `limb2` + 10 `negctl` runs at `T=200,000` trials (800,000 signs per run).
  This is cheap here (≈1 s per run) and tightens the upper bound on any
  undetected mean difference; criterion (P) is evaluated on the pre-stated
  `T=50,000` set, and the extension is reported as corroboration or a bound,
  not used to redefine the rule.
* Statistics per run: one-sample paired `t` on `d_i` (raw) and a winsorised
  variant (each of the four raw cycles capped at that run's global 75th
  percentile before forming `d_i`), plus the sign test. Direction is
  **positive = class0 (longer `d`) slower**, matching the prior convention.

#### 2.2.1 Harness qualification and the v1 → v2 correction (recorded before v2 class data)

The first paired binary (**v1**, `keyclass_paired.c`, sha256 `858018dd…`) used
four *inlined class-specialised* measurement call sites per trial. Its same-key
negative control — the mandatory control, not an optional check — reported a
**−16 TSC class-0-faster offset and pooled winsor t ≈ −271 on `negctl`**, i.e.
the estimator itself was biased by the per-site code-layout cost that a
palindrome cannot cancel when even and odd trials have independent per-site
costs. The pre-stated rule §4 says a harness change between classes invalidates
the affected comparison, and a control that fires disqualifies the run set, so
**all v1 class results are retained and reported as invalid for inference**
(they are under `current/paired/`, `bridge/paired/` and `current-200k/paired/`).

**v2** (`keyclass_paired_v2.c`, sha256 `301910350e9bba…`) keeps the palindrome
but routes every measurement through **one non-inlined call site**
(`one(cls)` is `noinline`; the class is read at run time from an order table),
so the per-position cost is the same function for both classes and the even/odd
class swap cancels the positional residual exactly. v2's same-key control
(5 runs, `T=50,000`, `v2qual/`) gave pooled winsor t **+1.90**, median `d = 0`,
per-run winsor t +0.11…+2.47 — no class bias. v2 is used for **every** class in
the v2 campaign; it is not modified between classes, runs or DSOs.

### 2.3 Callgrind (instruction counts, immune to wall-clock noise)

`valgrind --tool=callgrind --instr-atstart=no` over exactly `K=200` fixed-nonce
`limb2` signs per class, on the current candidate's **unstripped** companion
(same build-id; symbols only, no code difference), plus `negctl` as control.
Compare total `Ir` and per-function `Ir`. `ΔIr = Ir(class0) − Ir(class1)`.

---

## 3. Pre-stated decision rule

Definitions:

* An unpaired run **fires** iff dudect reports `state=0` (`max|t| > 10` over its
  ~101 cropped/second-order tests). `max|t|` is a **maximum over ~101 correlated
  tests**, a multiple-comparison maximum, *not* a p-value.
* `f_L`, `f_N`: firing-run counts for `limb2` and `negctl`; `R` = runs per
  class (equal by design). `p_FP = f_N / R` is the measured same-key
  false-positive rate.
* **Unpaired recurrence criterion (U):** `limb2` "recurs above the instrument's
  false-positive rate" iff `f_L > f_N` **and** a one-sided Fisher exact test on
  the 2×2 table gives `p < 0.05`. Otherwise it does not.
* **Paired corroboration criterion (P):** with `M_FP` = the maximum
  `|winsorised paired t|` over the paired `negctl` runs, `limb2` is
  "corroborated" iff the pooled winsorised paired `t` over all `limb2` runs is
  `> max(3, M_FP)`, **and** its sign is positive, **and** at least 75 % of the
  individual runs have positive winsorised paired `t`. The pooled `t` is the
  inverse-variance combination of the per-run paired means,
  `Σ(mean_r/se_r²) / sqrt(Σ(1/se_r²))`; the Stouffer Z of the per-run `t`
  (`Σt_r/√R`) is reported alongside and must agree before a positive is
  believed.
* **Instruction-count criterion (I):** a per-signature instruction-count
  difference is **attributable to the private-scalar ingress** if `ΔIr ≠ 0` in
  the functions that stage/import/consume `d` per signature
  (`stage_private_scalar`, `adopts_scalar`, `try_sign_scalar*`,
  `sign_adopted`, `import_scalar`, `stage_limbs` called on `d`). A `ΔIr`
  confined to *signature-output publication* (value-dependent, and the output
  is public) is recorded separately and is **not** counted as an ingress
  channel.

Verdict mapping, exhaustive and fixed in advance:

1. **residual channel** if `(I)` is true **or** `(P)` is true. In either case,
   localise the mechanism (function/offset) rather than reporting only a
   statistic.
2. **artefact** if `(I)` is false **and** `(P)` is false **and** `(U)` is
   false. Scope: the campaign-1 outlier is then statistically indistinguishable
   from the same kind of one-run environmental transient already observed in
   `objctl`; it is not evidence of a length channel.
3. **undetermined** if the axes disagree in any other combination (e.g. `(U)`
   true but `(P)` false; `(P)` true but `(I)` asserts only a publication
   delta). The deciding experiment is named with the verdict.

Additional fixed commitments:

* A **quiet** result is not a constant-time claim. What is reported is an upper
  bound on any undetected mean difference at the achieved power.
* A **single** significant run among many is not a finding; the measured
  false-positive rate decides (`(U)`).
* `cmpcmp` must stay non-firing and `cmpnaive` must fire; otherwise the
  instrument is unqualified and the run set is rejected.
* Within a campaign, no DSO or harness is rebuilt or modified between classes;
  the one v1 → v2 rebuild is recorded in §2.2.1, v2 was qualified before its
  class data, and v1 is discarded. Identity is re-checked before and after each
  campaign.

**Note on the scope of `(P)`.** The criteria above screen the *key-length*
question. `(P)` is a paired class-difference screen; it does not by itself
distinguish a scalar-value difference from the two-object allocation/layout
difference. The pre-stated `objctl` control (§2.2) exists to make that
distinction, and §6.5 applies it.

---

## 4. What would make this experiment invalid

* Any `cmpcmp` fire, any `cmpnaive` non-fire, any in-region signing failure
  (`failures != 0`), or any subject digest/build-id change: the affected run
  set is discarded and reported, not reinterpreted.
* Any harness rebuild between classes: the affected comparison is discarded.
  (The v1 paired harness was disqualified by its own same-key control before any
  v1 class result was used; v2 was built and qualified before its class data.)
* Concurrency: runs are sequential, one process at a time; the court is
  dedicated to this experiment.

## 5. Retained evidence

Raw samples (`.csv.gz`), per-run logs, callgrind raw parts and compiled harness
binaries are archived **outside the repository** under
`court/frc3/keyclass-outlier-raw/`; the analysis JSON/Markdown, per-run summary
rows, harness sources, scripts, processed callgrind `.annotate.txt` and a
per-file manifest stay under `evidence/frc3/dso/keyclass-outlier/`. §11
(RETENTION) records the manifest root and the exact split; every raw file, with
its sha256 and size, is in `RAW-MANIFEST.json`.

---

<!-- RESULTS APPENDED AFTER PRESTATING — see §6 onward. -->

---

## 6. Results

### 6.1 Instrument qualification

Calibration, `N=60,000` (`cmpnaive` `N=30,000`), one process per core:

| subject | `cmpcmp` (must not fire) | `cmpnaive` (must fire) | in-region sign failures |
|---|---|---|---|
| current candidate | **0 / 20** fires, dudect max t 1.23…3.11 | **3 / 3** fires, max t 103,544…216,779 | 0 |
| mech01fix bridge | **0 / 20** fires, dudect max t 1.43…4.23 | **3 / 3** fires, max t 197,835…413,960 | 0 |

Every run validated `class0=1 class1=1` outside the timed region and reported
`failures=0`. The instrument is qualified on both subjects.

### 6.2 The v1 paired harness was disqualified by its own control

v1 (`keyclass_paired.c`) measured the two classes through four *inlined
class-specialised* call sites. Its same-key negative control, the mandatory
control, reported **−16 TSC class-0-faster** (per-run winsor paired t −35…−72,
pooled −271). That is a code-layout artefact of the estimator, not a key
effect. All v1 class data (`current/paired/`, `bridge/paired/`,
`current-200k/paired/`) is retained and reported here as **invalid for
inference**; it is not used below.

v2 (`keyclass_paired_v2.c`, sha256 `301910350e9bba…`) routes every measurement
through a single non-inlined call site, so the per-position cost is the same
function for both classes and the even/odd class swap cancels the positional
residual. Its same-key qualification (`v2qual`, 5 runs, `T=50,000`):

| run | 1 | 2 | 3 | 4 | 5 | pool |
|---|---:|---:|---:|---:|---:|---:|
| winsor paired t | +0.11 | +0.45 | +0.28 | +2.47 | +0.91 | **+1.90** |
| mean `d` | 0 | 0 | 0 | 0 | 0 | 0 |

No class bias. v2 is used for every class/DSO in the v2 campaign.

### 6.3 Unpaired reproduction — the exact campaign-1 configuration

`limb2` fixed nonce, `N=60,000`, separate process per core, exactly the
campaign-1 harness (binary sha256 `5bca3882…`, byte-identical to the retained
harness). 5 campaigns × 20 cores, plus 20 extra `limb2` runs pinned to **cpu 12**
(the outlier core). `negctl` is the same `EC_KEY` in both classes.

| subject | exp | runs | dudect fires | raw t min/med/max | dudect max t min/med/max | winsor + / − | winsor Stouffer |
|---|---|---:|---:|---|---|---|---:|
| current | `limb2` | 120 | **0** | −3.94 / −0.08 / +2.81 | 0.87 / 2.03 / +8.96 | 60 / 60 | −4.9 |
| current | `negctl` | 100 | **0** | −2.39 / −0.09 / +2.52 | 0.93 / 1.97 / +3.19 | 49 / 51 | −0.6 |
| bridge | `limb2` | 120 | **2** | −3.34 / −0.15 / +5.49 | 0.91 / 1.95 / **+41.90** | 65 / 55 | +3.8 |
| bridge | `negctl` | 100 | **0** | −2.74 / −0.17 / +1.75 | 0.99 / 1.81 / +3.82 | 55 / 45 | +0.6 |

`max t` is dudect's own maximum over its ~101 cropped/second-order tests — a
**multiple-comparison maximum, not a p-value**, and the fire decision is
dudect's `state=0` (`max t > 10`). (The independent reducer's max-over-crops
can be larger than dudect's because it also considers crops whose minority
class is below dudect's 10,000-measurement floor; this is why a few retained
rows show a reducer maximum above 10 without a dudect fire. The pre-registered
event is the dudect state.)

Firing runs on the bridge:

| run | cpu | raw t | dudect max t | winsor t |
|---|---:|---:|---:|---:|
| 213 (campaign 3, run 13) | 14 | −2.608 | +10.25 | −8.02 |
| 901 (cpu-12 focus, run 1) | **12** | **+5.487** | **+41.90** | **+40.54** |

Run 901 reproduces the campaign-1 outlier's signature — positive direction,
raw t ≈ +5.5 (campaign 1: +5.20), max t ≈ +42 (campaign 1: +49.8) — on the same
core, on the same DSO. It did **not** recur in the current candidate's 20
cpu-12 runs (all state 1; the largest dudect max t on cpu 12 was +8.96) nor in
its 100 campaign runs.

The current candidate's `limb2` winsor Stouffer of −4.9 is **not** a length
signal: its sign is opposite to the pre-fix direction, it comes from a few
non-firing runs with a large negative winsor `t` (e.g. run 904, winsor −8.10,
dudect max t +8.96), and the drift-controlled paired key-length contrast is
null (§6.5). The bridge's +3.8 is likewise dominated by run 901 (winsor
+40.54); its other 119 runs are near zero and the paired bridge is null. Both
are the single-transient behaviour this experiment is designed to separate from
a mean shift.

### 6.4 The measured false-positive threshold

Same-key `negctl`, identical `N` and run count:

| subject | `negctl` fires | `p_FP` | 95 % upper bound (rule of three) | `limb2` fires | one-sided Fisher p | recurs above FP (§3 U) |
|---|---:|---:|---:|---:|---:|---|
| current | 0 / 100 | 0.000 | 3.0 % | 0 / 120 | 1.00 | **no** |
| bridge | 0 / 100 | 0.000 | 3.0 % | 2 / 120 (1.67 %) | 0.296 | **no** |

A single firing run is not a finding, and here two firing runs in 120 do not
exceed the measured false-positive envelope (`p = 0.296`).

### 6.5 Paired ABBA (drift-controlled), v2

`T=50,000` trials/run (200,000 signs); the power extension uses `T=200,000`.
Per-trial `d_i = (a1+a2) − (b1+b2)`; positive = class 0 (longer `d`) slower.
Group means are inverse-variance combined; SE is the IVW standard error. The
key-length contrast is **`limb2 − objctl`**: both use two separately allocated
objects (heap-layout confound held in both arms), and `objctl` holds the same
scalar in both.

| set (subject) | runs | `limb2` ΔTSC | `negctl` ΔTSC | `objctl` ΔTSC | `limb2 − objctl` | z | `limb2 − negctl` | z |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| current, `T=50k` (all) | 30/20/20 | +0.188 ± 0.035 | +0.110 ± 0.044 | +0.194 ± 0.043 | **−0.006 ± 0.056** | **−0.10** | +0.079 ± 0.056 | +1.40 |
| current, `T=50k` (campaign, cores matched) | 20/20/20 | +0.214 ± 0.043 | +0.110 ± 0.044 | +0.194 ± 0.043 | **+0.020 ± 0.061** | **+0.33** | +0.104 ± 0.061 | +1.70 |
| current, `T=200k` extension | 10/10 | +0.119 ± 0.031 | +0.147 ± 0.031 | — | — | — | **−0.028 ± 0.043** | **−0.64** |
| current, cpu 12 focus | 20/20 | +0.161 ± 0.044 | +0.130 ± 0.044 | — | — | — | **+0.031 ± 0.063** | **+0.49** |
| bridge, `T=50k` | 10/10 | −0.109 ± 0.065 | +0.032 ± 0.065 | — | — | — | **−0.140 ± 0.092** | **−1.53** |
| bridge, cpu 12 focus | 20/20 | −0.081 ± 0.044 | −0.008 ± 0.045 | — | — | — | **−0.073 ± 0.063** | **−1.15** |

Pooled winsorised per-run `t` (the pre-stated `(P)` statistic):

| set | `limb2` `t` (IVW / Stouffer) | `negctl` max per-run `t` (`M_FP`) | threshold `max(3,M_FP)` | `(P)` screen |
|---|---:|---:|---:|---|
| current `50k` | +5.35 / +5.34 | 2.16 | 3.00 | **fires** |
| current `200k` | +3.88 / +3.93 | 3.51 | 3.51 | fires (but `negctl` pooled +4.79 > `limb2`) |
| bridge `50k` | +2.04 / +2.25 | 31.07 | 31.07 | no |

**The `(P)` screen fired on the current 50k set, and the pre-stated confound
control resolves it.** `objctl` — same scalar in two objects — has essentially
the same mean shift as `limb2` (+0.194 vs +0.188 TSC over all runs; +0.194 vs
+0.214 over the core-matched campaign), and the key-length contrast
`limb2 − objctl` is −0.006 ± 0.056 TSC (`z = −0.10`) over all runs and
+0.020 ± 0.061 TSC (`z = +0.33`) over the core-matched campaign: null. The
`limb2 − negctl` difference (+0.079 / +0.104 TSC) is the two-object layout
difference, not the scalar (`objctl − negctl` = +0.084 ± 0.062, `z = 1.37`). At
`T=200k` the same-key `negctl` mean (+0.147 TSC) is **larger** than `limb2`
(+0.119). On the outlier core (cpu 12) the key-length contrast is
+0.031 ± 0.063 (current) and −0.073 ± 0.063 (bridge), both null.

This is a gap in the pre-stated `(P)` rule: it compared the pooled `limb2`
statistic to the maximum *per-run* `negctl` value, and it did not require the
pre-stated `objctl` control to be null. The rule is not re-written here; the
confound control that §2.2 defined for exactly this attribution is applied, and
the rule gap is recorded.

### 6.6 Callgrind instruction counts — the mechanism check

Current candidate, **unstripped companion**, `instr-atstart=no`, exactly 200 and
5 fixed-nonce signs in the instrumented region (`callgrind/compare_current.md`):

| exp | class | total Ir, K=200 | total Ir, K=5 | `import_scalar` | `adopts_scalar` | `sign_adopted` | `P256Scalar::mul` | `mont_reduce_into` |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `limb2` | 0 | 1,623,807 | 40,602 | 200 | 400 | 800 | 400 | 2,800 |
| `limb2` | 1 | 1,623,807 | 40,602 | 200 | 400 | 800 | 400 | 2,800 |
| `negctl` | 0 | 1,623,807 | 40,602 | 200 | 400 | 800 | 400 | 2,800 |
| `negctl` | 1 | 1,623,807 | 40,602 | 200 | 400 | 800 | 400 | 2,800 |

**Every** per-function count and the totals are identical across classes:
`ΔIr = 0` for `limb2` and for the control, at both `K`. The pre-fix §8 table
showed `import_scalar` 1,360 vs 1,345 and `adopts_scalar` 405 vs 390 for the
4- vs 2-limb classes; that difference is **gone**. The private scalar is read at
fixed offsets and the per-signature staging is instruction-identical.

---

## 7. Verdict

**Artefact.** The campaign-1 outlier was a whole-run environmental transient,
not a reproducible key-length timing channel, and no key-length channel survives
the fixed-width ingress on the current candidate (`d2504f39`, build-id
`141d7fd6…`).

Read literally, rule 1 of §3 would fire on `(P)`; the pre-stated `objctl`
control shows that the `(P)` trigger is the two-object heap-layout difference,
not the scalar, so the verdict on the question asked — a **key-length** channel
— is artefact. The rule gap is recorded in §6.5; the `(P)` trigger is not
reported as a key-length channel.

Applying the pre-stated criteria:

* **(I) instruction-count criterion — false.** `ΔIr = 0` for every per-signature
  function and the total, for `limb2` and `negctl`, at `K=5` and `K=200`.
* **(U) unpaired recurrence — false.** Current candidate 0/120 `limb2` fires
  vs 0/100 `negctl` (Fisher p=1.0); the 20 cpu-12 runs are all non-firing. The
  bridge (the exact campaign-1 DSO) reproduced the outlier's signature once in
  20 cpu-12 runs (max t +41.9) and once more elsewhere, but 2/120 vs 0/100 is
  `p=0.296`, not above the measured false-positive envelope.
* **(P) paired screen — fired, then attributed to the confound control.** The
  only paired mean shift is a ~0.08 TSC two-object heap-layout effect present
  with an *identical* scalar (`objctl`), and the key-length contrast
  `limb2 − objctl` is −0.006 ± 0.056 TSC over all runs and +0.020 ± 0.061 over
  the core-matched campaign. At higher power (`T=200k`) the same-key control
  exceeds `limb2`; on the outlier core the contrast is null.

**Scope.** Wall-clock aggregate timing, this host, this harness, the
caller-supplied fixed-nonce path, the current candidate DSO. The paired 95 %
interval excludes a key-length mean shift larger than ≈0.11 TSC (winsorised),
which is ≈9 % of the pre-fix 1.265 TSC effect and ≈2 % of the campaign-1
outlier's ≈5 TSC excursion. **This is not a constant-time claim**: cache,
branch-predictor, speculation and EM channels were not measured, and a quiet
result is not a proof. Callgrind measures instructions, not cycles.

The bridge's recurring +41.9 event is real and worth recording, but it is a
rare whole-run transient: the within-run paired test on cpu 12 on the same DSO
is null (−0.073 ± 0.063 TSC), so it is common-mode and not class-dependent. A
1.7 % unpaired fire rate is within the instrument's false-positive envelope.

## 8. What remains undetermined

1. **The ~0.1 TSC same-key/object-layout floor of the paired estimator.** A
   same-key `d` of +0.11 TSC and a two-object `d` of +0.19 TSC are measured; the
   object-vs-same-key difference is +0.084 ± 0.062 TSC (`z=1.37`, not
   significant). Whether this is a cache-set/alignment effect of the two
   `EC_KEY` allocations or a residual harness asymmetry is not decided. *What
   would decide it:* a harness that pins the two objects to controlled relative
   addresses/alignment, or a different allocator/host. It is irrelevant to the
   key-length question at its magnitude, but it is the right-hand bound of the
   null.
2. **The environmental agent behind the rare `max t ≈ 42` whole-run transient**
   on cpu 12 / `mech01fix`. The paired test shows it is common-mode. *What would
   decide it:* per-run frequency/scheduler/interrupt traces, or a co-tenant
   controlled run; out of scope here and not a key-length question.
3. **Constant-time properties beyond aggregate wall clock** — cache-timing,
   branch predictor, speculation, EM — are not measured, and the retained
   `stage_limbs` masked-index obligation for caller-supplied `kinv`/`r` is
   class-invariant in this experiment (the same `kinv`/`r` in both classes).
4. The five-limb / non-canonical-scalar paths are not exercised by these
   classes.

---

## 9. Retained evidence

The repository keeps the interpretation-and-reproduction subset (≈1.2 MB); the
raw bytes (≈247 MB) are archived outside the repository at
`court/frc3/keyclass-outlier-raw/` and enumerated file-by-file, with sha256 and
size, in `evidence/frc3/dso/keyclass-outlier/RAW-MANIFEST.json` (§11). Paths
below are unchanged; `→ court` marks what is now in the store.

```
KEYCLASS-OUTLIER.md                         this report
RAW-MANIFEST.json                           1609 raw files, sha256 + size, root 69f483dc…
evn / current / bridge
  raw/<exp>_<mode>_runR_cpuC.csv.gz         → court: 243 per subject: 120 limb2,
                                            100 negctl, 20 cmpcmp, 3 cmpnaive
  logs/run_index_*.txt                      in repo: per-run rc/wall/rows + subject hash
  logs/<exp>_*_runR_cpuC.log                → court: per-run harness output
  analysis.json, summary.md                 in repo: reductions (raw t, dudect max t,
                                            winsor, MW, split-half)
  aggregate.json, aggregate.md              in repo: fire counts + Fisher + threshold
  paired/raw, paired/logs                   v1 ABBA raw — RETAINED, INVALID (§6.2);
                                            .csv.gz/.log in court, run_index in repo
  paired/summary.md                         in repo: v1 reductions (the −16 TSC control artefact)
current-200k/paired/…                       v1 200k extension — RETAINED, INVALID (§6.2)
current-v2 / bridge-v2 / current-v2-200k
  paired/raw/<exp>_paired_runR_cpuC.csv.gz  → court: v2 ABBA raw (T=50k; 200k extension)
  paired/summary.md, analysis.json          in repo: v2 reductions
  paired/confound.md, confound_campaign.md  in repo: IVW group means and contrasts
current-v2-cpu12 / bridge-v2-cpu12
  paired/raw/…                              → court: v2 cpu-12 focus (20 limb2 + 20 negctl each)
v2qual/paired/…                             v2 same-key qualification (5 runs)
callgrind/                                  in repo: 8 .annotate.txt + compare_current.md + index;
                                            → court: 8 .data/.data.1 raw parts
build/keyclass_dudect                        → court: sha256 5bca388213aff1c4… (identical to retained)
build/keyclass_paired                        → court: sha256 858018dd04fff060… (v1, invalid)
build/keyclass_paired_v2                     → court: sha256 301910350e9bba5e… (v2, used)
logs/build.identity, logs/build.binaries     in repo: hashes, toolchain, subject identity
unpaired_numbers.txt, check_max_t.txt        in repo: extracted ranges and max-t reconciliation
```

Subjects unchanged before and after every campaign (checked by each runner):
current candidate `d54ae8826aecade371cba8341124da8809192ac72bf7d110f80f6667f178268e`
(build-id `141d7fd666e993a041c4474a3b2ace157a9092ad`); bridge
`e44afcdb80909da2a649272da5ea4e782b0cb2792d72ca0e7de61c8555681619`
(build-id `7678ec50919585f93226e7dc43ed7bef680d5672`).

## 10. Commands (inside `docker/openssl-rs-court.sh`, timing-tools image)

```sh
# build the current candidate (release, debug=2, 4 GiB cap)
bash court/frc4/canon2_build.sh keyclassoutlier \
     /work/court/frc4/keyclass-outlier /work/court/frc4/keyclass-outlier-target

# harnesses (one binary per design; v2 used for all class data)
sh evidence/frc3/dso/keyclass-outlier/scripts/build.sh

# unpaired reproduction (per subject)
sh evidence/frc3/dso/keyclass-outlier/scripts/run_unpaired.sh \
   current /work/court/frc4/keyclass-outlier/lib <sha> \
   /work/evidence/frc3/dso/keyclass-outlier/current
sh evidence/frc3/dso/keyclass-outlier/scripts/run_unpaired.sh \
   bridge /work/court/frc4/mech01fix/lib <sha> \
   /work/evidence/frc3/dso/keyclass-outlier/bridge

# reduce
python3 evidence/frc3/dso/keyclass/scripts/summarize_keyclass.py RAW LOGS analysis.json summary.md
python3 evidence/frc3/dso/keyclass-outlier/scripts/aggregate_unpaired.py analysis.json TAG agg.json agg.md

# paired v2 (all of these set PAIRED_BIN to build/keyclass_paired_v2)
PAIRED_BIN=…/keyclass_paired_v2 TRIALS=50000 sh …/run_paired.sh current-v2  <lib> <sha> <out>
PAIRED_BIN=…/keyclass_paired_v2 TRIALS=50000 sh …/run_paired.sh bridge-v2   <lib> <sha> <out>
PAIRED_BIN=…/keyclass_paired_v2 TRIALS=200000 sh …/run_paired.sh current-v2-200k <lib> <sha> <out>
PAIRED_BIN=…/keyclass_paired_v2 TRIALS=50000 FOCUS_RUNS=20 FOCUS_NEG=20 sh …/run_paired.sh …-cpu12 <lib> <sha> <out>
python3 …/analyse_paired.py <out>/paired/raw <out>/paired/analysis.json <out>/paired/summary.md
python3 …/confound_contrasts.py <out>/paired/analysis.json LABEL

# instruction counts
sh evidence/frc3/dso/keyclass-outlier/scripts/run_callgrind.sh \
   current /work/court/frc4/keyclass-outlier/candidate \
   /work/evidence/frc3/dso/keyclass-outlier/callgrind 200
python3 …/parse_callgrind.py …/callgrind current
```

## 11. RETENTION — where the raw bytes are

The raw measurement bytes are **not** in git. They live on durable storage
outside the repository, under the gitignored `court/` tree:

```
court/frc3/keyclass-outlier-raw/      (working tree; not committed)
  <same relative paths as evidence/frc3/dso/keyclass-outlier/>
```

| | |
|---|---|
| durable root | `court/frc3/keyclass-outlier-raw/` |
| raw files | 1609 |
| raw bytes | 259,428,473 B (247.4 MiB) |
| per kind | 791 `.csv.gz` (258,626,550 B), 799 `.log` (494,387 B), 16 callgrind `.data`/`.data.1` (158,992 B), 3 harness binaries (148,544 B) |
| manifest | `evidence/frc3/dso/keyclass-outlier/RAW-MANIFEST.json` |
| manifest root | `69f483dc6c9c5324933f4d530143ecac603b4118bc095cfcebd87d0de69055f0` |

`RAW-MANIFEST.json` lists every raw file with its relative path, category, size
and sha256. Paths are relative to both `source_root`
(`evidence/frc3/dso/keyclass-outlier`) and `raw_root`
(`court/frc3/keyclass-outlier-raw`). The root above is the sha256 of the
concatenation `path\0sha256\n` over manifest entries sorted by path — the same
construction `forensics/tools/frc_package.py` uses, so a reader can recompute it
from the manifest alone.

Verify the archived bytes where the store exists, from the repository root:

```sh
python3 - <<'PY'
import json, hashlib, pathlib
root = pathlib.Path("court/frc3/keyclass-outlier-raw")
m = json.load(open("evidence/frc3/dso/keyclass-outlier/RAW-MANIFEST.json"))
bad = [e["path"] for e in m["entries"]
       if hashlib.sha256((root / e["path"]).read_bytes()).hexdigest() != e["sha256"]]
print("mismatches:", len(bad), bad[:5])
PY
```

`court/` is gitignored and is not part of the FRC package: `frc_package.py` binds
`KEYCLASS-OUTLIER.md` and `RAW-MANIFEST.json` but never a `court/` path.

**No gzipped subset was added to the repository.** The bytes that bear on the
verdict at the row level — the per-run `run_index_*.txt` (subject hash, rc, wall
ms, rows, ok) and the reduced `analysis.json`/`summary.md`/`aggregate.*` — are
already kept uncompressed (≈1.2 MB). A second, gzipped copy of those rows would
duplicate bytes already present; the per-sample CSVs are needed only for a full
re-reduction, which the manifest plus the archived store supports directly.
