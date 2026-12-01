# KEYCLASS on candidate `2ec587d7` — calibrated key-class timing populations

Subject: the stripped FRC-4 candidate DSO `court/frc4/u1d6b0/lib/libcrypto.so.3`,
sha256 `2ec587d7bfe3441322e9bb29604b802c562d640ebb741619e4cf272d38a933bb`,
GNU build-id `9ec9249d7f40ba2a7e6491cc8489e16964759aa0`, as frozen in
`evidence/frc4/CANDIDATE-2ec587d7.json` (source commit `d6b0c395`, tree
`f6cf959b`). Nothing is rebuilt, modified or substituted; the digest and
build-id are checked before and after the harness build, before each run
script, and after the complete matrix.

This is the `MEASUREMENTS-2ec587d7.json` BOUNDARY gate "KEYCLASS timing
populations (dudect)": re-run the calibrated experiment on this exact artifact.

**The design and decision rule in §2 and §3 are pre-stated. They are the
calibrated design and the existing pre-stated rule of
`evidence/frc3/dso/KEYCLASS-OUTLIER.md` §2–§3, applied unchanged. Results were
appended at §5 after this section was written; no rule was changed after
numbers were seen.**

---

## 1. Identity and venue

All work runs inside `docker/openssl-rs-court.sh` (timing-tools image,
`valgrind 3.19.0`), cgroup cap `memory.max = 4 GiB`, `memory-swap = 4 GiB`,
`RLIMIT_DATA` 4 GiB, one heavy command at a time. Host `available` was measured
with the host-side `free -g`: **29 GiB** before the harness build and **26 GiB**
before the unpaired set (the minimal tools image has no `free`; those are the
measured host points, and the court's own peak was 0.66 GiB). At both, §24.4 cap
`min(4g, available − 8g) = 4g`; the floor was met. `logs/environment.txt` records
the host measurements and the court/cgroup facts.

| | value |
|---|---|
| stripped DSO (measurement subject) | `court/frc4/u1d6b0/lib/libcrypto.so.3` |
| subject sha256 | `2ec587d7bfe3441322e9bb29604b802c562d640ebb741619e4cf272d38a933bb` |
| build-id (all forms) | `9ec9249d7f40ba2a7e6491cc8489e16964759aa0` |
| unstripped companion (callgrind symbols only) | `court/frc4/u1d6b0/candidate/libcrypto.so.3` |
| unpaired harness | `evidence/frc3/dso/keyclass/harness/keyclass_dudect.c` (retained; not modified) |
| paired harness | `evidence/frc3/dso/keyclass-outlier/harness/keyclass_paired_v2.c` (v2; v1 is retained but disqualified by its own control, KEYCLASS-OUTLIER §6.2, and is not used) |
| raw samples | retained outside git under `court/frc3/keyclass-2ec587d7-raw/`, enumerated with sha256/size in `evidence/frc3/dso/keyclass-2ec587d7/RAW-MANIFEST.json` |
| reduced evidence | `evidence/frc3/dso/keyclass-2ec587d7/` (indices, logs, analysis JSON/Markdown) |

The two harnesses are built **once** against this subject (headers from
`artifacts/phase2/install/include`, linked `-l:libcrypto.so.3`, loaded with
`LD_LIBRARY_PATH`); they are not rebuilt between classes, runs or DSOs.

---

## 2. Pre-stated design

### 2.1 Unpaired populations (dudect)

The campaign-1 configuration: fixed nonce, reported batch `N = 60,000`, one
process per run pinned with `taskset`, five campaigns × twenty cores `2…21`,
separate process per run. With `negctl`, both classes index the same `EC_KEY`
(same-key false-positive control). With `objctl`, two separately allocated
`EC_KEY` objects hold the same scalar (object/heap-layout control).

| population | class 0 | class 1 | runs | N |
|---|---|---|---:|---:|
| `limb2` | `8000…0001` (4 limbs) | `2^127+1` (2 limbs) | 100 | 60,000 |
| `len` | `2^255+1` (4 limbs) | `2^159+1` (3 limbs) | 100 | 60,000 |
| `wt` | weight 2 | weight 129, same length | 100 | 60,000 |
| `negctl` | `2^255+1` | **same `EC_KEY` object** | 100 | 60,000 |
| `objctl` | `2^255+1` | same scalar, **separate object** | 100 | 60,000 |

Plus the pre-stated same-core focus: **20 additional `limb2` runs pinned to
cpu 12**, the core of the campaign-1 outlier. Plus the calibration pair:
`cmpcmp` (fixed-time `CRYPTO_memcmp`, must not fire) 20 runs at `N = 60,000`,
and `cmpnaive` (variable-time memcmp, must fire) 3 runs at `N = 30,000`.
Every run validates one sign+verify per class outside the timed region and
reports `failures=0`; a non-zero in-region failure or a failed validation
rejects the run.

### 2.2 Paired ABBA (drift-controlled), v2

`T = 50,000` trials per run (200,000 signs), palindrome `A,B,B,A` / `B,A,A,B`
with all four measurements through one non-inlined call site, both key objects
warmed. Per trial `d_i = (a1+a2) − (b1+b2)`; positive = class 0 (longer `d`)
slower. Main set: **20 `limb2`, 20 `negctl`, 20 `objctl` runs** (cores 2…21).
Focus set: **20 `limb2` + 20 `negctl` runs pinned to cpu 12**. The key-length
contrast is `limb2 − objctl` (both arms have two objects; `objctl` holds the
same scalar in both), the pre-stated confound control for §3(P).

### 2.3 Callgrind (instruction counts)

`valgrind --tool=callgrind --instr-atstart=no` over exactly `K = 200` and
`K = 5` fixed-nonce signs per class for `limb2` and `negctl`, on the
**unstripped** companion of the same build-id (symbols only, no code
difference). `ΔIr = Ir(class 0) − Ir(class 1)`, total and per function.

---

## 3. Pre-stated decision rule (existing rule, unchanged)

Taken verbatim in substance from `KEYCLASS-OUTLIER.md` §3. An unpaired run
**fires** iff dudect reports `state=0` (`max|t| > 10` over its ~101
cropped/second-order tests; that maximum is a multiple-comparison maximum, not
a p-value). `f_L`, `f_N` are firing counts for `limb2` and `negctl`;
`p_FP = f_N / R` is the measured same-key false-positive rate.

* **(U) unpaired recurrence:** `limb2` recurs above the instrument's
  false-positive rate iff `f_L > f_N` **and** a one-sided Fisher exact test on
  the 2×2 table gives `p < 0.05`. Otherwise it does not.
* **(P) paired corroboration:** with `M_FP` = the maximum `|winsorised paired
  t|` over the paired `negctl` runs, `limb2` is corroborated iff the pooled
  winsorised paired `t` over all `limb2` runs is `> max(3, M_FP)`, **and** its
  sign is positive, **and** at least 75 % of individual runs have positive
  winsorised paired `t`. The pooled `t` is the inverse-variance combination
  `Σ(mean_r/se_r²) / sqrt(Σ(1/se_r²))`; the Stouffer Z must agree before a
  positive is believed.
* **(I) instruction-count:** a per-signature instruction-count difference is
  attributable to the private-scalar ingress iff `ΔIr ≠ 0` in the functions
  that stage/import/consume `d` per signature (`stage_private_scalar`,
  `adopts_scalar`, `try_sign_scalar*`, `sign_adopted`, `import_scalar`,
  `stage_limbs` called on `d`). A `ΔIr` confined to signature-output
  publication is recorded separately and is not an ingress channel.

Verdict mapping, fixed in advance:

1. **residual channel** if `(I)` is true **or** `(P)` is true; in either case
   localise the mechanism (function/offset) rather than reporting a statistic.
2. **artefact** if `(I)` is false **and** `(P)` is false **and** `(U)` is false.
3. **undetermined** if the axes disagree in any other combination; the deciding
   experiment is named with the verdict.

The existing adjudication's recorded interpretation of the scope of `(P)`
(KEYCLASS-OUTLIER §3 note, §6.5, §7) is applied unchanged: `(P)` is a paired
class-difference screen; a **key-length** verdict also requires the pre-stated
`objctl` confound control. The report states the literal `(P)` outcome **and**
the `limb2 − objctl` attribution, exactly as §6.5/§7 did. The recorded rule gap
(it compared pooled `limb2` to the maximum per-run `negctl` `t` without
requiring `objctl` to be null) is not repaired or rewritten here.

Fixed commitments: a quiet result is not a constant-time claim, only an upper
bound at the achieved power; a single significant run among many is not a
finding; `cmpcmp` must not fire and `cmpnaive` must fire or the run set is
rejected; no DSO or harness rebuild between classes; identity re-checked before
and after.

**Invalidation.** Any `cmpcmp` fire, `cmpnaive` non-fire, in-region signing
failure, or subject digest/build-id change discards the affected run set;
concurrency or a harness change between classes discards the affected
comparison. A partial run set is reported as partial, never as a pass.

---

## 4. Results

### 4.1 Identity and venue

The subject was verified immediately before the harness build, by each runner
before and after its run set, and again after the complete matrix:
`2ec587d7bfe3441322e9bb29604b802c562d640ebb741619e4cf272d38a933bb`,
build-id `9ec9249d7f40ba2a7e6491cc8489e16964759aa0` — unchanged throughout.
Nothing was rebuilt or substituted.

Both harness binaries are **byte-identical to the retained instruments** already
used by the campaign: unpaired `5bca388213aff1c4f732fa87d324e5d069ed74d4e026e498b25ac5097c275276`
and paired v2 `301910350e9bba5ebccb2c36e69ab959fcad5d410579c099a386329d2b20ddf2`
(`logs/build.binaries`). The instrument is therefore the calibrated one, not a
new build with new code layout.

Venue: `openssl-rs-court-tools:1` (valgrind 3.19.0), cgroup `memory.max =
4,294,967,296 B`, `memory-swap` 4 GiB, `RLIMIT_DATA` 4 GiB, `CAP_PERFMON`
present. Host `available` was 29 GiB before the harness build and 26 GiB before
the unpaired set (§24.4 cap `min(4g, available − 8g) = 4g` at both); one heavy
command at a time. Court `memory.peak = 707,194,880 B` (0.66 GiB) at the 4 GiB
cap, `memory.events oom=0 oom_kill=0`. `logs/environment.txt` records the same.

### 4.2 Instrument qualification

| mode | runs | dudect fires | max \|t\| range | raw t range | expected |
|---|---:|---:|---|---|---|
| `cmpcmp` (fixed-time `CRYPTO_memcmp`) | 20 | **0** | −2.66 … +2.90 | −2.31 … +1.86 | must not fire — **ok** |
| `cmpnaive` (variable-time memcmp) | 3 | **3** | −4.60e5 … −1.61e5 | −1325.8 … −1023.2 | must fire — **ok** |

Every one of the 543 unpaired runs validated `class0=1 class1=1` outside the
timed region and reported `failures=0`; no run was rejected (`run_index_subject.txt`:
543 `ok`, zero `bad_*`). The instrument is qualified on this subject.

### 4.3 Unpaired populations

Fixed nonce, `N = 60,000` reported batch (120,000 signs per run, one warm-up
batch discarded), one process per core. Positive winsor t / negative MW z mean
**class 0 (longer scalar) is slower**. Fires are dudect `state=0`.

| population | runs | fires | winsor75 +/− | Stouffer Z winsor | Stouffer Z MW | median winsor t | median winsor ΔTSC |
|---|---:|---:|---:|---:|---:|---:|---:|
| `limb2` (4 vs 2 limbs) | 120 (100 campaign + 20 cpu 12) | **0** | 59 / 61 | −0.3 | +0.8 | −0.04 | −0.006 |
| `len` (4 vs 3 limbs) | 100 | **0** | 36 / 64 | −2.8 | +2.8 | −0.31 | −0.057 |
| `wt` (weight 2 vs 129) | 100 | **1** (run 414, cpu 15) | 40 / 60 | −5.9 | +6.4 | −0.20 | −0.037 |
| `negctl` (same `EC_KEY` object) | 100 | **0** | 48 / 52 | −0.8 | +1.1 | −0.03 | −0.004 |
| `objctl` (same scalar, two objects) | 100 | **0** | 41 / 59 | −2.0 | +2.4 | −0.20 | −0.035 |

The single `wt` fire is the whole-run-transient signature already documented
for this harness: raw t only **−1.848**, dudect max \|t\| **−47.3**, winsor t
**−38.22**, median ΔTSC −5.27. It is one run in 100 on cpu 15 (not the outlier
core 12); the same-key control fired 0/100 at the identical `N`. The
cross-run `len`/`wt`/`objctl` negative Z values are *not* the pre-stated
detector (which is the fire rate), they are small (median shifts ≤0.06 TSC),
they share their sign with the same-key control, and the paired design (below)
does not reproduce them. They are reported, not promoted.

### 4.4 Measured false-positive rate and criterion (U)

The same-key control (`negctl`, identical `N` and run count) fired **0/100**.
`p_FP = 0.000`; the 95 % upper bound by the rule of three is **3.0 %**. At
`R = 100` per class a `limb2` fire count must reach **5/100** before a one-sided
Fisher test against 0/100 gives `p < 0.05` (4/100 gives `p = 0.061`); that is
the threshold any positive result must beat at this sample size.

* `limb2` campaign: **0/100** fires; `negctl`: **0/100**; one-sided Fisher
  `p = 1.00`. Including the 20 cpu-12 focus runs: **0/120** vs 0/100, `p = 1.00`.
* **(U) is false.** The campaign-1 outlier does not recur above the instrument's
  measured false-positive rate on this candidate.

### 4.5 Paired ABBA (drift-controlled), v2 — criterion (P)

The pre-stated main set is the 20-core campaign (runs 1–20), `T = 50,000`
trials/run. `M_FP = max |winsor paired t|` over the campaign `negctl` runs.

| set | `limb2` ΔTSC (IVW) | pooled winsor t | Stouffer | positive runs | `negctl` M_FP | threshold | (P) |
|---|---:|---:|---:|---:|---:|---:|---|
| campaign (20 `limb2`/20 `negctl`/20 `objctl`) | +0.0054 ± 0.0257 | +0.21 | +0.53 | 65 % | 2.48 | 3.00 | **false** |
| cpu-12 focus, set B (20/20) | +0.0308 ± 0.0258 | +1.19 | +1.32 | 65 % | 2.22 | 3.00 | **false** |
| cpu-12 focus, set A (20/20, independent re-execution) | −0.0655 ± 0.0252 | −2.60 | −2.53 | 35 % | 2.11 | 3.00 | **false** |
| all 40 `limb2`/40 `negctl` retained (campaign + focus A) | −0.0308 ± 0.0180 | −1.71 | −1.42 | 50 % | 2.48 | 3.00 | **false** |

`objctl` (same scalar, two objects — the heap-layout/same-key control) is
−0.0114 ± 0.0249 TSC in the campaign. The pre-stated key-length contrast with
the two-object layout held in both arms is **`limb2 − objctl` = +0.0168 ± 0.0358
TSC, z = +0.47** (over all 40 `limb2` and 20 `objctl`: −0.0193 ± 0.0308 TSC,
z = −0.63). Null. The same-key floor is the previously recorded one: `negctl`
+0.0454 ± 0.0251 TSC in the campaign (vs `objctl` −0.0114, contrast −0.057
± 0.035, z = −1.61), i.e. ≈0.05 TSC, not decided further here.

Two independent cpu-12 focus replications disagree in **sign** (+1.19 vs −2.60
pooled t) at the same trials and cores. That is direct evidence that the
remaining ~0.05–0.07 TSC fluctuation is environmental at this scale, not a
stable class effect. **(P) is false on every pre-stated reading.**

### 4.6 Callgrind instruction counts — criterion (I)

Unstripped companion, same build-id, `instr-atstart=no`, exactly `K` signs in
the instrumented region (`callgrind/compare_subject.md`):

| exp | K | total Ir c0 | total Ir c1 | ΔIr | `import_scalar` | `adopts_scalar` | `sign_adopted` | `P256Scalar::mul` | `mont_reduce_into` |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `limb2` | 200 | 1,631,407 | 1,631,407 | **0** | 200/200 | 400/400 | 600/600 | 400/400 | 2800/2800 |
| `limb2` | 5 | 40,792 | 40,792 | **0** | 5/5 | 10/10 | 15/15 | 10/10 | 70/70 |
| `negctl` | 200 | 1,631,407 | 1,631,407 | **0** | 200/200 | 400/400 | 600/600 | 400/400 | 2800/2800 |
| `negctl` | 5 | 40,792 | 40,792 | **0** | 5/5 | 10/10 | 15/15 | 10/10 | 70/70 |

Every per-signature ingress/staging function and the total are instruction
identical across classes for both populations. **(I) is false.** This is the
post-fix fixed-width ingress: the pre-fix `import_scalar` 1,360/1,345 and
`adopts_scalar` 405/390 difference is absent on this build.

**Localisation of the single `wt` fire.** The weight classes were also run
through callgrind as a localisation extra (not part of criterion I): `wt` c0
and c1 are identical in total Ir (1,631,407 at K=200; 40,792 at K=5) and in
every per-function count (`callgrind/compare_wt.md`). The fire therefore has no
instruction-count correlate; it is a wall-clock whole-run transient, not a
weight-dependent instruction path.

### 4.7 Sample counts and independent runs

| set | independent runs | reported samples | retained rows | timed signs |
|---|---:|---:|---:|---:|
| unpaired (5 populations × 100 + 20 cpu-12 focus) | 520 | 60,000/run | 31,199,480 | 62.4 M (warm-up discarded) |
| calibration (`cmpcmp` 20, `cmpnaive` 3) | 23 | 60,000 / 30,000 | 1,289,977 | 2.6 M |
| paired campaign (20/20/20) | 60 | 50,000 trials/run | 3,000,000 | 12.0 M |
| paired cpu-12 focus B (20/20) | 40 | 50,000 trials/run | 2,000,000 | 8.0 M |
| paired cpu-12 focus A (20/20, retained, not used for the decision) | 40 | 50,000 trials/run | 2,000,000 | 8.0 M |
| callgrind (limb2, negctl, wt × 2 classes × K=200, 5) | 12 | K signs | — | 2×200 + 2×5 per exp |

Unpaired retained rows are after dudect's `i >= 10, cycles >= 0` filter
(`n0 + n1` ≈ 59,999 per run; ranges in `analysis.json`). Raw CSVs are
`.csv.gz`, one file per run, with the per-row class column, retained under
`court/frc3/keyclass-2ec587d7-raw/` and enumerated file-by-file (sha256 + size)
in `RAW-MANIFEST.json`: **1,421 files, 164,370,201 B, root
`4f11fb902087e02a8bc29aae89e1690e6f26c1f9723f3f5dcf26033b34eaad24`.**

---

## 5. Verdict (narrow form)

**No key-class timing difference is detected on this subject by the existing
pre-stated rule.** All three pre-stated axes are negative:

* **(U) false** — `limb2` 0/100 campaign fires (0/120 including focus) vs
  `negctl` 0/100; measured `p_FP = 0`, 95 % upper 3.0 %, Fisher `p = 1.00`.
* **(P) false** — campaign pooled winsor t +0.21 (Stouffer +0.53, 65 % positive)
  against threshold 3.00; both independent cpu-12 focus sets are also below
  threshold (one is the wrong sign); the confound-controlled key-length
  contrast `limb2 − objctl` is +0.017 ± 0.036 TSC (z = +0.47).
* **(I) false** — ΔIr = 0 at the total and at every private-scalar
ingress/staging function, for `limb2`, `negctl` and (localisation extra) `wt`,
at K=200 and K=5.

Under the rule's fixed mapping this is the **artefact / no-residual-channel**
branch: the pre-fix 4-vs-2-limb effect (+1.265 TSC, 20/20 runs on
`606b63c3…`) is not reproduced on `2ec587d7`; here the campaign paired ΔTSC is
+0.005 ± 0.026 TSC and the unpaired median is −0.006 TSC.

One `wt` run fired (1/100). It is reported, not promoted: it is a single
whole-run transient (raw t −1.85, cropped max −47.3) inside the measured
same-key false-positive envelope (0/100; 1/100 vs 0/100 Fisher `p = 0.50`), and
its classes are instruction-identical. The `len` population produced 0/100
fires; its descriptive cross-run Z is in the opposite direction to the pre-fix
length effect and shares its sign with the controls.

**Scope of this statement.** Aggregate wall-clock dudect timing on this host
(13th Gen Intel Core i9-13900K, 30 logical CPUs), this exact stripped DSO
(`2ec587d7…`, build-id `9ec9249d…`), the **caller-supplied fixed-nonce** path
(`ECDSA_do_sign_ex` with both `kinv` and `r` supplied), plus deterministic
callgrind instruction counts. It says nothing about the production
random-nonce `ECDSA_do_sign` path, cache/branch-predictor/speculation/EM
channels, other hosts, compilers or builds.

**Non-detection is not a constant-time proof.** It is an upper bound at the
achieved power on a mean shift in this aggregate: the paired campaign
key-length contrast is +0.017 ± 0.036 TSC (standard error), a 95 % interval of
±0.070 TSC (about 6 % of the pre-fix 1.265 TSC effect), and instruction counts
do not distinguish the classes. A quiet wall-clock result does not establish
constant time.

---

## 6. What remains undetermined

1. **The ~0.05 TSC same-key / object-layout floor** of the paired estimator
   (`negctl` +0.045 ± 0.025, `objctl` −0.011 ± 0.025 TSC). Whether this is a
   cache-set/alignment effect of the two `EC_KEY` allocations or a residual
   harness asymmetry is not decided here; it is the right-hand bound of the
   null, as in `KEYCLASS-OUTLIER.md` §8. What would decide it: controlled
   relative alignment of the two objects, or a different allocator/host.
2. **The production random-nonce path** was not re-run in this unit. The
   earlier random-nonce result is bound to `6054e5a7`/`606b63c3` and is not
   inherited by this artifact.
3. **Non-wall-clock channels** — cache timing, branch predictor, speculation,
   EM — are not measured. Callgrind counts instructions, not cycles.
4. **The `wt` negative cross-run Z (−5.9) and the `len` Z (−2.8)** are not
   attributed to the scalar: they are not the pre-stated detector, they are
   small, and the paired design does not reproduce a comparable shift. A
   weight-specific paired population would be required to pursue them; the v2
   harness has no `wt` class and was not modified.
5. **Generality** across CPUs, compilers, build profiles, other DSO builds, and
   the five-limb / non-canonical-scalar paths (not exercised by these classes).

---

## 7. Retained evidence

Interpretation-and-reproduction subset (in git):

```
evidence/frc3/dso/KEYCLASS-2ec587d7.md          this report
evidence/frc3/dso/keyclass-2ec587d7/
  scripts/build.sh                              one-shot harness build + subject checks
  scripts/run_unpaired_all.sh                   unpaired populations + calibration
  scripts/run_paired_all.sh                     paired v2 campaign/focus
  scripts/run_callgrind.sh                      instruction-count runs
  scripts/parse_callgrind_exps.py               Ir reduction (limb2/negctl, wt localisation)
  scripts/make_raw_manifest.py                  raw-store manifest
  build/keyclass_dudect                         sha256 5bca3882… (identical to retained)
  build/keyclass_paired_v2                      sha256 30191035… (identical to retained)
  logs/build.identity, build.binaries           subject/toolchain/binary identity
  logs/environment.txt                          host/court/cgroup at run time
  logs/run_index_subject.txt                    every unpaired run: rc/wall/rows/ok
  logs/console_unpaired.txt                     runner console
  analysis.json, summary.md                     unpaired reductions (raw t, max|t|, MW, winsor)
  aggregate.json, aggregate.md, headline.json   fire counts, Fisher, threshold
  paired-main/                                  campaign analysis + confound + index
  paired-cpu12/                                 cpu-12 focus analysis + confound + index
  callgrind/compare_subject.md, compare_wt.md   Ir comparisons
  callgrind/*.annotate.txt, index/identity      per-class annotations (12 runs)
  RAW-MANIFEST.json                             1,421 files, sha256 + size, root 4f11fb90…
```

Raw bytes (**not in git**) are under `court/frc3/keyclass-2ec587d7-raw/`
(gitignored): 683 `.csv.gz`, 683 per-run `.log`, 24 callgrind `.data`/`.data.1`,
12 `.annotate.txt`, 12 `.bench.log`, 7 index/identity files; 164,370,201 B.
Verify from the repository root with the `RAW-MANIFEST.json` check pattern in
`KEYCLASS-OUTLIER.md` §11 (substitute the path above).

---

## 8. Commands (inside `docker/openssl-rs-court.sh`, timing-tools image)

```sh
# dedicated 4 GiB tools court (one heavy command at a time)
OPENSSL_RS_COURT_NAME=openssl-rs-keyclass-2ec587d7 \
OPENSSL_RS_COURT_IMAGE=openssl-rs-court-tools:1 \
OPENSSL_RS_COURT_MEM=4g OPENSSL_RS_COURT_MEMSWAP=4g \
  bash docker/openssl-rs-court.sh up

sh evidence/frc3/dso/keyclass-2ec587d7/scripts/build.sh
sh evidence/frc3/dso/keyclass-2ec587d7/scripts/run_unpaired_all.sh \
   subject /work/court/frc4/u1d6b0/lib <sha> \
   /work/court/frc3/keyclass-2ec587d7-raw/subject
sh evidence/frc3/dso/keyclass-2ec587d7/scripts/run_paired_all.sh \
   paired-main /work/court/frc4/u1d6b0/lib <sha> \
   /work/court/frc3/keyclass-2ec587d7-raw/paired-main
LIMB2_RUNS=0 NEG_RUNS=0 OBJ_RUNS=0 FOCUS_RUNS=20 FOCUS_NEG=20 \
sh evidence/frc3/dso/keyclass-2ec587d7/scripts/run_paired_all.sh \
   paired-cpu12 /work/court/frc4/u1d6b0/lib <sha> \
   /work/court/frc3/keyclass-2ec587d7-raw/paired-cpu12
sh evidence/frc3/dso/keyclass-2ec587d7/scripts/run_callgrind.sh \
   subject /work/court/frc4/u1d6b0/candidate \
   /work/court/frc3/keyclass-2ec587d7-raw/callgrind 200
EXPS=wt sh evidence/frc3/dso/keyclass-2ec587d7/scripts/run_callgrind.sh \
   subject-wt /work/court/frc4/u1d6b0/candidate \
   /work/court/frc3/keyclass-2ec587d7-raw/callgrind 200

# reductions (retained reducers)
python3 evidence/frc3/dso/keyclass/scripts/summarize_keyclass.py \
  RAW/subject/raw RAW/subject/logs analysis.json summary.md
python3 evidence/frc3/dso/keyclass/scripts/headline_stats.py analysis.json headline.json
python3 evidence/frc3/dso/keyclass-outlier/scripts/aggregate_unpaired.py \
  analysis.json 2ec587d7 aggregate.json aggregate.md

# campaign-only analysis view for the pre-stated main set (symlinks; the
# raw bytes stay in paired-main, and the view is skipped by the manifest)
mkdir -p RAW/paired-main-campaign/paired/raw
for f in RAW/paired-main/paired/raw/*.gz; do
  case "$(basename "$f")" in
    *_run9[0-9][0-9]_cpu*.csv.gz) ;;
    *) ln -sf "$f" RAW/paired-main-campaign/paired/raw/ ;;
  esac
done
python3 evidence/frc3/dso/keyclass-outlier/scripts/analyse_paired.py \
  RAW/paired-main-campaign/paired/raw paired-main/analysis-campaign.json \
  paired-main/summary-campaign.md           # runs 1–20 only (pre-stated main)
python3 evidence/frc3/dso/keyclass-outlier/scripts/analyse_paired.py \
  RAW/paired-cpu12/paired/raw paired-cpu12/analysis.json paired-cpu12/summary.md
python3 evidence/frc3/dso/keyclass-outlier/scripts/confound_contrasts.py \
  paired-main/analysis-campaign.json 2ec587d7 > paired-main/confound-campaign.md
python3 evidence/frc3/dso/keyclass-2ec587d7/scripts/parse_callgrind_exps.py \
  RAW/callgrind subject limb2,negctl > callgrind/compare_subject.md
python3 evidence/frc3/dso/keyclass-2ec587d7/scripts/make_raw_manifest.py \
  RAW evidence/frc3/dso/keyclass-2ec587d7/RAW-MANIFEST.json
```

Where `RAW = /work/court/frc3/keyclass-2ec587d7-raw`. The `paired-main` runner's
default also produced focus set A; it is retained and analysed (it shows the
same null with the opposite sign) but is not part of the pre-stated main set.
