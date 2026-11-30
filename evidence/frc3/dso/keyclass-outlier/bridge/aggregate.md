# Unpaired aggregate — bridge

`max|t|` is a maximum over ~101 correlated dudect tests (a multiple-comparison maximum), not a p-value.

| exp | mode | runs | fires | winsor +/− | Stouffer Z winsor | Stouffer Z MW | med winsor t | med winsor ΔTSC |
|---|---|---:|---:|---|---:|---:|---:|---:|
| limb2 | fixed | 120 | 2 | 65 / 55 | +3.8 | -3.5 | +0.15 | +0.036 |
| negctl | fixed | 100 | 0 | 55 / 45 | +0.6 | -0.7 | +0.10 | +0.028 |

## calibration

| mode | runs | fires | max|t| range | raw t range |
|---|---:|---:|---|---|
| cmpcmp | 20 | 0 | -2.91 … +3.66 | -1.68 … +3.66 |
| cmpnaive | 3 | 3 | -414023.96 … -197822.14 | -1192.49 … -949.81 |

## unpaired recurrence (pre-stated criterion U)

- limb2: 2 / 120 fires; negctl: 0 / 100 fires.
- measured same-key false-positive rate p_FP = 0.0000.
- one-sided Fisher exact p = 0.2964.
- **recurs above the instrument's false-positive rate: False** (criterion requires f_limb2 > f_negctl and p < 0.05).

### bridge limb2 firing runs

| run | cpu | raw t | max|t| | winsor t | MW z |
|---|---:|---:|---:|---:|---:|
| 213 | 14 | -2.608 | -9.81 | -8.02 | +7.85 |
| 901 | 12 | +5.487 | +42.06 | +40.54 | -41.59 |

