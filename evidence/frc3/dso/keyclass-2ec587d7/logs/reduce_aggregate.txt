# Unpaired aggregate — 2ec587d7

`max|t|` is a maximum over ~101 correlated dudect tests (a multiple-comparison maximum), not a p-value.

| exp | mode | runs | fires | winsor +/− | Stouffer Z winsor | Stouffer Z MW | med winsor t | med winsor ΔTSC |
|---|---|---:|---:|---|---:|---:|---:|---:|
| limb2 | fixed | 120 | 0 | 59 / 61 | -0.3 | +0.8 | -0.04 | -0.006 |
| negctl | fixed | 100 | 0 | 48 / 52 | -0.8 | +1.1 | -0.03 | -0.004 |
| objctl | fixed | 100 | 0 | 41 / 59 | -2.0 | +2.4 | -0.20 | -0.035 |
| len | fixed | 100 | 0 | 36 / 64 | -2.8 | +2.8 | -0.31 | -0.057 |
| wt | fixed | 100 | 1 | 40 / 60 | -5.9 | +6.4 | -0.20 | -0.037 |

## calibration

| mode | runs | fires | max|t| range | raw t range |
|---|---:|---:|---|---|
| cmpcmp | 20 | 0 | -2.66 … +2.90 | -2.31 … +1.86 |
| cmpnaive | 3 | 3 | -459557.71 … -161033.11 | -1325.81 … -1023.17 |

## unpaired recurrence (pre-stated criterion U)

- limb2: 0 / 120 fires; negctl: 0 / 100 fires.
- measured same-key false-positive rate p_FP = 0.0000.
- one-sided Fisher exact p = 1.
- **recurs above the instrument's false-positive rate: False** (criterion requires f_limb2 > f_negctl and p < 0.05).

