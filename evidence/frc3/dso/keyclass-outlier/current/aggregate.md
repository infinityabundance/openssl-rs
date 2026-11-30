# Unpaired aggregate — current

`max|t|` is a maximum over ~101 correlated dudect tests (a multiple-comparison maximum), not a p-value.

| exp | mode | runs | fires | winsor +/− | Stouffer Z winsor | Stouffer Z MW | med winsor t | med winsor ΔTSC |
|---|---|---:|---:|---|---:|---:|---:|---:|
| limb2 | fixed | 120 | 0 | 60 / 60 | -4.9 | +5.2 | -0.00 | -0.000 |
| negctl | fixed | 100 | 0 | 49 / 51 | -0.6 | +1.0 | -0.05 | -0.012 |

## calibration

| mode | runs | fires | max|t| range | raw t range |
|---|---:|---:|---|---|
| cmpcmp | 20 | 0 | -3.09 … +2.67 | -2.02 … +1.79 |
| cmpnaive | 3 | 3 | -216812.32 … -103543.83 | -1330.20 … -992.79 |

## unpaired recurrence (pre-stated criterion U)

- limb2: 0 / 120 fires; negctl: 0 / 100 fires.
- measured same-key false-positive rate p_FP = 0.0000.
- one-sided Fisher exact p = 1.
- **recurs above the instrument's false-positive rate: False** (criterion requires f_limb2 > f_negctl and p < 0.05).

