# Confound contrasts — current-v2

| group | runs | trials | winsor ΔTSC (IVW) | SE | raw ΔTSC (IVW) | SE |
|---|---:|---:|---:|---:|---:|---:|
| limb2 | 30 | 1500000 | +0.1884 | 0.0352 | +0.344 | 0.449 |
| negctl | 20 | 1000000 | +0.1098 | 0.0436 | -0.770 | 0.590 |
| objctl | 20 | 1000000 | +0.1938 | 0.0434 | -0.290 | 0.574 |

| contrast | winsor ΔTSC (a−b) | SE | z | raw ΔTSC (a−b) | SE | z |
|---|---:|---:|---:|---:|---:|---:|
| limb2 − objctl | -0.0055 | 0.0559 | -0.10 | +0.635 | 0.729 | +0.87 |
| limb2 − negctl | +0.0786 | 0.0560 | +1.40 | +1.114 | 0.741 | +1.50 |
| objctl − negctl | +0.0841 | 0.0615 | +1.37 | +0.480 | 0.823 | +0.58 |

`limb2 − objctl` is the key-length/value contrast with the two-object heap layout held in both arms. `limb2 − negctl` mixes the object layout with any value effect.
