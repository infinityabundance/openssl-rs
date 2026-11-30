# Confound contrasts — current-v2 (campaign runs only)

| group | runs | trials | winsor ΔTSC (IVW) | SE | raw ΔTSC (IVW) | SE |
|---|---:|---:|---:|---:|---:|---:|
| limb2 | 20 | 1000000 | +0.2138 | 0.0430 | +0.351 | 0.564 |
| negctl | 20 | 1000000 | +0.1098 | 0.0436 | -0.770 | 0.590 |
| objctl | 20 | 1000000 | +0.1938 | 0.0434 | -0.290 | 0.574 |

| contrast | winsor ΔTSC (a−b) | SE | z | raw ΔTSC (a−b) | SE | z |
|---|---:|---:|---:|---:|---:|---:|
| limb2 − objctl | +0.0200 | 0.0611 | +0.33 | +0.642 | 0.805 | +0.80 |
| limb2 − negctl | +0.1040 | 0.0612 | +1.70 | +1.121 | 0.816 | +1.37 |
| objctl − negctl | +0.0841 | 0.0615 | +1.37 | +0.480 | 0.823 | +0.58 |

`limb2 − objctl` is the key-length/value contrast with the two-object heap layout held in both arms. `limb2 − negctl` mixes the object layout with any value effect.
