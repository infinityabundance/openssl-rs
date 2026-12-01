# Confound contrasts — 2ec587d7

| group | runs | trials | winsor ΔTSC (IVW) | SE | raw ΔTSC (IVW) | SE |
|---|---:|---:|---:|---:|---:|---:|
| limb2 | 20 | 1000000 | +0.0054 | 0.0257 | -0.306 | 0.571 |
| negctl | 20 | 1000000 | +0.0454 | 0.0251 | -0.403 | 0.521 |
| objctl | 20 | 1000000 | -0.0114 | 0.0249 | -0.228 | 0.560 |

| contrast | winsor ΔTSC (a−b) | SE | z | raw ΔTSC (a−b) | SE | z |
|---|---:|---:|---:|---:|---:|---:|
| limb2 − objctl | +0.0168 | 0.0358 | +0.47 | -0.078 | 0.800 | -0.10 |
| limb2 − negctl | -0.0400 | 0.0359 | -1.11 | +0.098 | 0.773 | +0.13 |
| objctl − negctl | -0.0568 | 0.0354 | -1.61 | +0.175 | 0.765 | +0.23 |

`limb2 − objctl` is the key-length/value contrast with the two-object heap layout held in both arms. `limb2 − negctl` mixes the object layout with any value effect.
