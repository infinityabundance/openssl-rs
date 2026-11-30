# Confound contrasts — current-v2-200k

| group | runs | trials | winsor ΔTSC (IVW) | SE | raw ΔTSC (IVW) | SE |
|---|---:|---:|---:|---:|---:|---:|
| limb2 | 10 | 2000000 | +0.1190 | 0.0307 | -0.794 | 0.529 |
| negctl | 10 | 2000000 | +0.1469 | 0.0307 | +0.781 | 0.458 |

| contrast | winsor ΔTSC (a−b) | SE | z | raw ΔTSC (a−b) | SE | z |
|---|---:|---:|---:|---:|---:|---:|
| limb2 − negctl | -0.0278 | 0.0434 | -0.64 | -1.575 | 0.700 | -2.25 |

`limb2 − objctl` is the key-length/value contrast with the two-object heap layout held in both arms. `limb2 − negctl` mixes the object layout with any value effect.
