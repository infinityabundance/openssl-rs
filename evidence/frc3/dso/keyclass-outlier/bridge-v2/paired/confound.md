# Confound contrasts — bridge-v2

| group | runs | trials | winsor ΔTSC (IVW) | SE | raw ΔTSC (IVW) | SE |
|---|---:|---:|---:|---:|---:|---:|
| limb2 | 10 | 500000 | -0.1087 | 0.0651 | -1.224 | 1.027 |
| negctl | 10 | 500000 | +0.0315 | 0.0647 | -0.713 | 0.789 |

| contrast | winsor ΔTSC (a−b) | SE | z | raw ΔTSC (a−b) | SE | z |
|---|---:|---:|---:|---:|---:|---:|
| limb2 − negctl | -0.1402 | 0.0918 | -1.53 | -0.510 | 1.295 | -0.39 |

`limb2 − objctl` is the key-length/value contrast with the two-object heap layout held in both arms. `limb2 − negctl` mixes the object layout with any value effect.
