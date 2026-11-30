# Confound contrasts — bridge-v2-cpu12

| group | runs | trials | winsor ΔTSC (IVW) | SE | raw ΔTSC (IVW) | SE |
|---|---:|---:|---:|---:|---:|---:|
| limb2 | 20 | 1000000 | -0.0811 | 0.0438 | -0.653 | 0.532 |
| negctl | 20 | 1000000 | -0.0084 | 0.0453 | -1.508 | 0.649 |

| contrast | winsor ΔTSC (a−b) | SE | z | raw ΔTSC (a−b) | SE | z |
|---|---:|---:|---:|---:|---:|---:|
| limb2 − negctl | -0.0727 | 0.0630 | -1.15 | +0.856 | 0.840 | +1.02 |

`limb2 − objctl` is the key-length/value contrast with the two-object heap layout held in both arms. `limb2 − negctl` mixes the object layout with any value effect.
