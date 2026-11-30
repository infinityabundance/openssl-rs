# Confound contrasts — current-v2-cpu12

| group | runs | trials | winsor ΔTSC (IVW) | SE | raw ΔTSC (IVW) | SE |
|---|---:|---:|---:|---:|---:|---:|
| limb2 | 20 | 1000000 | +0.1609 | 0.0440 | -1.747 | 0.664 |
| negctl | 20 | 1000000 | +0.1301 | 0.0444 | +0.175 | 0.663 |

| contrast | winsor ΔTSC (a−b) | SE | z | raw ΔTSC (a−b) | SE | z |
|---|---:|---:|---:|---:|---:|---:|
| limb2 − negctl | +0.0308 | 0.0625 | +0.49 | -1.922 | 0.938 | -2.05 |

`limb2 − objctl` is the key-length/value contrast with the two-object heap layout held in both arms. `limb2 − negctl` mixes the object layout with any value effect.
