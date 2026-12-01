# Confound contrasts — 2ec587d7

| group | runs | trials | winsor ΔTSC (IVW) | SE | raw ΔTSC (IVW) | SE |
|---|---:|---:|---:|---:|---:|---:|
| limb2 | 20 | 1000000 | +0.0308 | 0.0258 | +0.295 | 0.471 |
| negctl | 20 | 1000000 | +0.0099 | 0.0249 | +0.872 | 0.503 |

| contrast | winsor ΔTSC (a−b) | SE | z | raw ΔTSC (a−b) | SE | z |
|---|---:|---:|---:|---:|---:|---:|
| limb2 − negctl | +0.0209 | 0.0359 | +0.58 | -0.578 | 0.689 | -0.84 |

`limb2 − objctl` is the key-length/value contrast with the two-object heap layout held in both arms. `limb2 − negctl` mixes the object layout with any value effect.
