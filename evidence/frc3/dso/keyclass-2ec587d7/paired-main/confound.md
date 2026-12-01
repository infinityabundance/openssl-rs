# Confound contrasts — 2ec587d7

| group | runs | trials | winsor ΔTSC (IVW) | SE | raw ΔTSC (IVW) | SE |
|---|---:|---:|---:|---:|---:|---:|
| limb2 | 40 | 2000000 | -0.0308 | 0.0180 | -0.235 | 0.384 |
| negctl | 40 | 2000000 | +0.0429 | 0.0179 | +0.496 | 0.356 |
| objctl | 20 | 1000000 | -0.0114 | 0.0249 | -0.228 | 0.560 |

| contrast | winsor ΔTSC (a−b) | SE | z | raw ΔTSC (a−b) | SE | z |
|---|---:|---:|---:|---:|---:|---:|
| limb2 − objctl | -0.0193 | 0.0308 | -0.63 | -0.006 | 0.679 | -0.01 |
| limb2 − negctl | -0.0737 | 0.0254 | -2.90 | -0.730 | 0.524 | -1.39 |
| objctl − negctl | -0.0544 | 0.0307 | -1.77 | -0.724 | 0.664 | -1.09 |

`limb2 − objctl` is the key-length/value contrast with the two-object heap layout held in both arms. `limb2 − negctl` mixes the object layout with any value effect.
