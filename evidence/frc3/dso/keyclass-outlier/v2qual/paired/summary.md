# Paired ABBA reductions

Per trial `d_i = (a1+a2) - (b1+b2)`; positive = class 0 (longer `d`) slower. Each run is a palindrome (ABBA/BAAB).

| exp | runs | trials | pools raw t (IVW) | pools winsor t (IVW) | Stouffer winsor | med winsor t | med d | +runs | max |winsor t| |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| negctl | 5 | 250000 | +1.49 | +1.90 | +1.89 | +0.45 | +0.000 | 1.00 | 2.47 |

## negctl per run

| run | cpu | trials | raw t | winsor t | med d | frac d>0 | sign z | class0 mean | class1 mean |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 2 | 50000 | +1.037 | +0.113 | +0.0 | 0.492 | -3.45 | 1257.1 | 1255.6 |
| 2 | 3 | 50000 | -0.732 | +0.447 | +0.0 | 0.495 | -2.35 | 1279.2 | 1280.0 |
| 3 | 4 | 50000 | +0.336 | +0.278 | +0.0 | 0.495 | -2.40 | 1293.7 | 1293.2 |
| 4 | 5 | 50000 | +1.056 | +2.474 | +0.0 | 0.493 | -3.25 | 1258.8 | 1257.5 |
| 5 | 6 | 50000 | +1.529 | +0.909 | +0.0 | 0.496 | -1.75 | 1251.2 | 1249.9 |

