# Callgrind Ir comparison — subject-wt

## K = 200 signs

| exp | class | total Ir | import_scalar | adopts_scalar | stage_private_scalar | stage_limbs | try_sign_scalar | try_sign_scalar_typed | try_sign_scalar_with_typed_inverse | sign_adopted | P256Scalar>::mul | from_canonical_reduced | mont_reduce_into | normalise_branchless | from_bytes | store_coordinate | BN_bn2binpad |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| wt | 0 | 1631407 | 200 | 400 | 0 | 0 | 200 | 0 | 0 | 600 | 400 | 800 | 2800 | 0 | 200 | 0 | 0 |
| wt | 1 | 1631407 | 200 | 400 | 0 | 0 | 200 | 0 | 0 | 600 | 400 | 800 | 2800 | 0 | 200 | 0 | 0 |

| exp | metric | class0 | class1 | Δ (c0 - c1) |
|---|---|---:|---:|---:|
| wt | PROGRAM TOTALS | 1631407 | 1631407 | +0 |
| wt | import_scalar | 200 | 200 | +0 |
| wt | adopts_scalar | 400 | 400 | +0 |
| wt | try_sign_scalar | 200 | 200 | +0 |
| wt | sign_adopted | 600 | 600 | +0 |
| wt | P256Scalar>::mul | 400 | 400 | +0 |
| wt | from_canonical_reduced | 800 | 800 | +0 |
| wt | mont_reduce_into | 2800 | 2800 | +0 |
| wt | from_bytes | 200 | 200 | +0 |

## K = 5 signs

| exp | class | total Ir | import_scalar | adopts_scalar | stage_private_scalar | stage_limbs | try_sign_scalar | try_sign_scalar_typed | try_sign_scalar_with_typed_inverse | sign_adopted | P256Scalar>::mul | from_canonical_reduced | mont_reduce_into | normalise_branchless | from_bytes | store_coordinate | BN_bn2binpad |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| wt | 0 | 40792 | 5 | 10 | 0 | 0 | 5 | 0 | 0 | 15 | 10 | 20 | 70 | 0 | 5 | 0 | 0 |
| wt | 1 | 40792 | 5 | 10 | 0 | 0 | 5 | 0 | 0 | 15 | 10 | 20 | 70 | 0 | 5 | 0 | 0 |

| exp | metric | class0 | class1 | Δ (c0 - c1) |
|---|---|---:|---:|---:|
| wt | PROGRAM TOTALS | 40792 | 40792 | +0 |
| wt | import_scalar | 5 | 5 | +0 |
| wt | adopts_scalar | 10 | 10 | +0 |
| wt | try_sign_scalar | 5 | 5 | +0 |
| wt | sign_adopted | 15 | 15 | +0 |
| wt | P256Scalar>::mul | 10 | 10 | +0 |
| wt | from_canonical_reduced | 20 | 20 | +0 |
| wt | mont_reduce_into | 70 | 70 | +0 |
| wt | from_bytes | 5 | 5 | +0 |

