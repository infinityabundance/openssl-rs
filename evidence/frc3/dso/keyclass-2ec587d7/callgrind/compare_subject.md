# Callgrind Ir comparison — subject

## K = 200 signs

| exp | class | total Ir | import_scalar | adopts_scalar | stage_private_scalar | stage_limbs | try_sign_scalar | try_sign_scalar_typed | try_sign_scalar_with_typed_inverse | sign_adopted | P256Scalar>::mul | from_canonical_reduced | mont_reduce_into | normalise_branchless | from_bytes | store_coordinate | BN_bn2binpad |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| limb2 | 0 | 1631407 | 200 | 400 | 0 | 0 | 200 | 0 | 0 | 600 | 400 | 800 | 2800 | 0 | 200 | 0 | 0 |
| limb2 | 1 | 1631407 | 200 | 400 | 0 | 0 | 200 | 0 | 0 | 600 | 400 | 800 | 2800 | 0 | 200 | 0 | 0 |
| negctl | 0 | 1631407 | 200 | 400 | 0 | 0 | 200 | 0 | 0 | 600 | 400 | 800 | 2800 | 0 | 200 | 0 | 0 |
| negctl | 1 | 1631407 | 200 | 400 | 0 | 0 | 200 | 0 | 0 | 600 | 400 | 800 | 2800 | 0 | 200 | 0 | 0 |

| exp | metric | class0 | class1 | Δ (c0 - c1) |
|---|---|---:|---:|---:|
| limb2 | PROGRAM TOTALS | 1631407 | 1631407 | +0 |
| limb2 | import_scalar | 200 | 200 | +0 |
| limb2 | adopts_scalar | 400 | 400 | +0 |
| limb2 | try_sign_scalar | 200 | 200 | +0 |
| limb2 | sign_adopted | 600 | 600 | +0 |
| limb2 | P256Scalar>::mul | 400 | 400 | +0 |
| limb2 | from_canonical_reduced | 800 | 800 | +0 |
| limb2 | mont_reduce_into | 2800 | 2800 | +0 |
| limb2 | from_bytes | 200 | 200 | +0 |
| negctl | PROGRAM TOTALS | 1631407 | 1631407 | +0 |
| negctl | import_scalar | 200 | 200 | +0 |
| negctl | adopts_scalar | 400 | 400 | +0 |
| negctl | try_sign_scalar | 200 | 200 | +0 |
| negctl | sign_adopted | 600 | 600 | +0 |
| negctl | P256Scalar>::mul | 400 | 400 | +0 |
| negctl | from_canonical_reduced | 800 | 800 | +0 |
| negctl | mont_reduce_into | 2800 | 2800 | +0 |
| negctl | from_bytes | 200 | 200 | +0 |

## K = 5 signs

| exp | class | total Ir | import_scalar | adopts_scalar | stage_private_scalar | stage_limbs | try_sign_scalar | try_sign_scalar_typed | try_sign_scalar_with_typed_inverse | sign_adopted | P256Scalar>::mul | from_canonical_reduced | mont_reduce_into | normalise_branchless | from_bytes | store_coordinate | BN_bn2binpad |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| limb2 | 0 | 40792 | 5 | 10 | 0 | 0 | 5 | 0 | 0 | 15 | 10 | 20 | 70 | 0 | 5 | 0 | 0 |
| limb2 | 1 | 40792 | 5 | 10 | 0 | 0 | 5 | 0 | 0 | 15 | 10 | 20 | 70 | 0 | 5 | 0 | 0 |
| negctl | 0 | 40792 | 5 | 10 | 0 | 0 | 5 | 0 | 0 | 15 | 10 | 20 | 70 | 0 | 5 | 0 | 0 |
| negctl | 1 | 40792 | 5 | 10 | 0 | 0 | 5 | 0 | 0 | 15 | 10 | 20 | 70 | 0 | 5 | 0 | 0 |

| exp | metric | class0 | class1 | Δ (c0 - c1) |
|---|---|---:|---:|---:|
| limb2 | PROGRAM TOTALS | 40792 | 40792 | +0 |
| limb2 | import_scalar | 5 | 5 | +0 |
| limb2 | adopts_scalar | 10 | 10 | +0 |
| limb2 | try_sign_scalar | 5 | 5 | +0 |
| limb2 | sign_adopted | 15 | 15 | +0 |
| limb2 | P256Scalar>::mul | 10 | 10 | +0 |
| limb2 | from_canonical_reduced | 20 | 20 | +0 |
| limb2 | mont_reduce_into | 70 | 70 | +0 |
| limb2 | from_bytes | 5 | 5 | +0 |
| negctl | PROGRAM TOTALS | 40792 | 40792 | +0 |
| negctl | import_scalar | 5 | 5 | +0 |
| negctl | adopts_scalar | 10 | 10 | +0 |
| negctl | try_sign_scalar | 5 | 5 | +0 |
| negctl | sign_adopted | 15 | 15 | +0 |
| negctl | P256Scalar>::mul | 10 | 10 | +0 |
| negctl | from_canonical_reduced | 20 | 20 | +0 |
| negctl | mont_reduce_into | 70 | 70 | +0 |
| negctl | from_bytes | 5 | 5 | +0 |

