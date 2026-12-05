# CT-EC-LADDER-POST-TRIM — ECDH shared `x` leaves `ladder_post` at field width

Status: **DONE (worktree candidate; not committed).** HEAD `86df30f99`;
candidate `src/ec/smpl.rs` sha256 `bc11f14d…`; DSO `445b08a4…`. Evidence
`evidence/ct-ec-ladder-post-trim/`.

## The trim and the consumer

`ossl_ec_GFp_mont_ladder_post` published `r->x`/`r->y` through
`mont_mul_publish` → `bignum::store` → `limbs::normalise`, and the affine export
then trimmed again in `BN_from_montgomery` → `store`. `limbs::normalise` is a
value-dependent scan: its branch reads the secret coordinate. The trimmed length
is then consumed by `BN_from_montgomery`'s operand clone (`parts_fallible` /
`try_clone_slice`) and by `stage_coordinate_fixed`'s `get(i)` bound — both
value-dependent reads, though memcheck does not taint the `Vec` length word.

## Change

- `mont_mul_publish(..., width)` stores through `store_consttime_fixed`, so the
  published `EC_POINT` coordinates keep the field's public limb count. Value and
  public encodings are unchanged.
- New `decode_affine_coordinate` keeps the affine decode at field width for the
  shared predicate `group_is_admitted_mont` (method `field_mul` identity plus
  `p384::admits`/`p521::admits`); every other group keeps `field_decode`.
- ECDSA canonicalises `r = x mod n` at the public `BN_nnmod` boundary. ECDH keeps
  the fixed form until `stage_coordinate_fixed` + `to_bytes_fixed`.
- `ossl_ec_GFp_simple_ladder_post` uses the shared predicate; no ABI, `repr(C)`,
  allocator-seam or exported-symbol change. New `unsafe fn` has a `# Safety`
  contract.

## Measurements (P-384, scalar tainted; unique valgrind contexts)

| case | before | after | removed |
|---|---:|---:|---|
| ECDH | 12 | **9** | all 3 `normalise←store` trims (x, y, affine decode) |
| ECDSA sign | 29 | **26** | 3 same trims |
| raw `k·G` | 11 | **9** | 2 ladder publishes |

No new context class. Residuals unchanged: scalar `BN_num_bits`, `add_fixed_width`
(CT-EC-PUBLIC-WIDTH-SCALAR), infinity `BN_is_zero`, published-`s`
(CT-EC-PUBLISHED-S).

## Proof

- PFP-11 **PASS**: ECDSA 48+48 (+96 cross), `sign_ex` 48+48, `k·G`/`k·P` 16+16,
  Ed25519 32, X25519 36, ECDH **65+65**, 0 mismatches; leading-zero arm
  `x=00` present for P-384 and P-521. Shared secret and public-point bytes
  identical to OpenSSL 3.6.4.
- Timing (9 paired reps, `taskset -c1`): ECDH P-384 ratio 2.754 (+3.7 %), P-521
  1.878 (+1.3 %); sign P-384 2.725 (+8.4 %), P-521 1.779 (+0.1 %). Within 10 %.
- Release gate **PASS**, identity `1d70508a` (libcrypto `445b08a4`, libssl
  `80d80eb1`, canary `9905dc99` FIRED), witnesses re-recorded from the retained
  run in load-image-relative form and **appended** (old digests preserved).
- fmt/clippy clean; `cargo test --lib -- --test-threads=4`: **2796 passed,
  0 failed, 56 ignored** (floor 2796, no new ignores).
