# Representation-invariance court — extended public `BN_*` surface

Candidate: `staging` = `9499696b` plus this batch's working tree
(`src/bn/invariance.rs` new; `src/bn/{kron,mont,nist,recp}.rs` repaired;
`src/bn/mod.rs` registers the test module).

The property: **for every public `BN_*` operation, a value stored with leading
zero limbs must produce the same observable result as the same value
normalised.** This is the obligation the fixed-width `r`/`s` publication
(`LEAKAGE-MODEL.md` §5.5) creates for every consumer that applies public
arithmetic to a returned component. `LEAKAGE-MODEL.md` §5.4/§5.5 and
`ADJUDICATION-1d3aac93.md` §17.8 left primality, GF(2^m), the NIST reductions,
the Montgomery entry points, `BN_reciprocal`, the inverse variants,
`BN_mod_sqrt`, `BN_kronecker` and the word/shift forms as `NOT_RUN`. They are
run here.

## The court

`src/bn/invariance.rs`:

- `fixed_width_operands_agree_across_the_extended_public_surface`
  (permanent; runs under `cargo test --lib`);
- `mod_exp_core_is_value_based_for_every_operand_position` (the internal core,
  for the same three positions).

For each case the runner executes the operation once with every operand
normalised, then once per operand position with **only that position** padded to
a strictly wider fixed width. It compares:

- the return value and every output value (canonically, by value);
- the error queue drained after the call;
- for every operand, whether its value changed and what it changed to.

A disagreement names the case and the padded operand position. The test is
deterministic: the values whose verdict could depend on a random draw are
restricted to the domains stated below.

## Coverage matrix (operation × independently padded operand positions)

| family | operation | padded positions |
|---|---|---|
| core | `BN_add`, `BN_sub` | a, b |
| core | `BN_mul`, `BN_sqr` | a, b (and a alone) |
| core | `BN_cmp`, `BN_ucmp` | a, b |
| core | `BN_add_word`, `BN_sub_word`, `BN_mul_word`, `BN_div_word`, `BN_mod_word` | a |
| core | `BN_lshift`, `BN_rshift` (1, 3, 65 bits) | a |
| core | `BN_mask_bits` (0, 3, 64) | a |
| core | `BN_gcd` | a, b |
| core | `BN_kronecker` | a, b |
| division | `BN_div` | dividend, divisor (multi-limb, one-limb, zero, divisor > dividend) |
| division | `BN_nnmod` | dividend, modulus (multi-limb, zero, one) |
| reduction | `BN_mod_add`, `BN_mod_sub`, `BN_mod_mul` | a, b, m |
| reduction | `BN_mod_sqr` | a, m |
| exponent | `BN_mod_exp` | a, p, m (p = 7, p = 0, m = 1) |
| exponent | `BN_mod_exp_simple` | a, p, m |
| exponent | `BN_exp` | a, p |
| reduction | `BN_mod_lshift`, `BN_mod_lshift1` | a, m |
| reduction | `BN_mod_lshift_quick`, `BN_mod_lshift1_quick` | a, m (a < m) |
| reduction | `BN_mod_add_quick`, `BN_mod_sub_quick` | a, b, m (a, b < m) |
| inverse | `BN_mod_inverse` (variable-time) | a, n |
| inverse | `BN_mod_inverse` with `BN_FLG_CONSTTIME` | a, n |
| inverse | `BN_mod_inverse_consttime` (strict) | a, n |
| inverse | the above over invertible, non-coprime, zero-modulus and even-modulus domains | — |
| sqrt | `BN_mod_sqrt` | a, p (p = 7, 5, 2; residue and non-residue) |
| reciprocal | `BN_reciprocal` | m (multi-limb, one-limb, zero) |
| reciprocal | `BN_div_recp` | context divisor, dividend |
| reciprocal | `BN_mod_mul_reciprocal` | context divisor, x, y |
| reciprocal | `BN_mod_exp_recp` | a, p, m (and the zero-exponent arm) |
| Montgomery | `BN_MONT_CTX_set` / `BN_MONT_CTX_copy` | modulus |
| Montgomery | `BN_to_montgomery` | modulus, a |
| Montgomery | `BN_from_montgomery` | modulus, a |
| Montgomery | `BN_mod_mul_montgomery` | modulus, a, b |
| NIST | `BN_nist_mod_192/224/256/384/521` | dividend (`field` is ignored by the authority) |
| NIST | `BN_nist_mod_func` | p (a padded copy of P-256) |
| primality | `BN_is_prime_ex`, `BN_is_prime_fasttest_ex`, `BN_check_prime`, `BN_is_prime`, `BN_is_prime_fasttest`, `ossl_bn_miller_rabin_is_prime` | candidate (primes: every entry) |
| primality | `BN_check_prime`, `BN_is_prime_fasttest_ex`, `BN_is_prime_fasttest` | small-factor composites (trial-division entries only) |
| GF(2^m) | `BN_GF2m_add` | a, b |
| GF(2^m) | `BN_GF2m_mod` | a, p |
| GF(2^m) | `BN_GF2m_mod_mul` | a, b, p |
| GF(2^m) | `BN_GF2m_mod_sqr` | a, p |
| GF(2^m) | `BN_GF2m_mod_exp` | a, b, p |
| GF(2^m) | `BN_GF2m_mod_inv` | a, p |
| GF(2^m) | `BN_GF2m_mod_div` | y, x, p |
| GF(2^m) | `BN_GF2m_mod_sqrt` | a, p (x^8+x^4+x^3+x+1) |
| GF(2^m) | `BN_GF2m_mod_solve_quad` | a, p (x^3+x+1, odd degree ⇒ deterministic) |
| GF(2^m) | `BN_GF2m_mod_arr`, `BN_GF2m_poly2arr` | a |

## Disagreements found and repaired

The first run (before any repair) reported six groups; making the Montgomery
modulus odd then exercised the Montgomery entry points and reported the
radix-width group; the value-based radix repair exposed the context-validation
group. All are repaired in this batch.

| # | operation | position | normalised | padded | mechanism | repair |
|---|---|---|---|---|---|---|
| 1 | `BN_kronecker` (b = 0) | a | `1` | `0` | `av.len() == 1 && av[0] == 1` reads the stored width | trim `av`/`bv` once from `parts` |
| 2 | `BN_kronecker` (a = 0) | a | `0` | `-2` (panic caught at the FFI boundary) | padded zero is not `av.is_empty()`, reaches `rem` with an empty divisor | same trim |
| 3 | `BN_RECP_CTX_set` (d = 0) | d | `set=0` | `set=1` | `dd.is_empty()` reads the stored width | trim `dd`; refuse by value |
| 4 | `BN_mod_exp_recp` (p = 0, m = 1) | m | `1:0` | `1:0000000000000001` | `md.len() == 1 && md[0] == 1` reads the stored width | `limbs::is_word(&md, 1)` |
| 5 | `BN_MONT_CTX_set` (m = 0) | m | quiet `0` | `0` + `BN_R_NO_INVERSE` | `md.is_empty()` reads the stored width, so a padded zero reached the even-modulus raise | `significant_len(md) == 0` |
| 6 | `BN_to_montgomery`, `BN_from_montgomery`, `BN_mod_mul_montgomery`, `BN_to_montgomery` (copied context) | m | domain with `R = 2^128` | domain with `R = 2^320` | `mont_set` derived `R` from the stored limb count | derive `R` from `significant_len`; store the value-length modulus view |
| 7 | `BN_nist_mod_func` (padded P-256) | p | selects `BN_nist_mod_256` | `none` | `parts(prime) == pd` compared stored limbs | compare with `limbs::cmp` |

Group 6 required a companion repair: `context_matches` compared the caller's
stored width with the prepared domain's width, so after `mont_set` became
value-based a padded prime reaching Miller–Rabin through
`BN_mod_exp_mont` was refused with `BN_R_INVALID_RANGE`. `context_matches` now
uses the operand's value width and reads padded high limbs as zero, preserving
the full-width, no-early-exit comparison on the normalised path.

All seven are **representation/compatibility defects**. None is a memory-safety
defect: group 2 reached the FFI panic boundary, which returned the documented
failure value, so no undefined behaviour occurred. The disagreement count is
zero after the repairs.

## Mutation sensitivity (demonstrated, then restored)

1. **Division.** Reverting `divide_fallible`'s `let blen = significant_len(b);`
   to `let blen = b.len();` made the court fail with **21 disagreements**,
   including `div/multi_divisor`, `div/small_divisor`, `nnmod/multi`, the
   `BN_mod_*` family, `BN_mod_exp`, `BN_mod_inverse`, `BN_reciprocal`,
   `BN_mod_exp_recp` and the Mersenne prime's primality entries. The file was
   restored byte-for-byte (`sha256` `ef3bc541…`) and `git diff` for
   `src/bn/limbs.rs` is empty.
2. **Montgomery (a newly added family).** Reverting `mont_set`'s
   `let slen = limbs::significant_len(m);` to `let slen = m.len();` made the
   court fail with **34 disagreements**, including all four Montgomery
   operations and the primality entries that reach Miller–Rabin through the
   prepared domain. The file was restored byte-for-byte (`sha256`
   `638777b86d…`); its `git diff` digest equals the pre-mutation digest
   `074cf1741f…`, so the restoration left no residual change.

## Gate

- `cargo fmt --all -- --check`: exit 0.
- `cargo clippy --all-targets -- -D warnings`: exit 0
  (`CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0`,
  the OOM-reduced profile).
- focused `cargo test --lib bn::invariance`: **2 passed / 0 failed**.
- focused `cargo test --lib bn::`: **209 passed / 0 failed / 2 ignored**.
- full `cargo test --lib -- --test-threads=4`: **2660 passed / 0 failed / 56
  ignored** (floor 2658 + this batch's two tests; none removed or newly
  ignored).

## Allocation statement

No allocation on any **normalised-input** path changed:

- `mont_set` computes `significant_len`, which for a normalised modulus equals
  `m.len()`, so `ri_bits`, `pow2_mod_consttime`, `clone_secret`,
  `try_zeroed(m.len())` and `mont_mul_fallible` keep identical sizes and order.
  For a padded modulus the two derived buffers now use the value width instead
  of the padded width; that is the repair (the padded width produced a different
  `R`).
- `context_matches` allocates nothing; its loop bound is the caller's stored
  width, which is the value width for every normalised operand.
- `limbs::normalise` truncates in place; `BN_RECP_CTX_set`'s trim and
  `BN_mod_exp_recp`'s word test allocate nothing.
- `BN_nist_mod_func`'s `limbs::cmp` allocates nothing (it trims slices).
- The court itself allocates only test objects.

## What remains uncovered

- **The specialised Montgomery kernels** (Mersenne P-521, Solinas P-384) are
  `NOT_RUN`: they require exact modulus identity, and the court's modulus is a
  generic two-limb odd value. The representation question is in `mont_set` and
  the reduction dispatch, not the kernel.
- **`BN_mod_exp_mont`, `BN_mod_exp_mont_consttime`, `BN_mod_exp_mont_consttime_x2`,
  `BN_mod_exp2_mont`, `BN_mod_exp_mont_word`** are not in the brief's list. Their
  ladder is value-based (`mod_exp_core` / the fixed-width constant-time core) and
  the prepared-domain validation is exercised through the Montgomery entries
  above; a full operand-position sweep of these entries is `NOT_RUN`.
- **`BN_MONT_CTX_set_locked`** is a concurrency/publication contract, not a
  representation operation; its `BN_MONT_CTX_set` half is covered.
- **`BN_are_coprime`** (not in the brief) is `NOT_RUN`; it shares `limbs::gcd`
  with `BN_gcd`, which is covered.
- **Even-degree `BN_GF2m_mod_solve_quad`** draws a random `rho`, so its value is
  not deterministic; the odd-degree arm is covered. The even-degree arm's
  *relation* is tested by the existing GF(2^m) tests, not by this value court.
- **Composites through the Miller–Rabin-only entries** (`BN_is_prime_ex`,
  `BN_is_prime`) are base-dependent, so they are `NOT_RUN` here; primes are
  covered for every entry and small-factor composites for the trial-division
  entries.
- **`BN_GF2m_*_arr` wrappers** take an `int` exponent array rather than a
  `BIGNUM`; the `BIGNUM` wrappers cover the operand representation.
- **Generation entry points** (`BN_generate_prime*`, `BN_X931_*`) take no
  caller-supplied value whose representation could be padded; they are out of
  scope for this property.

## Relationship to the fixed-width publication

This is representation **compatibility**, not a constant-time or timing result.
It supports `LEAKAGE-MODEL.md` §5.5's adoption of the fixed-width `r`/`s`
publication: the returned components are now value-equivalent across the
extended public surface, and the §17.8 `NOT_RUN` families are exercised. It does
not claim anything the §5.4 measurement did not: the earlier divergence at
`BN_div` etc. was repaired by the value-based division, and the families here had
their own, now-repaired, representation assumptions.
