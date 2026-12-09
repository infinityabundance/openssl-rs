# Width-slice invariant on the non-CRT unblinding multiply — finding (2026-12-05)

Status: **NOT FIXED — the proposed caller-side width slice is not sound on this
path.** Backup finding for `CT-GATE-NONCRT-BLIND-MATRIX` (ledger stays OPEN).
HEAD `76ae90eea`. No source, gate, or witness change was made in this batch.

## Question

Does `BigNum` storage guarantee that limbs above `top` are zero, so a
`&d[..width]` slice is safe to read?

## Answer: only for fixed-width storage; normalised storage has no such extent

- `bn::bignum::store` (`src/bn/bignum.rs:752`) calls `limbs::normalise(&mut d)`
  at line 764, which removes trailing zero limbs. The stored `d.len()` is the
  normalised `top`; there is **no above-`top` storage to read**.
- `store_consttime` (`src/bn/bignum.rs:802`) calls `limbs::normalise_consttime`
  at line 814; the length becomes the secret-derived `keep`, again normalised.
  Any wider allocation is spare capacity, not guaranteed initialised zero.
- `store_consttime_fixed` (`src/bn/bignum.rs:859`) refuses `d.len() > width`
  (line 865) and then calls `limbs::grow_cleansed(&mut d, width)` at line 872,
  which zero-fills `[len, width)`. This **is** the zero-above-`top` guarantee,
  and it leaves `d.len() == width`.
- `zero_extend_storage` (`src/bn/bignum.rs:610`) uses the same `grow_cleansed`
  at line 629 and hands back a width-`from_raw_parts` view at line 641. It needs
  `&mut BigNum` because it *establishes* the zero fill.
- The invariant is pinned by the test
  `zero_extend_storage_initialises_the_whole_public_width`
  (`src/bn/bignum.rs:3500-3534`): poisoned spare capacity must be overwritten
  with zeros.

So a width slice is safe **only when the storage extent already holds `width`
initialised limbs** — i.e. an operand produced by `store_consttime_fixed`/
`zero_extend_storage`. It is not safe for an ordinary normalised operand.

## Why the repair in the brief does not apply here

`forensics/ct-rsa-blinding/raw/noncrt_blind.cur.log` shows the carrier reached as

```
BN_BLINDING_invert_ex -> bn_mod_mul_montgomery_fixed_top -> fixed_mont_mul
```

with `a`/`b` = `magnitude(x)`/`magnitude(y)` = `x.d`/`y.d` at
`src/bn/mont.rs:1235-1236`. These operands are the blinded exponentiation result
`n` and the blinding factor `Ai`; both are reduced residues stored normalised
(`store`/`store_consttime`). Their `d.len()` is the secret-derived `top`, not the
public modulus width. Therefore:

- `magnitude_at_width(x, width) -> Option<&[Limb]>` (`d.get(..width)`) returns
  `None` for exactly these operands; the carrier at `src/bn/mont.rs:1075` and the
  six `pad_to` `memmove` lengths remain.
- Forcing `&d[..width]` would read past the `Vec` length into spare capacity
  that is **not** proven zero-initialised — reading uninitialised/stale limbs to
  hide a branch, which the brief forbids and §2/§5 disallow.

## Smallest sound design (separate batch)

Make the two operands width-defined at their producer, then the multiply can take
`&d[..width]` with a public length:

1. Store the non-CRT modexp result with `store_consttime_fixed` (already exists).
2. Store `BN_BLINDING`'s `Ai`/`a` with `store_consttime_fixed` /
   `store_consttime_fixed_secret`, or hand `BN_BLINDING_invert_ex` a
   `FixedWidth` view created by `zero_extend_storage` while it still has `&mut`.
3. Only then pass `&x.d[..width]`/`&y.d[..width]` to `fixed_mont_mul`; refuse
   `d.len() > width` as a caller-contract violation (`debug_assert!`) or a check
   on the public width.

Until then: `noncrt_blind` = 3 `BN_bn2binpad` + 1
`bn_mod_mul_montgomery_fixed_top` + 1 `fixed_mont_mul` (CARRIER) + 6 `memmove`;
`ct_release_gate.py` remains unable to PASS and no witness was added.

## What this does not establish

It is a source-level analysis, not a new ctgrind run: no DSO was rebuilt, no
ctgrind/dudect measurement was taken, and no ledger/witness was changed. It does
not claim the path is constant-time; it establishes only that the caller-side
width-slice repair is unsound for normalised operands.
