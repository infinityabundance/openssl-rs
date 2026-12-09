# Adjudication: `rsa-noncrt` 9 -> 3 at DSO `cdf26521` — CONFIRMED

Date 2026-12-05. Source `staging @ f2f41f28f60cebd68bba47d01383cd59ea6e76ad`.
No commit, push, tag or publish.

This supersedes the prior STOP adjudication. That STOP correctly refused a
different identity (that the six `rsa-noncrt` losses were the six `memmove`
losses of `rsa-noncrt-blind`). It did **not** test the mechanism below, which is
now proven from source and the rebuilt DSO.

## Claim under test

The producer-side width fix makes the RSA non-CRT modexp result width-defined at
creation, so downstream `BN_bn2binpad` **length/bounds** branches read the
public modulus width and become defined. The result drops from 9 to 3 contexts
without losing a secret-dependent observation.

## Proof (file:line, source `f2f41f28f`)

1. Non-CRT private encrypt selects the secret fixed-width modexp:
   `src/rsa/ossl.rs:1197` (`is_mont_bn_mod_exp` guard) calls
   `bn_mod_exp_mont_fixed_top_secret`; private decrypt likewise at
   `src/rsa/ossl.rs:2323`. A method-supplied hook is still honoured verbatim.
2. That entry forwards with `secret_store = true` and the modulus ladder width:
   `src/bn/mont.rs:1708` -> `:1718`
   (`LadderWidth::Modulus, None, true, true`).
3. The store is at the modulus' public limb count, not the value's top:
   `src/bn/mont.rs:1861-1867`
   `store_consttime_fixed_secret(dst, ..., md.len())`; `md` is the modulus
   magnitude. That helper pads to the requested public width
   (`src/bn/bignum.rs:859-882`, `grow_cleansed(&mut d, width)`) and adopts the
   whole width (`:928`). By contrast the old public `BN_mod_exp_mont` store
   (`src/bn/bignum.rs:752`) normalises/trims to the value's top, which was
   secret-derived.
4. Export consumes that stored value:
   `src/rsa/ossl.rs:1237` `BN_bn2binpad(res, to, num)` with `num` the public
   modulus byte width (`src/rsa/ossl.rs:873-874`). `BN_bn2binpad` ->
   `padded_bytes` (`src/bn/bignum.rs:2014`): the fit test at
   `src/bn/bignum.rs:2020` and the writer `to_bytes` at
   `src/bn/bignum.rs:1807-1815` index `v.get(bitpos/64)`. The bound is `v.len()`.
   Before the fix `v.len()` was the normalised secret top; after it is the
   public modulus limb count, so those length/bounds branches are defined.
5. Disassembly of `cdf26521` shows the three surviving contexts
   (`0x16ff59`, `0x16ff86`, `0x16ffa4`) are **value**-dependent, not length-
   dependent:
   - `0x16ff59` `je` after `cmpq $0x0,-0x8(%rax,%r9,1)` — the `rposition`
     non-zero-limb search (`src/bn/limbs.rs:416`);
   - `0x16ff86` `jb` after `bsr`/`leading_zeros` on the top limb — the
     `bit_len` value;
   - `0x16ffa4` `ja` of `ceil(bits/8)` against `tolen`.
   A width change cannot define these; it can only define the length/bounds
   sites. That is exactly the 9 -> 3 split.

Retained pre-run logs (`runs-pre/9420135f9ba8143b/`) independently show
`rsa-noncrt` 9 -> 3, all `BN_bn2binpad` on
`rsa_ossl_private_encrypt <- run_noncrt:535 <- main:651`, and `rsa-noncrt-blind`
11 -> 3 (6 `memmove` + 1 Montgomery wrapper + 1 carrier removed; its 3
`BN_bn2binpad` retained). The two sets are disjoint. No new class or chain
appeared.

**Verdict: explanation holds.** The six removed `rsa-noncrt` contexts are the
length/bounds `BN_bn2binpad` sites made defined by the public-width producer.

## Superseded witnesses

`witnesses-superseded.json` records the six superseded `rsa_noncrt` contexts
(previous candidate `4ce7a722`, 9 -> 3 observed) with the one-line reason, and
retains all nine previous records. Cross-build instruction offsets are not
comparable, so the six are recorded by class and count rather than by a
fabricated 1:1 old-offset mapping; the three re-bound sites are the current
value-dependent offsets. Nothing was deleted.

## Gate

- Table `witnesses-cdf26521.json` (42 records: 39 `cdf26521` + 3 canary
  `e0faf078`) bound into `ct_release_gate.py` `WITNESSES`; matrix entries and
  the detector were not changed.
- PASS, exit `0`, identity `f9e1809ce7e51a07`, 13/13 entries:
  `bn-modexp` 0; `rsa-crt` 4; `rsa-crt-exp` 4; `rsa-crt-primes` 4;
  `rsa-crt-dec` 1; `rsa-crt-blind` 4; `rsa-crt-dec-blind` 1; `rsa-noncrt` 3;
  `rsa-noncrt-blind` 3; `ecdsa-sign` 6; mlkem 512/768/1024 3 each.
- Controls: `control-bn-cmpcmp` **PASS** (silent, 0); `control-bn-cmpnaive`
  **FIRED** (1); `control-length-taint` **PASS** (fires, 5); `control-recomb`
  **SILENT** (1 non-recombination); `control-canary-B` **FIRED** (5 ctx, 2
  carrier, 2 decap).

## What this does not establish

- Not a claim of constant time or of `SAFETY_DISCHARGED` for the surviving
  contexts; they are classified residue, not certified clean.
- ctgrind context coverage only; dudect and physical timing `NOT_RUN`.
- The superseded six are identified by class/count, not by a per-offset old->new
  correspondence (the previous DSO is not retained).
- No claim about `rsa-noncrt-blind`'s five remaining contexts beyond the table.

## Memory

`available` 26 GiB before the run; cap `min(4g, 26-8) = 4g`; tools court
`memory.peak` 4294967296 B, `oom 0`, `oom_kill 0`.
