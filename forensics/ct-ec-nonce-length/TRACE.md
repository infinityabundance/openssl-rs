# CT-EC-NONCE-LENGTH — P-521 internal ECDSA nonce at the ladder admission

Read-only trace, 2026-12-04. No source, build or test was run.
This extends **`CT-EC-PUBLIC-WIDTH-SCALAR`** (OPEN; `docs/TODO-LEDGER.md:149-153`,
`forensics/ct-length-taint/RECEIPT.md:58-62`) to the P-521 nonce specifically.

## Verdict

**Yes.** On the standard P-521 group an internally generated ECDSA nonce reaches
`PublicWidthScalar::from_bn` as a **normalised** `BIGNUM`: its stored limb count is
8 or 9, and it is 8 exactly when the nonce's 9-bit top limb is zero (probability
`2^-9 ≈ 1/512`). `from_bn` reads that length once and uses it as the copy count.
The ladder itself is fixed-width, so the surviving channel is the admission copy
(plus a sibling `BN_num_bits` scan), not a bit-length-dependent ladder.

## 1. Nonce generation → ladder entry

1. Ordinary signing enters `sign_sig_impl` and calls `ecdsa_sign_setup` with the
   digest and `nonce_type = 0`:
   `src/ec/ecdsa_ossl.rs:954` (fn), `:1103-1118` (call; `dgst`, `dgst_len`, `0`).
2. The typed P-256 nonce path is refused for P-521: `typed_private` is `None`
   (`src/ec/ecdsa_ossl.rs:530-536`) because `typed_nonce_admits` requires
   `admits_group`, which compares field/order/a/b/generator to the P-256
   constants (`src/ec/p256/fixed_base.rs:1323-1331`, `:539-546`).
   So a real `BIGNUM k` is allocated (`src/ec/ecdsa_ossl.rs:538-542`).
3. With a digest (ordinary signing) the draw is
   `ossl_bn_gen_dsa_nonce_fixed_top(k, order, priv_key, dgst, dlen, ctx)`
   (`src/ec/ecdsa_ossl.rs:646-664`). With **no** digest (public
   `ECDSA_sign_setup`, `src/ec/ecdsa_ossl.rs:875-897`) it is
   `ossl_bn_priv_rand_range_fixed_top(k, order, 0, ctx)` (`:665-667`).
   Both generators are described below; both normalise.
4. `ossl_bn_gen_dsa_nonce_fixed_top` (`src/bn/rand.rs:905-1132`):
   - `num_k_bytes = (BN_num_bits(range)+7)/8 + 1 = 67` for the 521-bit order
     (`src/bn/rand.rs:931`);
   - `k_bytes[0] = 0xff`, the rest from the SHA-512 chain
     (`src/bn/rand.rs:958-961`, `:1011-1080`);
   - `BN_bin2bn(k_bytes, 67, out)` → 9 limbs (`src/bn/rand.rs:1080`);
   - `ossl_bn_mask_bits_fixed_top(out, 521)` (`src/bn/rand.rs:1096-1099`);
   - rejection `BN_ucmp(out, range) < 0` (`src/bn/rand.rs:1102`).
5. `ossl_bn_priv_rand_range_fixed_top` (`src/bn/rand.rs:788-856`): loop of
   `bnrand(..., n+1=522, BN_RAND_TOP_ONE, ...)` (`:820-837`; `TOP_ONE == 0`,
   `src/bn/rand.rs:107-111`), then `ossl_bn_mask_bits_fixed_top(r, 521)`
   (`:846`) and `BN_ucmp` (`:849`).
6. The mask itself is where normalisation happens. `ossl_bn_mask_bits_fixed_top`
   (`src/bn/bignum.rs:2641-2673`) computes `and_fallible(&dst.d, &mask)`
   (`:2664`; `and_fallible` ends in `normalise`, `src/bn/limbs.rs:884-892`) and
   stores it with `store` (`:2669`), which calls `limbs::normalise`
   (`src/bn/bignum.rs:751-763`, `src/bn/limbs.rs:41-45`). The result therefore
   has 8 or 9 limbs; it sets `BN_FLG_FIXED_TOP` (`:2672`) but does **not** keep a
   fixed limb count. The port's own header states the authority fixes `r`'s top
   and that this representation "has no top to set" (`src/bn/rand.rs:775-781`);
   the fixed-top property is not carried.
7. `k == 0` is tested by `ossl_bn_is_word_fixed_top(k, 0)`
   (`src/ec/ecdsa_ossl.rs:674`), whose loop length is `k.d.len()`
   (`src/bn/bignum.rs:2692-2707`, loop at `:2703`) — a second length-dependent
   read of the same value.
8. **Ladder entry:** `EC_POINT_mul(group, tmp_point, k, NULL, NULL, ctx)`
   (`src/ec/ecdsa_ossl.rs:696`). P-521's method is `EC_GFp_mont_method`
   (`src/ec/mont.rs:106`, `mul: None`; ladder fields `:130-132`), so
   `ossl_ec_wNAF_mul` takes the secret-scalar arm
   (`src/ec/mult.rs:1042-1059`, call at `:1059`) and
   `ossl_ec_scalar_mul_ladder` is entered with `scalar == k`.
9. `ossl_ec_scalar_mul_ladder` sets `scalar_width = group_top + 2`
   (`src/ec/mult.rs:516`; 9 limbs of order + 1 cofactor → 9, so width 11) and
   calls `PublicWidthScalar::from_bn(src=k, scalar_width)`
   (`src/ec/mult.rs:533`).
10. `from_bn` (`src/bn/bignum.rs:515-538`) performs the single admission read
    `let source_len = src.d.len();` (`:516`), copies `source_len` limbs
    (`:520-528`), and installs storage whose length word is the public `width`
    (`:547-551`, called at `src/ec/mult.rs:571`).
11. Immediately after, the setup guard calls `BN_num_bits(k)`
    (`src/ec/mult.rs:574`). The port's `BN_num_bits` → `limbs::bit_len` uses
    `iter().rposition(...)` over the zero-padded 11 limbs
    (`src/bn/bignum.rs:1256-1264`, `src/bn/limbs.rs:406-411`), so it scans down
    until the highest non-zero limb — 8 or 7. This is the same
    "top limb is zero" event, read again.
12. Blinding and the bit loop are fixed: `add_fixed_width(lambda,k,cardinality,11)`,
    `add_fixed_width(k,lambda,cardinality,11)`, `scalar_cswap_fixed(...,11)`
    (`src/ec/mult.rs:636-649`; `src/bn/arith.rs:228-253`;
    `src/ec/mult.rs:410-420`), then 521 fixed iterations
    `while i >= 0 { BN_is_bit_set(k, i) ... }`
    (`src/ec/mult.rs:821-856`), with `mont_width = 9` for the point cswap.

## 2. Is the value handed to `from_bn` normalised?

**Yes, on both internal generators.** `from_bn` receives the drawn `k` with
`d.len() ∈ {8, 9}`. The length word therefore carries "the nonce is one limb
shorter", i.e. its top 9 bits are all zero. The value is *not* already
fixed-width when it arrives; fixed width is only installed *after* the read.

## 3. Narrowest sound fix (no normalisation on the internal path)

Restore the authority's fixed top in the mask store, so the draw's length word is
the public draw width (9 limbs for P-521) from the start:

- capture `dst.d.len()` **before** masking (public at both callers: `TOP_ONE`
  pins bit 521 for the range draw; `k_bytes[0]=0xff` pins the top byte for the
  KDF draw);
- build the masked magnitude at exactly that width (a fixed loop over the
  allocated width, not `and_fallible`, whose `normalise` is the trim), and store
  it with `store_consttime_fixed` (`src/bn/bignum.rs:834-871`) rather than
  `store`.

This makes `k.d.len() == 9` for every P-521 nonce, so `from_bn`'s read, the
`ossl_bn_is_word_fixed_top` loop and the draw's `BN_ucmp` all see public geometry.
It is contained to the BN draw/store layer (the `bn_rand.c` port and
`ossl_bn_mask_bits_fixed_top`), **not** the RNG API: `RAND_priv_bytes_ex` is
already called with the public `(bits+7)/8` byte count and is unchanged. A
caller-only change in `ecdsa_sign_setup` is **not** sound — widening or
zero-extending the already-normalised `BIGNUM` must read `d.len()` (the
`CT-LENGTH-TAINT-INSTRUMENT` control established this for the post-copy
`zero_extend`).

**Companion, required for P-521:** step 11 still scans. Replace the ladder's
`BN_num_bits(k)` (`src/ec/mult.rs:574`) with `bn_num_bits_consttime(k)`
(`src/bn/bignum.rs:1276-1282`, `src/bn/limbs.rs:420-430`), or skip the guard for
a scalar that carries a reduced-below-order witness. Without this the same
`2^-9` event remains observable at the setup guard even after step 3.

## 4. Blinding

The blinded scalars are formed at `scalar_width = 11` by `add_fixed_width`
(loops the public width, `ad.get(i)` always `Some`) and swapped by
`scalar_cswap_fixed` (requires both lengths `== width`). Their stored lengths do
**not** depend on the pre-blinding value; the legacy `BN_add` +
`BN_consttime_swap` arm is test-only and env-gated
(`src/ec/mult.rs:53-68`, `:623-650`). The pre-blinding length dependency is
consumed before blinding, at `from_bn` (step 10) and `BN_num_bits` (step 11).

## 5. Caller-supplied path

`ECDSA_do_sign_ex`/`ECDSA_sign_ex` with non-null `kinv`,`r` bypasses
`ecdsa_sign_setup` (`src/ec/ecdsa_ossl.rs:1100`, `:1127-1133`); that value is
`k^-1` and is consumed by the modular/typed signing arm, never passed to the
ladder. So the caller-supplied path is **not** a second ladder-nonce leak. It is
reachable from ordinary callers, but ordinary signing (`ECDSA_sign`,
`ECDSA_do_sign`, EVP) leaves `kinv` NULL and therefore takes the internal path —
the path traced above. The public `ECDSA_sign_setup` also draws internally
(`dgst = NULL` → range draw, `src/ec/ecdsa_ossl.rs:887-896`) and runs the same
ladder before returning, so invoking it triggers the same draw.

## 6. Established by reading vs. requires measurement

Established by reading:

- P-521 does not take the typed P-256 nonce path (step 2);
- both internal draws pass through `store`/`normalise`, so the stored length is
  8 or 9, and 8 iff the top 9 bits are zero (`2^-9`) (steps 4-6);
- `from_bn` reads that length once as the copy count (step 10);
- the ladder and blinding otherwise run at public geometry (steps 11-12);
- the authority's mask keeps a fixed top while the port's `store` does not
  (step 6, per the port's own header), so this is a port-side length channel.

Requires measurement (not established here):

- whether the 8-vs-9-limb admission copy, the `is_word_fixed_top` loop and the
  `bit_len` scan produce a timing difference large enough to observe on the
  actual build/CPU (the ladder's 521 iterations are fixed, so this is a much
  smaller signal than classic Minerva's variable ladder length);
- whether the signal is exploitable with a Minerva-style lattice and how many
  signatures are needed under `2^-9`;
- whether the current ctgrind instrument detects it — it does **not** taint the
  stored-length word (`CT-LENGTH-TAINT-INSTRUMENT` is OPEN), so the source
  argument, not a measurement, is what identifies this path.

## 7. Identity / caveats

- The `2^-9` figure for P-521's zero top limb is already recorded by
  `CT-RESIDUE-RANKING` (`docs/TODO-LEDGER.md:57`), but the FRC-3 model's
  negligibility threshold is `2^-128` and its own `2^-64` P-256 residual is
  called non-negligible (`evidence/frc3/LEAKAGE-MODEL.md:188-192`, `:291-298`);
  `2^-9` is six orders of magnitude larger and is not covered by that model's
  P-256 argument.
- This trace does not claim the authority leaks: the authority keeps `r->top`
  fixed at the draw width, so its `BN_ucmp`/bit loops do not see a 8→9 limb
  change. The port's normalising store is the divergence.
- No sanitizer, dudect, ctgrind or build was run. All `file:line` references are
  to the working tree read on 2026-12-04.
