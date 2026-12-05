# Length-read survey — what remains outside the repaired families

**Status: PARTLY MEASURED (2026-12-04).** Finding 1 was measured with ctgrind
at `staging@4deccc14c` (binary sha256 `678b50d9…`); finding 5 is now measured at
`staging@74d8db93c` plus its repair; finding 6 (HPKE) is measured at
`staging@435f88932` plus the test additions (binary sha256 `57297f69…`).
Findings 2–4 remain reading-only. The scan was a targeted source read for the
primitives that turn a value into a length-dependent decision (`BN_bn2binpad`,
`to_bytes`, `pad_to`, `limbs::normalise`, `store`, `store_consttime`) on
secret-bearing values. It is not an exhaustive trace of every KDF, provider and
ASN.1 path.

## What is already fixed, and should not be re-opened

| family | state |
|---|---|
| RSA CRT recombination, tail, admission, export | fixed; `forensics/ct-rsa-crt/` |
| ECDSA signing equation, ladder, ladder_post, k-inverse, scalar blinding | fixed; `forensics/ct-ec-*` |
| DSA adds, mod-q products, nonce dividend | fixed; `forensics/ct-dsa-*` |
| SM2 adds, product A, product B | fixed; `forensics/ct-sm2-*` |
| ECDH shared-x export | fixed; `to_bytes_fixed` with a public-width stage |

## Findings from this scan

1. **`src/asn1_dsa.rs:240` — `ossl_encode_der_integer`.** *Refuted as
   located.* It does call `BN_bn2binpad` with a length from `BN_num_bits`
   (`:248`, `:266`), but its only callers are `ossl_encode_der_dsa_sig`
   (`:310`, `:311`, `:332`, `:333`), whose only production callers are
   `i2d_DSA_SIG` (`src/dsa/sign.rs:391`) and, through the separate
   `src/ec/asn1.rs:258` copy, `i2d_ECDSA_SIG` (`src/ec/asn1.rs:465`). Both
   pass the signature values `r`/`s`, which are public. **No private
   component reaches either integer encoder.**

   The private-key DER path is the ASN.1 item machinery: `i2d_PrivateKey` →
   `old_priv_encode` (`src/asn1/i2d_evp.rs:206-208`) → `i2d_RSAPrivateKey`
   (`src/rsa/asn1.rs:443`, via `src/rsa/ameth.rs:346-349`) or
   `i2d_DSAPrivateKey` (`src/dsa/asn1.rs:332`, via
   `src/dsa/ameth.rs:685-688`). RSA `d,p,q,dmp1,dmq1,iqmp`
   (`src/rsa/asn1.rs:257-298`) and the DSA `priv_key`
   (`src/dsa/asn1.rs:200-206`) are `CBIGNUM_it`; its `prim_i2c` is
   `bn_i2c` (`src/asn1/x_bignum.rs:129-161`), which measures with
   `BN_num_bits` (`:143`, and `bn_num_bytes` at `:55`/`:160`) and writes with
   `BN_bn2bin` (`:157`). The EC private scalar is different: it is an OCTET
   STRING written at `(EC_GROUP_order_bits + 7) / 8`
   (`src/ec/key.rs:1793-1805`), a public width.

   *Measured* (ctgrind, `i2d_PrivateKey` on a legacy RSA key with
   `d,p,q,dmp1,dmq1,iqmp` tainted): **747 errors / 69 contexts**; negative
   control **748/70**. First frames include `limbs::bit_len` (4), `bn_i2c`
   (5), `bn_num_bytes` (2), `bignum::to_bytes` (6), `BN_bn2bin` (2), and
   the downstream length users `ASN1_object_size` / `put_length` /
   `i2d_ex_primitive` / `item_ex_i2d`. There is **no frame at
   `ossl_encode_der_integer`**. Evidence: `evidence/ct-der-privkey/`.

   *Disposition — `DECLASSIFICATION_BOUNDARY`, no code change.* The DER
   content length is the minimal encoding of a value that is itself the
   function's output; the caller receives the private key. Padding a private
   component to the modulus/order width produces non-minimal DER: it is not
   byte-identical to the authority and the authority's own `c2i_ibuf`
   rejects it as illegal padding. `bn_i2c` also has no modulus/order
   context. The read cannot be removed without breaking compatibility, and
   the authority (`x_bignum.c::bn_i2c`) behaves identically. Residual: the
   internal padding count `BN_bn2binpad` performs on the EC path was not
   measured here.

2. **`src/bn/rand.rs:965` — DSA nonce derivation.** Already deliberate: a
   fixed 96-byte `BN_bn2binpad` whose comment records that it "refuses a
   key that does not fit rather than leaking its length". Not a finding;
   noted so it is not re-flagged.

3. **ML-KEM, ML-DSA, SLH-DSA.** Their secret outputs have fixed sizes by
   construction (a 32-byte shared secret, fixed signature lengths, fixed
   encoding geometries). A length-dependent leak of the kind found in the
   BIGNUM families cannot arise from a constant-length byte array; the
   risks that remain there are the indexing and rejection-sampling classes
   already tracked separately, not storage geometry. The gate covers
   ML-KEM decapsulation for all three parameter sets.

4. **HMAC, CMAC, KDF, HKDF, PBKDF2, Argon2, AES-GCM, Poly1305.** Key and
   output lengths are fixed by construction or supplied as public
   parameters; no BIGNUM normalisation sits on these paths, which the
   earlier fixed-top survey also found.

5. **DH — measured; the shared-secret export length read was real and was
   removed.** The private exponent and the shared secret are BIGNUMs.
   `DH_compute_key`/`DH_generate_key` were traced and measured with ctgrind
   (private exponent tainted) at `staging@74d8db93c` plus this repair, debug
   test profile.

   *Secret reaches a value-dependent length.* `ossl_dh_compute_key` exported
   the shared secret with `BN_bn2binpad(z, key, (BN_num_bits(p)+7)/8)`
   (`src/dh/key.rs:208` pre-fix). The width is public modulus geometry, but
   `padded_bytes` (`src/bn/bignum.rs:1888`) reads `limbs::bit_len(z)` and
   `to_bytes` (`:1897`) indexes by the result's secret-derived normalised
   length. The private exponent reaches `BN_num_bits` in
   `ossl_dh_check_priv_key` (`src/dh/check.rs:538,541`) — a key-validation
   boundary whose outcome is a public accept/reject — and reaches the ladder
   width through the ingestion-captured limb count
   (`src/dh/object.rs:128`, `src/bn/arith.rs:2886`); neither is a per-operation
   export.

   *Measured (ctgrind, exponent tainted; debug test profile).* `DH_compute_key`
   **before: 289 errors / 28 contexts**, with `BN_bn2binpad` → `bit_len` /
   `padded_bytes` / `to_bytes` frames plus the post-exponentiation `BN_cmp`.
   **After: 4 / 3**, all `BN_cmp` (`limbs::cmp`) value checks. `DH_generate_key`
   **1 / 1** before and after: the `store_consttime` → `normalise_consttime`
   `Vec::set_len` debug precondition on the constant-time trim; release
   compilation of that check is `NOT_RUN` here.

   *Disposition.* The export width is public, but the internal length scan on
   `z` was **secret-derived and removable**. `dh_bn_mod_exp` now stores the
   agreement residue at the modulus' public limb count (fixed-top) while the
   public-key derivation keeps the authority's normalised result, and the
   export uses `zero_extend_storage` + `to_bytes_fixed`
   (`src/dh/key.rs`). Differential against the OpenSSL 3.6.4 authority passes
   for an ordinary and a one-leading-zero-byte secret
   (`the_fixed_width_export_agrees_with_the_authority`; authority harness
   `target/ct-dh/authority_dh.c`). The two `BN_cmp` post-exponentiation checks
   remain value-dependent, as in the authority; they decide a public
   accept/reject, not a length, and are retained residual.

   *The exponent's length.* The PFP-8 policy width (`dh->length`, else the RFC
   7919 key length) is public, and a generated exponent lies inside it, so the
   shortened schedule does **not** expose the exponent length on the in-policy
   path. `resolve_ladder_width` widens to the ingestion-captured count only for
   a caller-supplied out-of-policy key (PFP-43); that count is the application's
   own key geometry, but its coarse (64-bit-granularity) value does enter the
   schedule, so it is a retained, documented channel — not “already public”.

6. **HPKE — measured; the key schedule has no secret-dependent length read,
   and the ECDH half inherits the open EC items.** `OSSL_HPKE_encap` and
   `OSSL_HPKE_decap` were traced through `hpke_do_middle`
   (`src/hpke/mod.rs:2118-2376`), the labelled HKDF (`:738-920`), the KEM
   provider (`src/provider/ec_kem.rs:923-1282`) and `ECDH_compute_key`
   (`src/ec/ecdh_ossl.rs:262-283`), with ctgrind on the debug test profile
   (`evidence/ct-hpke-length-read/`; binary sha256 `57297f69…`; authority
   OpenSSL 3.6.4).

   *Sinks reached.*
   - **Public geometry** — `BN_num_bits(cardinality)` (`src/ec/mult.rs:505`)
     on the group order/cofactor; `BN_num_bits` on the peer public
     coordinates in `ossl_ec_key_public_check` (`src/ec/key.rs:942`).
   - **Authorised output** — the ephemeral public key `enc`: `point2oct`'s
     padding count (`src/ec/oct.rs:386,404,414`), its `BN_bn2bin`
     (`:396,414`) and the P-256 affine derivation
     (`try_fixed_base_mul`, `ossl_ec_GFp_simple_point_get_affine_coordinates`).
     This is the value `OSSL_HPKE_encap` returns to its caller.
   - **Secret-derived, inherited from ECDH** — the ladder input scalar's
     `BN_num_bits` (`src/ec/mult.rs:520`) and the P-256 ladder-post
     normalisation (`src/ec/smpl.rs:2875-2899`, `src/ec/mult.rs:899-902`),
     plus the scalar-blinding `add_fixed_width` length checks. These are the
     already-open `CT-EC-PUBLIC-WIDTH-SCALAR` and
     `CT-EC-LADDER-POST-TRIM`; the ledger's prescribed repair is a
     public-width scalar type, not an HPKE-local `_fixed` substitution.
   - **Key validation** — `eckey_check`'s `BN_div(priv, order)` and
     `BN_is_zero(rem)` (`src/provider/ec_kem.rs:80-104`): the private scalar
     reaches a value-dependent division, but the outcome is the public
     accept/reject. The authority performs the same check; retained as a
     validation boundary, matching the DH `check.rs` precedent.
   - **Inherent** — RFC 9180 `DeriveKeyPair`'s `BN_cmp` rejection loop
     (`src/provider/ec_kem.rs:838`).

   *Measured.* decap (recipient private scalar tainted) **4110 errors / 122
   contexts**; encap (sender `ikme` seed tainted) **4878 / 172**. The HPKE key
   schedule itself contributes only the two `#[cfg(test)]`
   `SecretArray::drop` nonzero counts (`src/runtime/secret.rs:436`), absent
   from release builds; no `BN_bn2binpad`, `pad_to` or `store_consttime`
   context appears in the key schedule. The §16 canary is **1 error / 1
   context**.

   *Disposition — no production change.* HPKE supplies only public lengths
   (`nh`, `nk`, `nn`, caller `secretlen`); the secret-derived sinks are the
   pre-existing ECDH items above. Encapsulation never reads the recipient's
   private key (so a recipient-private taint on encap is not a meaningful
   case); the sender's ephemeral seed is its secret input. Encapsulation and
   decapsulation are byte-identical to OpenSSL 3.6.4 for fixed inputs
   (`hpke_p256_encap_decap_agrees_between_the_two_roles`), and the key
   schedule's timing smoke is flat across three shared-secret patterns
   (medians 94.1/94.3/93.0 µs; a smoke, not a dudect result).

## Ranked, for the next window

| rank | item | why | confirmation |
|---:|---|---|---|
| 1 | ~~DER private-key integer encoding~~ **measured: refuted at `asn1_dsa.rs`; class at `x_bignum.rs::bn_i2c`** | real for RSA/DSA; the encoded key is the output, so it is an authorised declassification; a public-width rewrite is non-minimal DER | done — 69 contexts / 747 errors, control 70/748; `evidence/ct-der-privkey/` |
| 2 | ~~DH shared-secret and exponent paths~~ **measured: export length read removed; external-method export bounded** | the shared secret reached `BN_bn2binpad`'s length scan; the exponent's length is public only when in policy. The fixed-width fast path is valid only for a producer that proves `z < 2^(8*nbytes)`, which the builtin residue does and an external `bn_mod_exp` does not | done — 28→3 contexts on `DH_compute_key`; keygen 1/1 unchanged; authority differential incl. leading-zero. External-method hardening: `DhExportBound` (`ReducedBelowPublicModulus` / `Unproven`) defers an unproven partial top limb to the rejecting `BN_bn2binpad`; entry-point + helper regressions; re-measured 4/3 unchanged, control 5/4; release gate PASS; `evidence/ct-dh-length-read/` |
| 3 | ~~HPKE key schedule~~ **measured: key schedule clean; ECDH inheritance is the already-open EC items** | the labelled KDF uses only public lengths; the scalar setup and ladder-post reads are `CT-EC-PUBLIC-WIDTH-SCALAR` / `CT-EC-LADDER-POST-TRIM`; the point2oct reads are the returned `enc` | done — 122 contexts / 4110 errors on decap, 172/4878 on encap, canary 1/1; authority bytes identical; `evidence/ct-hpke-length-read/` |

## What this document does not establish

Findings 1, 5 and 6 are now measured. Finding 1's cited locus is wrong and the
real read is the authority's own private-key DER geometry; its disposition
records a declassification boundary. Finding 5's shared-secret export length
read was real and has been removed, with an authority differential including
the leading-zero case; its residual is the authority's value-dependent
`BN_cmp` accept/reject and the out-of-policy exponent-width channel. Finding
6 shows that HPKE's own key schedule has no secret-dependent length read; its
secret-derived sinks are the ECDH scalar-setup and ladder-post reads already
tracked by open EC items, and its public-key encoding is the returned `enc`.
Findings 2–4 remain reading-only. The release-profile `Vec::set_len` check, a
statistical timing campaign (`dudect`), and the custom-group wNAF fall-through
are `NOT_RUN`. The document records that the rest of the library's secret
outputs are fixed-length by construction, which is why the BIGNUM families
were the productive places to look in the first place.

## HPKE — measured, no HPKE-local defect

`CT-HPKE-LENGTH-READ` was traced and measured. The key schedule's lengths are
public by construction (`nh`/`nk`/`nn`, the caller's `secretlen`), and ECDH's
shared-x export is already the fixed-width path. The contexts that appear
under ctgrind belong to the inherited EC items — the ladder scalar setup and
the ladder-post trim, both open as `CT-EC-PUBLIC-WIDTH-SCALAR` and
`CT-EC-LADDER-POST-TRIM` — plus the `enc` encoding, which is the returned
encapsulation and therefore an authorised declassification.

Nothing HPKE-local was removable, so no production change was made. The
authority differential (fixed `ikm`/`ikme`/`info`) is byte-identical for the
public key, `enc`, exporter secret and ciphertext.

The timing figure in the receipt came from an ad-hoc run, not from a
committed test: an `#[ignore]`d smoke test was written during the
investigation and reverted, because a newly ignored test is exactly what the
floor rule forbids. The measurement stands; the ignored test does not.

## Correction — the DER export disposition reasoning was wrong

The earlier disposition said the encoded length is safe to reveal "because
anyone who receives those bytes already has the length". **That argument is
only true for cleartext DER.** Private-key export is commonly written into an
encrypted container -- PKCS#8 with a passphrase, or an encrypted PEM -- where
the observer sees ciphertext whose length is rounded to the cipher block size,
while the timing of the export reveals the exact DER length. For the common
caller, the length is *not* already known.

The disposition itself still stands, but for the correct reasons:

* what is exposed is the number of leading zero bits in the key's components,
  a few bits about the key, not the key;
* export is a rare, caller-driven operation, not a per-request oracle, so an
  attacker who can time it must already be able to ask for key export;
* padding to the modulus or order width would produce non-minimal DER, which
  is a byte-level compatibility change and is rejected by the authority's
  `c2i_ibuf`; the crate's `bn_i2c` has no modulus context to pad from.

So this is a **recorded judgement, not a proof**: the exposure is small, rare
and bounded, and the compatible alternative does not exist. It is not
"already public", and a receipt that said so would fail the standard it is
written under.

What would change the judgement: making export reachable per attacker request,
or showing that the leading-bit information is decisive for a key-recovery
attack on an admitted parameter set. Neither is established, and neither has
been ruled out by measurement.

## Instrument limitation: this class is under-counted by construction

ctgrind taints a BigNum's magnitude limbs. It does **not** taint the stored
length word. `normalise` derives that length by looping while the top limb is
zero, so:

* the *branch* that computes the length is reported once, and
* the resulting length is **defined**, because it was produced by control
  flow rather than by arithmetic on tainted values, so
* every downstream read of it — `pad_to`, `memmove` sizes, `BN_num_bits`,
  slice bounds — is invisible.

Consequences that must be stated wherever these counts are quoted:

1. Context counts in the length-read class are **lower bounds**, not totals.
2. A fix to this class can be real and still move the count by zero. The
   scalar-staging change (`b73caaff2`) is exactly that case: it removes
   source-level length reads and ctgrind reports 11 / 29 / 12 before and
   after.
3. "No new contexts appeared" is weaker here than elsewhere, because a new
   length read may be invisible.

**The fix is in the harness, not in the library**: when an input's length can
be secret-derived, mark the BigNum's stored-length word secret with the same
`mark_secret` used on the limbs. Then the previously invisible consumers
fire. The control that decides whether the change works is the **pre-fix**
build: it must report the reads the fix removed. If it does not, the taint is
not reaching them and the count means nothing.

Until that harness change lands, no item in this class may be closed on a
measured basis; it may be closed only on a source argument, and the record
must say which.

## Second instrument limitation: implicit flow is invisible, even with the length word tainted

Tainting the stored-length word fixes the case where a length is *read from*
tainted data. It does not fix the case where a length is *produced by control
flow* inside the measured computation.

The P-521 nonce is the worked example. After the mask, `normalise` walks the
top limbs and stops at the first non-zero one, so the resulting length is a
function of the nonce and of nothing tainted. `mark_secret` on the input
limbs and on the input length word cannot reach it, because no tainted value
flowed into that length — the flow is implicit, through the branch that ended
the loop.

Measured consequence: after the fix in `0c48b5203`, `CTGRIND_TAINT=length` on
P-521 reports **13 / 32 / 13 contexts before and after**. The channel is
closed structurally — the mask store now keeps the public width, so there is
no normalise to walk — and the fix is corroborated by byte identity
(PFP-11, 10 groups, 0 mismatches). It is **not** corroborated by a context
count, and no amount of length taint would have produced one.

So, stated once for the whole campaign:

1. A count from this instrument bounds **explicit** flows only.
2. A null delta is consistent with both "nothing changed" and "the change
   removed an implicit flow" — the instrument cannot tell them apart.
3. Where a fix targets an implicit flow, the evidence must be structural (the
   producing branch no longer exists) plus behavioural equivalence, and the
   receipt must say which of the two it is relying on.
4. The Minerva-class leaks are implicit by nature. They will not show up as
   context counts at all.

This is not an argument against the instrument. It is the reason the P-521
item was fixed on a trace rather than on a measurement, and the reason that
trace had to be checked against the suite — my first reading of the pre-mask
width was wrong and the tests caught it.
