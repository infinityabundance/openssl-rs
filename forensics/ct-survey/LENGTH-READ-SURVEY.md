# Length-read survey — what remains outside the repaired families

**Status: PARTLY MEASURED (2026-12-04).** Finding 1 was measured with ctgrind
at `staging@4deccc14c` (binary sha256 `678b50d9…`); findings 2–5 remain
reading-only. The scan was a targeted source read for the primitives that
turn a value into a length-dependent decision (`BN_bn2binpad`, `to_bytes`,
`pad_to`, `limbs::normalise`, `store`, `store_consttime`) on secret-bearing
values. It is not an exhaustive trace of every KDF, provider and ASN.1 path.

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

5. **DH.** The private exponent and the shared secret are BIGNUMs, but the
   shared secret is exported at the modulus width and the exponent is used
   through the constant-time ladder. No length-dependent export was found
   in this scan; this is the weakest part of the survey and deserves its
   own reading before it is relied on.

## Ranked, for the next window

| rank | item | why | confirmation |
|---:|---|---|---|
| 1 | ~~DER private-key integer encoding~~ **measured: refuted at `asn1_dsa.rs`; class at `x_bignum.rs::bn_i2c`** | real for RSA/DSA; the encoded key is the output, so it is an authorised declassification; a public-width rewrite is non-minimal DER | done — 69 contexts / 747 errors, control 70/748; `evidence/ct-der-privkey/` |
| 2 | DH shared-secret and exponent paths | read but not traced to an export | ctgrind on `DH_compute_key` and `DH_generate_key` |
| 3 | HPKE key schedule | not traced at all | ctgrind on `OSSL_HPKE_encap`/`decap` with the recipient key tainted |

## What this document does not establish

Finding 1 is now measured: its cited locus is wrong and the real read is the
authority's own private-key DER geometry. It does not establish that the read
is a defect — the disposition records it as a declassification boundary —
and findings 2–5 remain reading-only. It records that the rest of the
library's secret outputs are fixed-length by construction, which is why the
BIGNUM families were the productive places to look in the first place.
