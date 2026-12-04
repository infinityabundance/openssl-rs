# Length-read survey — what remains outside the repaired families

**Status: CONFIRMED-BY-READING. Nothing here is measured.** The scan was a
targeted source read for the primitives that turn a value into a
length-dependent decision (`BN_bn2binpad`, `to_bytes`, `pad_to`,
`limbs::normalise`, `store`, `store_consttime`) on secret-bearing values. It
is not an exhaustive trace of every KDF, provider and ASN.1 path, and it did
**not** include a ctgrind run: host memory was 22 GiB with swap exhausted,
below the 24 GiB build floor, so no compilation was admissible.

## What is already fixed, and should not be re-opened

| family | state |
|---|---|
| RSA CRT recombination, tail, admission, export | fixed; `forensics/ct-rsa-crt/` |
| ECDSA signing equation, ladder, ladder_post, k-inverse, scalar blinding | fixed; `forensics/ct-ec-*` |
| DSA adds, mod-q products, nonce dividend | fixed; `forensics/ct-dsa-*` |
| SM2 adds, product A, product B | fixed; `forensics/ct-sm2-*` |
| ECDH shared-x export | fixed; `to_bytes_fixed` with a public-width stage |

## Findings from this scan

1. **`src/asn1_dsa.rs:261` — `ossl_encode_der_integer`.** It calls
   `BN_bn2binpad` with a length derived from `BN_num_bits`. Every DER
   integer encoding in the crate goes through it, including key encodings.
   Signature values (`r`, `s`) and public keys are public, so for those the
   length is a public property of a public value. **Private-key DER
   encoding is the case that needs checking**: if a private component is
   encoded through this path, its length is a function of the secret.
   *Confirmation*: ctgrind on `i2d_PrivateKey` / `PEM_write_PrivateKey`
   with the private scalar tainted, and a report of whether `BN_num_bits`
   or `BN_bn2binpad` contexts appear. Not run.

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
| 1 | DER private-key integer encoding | reaches private material; length from `BN_num_bits` | ctgrind on `i2d_PrivateKey` with the scalar tainted |
| 2 | DH shared-secret and exponent paths | read but not traced to an export | ctgrind on `DH_compute_key` and `DH_generate_key` |
| 3 | HPKE key schedule | not traced at all | ctgrind on `OSSL_HPKE_encap`/`decap` with the recipient key tainted |

## What this document does not establish

It does not establish that findings 1 or 2 are defects. It establishes where
to look, and it records that the rest of the library's secret outputs are
fixed-length by construction, which is why the BIGNUM families were the
productive places to look in the first place.
