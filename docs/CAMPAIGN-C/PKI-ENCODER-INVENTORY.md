# CAMPAIGN-C — PKI / encoder inventory (source-level)

Status: **source-visible structure only**. No build, no certificate generation,
no signature verification, no vector replay. Claims are citations to
repository paths/lines or marked `UNVERIFIED`.

Source identity `S`: `b480c49b9127cca29dd9c545ad85efafe7c2c8d0`.
This file is evidence commit `E` about `S`.

---

## 1. PQ OIDs present in `src/`

### 1.1 ML-DSA (FIPS 204)

| item | OID / value | source |
|---|---|---|
| `id-ml-dsa-44` | `2.16.840.1.101.3.4.3.17` | `src/provider/der_ml_dsa_key.rs:42-47`; `src/runtime/obj_table.rs:13826` |
| `id-ml-dsa-65` | `2.16.840.1.101.3.4.3.18` | `src/provider/der_ml_dsa_key.rs:48-51`; `src/runtime/obj_table.rs:13834` |
| `id-ml-dsa-87` | `2.16.840.1.101.3.4.3.19` | `src/provider/der_ml_dsa_key.rs:52-55`; `src/runtime/obj_table.rs:13842` |
| `AlgorithmIdentifier` writer | sequence + OID, **no parameters** | `src/provider/der_ml_dsa_key.rs:65-100` (`/* No parameters. */` at `:87`) |
| provider keymgmt names | `ML-DSA-44:MLDSA44:2.16.840.1.101.3.4.3.17:id-ml-dsa-44` etc. | `src/provider/keymgmt.rs:1971-1990` |
| provider signature rows | three `OsslAlgorithm` rows | `src/provider/signature.rs:396-414` |
| signature AlgorithmIdentifier use | `ossl_DER_w_algorithmIdentifier_ML_DSA` | `src/provider/ml_dsa_sig.rs:83,329` |
| NID constants | `NID_ML_DSA_44/65/87 = 1457/1458/1459` | `src/runtime/obj_table.rs:822-824` |

### 1.2 SLH-DSA (FIPS 205)

| item | OID / value | source |
|---|---|---|
| `id-slh-dsa-*` twelve OIDs | `2.16.840.1.101.3.4.3.20` … `.31` | `src/provider/der_slh_dsa_key.rs:43-90`; `src/runtime/obj_table.rs:13850-13939` |
| `AlgorithmIdentifier` writer | sequence + OID, **no parameters** | `src/provider/der_slh_dsa_key.rs:99-131` (`/* No parameters. */` at `:127`) |
| provider keymgmt names | twelve `SLH-DSA-*` aliases with OID strings | `src/provider/keymgmt.rs:2101-2190` |
| provider signature rows | twelve `OsslAlgorithm` rows | `src/provider/signature.rs:446-526` |
| signature AlgorithmIdentifier use | `ossl_DER_w_algorithmIdentifier_SLH_DSA` | `src/provider/slh_dsa_sig.rs:61,401` |
| NID constants | `NID_SLH_DSA_* = 1460…1471` | `src/runtime/obj_table.rs:825-836` |

### 1.3 ML-KEM (FIPS 203)

| item | OID / value | source |
|---|---|---|
| provider keymgmt names | `ML-KEM-512:MLKEM512:id-alg-ml-kem-512:2.16.840.1.101.3.4.4.1` (and 768/1024) | `src/provider/keymgmt.rs:2044-2070` |
| SPKI prefix carries the OID bytes | e.g. `60 86 48 01 65 03 04 04 01` = `2.16.840.1.101.3.4.4.1` | `src/provider/ml_kem_codecs.rs:105-109` (512), `:203-207` (768), `:300-304` (1024) |
| SPKI/PKCS#8 codecs | `ossl_ml_kem_d2i_PUBKEY`, `_d2i_PKCS8`, `_i2d_pubkey`, `_i2d_prvkey` | `src/provider/ml_kem_codecs.rs:455,520,743,801` |
| provider encoder rows | `ml_kem_512_to_SubjectPublicKeyInfo_der/pem_encode` etc. | `src/provider/encode_key2any.rs:5423-5540` |

The 22-byte SPKI header is described at
`src/provider/ml_common_codecs.rs:45-48`, and its role as the shared ML-KEM/
ML-DSA prefix is stated in `src/provider/ml_kem_codecs.rs:16-18`.

---

## 2. ASN.1 `AlgorithmIdentifier` handling

- The generic type and accessors are `src/asn1/x_algor.rs`:
  `X509_ALGOR_get0` (`:368`), parameter-absent handling (`:403`), parameter
  equality (`:431-448`).
- There is **no PQ-specific `AlgorithmIdentifier` parser or policy** in
  `src/asn1/`. The PQ writers emit "sequence + OID, no parameters" directly
  (`der_ml_dsa_key.rs:87`, `der_slh_dsa_key.rs:127`).
- `grep -rin "composite" src/` returns only big-number/DH uses in
  `src/bn/`; no composite-signature identifier, no dual-signature structure.
- `grep -rin "rfc *9909|rfc *10073" src/` returns **0** matches.

Consequence: the wire form of the three families is **written** correctly by
the provider encoders as far as the source shows, but RFC-specific validation
rules (for example, rejecting a present-but-NULL parameter where the profile
requires absent) are **not implemented as PQ-specific checks**. Marked
`UNVERIFIED` for RFC conformance.

---

## 3. X.509 signature verification paths

The X.509 verifier is generic, not PQ-aware:

1. `X509_verify` — `src/x509/x_all.rs:197-217`; it compares the TBS signature
   algorithm with the outer one and calls `ASN1_item_verify_ex`.
2. `ASN1_item_verify_ex` / `ASN1_item_verify_ctx` —
   `src/asn1/a_verify.rs:232-460`.
3. Algorithm resolution: `OBJ_find_sigid_algs` at `a_verify.rs:319`.
   The static `SIGOID_SRT` table includes self-mappings for the PQ NIDs:
   `src/runtime/obj_table.rs:14442-14508` — entries `(1457,0,1457)` through
   `(1471,0,1471)`. This means an ML-DSA/SLH-DSA signature OID resolves to a
   zero digest and the same pkey NID.
4. With `mdnid == NID_undef`, the verifier passes a NULL digest to
   `EVP_DigestVerifyInit` (`a_verify.rs:407-410`), the same shape used for
   Ed25519/Ed448.
5. Signature bytes are verified through `EVP_DigestVerify`
   (`a_verify.rs:444-453`).

Source-visible conclusion: the generic path has the *structure* to verify a
PQ signature **if** the provider keymgmt/signature rows are reachable and
`EVP_PKEY_is_a(pkey, OBJ_nid2sn(pknid))` succeeds (`a_verify.rs:377-383`).
No PQ certificate is exercised by this task, so the runtime property is
`NOT_RUN`, and conformance is `UNVERIFIED`.

Certificate chain policy (`src/x509/x509_vfy.rs`, `X509_verify_cert` at
`:5501+`) is likewise generic; no PQ-specific chain, key-usage or signature-
algorithm policy was found.

### 3.1 TLS signature-scheme metadata (adjacent, not PKI encoding)

`src/ssl/t1_lib.rs:389-420` defines `PROVIDER_SIGALGS` for `mldsa44`,
`mldsa65`, `mldsa87` (`0x0904-0x0906`). This is TLS `signature_algorithms`
metadata, not an X.509 encoder. It has no SLH-DSA rows.

---

## 4. Present / absent / unverified

### 4.1 Implemented (source structure)

- ML-DSA `AlgorithmIdentifier` writer and three OIDs:
  `src/provider/der_ml_dsa_key.rs:42-100`.
- ML-DSA provider keymgmt rows: `src/provider/keymgmt.rs:1971-1990`.
- ML-DSA provider signature rows: `src/provider/signature.rs:396-414`.
- ML-DSA SPKI and PKCS#8 (plain + encrypted) encoders:
  `src/provider/encode_key2any.rs:6223-6360` (`..._to_SubjectPublicKeyInfo_*`
  at `:6303-6327`).
- ML-DSA DER decoders / OID names: `src/provider/decode_der2key.rs:1356` and
  the ML-DSA decoder rows around it.
- SLH-DSA `AlgorithmIdentifier` writer and twelve OIDs:
  `src/provider/der_slh_dsa_key.rs:43-131`.
- SLH-DSA keymgmt/signature/encoder/decoder rows:
  `src/provider/keymgmt.rs:2101-2190`, `signature.rs:446-526`,
  `encode_key2any.rs:4463-5067`, `decode_der2key.rs:2141-2284`.
- ML-KEM SPKI/PKCS#8 codecs and OID-bearing SPKI prefixes:
  `src/provider/ml_kem_codecs.rs:105-304,455-801`;
  `src/provider/encode_key2any.rs:5423-5540`.
- Generic X.509 signature verification path that resolves PQ NIDs:
  `src/asn1/a_verify.rs:285-453`; `src/runtime/obj_table.rs:14442-14508`.

### 4.2 Partial

- X.509 **certificate** signature verification for PQ: the generic path exists
  and the OID/NID table has PQ entries, but no PQ-specific certificate test or
  runtime evidence is committed in this task. `UNVERIFIED` at runtime.
- `AlgorithmIdentifier` parameter rules: generic absent-parameter treatment
  exists (`src/asn1/x_algor.rs:403`); no per-RFC enforcement. `UNVERIFIED`.
- ML-KEM certificates: key/codec layer exists, but no certificate-profile
  policy and no evidence of an ML-KEM certificate being parsed/verified.

### 4.3 Absent

- **Composite ML-DSA (RFC 10073)**: no composite OID, no composite
  `AlgorithmIdentifier`, no dual-signature verification, no reference in
  `src/`. `grep -rin composite src/` has no PKI hit; `grep -rin rfc10073 src/`
  = 0.
- PQ-specific X.509 certificate policy / chain constraints.
- SLH-DSA TLS signature schemes (only ML-DSA appears in
  `src/ssl/t1_lib.rs:393-420`).
- Any explicit RFC 9909 parameter enforcement beyond the "no parameters"
  writer.

### 4.4 Unverified

- RFC 9909 conformance for the twelve SLH-DSA `AlgorithmIdentifier`s.
- RFC 10073 conformance (nothing to conform: absent).
- Whether the provider rows are linked/reachable (same
  `src/provider/keymgmt.rs:29-32` vs `:1971-2183` contradiction recorded in
  `HYBRID-TLS-INVENTORY.md` §2.2).
- Any signature verification, certificate parse, or encoder round-trip at
  runtime.

---

## 5. Gap table

| id | item | state | exact evidence |
|---|---|---|---|
| P-01 | ML-DSA three OIDs + `AlgorithmIdentifier` writer | `IMPLEMENTED` | `src/provider/der_ml_dsa_key.rs:42-100` |
| P-02 | ML-DSA provider keymgmt rows | `IMPLEMENTED` | `src/provider/keymgmt.rs:1971-1990` |
| P-03 | ML-DSA provider signature rows | `IMPLEMENTED` | `src/provider/signature.rs:396-414` |
| P-04 | ML-DSA SPKI/PKCS#8 encoders | `IMPLEMENTED` | `src/provider/encode_key2any.rs:6303-6327` |
| P-05 | SLH-DSA twelve OIDs + writer | `IMPLEMENTED` | `src/provider/der_slh_dsa_key.rs:43-131` |
| P-06 | SLH-DSA SPKI/PKCS#8 encoders | `IMPLEMENTED` | `src/provider/encode_key2any.rs:4943-5067` |
| P-07 | ML-KEM OID-bearing SPKI/PKCS#8 codecs | `IMPLEMENTED` | `src/provider/ml_kem_codecs.rs:105-304,455-801` |
| P-08 | X.509 signature verify resolves PQ NIDs | `PARTIAL` | `src/asn1/a_verify.rs:285-453`; `src/runtime/obj_table.rs:14442-14508` |
| P-09 | PQ certificate runtime verification | `NOT_RUN` | no run in this task |
| P-10 | RFC 9909 conformance | `UNVERIFIED` | no RFC text read; source-only |
| P-11 | RFC 10073 composite ML-DSA | `ABSENT` | no `composite`/`10073` hit in `src/` |
| P-12 | PQ X.509 chain/policy constraints | `UNVERIFIED` | `src/x509/x509_vfy.rs:5501+` is generic |
| P-13 | SLH-DSA TLS signature schemes | `ABSENT` | `src/ssl/t1_lib.rs:393-420` has ML-DSA only |
| P-14 | Provider-row reachability in built DSO | `UNVERIFIED` | `src/provider/keymgmt.rs:29-32` vs `:1971-2183` |

---

## 6. Non-claims

- No RFC 9909 or RFC 10073 conformance is claimed.
- No certificate or signature was generated or verified.
- The presence of an OID byte string in source is not evidence that a provider
  row is linked into a built library.
