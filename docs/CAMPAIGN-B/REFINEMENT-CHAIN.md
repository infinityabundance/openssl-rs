# Refinement chain — specification → model → theorem → Rust → artifact → consumer → claim

Status: **documentation audit only.** No command was run (no `python3`, `cargo`,
`rustc`, test, benchmark or `git`). This file was written under the active
AGENTS.md §24/§25 stop-work conditions; `src/` and `docs/CHECKPOINT.json` were
not modified and nothing was committed.

The chain audited here is:

> normative specification → mathematical model → independently checked theorem →
> typed Rust implementation → compiler lowering → deployment artifact →
> consumer execution → scoped security claim

**Each link carries its own evidence and inherits nothing from the link before
it.** A passing model suite is not a theorem; a theorem about a model is not a
theorem about the binary; a built artifact is not consumer execution; and a
consumer transcript is not a cryptographic proof (AGENTS.md §8, §23 Articles 1,
2, 3, 4, 7; §22 identity).

## 0. Identity, vocabulary, and limits

- **Graph read:** `docs/CAMPAIGN-B/assumptions.json` as it exists in the working
  tree (24 assumptions, 19 edges, 31 mechanisms). `docs/CAMPAIGN-F/ACCEPTANCE-MATRIX.json`
  records an earlier graph identity (22 assumptions, 39 properties), and
  `docs/HANDOFF-2026-12-02-INCIDENT.md` records 24 assumptions and 68 properties.
  Those are not the same evidence identity. This document is bound to the
  **mechanisms and `source_refs` as read**, not to a hash; a validating window
  must bind it to a candidate before quoting it (§22).
- **`SPEC: PRESENT (title)`** means the standard is named in the graph and
  `docs/CAMPAIGN-A/sources.json` records it `VERIFIED` — i.e. HTTP 200 and the
  title were checked; **the normative content was not audited** (`sources.json`,
  FIPS 203/204/205 entries).
- **`SPEC: UNVERIFIED`** means the graph cites a local standard anchor whose
  status in Campaign A is `UNVERIFIED` (not retrieved): `STD-FIPS197`,
  `STD-SP800-38D`, `STD-FIPS186-5`, `STD-RFC7748`, `STD-RFC8017`.
- **`MODEL: PASS`** means a passing reference-model log is present under
  `forensics/reference/` for the scope stated. `docs/HANDOFF-2026-12-02-INCIDENT.md`
  treats these as committed evidence and lists only two quarantine entries
  (`mldsa_sig_ref.py`, `vectors/mldsa_acvp_subset.json`). I could not run `git`
  to re-confirm tracking (memory-incident rule), so the logs are cited by path,
  not by commit identity.
- **`MODEL: NONE`** means no reference model of that mechanism exists.
- **`THEOREM: NONE`** means no independently checked theorem about the
  mechanism, its model, or its Rust implementation exists in the repository.
  The only formal statement in the campaign is the external Lean
  `ModuleLWETheorem` recorded in `docs/CAMPAIGN-A/01-RESEARCH-ADMISSION.md`; it
  was **not executed**, its printed counterpart was **not retrieved**, and it is
  not a statement about any mechanism below. It therefore does not upgrade any
  row.
- **`ARTIFACT: NOT_RUN`** — no candidate binary exists at this identity; the
  build gate (§24.4) is closed. **`CONSUMER: NOT_RUN`** — no transcript is bound
  to a candidate binary. `CAMPAIGN-F` item 52-d records the whole vertical chain
  as `NOT_RUN`.
- **`SOURCE_AUDIT`** cites `docs/CAMPAIGN-B/SOURCE-AUDIT-PQ-BOUNDARIES.json`,
  which is a **source-only** reading: its classifications say what the source
  pattern suggests, not what the optimiser emits, and it explicitly makes no
  constant-time claim. Build targets listed there are still `NOT_RUN`.
- **Consumers in `assumptions.json`:** the historical
  `forensics/downstream/runtime-functional-atlas.json` rows record X25519MLKEM768
  negotiations for nginx/HAProxy, but `CAMPAIGN-F` 51-8 records those as
  **AUTHORITY rows**, not candidate execution. They are not a consumer link here.

## 1. Post-quantum mechanisms (18)

| Mechanism | SPEC | MODEL (path / log / status) | THEOREM | RUST_IMPL (`source_refs`) | SOURCE_AUDIT | ARTIFACT | CONSUMER | CLAIM |
|---|---|---|---|---|---|---|---|---|
| `MLKEM_512` | FIPS 203, `CA-FIPS203` — PRESENT (title) | `forensics/reference/mlkem_ref.py` + `mlkem_kem_ref.py`; `mlkem-ref.log` (13 OK), `mlkem-kem-ref.log` (8 OK, 2 ACVP) — **PASS** (core arithmetic + end-to-end KEM) | NONE | `src/ml_kem/mod.rs::ML_KEM_512_RANK`; `src/provider/ml_kem_kem.rs::ML_KEM_ASYM_KEM_FUNCTIONS`; `src/provider/ml_kem_kmgmt.rs::ML_KEM_512_KEYMGMT_FUNCTIONS` | APPLICABLE: 7 decapsulation boundaries (4 `BRANCHLESS_LOOKING`, 2 `BRANCHFUL`, 1 `FULL_LENGTH_COMPARE`); source-only | NOT_RUN (build-gated) | NOT_RUN (runtime-gated) | spec-model KEM + zeta/NTT/compression constant identity + 2 ACVP vectors **in the model**; no Rust↔model result. Non-claim: no implementation correctness, IND-CCA, constant-time, artifact or consumer result |
| `MLKEM_768` | FIPS 203 — PRESENT (title) | same two modules/logs — **PASS** (core + KEM) | NONE | `src/ml_kem/mod.rs::ML_KEM_768_RANK`; `src/provider/ml_kem_kem.rs::ML_KEM_ASYM_KEM_FUNCTIONS`; `src/provider/ml_kem_kmgmt.rs::ML_KEM_768_KEYMGMT_FUNCTIONS` | APPLICABLE: same 7 boundaries | NOT_RUN | NOT_RUN | same as `MLKEM_512` |
| `MLKEM_1024` | FIPS 203 — PRESENT (title) | same two modules/logs — **PASS** (core + KEM) | NONE | `src/ml_kem/mod.rs::ML_KEM_SHARED_SECRET_BYTES`; `src/provider/ml_kem_kem.rs::ML_KEM_ASYM_KEM_FUNCTIONS`; `src/provider/ml_kem_kmgmt.rs::ML_KEM_1024_KEYMGMT_FUNCTIONS` | APPLICABLE: same 7 boundaries | NOT_RUN | NOT_RUN | same as `MLKEM_512`; the graph's rank anchor for this set is a shared-secret constant, not a rank symbol |
| `MLDSA_44` | FIPS 204, `CA-FIPS204` — PRESENT (title) | `forensics/reference/mldsa_ref.py`; `mldsa-ref.log` (11 OK) — **PASS (core arithmetic only)**. `mldsa_sig_ref.py` is **ADMITTED** after repairing a SHAKE position-reset defect: `test_mldsa_sig_ref.py` (6 OK, 1 skipped) replays ACVP keyGen 3/3 and external sigGen 4/4; decision `forensics/reference/QUARANTINE-MLDSA-SIG-DECISION.md` | NONE | `src/ml_dsa/mod.rs::ML_DSA_44_SIG_LEN`; `src/ml_dsa/sign.rs::Scratch`; `src/provider/ml_dsa_sig.rs::ossl_DER_w_algorithmIdentifier_ML_DSA`; `src/provider/ml_dsa_kmgmt.rs::ML_DSA_44_KEYMGMT_FUNCTIONS` | APPLICABLE: 7 signing/verify boundaries (2 `BRANCHLESS_LOOKING`, 3 `BRANCHFUL`, 2 `EARLY_EXIT`); **FINDING-1**: RNG-failure path leaves 32-byte `rand_tmp` uncleansed; verify `memcmp` is on public data | NOT_RUN | NOT_RUN | spec-model core arithmetic + Montgomery-zeta constant identity + end-to-end ACVP keyGen/sigGen replay (44/65/87) in the independent model, matched by the Rust differential `src/ml_dsa/tests_acvp.rs` (5/5). Non-claim: no validation certificate, EUF-CMA, constant-time, full-ACVP or implementation result; the internal ACVP case is covered in Rust via `msg_is_mu` only |
| `MLDSA_65` | FIPS 204 — PRESENT (title) | same core model/log — **PASS (core arithmetic only)** | NONE | `src/ml_dsa/mod.rs::ML_DSA_65_SIG_LEN`; `src/ml_dsa/sign.rs::Scratch`; `src/provider/ml_dsa_sig.rs::ossl_DER_w_algorithmIdentifier_ML_DSA`; `src/provider/ml_dsa_kmgmt.rs::ML_DSA_65_KEYMGMT_FUNCTIONS` | APPLICABLE: same 7 boundaries + FINDING-1 | NOT_RUN | NOT_RUN | same as `MLDSA_44` |
| `MLDSA_87` | FIPS 204 — PRESENT (title) | same core model/log — **PASS (core arithmetic only)** | NONE | `src/ml_dsa/mod.rs::ML_DSA_87_SIG_LEN`; `src/ml_dsa/sign.rs::Scratch`; `src/provider/ml_dsa_sig.rs::ossl_DER_w_algorithmIdentifier_ML_DSA`; `src/provider/ml_dsa_kmgmt.rs::ML_DSA_87_KEYMGMT_FUNCTIONS` | APPLICABLE: same 7 boundaries + FINDING-1 | NOT_RUN | NOT_RUN | same as `MLDSA_44` |
| `SLHDSA_SHA2_128S` | FIPS 205, `CA-FIPS205` — PRESENT (title) | `forensics/reference/slhdsa_ref.py`; `slhdsa-ref.log` (12 OK) — **PASS (ADRS layout + geometry/sizes only)** | NONE | `src/slh_dsa/params.rs::SLH-DSA-SHA2-128s`; `src/slh_dsa/hash.rs::ossl_slh_get_hash_fn`; `src/provider/slh_dsa_sig.rs::ossl_DER_w_algorithmIdentifier_SLH_DSA` | APPLICABLE: 6 ADRS boundaries, all `BRANCHLESS_LOOKING`; hash/PRF and signature path **not audited** | NOT_RUN | NOT_RUN | spec-model ADRS layout + parameter geometry + size-formula identity only; no WOTS/FORS/XMSS/hypertree or signature model. Non-claim: no EUF-CMA, implementation, hash-dispatch or constant-time result |
| `SLHDSA_SHA2_128F` | FIPS 205 — PRESENT (title) | `slhdsa_ref.py`; `slhdsa-ref.log` — **PASS (geometry/ADRS only)** | NONE | `src/slh_dsa/params.rs::SLH-DSA-SHA2-128f`; `src/slh_dsa/hash.rs::ossl_slh_get_hash_fn`; `src/provider/slh_dsa_sig.rs::ossl_DER_w_algorithmIdentifier_SLH_DSA` | APPLICABLE: same 6 ADRS boundaries | NOT_RUN | NOT_RUN | same as `SLHDSA_SHA2_128S` |
| `SLHDSA_SHA2_192S` | FIPS 205 — PRESENT (title) | `slhdsa_ref.py`; `slhdsa-ref.log` — **PASS (geometry/ADRS only)** | NONE | `src/slh_dsa/params.rs::SLH-DSA-SHA2-192s`; `src/slh_dsa/hash.rs::ossl_slh_get_hash_fn`; `src/provider/slh_dsa_sig.rs::ossl_DER_w_algorithmIdentifier_SLH_DSA` | APPLICABLE: same 6 ADRS boundaries | NOT_RUN | NOT_RUN | same as `SLHDSA_SHA2_128S` |
| `SLHDSA_SHA2_192F` | FIPS 205 — PRESENT (title) | `slhdsa_ref.py`; `slhdsa-ref.log` — **PASS (geometry/ADRS only)** | NONE | `src/slh_dsa/params.rs::SLH-DSA-SHA2-192f`; `src/slh_dsa/hash.rs::ossl_slh_get_hash_fn`; `src/provider/slh_dsa_sig.rs::ossl_DER_w_algorithmIdentifier_SLH_DSA` | APPLICABLE: same 6 ADRS boundaries | NOT_RUN | NOT_RUN | same as `SLHDSA_SHA2_128S` |
| `SLHDSA_SHA2_256S` | FIPS 205 — PRESENT (title) | `slhdsa_ref.py`; `slhdsa-ref.log` — **PASS (geometry/ADRS only)** | NONE | `src/slh_dsa/params.rs::SLH-DSA-SHA2-256s`; `src/slh_dsa/hash.rs::ossl_slh_get_hash_fn`; `src/provider/slh_dsa_sig.rs::ossl_DER_w_algorithmIdentifier_SLH_DSA` | APPLICABLE: same 6 ADRS boundaries | NOT_RUN | NOT_RUN | same as `SLHDSA_SHA2_128S` |
| `SLHDSA_SHA2_256F` | FIPS 205 — PRESENT (title) | `slhdsa_ref.py`; `slhdsa-ref.log` — **PASS (geometry/ADRS only)** | NONE | `src/slh_dsa/params.rs::SLH-DSA-SHA2-256f`; `src/slh_dsa/hash.rs::ossl_slh_get_hash_fn`; `src/provider/slh_dsa_sig.rs::ossl_DER_w_algorithmIdentifier_SLH_DSA` | APPLICABLE: same 6 ADRS boundaries | NOT_RUN | NOT_RUN | same as `SLHDSA_SHA2_128S` |
| `SLHDSA_SHAKE_128S` | FIPS 205 — PRESENT (title) | `slhdsa_ref.py`; `slhdsa-ref.log` — **PASS (geometry/ADRS only)** | NONE | `src/slh_dsa/params.rs::SLH-DSA-SHAKE-128s`; `src/slh_dsa/hash.rs::ossl_slh_get_hash_fn`; `src/provider/slh_dsa_sig.rs::ossl_DER_w_algorithmIdentifier_SLH_DSA` | APPLICABLE: same 6 ADRS boundaries | NOT_RUN | NOT_RUN | same as `SLHDSA_SHA2_128S` |
| `SLHDSA_SHAKE_128F` | FIPS 205 — PRESENT (title) | `slhdsa_ref.py`; `slhdsa-ref.log` — **PASS (geometry/ADRS only)** | NONE | `src/slh_dsa/params.rs::SLH-DSA-SHAKE-128f`; `src/slh_dsa/hash.rs::ossl_slh_get_hash_fn`; `src/provider/slh_dsa_sig.rs::ossl_DER_w_algorithmIdentifier_SLH_DSA` | APPLICABLE: same 6 ADRS boundaries | NOT_RUN | NOT_RUN | same as `SLHDSA_SHA2_128S` |
| `SLHDSA_SHAKE_192S` | FIPS 205 — PRESENT (title) | `slhdsa_ref.py`; `slhdsa-ref.log` — **PASS (geometry/ADRS only)** | NONE | `src/slh_dsa/params.rs::SLH-DSA-SHAKE-192s`; `src/slh_dsa/hash.rs::ossl_slh_get_hash_fn`; `src/provider/slh_dsa_sig.rs::ossl_DER_w_algorithmIdentifier_SLH_DSA` | APPLICABLE: same 6 ADRS boundaries | NOT_RUN | NOT_RUN | same as `SLHDSA_SHA2_128S` |
| `SLHDSA_SHAKE_192F` | FIPS 205 — PRESENT (title) | `slhdsa_ref.py`; `slhdsa-ref.log` — **PASS (geometry/ADRS only)** | NONE | `src/slh_dsa/params.rs::SLH-DSA-SHAKE-192f`; `src/slh_dsa/hash.rs::ossl_slh_get_hash_fn`; `src/provider/slh_dsa_sig.rs::ossl_DER_w_algorithmIdentifier_SLH_DSA` | APPLICABLE: same 6 ADRS boundaries | NOT_RUN | NOT_RUN | same as `SLHDSA_SHA2_128S` |
| `SLHDSA_SHAKE_256S` | FIPS 205 — PRESENT (title) | `slhdsa_ref.py`; `slhdsa-ref.log` — **PASS (geometry/ADRS only)** | NONE | `src/slh_dsa/params.rs::SLH-DSA-SHAKE-256s`; `src/slh_dsa/hash.rs::ossl_slh_get_hash_fn`; `src/provider/slh_dsa_sig.rs::ossl_DER_w_algorithmIdentifier_SLH_DSA` | APPLICABLE: same 6 ADRS boundaries | NOT_RUN | NOT_RUN | same as `SLHDSA_SHA2_128S` |
| `SLHDSA_SHAKE_256F` | FIPS 205 — PRESENT (title) | `slhdsa_ref.py`; `slhdsa-ref.log` — **PASS (geometry/ADRS only)** | NONE | `src/slh_dsa/params.rs::SLH-DSA-SHAKE-256f`; `src/slh_dsa/hash.rs::ossl_slh_get_hash_fn`; `src/provider/slh_dsa_sig.rs::ossl_DER_w_algorithmIdentifier_SLH_DSA` | APPLICABLE: same 6 ADRS boundaries | NOT_RUN | NOT_RUN | same as `SLHDSA_SHA2_128S` |

### 1.1 Per-family notes (PQ)

- **ML-KEM.** This is the strongest mechanism family on the model axis: an
  independent end-to-end KeyGen/Encaps/Decaps model exists (including
  implicit rejection `K = J(z‖c)`), with sizes, determinism, an independent
  schoolbook cross-check, and **two** NIST ACVP generated vectors replayed in
  the model. That still establishes only the *model* and constant identity. The
  build-window obligation `MLKEM_IMPLICIT_REJECTION_CT` is **OPEN**; the audit's
  build targets (disassembly, dudect/ctgrind, cleanse instrumentation) are
  **NOT_RUN**. The 2 ACVP vectors are a retrieved sample, not validation
  coverage; no Wycheproof/ACVP campaign exists against the crate.
- **ML-DSA.** The core model `mldsa-ref.log` covers `q`, `ζ`, NTT, Montgomery reduction, `Power2Round`, `Decompose` and hints, plus the 256-entry zeta table identity. `forensics/reference/mldsa_sig_ref.py` and its vector subset were **QUARANTINED** on 2026-12-02 (`docs/HANDOFF-2026-12-02-INCIDENT.md`) after their docstring claims did not reproduce; the module was then found broken (`_Xof.read` reset its SHAKE position past 512 bytes), repaired spec-faithfully, and is now **ADMITTED** — `test_mldsa_sig_ref.py` replays ACVP keyGen 3/3 and external sigGen 4/4, is wired into `forensics/campaign-verify.py`, and the Rust differential `src/ml_dsa/tests_acvp.rs` reproduces 44/65/87. This is a retrieved-vector sample, not a validation certificate; the internal ACVP case is covered in Rust via `msg_is_mu` only. `MLDSA_REJECTION_SAMPLING` and `MLDSA_RANDOMIZED_SIGNING` remain **OPEN**;
  FINDING-1 (uncleansed `rand_tmp` when `RAND_priv_bytes_ex` fails) is a
  recorded source-audit defect, not a build-confirmed one.
- **SLH-DSA.** The model is deliberately structural: ADRS layout, domain
  isolation, WOTS+/FORS/hypertree geometry, and all twelve size formulas. It does
  **not** implement WOTS chains, FORS, XMSS, the hypertree, or a signature.
  `SLHDSA_ADDRESS_DOMAIN` and `SLHDSA_HASH_DISPATCH` remain **UNVERIFIED**.
  The audit covers only the ADRS boundaries; the hash/PRF and signing paths have
  no source-boundary audit entry at all.

## 2. Classical mechanisms (7)

| Mechanism | SPEC | MODEL (path / log / status) | THEOREM | RUST_IMPL (`source_refs`) | SOURCE_AUDIT | ARTIFACT | CONSUMER | CLAIM |
|---|---|---|---|---|---|---|---|---|
| `AES_128_GCM` | SP 800-38D, `STD-SP800-38D` — **UNVERIFIED** (local anchor; not retrieved) | `primitive_constants_ref.py`; `primitive-constants.log` (11 OK) — **PASS (AES table constants only)** | NONE | `src/provider/cipher_gcm.rs::AES128GCM_FUNCTIONS`; `src/modes/gcm.rs::CRYPTO_gcm128_new`; `src/evp/e_aes.rs::EVP_CIPH_GCM_MODE` | N/A (no classical boundary audit) | NOT_RUN | NOT_RUN | AES S-box / inverse S-box / Rcon constant identity only; no AES block or GCM model. Non-claim: no confidentiality, integrity, IV-uniqueness or implementation result |
| `AES_256_GCM` | SP 800-38D — **UNVERIFIED** | `primitive_constants_ref.py`; `primitive-constants.log` — **PASS (constants only)** | NONE | `src/provider/cipher_gcm.rs::AES256GCM_FUNCTIONS`; `src/modes/gcm.rs::CRYPTO_gcm128_new`; `src/evp/e_aes.rs::EVP_CIPH_GCM_MODE` | N/A | NOT_RUN | NOT_RUN | same as `AES_128_GCM` |
| `X25519` | RFC 7748, `STD-RFC7748` — **UNVERIFIED** (local anchor; not retrieved) | `ec_constants_ref.py`; `ec-constants.log` (11 OK) — **PASS (ladder + RFC 7748 KATs in the model)** | NONE | `src/ec/curve25519.rs::ossl_x25519`; `src/ec/ecdh_ossl.rs::ossl_ecdh_compute_key`; `src/provider/ecx_exch.rs::X25519_KEYEXCH_FUNCTIONS`; `src/ssl/t1_lib.rs::DEFAULT_GROUPS` | N/A | NOT_RUN | NOT_RUN | independent RFC 7748 ladder, §5.2/§6.1 KATs, scalar-1 identity and DH commutativity **for the model**, plus `p`/`a24` constant identity; no Rust ladder differential. Non-claim: no key-agreement, public-key-validation, constant-time or implementation result |
| `P256_ECDH` | FIPS 186-5, `STD-FIPS186-5` — **UNVERIFIED** | `ec_constants_ref.py`; `ec-constants.log` — **PASS (domain constants only)** | NONE | `src/ec/p256.rs::P256Scalar`; `src/ec/ecdh_ossl.rs::ossl_ecdh_simple_compute_key`; `src/provider/ecdh_exch.rs::ECDH_KEYEXCH_FUNCTIONS` | N/A | NOT_RUN | NOT_RUN | P-256 curve-parameter and on-curve/order identity only; **no ECDH model**. Non-claim: no key-agreement or public-key-validation result |
| `P256_ECDSA` | FIPS 186-5 — **UNVERIFIED** | `ec_constants_ref.py`; `ec-constants.log` — **PASS (domain constants only)** | NONE | `src/ec/p256.rs::P256Scalar`; `src/ec/ecdsa.rs::ECDSA_do_sign`; `src/ec/ecdsa_ossl.rs::ossl_ecdsa_sign`; `src/provider/ecdsa_sig.rs::ECDSA_SIGNATURE_FUNCTIONS` | N/A | NOT_RUN | NOT_RUN | P-256 curve-parameter identity only; **no ECDSA sign/verify model**. Non-claim: no unforgeability, nonce handling or implementation result |
| `RSA_2048` | RFC 8017, `STD-RFC8017` — **UNVERIFIED** | **NONE** | NONE | `src/rsa/sign.rs::RSA_sign`; `src/rsa/pss.rs::RSA_verify_PKCS1_PSS`; `src/rsa/gen.rs::RSA_DEFAULT_PRIME_NUM`; `src/provider/rsa_sig.rs::RSA_SIGNATURE_FUNCTIONS`; `src/provider/rsa_enc.rs::RSA_ASYM_CIPHER_FUNCTIONS` | N/A | NOT_RUN | NOT_RUN | **NOTHING beyond source-visible structure.** No RSA model, no padding model, no vector replay. Non-claim: no signature unforgeability, confidentiality, padding-check or implementation result |
| `RSA_3072` | RFC 8017 — **UNVERIFIED** | **NONE** | NONE | same as `RSA_2048` | N/A | NOT_RUN | NOT_RUN | same as `RSA_2048` |

### 2.1 Per-family notes (classical)

- **AES-GCM.** The only model is a *constant* derivation (S-box from the
  GF(2⁸) inverse plus affine transform, inverse S-box, Rcon). It does not model
  AES rounds, GCM, GHASH, tag verification or nonce handling.
  `AES_GCM_IV_UNIQUENESS` is **OPEN**; `AES_PRP` and `AES_GCM_INTEGRITY` are
  assumptions, not results.
- **X25519.** This is the one classical mechanism with an algorithm-level model:
  the RFC 7748 ladder is independently implemented and checked against the
  published vectors. It is still a **model** result — the crate's ladder is not
  executed and `ECDH_PUBLIC_KEY_VALIDATION` is **UNVERIFIED**.
- **P-256.** The model checks domain parameters, on-curve membership and
  `[n]G = O`. It contains no scalar multiplication, no ECDH and no ECDSA. The
  ECDSA and ECDH rows must not be described as "modelled".
- **RSA.** There is no reference module, no constant derivation, no vector set.
  The row is the honest zero: nothing beyond the source refs is established.

## 3. Hybrid KEM mechanisms (4)

| Mechanism | SPEC | MODEL | THEOREM | RUST_IMPL (`source_refs`) | SOURCE_AUDIT | ARTIFACT | CONSUMER | CLAIM |
|---|---|---|---|---|---|---|---|---|
| `X25519MLKEM768` | RFC 9954, `CA-RFC9954` — PRESENT (title) | **NONE** (combiner stated in prose in `assumptions.json`; component models do not cover the concat combiner) | NONE | `src/provider/mlx_kem.rs::mlx_kem_encapsulate`; `src/provider/kem.rs::MLX_ASYM_KEM_FUNCTIONS`; `src/provider/keymgmt.rs::X25519MLKEM768`; `src/provider/capabilities.rs::OSSL_TLS_GROUP_ID_X25519MLKEM768`; `src/provider/mlx_kmgmt.rs::HYBRID_VTABLE` | N/A | NOT_RUN | NOT_RUN at this identity — TLS 1.3 key-share consumption is now implemented and interop-tested at source (`forensics/tls-hybrid/INTEROP.md`); no candidate artifact/consumer execution is recorded here | combiner OR model **stated only** (survives if either component survives); provider-layer source binding plus an implemented TLS 1.3 wire path (RFC 10024). Non-claim: no hybrid security, combiner correctness, candidate execution or consumer result |
| `X448MLKEM1024` | RFC 10024, `CA-RFC10024` — PRESENT (title) | **NONE** | NONE | `src/provider/mlx_kem.rs::mlx_kem_decapsulate`; `src/provider/kem.rs::X448MLKEM1024`; `src/provider/keymgmt.rs::X448MLKEM1024`; `src/ec/curve448.rs::x448_int` | N/A | NOT_RUN | NOT_RUN — no TLS group id at all (H-10) | same as `X25519MLKEM768`; additionally no TLS metadata exists |
| `SecP256r1MLKEM768` | RFC 10024 — PRESENT (title) | **NONE** | NONE | `src/provider/mlx_kem.rs::mlx_kem_encapsulate`; `src/provider/keymgmt.rs::SecP256r1MLKEM768`; `src/provider/capabilities.rs::OSSL_TLS_GROUP_ID_SecP256r1MLKEM768`; `src/ec/p256.rs::P256Scalar` | N/A | NOT_RUN | NOT_RUN at this identity — TLS 1.3 key-share consumption is now implemented and interop-tested at source (`forensics/tls-hybrid/INTEROP.md`); no candidate artifact/consumer execution is recorded here | same as `X25519MLKEM768` |
| `SecP384r1MLKEM1024` | RFC 10024 — PRESENT (title) | **NONE** | NONE | `src/provider/mlx_kem.rs::mlx_kem_decapsulate`; `src/provider/keymgmt.rs::SecP384r1MLKEM1024`; `src/provider/capabilities.rs::OSSL_TLS_GROUP_ID_SecP384r1MLKEM1024`; `src/ec/p384.rs::admits` | N/A | NOT_RUN | NOT_RUN at this identity — TLS 1.3 key-share consumption is now implemented and interop-tested at source (`forensics/tls-hybrid/INTEROP.md`); no candidate artifact/consumer execution is recorded here | same as `X25519MLKEM768`; the literal `SecretArray::<64>` was replaced by a table-derived bound (max 80) |

### 3.1 Per-family notes (hybrids)

The graph gives each hybrid a `surviving_component_model` note (OR model over
concatenation) and `reduction_ref: CA-RFC10024`, status `UNVERIFIED`. That is a
**stated model**, not an implemented or checked one: there is no reference
module for the concatenation combiner, no KDF/key-schedule model, and no
transcript. `HYBRID_COMBINER_BINDING` is **UNVERIFIED**. The three RFC 10024
groups with a TLS group id (`X25519MLKEM768`, `SecP256r1MLKEM768`,
`SecP384r1MLKEM1024`) now have a TLS 1.3 key-share path — ML-KEM-first for the
X25519 group and ECDHE-first for the SecP groups, per RFC 10024 — and an interop
receipt (`forensics/tls-hybrid/INTEROP.md`); `X448MLKEM1024` still has no TLS
group id. The historical atlas rows are authority rows (`CAMPAIGN-F` 51-8), so
they do not supply the consumer link.

## 4. What is missing (quantified)

Link counts across all **29** mechanisms:

| Link | Established | Count | Where the rest stands |
|---|---|---:|---|
| SPEC named | 29/29 | 29 | 22 have a Campaign-A `VERIFIED` source (title/existence only); 7 classical anchor rows are `UNVERIFIED`; **0/29** have content-audited normative text |
| MODEL (any passing suite present) | **23/29** | 23 | 7 model the mechanism's algorithm end-to-end (ML-KEM ×3, ML-DSA ×3, X25519 ×1); 0 are core-arithmetic only; 12 are geometry/ADRS only (SLH-DSA); 4 are constants only (AES ×2, P-256 ECDH/ECDSA). **6/29 `MODEL: NONE`** (RSA ×2, hybrids ×4) |
| THEOREM independently checked | **0/29** | 0 | No theorem exists for any mechanism; the external Lean statement was not run and is not about these implementations |
| SOURCE_AUDIT applicable | **18/29** | 18 | 3 ML-KEM decapsulation, 3 ML-DSA signing/verify, 12 SLH-DSA ADRS; 11 classical/hybrid are `N/A`. **0/18** classifications are build-confirmed; all are source-pattern readings |
| ARTIFACT differential | **0/29** | 0 | Every row `NOT_RUN` — no candidate binary at this identity |
| CONSUMER execution | **0/29** | 0 | Every row `NOT_RUN` at this identity; RFC 10024 hybrid TLS consumption is now implemented and interop-tested at source (`forensics/tls-hybrid/INTEROP.md`), but no candidate artifact/consumer execution is recorded here; historical atlas rows are authority-only |
| Scoped security property `ESTABLISHED` | **0/29** | 0 | Every graph property is `UNVERIFIED` or `OPEN` |

Also: `MODEL` is not `RUST_IMPL`. The models are independent Python; no
Rust↔model byte differential has been run for most mechanisms (`COMPACT-VERIFY.md` stage 16
`candidate-build-identity` is `NOT_RUN`). The ML-DSA signature model is now
admitted (`test_mldsa_sig_ref.py` 6 OK / 1 skipped; ACVP keyGen 3/3 and sigGen
4/4), so it counts toward the model axis; it is still not an ARTIFACT or
CONSUMER result.

### What the build window must do, link by link

1. **SPEC.** Retrieve and hash the normative texts (FIPS 203/204/205 full text,
   SP 800-38D, FIPS 197, RFC 7748, FIPS 186-5, RFC 8017). Title-only verification
   does not become content verification by repetition.
2. **MODEL.** Add the remaining absent models: RSA (padding + mode), the four
   hybrid combiners (concat + key schedule), and an SLH-DSA algorithm model. The
   ML-DSA end-to-end model is now admitted (`test_mldsa_sig_ref.py`, wired into
   `forensics/campaign-verify.py`; ACVP 44/65/87), so that clause is closed.
   AES/GCM needs a block/GHASH/tag model before "AES-GCM modelled" can be said.
3. **THEOREM.** No admitted instrument currently produces one. Either admit a
   proof assistant / translation-validation path (FRC-4-style) with an
   independent checker, or record the link as permanently `NONE` for this
   campaign. Model unit tests must not be relabelled "theorem".
4. **RUST_IMPL → ARTIFACT.** Freeze `S`, build once with a recorded build-id and
   digest, then run: (a) Rust↔model differential per mechanism; (b) the
   `SOURCE-AUDIT` build targets (disassembly/instruction-count, dudect/ctgrind,
   cleanse instrumentation, tampered-ciphertext equivalence); (c) ACVP/Wycheproof
   against the crate; (d) Miri/ASan on the affected unsafe boundaries. Each
   result binds to the binary digest, not to the source tree.
5. **CONSUMER.** Implement the missing hybrid TLS consumption first (H-04, H-06,
   H-07, H-10), then run curl/OpenSSH/nginx with the group or signature forced,
   capture a per-case transcript, and bind it to the same binary digest. The
   existing authority-only atlas rows cannot be transferred.
6. **CLAIM.** Advance a row only when the specific link has its own committed
   evidence. A green model log does not discharge Rust, a build does not
   discharge the consumer, and no link inherits another's result (§8, §23
   Articles 1–4 and 7; §22 evidence identity).

## 5. Non-claims of this document

- It is not an audit of `src/`; it reports classifications already recorded.
- It does not validate the JSON companion mechanically: no command ran, so
  `REFINEMENT-CHAIN.json` is hand-written and unvalidated.
- It claims no constant-time behaviour, no security level, no NIST category, no
  implementation correctness and no consumer execution.
- It does not modify `docs/CHECKPOINT.json`; that update belongs to a validated
  window.
