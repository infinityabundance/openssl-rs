# OpenSSH 10.5p1 — Wycheproof ECDSA / ECDH vectors at the frozen candidate

**Row:** `GAP-openssh.md` #13b (cryptographic-correctness axis, §11).
**Claim scope:** algorithm/verification correctness on the named corpora only.
This is **not** a NIST validation certificate, **not** a constant-time result,
and **not** safety evidence. It does not move any mechanism toward
`SAFETY_DISCHARGED` or OpenSSH toward `SAFE_COMPATIBLE` (AGENTS.md §8/§11).

Machine-readable twin: [`WYCHEPROOF.json`](WYCHEPROOF.json).
Instrument: [`wycheproof/ecprobe.c`](wycheproof/ecprobe.c),
[`wycheproof/run-wycheproof.py`](wycheproof/run-wycheproof.py).

## 1. Corpus and provenance

Project Wycheproof, `testvectors_v1`, retrieved 2026-12-01 from a **pinned
commit** (not `main`):

- repository: `https://github.com/C2SP/wycheproof`
- commit: `c0cfeee0654850a5f407628a00381e6e685227cd`
- URL pattern: `https://raw.githubusercontent.com/C2SP/wycheproof/<commit>/testvectors_v1/<file>`
- vector-set version recorded in the files: `0.9rc5`; licence Apache-2.0
- local copies (not committed): `/court/openssh-wycheproof/vectors/`

| file | bytes | sha256 |
|---|---|---|
| `ecdsa_secp256r1_sha256_test.json` | 327,156 | `182db4f3…2e9332` |
| `ecdsa_secp384r1_sha384_test.json` | 375,442 | `8a5b3ae1…dfe9cc` |
| `ecdsa_secp521r1_sha512_test.json` | 455,046 | `0fa3bb09…3eef3e` |
| `ecdh_secp256r1_test.json` | 418,368 | `cdb8bd5d…0cbec4` |
| `ecdh_secp384r1_test.json` | 817,540 | `25a9c415…ec6a7` |
| `ecdh_secp521r1_test.json` | 854,004 | `b5e37991…4bebf0` |

Full digests and the per-file URL are in the JSON `corpus.files`.

**Distinct vectors: 4,105** (1,530 ECDSA verify + 2,575 ECDH). ECDH is run
through **two** operations (§3), so the JSON reports **6,680 case-runs**.

## 2. Instrument

`ecprobe.c` links the arm's `libcrypto.so.3` and reads cases on stdin:

- `V <md> <spki> <sig> <msg>` → one-shot `EVP_DigestVerify` (the same calls
  OpenSSH `sshkey.c:545/549` uses for ECDSA signatures);
- `D <pkcs8> <peer_spki>` → `EVP_PKEY_derive` (provider ECDH);
- `L <pkcs8> <peer_spki>` → `ECDH_compute_key` (legacy ECDH — the call
  OpenSSH `kexecdh.c:173` actually makes).

The ECDH private key is rebuilt as a standard RFC 5915/RFC 5208 `PrivateKeyInfo`
from the vector's raw scalar; the peer public key is the vector's DER SPKI.
Wycheproof's `valid` result requires the stated shared secret, not merely a
successful derive.

Built once per arm (no source difference), `ldd` confirms each probe resolves
its own arm's DSO:

```sh
gcc -O2 -o /court/openssh-wycheproof/work/ecprobe-cand <ecprobe.c> \
  -I/work/artifacts/install-2ec587d7-adc238f3/include \
  -L/work/artifacts/install-2ec587d7-adc238f3/lib \
  -Wl,-rpath,/work/artifacts/install-2ec587d7-adc238f3/lib -lcrypto

gcc -O2 -o /court/openssh-wycheproof/work/ecprobe-auth <ecprobe.c> \
  -I/work/forensics/authorities/prefix/openssl-3.6.4-production/include \
  -L/work/forensics/authorities/prefix/openssl-3.6.4-production/lib \
  -Wl,-rpath,/work/forensics/authorities/prefix/openssl-3.6.4-production/lib -lcrypto
```

Source sha256 `6cbf8433…9d4f88`; candidate probe `690ba440…ac971c`; authority
probe `e638b904…98ccaa` (JSON `probes`). The driver exits `1` when any vector
fails against its expected result; that is by design, not a harness error.

## 3. Counts

Scoring follows Wycheproof exactly: `valid` must accept (and ECDH must produce
the stated secret), `invalid` must reject, and `acceptable` is **not scored** —
it is reported separately and never counted as a pass.

| corpus (operation) | vectors | pass | fail vs expected | acceptable (not scored) |
|---|---|---|---|---|
| ECDSA P-256 (EVP_DigestVerify) | 484 | 484 | 0 | 0 |
| ECDSA P-384 (EVP_DigestVerify) | 504 | 504 | 0 | 0 |
| ECDSA P-521 (EVP_DigestVerify) | 542 | 542 | 0 | 0 |
| ECDH P-256 (EVP_PKEY_derive) | 612 | 380 | 2 | 460 |
| ECDH P-384 (EVP_PKEY_derive) | 1,047 | 815 | 2 | 460 |
| ECDH P-521 (EVP_PKEY_derive) | 916 | 686 | 2 | 456 |
| ECDH P-256 (ECDH_compute_key) | 612 | 380 | 2 | 460 |
| ECDH P-384 (ECDH_compute_key) | 1,047 | 813 | 4 | 460 |
| ECDH P-521 (ECDH_compute_key) | 916 | 684 | 4 | 456 |
| **total (case-runs)** | **6,680** | **5,288** | **16** | **1,376** |

**Skipped: 0** — every vector was executed. The 1,376 `acceptable` case-runs
(688 per ECDH operation) are reported below, not passed.

### 3.1 The 16 vectors that differ from the expected result

All 16 are ECDH `invalid` vectors that **both arms accept**; none is an ECDSA
case. `cand = auth = ok` in every row (`shared_with_authority: true`).

| curve | tcId | comment | flags | provider | legacy |
|---|---|---|---|---|---|
| P-256 | 359 | no cofactor | NoCofactor, InvalidPublic, UnnamedCurve | **FAIL** | **FAIL** |
| P-256 | 361 | cofactor = n | LargeCofactor, InvalidPublic, UnnamedCurve | **FAIL** | **FAIL** |
| P-384 | 799 | no cofactor | NoCofactor, InvalidPublic, UnnamedCurve | **FAIL** | **FAIL** |
| P-384 | 801 | cofactor = n | LargeCofactor, InvalidPublic, UnnamedCurve | **FAIL** | **FAIL** |
| P-384 | 803 | modified prime | ModifiedPrime, InvalidPublic, UnnamedCurve | pass (rejected) | **FAIL** |
| P-384 | 808 | public key of order 3 | WeakPublicKey, InvalidPublic, UnnamedCurve | pass (rejected) | **FAIL** |
| P-521 | 660 | no cofactor | NoCofactor, InvalidPublic, UnnamedCurve | **FAIL** | **FAIL** |
| P-521 | 662 | cofactor = n | LargeCofactor, InvalidPublic, UnnamedCurve | **FAIL** | **FAIL** |
| P-521 | 664 | modified prime | ModifiedPrime, InvalidPublic, UnnamedCurve | pass (rejected) | **FAIL** |
| P-521 | 669 | public key of order 3 | WeakPublicKey, InvalidPublic, UnnamedCurve | pass (rejected) | **FAIL** |

**Classification: shared properties, not candidate defects.** In each case the
authority-linked OpenSSL 3.6.4 accepts exactly what the candidate accepts. The
candidate reproduces the authority's handling of explicit-parameter
(unnamed-curve) keys; it does not introduce the acceptance. These are not
counted as passes — they are the 16 recorded failures against Wycheproof's
expected result. No exploitability claim is made here.

### 3.2 The 6 case-runs where the arms differ

`ecdh_<curve>_test.json`, **tcId 2, "compressed public key"**, expected
`acceptable`, in both operations on all three curves:

| curve | flags | candidate | authority |
|---|---|---|---|
| P-256 | CompressedPublic, CompressedPoint | **reject** | accept |
| P-384 | CompressedPublic, CompressedPoint | **reject** | accept |
| P-521 | CompressedPublic, CompressedPoint | **reject** | accept |

Because expected is `acceptable`, this is **not a failure against the corpus**;
it is recorded as a real candidate-vs-authority divergence (§17
implementation-defined). **It is not reachable through OpenSSH:** `get_ec()` in
`sshbuf-getput-crypto.c` refuses any point whose first octet is not
`POINT_CONVERSION_UNCOMPRESSED` (“Only handle uncompressed points”, line 62)
before libcrypto sees it, and `kexecdh.c` decodes the peer point into its own
named-curve group. So OpenSSH's ECDH/ECDSA paths never present a compressed
point to the library. It remains a documented compatibility difference in an
operation the consumer does not exercise.

### 3.3 `acceptable` results (not passed)

| operation | outcome | count | flags (count) |
|---|---|---|---|
| provider | rejected | 634 | InvalidAsn 616; WrongOrder 6; ModifiedGenerator 6; ModifiedCurveParameter 3; CompressedPoint 3 |
| provider | accepted, secret matches | 54 | InvalidAsn 48; ModifiedCofactor 3; NoCofactor 3 |
| legacy | rejected | 628 | InvalidAsn 616; ModifiedGenerator 6; WrongOrder 2; ModifiedCurveParameter 1; CompressedPoint 3 |
| legacy | accepted, secret matches | 60 | InvalidAsn 48; WrongOrder 4; ModifiedCofactor 3; NoCofactor 3; ModifiedCurveParameter 2 |

## 4. Relevance to the consumer, and what is not covered

- **ECDSA** is exercised through `EVP_DigestVerify`, the exact calls in
  `sshkey.c:545/549`; all 1,530 vectors pass, including the 930 `invalid`
  signature-encoding/arithmetic cases.
- **ECDH** is exercised through `ECDH_compute_key` (legacy; `kexecdh.c:173`) as
  well as `EVP_PKEY_derive`. OpenSSH constructs its own `EC_KEY` with
  `EC_KEY_new_by_curve_name(kex->ec_nid)` and validates the peer point with
  `EC_POINT_oct2point` in that group, so the explicit-parameter vectors behind
  the 16 shared acceptances and the compressed-point divergence are outside the
  reachable path.
- **ACVP: NOT_RUN (blocked).** No ECDSA/ECDH ACVP vector set is present
  locally. The authority tree ships only OpenSSL's own `test/acvp_test.c` /
  `acvp_test.inc` (provider self-tests for ML‑DSA/ML‑KEM/LMS/SLH‑DSA), not the
  ECDSA-sig-ver or KAS-ECDH prompt/expected-results JSON. Closing this needs the
  NIST ACVP-Server `gen-val/json-files/ECDSA-sig-ver/` (and KAS-ECDH) prompt +
  expectedResults files — or CAVP `ecdsatestvectors.zip` — pinned by URL and
  sha256, plus a schema adapter. It is not substituted with a homemade corpus.
- **Finite-field DH: NOT_RUN (no corpus).** Wycheproof's `testvectors_v1`
  covers ECDH/XDH, not modular-exponentiation DH. The DH group14 path measured
  in `DIFFERENTIAL.md` §3 therefore has cross-implementation agreement evidence
  but no standards-vector result; ACVP KAS/DH would be the instrument.
- Signatures are DER-encoded (the vector files without `_p1363`), matching
  OpenSSH's internal DER handling; P1363 files were not run.
- No constant-time claim (§11): a vector pass is not a timing result. Row 13c
  remains `NOT_RUN`.

## 5. Environment and reproducibility

- Memory gate: `available` 13 GiB → `cap = min(4 GiB, 13 − 8) = 4 GiB`, floor
  met, host reserve 9 GiB. The run sampled a cgroup peak of **356,098,048 B**
  (compile + parsing + probing) under the cap; no OOM.
- Determinism: the driver was run twice; the resulting JSON is byte-identical
  (`sha256 f8baf792…923d93`).
- Exact command:

```sh
bash docker/openssl-rs-court.sh exec \
  env CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 \
  python3 /work/evidence/safe-compatible/openssh/wycheproof/run-wycheproof.py \
    --vectors /court/openssh-wycheproof/vectors \
    --cand-prefix /work/artifacts/install-2ec587d7-adc238f3 \
    --auth-prefix /work/forensics/authorities/prefix/openssl-3.6.4-production \
    --work /court/openssh-wycheproof/work \
    --out /work/evidence/safe-compatible/openssh/WYCHEPROOF.json \
    --commit c0cfeee0654850a5f407628a00381e6e685227cd
```

## 6. What this establishes, and what it does not

**Establishes** that at libcrypto `2ec587d7` the candidate matches the
authority on every ECDSA P‑256/384/521 verification vector in this corpus
(1,530/1,530), and on 5,288 of 5,304 scored ECDH case-runs; the 16 divergences
from Wycheproof's expectation are reproduced identically by the authority
(shared properties), and the only arm difference is the rejection of compressed
points in an `acceptable` case that OpenSSH's own parser already refuses.

**Does not establish** ACVP conformance (not run), finite-field DH vector
correctness (no Wycheproof corpus), constant-time behaviour, safety, any
`SAFETY_DISCHARGED` mechanism, or `SAFE_COMPATIBLE`.
