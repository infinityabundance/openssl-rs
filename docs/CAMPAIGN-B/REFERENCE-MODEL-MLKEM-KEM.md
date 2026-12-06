# ML-KEM (FIPS 203) independent KEM reference — end-to-end, including implicit rejection

**Scope:** Campaign B — cryptography-axis assurance, ML-KEM **key encapsulation**
(not only the core arithmetic; that is covered separately in
`REFERENCE-MODEL-MLKEM.md`).
**Nature:** build-free, standard-library Python only. No `cargo`/`rustc`, no
`src/` change, no commit. This is a **specification model**, not a runtime
differential against the crate.

Evidence:

| item | path |
|---|---|
| reference model | `forensics/reference/mlkem_kem_ref.py` |
| tests | `forensics/reference/test_mlkem_kem_ref.py` |
| run log | `forensics/reference/mlkem-kem-ref.log` |
| command | `python3 -m unittest forensics.reference.test_mlkem_kem_ref -v` |
| result | `Ran 8 tests ... OK` (exit 0, ~1.0 s) |
| builds on | `forensics/reference/mlkem_ref.py` (NTT, compress), `forensics/reference/keccak_ref.py` (SHA3-256/512, SHAKE128/256) |

## 1. What this establishes

1. **End-to-end FIPS 203 specification model.** `K-PKE.KeyGen`,
   `K-PKE.Encrypt`, `K-PKE.Decrypt` (Algorithms 13–15) and `ML-KEM.KeyGen`,
   `ML-KEM.Encaps`, `ML-KEM.Decaps` (Algorithms 16–18) are implemented from the
   specification text and its two audited sub-references. `keygen → encaps →
   decaps` returns the same 32-byte shared secret for every parameter set.
2. **Implicit rejection is implemented and exercised.** Decapsulation recomputes
   `c' = K-PKE.Encrypt(ek, m', r')`; when `c' != c` it returns `J(z || c)`
   (SHAKE256, 32 bytes) instead of raising. The test asserts the branch is taken
   by comparing against an independently computed `J(z || c)`, not merely that
   the output differs from the true secret.
3. **Sizes.** `ek = 384k+32`, `dk = 768k+96`, `ct = 32(du·k+dv)` for the three
   sets, checked against both the formula and the committed Rust constants
   (`ML_KEM_{512,768,1024}_{RANK,DU,DV}`) and against actually produced object
   lengths.
4. **Determinism.** Fixed coins `(d, z, m)` produce byte-identical `ek`, `dk`,
   ciphertext and shared secret.
5. **Internal arithmetic check.** The NTT base-case multiply
   (`MultiplyNTTs`, Algorithm 11) used by the KEM is cross-checked against an
   independent negacyclic schoolbook convolution in `R_q`.
6. **Best-effort NIST ACVP replay.** When the ACVP ML-KEM `internalProjection`
   vectors are reachable, a small subset of keygen/encaps vectors is replayed
   and checked byte-for-byte (the recorded run replayed **2** vectors, KAT
   status `VERIFIED`). Offline runs set the status `UNVERIFIED` and never
   fabricate a vector.

## 2. Parameter sets (confirmed against source)

| set | `k` | `eta1` | `eta2` | `du` | `dv` | ek | dk | ct |
|---|---|---|---|---|---|---|---|---|
| ML-KEM-512 | 2 | 3 | 2 | 10 | 4 | 800 | 1632 | 768 |
| ML-KEM-768 | 3 | 2 | 2 | 10 | 4 | 1184 | 2400 | 1088 |
| ML-KEM-1024 | 4 | 2 | 2 | 11 | 5 | 1568 | 3168 | 1568 |

Source witnesses: `src/ml_kem/mod.rs` (`ML_KEM_*_RANK`, `_DU`, `_DV`,
`vector_bytes`, `pubkey_bytes`, `prvkey_bytes`, `ctext_bytes`) and
`src/ml_kem/arith.rs` (`cbd1` selects `cbd_3` for `EVP_PKEY_ML_KEM_512` and
`cbd_2` otherwise; `encrypt_cpa` uses `cbd_2` for `e1` and `e2`, so `eta2 = 2`
for every set). The test parses these literals and fails on drift.

## 3. How the build window uses this model

The pending Campaign-B obligation `MLKEM_IMPLICIT_REJECTION_CT` (AGENTS.md
§24.4, `docs/CHECKPOINT.json`) asks whether the Rust decapsulation both
(i) selects the `K = J(z || c)` branch on a `c' != c` mismatch and (ii) does so
without a secret-dependent early exit. This model supplies the **expected
oracle** for (i):

- For a chosen `(d, z, m)` the model yields deterministic `ek`, `dk` and `c`,
  plus `J(z || c)` for each tampered ciphertext.
- A build-window differential can drive the Rust `EVP_PKEY_decapsulate` with
  those inputs and compare the returned secret against the model's
  `J(z || c)` (mismatch branch) and against the model's `K` (match branch).
  Agreement is a **compatibility** witness for the implicit-rejection *value*;
  it is not a safety or constant-time witness.
- The model also provides the mutation control: disabling the `c' == c`
  comparison must change the returned value away from `J(z || c)`, so the
  differential has a known-negative case to confirm it is sensitive.

The model does **not** discharge `MLKEM_IMPLICIT_REJECTION_CT`: condition (ii),
constant-time selection, is a property of the compiled Rust and cannot be
established by this Python model. That obligation remains open until a build
window runs a timing/constant-time check (e.g. ctgrind/dudect) on the candidate.

## 4. Non-claims

This document and the module establish **only** properties of the reference
model. They do **not** establish:

- **Rust correctness.** The Rust ML-KEM provider/KEM (`src/ml_kem`) is not
  built, run, or compared. The Rust↔model behavioural differential is
  **`BUILD NOT_RUN`** (AGENTS.md §24.4 memory floor).
- **Constant-time / side-channel safety.** The Python model branches on
  comparing `c'` with `c` and uses ordinary big integers; it is explicitly not
  constant-time. No timing, cache, or ctgrind/dudect claim is made (§11).
- **ACVP/CAVP certification.** A best-effort replay of a few public ACVP
  vectors is not a certification and does not cover the Rust candidate.
- **Compatibility** with any deployed OpenSSL build.
- **Safety** (§7/§8): no ownership, aliasing, initialisation or FFI contract of
  the Rust code is exercised here.

A green run of this suite is a cryptography-axis *model* result only, and must
not be cited as a build, safety, or constant-time result.
