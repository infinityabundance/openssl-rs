# Handoff — 2026-12-02 — incident 2026-12-02-1 and current state

This handoff exists because the host hit the `AGENTS.md` §24 memory floor
(`MemAvailable ≈ 2 GiB`, `SwapFree == 0`) and another OOM was reported while
reference-model suites were being run. See
`evidence/incidents/2026-12-02-1/RECEIPT.md`.

## Hard rule until further notice

- Do **not** run builds, `cargo`/`rustc`, `python3 -m unittest` suites,
  `forensics/campaign-verify.py`, or test discovery while
  `MemAvailable < 4 GiB` **or** `SwapFree == 0`.
- Run reference suites only through `forensics/reference/guard.py`, which
  refuses (exit 3) below the floor.
- One heavy command at a time; prefer a single named module.

## What is closed and must not be reopened

The build-free portion of the resilience programme is implemented, committed and
pushed (`origin/staging`, tip `1db2465c0` before this incident commit). Do not
re-author it. Key artifacts:

- `docs/CAMPAIGN-A/` research admission (paper PDF text BLOCKED; Lean replay NOT_RUN; no fabrication).
- `docs/CAMPAIGN-B/` assumption graph (24 assumptions, 29 mechanisms, 68 properties, 13 obligations), `validate.py`, `impact.py`, `graph_source_bind.py` (29/29 bound), deterministic `cbom.cdx.json`, `COMMON-MODE.md` (ALLOC_ROUTING 29/29 vs MODULE_LWE 10/29), `CRYPTO-RECEIPT-TEMPLATE.md`.
- `docs/CAMPAIGN-C/` hybrid TLS/PKI/downstream gap analysis + `HYBRID-TLS-DESIGN.md`, `POLICY-DESIGN.md`, `DESIGN-TASKS.json` (21 pinned `path:line` tasks).
- `docs/CAMPAIGN-D/` FrodoKEM/HQC admission register — both NOT ADMITTED; ISO amd BLOCKED (HTTP 403), HQC final spec not issued.
- `docs/CAMPAIGN-E/` incident rehearsal incl. hybrid surviving-component and common-mode events.
- `docs/CAMPAIGN-F/` acceptance matrix + non-claims audit (§51 3 demonstrated / 3 partial / 4 NOT_RUN; §52 0 demonstrated; §50 13/13 not violated).
- `forensics/reference/` independent models: ML-KEM arithmetic (384/384), ML-DSA arithmetic (256/256), SLH-DSA geometry (12/12), SHA-2/SHA-3/AES constants, P-256/P-384/X25519 (+RFC 7748), Keccak/SHA3/SHAKE KATs, and full ML-KEM KEM incl. implicit rejection `K=J(z‖c)` with two NIST ACVP vectors matched.
- `forensics/campaign-verify.py` — 14 RUN stages + 3 NOT_RUN + 1 BLOCKED (`build-window-precondition`, never PASS).

## What is open, with the exact blocker

1. **Memory** — the immediate blocker above. Nothing heavy runs until it clears.
2. **Build window** (§24.4 + §6.1): `available ≥ cap + 12 GiB` and swap > 0, cap `min(4g, available−8g) ≥ 2g`. Then, in order:
   - `MLKEM_IMPLICIT_REJECTION_CT` — the model half is done; only the Rust constant-time selection remains.
   - `MLDSA_REJECTION_SAMPLING`, `SLHDSA_ADDRESS_DOMAIN` — targeted tests.
   - Split increment 0/1 (`ssl_ciph_table.rs`, then `ssl_err_legacy.rs`).
   - Re-freeze and promote `b587a5704`/`9df025985` to `main` (`main` still `843c91c09`).
   - TLS hybrid handshake consumption per `docs/CAMPAIGN-C/DESIGN-TASKS.json` (note the `SecretArray::<64>` / `SecP384r1MLKEM1024` size blocker).
3. **External documents** — ISO/IEC 18033-2 Amd 2 (403) and the HQC final standard; FrodoKEM/HQC stay NOT ADMITTED until pinned.

## Non-claims

The reference models validate spec models, constants and property behaviour; they
do not prove the Rust implementation correct, do not prove constant-time, and the
Rust↔model differential remains `NOT_RUN` pending a build.

## Orphaned untracked artifacts — QUARANTINE (do not cite, do not delete)

Two untracked paths appeared after the last clean commit and were not produced by
a completed, reported subagent step:

- `forensics/reference/mldsa_sig_ref.py`
- `forensics/reference/vectors/mldsa_acvp_subset.json`

They appear to be an in-progress ML-DSA (FIPS 204) signature reference (KeyGen /
Sign / Verify) built on the already-verified `mldsa_ref` and `keccak_ref`, with an
ACVP vector subset. They are **unverified**: no test has been run (the §24 floor
forbids it), they are **not** wired into `forensics/campaign-verify.py`, and the
module's own docstring contains ACVP claims that are **not** backed by a run.

Rules for the safe window:

- Do **not** commit or cite them as evidence until their tests pass via
  `python3 forensics/reference/guard.py forensics.reference.test_mldsa_sig_ref`
  (the test module does not yet exist and must be written/verified first).
- Do **not** delete them — preserve the work.
- If/when validated, add a `test_mldsa_sig_ref.py`, wire a `reference-mldsa-sig`
  RUN stage, and re-run the gate; only then does any signature claim attach.
