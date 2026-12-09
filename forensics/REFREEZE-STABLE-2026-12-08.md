# REFREEZE-STABLE — 2026-12-08

Candidate S: `3adf95e6498870737f26604b71996f22d3b8005f` (`staging`). Scope: ETP-6 refreeze + t9/t12 re-pin. No commit/push.

## A. Deterministic ETP-6 refreeze
- `etp6_package.py --refreeze --commit HEAD` run twice from a clean tracked tree, restoring `evidence/etp6/MANIFEST.json` between runs.
- Byte compare: **IDENTICAL**. Archive also identical `db8b7b8dbdadaec697d8e28f4af4c4289dc8594c5c07e6bb9e18eba28aeb0368`; store 91 objects/9,244,201 B, pack `c7692ad598853e79bdd9a0a622766680c3a5fbf2cfd29e4938b969b0e286514e`; 5 soft, 0 hard refusals.
- `input_count` = **2155**; `candidate.commit` = `3adf95e64…`; frozen source `9372bb28b2fbe2f71cf2aa2ab501414d45e87d42`.
- `pin_manifest.json` remains excluded: present only in `selection.excluded`, absent from `inputs`.

| artefact | before | after |
|---|---|---|
| etp6/MANIFEST.json | `6546306983db724265feb3388e177a430d2ae6d976dbbfb8354565165c3dbba3` | `1cccc5a09e37984bd25954d1333a136e81725ed42eeb47d6d93f6f5780d79c73` |

## B. Re-pins (minimal leaves)
- t9 `/artefacts/275/sha256` → new manifest sha.
- t12 `/steps/0/evidence_identity/0/sha256` → new manifest sha; `/steps/8/evidence_identity/0/sha256` → new t9 sha.
- t12 `etp6_package.py` tool leaf unchanged `e07d12b0c0621cdeed6105347c693764893f02b4c3177c2968d2bfafd73e07e6` (file unchanged).
- Structural diff vs HEAD: t9 = 1 leaf; t12 = exactly 2 leaves; nothing else changed.
- Residual (recorded, not silently fixed): t9 `/artefacts/275/identity.commit` (`98c7b5d2…`) was not re-derived; only the instructed sha leaf was re-pinned.

| artefact | before | after |
|---|---|---|
| etp-t9/DEPENDENCIES.json | `7962566cb47be132fdeedf68784c0425adc1227688938f529bdceda61385f8c7` | `4f53e5c27a12f3f190d54797d22834616f6ddf118be0bf4e2f75e9f008d8612f` |
| etp-t12/RUN.json | `b04919fa4394f3da7facee5cf4132587114a4886c53325e5333f1246c38fabb4` | `5a0312c832aea9bb02c584850b2442aa89cc4c767586df457d22a7055aad3bdb` |

## C. docs_consistency.py (run once; NOT baselined)
Exit non-zero: one `instrument-controls-baseline` FAIL (tool summary “14 new finding(s) absent from the baseline”; 11 markers enumerated).
- NEW (7): `a11/SCAN.json` → `etp-t12/RUN.json`, `etp-t9/DEPENDENCIES.json`, `etp6/MANIFEST.json`; `a13/ARTEFACT.json` → `etp-t12/RUN.json`; `a16/INVENTORY.json` → `etp-t12/RUN.json`, `etp-t9/DEPENDENCIES.json`, `etp6/MANIFEST.json`.
- STALE (4): `etp6/MANIFEST.json :: src/x509/{x_name,x_pubkey,x_x509,x_x509a}.rs`.
- Also `UNAVAILABLE: generated-obj-table` (missing authority inputs) = NOT_RUN. No baseline edited.

## D. Named tests (0 failed)
- `test_instrument_controls`: **23** OK. `test_docs_consistency_unavailable`: **15** OK. `test_etp_claims`: **95** OK (total 133).

## E. Next
A16 → A11: refresh `evidence/a16/INVENTORY.json` and `evidence/a11/SCAN.json` against the new S, then re-run `docs_consistency.py` until the cascade clears.
