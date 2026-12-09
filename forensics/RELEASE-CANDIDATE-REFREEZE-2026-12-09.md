# Release-candidate refreeze — 2026-12-09

**Candidate `S` = `33172d66bfe4340592a38b92ba73ddd742f00278`** (`staging`); tracked tree clean at each refreeze. Command: `python3 forensics/tools/etp6_package.py --refreeze`.

## A. ETP-6 manifest — deterministic
Two runs from a clean tracked tree (manifest restored to HEAD between them) were byte-identical (`cmp`); run B installed.
- before `0a97384b18c2fe38104bcc9ff6889346407a5a4a03d44adee595e664f73970d1`
- after  `83ee15c3b07e9ca150fa17e08dcdac052d46f74880569c46c6187e2cc475302a`
- `candidate.commit` = `33172d66bfe4340592a38b92ba73ddd742f00278`
- `input_count` 2160 → **2155**: dropped 6 phantom 2-byte `src/*"` inputs (e.g. `src/asn1_flags.rs"`, absent at S), added `docs/BRANCH-CLEANUP-2026-12-09.md`. `frozen_source_commit` `9372bb28…`, refusals 5, steps 6 — unchanged.

## B. Re-pins — structural diff is the intended leaves only
| file | before | after |
|---|---|---|
| `evidence/etp-t9/DEPENDENCIES.json` | `b087f0bc…` | `80e3d2bda311f8f06a9a1c0a54723f0b8837053fb513c6fe84c39b875f9e9535` |
| `evidence/etp-t12/RUN.json` | `821dcfa4…` | `7a81af09bf07da54a3833768fbca2cb3929e3d1aa35d8ab718bf39a5fa7cf31a` |
- t9 (3 leaves): `artefacts[275].sha256`; `.identity.commit` and `.identity.all[0].value` → `33172d66b`.
- t12 (2 leaves): `steps[0]` manifest sha; `steps[8]` t9 sha.

## C. Gate
- `release_state.py` **exit 0** — receipts agree with build identity and README lifecycle.
- `docs_consistency.py` **exit 1**, as expected: 14 new findings = the same 7 cascades in both `consumer_cascade` and `receipt_overshoot`: `a11/SCAN` and `a16/INVENTORY` → `{etp6/MANIFEST.json, etp-t9/DEPENDENCIES.json, etp-t12/RUN.json}`, plus `a13/ARTEFACT → etp-t12/RUN.json`. Stale-baseline notes reported, not failures; baseline unchanged.

## D. Named tests — all OK
`test_instrument_controls` 23, `test_docs_consistency_unavailable` 15, `test_etp_claims` 95, `test_release_gate` 46 → **179 tests, 0 failures**.

## E. Next
A16→A11: regenerate `a11/SCAN`, `a16/INVENTORY`, `a13/ARTEFACT` against this candidate so the seven edges leave the new-findings set, then re-run `docs_consistency.py` (expect 0) and re-pin. No source or baseline change.
