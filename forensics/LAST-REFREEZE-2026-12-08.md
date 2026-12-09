# LAST REFREEZE — 2026-12-08 (S = `a28e70486`, branch `staging`)
Bounded verification: deterministic ETP-6 refreeze, t9/t12 re-pin, one `docs_consistency.py` run,
three named test modules. Python/git only; no build, no baseline edit, no commit/push.

## A. Determinism (clean tracked tree)
- `etp6_package.py --refreeze --commit HEAD --out /tmp/etp6-{a,b}` twice, `git restore` of
  `evidence/etp6/MANIFEST.json` between runs; both reported `tracked-dirty files 0`.
- Manifests byte-identical (`cmp`): `7abadce49f462c5df7b698287ec25258f4b57da2635cf2f14058a90865e01a6a`;
  archives identical: `dae4a0efbbf1d3444e99b129d4c7cebc96a106b9103c2c9c9affc5e60acd7e0f`.
- Store 91 objects / 9,244,201 B, pack `c7692ad598853e79bdd9a0a622766680c3a5fbf2cfd29e4938b969b0e286514e`;
  5 soft, 0 hard; `pin_manifest.json` excluded. Installed only after `cmp` matched.

| manifest field | before (HEAD) | after |
|---|---|---|
| sha256 | `1cccc5a09e37984bd25954d1333a136e81725ed42eeb47d6d93f6f5780d79c73` | `7abadce49f462c5df7b698287ec25258f4b57da2635cf2f14058a90865e01a6a` |
| candidate.commit | `3adf95e64…` | `a28e70486…` |
| input_count | 2155 | 2155 |
| generated_utc | `2026-12-09T00:02:14-05:00` | `2026-12-09T00:24:41-05:00` |

## B. Re-pins (structural diff = intended leaves only)
- t9 `artefacts[275].sha256` `1cccc5a0…`→`7abadce4…`; **1** change; record `4f53e5c2…`→
  `f03584bf8430dab357b4cf5c2e3783744ecda29aaa141eb45c5e1d64689f0486`.
- t12 `steps[0]` (manifest) `1cccc5a0…`→`7abadce4…` and `steps[8]` (t9) `4f53e5c2…`→`f03584bf…`;
  **2** changes; record `5a0312c8…`→`cfbab0b838c0d81f37e85a3049003c45d14a7be68b623430661abc4a1202cc45`.
- `etp6_package.py` tool leaf unchanged `e07d12b0c0621cdeed6105347c693764893f02b4c3177c2968d2bfafd73e07e6`.
- Residual (recorded): t9 `artefacts[275].identity.commit` (`98c7b5d2…`) not re-derived.

## C. `docs_consistency.py` (one run; NOT baselined)
Exit 1: **7 NEW edges** (14 markers): `a11/SCAN → etp-t12/RUN`, `etp-t9/DEPENDENCIES`, `etp6/MANIFEST`;
`a13/ARTEFACT → etp-t12/RUN`; `a16/INVENTORY → etp-t12/RUN`, `etp-t9/DEPENDENCIES`, `etp6/MANIFEST`.
STALE (aging, 4): `etp6/MANIFEST :: src/x509/{x_name,x_pubkey,x_x509,x_x509a}.rs`.
`UNAVAILABLE: generated-obj-table` (missing authority inputs) = NOT_RUN. Baseline not edited.

## D. Named tests (0 failed)
`test_instrument_controls` 23 OK; `test_docs_consistency_unavailable` 15 OK; `test_etp_claims` 95 OK (total 133).

## E. Diff bound and next step
Tracked diff: `evidence/etp6/MANIFEST.json`, `evidence/etp-t9/DEPENDENCIES.json`,
`evidence/etp-t12/RUN.json`, this receipt. Nothing else; no baseline manipulation.
**Next:** re-emit **A16 → A11** against S=`a28e70486` / manifest `7abadce4…`, then A13.
