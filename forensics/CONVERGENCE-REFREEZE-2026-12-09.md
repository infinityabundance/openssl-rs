# Convergence refreeze — 2026-12-09 (S = `5d5f4059b`)

Bounded verification: deterministic ETP-6 refreeze, t9/t12 re-pin, one
`docs_consistency.py` run, three named test modules. No build, no baseline edit,
no commit/push. Python/git only; host `available` 21 GiB.
## A. ETP-6 manifest — deterministic
Two `etp6_package.py --refreeze --commit 5d5f4059b…` runs from a clean tracked
tree (manifest restored between them) were byte-identical (`cmp`); the archive
was too. Run B installed.
- before `83ee15c3b07e9ca150fa17e08dcdac052d46f74880569c46c6187e2cc475302a`
- after  `2b05df6244e60918978b5fa608e1040afcdfa7855125028e0a26b3453ccd6a9d`
- archive `304d7e49…` (91 objects, pack `c7692ad5…`); both runs `dirty files 0`
- `candidate.commit` `33172d66…` → `5d5f4059b3039dfb20e8beb39cbc54a2cc541ebf`
- `input_count` 2155 → **2155** (0 added/removed; 10 `docs/*`+`README.md` digests
  moved; `object_store`/`toolchain`/`refusals`/excluded pin unchanged)
## B. Re-pins — structural diff is the intended leaves only
| file | before | after |
|---|---|---|
| `evidence/etp-t9/DEPENDENCIES.json` | `80e3d2bd…` | `beed1f2b4c06ed736bd9d24d0c63cb5d8959cc2c14b7401a0bbf96f97025ccb3` |
| `evidence/etp-t12/RUN.json` | `7a81af09…` | `fe3931d94efea3f91417df6e72d0d6a914af0f35bb803df224915c26cad8b121` |
- t9 (3 leaves): `artefacts[275].sha256`; `.identity.commit` and `.identity.all[0].value` → `5d5f4059b`.
- t12 (2 leaves): `steps[0]` manifest sha; `steps[8]` t9 sha. Text diffs 3/2 lines.
## C. Gate (`docs_consistency.py`, run once; exit 1; NOT baselined)
- **instrument-controls-baseline: 22 NEW** = 11 stale pairs in both forms:
  `a11/SCAN → {a13/ARTEFACT, a13/CLASSIFICATION, etp-t12/RUN, etp-t9/DEPENDENCIES, etp6/MANIFEST}`;
  `a16/INVENTORY →` the same five; `a13/ARTEFACT → etp-t12/RUN`. The two `a13/*`
  edges arise because HEAD regenerated A13 but not A11/A16.
- **release-state: 1 pre-existing FAIL**, unrelated to this diff:
  `[RS_TREE_EQUIVALENCE_UNPROVEN] 0.0.65: build measured b36977a vs test-baseline 4d93c93`.
- 583 `STALE-BASELINE` notes (not findings); `generated-obj-table` UNAVAILABLE
  (absent build inputs; default run reports, not fails). No doc pin flagged.
## D. Named tests — all OK
`test_instrument_controls` 23, `test_docs_consistency_unavailable` 15, `test_etp_claims` 95 → **133 tests, 0 failures**.
## E. Diff bound and next
- Tracked diff: the three evidence files above + this receipt; no baseline/source change.
- **Next:** re-emit **A13 → A16 → A11** (ordered) against this S so the 11 edges
  leave the new-findings set, then re-run `docs_consistency.py` and re-pin t9/t12.
