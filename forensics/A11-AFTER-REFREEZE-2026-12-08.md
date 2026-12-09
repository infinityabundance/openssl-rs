# A11 after re-freeze — 2026-12-08

S = `9d1ee042b1c35104f737032b54cbee44365bce9b` (branch `staging`, HEAD; no commit/push).
Re-emit only: `freeze_all.py --reemit --identity <S> --only A11 --snapshot-base /var/tmp/a11-snap-9d1ee042b` (btrfs; `/tmp` is tmpfs, avoided).

## Re-emission
- rc=0; `A11 identity=9d1ee042b INSTALLED runs=[0, 0] deterministic=True inputs=f0676f302e66`; overlay `27c2781d…`; closure `generators=1 dependencies=17 entries=136 committed=17 overlay=0`.
- Installed: SCAN.json 610099 B, DIFFERENTIAL.json 25900 B, CONTROLS.json 16506 B (identity fields moved only).
- `git diff --stat evidence/a11`: 3 files, 34(+)/34(-). DIFFERENTIAL/CONTROLS = baseCommit only; SCAN also refreshes the 12 above-A11 members whose bytes moved (`a16/{CONTROLS,INVENTORY,PROFILE}`, `etp-t12/RUN`, `etp-t9/DEPENDENCIES`, `etp6/MANIFEST`, `performance-frontier/{admission/ARMS,campaigns/M-A1/timing/raw/timing-summary,claims/PFP-*}`).

## Verification
- Population files=1288 members=1288 examined=1109 strictOk=1109 skippedSize=179 refused=0; baseCommit=frozenAt=S.
- Re-hash: tree 1288/1288 (0 bad, 0 missing); S blobs via `git cat-file --batch` 1288/1288.
- `harden.py scan --frozen` → `code=PH_OK population=FROZEN files=1288 refused=0 newSinceRecord=0`, rc=0.
- Absolute paths (`/home|/tmp|/work|/root|file://`): 0/0/0.

## Pin
- `pin_resolvability.py --advance A11=<S>` (manifest-only, rc=0); prior `ebc30fd8` kept under `superseded`.
- All 467 `forensics/tools/**/*.py` byte-identical; only `pin_manifest.json` changed (6/2).
- `--strict`: resolved=10 missing=0 drift=0 manifest_problems=0, rc=0; A11 RESOLVED present present yes.

## Named tests (one at a time; all OK)
test_harden 72 · test_sigstore_bundle 62 · test_evidence_currency 37 · test_record_identity 17 · test_pin_resolvability 25 · test_freeze_reemit 34 · test_freeze_order 12 · test_freeze_all 10 — **269 tests, 0 failures.**

## docs_consistency (run once; rc=1)
- 1 FAIL: instrument-controls-baseline → **2 new, exactly the A13→t12 pair**: `consumer_cascade: evidence/a13/ARTEFACT.json -> evidence/etp-t12/RUN.json`; `receipt_overshoot: evidence/a13/ARTEFACT.json :: evidence/etp-t12/RUN.json`.
- 579 STALE-BASELINE notes (41 consumer_cascade + 538 receipt_overshoot), all "no longer occurs", reported not failing — incl. PFP claims/ARMS→`forensics/performance/WORKLOADS.json`, `etp6/MANIFEST.json`→`docs/*`,`AGENTS.md`,`Cargo.toml`,`Cargo.lock`,`README.md`,`build.rs`,`src/x509/*.rs`, and prior A11/A16/A19/A21 edges.
- `generated-obj-table` UNAVAILABLE (authority sources absent; not a pass); 5 kernel subjects UNAVAILABLE_DECLARED; 2 curated todo alias rows. No docs edited after the run.

## A13 step
Only the A13→t12 pair is unbaselined. Resolve the A13/`etp-t12/RUN.json` identity, or record the pair in `forensics/instrument-controls-baseline.json` with its reason. Stale notes are not failures.
