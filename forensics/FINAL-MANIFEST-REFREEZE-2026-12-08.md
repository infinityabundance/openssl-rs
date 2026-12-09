# Final manifest refreeze — 2026-12-08 (S = `25e3bfb95`)

Bounded verification: refreeze the ETP6 manifest deterministically, re-pin t9/t12,
one `docs_consistency.py` run. No build, no baseline edit, no commit/push.

## A. Determinism (S = `25e3bfb95d6206de56d8cd0bcb08ff42e0ff637c`, branch `staging`)
- Clean tracked tree; `--refreeze --out /tmp/etp6-{a,b}` run twice, `git restore` between.
- Manifest byte-identical across runs (`cmp`): sha256 `6546306983db724265feb3388e177a430d2ae6d976dbbfb8354565165c3dbba3`.
- Archive identical across runs: sha256 `fd3ea7f2af0185d8a9a890ae29d9d9d34eb1041ccbc26c52505cc4aacb5f7922` (91 objects).
- The copy was installed only after `cmp` matched; both runs reported `worktree tracked-dirty files 0`.

## Manifest before/after
| field | before (HEAD) | after |
|---|---|---|
| sha256 | `e9c38833f1fcec36bb593edb60bb8c0fdba99bf9d5418434d19cdc85211869ad` | `6546306983db724265feb3388e177a430d2ae6d976dbbfb8354565165c3dbba3` |
| candidate.commit | `02fc8403c…` | `25e3bfb95…` |
| input_count | 2156 | 2155 |
| generated_utc | `2026-12-08T23:15:11-05:00` | `2026-12-08T23:33:27-05:00` |

- **pin_manifest exclusion (recorded):** `selection.excluded = ["forensics/tools/pin_manifest.json"]`;
  zero `"path": "forensics/tools/pin_manifest.json"` input entries. The 2156→2155 drop is
  exactly that one input; the other digest moves are docs/* and the three `forensics/tools`
  files changed by `02fc8403c`/`25e3bfb95`.

## B. Re-pins (structural diff = intended leaves only)
- `evidence/etp-t9/DEPENDENCIES.json` — `artefacts[275].sha256` `e9c38833…`→`65463069…`.
  Record sha `c00a8ec5…`→`7962566cb47be132fdeedf68784c0425adc1227688938f529bdceda61385f8c7`.
  Recursive JSON differ: **1** change.
- `evidence/etp-t12/RUN.json` — `steps[0].evidence_identity[0].sha256` (manifest)
  `e9c38833…`→`65463069…`; `steps[8].evidence_identity[0].sha256` (t9) `c00a8ec5…`→`7962566c…`.
  Record sha `c0a999ea…`→`8d41507b64acdde5f7f12936eb6163ba0ecbba47fd6db22f6f135468b04d2033`.
  Recursive JSON differ: **2** changes. Text diffs: 1 line / 2 lines.

## C. `docs_consistency.py` — one run, exit 1 (not baselined)
15 NEW findings absent from the known-findings baseline:
- **consumer-cascade (7):** `a11/SCAN → {etp-t12/RUN, etp-t9/DEPENDENCIES, etp6/MANIFEST}`;
  `a13/ARTEFACT → etp-t12/RUN`; `a16/INVENTORY → {etp-t12/RUN, etp-t9/DEPENDENCIES, etp6/MANIFEST}`.
- **receipt-overshoot (8):** the same 7 pairs (`::` form) plus
  `etp-t12/RUN.json :: forensics/tools/etp6_package.py` (the tool leaf changed at `25e3bfb95`).
- Tool also emits 572 stale-baseline notes (link 0, cascade 40, overshoot 532) — baseline aging, surfaced as notes; the baseline file was **not** edited.

## D. Tests (named modules, all OK)
- `test_instrument_controls` — 23 tests passed.
- `test_docs_consistency_unavailable` — 15 tests passed.
- `test_etp_claims` — 95 tests passed.

## E. Diff bound and next step
- Tracked diff: `evidence/etp6/MANIFEST.json`, `evidence/etp-t9/DEPENDENCIES.json`,
  `evidence/etp-t12/RUN.json`, this receipt. Nothing else; no baseline manipulation.
- **Next:** re-emit **A16 → A11** (ordered), then A13 (needs the recorded DSO rebuilt), so the cascades re-observe against `etp6/MANIFEST` = `65463069…`.
