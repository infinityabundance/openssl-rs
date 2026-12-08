# Phase-2 re-emission — S = 93d42fc5e (B8, A19)

Branch `staging`, HEAD `93d42fc5e06c3612a7e37d0b9a05123d97c348fc`; tree clean
before the pass. No commit or push.

## Identity
- S = `93d42fc5e06c3612a7e37d0b9a05123d97c348fc` (driver `--identity`).
- candidate(S) = candidate(HEAD) = `ffb7ec426d65d813dbcd82f1ab2bd3a81dfd9c80`;
  equal, so the emitted records are CURRENT for S.
- Read-only snapshot `/home/user/reemit-snaps-b8-a19/reemit-93d42fc5e` (outside
  the repo), removed after the run. B8 and A19 are independent (no edge).

```
python3 forensics/tools/freeze_all.py --reemit \
  --identity 93d42fc5e06c3612a7e37d0b9a05123d97c348fc \
  --only B8,A19 --snapshot-base /home/user/reemit-snaps-b8-a19
```

## Driver result (rc=0)
B8 INSTALLED runs `[0, 0]` deterministic=True; A19 INSTALLED runs `[0, 0]`
deterministic=True. Installed only, no hand edits: B8 `CONTROLS` unchanged /
`ENFORCEMENT`,`PENDING`,`SCHEMA` changed; A19 `CONTROLS`,`EVENTS`,
`PROPAGATION`,`STATUS` changed. `diff --stat` (b8+a19): 7 files, +14/-14.
Sizes (B): B8 2755/5536/2900/1061; A19 6408/807886/41948/14269.

## Substance verification
- B8 `--check`: `code=CE_OK b8: check ok files=4`, rc=0.
- A19 propagation (recomputed from the live log): `code=CR_OK
  dependents=14 codes=[]`; written summary `dependents=14 invalidated=14
  spurious=0 stale=0 valid=0`.
- A19 `EVENTS.json` still carries the corrected successor
  `f03d038a1605718a0615409aa8117f3a96091cd3c2ebb9bc2e782ebb0a9a4cf7`
  (2 occurrences).
- Absolute-path scan (`/home/`, `reemit-snaps`) over b8+a19: NONE.
- `pin_resolvability.py --strict`: `resolved=10 missing=0 drift=0
  manifest_problems=0`, rc=0; B8/A19 RESOLVED, present, ancestor yes.

## Pin changes (only B8 and A19)
- `freeze_all.py`: B8 `observed_at`/`declared_pin` `5a62e28ee…` → S; A19
  `918575ed1…` → S; adjacent comments cite this receipt.
- `pin_manifest.json`: B8/A19 `declared`/`full` → S, provenance/reproduction
  updated, `generated` 2026-12-08. A16 `ffb7ec426`, A11 `cdc20ef25`,
  A20 `918575ed1` and all other entries untouched.

## Tests (named modules, sequential)
| module | ran | result |
|---|---|---|
| test_continuous_enforcement | 43 | OK |
| test_corrections | 58 | OK |
| test_a19_pin | 5 | OK |
| test_a19_identity | 9 | OK |
| test_freeze_reemit | 13 | OK |
| test_freeze_order | 12 | OK |
| test_freeze_all | 10 | OK |
| test_pin_resolvability | 17 | OK |

Total 167 tests, 0 failures/errors.

## NOT_RUN (deferred, not PASS)
- No Rust build/fmt/clippy/library suite: `src/` untouched.
- A16/A11 re-emission NOT_RUN: their frozen populations enumerate the changed
  B8/A19 bytes; re-emit in their own passes (A16, then A11) after this pass is
  committed.
- No sanitizer/Miri/constant-time instrument: no code path changed.

## Next commands (one independent generator per pass)
After committing this pass as S1:
```
python3 forensics/tools/freeze_all.py --reemit --identity <S1> \
  --only A20 --snapshot-base <dir outside the repo>
```
Commit A20's output as S2, then:
```
python3 forensics/tools/freeze_all.py --reemit --identity <S2> \
  --only A21 --snapshot-base <dir outside the repo>
```
A20 requires A19 and A21 requires A20, so neither shares a pass with its
dependency.
