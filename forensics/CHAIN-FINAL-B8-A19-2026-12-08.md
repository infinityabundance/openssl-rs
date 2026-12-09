# Chain final: B8 + A19 re-emission at S
**S** = `942d809870b0c1e40262c80a438af68822fe8b74` (`staging` HEAD `942d80987`); tree clean at start; only this batch's files changed (+ this receipt).

## Driver (transactional install)
`freeze_all.py --reemit --identity <S> --only B8,A19` with
`--snapshot-base /home/user/DEV/openssl-rs-snap/b8-a19-20261208` and `TMPDIR` on the
same disk-backed filesystem (never `/tmp`, which is tmpfs).
- rc = **0**; `B8 runs=[0, 0] deterministic=True`; `A19 runs=[0, 0] deterministic=True`.
- Overlay identity `d95e82b753aba9a6407689ce5efcce4c55696f55b28d30e779d8092a6f241c1b`,
  entries=8; both generators consumed the same overlay state.
- Closure: `generators=2 dependencies=2 entries=2 committed=2 overlay=0`
  (A19: dependencies=2 entries=2; B8: dependencies=0 entries=0).
- Installed after one promotion: B8 `ENFORCEMENT.json`, `PENDING.json`,
  `SCHEMA.json` changed, `CONTROLS.json` unchanged; A19 `CONTROLS.json`,
  `EVENTS.json`, `PROPAGATION.json`, `STATUS.json` changed.
- `git diff --stat evidence/b8 evidence/a19`: 7 files, 15 insertions, 15 deletions —
  identity fields, B8's `gate` digest (`RELEASE_GATES.md` moved since 93d42fc5e),
  and the A19 log envelope re-signature only.
- Absolute-path scan (`/home/`, `/tmp/`, `/usr/`, `/var/`) of both records: **none**.

## Verification
- B8 `build_evidence.py --out evidence/b8 --source-commit S --check` →
  `code=CE_OK b8: check ok files=4`, rc 0.
- A19 `corrections.py verify` → `code=CR_OK events=22 subjects=11
  outcomes=CORRECTED,RETRACTED`, rc 0; all 6 corrected successors bound
  (e.g. `A7/sourceIdentity` accepted `A19-E06`, history=2).
- A19 `corrections.py propagate` → `code=CR_OK dependents=14 invalidated=14
  valid=0 supersededDigests=15`, rc 0; every dependent `state=INVALIDATED`.
- `pin_resolvability.py` → `resolved=10 missing=0 drift=0 manifest_problems=0`;
  A19 and B8 both `RESOLVED present present yes`.

## Pins advanced to S
`forensics/tools/freeze_all.py`: A19 and B8 `observed_at`/`declared_pin` = S
(comments cite this receipt). `forensics/tools/pin_manifest.json`: A19 and B8
`declared`/`full` = S, with provenance and reproduction updated to this pass.

## Named tests (all OK)
| module | tests | module | tests |
|---|---|---|---|
| test_continuous_enforcement | 43 | test_freeze_reemit | 34 |
| test_corrections | 58 | test_freeze_order | 12 |
| test_a19_pin | 5 | test_freeze_all | 10 |
| test_a19_identity | 9 | test_pin_resolvability | 17 |

Total **188 tests, 0 failures**.

## Next command
Commit this batch as **S'**, then (A20 freezes A19's committed bytes, so it must not
run while the new A19 is only in the working tree):
`python3 forensics/tools/freeze_all.py --reemit --identity <S'> --only A20,A21`
