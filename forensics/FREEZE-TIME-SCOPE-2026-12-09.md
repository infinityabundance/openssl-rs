# Freeze-time scope for A16/A11 — 2026-12-09

Status: mechanism implemented and tested; the release-candidate refresh remains.
No evidence record (`evidence/**`) was edited; only the two TODO-ledger files and
this receipt changed.

## Ledger items added (the maintainer's message, made durable)
| id | status | requirement | exact next action | files |
|---|---|---|---|---|
| `REL-08` | OPEN | A16/A11 are freeze-time, so the re-emission cascade stops | at the next frozen release candidate regenerate A16 then A11 once and run `release_gate.py --require-freeze-time` | `pin_manifest.json`, `evidence_currency.py`, `release_gate.py`, tests, this receipt |
| `REL-09` | OPEN | retain measured CT DSO bytes keyed by digest (PFP-95) | publish each measured DSO as a digest-addressed GitHub release asset; verify retrieval | `evidence/release-0.0.65/CT-MATRIX.md`, `forensics/ct-release-gate/` |
| `PROMO-06` | OPEN | GitHub Actions split-pair build job (16 GB runner, canonical scripts, digests, L4/L7) | add the workflow and admit it only with the exact candidate identity | `.github/workflows/`, `split_build.sh`, `frc_canonical_build.sh` |
| `PROMO-07` | BLOCKED | merge `staging` into `main`, clean branches, stay honest about red checks | resolve/declare every red required check, merge through branch protection, then delete stale branches | `.github/workflows/`, `docs/RELEASE_GATES.md` |
| `PROMO-08` | OPEN | release 0.0.65 and publish to crates.io (credentials present) | run the release procedure, publish, verify crates.io serves 0.0.65 | `Cargo.toml`, `evidence/release-0.0.65/PUBLICATION.md` |
| `DOC-01` | OPEN | two independent stale-documentation audits (README first, then status/handoff/ledger) | audit README, fix it, then audit the status set at the same HEAD; reviewer ≠ author | `README.md`, `docs/STATUS-2026-12-08.md`, `docs/CANDIDATE-2026-12-08.md`, `docs/HANDOFF-2026-12-08.md`, `docs/TODO-LEDGER.*` |

Recount after the additions: **DONE 109 / OPEN 35 / PARTIAL 6 / CLOSED 4 /
NOT_RUN 3 / BLOCKED 10** (167 items). `docs_consistency.ledger_findings` reports
0 failures.

## Mechanism (smallest existing declaration)
`forensics/tools/pin_manifest.json` is the authority for each generator's
declared identity, so the flag lives there: a top-level `freezeTimePolicy` =
`freeze-time/1`, and `"freezeTime": true` plus `"freezeTimePolicy"` on the `A16`
and `A11` entries. `evidence_currency.py` reads that flag
(`freeze_time_record_prefixes`, `is_freeze_time_path`) and needs no second
registry. A missing manifest means "nothing declared" and preserves the
historical classification (what a test repository sees).

## Classification
`FREEZE_TIME` is added to `FRESHNESS_CLASSES`. A declared freeze-time record that
is otherwise verified but whose build-relevant candidate has moved is
`FREEZE_TIME`, not `DRIFTED`. The conversion runs **after** the consistency
tests: a digest mismatch, unresolved observation or record-identity validation
failure is still `INCONSISTENT` and is never excused as freeze-time.
`STATE_KEY_VERSION` is bumped to `freshness-record-state/2`, so no cached
classification survives the rule change. Visibility: the `classifications`
count plus a `freeze_time` block (`records`, `paths`, `not_current`), printed by
`_print_freshness` and carried in the JSON receipt.

## Release admission
`release_gate.py` gains `check_freeze_time` (rule
`RG_FREEZE_TIME_NOT_CURRENT`). It runs the real currency query, selects records
under the declared freeze-time prefixes, and refuses every one that is not
`CURRENT`; a declared generator with no record is also refused (omission is not
a pass). It is invoked by `evaluate` under `--require-freeze-time` and under
`--require-docs-inputs` (the release-admission mode). Default runs and
`--self-test` are unchanged and still pass.

## Tests (named modules; no Rust, no build)
* `test_evidence_currency` — **41 tests, OK**. New: a declared freeze-time record
  with a moved candidate is `FREEZE_TIME` (not `DRIFTED`); a digest mismatch
  stays `INCONSISTENT`; an undeclared record still `DRIFTED`; the prefix is
  path-bounded (`evidence/a160` is not `evidence/a16`).
* `test_release_gate` — **46 tests, OK**. New: `CURRENT` passes; `FREEZE_TIME` and
  `INCONSISTENT` are refused with the artefact named; a non-freeze `DRIFTED`
  record does not refuse; a declared-but-absent record is refused;
  `--require-freeze-time` reaches `evaluate`.

Real corpus at `HEAD 587d093c7`, candidate `6ec302378`:
`evidence_currency.py --freshness` exits 0 with `CURRENT=15, DRIFTED=13,
FREEZE_TIME=0, OBSERVED_ON_OTHER_LINEAGE=28, NO_OBSERVATION=1176,
INCONSISTENT=23`; the 6 A16/A11 records are `CURRENT`. Existing classes are
unchanged at this identity, as required.

## Remaining step (what still closes REL-08)
Between releases A16/A11 may sit at `FREEZE_TIME` without being called `DRIFTED`,
and no re-emission cascade is implied. **A release candidate must refresh A16 and
A11 once at the frozen identity**, after which admission must observe every
declared freeze-time record `CURRENT`. Until that run, REL-08 stays OPEN.

## Limits and pin consequence
* The conversion only changes `DRIFTED → FREEZE_TIME`; it does not excuse
  `INCONSISTENT`, `NO_OBSERVATION` or another lineage.
* `docs/TODO-LEDGER.{json,md}` are pinned by `evidence/etp6/MANIFEST.json`. As
  instructed, no evidence record was edited, so those two MANIFEST digests are
  now stale; refreshing the package manifest belongs to the next release-candidate
  evidencing step and must not be done by silently re-pinning this receipt.
* This receipt establishes the mechanism and its tests, not a `SAFE_COMPATIBLE`
  result, a release admission, or a cryptographic claim.
