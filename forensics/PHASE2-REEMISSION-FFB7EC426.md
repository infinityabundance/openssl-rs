# Phase-2 corrective re-emission — A16 alone at S = `ffb7ec426`

**Status:** A16 was re-emitted alone through the enforcing snapshot driver from a
clean tree at `S`. `S` already contains the location-independent producer, so the
installed `CONTROLS.json` now records the absent input repository-relative and no
emitted record carries an absolute repository path. The A16 pin, the manifest
entry and the `test_sigstore_bundle` fixture were advanced to `S`; the sigstore
determinism test is green. No commit, no push, no branch change; no Rust build,
no `docker/` file, no producer edit.

This closes the residual named in `forensics/A16-LOCATION-INDEPENDENCE.md` §E–F:
the committed `CONTROLS.json` still carried a re-emission snapshot root, so
`test_two_runs_are_byte_identical_and_match_committed` failed only at
`committed differs: CONTROLS.json`.

## Source identity and environment

| | |
|---|---|
| repository | `/home/user/DEV/openssl-rs` |
| branch | `staging` |
| HEAD / **S** | `ffb7ec426d65d813dbcd82f1ab2bd3a81dfd9c80` (`ffb7ec426`) |
| tree before the run | **clean** (`git status --porcelain` empty) |
| toolchain | Python 3.14.10 (`/usr/bin/python3`) + git only; no `cargo`/`rustc`/court |
| memory | `free -g` → **46 GiB available**; Python-only workload, no §6.1/§24.4 build cap needed |
| snapshot base | `/tmp/reemit-snaps-ffb7ec426` (outside the repository; removed by the driver) |
| staging | `/tmp/openssl-rs-reemit-*` (driver-owned; removed) |

## A. Driver invocation and result

```sh
python3 forensics/tools/freeze_all.py --reemit \
    --identity ffb7ec426d65d813dbcd82f1ab2bd3a81dfd9c80 \
    --only A16 \
    --snapshot-base /tmp/reemit-snaps-ffb7ec426
```

Observed (exit `0`):

```
freeze_all: reemit A16 run1: ... --source-commit ffb7ec426... --freeze-population ffb7ec426...
freeze_all: reemit A16 run2: ... --source-commit ffb7ec426... --freeze-population ffb7ec426...
freeze_all: re-emission matrix (snapshots are read-only worktrees):
  A16     identity=ffb7ec426  INSTALLED runs=[0, 0] deterministic=True
      changed   CONTROLS.json
      changed   INVENTORY.json
      changed   PROFILE.json
```

`runs=[0,0]` with `deterministic=True` is the driver's own two-run byte
comparison inside the snapshot. Installed files before → after:

| file | before bytes → after | before sha256 → after |
|---|---:|---|
| `evidence/a16/CONTROLS.json` | 152,219 → 152,164 | `d719fcc6…` → `ca6f5fb0…` |
| `evidence/a16/INVENTORY.json` | 289,257 → 290,123 | `b5c9d96f…` → `8173eef2…` |
| `evidence/a16/PROFILE.json` | 7,391 → 7,391 | `9d16e87b…` → `3d87020d…` |

## B. Substance verification (not exit codes)

The installed `INVENTORY.json` declares
`sourceIdentity.baseCommit = population.frozenAtCandidate = ffb7ec426…` and
`population.files = members = 1285`. `PROFILE.json` likewise carries
`baseCommit = ffb7ec426…`.

- **Against `S`'s committed blobs** (`git cat-file --batch` for every member):
  **1285/1285 match**, 0 mismatch, 0 missing (`bytes` and `sha256` both checked).
- **Against the live working tree:** **1285/1285 match**, 0 mismatch, 0 missing.
- **Member delta vs `S`'s committed inventory:** 1285 → 1285; **0 added, 0
  removed, 0 digest-changed**. The re-emission changes identity and the
  `input-absent` detail only; `population.superseded` grew 15 → 16 and the
  appended entry preserves the prior `f06188280` freeze (1285 members) rather
  than overwriting it.
- **No absolute repository path in any emitted record.** Scanning
  `INVENTORY.json`, `PROFILE.json`, `CONTROLS.json` for
  `/(home|tmp|Users|root|mnt|var|opt|srv|etc|usr)/`: **0 hits each**; `/home/user/DEV`
  and `reemit-snaps` occur **0 times each**.
- **The `input-absent` control is now repository-relative:**

  ```
  controls[24].bundlePath                     = control-only/absent.sigstore.json
  controls[24].observed.checks[0].detail      = the bundle 'control-only/absent.sigstore.json' does not exist; absence is NOT_RUN
  ```

## C. Pins advanced to `S`

`forensics/tools/freeze_all.py` — **A16 only**; A19/A20/B8/A11 untouched:

```diff
- observed_at="f06188280cc482f86570f7ed35df22338e122357",
- declared_pin="f06188280cc482f86570f7ed35df22338e122357",
+ observed_at="ffb7ec426d65d813dbcd82f1ab2bd3a81dfd9c80",
+ declared_pin="ffb7ec426d65d813dbcd82f1ab2bd3a81dfd9c80",
```

The adjacent explanatory comment was updated to name `S` and this receipt.
`forensics/tools/pin_manifest.json` — A16 `declared`/`full` → `S`;
`provenance` and `reproduction` updated to record 1285/1285 against `S` blobs and
the working tree, the repository-relative detail, and this receipt. No other
manifest entry changed (diff is the A16 object only).

Strict pin guard, after the advance:

```
python3 forensics/tools/pin_resolvability.py --strict
pin_resolvability: resolved=10 missing=0 drift=0 manifest_problems=0   (rc=0)
```

`test_sigstore_bundle.py` — the two identity constants only (2 lines); every
assertion unchanged:

```diff
- FULL_COMMIT = "f06188280cc482f86570f7ed35df22338e122357"
- SHORT_COMMIT = "f06188280"
+ FULL_COMMIT = "ffb7ec426d65d813dbcd82f1ab2bd3a81dfd9c80"
+ SHORT_COMMIT = "ffb7ec426"
```

## D. Named tests (actual counts; named modules only, no discovery)

One process per module (`python3 -m unittest forensics.tools.tests.<module>`):

| module | ran | result |
|---|---:|---|
| `test_sigstore_bundle` | 61 | **OK** (0 failures, 0 errors) |
| `test_a16_identity` | 10 | OK |
| `test_freeze_reemit` | 13 | OK |
| `test_freeze_order` | 12 | OK |
| `test_freeze_all` | 10 | OK |
| `test_freeze_snapshot` | 18 | OK |
| `test_pin_resolvability` | 17 | OK |
| `test_evidence_currency` | 5 | OK |
| `test_record_identity` | 17 | OK |
| `test_continuous_enforcement` | 43 | OK |
| `test_verification_summary` | 42 | OK |
| `test_corrections` | 58 | OK |
| `test_policy_engine` | 40 | OK |
| **total** | **346** | **0 failures, 0 errors** |

The previously red `DeterminismAndRecords.test_two_runs_are_byte_identical_and_match_committed`
now passes: the two producer runs are byte-identical and equal the committed
`CONTROLS.json`. No test was weakened or skipped.

## E. Freshness and freeze pre-flight, before → after

"Before" on a detached worktree at `S` (clean, pre-re-emission); "after" on the
re-emitted working tree:

| classification | before | after |
|---|---:|---:|
| CURRENT | 0 | **2** |
| DRIFTED | 24 | 22 |
| OBSERVED_ON_OTHER_LINEAGE | 25 | 25 |
| NO_OBSERVATION | 1176 | 1176 |
| INCONSISTENT | 30 | 30 |
| records scanned | 1255 | 1255 |

The two records **CURRENT at `S`** after the re-emission:
`evidence/a16/CONTROLS.json` and `evidence/a16/PROFILE.json`.

Still `INCONSISTENT` (classified, none fabricated):

- `evidence/a16/INVENTORY.json` — `input-digest-conflict`, **inherent to the
  record**: its `population.superseded` history repeats the three A16 record
  paths with historical digests, so `record_identity._derive_input_digests`
  sees self-conflicting input pairs. Present before and after; not a
  frozen-value defect (the member list is 1285/1285 against `S`).
- `evidence/a11/SCAN.json` — `digest-mismatch-at-observed`: A11 is still frozen
  at `5a62e28ee` and its `a16/CONTROLS` input digest predates this re-emission.
  **A11 staleness; closed by the next-commit A11 re-emission** (command below).
- `evidence/a19/EVENTS.json` — `input-digest-conflict`, pre-existing.

Freeze pre-flight (`freeze_all.py --commit ffb7ec426… --dry-run`, rc 0) before
and after: A19, A20, B8, A16, A11 `match`; A15, A17, B2, B4, A13
`PRE_WORK_MARKER`; UNSAFE, TRACE, A5, A21, A22, A26, CBOM, RENDER `WITHHELD`;
A9, FRC `SKIP-DECISION`; 20 rows, **no MISMATCH**. The only before → after change
is A16's effective identity (`f06188280` → `ffb7ec426`, both `match`).

## Remaining failures / residuals

- **Named modules: none.** 346/346 pass.
- **A11 staleness** (`SCAN.json` `digest-mismatch-at-observed`) — not a failure
  of this task; closed by the next-commit A11 re-emission.
- **`test_harden` fixture staleness (pre-existing, out of this diff).**
  `forensics/tools/tests/test_harden.py` `BASE_COMMIT = ceef3c6f…` while the
  committed `evidence/a11/{SCAN,DIFFERENTIAL,CONTROLS}.json` carry
  `sourceIdentity.baseCommit = 5a62e28ee…`; the identity test therefore reports
  **3 failures**. This task touched neither `test_harden.py` nor `evidence/a11/`,
  so it is not introduced here; the A11 re-emission below must advance
  `BASE_COMMIT` together with the A11 pin.

## Exact A11 command at the next commit

After the orchestrator commits the three A16 records and the pin/fixtures (call
it `S2`), re-emit A11 alone so it hashes the committed A16 (and B8), then
advance A11's pin and the `test_harden` fixture:

```sh
S2=$(git rev-parse HEAD)      # commit carrying the re-emitted A16 records
git status --porcelain        # must be empty
python3 forensics/tools/freeze_all.py --reemit \
    --identity "$S2" --only A11 \
    --snapshot-base /tmp/reemit-snaps-"$(git rev-parse --short=9 HEAD)"
# orchestrator commits evidence/a11 as S3; then, in their own commit:
#   - freeze_all.py: A11 observed_at / declared_pin -> S2
#   - pin_manifest.json: A11 declared / full (+ provenance/reproduction) -> S2
#   - test_harden.py: BASE_COMMIT -> S2
```

`--only A11` is accepted after A16 is committed: the guard refuses only a
selection that contains A16 itself, and A11 reads the working tree (the
committed A16), so its `a16/CONTROLS` input digest becomes the current blob.

## Files changed

| path | change |
|---|---|
| `evidence/a16/CONTROLS.json` | driver-installed, identity `f06188280 → ffb7ec426`, input-absent detail repository-relative |
| `evidence/a16/INVENTORY.json` | driver-installed, +866 B, identity → `S`, superseded 15 → 16 |
| `evidence/a16/PROFILE.json` | driver-installed, identity → `S` |
| `forensics/tools/freeze_all.py` | A16 `observed_at`/`declared_pin` + comment → `S` |
| `forensics/tools/pin_manifest.json` | A16 `declared`/`full` + provenance/reproduction → `S` |
| `forensics/tools/tests/test_sigstore_bundle.py` | `FULL_COMMIT`/`SHORT_COMMIT` → `S` (2 lines) |
| `forensics/PHASE2-REEMISSION-FFB7EC426.md` | this receipt (new) |

`git diff --stat` (tracked): 6 files, 45 insertions(+), 22 deletions(-); plus
this untracked receipt. No producer, `docker/`, `docs/`, pre-work-marker,
A19/A20/B8/A11 record or pin was edited; no Rust source changed.

## NOT_RUN

- Committing/pushing — the subagent does not commit.
- The A11 re-emission and A11 pin/`test_harden` advance — require the
  orchestrator's next commit (command above); A11 staleness is **not** claimed
  green.
- Full unittest discovery (AGENTS.md §24.3); only the 13 named modules ran, plus
  one focused `test_harden -k source_identity` probe used to characterise the
  pre-existing fixture staleness.
- Rust `cargo fmt`/`clippy`/`cargo test` — no Rust source changed and no Rust
  toolchain permitted.
- Any `--reemit` other than the single `--only A16` pass.
- `docker/` — out of scope.

## Acceptance mapping

| requirement | observed |
|---|---|
| A16 re-emitted via the driver alone | `--reemit --identity S --only A16`, rc 0, `runs=[0,0]`, `deterministic=True` |
| 1285/1285 against `S` blobs | 1285 match, 0 mismatch, 0 missing |
| 1285/1285 against the installed tree | 1285 match, 0 mismatch, 0 missing |
| no absolute path in records | 0 path literals in all three records; detail `control-only/absent.sigstore.json` |
| pin and test constants at `S` | `freeze_all.py`, `pin_manifest.json`, `test_sigstore_bundle.py`; `resolved=10 missing=0 drift=0` |
| sigstore determinism green | `test_sigstore_bundle`: 61 tests, OK, 0 failures |
| diff bounded | 3 A16 records + A16 pin + A16 manifest + 2 test constants + this receipt |
