# Phase-2 corrective re-emission — A16 alone at S = `f06188280`

**Status:** A16 was re-emitted alone through the enforcing snapshot driver from a
clean tree at `S`, so it now freezes `S`'s committed (post-B8) bytes. The pin and
the `test_sigstore_bundle` fixture were advanced to `S`. One test remains red for
a pre-existing, non-A11 reason recorded below. No commit, no push, no branch
change; no Rust build, no `docker/` file, no producer edit.

This closes the residual named in `forensics/PHASE2-REEMISSION-5A62E28EE.md` §F:
the earlier pass re-emitted B8/A16/A11 in one *uncommitted* pass, so A16 froze
the pre-re-emission B8 blobs (`124bb949…`, `c5379c91…`, `5ed6f323…`) while the
working tree held the new B8. Because B8's re-emission is now committed at `S`,
re-freezing A16 at `S` reads the re-emitted B8 blobs (`f290985a…`, `544c80f3…`,
`761e2042…`).

## Source identity and environment

| | |
|---|---|
| repository | `/home/user/DEV/openssl-rs` |
| branch | `staging` |
| HEAD / **S** | `f06188280cc482f86570f7ed35df22338e122357` (`f06188280`) |
| tree before the run | **clean** (`git status --porcelain` empty) |
| toolchain | Python 3.14.10 (`/usr/bin/python3`) + git only; no `cargo`/`rustc`/court |
| memory | `free -g` → **46 GiB available**; Python-only workload, no §6.1/§24.4 cap needed |
| snapshot base | `/home/user/DEV/reemit-snaps-f06188280` (outside the repository; removed by the driver) |
| staging | `/tmp/openssl-rs-reemit-*` (driver-owned; removed) |

## A. Driver invocation and result

```sh
python3 forensics/tools/freeze_all.py --reemit \
    --identity f06188280cc482f86570f7ed35df22338e122357 \
    --only A16 \
    --snapshot-base /home/user/DEV/reemit-snaps-f06188280
```

Observed (exit `0`):

```
freeze_all: reemit A16 run1: ... --source-commit f06188280... --freeze-population f06188280...
freeze_all: reemit A16 run2: ... --source-commit f06188280... --freeze-population f06188280...
freeze_all: re-emission matrix (snapshots are read-only worktrees):
  A16     identity=f06188280  INSTALLED runs=[0, 0] deterministic=True
      changed   CONTROLS.json
      changed   INVENTORY.json
      changed   PROFILE.json
```

| file | before (S blob) → after (worktree) | delta |
|---|---:|---:|
| `evidence/a16/CONTROLS.json` | 152,219 → 152,219 | 0 (identity + one path, same length) |
| `evidence/a16/INVENTORY.json` | 288,391 → 289,257 | +866 (superseded history +1) |
| `evidence/a16/PROFILE.json` | 7,391 → 7,391 | 0 (identity only) |

No refusal. `runs=[0,0]` is the driver's own two-run determinism check (byte
comparison inside the snapshot).

## B. Substance verification (not exit codes)

The installed `INVENTORY.json` declares
`sourceIdentity.baseCommit = population.frozenAtCandidate = f06188280…` and
`population.files = members = 1285`.

- **Against `S`'s committed blobs** (`git cat-file blob S:<path>` for every
  member): **1285/1285 match**, 0 mismatch, 0 missing.
- **Against the live working tree:** **1285/1285 match**, 0 mismatch, 0 missing.
- **The three previously-wrong B8 members now agree with both:**

  | member | frozen | `S` blob | working tree |
  |---|---|---|---|
  | `evidence/b8/ENFORCEMENT.json` | `f290985ace00…` | `f290985ace00…` | `f290985ace00…` |
  | `evidence/b8/PENDING.json` | `544c80f3763e…` | `544c80f3763e…` | `544c80f3763e…` |
  | `evidence/b8/SCHEMA.json` | `761e20422131…` | `761e20422131…` | `761e20422131…` |

- **Member delta vs `S`'s committed inventory:** 1285 → 1285 members; **0 added,
  0 removed, 3 digest-changed** (the three B8 members above). `population.superseded`
  grew 14 → 15; the appended entry names `frozenAtCandidate = 5a62e28ee…` (the
  superseded pass). No fabricated digest; every value recomputes from `S`.

## C. Pins advanced to `S`

`forensics/tools/freeze_all.py` — **A16 only**; A19/A20/B8/A11 untouched:

```diff
- observed_at="5a62e28ee31ba3b8a95ea19c1c02432471b2b807",
- declared_pin="5a62e28ee31ba3b8a95ea19c1c02432471b2b807",
+ observed_at="f06188280cc482f86570f7ed35df22338e122357",
+ declared_pin="f06188280cc482f86570f7ed35df22338e122357",
```

`forensics/tools/pin_manifest.json` — A16 `declared`/`full` → `S`; `provenance`
and `reproduction` updated to record 1285/1285 against `S` blobs and the working
tree and to name this receipt. No other manifest entry changed.

Strict pin guard, **before and after identical**:

```
python3 forensics/tools/pin_resolvability.py --strict
pin_resolvability: resolved=10 missing=0 drift=0 manifest_problems=0   (rc=0)
```

## D. Test fixture advanced (no weakened assertion)

`forensics/tools/tests/test_sigstore_bundle.py` — the two identity constants
only (2 lines); every assertion is unchanged:

```diff
- FULL_COMMIT = "e946294ff0950d704852d06e79abd2d2bf30d60a"
- SHORT_COMMIT = "e946294ff"
+ FULL_COMMIT = "f06188280cc482f86570f7ed35df22338e122357"
+ SHORT_COMMIT = "f06188280"
```

The five previously stale-constant failures now pass: population binding
(`frozenAtCandidate`), candidate population path list, member/tool identity at
the declared commit, in-process determinism, and byte identity against the
working-tree records. Population, membership and tool-digest checks at the
declared commit are intact.

## E. Named tests (actual counts; named modules only, no discovery)

One process per module (`python3 -m unittest forensics.tools.tests.<module>`):

| module | ran | result |
|---|---:|---|
| `test_sigstore_bundle` | 60 | **1 failure** (see below) |
| `test_verification_summary` | 42 | OK |
| `test_corrections` | 58 | OK |
| `test_policy_engine` | 40 | OK |
| `test_freeze_order` | 12 | OK |
| `test_freeze_reemit` | 13 | OK |
| `test_freeze_all` | 10 | OK |
| `test_freeze_observed_at` | 14 | OK |
| `test_freeze_snapshot` | 18 | OK |
| `test_pin_resolvability` | 17 | OK |
| `test_evidence_currency` | 5 | OK |
| `test_record_identity` | 17 | OK |
| `test_continuous_enforcement` | 43 | OK |
| `test_a16_identity` | 10 | OK |
| **total** | **359** | **1 failure, 0 errors** |

`test_sigstore_bundle` went from **6 failures + 2 errors** at HEAD to **1
failure**. No test was weakened or skipped.

### The one remaining failure — pre-existing re-emission location-dependence

`DeterminismAndRecords.test_two_runs_are_byte_identical_and_match_committed`
(line 504):

```
AssertionError: b'{\n[146812 chars]/DEV/openssl-rs/control-only/absent.sigstore.j[9781 chars]n}\n'
             != b'{\n[146812 chars]/DEV/reemit-snaps-f06188280/reemit-f06188280/c[9810 chars]n}\n'
             : committed differs: CONTROLS.json
```

The test's two producer runs are byte-identical to each other; the mismatch is
only against the installed record. `evidence/a16/build_evidence.py` sets
`REPO_ROOT = Path(__file__).resolve().parents[2]` and records
`REPO_ROOT / "control-only/absent.sigstore.json"` in
`controls[24].observed.checks[0].detail` (`input-absent`). A snapshot-copy run
therefore embeds the snapshot root in that one string.

This is **pre-existing and not caused by the pin advance**:

| record | embedded absolute root |
|---|---|
| `S`'s committed `CONTROLS.json` (from the 5a62e28ee pass) | `/home/user/DEV/reemit-snaps-5a62e28ee/reemit-5a62e28ee/…` |
| re-emitted at `S` (working tree) | `/home/user/DEV/reemit-snaps-f06188280/reemit-f06188280/…` |
| producer run from the repo (the test) | `/home/user/DEV/openssl-rs/…` |

`S`'s committed blob already embedded a snapshot root, so this class was present
before this task; advancing the constant merely lets the test reach the byte
comparison. It is **not** A11 staleness. The records are otherwise identical.
Remediation (out of this task's records/pin/test/receipt diff bound) is to make
the `input-absent` detail record a repo-relative path — or have the producer
accept an explicit `--repo-root` — and re-emit A16 once more.

## F. Freshness and freeze pre-flight, before → after

`evidence_currency.py --freshness` — "before" on a detached worktree at `S`
(clean, pre-re-emission); "after" on the re-emitted working tree:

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

Still `INCONSISTENT` (each classified below, none fabricated):

- `evidence/a16/INVENTORY.json` — `input-digest-conflict`, **inherent to the
  record**: its `population.superseded` history repeats the three A16 record
  paths with 15 historical digests, so `record_identity._derive_input_digests`
  sees self-conflicting input pairs. Present before and after; not a frozen-value
  defect (the member list is 1285/1285 against `S`).
- `evidence/a11/SCAN.json` — `digest-mismatch-at-observed`: A11 is still frozen
  at `5a62e28ee` and its `a16/CONTROLS` input digest is the same-pass working-tree
  value, not `5a62e28ee`'s blob. **A11 staleness; closed by the next-commit A11
  re-emission** (command below).
- `evidence/a19/EVENTS.json` — `input-digest-conflict`, pre-existing.

Freeze pre-flight (`freeze_all.py --commit f06188280… --dry-run`, rc 0):
`match=5` (A19, A20, B8, A16, A11), `PRE_WORK_MARKER=5` (A15, A17, B2, B4, A13),
`WITHHELD=8` (UNSAFE, TRACE, A5, A21, A22, A26, CBOM, RENDER),
`SKIP-DECISION=2` (A9, FRC), 20 rows, **no MISMATCH**. The only before→after
change is A16's effective identity (`5a62e28ee` → `f06188280`, both `match`).

## Exact A11 command at the next commit

After the orchestrator commits the three A16 records and the pin/fixtures (call
it `S2`), re-emit A11 alone so it hashes the committed A16 (and B8), then
advance A11's pin and `test_harden.BASE_COMMIT`:

```sh
S2=$(git rev-parse HEAD)      # commit carrying the re-emitted A16 records
git status --porcelain        # must be clean
python3 forensics/tools/freeze_all.py --reemit \
    --identity "$S2" --only A11 \
    --snapshot-base /home/user/DEV/reemit-snaps-"$(git rev-parse --short=9 HEAD)"
# orchestrator commits evidence/a11 as S3; advance A11 pins + test_harden fixture
```

`--only A11` is accepted after A16 is committed: the guard refuses only a
selection that contains A16 itself, and A11 reads the working tree (the
committed A16), so its `a16/CONTROLS` input digest becomes the current blob.

## Files changed

| path | change |
|---|---|
| `evidence/a16/CONTROLS.json` | driver-installed, identity `5a62e28ee → f06188280` |
| `evidence/a16/INVENTORY.json` | driver-installed, +866 B, 3 B8 digests corrected, superseded +1 |
| `evidence/a16/PROFILE.json` | driver-installed, identity `5a62e28ee → f06188280` |
| `forensics/tools/freeze_all.py` | A16 `observed_at`/`declared_pin` + comment → `S` |
| `forensics/tools/pin_manifest.json` | A16 `declared`/`full` + provenance/reproduction → `S` |
| `forensics/tools/tests/test_sigstore_bundle.py` | `FULL_COMMIT`/`SHORT_COMMIT` → `S` (2 lines) |
| `forensics/PHASE2-REEMISSION-F06188280.md` | this receipt (new) |

`git diff --stat` (tracked): 6 files, 48 insertions(+), 27 deletions(-); plus
this untracked receipt. No producer, `docker/`, `docs/`, pre-work-marker,
A19/A20/B8/A11 record or pin was edited.

## NOT_RUN

- Committing/pushing — the subagent does not commit.
- The A11 re-emission and A11 pin/fixture advance — require the orchestrator's
  next commit (command above); A11 staleness is **not** claimed green.
- Fixing the A16 `input-absent` absolute-path embedding — outside this task's
  records/pin/test/receipt diff bound; named in §E.
- Full unittest discovery (AGENTS.md §24.3); only the 14 named modules ran.
- Rust `cargo fmt`/`clippy`/`cargo test` — no Rust source changed and no Rust
  toolchain permitted.
- Any `--reemit` other than the single `--only A16` pass.
- `docker/` — out of scope.

## Acceptance mapping

| requirement | observed |
|---|---|
| A16 re-emitted via the driver alone | `--reemit --identity S --only A16`, rc 0, `runs=[0,0]` |
| 1285/1285 against `S` blobs | 1285 match, 0 mismatch, 0 missing |
| 1285/1285 against the installed tree | 1285 match, 0 mismatch, 0 missing; 3 B8 all agree |
| pin advanced to `S` | `freeze_all.py` + `pin_manifest.json`, `resolved=10 missing=0 drift=0` |
| fixtures advanced, no weakened assertion | 2 constants; five stale-constant tests green |
| remaining failures named | one: snapshot-absolute-path in A16 `CONTROLS.json`; not A11, not a weakened assertion |
| diff bounded | 3 A16 records + A16 pin + A16 manifest + 2 test constants + receipt |
