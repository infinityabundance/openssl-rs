# Phase-2 corrective re-emission — A11 alone at S = `e37a68db3`

**Status:** A11 was re-emitted alone through the enforcing snapshot driver from a
clean tree at `S`, so it now freezes `S`'s committed bytes. The stale member
digests inherited from the `5a62e28ee` pass are closed: the population path set
is read from `S`'s tree (1288 members), every digest recomputes from `S`'s blobs
and from the working tree (1288/1288 each), and `harden.py scan --frozen`
returns `PH_OK`. The A11 pin, the manifest entry and the `test_harden`
`BASE_COMMIT` fixture were advanced to `S`. No commit, no push, no branch
change; no Rust build; no producer, `docker/`, `docs/` or pin-marker edit.

This closes the residual named in `forensics/PHASE2-REEMISSION-FFB7EC426.md`
§"Remaining failures / residuals": `evidence/a11/SCAN.json` reported
`digest-mismatch-at-observed` because its `a16/CONTROLS` (and the other two A16)
member digests predated the A16 re-emission at `ffb7ec426`, and
`test_harden.BASE_COMMIT` still named `ceef3c6f`.

## Source identity and environment

| | |
|---|---|
| repository | `/home/user/DEV/openssl-rs` |
| branch | `staging` |
| HEAD / **S** | `e37a68db3f61a6d85c7840873d612a9cbd3db89e` (`e37a68db3`) |
| tree before the run | **clean** (`git status --porcelain` empty) |
| toolchain | Python 3.14.10 (`/usr/bin/python3`) + git only; no `cargo`/`rustc`/court |
| memory | `free -g` → **46 GiB available** at start; Python-only workload |
| snapshot base | `/tmp/reemit-snaps-e37a68db3` (outside the repository; removed by the driver) |
| staging | `/tmp/openssl-rs-reemit-4b9p1006` (driver-owned; removed) |
| memory guard | repo wrapper `forensics/tools/memguard/memguard-wrapper.sh` (see §F — the installed `~/.cargo/bin` wrappers are **absent** in this environment) |

## A. Driver invocation and result

```sh
python3 forensics/tools/freeze_all.py --reemit \
    --identity e37a68db3f61a6d85c7840873d612a9cbd3db89e \
    --only A11 \
    --snapshot-base /tmp/reemit-snaps-e37a68db3
```

Observed (exit `0`):

```
freeze_all: reemit snapshot /tmp/reemit-snaps-e37a68db3/reemit-e37a68db3 at e37a68db3f61a6d85c7840873d612a9cbd3db89e
freeze_all: reemit A11 run1: .../evidence/a11/build_evidence.py --out .../run1 --source-commit e37a68db3... --freeze-population e37a68db3...
freeze_all: reemit A11 run2: .../evidence/a11/build_evidence.py --out .../run2 --source-commit e37a68db3... --freeze-population e37a68db3...
freeze_all: re-emission matrix (snapshots are read-only worktrees):
  A11     identity=e37a68db3  INSTALLED runs=[0, 0] deterministic=True
      changed   CONTROLS.json
      changed   DIFFERENTIAL.json
      changed   SCAN.json
```

`runs=[0,0]` with `deterministic=True` is the driver's own two-run byte
comparison inside the snapshot. Installed files before → after (sizes are
identical because the identity strings are the same length):

| file | before bytes → after | before sha256 → after |
|---|---:|---|
| `evidence/a11/CONTROLS.json` | 16,506 → 16,506 | `4e67fb32…` → `499fa428…` |
| `evidence/a11/DIFFERENTIAL.json` | 25,900 → 25,900 | `9a853eac…` → `7bed929b…` |
| `evidence/a11/SCAN.json` | 610,099 → 610,099 | `5b7b1e8a…` → `3d8db598…` |

Full after digests:

```
499fa428b9e22c88b4f4dd6b9f18dc2ba2f323a4bbc1f5628c437a61e46a6b37  evidence/a11/CONTROLS.json
7bed929b67ee866426ec15cf2726196db2aff911e04174ec560f67b66af1ba0d  evidence/a11/DIFFERENTIAL.json
3d8db5981f38066751e010d129c22f67c0e53b6c391a00db4164cbf102f9cf8d  evidence/a11/SCAN.json
```

No refusal. `--only A11` was accepted because the selection does not contain
A16 itself and A16 is already committed at `ffb7ec426`.

## B. Substance verification (not exit codes)

The installed `SCAN.json` declares
`sourceIdentity.baseCommit = population.frozenAtCandidate = e37a68db3…`,
`population.binding = FROZEN`, `population.files = members = 1288`, and the tool
identity `forensics/tools/harden.py` at `S` (`sha256 f05d7fe9…`, 54,477 B).

Verified with an independent script (not the tool's own accounting):

| check | result |
|---|---|
| every member digest against the **live working tree** | **1288 match, 0 mismatch, 0 missing** |
| every member digest against **`S`'s committed blobs** (`git cat-file --batch`, bytes and sha256) | **1288 match, 0 mismatch, 0 missing** |
| population path set vs `S`'s tree (`evidence/*.json` minus `evidence/a11/`) | **expected 1288 = got 1288**, 0 added, 0 removed |
| `harden.py scan --frozen evidence/a11/SCAN.json` | `code=PH_OK population=FROZEN files=1288 examined=1109 strictOk=1109 skippedSize=179 refused=0 newSinceRecord=0` (rc 0) |
| absolute repository path in emitted records (`/(home|tmp|Users|root|mnt|var|opt|srv|etc|usr)/`) | **0 hits** in each of SCAN, DIFFERENTIAL, CONTROLS; `/home/user/DEV` and `reemit-snaps` occur 0 times |

Member delta vs the committed (`5a62e28ee`) inventory: 1288 → 1288, **0 added, 0
removed, 3 digest-changed**, and the three are exactly the re-emitted A16
records:

| member | frozen before | frozen after | `S` blob |
|---|---|---|---|
| `evidence/a16/CONTROLS.json` | 152,219 B `ccfa6676…` | 152,164 B `ca6f5fb0…` | agrees |
| `evidence/a16/INVENTORY.json` | 288,391 B `28620c0b…` | 290,123 B `8173eef2…` | agrees |
| `evidence/a16/PROFILE.json` | `74da9e0e…` | `3d87020d…` | agrees |

No other member digest moved, so the re-emission changed identity and the three
stale A16 digests only — it did not absorb incidental working-tree drift.

## C. Pins and fixture advanced to `S`

`forensics/tools/freeze_all.py` — **A11 only**; A19/A20/B8/A16 untouched:

```diff
-        # Re-emitted deterministically at 5a62e28ee after A16; ...
-        observed_at="5a62e28ee31ba3b8a95ea19c1c02432471b2b807",
-        declared_pin="5a62e28ee31ba3b8a95ea19c1c02432471b2b807",
+        # Re-emitted deterministically at e37a68db3 ... after A16's
+        # location-independent re-emission at ffb7ec426 was committed ...
+        observed_at="e37a68db3f61a6d85c7840873d612a9cbd3db89e",
+        declared_pin="e37a68db3f61a6d85c7840873d612a9cbd3db89e",
```

The adjacent comment names `S`, the 1288-member population, and this receipt.

`forensics/tools/pin_manifest.json` — the A11 object only: `declared`/`full` →
`S`; `provenance` records 1288/1288 against `S`'s blobs and the working tree, the
3-member digest delta and the 0/0 add/remove; `reproduction` records the driver
runs `[0, 0]` and the `PH_OK` figures, citing this receipt. No other manifest
entry changed (diff is the A11 object only).

`forensics/tools/tests/test_harden.py` — the identity constant only (1 line);
every assertion is unchanged:

```diff
-BASE_COMMIT = "ceef3c6f33e2aee8b0fb8468b1c8599d95ea6fde"
+BASE_COMMIT = "e37a68db3f61a6d85c7840873d612a9cbd3db89e"
```

Strict pin guard, after the advance:

```
python3 forensics/tools/pin_resolvability.py --strict
pin_resolvability: resolved=10 missing=0 drift=0 manifest_problems=0   (rc=0)
  A11    e37a68db3f61a6d85c7840873d612a9cbd3db89e  RESOLVED  present   present  yes
```

## D. Named tests (actual counts; named modules only, no discovery)

One process per module (`python3 -m unittest forensics.tools.tests.<module>`),
each inside a kernel-enforced `systemd-run --user --scope` with
`MemoryMax=8G`, `MemorySwapMax=0` (see §F for why 8 GiB and not 4 GiB):

| module | ran | result |
|---|---:|---|
| `test_harden` | 69 | **OK** |
| `test_a11_identity` | 14 | OK |
| `test_sigstore_bundle` | 61 | OK (cgroup peak 6.50 GiB) |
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
| **total** | **433** | **0 failures, 0 errors** |

The pre-existing `test_harden` identity failures recorded in
`PHASE2-REEMISSION-FFB7EC426.md` §"Remaining failures" (3 failures from
`BASE_COMMIT = ceef3c6f` against records declaring `5a62e28ee`) are green:
`test_harden` is 69/69. No test was weakened or skipped.

**First attempt was contaminated, and is disclosed rather than hidden.** Running
the modules through the repo memguard wrapper (symlinked as `/tmp/mg/bin/python3`)
made `sys.executable` *the wrapper*, so the eight subprocess tests in
`test_sigstore_bundle` failed on `line 91: HOME: unbound variable` (the wrapper's
`${MEMGUARD_LOCK:-$HOME/...}` under `set -u`). That is a harness/environmental
difference (AGENTS.md §17), not a repository defect; those eight tests pass under
`/usr/bin/python3` with the same cgroup cap.

## E. Freshness and freeze pre-flight, before → after

`evidence_currency.py --freshness` — "before" on the clean tree at `S`
(pre-re-emission), "after" on the re-emitted working tree:

| classification | before | after |
|---|---:|---:|
| CURRENT | 0 | **3** |
| DRIFTED | 24 | 22 |
| OBSERVED_ON_OTHER_LINEAGE | 25 | 25 |
| NO_OBSERVATION | 1176 | 1176 |
| INCONSISTENT | 30 | 29 |
| records scanned | 1255 | 1255 |

The three **CURRENT at `S`** are the three `evidence/a11/` records. The tool
prints only the counts and the first ten `INCONSISTENT`, so the identification is
arithmetic and diff-anchored: this diff changes the declared identity of exactly
three records, and the counts move `DRIFTED −2`, `INCONSISTENT −1`, `CURRENT +3`
— the split those three previously occupied (`SCAN` was `INCONSISTENT`, the
other two `DRIFTED`). `evidence/a11/SCAN.json` is **gone from the
INCONSISTENT list** (the before list began with it; the after list begins with
`a12`).

Still listed (all pre-existing, none fabricated; unchanged in kind):

- `evidence/a16/INVENTORY.json` — `input-digest-conflict`, inherent to the
  record: its `population.superseded` history repeats the A16 record paths with
  historical digests, so `record_identity._derive_input_digests` sees
  self-conflicting pairs. Present before and after.
- `evidence/a19/EVENTS.json` — `input-digest-conflict`, pre-existing.
- `a12`, `a14`, `a18`, `a22`, … — `absent-at-observed` / `digest-mismatch-at-observed`
  on records whose producers are not present at the commit they name; 27
  remaining, unchanged by this task.

Freeze pre-flight (`freeze_all.py --commit e37a68db3… --dry-run`, rc 0), before
and after: 20 rows, **no MISMATCH** — `match` = A19, A20, B8, A16, A11;
`PRE_WORK_MARKER` = A15, A17, B2, B4, A13; `WITHHELD` = UNSAFE, TRACE, A5, A21,
A22, A26, CBOM, RENDER; `SKIP-DECISION` = A9, FRC. The **only** before → after
line that changed:

```diff
-  A11     pinned=5a62e28ee...  effective=5a62e28ee (observed_at) match
+  A11     pinned=e37a68db3...  effective=e37a68db3 (observed_at) match
```

## F. Memory envelope and the OOM events inside the enforced scopes

The host was never at risk: `available` was 45–46 GiB throughout, and every
compiling/scanning command ran under a kernel-enforced cgroup cap. Four
bounded experiments were killed by their own cap before the measured
requirement was known; each is recorded because §24.1 counts a cgroup OOM kill
as an incident, even when the cap did its job.

| # | command | cap | outcome | peak |
|---|---|---:|---|---:|
| 1 | `test_sigstore_bundle` (all 61) | 6 GiB | OOM-kill (`systemd[…] run-p155381-i150932.scope: The kernel OOM killer killed some processes in this unit`, 03:32:46) | not captured |
| 2 | `DeterminismAndRecords` class | 4 GiB | rc 137 after 1 test | not captured |
| 3 | `test_the_producer_is_deterministic_in_process` | 12 GiB | **OK** | **4,621,193,216 B = 4.30 GiB** |
| 4 | `test_sigstore_bundle` (all 61) | 8 GiB | **OK**, 58.3 s | **6,984,380,416 B = 6.50 GiB** |
| 5 | `evidence_currency --freshness` | 6 / 8 GiB | rc 137 both | not captured |
| 6 | `evidence_currency --freshness` | 24 GiB | **OK** | **10,553,618,432 B = 9.83 GiB** |
| 7 | `evidence_currency --freshness` (re-run) | 12 GiB | OK (reuse above the measured peak) | — |

Cause, measured rather than guessed: the A16 producer is run *in process* by
`test_the_producer_is_deterministic_in_process`, and each pass hashes the whole
2,275,645,166-byte evidence population; Python does not return those arenas to
the OS, so the test process retains ~4.3 GiB and the later subprocess tests add
~2.3 GiB in the same cgroup. `evidence_currency --freshness` parses every
record, peaking at 9.83 GiB.

Consequences, stated plainly:

- The campaign figure "4 GiB cap is enough for the Python suite" (§6.1 §24.4) does
  **not** hold for `test_sigstore_bundle` or `evidence_currency --freshness`.
  This receipt records the measured peaks; **amending §6.1 with them was not
  done here** because the brief bounds the diff to A11 records/pin/test/receipt.
  Recommended amendment, citing this receipt: `test_sigstore_bundle` 6.50 GiB at
  an 8 GiB cap; `evidence_currency --freshness` 9.83 GiB at 12 GiB.
- `~/.cargo/bin` does **not** contain the §26 wrappers in this environment
  (`cargo`, `rustc` are plain `rustup` symlinks; there is no `python3` wrapper).
  The repo wrapper was used directly for the re-emit and pin commands and its
  fail-closed behaviour was verified (`MEMGUARD_FLOOR=999999 python3 --version`
  → exit **97**, no execution). The module tests used bare `systemd-run --scope`
  with the same properties because the wrapper breaks `sys.executable` for
  subprocess-based tests. Installing the wrappers is an infrastructure action
  (it also rewrites the editor's systemd drop-in) and was **not** performed.
- Per §24.6, each incident should produce `evidence/incidents/<date>-<n>/RECEIPT.md`.
  That file was **not** created, because the brief bounds the diff to the A11
  records/pin/test/this receipt; the table above is the record of each incident
  (command, cap, outcome, peak, host reserve). The orchestrator should decide
  whether to promote it into `evidence/incidents/`.

## What remains outside the identity model (stated, not claimed)

The identity model covers records whose producer can be pinned to a commit and
re-emitted from that commit. It does not cover:

**Claim-first / unpinnable generators (11 of 20 rows).**
- `WITHHELD` — no pinned identity, so the run commit is never substituted:
  `UNSAFE`, `TRACE`, `A5`, `A21`, `A22`, `A26`, `CBOM`, `RENDER`.
- `PRE_WORK_MARKER` — abandoned lineage, resolvable only by SHA fetch, producer
  and record absent at the pin: `A15`, `A17`, `B2`, `B4`, `A13`. Their records
  are re-emitted in principle but their pins name a pre-work base.
- `SKIP-DECISION` — `A9` (D-6), `FRC` (D-1).
- Needs a real build: `A13`, `RENDER` (`artifacts/phase2/install/…`, atlas refresh).

**Global plan decisions with no in-tree writer** (`--dry-run` plan output):
D-2 `spec_guard`, D-3 `instrument_qualify`, D-4 `sarif_adapter`/`evidence_preservation`,
D-5 `protocol_audit`, D-7 `etp_claims`/`quarantine`/`binary_assurance`,
D-8 `location_fidelity`/`performance_admission`/`performance_classification`.

**Freshness residuals the model deliberately does not close:** 1176
`NO_OBSERVATION` (pre-work markers and records that declare no commit), 25
`OBSERVED_ON_OTHER_LINEAGE` (a record observed on a commit that is not an
ancestor of `HEAD`), 22 `DRIFTED` (a later input changed after the observation),
and 29 `INCONSISTENT`: 27 whose producer is absent (or whose digest mismatches)
at the commit they name (`a12`, `a14`, `a18`, `a22`, …) plus `a16/INVENTORY` and
`a19/EVENTS` (`input-digest-conflict`, inherent to their `superseded` history).
These are pre-existing and outside this task.

**CI.** No CI was run. There is no branch-aware FAST/BATCH/SEAL CI evidence in
this receipt, no Rust `cargo fmt`/`clippy`/`cargo test`, and no release build:
the brief forbids Rust builds and no Rust source changed. The identity model
itself has no CI enforcement item; the freeze pre-flight and
`pin_resolvability --strict` are the in-tree equivalents and both pass.

## Files changed

| path | change |
|---|---|
| `evidence/a11/CONTROLS.json` | driver-installed, `sourceIdentity.baseCommit` → `S` (16,506 B) |
| `evidence/a11/DIFFERENTIAL.json` | driver-installed, `sourceIdentity.baseCommit` → `S` (25,900 B) |
| `evidence/a11/SCAN.json` | driver-installed, identity + `frozenAtCandidate` → `S`, 3 A16 member digests re-read at `S` (610,099 B) |
| `forensics/tools/freeze_all.py` | A11 `observed_at`/`declared_pin` + comment → `S` |
| `forensics/tools/pin_manifest.json` | A11 `declared`/`full` + provenance/reproduction → `S` |
| `forensics/tools/tests/test_harden.py` | `BASE_COMMIT` → `S` (1 line) |
| `forensics/PHASE2-REEMISSION-E37A68DB3.md` | this receipt (new) |

`git diff --stat` (tracked): 6 files, 29 insertions(+), 26 deletions(-); plus
this untracked receipt. No producer, `docker/`, `docs/`, pre-work marker,
A19/A20/B8/A16 record or pin was edited; no Rust source changed.

## NOT_RUN

- Committing/pushing — the subagent does not commit or push.
- Full unittest discovery (AGENTS.md §24.3); only the 15 named modules ran, plus
  one focused `DeterminismAndRecords` class probe and the single-test measurement
  in §F.
- Rust `cargo fmt`/`clippy`/`cargo test` — no Rust source changed and no Rust
  toolchain permitted; no court container.
- Any `--reemit` other than the single `--only A11` pass.
- Amending §6.1 with the measured Python-suite peaks (§F) — outside the brief's
  diff bound; recommended, with the numbers, for a follow-up commit.
- Creating `evidence/incidents/<date>-<n>/RECEIPT.md` for the four capped OOM
  events (§24.6) — outside the brief's diff bound; the events are tabulated in §F.
- Installing the `~/.cargo/bin` memguard wrappers (§26) — infrastructure action,
  out of scope; the repo wrapper was exercised directly instead.
- `docker/` — out of scope.

## Acceptance mapping

| requirement | observed |
|---|---|
| A11 re-emitted via the driver alone | `--reemit --identity S --only A11`, rc 0, `runs=[0,0]`, `deterministic=True` |
| 1288/1288 against `S` blobs | 1288 match, 0 mismatch, 0 missing (`git cat-file --batch`) |
| 1288/1288 against the installed tree | 1288 match, 0 mismatch, 0 missing |
| population verified | `FROZEN`, 1288 members, path set identical to `S`'s tree; 0 added / 0 removed / 3 digest-changed (the A16 records) |
| `harden.py scan --frozen` | `PH_OK … files=1288 examined=1109 strictOk=1109 skippedSize=179 refused=0 newSinceRecord=0` |
| no absolute path in emitted records | 0 path literals in SCAN, DIFFERENTIAL, CONTROLS |
| pin and fixture at `S` | `freeze_all.py`, `pin_manifest.json`, `test_harden.py`; `resolved=10 missing=0 drift=0` |
| suite green | 433 tests across 15 modules, 0 failures, 0 errors |
| remaining failures | none; the four capped OOM events are environment/ cap calibration (§F), not test failures |
| diff bounded | 3 A11 records + A11 pin + A11 manifest + 1 test constant + this receipt |
