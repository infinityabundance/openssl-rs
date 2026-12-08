# Phase-1 ordered re-emission (A19 → A20 → A21) at S = `918575ed1`

**Status:** the ordered phase-1 chain was executed through the enforcing snapshot
driver from a clean tree at `S`. The driver installed all three generators
deterministically (two byte-identical runs each); A19/A20 pins were advanced to
`S`; A21 has no identity field. No record was hand-edited. No commit, no push,
no branch change; no Rust build, no `docker/` file.

## Source identity

| | |
|---|---|
| repository | `/home/user/DEV/openssl-rs` |
| branch | `staging` |
| HEAD / **S** | `918575ed1a6e82406ccf68b0497ee4c7572409d6` (`918575ed1`) |
| tree before the run | **clean** (`git status --porcelain` empty) |
| toolchain | Python/git only (`/usr/bin/python3`, 3.14.10); no `cargo`/`rustc`/court |
| memory | `free -g` → **47 GiB available**; python-only workload |
| snapshot base | `/home/user/DEV/reemit-snaps-918575ed1` (outside the repository; removed) |
| staging | `/tmp/openssl-rs-reemit-*` (driver-owned; removed) |

## A. Driver invocation and output

Exact command:

```sh
python3 forensics/tools/freeze_all.py --reemit \
    --identity 918575ed1a6e82406ccf68b0497ee4c7572409d6 \
    --only A19,A20,A21 \
    --snapshot-base /home/user/DEV/reemit-snaps-918575ed1
```

Observed (exit `0`):

```
freeze_all: reemit snapshot /home/user/DEV/reemit-snaps-918575ed1/reemit-918575ed1 at 918575ed1a6e82406ccf68b0497ee4c7572409d6
freeze_all: reemit A19 run1: .../reemit-918575ed1/evidence/a19/build_evidence.py --out .../A19/run1 --source-commit 918575ed1a6e82406ccf68b0497ee4c7572409d6
freeze_all: reemit A19 run2: ... --out .../A19/run2 --source-commit 918575ed1a6e82406ccf68b0497ee4c7572409d6
freeze_all: reemit A20 run1: ... --out .../A20/run1 --source-commit 918575ed1a6e82406ccf68b0497ee4c7572409d6
freeze_all: reemit A20 run2: ... --out .../A20/run2 --source-commit 918575ed1a6e82406ccf68b0497ee4c7572409d6
freeze_all: reemit A21 run1: ... --out .../A21/run1 --source-commit 918575ed1a6e82406ccf68b0497ee4c7572409d6
freeze_all: reemit A21 run2: ... --out .../A21/run2 --source-commit 918575ed1a6e82406ccf68b0497ee4c7572409d6
freeze_all: re-emission matrix (snapshots are read-only worktrees):
  A19     identity=918575ed1  INSTALLED runs=[0, 0] deterministic=True
      changed   CONTROLS.json
      changed   EVENTS.json
      changed   PROPAGATION.json
      changed   STATUS.json
  A20     identity=918575ed1  INSTALLED runs=[0, 0] deterministic=True
      unchanged CONTROLS.json
      changed   DECISION.json
      changed   POLICY-PIN.json
      unchanged POLICY.json
  A21     identity=918575ed1  INSTALLED runs=[0, 0] deterministic=True
      unchanged CONTROLS.json
      changed   RECONSTRUCTION.json
      changed   SUMMARY.envelope.json
      changed   SUMMARY.json
```

The driver refused nothing: the identity resolved and is an ancestor of `HEAD`,
the tracked tree was clean outside `evidence/{a19,a20,a21}/`, and no producer
refused (the historical `ETP0-CLM-032` drift was already repaired and A19's
`real_specs` ran).

### Installed files, sizes and deltas

| file | before | after | delta | changed leaves |
|---|---:|---:|---:|---|
| `evidence/a19/CONTROLS.json` | 6,377 | 6,408 | +31 | `candidate.baseCommit`, `candidate.baseCommitShort` |
| `evidence/a19/EVENTS.json` | 807,811 | 807,886 | +75 | identity fields + log envelope `payload`/`sig` (digest-bound) |
| `evidence/a19/PROPAGATION.json` | 41,886 | 41,948 | +62 | `candidate.*`, `sourceIdentity.baseCommit`; `dependents` unchanged |
| `evidence/a19/STATUS.json` | 14,238 | 14,269 | +31 | `candidate.baseCommit`, `candidate.baseCommitShort` |
| `evidence/a20/DECISION.json` | 8,001 | 8,032 | +31 | `candidate.commit`, A19 `recordSha256`, `pinDigest` |
| `evidence/a20/POLICY-PIN.json` | 668 | 699 | +31 | `candidate.commit` |
| `evidence/a21/RECONSTRUCTION.json` | 4,652 | 4,652 | 0 | `decisionDigest`, four `sourceDigest`/`sha256` pairs, `summaryDigest` |
| `evidence/a21/SUMMARY.envelope.json` | 4,914 | 4,914 | 0 | DSSE `payload` |
| `evidence/a21/SUMMARY.json` | 3,568 | 3,568 | 0 | `decisionDigest`, four `sourceDigest`/`sha256` pairs |

`git diff --stat` is 9 record files, `35 insertions(+), 35 deletions(-)`; no file
was added or removed, and `CONTROLS.json`/`POLICY.json` were reported unchanged.

## B. Pins advanced to `S` (evidence metadata naming the candidate)

`forensics/tools/freeze_all.py` — A19 and A20 only:

```diff
-        observed_at="157ffc0cd",
-        declared_pin="157ffc0cd",
+        observed_at="918575ed1a6e82406ccf68b0497ee4c7572409d6",
+        declared_pin="918575ed1a6e82406ccf68b0497ee4c7572409d6",
...
-        observed_at="157ffc0cd",
-        declared_pin="157ffc0cd",
+        observed_at="918575ed1a6e82406ccf68b0497ee4c7572409d6",
+        declared_pin="918575ed1a6e82406ccf68b0497ee4c7572409d6",
```

The full SHA is used because the driver passed the full `--identity`, so the
re-emitted records themselves carry the full SHA
(`candidate.baseCommit` / `candidate.commit`). The registry, the manifest and
the records therefore agree exactly.

`forensics/tools/pin_manifest.json` — A19/A20 `declared` and `full` →
`918575ed1a6e82406ccf68b0497ee4c7572409d6`, with provenance/reproduction naming
this receipt.

**B8:** observed records `evidence/b8/{ENFORCEMENT,PENDING,SCHEMA}.json` declare
`baseCommit = c6de127b3d1f2109c1eeb69f656ba27846be039f` (not `S`), so its pin was
**not** advanced: it remains `4c5bc67fa`. This is the already-recorded
pin/record split; no inconsistency was introduced. **A21** carries no identity
field and has no pin (withheld), so none was added.

## C. Integrity checks

```
A21 SUMMARY.decisionDigest      = 8357c448e9f5b669fb2c9870852e22761540b4ac906ca2ee6fd9ffb87fc6f7d9
sha256(evidence/a20/DECISION.json) = 8357c448e9f5b669fb2c9870852e22761540b4ac906ca2ee6fd9ffb87fc6f7d9   MATCH
```

```
python3 forensics/tools/corrections.py propagate --log evidence/a19/EVENTS.json
propagate: code=CR_OK dependents=14 invalidated=14 valid=0 supersededDigests=15   (rc=0)
```

`evidence/a19/PROPAGATION.json`: `codes = []` (CR_OK), `summary.dependents = 14`,
`invalidated=14 stale=0 spurious=0`; `candidate.baseCommit` and
`sourceIdentity.baseCommit` are `S`; the `dependents` array is byte-for-byte the
committed set.

A20 `DECISION.json` has 8 obligations; every `source.record` digest matches live
bytes at the installed tree (8/8 distinct sources):

| obligation | source | digest |
|---|---|---|
| A05.populations-admitted | `evidence/a5/ADMISSION.json` | `333141b2…` OK |
| A06.suppression-member-identities | `evidence/a6/SUPPRESSIONS.json` | `236dc220…` OK |
| A07.delta-resolution-conditions | `evidence/a7/DELTA.json` | `0444a879…` OK |
| A12.independent-attestation | `evidence/a12/VERIFICATION.json` | `7cbdcdae…` OK |
| A14.release-authorised | `evidence/a14/AUTHORISATION.json` | `1c1ca4fb…` OK |
| A15.release-threshold-met | `evidence/a15/EVALUATION.json` | `24e9ed02…` OK |
| A17.forward-freeze-closed | `evidence/a17/STATUS.json` | `d439297c…` OK |
| A19.retraction-propagated | `evidence/a19/PROPAGATION.json` | `582eb518…` OK |

## D. Freshness, pre-flight and strict guard

`python3 forensics/tools/evidence_currency.py --freshness` — "before" measured
in a pristine detached worktree at `S` (`tree=clean`), "after" in the working
tree:

| classification | before | after |
|---|---:|---:|
| CURRENT | **0** | **3** |
| DRIFTED | 25 | 22 |
| OBSERVED_ON_OTHER_LINEAGE | 25 | 25 |
| NO_OBSERVATION | 1176 | 1176 |
| INCONSISTENT | 29 | 29 |
| records scanned | 1255 | 1255 |
| records with an observation | 79 | 79 |

The three records **CURRENT at `918575ed1`**:

```
CURRENT  evidence/a19/PROPAGATION.json  [observed_at=918575ed1 via sourceIdentity.baseCommit]
CURRENT  evidence/a20/DECISION.json     [observed_at=918575ed1 via candidate.commit]
CURRENT  evidence/a20/POLICY-PIN.json   [observed_at=918575ed1 via candidate.commit]
```

Unchanged and pre-existing: `evidence/a19/EVENTS.json` remains `INCONSISTENT`
with reason `input-digest-conflict` (the corrections log records both the old and
new digest of one artifact; inherent to the record, before and after);
`evidence/a19/{CONTROLS,STATUS}.json`, `evidence/a20/{POLICY,CONTROLS}.json` and
all `evidence/a21/*.json` remain `NO_OBSERVATION` (the reader maps
`candidate.commit`/`sourceIdentity.baseCommit`, not `candidate.baseCommit`, and
A21's schema has no identity field). `evidence/a16/INVENTORY.json` now reports
`changed=evidence/a19/{CONTROLS,EVENTS,PROPAGATION}.json` — downstream staleness
for phase 2, not a phase-1 failure.

Freeze pre-flight (`freeze_all.py --commit 918575ed1a6e… --dry-run`) — before
(committed registry) / after (advanced pins):

| generator | before effective | after effective | status |
|---|---|---|---|
| A19 | `157ffc0cd` | `918575ed1` | match |
| A20 | `157ffc0cd` | `918575ed1` | match |
| B8 | `4c5bc67fa` | `4c5bc67fa` | match |
| A16 | `e946294ff` | `e946294ff` | match |
| A11 | `ceef3c6f3` | `ceef3c6f3` | match |

Counts are unchanged: `match=5`, `PRE_WORK_MARKER=5`, `WITHHELD=8`,
`SKIP-DECISION=2` (20 registry rows), exit `0`.

Strict pin guard:

```
python3 forensics/tools/pin_resolvability.py --strict
pin_resolvability: resolved=10 missing=0 drift=0 manifest_problems=0   (rc=0)
```

## E. Named tests (actual counts; no discovery)

| module | result |
|---|---|
| `test_corrections` | 58 ran, **0 failed** |
| `test_policy_engine` | 40 ran, **2 failed** |
| `test_verification_summary` | 42 ran, **0 failed** |
| `test_a19_pin` | 5 ran, **0 failed** |
| `test_a19_identity` | 9 ran, **0 failed** |
| `test_a20_identity` | 8 ran, **0 failed** |
| `test_a21_identity` | 12 ran, **2 failed** |
| `test_freeze_reemit` | 9 ran, **0 failed** |
| `test_freeze_all` | 10 ran, **0 failed** |
| `test_freeze_observed_at` | 14 ran, **0 failed** |
| `test_freeze_order` | 11 ran, **2 failed** |
| `test_freeze_snapshot` | 18 ran, **0 failed** |
| `test_pin_resolvability` | 17 ran, **0 failed** |
| `test_evidence_currency` | 5 ran, **0 failed** |
| `test_record_identity` | 17 ran, **0 failed** |
| **total** | **275 ran, 6 failed** |

### Remaining failures (named, classified)

All six are **expected identity/fixture consequences of executing phase 1**, not
producer or safety defects, and **not** A16/A11 downstream staleness:

1. `test_policy_engine.Determinism.test_the_committed_decision_matches_a_live_evaluation`
   and `test_policy_engine.RealPolicy.test_the_pin_records_the_policy_and_verifies`
   — the module hardcodes `BASE_COMMIT = "157ffc0cd"`; the committed DECISION now
   records `S`, so a live evaluation at the old constant cannot equal it. This is
   the same stale-fixture class advanced in commit `8354cf346` and §D of the
   prior receipt; it needs a one-line constant advance to
   `918575ed1a6e82406ccf68b0497ee4c7572409d6`. **Not edited here** (diff bound is
   records/pins/receipt).
2. `test_a21_identity.IdentityGate.test_a_different_identity_is_refused` and
   `test_a21_identity.MainPath.test_a_mismatched_flag_is_refused_before_writing`
   — the fixtures assert `HEAD != decision.candidate.commit` and pass `HEAD` as
   the "different" identity. A20 was re-emitted **at HEAD**, so the two are now
   equal and the "different" identity is correctly accepted. The fixtures must
   use a distinct commit (e.g. `0`×40 or `S^`). Expected; no product defect.
3. `test_freeze_order.RealRegistry.test_derivation_edges_are_topological` and
   `test_freeze_order.RealRegistry.test_every_unclassified_cross_generator_edge_is_exempt`
   — with A21's `decisionDigest` now equal to `sha256(a20/DECISION.json)`, the
   graph contains the real edge `evidence/a21/SUMMARY.json →
   evidence/a20/DECISION.json`. The order is correct (`A20` precedes `A21`), but
   the edge is classified `unclassified`, and this test requires every
   unclassified cross-generator edge to be named in `EXEMPT_EDGES`. A one-entry
   exemption is required. Expected consequence of the first *matching* A21
   record; not a safety defect.

No A16/A11 named test failed. A16/A11 re-emission is **`NOT_RUN`** (phase 2);
downstream staleness is visible only as the A16 freshness note above and is not
claimed green.

## F. Exact phase-2 command (A16 then A11)

Phase 2 must run at `S1`, the commit that carries these phase-1 records, because
A16/A11 read upstream records from the candidate commit's blobs and cannot see
an uncommitted re-emission. The orchestrator commits first; this subagent does
not.

```sh
S1=$(git rev-parse HEAD)      # commit carrying the phase-1 records
git status --porcelain        # must be empty outside the declared outputs

python3 forensics/tools/freeze_all.py --reemit \
    --identity "$S1" \
    --only A16,A11 \
    --snapshot-base /home/user/DEV/reemit-snaps-S1
```

Advance the A16/A11 pins (`observed_at`/`declared_pin`, manifest) to `S1` after
that install; `--reemit` itself does not consult the declared pins.

## Files changed (working tree)

| path | change |
|---|---|
| `evidence/a19/CONTROLS.json` | driver-installed, +31 B |
| `evidence/a19/EVENTS.json` | driver-installed, +75 B |
| `evidence/a19/PROPAGATION.json` | driver-installed, +62 B |
| `evidence/a19/STATUS.json` | driver-installed, +31 B |
| `evidence/a20/DECISION.json` | driver-installed, +31 B |
| `evidence/a20/POLICY-PIN.json` | driver-installed, +31 B |
| `evidence/a21/RECONSTRUCTION.json` | driver-installed, 0 B |
| `evidence/a21/SUMMARY.envelope.json` | driver-installed, 0 B |
| `evidence/a21/SUMMARY.json` | driver-installed, 0 B |
| `forensics/tools/freeze_all.py` | A19/A20 pins + comments |
| `forensics/tools/pin_manifest.json` | A19/A20 declared/full + provenance |
| `forensics/A19-A20-A21-REEMISSION-918575ED1.md` | this receipt |

`git diff --stat`: 11 files, `52 insertions(+), 51 deletions(-)`. No producer,
test, `docker/`, `docs/` or pre-work-marker file was edited; no record was
hand-written.

## Cleanup verification

- `git worktree list` → only `/home/user/DEV/openssl-rs 918575ed1 [staging]`;
  the driver's snapshot and the temporary measurement worktree are gone.
- `/home/user/DEV/reemit-snaps-918575ed1` removed; `/tmp/openssl-rs-reemit-*`
  absent.
- No commit, no push, no branch change.

## NOT_RUN

- A16/A11 re-emission and their pin advance (phase 2; exact command in §F).
- A21 pin advance (there is no identity field and no declared pin).
- B8 pin advance (records declare `c6de127b3`, not `S`; deliberately unchanged).
- Full unittest discovery (AGENTS.md §24.3); only the 15 named modules ran.
- Rust `cargo fmt`/`clippy`/`cargo test` — no Rust source changed and no Rust
  toolchain permitted.
- The three test-fixture advances named in §E (outside this task's diff bound).

## Acceptance mapping

| requirement | observed |
|---|---|
| re-emission via the driver from a clean tree at `S` | §A, exit `0`, `runs=[0,0]` each |
| no manual record edits | records installed by `freeze_all.py --reemit` only |
| A21 digest == live A20 DECISION | `8357c448…` == `8357c448…` |
| A19 propagation `CR_OK`, 14 dependents | CLI + record `codes=[]`, `dependents=14` |
| pins advanced where applicable; strict green | §B/§D, `resolved=10 missing=0 drift=0 manifest_problems=0` |
| remaining failures named honestly | §E, six named; A16/A11 not claimed green |
| diff bounded to records/pins/receipt | §Files changed; no `docker/`, producer or test edits |
