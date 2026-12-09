# Phase-2 ordered re-emission (B8 → A16 → A11) at S = `5a62e28ee`

**Status:** the ordered phase-2 chain was executed through the enforcing snapshot
driver from a clean tree at `S`. All three selected generators ran twice
byte-identically and were installed (`runs=[0,0]`). B8 and A11 are fully
consistent with the working tree; A16 is genuinely re-frozen at `S` (1285
members, every digest read from `S`'s committed blobs, 1285/1285 match) **but
three B8 members differ from the working tree** because B8 was re-emitted in the
same *uncommitted* pass. No record was hand-edited. No commit, no push, no
branch change; no Rust build, no `docker/` file.

This receipt names that residual precisely (§F): it is the same one-pass
producer-chain effect the plan already warns about — A16 binds member digests to
the declared commit's **blobs** while A11 hashes the **working tree**, so a
single uncommitted pass cannot make both agree with one commit identity.

## Source identity and environment

| | |
|---|---|
| repository | `/home/user/DEV/openssl-rs` |
| branch | `staging` |
| HEAD / **S** | `5a62e28ee31ba3b8a95ea19c1c02432471b2b807` (`5a62e28ee`) |
| tree before the run | **clean** (`git status --porcelain` empty, no untracked) |
| toolchain | Python/git only (`/usr/bin/python3`, 3.14.10); no `cargo`/`rustc`/court |
| memory | `free -g` → **47 GiB available**; Python-only workload, no §6.1/§24.4 cap needed |
| snapshot base | `/home/user/DEV/reemit-snaps-5a62e28ee` (outside the repository; removed by the driver) |
| staging | `/tmp/openssl-rs-reemit-*` (driver-owned; removed) |

## A. Driver invocation and per-generator results

Exact command (the `--only` order is topological over `requires`; the driver
renders `--freeze-population {commit}` for A16/A11 itself, so no extra producer
argument was needed):

```sh
python3 forensics/tools/freeze_all.py --reemit \
    --identity 5a62e28ee31ba3b8a95ea19c1c02432471b2b807 \
    --only B8,A16,A11 \
    --snapshot-base /home/user/DEV/reemit-snaps-5a62e28ee
```

Observed (exit `0`; verbatim matrix):

```
freeze_all: re-emit B8 run1/run2 ... --source-commit 5a62e28ee31ba3b8a95ea19c1c02432471b2b807
freeze_all: re-emit A16 run1/run2 ... --source-commit <S> --freeze-population <S>
freeze_all: re-emit A11 run1/run2 ... --source-commit <S> --freeze-population <S>
  B8      identity=5a62e28ee  INSTALLED runs=[0, 0] deterministic=True
      unchanged CONTROLS.json
      changed   ENFORCEMENT.json
      changed   PENDING.json
      changed   SCHEMA.json
  A16     identity=5a62e28ee  INSTALLED runs=[0, 0] deterministic=True
      changed   CONTROLS.json
      changed   INVENTORY.json
      changed   PROFILE.json
  A11     identity=5a62e28ee  INSTALLED runs=[0, 0] deterministic=True
      changed   CONTROLS.json
      changed   DIFFERENTIAL.json
      changed   SCAN.json
```

| generator | rc | deterministic | installed files | before (HEAD) → after (bytes) | delta |
|---|---|---:|---|---|---:|
| B8 | 0 | yes (`[0,0]`) | `ENFORCEMENT.json`, `PENDING.json`, `SCHEMA.json` (1 line each); `CONTROLS.json` unchanged | 5,536→5,536 · 2,900→2,900 · 1,061→1,061 | 0 |
| A16 | 0 | yes (`[0,0]`) | `CONTROLS.json`, `INVENTORY.json`, `PROFILE.json` | 152,186→152,219 · 286,955→288,391 · 7,391→7,391 | +33 / +1,436 / 0 |
| A11 | 0 | yes (`[0,0]`) | `CONTROLS.json`, `DIFFERENTIAL.json`, `SCAN.json` | 16,506→16,506 · 25,900→25,900 · 608,762→610,099 | 0 / 0 / +1,337 |

No refusal was observed; the driver installed everything, so the "A16 refuses
despite the re-freeze" contingency did not arise.

### Identities written

| record | field | value |
|---|---|---|
| `evidence/b8/{ENFORCEMENT,PENDING,SCHEMA}.json` | `baseCommit` | `5a62e28ee31ba3b8a95ea19c1c02432471b2b807` |
| `evidence/a16/INVENTORY.json` | `sourceIdentity.baseCommit`, `population.frozenAtCandidate` | `5a62e28ee…` (both) |
| `evidence/a11/SCAN.json` | `sourceIdentity.baseCommit`, `population.frozenAtCandidate` | `5a62e28ee…` (both) |

## B. Substance verification (not exit codes)

### A16 population refresh — genuine, but three B8 members are same-pass

- **Refresh:** 1282 → **1285** members; **3 added**
  (`evidence/release-split/runs/{first,second,witnesses-147b7b72}.json`),
  **0 removed**, **19 digest-changed** (a19×4, a20×2, a21×3, a23, a5×2, b0,
  b8×3, etp-t4, etp, performance-frontier — the drift set relative to
  `983d1ef20`).
- **Against `S`'s committed blobs:** recomputing every member digest with
  `git cat-file blob S:path` gives **1285/1285 match**, 0 missing, 0 size
  mismatch. The freeze is genuine and bound to `S`; no fabricated digest.
- **Against the live working tree:** **1282/1285 match**. The only three
  exceptions are `evidence/b8/{ENFORCEMENT,PENDING,SCHEMA}.json`: A16 froze
  their `S`-blob digests (`124bb949…`, `c5379c91…`, `5ed6f323…`, the
  `c6de127b3`-based committed bytes), while the working tree now holds the
  B8 re-emission (`f290985a…`, `544c80f3…`, `761e2042…`, `baseCommit = S`).

**Mechanism (why):** A16's producer reads every member digest from
`source_commit`'s **blobs** (`_blob_reader(S)` → `git cat-file blob S:path`),
never the working tree, by design ("an uncommitted edit to a member cannot be
absorbed"). The driver overlays B8 into the snapshot's working tree, but A16
does not read that overlay; it reads `S`'s committed blob, which still has the
previous B8. So B8 re-emitted in the **same uncommitted pass** is invisible to
A16. The plan anticipates exactly this: *"A16 and A11 read the candidate
commit's blobs, so the upstream re-emission must be committed as `S1` before
they run"* (`docs/RE-FREEZE-PLAN.md`).

### A11 scan — fully consistent with the working tree

- `python3 forensics/tools/harden.py scan --frozen evidence/a11/SCAN.json` →
  `code=PH_OK population=FROZEN glob=evidence/*.json files=1288 examined=1109
  strictOk=1109 skippedSize=179 refused=0 newSinceRecord=0` (rc `0`).
- Recomputing every member digest from the live working tree:
  **1288/1288 match**; `results` and `population.members` agree (0 digest
  differences). A11 grew 1285 → 1288 (= A16's 1285 + A16's three own records);
  it excludes its own records. A11 hashes the working tree (including the
  same-pass A16/B8 overlay), so it is consistent with the final tree.

### A21 / A19 unchanged and still consistent

- A21 `decisionDigest` = `8357c448e9f5b669fb2c9870852e22761540b4ac906ca2ee6fd9ffb87fc6f7d9`
  in both `SUMMARY.json` and `RECONSTRUCTION.json`; equals
  `sha256(evidence/a20/DECISION.json)` → **MATCH** (A20 was not re-emitted
  here).
- `python3 forensics/tools/corrections.py propagate --log evidence/a19/EVENTS.json`
  → `propagate: code=CR_OK dependents=14 invalidated=14 valid=0
  supersededDigests=15` (rc `0`); `PROPAGATION.json` `codes=[]`,
  `summary={dependents:14, invalidated:14, stale:0, spurious:0}`.

## C. Pins advanced to `S` (task D)

`forensics/tools/freeze_all.py` — **B8, A16, A11 only**; A19/A20 untouched:

```diff
- B8   observed_at/declared_pin = "4c5bc67fa"
+ B8   observed_at/declared_pin = "5a62e28ee31ba3b8a95ea19c1c02432471b2b807"
- A16  observed_at/declared_pin = "e946294ff0950d704852d06e79abd2d2bf30d60a"
+ A16  observed_at/declared_pin = "5a62e28ee31ba3b8a95ea19c1c02432471b2b807"
- A11  observed_at/declared_pin = "ceef3c6f33e2aee8b0fb8468b1c8599d95ea6fde"
+ A11  observed_at/declared_pin = "5a62e28ee31ba3b8a95ea19c1c02432471b2b807"
```

`forensics/tools/pin_manifest.json` — B8/A16/A11 `declared`/`full` → `S`, with
`provenance`/`reproduction` updated to name this receipt. **A19/A20 remain
`918575ed1a6e82406ccf68b0497ee4c7572409d6`** (not changed). The full SHA is used
because each record carries the full `S`.

Strict pin guard (before and after identical):

```
python3 forensics/tools/pin_resolvability.py --strict
pin_resolvability: resolved=10 missing=0 drift=0 manifest_problems=0   (rc=0)
```

## D. Freshness and freeze pre-flight, before → after

`python3 forensics/tools/evidence_currency.py --freshness` — "before" measured on
the clean tree at `S`, "after" on the working tree (`tree=dirty`):

| classification | before | after |
|---|---:|---:|
| CURRENT | 0 | **7** |
| DRIFTED | 25 | 17 |
| OBSERVED_ON_OTHER_LINEAGE | 25 | 25 |
| NO_OBSERVATION | 1176 | 1176 |
| INCONSISTENT | 29 | 30 |
| records scanned | 1255 | 1255 |
| records with an observation | 79 | 79 |

The seven records **CURRENT at `S`** (`--freshness --list`):

```
CURRENT  evidence/a11/CONTROLS.json      [observed_at=5a62e28ee via sourceIdentity.baseCommit]
CURRENT  evidence/a11/DIFFERENTIAL.json  [observed_at=5a62e28ee via sourceIdentity.baseCommit]
CURRENT  evidence/a16/CONTROLS.json      [observed_at=5a62e28ee via sourceIdentity.baseCommit]
CURRENT  evidence/a16/PROFILE.json       [observed_at=5a62e28ee via sourceIdentity.baseCommit]
CURRENT  evidence/b8/ENFORCEMENT.json    [observed_at=5a62e28ee via baseCommit]
CURRENT  evidence/b8/PENDING.json        [observed_at=5a62e28ee via baseCommit]
CURRENT  evidence/b8/SCHEMA.json         [observed_at=5a62e28ee via baseCommit]
```

**Not** CURRENT, and each is the same-pass coupling (§F):

```
INCONSISTENT evidence/a16/INVENTORY.json | observed_at=5a62e28ee | input-digest-conflict
INCONSISTENT evidence/a11/SCAN.json      | observed_at=5a62e28ee | evidence/a16/CONTROLS.json (digest-mismatch-at-observed)
```

`a16/INVENTORY` is checked against the working tree and its frozen B8 digests are
`S`-blob digests (the working tree B8 moved in this pass). `a11/SCAN` is checked
at `S` and its frozen `a16/CONTROLS` digest is the **working-tree** (re-emitted)
digest, which differs from `S`'s committed blob for `a16/CONTROLS`. Both are the
same one-pass effect in opposite directions; neither is a fabricated value, and
both were already flagged at HEAD (`a16` was `input-digest-conflict`; the A11
record pointed at a stale base). `a19/EVENTS.json` remains `INCONSISTENT`
(`input-digest-conflict`, pre-existing, before and after).

Freeze pre-flight (`freeze_all.py --commit 5a62e28ee31ba… --dry-run`) —
counts unchanged, B8/A16/A11 effective identity advanced:

| generator | before effective | after effective | status |
|---|---|---|---|
| B8 | `4c5bc67fa` | `5a62e28ee` | match |
| A16 | `e946294ff` | `5a62e28ee` | match |
| A11 | `ceef3c6f3` | `5a62e28ee` | match |
| A19 | `918575ed1` | `918575ed1` | match |
| A20 | `918575ed1` | `918575ed1` | match |

`match=5, PRE_WORK_MARKER=5, WITHHELD=8, SKIP-DECISION=2` (20 registry rows), exit `0`.

## E. Named tests (actual counts; named modules only, no discovery)

One process per module. "after" = working tree; "HEAD baseline" = a clean
detached worktree at `S` (the pre-change state), run for the two modules that are
red so the comparison is measured, not assumed.

| module | ran | failed | errors | after |
|---|---:|---:|---:|---|
| `test_sigstore_bundle` | 60 | 6 | 2 | **8 issues** (HEAD baseline: 6F+2E, same names) |
| `test_harden` | 69 | 4 | 0 | **4 issues** (HEAD baseline: 5F+1E) |
| `test_verification_summary` | 42 | 0 | 0 | OK |
| `test_corrections` | 58 | 0 | 0 | OK |
| `test_policy_engine` | 40 | 0 | 0 | OK |
| `test_freeze_order` | 12 | 0 | 0 | OK |
| `test_freeze_reemit` | 9 | 0 | 0 | OK |
| `test_freeze_all` | 10 | 0 | 0 | OK |
| `test_freeze_observed_at` | 14 | 0 | 0 | OK |
| `test_freeze_snapshot` | 18 | 0 | 0 | OK |
| `test_pin_resolvability` | 17 | 0 | 0 | OK |
| `test_evidence_currency` | 5 | 0 | 0 | OK |
| `test_record_identity` | 17 | 0 | 0 | OK |
| `test_continuous_enforcement` | 43 | 0 | 0 | OK |
| `test_b8_identity` | 5 | 0 | 0 | OK |
| `test_a16_identity` | 10 | 0 | 0 | OK |
| `test_a11_identity` | 14 | 0 | 0 | OK |
| `test_a21_identity` | 12 | 0 | 0 | OK |
| **total** | **455** | **10** | **2** | 12 issues, all pre-existing |

**No new failure was introduced.** Every failing test name after this run also
failed at HEAD; two pre-existing HEAD failures were *resolved*
(`test_harden.test_the_frozen_record_reproduces_at_head` and
`test_harden.test_the_frozen_scan_reports_growth_at_the_frozen_count`), because
A11 now declares `S = HEAD`.

### Remaining failures (named, with the assertion, classified **pre-existing / expected**)

`test_harden` — 4, all the stale hardcoded constant `BASE_COMMIT = ceef3c6f…`
(A11 now declares `S`); identity consequence, **not** a producer defect:

1. `Evidence.test_the_producer_is_deterministic_and_matches_the_committed_bytes`
   — `AssertionError: 1 != 0 : a11: --source-commit ceef3c6f… resolves to
   ceef3c6f…, but the checked-out working tree is 5a62e28ee…`.
2. `Evidence.test_the_source_identity_is_supplied_not_read_live` (×3:
   scan/differential/controls) — `AssertionError: '5a62e28ee…' != 'ceef3c6f…'`.

`test_sigstore_bundle` — 8, all pre-existing. Five are the stale
`FULL_COMMIT = e946294ff…` constant (A16 now declares `S`); three are the
A16↔B8 same-pass population drift of §B:

3. `DeterminismAndRecords.test_every_record_parses_and_is_bound` —
   `'5a62e28ee…' != 'e946294ff…' : INVENTORY.json`.
4. `DeterminismAndRecords.test_the_producer_is_deterministic_in_process` (ERROR)
   — `build(e946294ff…)` re-derives against `e946294ff`'s blobs and refuses the
   drifts.
5. `DeterminismAndRecords.test_two_runs_are_byte_identical_and_match_committed`
   — `a16: the executed forensics/tools/sigstore_bundle.py differs from the tool
   at e946294ff…`.
6. `FrozenPopulation.test_the_population_is_bound_to_a_declared_candidate` —
   `'5a62e28ee…' != 'e946294ff…'` (`frozenAtCandidate`).
7. `FrozenPopulation.test_the_frozen_population_is_the_candidate_population` —
   member path list for `candidate_population(e946294ff…)` differs from the
   live (1285-member) population.
8. `FrozenPopulation.test_the_frozen_population_reproduces_at_this_tree` (ERROR)
   — `sb.verify_population(self.members)` against the **working tree**:
   `PH_REFUSED_POPULATION_DRIFT: changed evidence/b8/ENFORCEMENT.json:
   f290985a… != declared 124bb949…` — the same-pass B8 coupling.
9. `CommandLine.test_inventory_prints_zero_and_not_run` — same B8
   `PH_REFUSED_POPULATION_DRIFT`.
10. `FrozenPopulation.test_the_inventory_command_reports_growth_separately` —
    same B8 `PH_REFUSED_POPULATION_DRIFT`.

The five stale-constant failures (#3–#7) need a one-constant fixture advance
(`FULL_COMMIT`/`BASE_COMMIT` → `S`), exactly like the phase-1 repair in
`forensics/A19-A20-A21-FIXTURE-REPAIR-FDB23C17C.md`; they are **outside this
task's diff bound** (records/pins/receipt). The three B8-drift failures
(#8–#10) are closed by the corrective phase in §F — committing the B8-carrying
tree and re-emitting A16/A11 there makes A16's frozen B8 equal the working tree.

## F. What is still outside the identity model (the residual, and how to close it)

**The finding:** one `--reemit` pass that includes an upstream generator and a
downstream blob-bound freezer cannot make the whole chain agree with a single
commit identity. Concretely:

- **A16 reads `S`'s committed blobs** (`_blob_reader(S)`), so it froze the
  *pre-re-emission* B8 while the working tree holds the *new* B8 → A16 matches
  `S` (1285/1285) but **not** the working tree for 3 B8 members.
- **A11 reads the working tree**, so it froze the *new* A16 (and B8) while `S`'s
  blobs still hold the *old* A16 → A11 matches the working tree (1288/1288) but
  its `a16/CONTROLS` input digest is **not** the digest at `S`.

The plan already requires the separation this pass collapsed: *"the upstream
re-emission must be committed as `S1` before they [A16/A11] run."* The clean
sequencing is phase-per-commit, which a no-commit subagent cannot perform. The
corrective for the orchestrator, from the tree this receipt describes:

```sh
# 1. Commit the B8/A16/A11 records + pins from this pass as S2.
#    (B8 is now at S; A16/A11 are at S but A16 froze S's B8.)
S2=$(git rev-parse HEAD)
# 2. Re-emit the terminal freezers at S2, so A16 freezes S2's (re-emitted) B8
#    and A11 hashes S2's tree; both then agree with the commit.
python3 forensics/tools/freeze_all.py --reemit --identity "$S2" --only A16,A11
# 3. Advance the A16/A11 pins to S2 (freeze_all.py observed_at/declared_pin,
#    pin_manifest.json), then advance the FULL_COMMIT/BASE_COMMIT test fixtures.
```

If the orchestrator instead wants a *single* consistent commit without a second
pass, the alternative is to commit B8 alone first (as `S1`), then run
`--only A16,A11 --identity "$S1"` — that is the plan's own phase-2 shape and
would make A16 1285/1285 and A11 1288/1288 against the final tree in one go.

**Not outside the identity model:** the recorded identities, member digests,
`decisionDigest`, and `A19` propagation are all internally exact; nothing was
fabricated. The residual is purely *which commit the frozen bytes belong to*
when a producer chain is collapsed into one uncommitted pass.

## NOT_RUN

- Second re-emission pass at the B8-carrying commit (§F) — requires the
  orchestrator's commit; a subagent does not commit.
- Advancing the `test_harden`/`test_sigstore_bundle` fixture constants
  (`BASE_COMMIT`, `FULL_COMMIT`) — outside this task's records/pins/receipt diff
  bound; named in §E.
- Full unittest discovery (AGENTS.md §24.3); only the 18 named modules ran.
- Rust `cargo fmt`/`clippy`/`cargo test` — no Rust source changed and no Rust
  toolchain permitted.
- `--reproduce` behaviour (unchanged; its tests pass).

## Files changed (working tree)

| path | change |
|---|---|
| `evidence/b8/ENFORCEMENT.json` | driver-installed, `baseCommit c6de127b3 → 5a62e28ee` |
| `evidence/b8/PENDING.json` | driver-installed, same line |
| `evidence/b8/SCHEMA.json` | driver-installed, same line |
| `evidence/a16/CONTROLS.json` | driver-installed, +33 B |
| `evidence/a16/INVENTORY.json` | driver-installed, +1,436 B (1282→1285 members) |
| `evidence/a16/PROFILE.json` | driver-installed, 0 B |
| `evidence/a11/CONTROLS.json` | driver-installed, 0 B |
| `evidence/a11/DIFFERENTIAL.json` | driver-installed, 0 B |
| `evidence/a11/SCAN.json` | driver-installed, +1,337 B (1285→1288 members) |
| `forensics/tools/freeze_all.py` | B8/A16/A11 pins + comments |
| `forensics/tools/pin_manifest.json` | B8/A16/A11 declared/full + provenance/reproduction |
| `forensics/PHASE2-REEMISSION-5A62E28EE.md` | this receipt (new) |

`git diff --stat`: 11 tracked files, `218 insertions(+), 132 deletions(-)`; plus
this untracked receipt. No producer, test, `docker/`, `docs/`, or pre-work-marker
file was edited; no record was hand-written; A19/A20 pins untouched.

## Cleanup verification

- `git worktree list` → only `/home/user/DEV/openssl-rs 5a62e28ee [staging]`;
  the driver snapshot and the `/tmp/headcheck-*` measurement worktree are gone.
- `/home/user/DEV/reemit-snaps-5a62e28ee` removed; `/tmp/openssl-rs-reemit-*`
  absent.
- No commit, no push, no branch change.
