# Snapshot re-emission driver (`--reemit`) — receipt

**Status:** bounded driver, tests and one-generator demonstration. **No commit,
no push, no branch change.** The production re-emission workflow now executes
the snapshot's own producer for a verified identity and refuses an unverified
identity or a dirty tracked tree. The B8 records were re-emitted at the current
HEAD through the new mode; A19/A20/A21/A16/A11 were **not** re-emitted. No
`docker/` file, pre-work marker or withheld generator was touched. No Rust build
was run.

## Source identity

| | |
|---|---|
| repository | `/home/user/DEV/openssl-rs` (branch `staging`) |
| HEAD / **S** | `c6de127b3d1f2109c1eeb69f656ba27846be039f` (`c6de127b3`) |
| work tree | **dirty by design**: the driver, the two registry tests, the new test module, the plan edit and the three B8 records (listed in §E) |
| toolchain | Python/git only; no `cargo`, `rustc`, docker, court or Rust build |
| Python | `command -v python3` → `/usr/bin/python3` (3.14.10) |
| memory | `free -g` → **48 GiB available**; python-only workload, no §6.1/§24.4 cap needed |
| scratch | `/tmp/reemit-driver/` (driver copy) and `/tmp/reemit-b8-snaps/` (snapshot base), outside the repository; both removed |

## A. Mode semantics

`freeze_all.py --reemit --identity COMMIT --only ID[,ID…] [--repo PATH]`.

For each selected generator, in the order given by `--only`:

1. **Identity.** `git rev-parse COMMIT^{commit}` must resolve, and
   `git merge-base --is-ancestor COMMIT HEAD` must succeed. A ref that is not a
   commit, an object absent from the database, or a commit not on the line the
   working tree descends from is refused before anything is created.
2. **Dirty guard.** `git status --porcelain` must report no path outside the
   union of the selected generators' declared output paths (`--out` and the
   record). Every offending path is printed as `dirty: <path>`, together with
   the allowed set. Dirt *under* an allowed output path is permitted (it is the
   previous generator's install).
3. **Snapshot execution.** A detached `git worktree` is materialised at the
   commit and made read-only (`snapshot_create`). The producer executed is
   `snapshot/evidence/<g>/build_evidence.py`, with `cwd=<snapshot>`,
   `--source-commit <full commit>` and `--out <staging>/<g>/run{1,2}` outside
   the snapshot. The driver refuses a producer that does not take
   `--source-commit`, is not a repository-relative `.py`, or is absent at the
   identity. Because the worktree's `HEAD` *is* the identity, A11's `HEAD`
   guard, A16's executed-tool check and A21's decision-candidate check are
   satisfied rather than bypassed.
4. **Determinism.** The two run trees are compared byte for byte. Any
   difference installs nothing and reports `NONDETERMINISTIC`; a producer that
   writes nothing is `FAILED`.
5. **Install and cleanup.** Only deterministic output is installed into
   `<repo>/evidence/<g>/`, with a per-file `added` / `changed` / `unchanged`
   report. The same bytes are overlaid into the snapshot (its `HEAD` is
   unchanged) so the next selected producer reads the upstream output it is
   meant to consume; the overlay is made read-only again before the next run.
   The snapshot is removed in a `finally`; if it survives, the driver raises.

Exit status: `0` every selected generator installed; `1` a run failed or was
non-deterministic; `2` a precondition refused (identity, ancestor, dirty tree,
unusable producer, out-of-order selection) before any record was written.

## B. Ordering enforcement

`--only` is the declared execution order and must be topological over the
selected generators' `requires`:

```
freeze_all: --reemit: out-of-order invocation: C requires P to be re-emitted
before it in this invocation; got C -> P
```

The real chain validates: `_reemit_selection("A19,A20,A21,A16,A11")` returns
that order, while `A20,A19` and `A21,A20,A19` refuse.

A21 was added to `GENERATORS` (after A20) because the documented chain names it
and A16/A11 freeze its records; both terminal generators now declare `A21` in
`requires`. A21 carries no identity field of its own (its summary is about
A20's decision), so it has no `observed_at` and joins the **withheld** set of
the pinned write pass — it is runnable only with an explicit
`--reemit --identity`. The registry counts are therefore `match=5`,
`PRE_WORK_MARKER=5`, `WITHHELD=8`, `SKIP-DECISION=2`; `pin_manifest.json` is
unchanged (no declared pin was added).

## C. Tests (actual counts; named modules only — no discovery)

| module | result |
|---|---|
| `test_freeze_reemit` (**new**) | **9 ran, 9 passed** |
| `test_freeze_all` | 10 ran, 10 passed |
| `test_freeze_snapshot` | 18 ran, 18 passed |
| `test_freeze_observed_at` | 14 ran, 14 passed |
| `test_freeze_order` | 11 ran, 11 passed |
| `test_pin_resolvability` | 17 ran, 17 passed |
| `test_continuous_enforcement` | 43 ran, 43 passed |
| `test_b8_identity` | 5 ran, 5 passed |
| `test_evidence_currency` | 5 ran, 5 passed |
| `test_record_identity` | 17 ran, 17 passed |
| `test_a19_identity` | 9 ran, 9 passed |
| `test_a20_identity` | 8 ran, 8 passed |
| `test_a21_identity` | 12 ran, 12 passed |
| `test_a16_identity` | 10 ran, 10 passed |
| `test_a11_identity` | 14 ran, 14 passed |

The new module's nine controls: producer executes inside the snapshot (a
two-commit fixture proves the snapshot's v1 producer ran, not the working
tree's v2); dirty tracked tree refused by path; dirt under an allowed output
path allowed; unresolvable identity refused; non-ancestor identity refused;
non-deterministic output installs nothing; deterministic output installs
`unchanged` + `added` and cleans up; out-of-order selection refused; a producer
without `--source-commit` refused.

Guard: `pin_resolvability.py --strict` →
`resolved=10 missing=0 drift=0 manifest_problems=0`, exit `0`.

## D. B8 demonstration at HEAD

The working tree carried the uncommitted driver/tests, so the driver's own dirty
guard (correctly) refused a direct run. The demonstration therefore stashed the
edits, ran the identical new driver (copied to `/tmp/reemit-driver/`, outside the
tree) against the real repository, and restored the edits with `git stash pop`
(the stash did not contain any `evidence/b8` path, so the pop was disjoint and
clean).

```
python3 /tmp/reemit-driver/freeze_all.py --reemit \
    --identity c6de127b3d1f2109c1eeb69f656ba27846be039f \
    --only B8 --repo /home/user/DEV/openssl-rs \
    --snapshot-base /tmp/reemit-b8-snaps
```

Observed:

```
freeze_all: reemit snapshot /tmp/reemit-b8-snaps/reemit-c6de127b3 at c6de127b3d…
freeze_all: reemit B8 run1: /usr/bin/python3 …/reemit-c6de127b3/evidence/b8/build_evidence.py --out …/B8/run1 --source-commit c6de127b3d…
freeze_all: reemit B8 run2: … --out …/B8/run2 --source-commit c6de127b3d…
  B8  identity=c6de127b3 INSTALLED runs=[0, 0] deterministic=True
      unchanged CONTROLS.json
      changed   ENFORCEMENT.json
      changed   PENDING.json
      changed   SCHEMA.json
```

Files installed (exactly):

| path | change |
|---|---|
| `evidence/b8/ENFORCEMENT.json` | `baseCommit 4c5bc67fa → c6de127b3d1f2109c1eeb69f656ba27846be039f` |
| `evidence/b8/PENDING.json` | same `baseCommit` line only |
| `evidence/b8/SCHEMA.json` | same `baseCommit` line only |
| `evidence/b8/CONTROLS.json` | **unchanged** (no identity field) |

`git diff --stat -- evidence/b8` is `3 files changed, 3 insertions(+), 3
deletions(-)`; `build_evidence.py --check` reports `code=CE_OK b8: check ok
files=4`; `evidence_currency.py --freshness` reports `CURRENT=3` with
`evidence/b8/{ENFORCEMENT,PENDING,SCHEMA}.json` observed at `c6de127b3`, and
`CONTROLS.json` as `NO_OBSERVATION`.

Cleanup verified: `git worktree list` shows only
`/home/user/DEV/openssl-rs c6de127b3 [staging]`; the snapshot directory is
gone; the base directory was removed. The B8 driver pin is deliberately **not**
advanced (the diff is bounded to the driver/tests/docs/receipt + records); the
record now declares `c6de127b3` while the registry pin remains `4c5bc67fa`, the
same pin/record split already recorded for B8.

## E. Diff boundary (paths)

```
 M forensics/tools/freeze_all.py                     +542/-10  (--reemit, A21, docstring, CLI)
 M forensics/tools/tests/test_freeze_observed_at.py   +10/-3  (A21 joins the withheld set)
 M forensics/tools/tests/test_freeze_order.py          +1     (A21 PRODUCED entry)
 M docs/RE-FREEZE-PLAN.md                             +50     (new mode + exact next command)
 M evidence/b8/ENFORCEMENT.json                       1 line  (baseCommit)
 M evidence/b8/PENDING.json                           1 line  (baseCommit)
 M evidence/b8/SCHEMA.json                            1 line  (baseCommit)
?? forensics/tools/tests/test_freeze_reemit.py       337 lines (9 tests)
?? forensics/REEMIT-DRIVER-RECEIPT.md               (this file)
```

No pre-work marker, withheld generator record, `docker/` file, `pin_manifest`
entry or other evidence record was modified.

## F. Exact next ordered re-emission

`S` must be the commit that carries the converted producers and this driver
(`—` means the orchestrator commits; a subagent does not commit). Phase 1 runs
A19, A20 and A21 in one snapshot; A21 must follow A20 because its identity is
A20's decision candidate. Phase 2 runs the terminal freezers at `S1`, because
A16/A11 read the candidate commit's blobs and cannot see an uncommitted
re-emission.

```sh
S=$(git rev-parse HEAD)            # the commit carrying this change
git status --porcelain             # must be empty outside the declared outputs

# phase 1 — one invocation, one snapshot identity
python3 forensics/tools/freeze_all.py --reemit --identity "$S" \
    --only A19,A20,A21

# orchestrator: commit the phase-1 records as S1, then
S1=$(git rev-parse HEAD)
python3 forensics/tools/freeze_all.py --reemit --identity "$S1" \
    --only A16,A11
```

Before phase 2, the pin advance recorded in the identity receipt belongs to the
ordinary write pass (`freeze_all.py --commit`) and to `pin_resolvability`, not
to `--reemit`: this mode takes an explicit `--identity` and does not consult the
declared pins. Advancing A16/A11 (and any other) pins remains the next task's
identity decision and is not part of this bounded change. A19's pre-existing
`ETP0-CLM-032` live-digest drift (recorded in
`forensics/BOUNDED-REEMISSION-RECEIPT.md` §F) may still refuse phase 1 at A19;
if it does, the driver installs nothing for A19 and stops, and A20/A21 are
reported `REFUSED` (not run).

## NOT_RUN

- A19/A20/A21/A16/A11 re-emission (explicitly out of scope; the exact command
  is §F).
- Full unittest discovery (AGENTS.md §24.3); only the named modules in §C ran.
- Rust library gate (`cargo fmt`/`clippy`/`cargo test`) — no Rust source
  changed and no Rust toolchain permitted.
- `--reproduce` behaviour was not changed; its existing 18 tests pass.
- Advancing the B8/A19/A20/A16/A11 pins and `pin_manifest.json`.

## Acceptance mapping

| requirement | observed |
|---|---|
| cannot run against a dirty tree | dirty path named, exit `2`, no snapshot; test `test_dirty_tracked_tree_is_refused_by_path` |
| cannot run against an unverified identity | unresolvable and non-ancestor identities refuse, exit `2`; two tests |
| producer executes from the snapshot | two-commit fixture observes the snapshot's v1 producer and `cwd` under the snapshot base |
| non-determinism installs nothing | random fixture: `NONDETERMINISTIC`, committed record bytes unchanged, snapshot removed |
| cleanup verified | `git worktree list` clean after every test and after B8; driver raises if the snapshot survives |
| ordering enforced | out-of-order selection refused; real chain `A19,A20,A21,A16,A11` accepted |
| B8 demonstration observed | three records installed (only `baseCommit`), `CONTROLS` unchanged, worktree gone |
| diff bounded | §E |
