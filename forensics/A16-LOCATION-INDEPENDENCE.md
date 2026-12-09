# A16 control detail: location independence

**Status:** source-only repair. The A16 producer now records the absent input
repository-relative, and a focused control proves that the same declared
identity emits byte-identical records from two producer trees at different
absolute paths. No evidence record was written; `evidence/a16/*.json` is
unchanged, so the byte comparison against the committed `CONTROLS.json` still
awaits re-emission. No commit, no push, no branch change.

| | |
|---|---|
| repository | `/home/user/DEV/openssl-rs` |
| branch | `staging` |
| HEAD | `67cc853fb` |
| toolchain | Python 3.14.10, git; no Rust build, no court, no `docker/` |
| memory | `free -g` → 46 GiB available; Python-only workload |

## A. The defect

`evidence/a16/build_evidence.py` sets
`REPO_ROOT = Path(__file__).resolve().parents[2]` and passed
`REPO_ROOT / "control-only/absent.sigstore.json"` to
`sigstore_bundle.validate_paths`. Its `input-absent` report quotes the path it
was given:

```
the bundle '/home/user/DEV/reemit-snaps-f06188280/reemit-f06188280/control-only/absent.sigstore.json' does not exist; absence is NOT_RUN
```

`_observed()` copied that string into `controls[24].observed.checks[0].detail`.
A producer run from the checkout therefore embedded the checkout root, while a
snapshot-copy run embedded the snapshot root. Two runs at one location were
byte-identical, but the record was location-dependent: the committed
`evidence/a16/CONTROLS.json` (line 4055) carries a stale re-emission snapshot
path. This is a defect in the record, not a weak test.

## B. The fix

`evidence/a16/build_evidence.py` only:

1. **`_repo_relative(text)`** removes `str(REPO_ROOT) + "/"` (and, defensively,
   `str(REPO_ROOT)` itself) from recorded text. `_observed()` applies it to
   every check `detail`, so the control now reads:

   ```
   the bundle 'control-only/absent.sigstore.json' does not exist; absence is NOT_RUN
   ```

   The information is preserved: the reader still identifies the absent input,
   now relative to the repository. `bundlePath` and `artefactPath` were already
   repository-relative.

2. **A guard in `build()`** refuses to return any of the three records if its
   serialised bytes contain `str(REPO_ROOT)`. Location independence is enforced
   on the emitted bytes, including future path-carrying details, rather than
   promised about one call site.

## C. Other absolute paths in emitted records

**One embedding found, and it is the one fixed.** A producer run at
`f06188280` into a temporary directory was compared structurally with the
committed records:

| record | result |
|---|---|
| `INVENTORY.json` | byte-identical (289,257 B) |
| `PROFILE.json` | byte-identical (7,391 B) |
| `CONTROLS.json` | exactly one structural difference: `controls[24].observed.checks[0].detail` — committed snapshot path → `control-only/absent.sigstore.json` |

Scanning the emitted records for absolute-path literals
(`"/(home|tmp|Users|root|mnt|var)/…"`) found **0** in each of
`INVENTORY.json`, `PROFILE.json` and `CONTROLS.json`. Every other `REPO_ROOT`
use in the producer is a `git -C` working directory or a file read, not a
recorded value: `_candidate_blob`, `_resolved_commit`, `_require_executed_tools`,
`_git`, and the `validate_paths` existence check. The record's own path-like
values (`sourceIdentity.tool.path`, delegated tool paths, member paths,
`CA_ROOT`/`TSA_ROOT`, `bundlePath`, `artefactPath`) were already relative.

## D. The control

`forensics/tools/tests/test_sigstore_bundle.py`:

- `snapshot_copy(root)` materialises a producer tree at `root` using
  `git clone --shared --no-checkout` (objects shared through alternates) plus
  `git read-tree FULL_COMMIT`. The index is the candidate tree, so
  `git ls-files` growth discovery sees the full population; only the working
  files the producer needs are copied (`forensics/tools`, `evidence/a16`,
  `evidence/a11`).
- `DeterminismAndRecords.test_the_producer_is_location_independent` creates two
  such copies at different temporary paths, runs each copy's own
  `evidence/a16/build_evidence.py --source-commit FULL_COMMIT --out <copy>/out`,
  and asserts:
  1. each run exits 0;
  2. `INVENTORY.json`, `PROFILE.json` and `CONTROLS.json` are byte-identical
     between the two paths;
  3. neither copy's absolute root (raw or resolved) appears in any emitted
     record;
  4. the `input-absent` detail names `control-only/absent.sigstore.json`, with
     `bundlePath`/`artefactPath` still the repository-relative control paths.

**What it proves:** for the same declared commit, the producer emits the same
bytes from two different filesystem locations, and no location string is
recorded. It is a negative control by construction: with the old producer each
copy would embed its own root and assertions 2–3 would fail (the committed
record still exhibits exactly that old form). **What it does not prove:** it
does not compare against the committed record (that requires re-emission), and
it does not re-run the old producer.

## E. Commands and actual counts

```
python3 -m py_compile evidence/a16/build_evidence.py \
    forensics/tools/tests/test_sigstore_bundle.py                       # OK

python3 -m unittest \
  forensics.tools.tests.test_sigstore_bundle.DeterminismAndRecords.test_the_producer_is_location_independent
  # Ran 1 test in 17.176s — OK

python3 -m unittest forensics.tools.tests.test_sigstore_bundle
  # Ran 61 tests in 58.107s — FAILED (failures=1)

python3 -m unittest \
  forensics.tools.tests.test_sigstore_bundle.DeterminismAndRecords.test_two_runs_are_byte_identical_and_match_committed
  # Ran 1 test in 16.829s — FAILED (failures=1)

python3 -m unittest forensics.tools.tests.test_a16_identity
  # Ran 10 tests in 0.024s — OK

python3 -m unittest forensics.tools.tests.test_freeze_reemit
  # Ran 13 tests in 1.192s — OK

python3 -m unittest forensics.tools.tests.test_freeze_snapshot
  # Ran 18 tests in 0.224s — OK
```

`test_sigstore_bundle` was 60 tests before this change and is 61 now (the new
control added, none removed or skipped). The one failure is the expected one.

### The remaining failure — awaiting re-emission, not a source defect

`test_two_runs_are_byte_identical_and_match_committed` now has
`left == right` (the two producer runs are byte-identical); it fails only at
the `committed differs: CONTROLS.json` assertion:

```
left      ... 'control-only/absent.sigstore.json' ...
committed ... '/home/user/DEV/reemit-snaps-f06188280/reemit-f06188280/control-only/absent.sigstore.json' ...
```

The committed record still carries the old absolute snapshot path because no
evidence record was written by this task. It is classified **awaiting
re-emission**: pass is expected after the next commit re-emits A16. The test
was not weakened and the record was not edited.

## F. Exact re-emission command for A16 at the next commit

The next commit is `S2` (it must carry this producer and test change, and this
receipt). The re-emission driver requires `--identity` to be an ancestor of
`HEAD` and a clean tracked tree, so run it only after the orchestrator commits:

```sh
S2=$(git rev-parse HEAD)      # commit carrying the location-independent producer
git status --porcelain        # must be empty
python3 forensics/tools/freeze_all.py --reemit \
    --identity "$S2" --only A16 \
    --snapshot-base /home/user/DEV/reemit-snaps-"$(git rev-parse --short=9 HEAD)"
# The driver installs evidence/a16/{CONTROLS,INVENTORY,PROFILE}.json from S2.
# Then advance, in their own commit S3:
#   - freeze_all.py: A16 observed_at / declared_pin -> S2
#   - pin_manifest.json: A16 declared / full (and provenance/reproduction) -> S2
#   - test_sigstore_bundle.py: FULL_COMMIT / SHORT_COMMIT -> S2
```

After that re-emission, `CONTROLS.json` `controls[24]…detail` is
`control-only/absent.sigstore.json`, and
`test_two_runs_are_byte_identical_and_match_committed` should pass. (A11
remains frozen at its earlier candidate; that is the separate, already-named
A11 staleness from `forensics/PHASE2-REEMISSION-F06188280.md`, not this
defect.)

## Files changed

| path | change |
|---|---|
| `evidence/a16/build_evidence.py` | `_repo_relative` + `_observed` detail normalisation; emitted-record root guard |
| `forensics/tools/tests/test_sigstore_bundle.py` | `snapshot_copy` helper + `test_the_producer_is_location_independent`; `import shutil` |
| `forensics/A16-LOCATION-INDEPENDENCE.md` | this receipt (new) |

`git diff --stat` (tracked): 2 files, 140 insertions(+), 2 deletions(-); plus
this untracked receipt. No `evidence/a16/*.json`, pin, manifest, `docker/`,
`docs/` or Rust file was edited.

## NOT_RUN

- Writing any evidence record or re-emitting A16 — requires the next commit and
  is the named follow-up above.
- Committing/pushing — the subagent does not commit.
- Full unittest discovery (AGENTS.md §24.3); only the named modules above ran.
- Rust `cargo fmt`/`clippy`/`cargo test` — no Rust source changed and no Rust
  toolchain was permitted.
- `docker/` — out of scope.
