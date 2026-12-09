# Evidence-snapshot receipt — pinned generators read from their own identity

**Status:** tooling change and a bounded reproduction experiment. **No record, no
producer output and no gate was rewritten.** No `cargo`, `rustc` or build was
run. The working-tree diff is the driver, one new test module and this receipt.

## Source identity

| | |
|---|---|
| repository | `/home/user/DEV/openssl-rs` (branch `staging`) |
| HEAD | `45ec273ef15915c1bf5c856acae96b8efbe85fc8` (`45ec273ef`) |
| predecessor | `d6d9f92fb…` — per-generator `observed_at`, recorded in `forensics/EVIDENCE-OBSERVED-AT-RECEIPT.md` |
| working tree after the change | `git status --porcelain` → `M forensics/tools/freeze_all.py`, `?? forensics/tools/tests/test_freeze_snapshot.py`, this receipt |
| snapshots | `/home/user/DEV/openssl-rs-snapshot-work/` (outside the tree, on `/home`, **not** RAM-backed `/tmp`); all removed after measurement |
| memory | `free -g` → `available` = 50 GiB; one heavy command at a time; every Python command ran through the memguard-wrapped `python3` |

Pre-flight is unchanged by this change (read-only, writes nothing):

```
python3 forensics/tools/freeze_all.py --dry-run --commit HEAD
# 19 rows: match 10 · MISMATCH 0 · WITHHELD 7 · SKIP-DECISION 2
```

## What changed

`forensics/tools/freeze_all.py` gains an explicit snapshot reproduction path:

- `snapshot_create` materialises a pinned identity as a **detached read-only
  `git worktree`** (`git worktree add --detach`), refuses a path inside the
  working tree, and `_make_read_only` removes every write bit before the tree is
  handed to a producer;
- `snapshot_remove` restores owner write permission, removes the worktree and
  prunes the registration, and raises if the directory survives;
- `reproduction_argv` executes the **snapshot's own copy** of a producer. The
  script path, the working directory and `--out` are all chosen by the driver;
  the live tree is named nowhere. An argv with no `--out`, or a producer absent
  from the snapshot, is refused rather than defaulted;
- `reproduce_generator` runs the producer twice into two fresh writable output
  directories, compares the two byte for byte (`compare_trees`), and compares
  the produced bytes with the record committed at the pin
  (`compare_with_record`; a documentation-only file such as `RECEIPT.md` is
  reported as record-only and is not a reproduction failure);
- CLI: `--reproduce --snapshot-base --output-base --timeout --only
  --keep-snapshots --matrix-out`. `--reproduce` never writes the working tree
  and does not require `--commit`.

`forensics/tools/tests/test_freeze_snapshot.py` is the new focused module.

No producer, record or tool other than the driver was edited. The driver's
existing write pass, identity pre-flight and refusal semantics are unchanged.

## A. Reproduction matrix — how each pinned generator obtains inputs

`resolved` is `git cat-file -e <identity>^{commit}` in this clone; `producer at
pin` is `git cat-file -e <identity>:<script>`. "Working tree" means the producer
reads `REPO_ROOT`, which is derived from its own `__file__` — running the
snapshot's copy is what makes those reads historical.

| generator | declared identity | resolves | producer at pin | inputs | outcome |
|---|---|---|---|---|---|
| **A15** | `b099cd599b6728a7b7686a76b515ff0b67a7acc1` | **no** | — | working tree: `a12/TRUST-ROOTS.json`, `a14/ROLES.json`, the four `SUBJECTS`, tool files; `--source-commit` is only a label | `NOT_RUN`: identity not in object database |
| **A17** | `731b066e261ebc64cf8acb909df18d23b9b11883` | **no** | — | working tree: hashes A15 files and re-runs `evidence/a15/build_evidence.py` as a subprocess; `BASE_COMMIT` constant | `NOT_RUN`: identity not in object database |
| **B2** | `ebc539869` | **no** | — | working tree: `_read()` and `timestamp.scan_for_tokens(REPO_ROOT)`; `BASE_COMMIT` constant | `NOT_RUN`: identity not in object database |
| **A19** | `f45cacbd2ccd3b7804e16cdbc804c2cb9b373060` | yes | yes | working tree under the snapshot; `sourceIdentity.baseCommit` is a **third hardcoded commit, `ed2143d5a`**; `derive_dependents` walks the snapshot | **`DIFFERS`** (deterministic) |
| **A20** | `a1c3fa61b4c225ea002e321e0ab50937253101e0` | yes | yes | `policy_engine.filesystem_reader(REPO)` over the snapshot; candidate resolved from A14's record | **`DIFFERS`** (deterministic) |
| **B4** | `dc5855733d6c98095425b4f1a36655afaec866ce` | **no** | — | working tree (`publication.build`, `scan_tree`) **and** `git ls-tree … BASE_COMMIT` | `NOT_RUN`: identity not in object database |
| **B8** | `2ed2cd79f` | yes | **no** | producer absent at the pin; the current producer reads the working tree and shells out to checkers | `NOT_RUN`: producer absent at `2ed2cd79f` |
| **A13** | `6b33f1caa` | **no** | — | prebuilt `artifacts/phase2/install/lib/libcrypto.so.3` plus in-tree records (`NEEDS_BUILD`) | `NOT_RUN`: identity not in object database (build also required) |
| **A16** | `e946294ff0950d704852d06e79abd2d2bf30d60a` | yes | yes | member list read from the committed `evidence/a16/INVENTORY.json` in the snapshot; member digests from `git cat-file blob <candidate>:path`; `--freeze-population` re-freezes from the candidate tree | **`DIFFERS`** (deterministic) |
| **A11** | `ceef3c6f33e2aee8b0fb8468b1c8599d95ea6fde` | yes | yes | seed members from committed `evidence/a11/SCAN.json` in the snapshot; path set from `git ls-tree <candidate>`; digests re-hashed from the snapshot tree via `harden.freeze_population` | **`DIFFERS`** (deterministic) |

Withheld (no declared identity; unchanged): `UNSAFE`, `TRACE`, `A5`, `A22`,
`A26`, `CBOM`, `RENDER`. `SKIP-DECISION`: `A9` (D-6), `FRC` (D-1).

**Why five pins cannot be snapshotted.** `A15`, `A17`, `B2`, `B4` and `A13`
declare identities that are **not objects in this repository**:
`git cat-file -t` fails for `b099cd599…`, `731b066e2…`, `ebc539869`,
`dc5855733…` and `6b33f1caa`. They are the abandoned-line/pre-work identities
described in `forensics/EVIDENCE-INCONSISTENCY.md` and
`docs/RE-FREEZE-PLAN.md`; the reflog now holds only six entries, so the objects
are pruned. No snapshot can be created from an object that does not exist.
`B8`'s identity *does* resolve, but its producer is absent there (it is the
documented pre-work marker case). `A13` additionally needs a Rust-built
artifact; that is `NEEDS_BUILD` and was not attempted.

## B. Snapshot mechanism

Chosen mechanism: **`git worktree add --detach`**, not `git archive`
extraction. A worktree keeps the repository's object database reachable, so the
producers that use `git cat-file`/`git ls-tree` at the pin (A16, A11, B4, A20)
keep working, and the snapshot's own tools are importable at their historical
revision. Each snapshot is made read-only with `chmod` (owner, group and other
write bits cleared; read and execute preserved) and is removed explicitly after
the generator is measured.

The measured input is passed as the executed file path, not inferred from the
current directory: the driver executes
`<snapshot>/evidence/<g>/build_evidence.py`, sets `cwd=<snapshot>`, and rewrites
`--out` to `<output-base>/<generator>/run{1,2}`. A producer that derives its
repository root from `__file__` therefore sees the snapshot. `--out` is
mandatory in this mode, so no producer can fall back to a default inside the
read-only tree. Outputs are outside the snapshot and outside the working tree.

## C. Focused tests (actual counts)

| module | result |
|---|---|
| `forensics.tools.tests.test_freeze_snapshot` (new) | **18 ran, 18 passed, 0 failed** |
| `forensics.tools.tests.test_freeze_all` | **10 ran, 10 passed, 0 failed** |
| `forensics.tools.tests.test_freeze_observed_at` | **13 ran, 13 passed, 0 failed** |

Exact commands:

```
python3 -m unittest forensics.tools.tests.test_freeze_snapshot -v
python3 -m unittest forensics.tools.tests.test_freeze_all forensics.tools.tests.test_freeze_observed_at -v
```

The new module covers: snapshot-vs-working-tree path selection and explicit
`--out`; refusal of an absent producer and a missing `--out`; read-only
permission enforcement (`PermissionError` on write) and restoration; a producer
that writes in place failing as `NOT_RUN`; detached-worktree creation and
explicit removal including the registration; refusal of an absent identity and
of a path inside the working tree; two-run byte equality; record comparison with
and without record-only files; withheld and DECISION handling; matrix output.
Tests use throwaway git repositories, not the project corpus.

`test_freeze_order` was **NOT_RUN** (it measures the derivation graph over the
generator output; unrelated to this change and not evidence for it).

## D. Bounded reproduction pass — observed results

One generator at a time first, then one complete matrix run. Per-generator
commands were:

```
python3 forensics/tools/freeze_all.py --reproduce --only A19 \
  --snapshot-base /home/user/DEV/openssl-rs-snapshot-work/snaps \
  --output-base /home/user/DEV/openssl-rs-snapshot-work/out \
  --matrix-out /home/user/DEV/openssl-rs-snapshot-work/matrix/A19.json --timeout 900
```

(and `A20`, `B8`, `A16`, `A11` in turn). The complete run was:

```
python3 forensics/tools/freeze_all.py --reproduce \
  --snapshot-base /home/user/DEV/openssl-rs-snapshot-work/snaps \
  --output-base /home/user/DEV/openssl-rs-snapshot-work/out \
  --matrix-out /home/user/DEV/openssl-rs-snapshot-work/matrix/all.json --timeout 900
# exit 1 (four generators ran and differ); 19 rows; 45 s wall
```

| generator | runs | deterministic | reproduced at pin | observed difference |
|---|---|---|---|---|
| A19 | `[0, 0]` | **yes** | **no** | `EVENTS.json` |
| A20 | `[0, 0]` | **yes** | **no** | `DECISION.json` |
| A16 | `[0, 0]` | **yes** | **no** | `INVENTORY.json`, `PROFILE.json`, `CONTROLS.json` |
| A11 | `[0, 0]` | **yes** | **no** | `SCAN.json`, `DIFFERENTIAL.json`, `CONTROLS.json` |

Determinism is claimed **only** for these four pairs of runs, which were
compared byte for byte. No other generator was run, so no determinism is claimed
for it.

### Cause of each difference (measured, not inferred)

- **A11** — the record committed at `ceef3c6` declares
  `sourceIdentity.baseCommit = population.frozenAtCandidate = dc24cb4a8…`, not
  `ceef3c6`. The driver's declared invocation re-freezes at `ceef3c6`
  (`--freeze-population {commit}`), changing `frozenAtCandidate` and 18 leaf
  values (member sizes and SHA-256s at indices 26–28, 178–179, and the matching
  `results` rows). The record is an observation of an **earlier** candidate.
- **A16** — the record committed at `e946294ff` declares
  `sourceIdentity.baseCommit = frozenAtCandidate = cebb10fae…`. Reproducing at
  `e946294ff` writes `baseCommit = e946294ff`, three changed member digests,
  and `population.superseded` 11 → 12. In addition `CONTROLS.json` embeds an
  **absolute repository path** in a control fixture message
  (`/home/user/openssl-rs/control-only/absent.sigstore.json` vs the snapshot
  path). That field makes the producer location-dependent.
- **A19** — both the committed record and the fresh run carry the hardcoded
  third identity `ed2143d5a` (not the pin). The only differing declared input is
  `evidence/etp7/RECEIPT.md`: the record declares sha256 `b7b6ede…`, the file at
  the pin hashes to `bbac152…`. The signed log envelope differs accordingly.
  This is the `producer-pinned-base` signature: the record hashed a tree that is
  not the pin's tree.
- **A20** — one obligation digest differs:
  `A19.retraction-propagated` declares `892be6e…`; the same obligation evaluated
  over the pin's A19 record yields `bc476f3…`. The remaining seven obligations
  agree.

These are **not nondeterminism**: each generator produced identical bytes twice.
They are the measured gap between "rendered at the pin" and "reads the pin's
tree", which the snapshot makes observable. Under the pre-existing write pass
these records would have been rewritten in the working tree while still
declaring their old `observed_at` — exactly the `producer-pinned-base` class in
`forensics/EVIDENCE-INCONSISTENCY.md` (25 records).

## E. Residuals and NOT_RUN

1. **Five pins are absent from the object database** (`A15`, `A17`, `B2`, `B4`,
   `A13`). They cannot be snapshotted without importing the missing objects or
   taking a new decision on their identity. Recorded, not repaired.
2. **`B8`'s producer is absent at its pin** (`2ed2cd79f`). It is the documented
   pre-work-marker case; re-producing B8 requires a new observation identity,
   which is a decision.
3. **`A13` additionally needs a Rust-built artifact** (`NEEDS_BUILD`). Not run;
   no build was attempted.
4. **Four resolvable records do not reproduce from their own pin** (A19, A20,
   A16, A11). Each is deterministic. No record was rewritten; a write pass
   informed by these differences would change the identity a record describes
   and is a decision, not a mechanical repair.
5. **A16's `CONTROLS.json` is location-dependent.** Byte compatibility in
   reproduction requires a stable absolute snapshot path, or a producer change
   that stops embedding it. The producer was not edited (out of scope).
6. **The seven withheld generators are unchanged** (`UNSAFE`, `TRACE`, `A5`,
   `A22`, `A26`, `CBOM`, `RENDER`); no write pass was attempted.
7. **No record, ledger or status document was updated.** There is no established
   per-generator reproduction ledger; the machine matrix
   (`/home/user/DEV/openssl-rs-snapshot-work/matrix/all.json`) is transient and
   is reproduced by the command above. The tables here are the durable record.
8. **`test_freeze_order` was NOT_RUN**, and no BOUNDARY/SEAL instrument applies:
   this is Python tooling; no Rust source, no unsafe boundary and no
   cryptographic path changed. AGENTS.md §8–§20 axes are not invoked.

## Acceptance mapping

| criterion | evidence |
|---|---|
| snapshot mechanism implemented and tested | `snapshot_create`, `_make_read_only`, `reproduction_argv`, `reproduce_generator`; 18 new controls |
| no producer reads the working tree implicitly | executed script, cwd and `--out` are all snapshot/out paths chosen by the driver; `reproduction_argv` refuses a script outside the snapshot; read-only write fails as `NOT_RUN` |
| matrix complete for the 10 pinned generators | table A; 7 withheld and 2 decisions named |
| determinism only where observed | four `[0, 0]` pairs compared byte for byte; every other row is `NOT_RUN`/`WITHHELD` |
| no heavy Rust build | no `cargo`/`rustc`; A13 `NEEDS_BUILD` recorded `NOT_RUN` |
| diff bounded to driver/tests/receipt | `git status --porcelain` above |
