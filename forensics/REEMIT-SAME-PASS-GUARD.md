# Same-pass dependency guard for `freeze_all.py --reemit` — receipt

**Status:** source-only guard, tests and documentation. **No commit, no push, no
branch change.** No producer, evidence record, pin, `docker/` file or Rust source
was modified. No write pass (`--reemit` without a refusal) ran.

## Source identity and environment

| | |
|---|---|
| repository | `/home/user/DEV/openssl-rs` |
| branch / HEAD | `staging` / `98da6e4fd` (`98da6e4fdea4260d0796f0080fe3c33ffa9cab9c`) |
| work tree | dirty by design: driver, test module, plan and this receipt only |
| toolchain | Python 3.14.10 and git only; no `cargo`, `rustc`, docker or court |
| memory | `free -g` → **47 GiB available**; Python-only workload |
| memguard | `command -v python3` → `/usr/bin/python3`; the §26 python wrapper is **not installed** in this environment (`~/.cargo/bin/python3` is absent, only the rustup Rust wrappers exist), so the named commands ran directly. Recorded, not worked around. |

## The defect this closes

`freeze_all.py --reemit --only B8,A16,A11` accepted one ordered pass. The driver
overlaid each installed output into the snapshot, so B8's re-emission was visible
to a producer that reads the snapshot's **working tree** (A11), but A16 reads
member digests from `--identity`'s **committed blobs**
(`evidence/a16/build_evidence.py` → `_blob_reader(S)` → `git cat-file blob`).
A16 therefore froze the pre-re-emission B8, while the working tree held the new
B8: two records under one declared identity, describing different bytes. The
ordering check could not catch this because `B8,A16,A11` is topologically valid.
This is the "same-pass collapse" residual recorded in
`forensics/PHASE2-REEMISSION-5A62E28EE.md` §F.

## Edge set used

The guard uses the dependency relation the driver already declares: each
`Generator.requires` (the record-consumption edges that `_check_order` and the
evidence graph already enforce). No new edge table was added. The same-pass rule
is the **transitive closure** of `requires`:

- direct: `A20 → A19`, `A21 → A20`, `A17 → A15`, `A16 → B8`, `A11 → A16`;
- A16 transitively depends on everything in its `requires` tuple
  (`A15,A17,A5,A9,B2,A19,A20,A21,B4,A22,A26,B8,FRC,A13,UNSAFE,TRACE`);
- A11 adds `A16` to that same set;
- independent examples: `B8` has no `requires`; `A19` requires only `TRACE`.
  `B8,A19` therefore has no edge and remains valid.

`--only` must still be topological over `requires` (the existing check is kept
and runs first). Independence is then checked on the selection: for every
selected generator, every selected generator in its transitive dependency
closure is a refusal. A dependency that is not itself selected is not a
same-pass problem.

## Implementation

`forensics/tools/freeze_all.py`:

- `_dependency_paths(generator_id, by_id)` — breadth-first transitive closure
  with one shortest path per dependency, so the refusal can show a direct pair
  or the intermediates of a transitive chain.
- `_reemit_selection` — after the unchanged ordering check, refuses a selected
  generator whose closure intersects the selection, before any identity
  resolution or snapshot creation. Exit status `2`.
- The message names the pair and the chain, states why (the downstream producer
  freezes the dependency's committed bytes, not the installed working-tree
  output), and gives the remedy:

  ```
  freeze_all: --reemit: refusing a same-pass re-emission: A16 depends on B8:
  A16 -> B8.  A downstream producer freezes its dependency's committed bytes,
  not the working-tree output just installed, so the pair cannot share one
  identity.  Commit the B8 re-emission first, then re-run at the new identity:
  --reemit --identity <new-commit> --only A16
  ```

- The `--reemit` module docstring and the exit-status contract now state the
  independence rule; the `--reproduce` path is unchanged (it is read-only and
  never installs or overlays).

## Observed refusals (real registry)

`freeze_all._reemit_selection(...)` against the committed `GENERATORS`:

| selection | result |
|---|---|
| `B8` | accepted → `['B8']` |
| `A16` | accepted → `['A16']` |
| `B8,A19` | accepted → `['B8', 'A19']` (independent control) |
| `B8,A16` | refused: `A16 depends on B8: A16 -> B8` |
| `A16,A11` | refused: `A11 depends on A16: A11 -> A16` |
| `A19,A20` | refused: `A20 depends on A19: A20 -> A19` |
| `A19,A21` | refused: `A21 depends on A19 (via A20): A21 -> A20 -> A19` (transitive) |
| `A19,A20,A21` | refused: `A20 depends on A19` |
| `B8,A16,A11` (the defect invocation) | refused: `A16 depends on B8` |

CLI control: `python3 forensics/tools/freeze_all.py --reemit --identity HEAD
--only B8,A16` exits **2**, prints the message above to stderr, and creates no
snapshot or record. The working tree was not touched (the refusal precedes the
identity, dirty-tree and snapshot steps).

## Tests (actual counts; named modules only — no discovery)

| module | result |
|---|---|
| `test_freeze_reemit` | **13 ran, 13 passed** (9 before; 4 added, 1 renamed/extended) |
| `test_freeze_all` | 10 ran, 10 passed |
| `test_freeze_order` | 12 ran, 12 passed |
| `test_freeze_observed_at` | 14 ran, 14 passed |
| `test_freeze_snapshot` | 18 ran, 18 passed |
| `test_pin_resolvability` | 17 ran, 17 passed |

The new/extended controls in `test_freeze_reemit`:

- direct pair refused end-to-end (`P,C`) with the pair, chain and remedy named,
  and neither record changed; the reversed pair still reports the unchanged
  ordering refusal;
- transitive pair refused end-to-end (`B,T` where `T → M → B`), message names
  `T depends on B (via M)` and `T -> M -> B`;
- two independent generators (`P,F`) install in one selection;
- one generator (`P`) installs;
- real-registry selections: `B8`, `A16`, `B8,A19` accepted; `B8,A16`,
  `A16,A11`, `A19,A20`, `A19,A21`, `B8,A16,A11` refused with the named pair and
  the commit-first remedy.

## Guards

Strict pin guard:

```
python3 forensics/tools/pin_resolvability.py --strict
pin_resolvability: resolved=10 missing=0 drift=0 manifest_problems=0   (rc=0)
```

Freeze pre-flight (`python3 forensics/tools/freeze_all.py --commit HEAD --dry-run`,
rc 0): `match=5` (A19, A20, B8, A16, A11), `PRE_WORK_MARKER=5` (A15, A17, B2,
B4, A13), `WITHHELD=8` (UNSAFE, TRACE, A5, A21, A22, A26, CBOM, RENDER),
`SKIP-DECISION=2` (A9, FRC). No `MISMATCH`.

## Corrected phase shape (each upstream re-emission committed first)

The combined `--only A19,A20,A21` and `--only B8,A16,A11` commands are **no
longer valid** and are refused by the driver.

```sh
S=$(git rev-parse HEAD)            # commit carrying this driver
python3 forensics/tools/freeze_all.py --reemit --identity "$S"  --only A19
# orchestrator commits evidence/a19 as S1
S1=$(git rev-parse HEAD)
python3 forensics/tools/freeze_all.py --reemit --identity "$S1" --only A20
# orchestrator commits evidence/a20 as S2
S2=$(git rev-parse HEAD)
python3 forensics/tools/freeze_all.py --reemit --identity "$S2" --only A21
# orchestrator commits evidence/a21 as S3
S3=$(git rev-parse HEAD)
python3 forensics/tools/freeze_all.py --reemit --identity "$S3" --only A16
# orchestrator commits evidence/a16 as S4
S4=$(git rev-parse HEAD)
python3 forensics/tools/freeze_all.py --reemit --identity "$S4" --only A11
```

### Remaining corrective for the `5a62e28ee` residual

`98da6e4fd` already committed the B8/A16/A11 pass, so the upstream B8
re-emission is now in the identity. The remaining work is one terminal freezer
per commit:

```sh
# S2 = the commit carrying this guard (and therefore 98da6e4fd's B8 records)
S2=$(git rev-parse HEAD)
git status --porcelain             # must be clean
python3 forensics/tools/freeze_all.py --reemit --identity "$S2" --only A16
# orchestrator commits evidence/a16 as S3, then
S3=$(git rev-parse HEAD)
python3 forensics/tools/freeze_all.py --reemit --identity "$S3" --only A11
```

A16 at `S2` freezes `S2`'s committed blobs (including the re-emitted B8);
A11 at `S3` hashes `S3`'s tree (including the committed A16). Each record then
describes one identity.

## Files changed

| path | change |
|---|---|
| `forensics/tools/freeze_all.py` | `_dependency_paths`, same-pass refusal in `_reemit_selection`, docstring and exit-status text |
| `forensics/tools/tests/test_freeze_reemit.py` | 4 new controls, 1 extended/renamed, 3 transitive fixtures |
| `docs/RE-FREEZE-PLAN.md` | corrected per-commit phase shape and same-pass refusal text |
| `forensics/REEMIT-SAME-PASS-GUARD.md` | this receipt (new) |

`git diff --stat`: 3 tracked files, 196 insertions, 21 deletions; plus this
untracked receipt. No evidence record, pin manifest, producer, `docker/` or Rust
file changed.

## NOT_RUN

- Any `--reemit` write pass (no snapshot, no install); the guard was exercised by
  refusal paths and selection-level controls only.
- Re-emitting A16 at `S2` or A11 at `S3` — requires the orchestrator's commit.
- Advancing A16/A11 pins or `pin_manifest.json`.
- Full unittest discovery (AGENTS.md §24.3); only the six named modules ran.
- Rust `cargo fmt`/`clippy`/`cargo test` — no Rust source changed and no Rust
  toolchain permitted.
- `--reproduce` behaviour (unchanged; its tests pass).
- The §26 host memory guard for Python — the wrapper is not installed here; the
  workload was Python-only and ran with 47 GiB available.

## Acceptance mapping

| requirement | observed |
|---|---|
| same-pass dependency refused with a precise message | `B8,A16`, `A16,A11`, `A19,A20`, `A19,A21`, `B8,A16,A11` refused; message names the pair/chain and the commit-first remedy |
| transitive case refused | `A19,A21` → `A21 depends on A19 (via A20): A21 -> A20 -> A19`; synthetic `B,T` → `T depends on B (via M)` |
| independent pair allowed | `B8,A19` accepted; synthetic `P,F` installs both |
| single generator allowed | `B8`, `A16` accepted; synthetic `P` installs |
| existing ordering check kept | reversed pair still reports `out-of-order invocation`; `_check_order` unchanged |
| `--only B8` / `--only A16` alone work | accepted by `_reemit_selection`; no dependency intersects the selection |
| no evidence written; bounded diff | `git status` shows only the 3 source/test/doc files plus this receipt |
| strict pin guard / freeze pre-flight | `resolved=10 missing=0 drift=0 manifest_problems=0`, rc 0; `match=5`, no `MISMATCH` |
