# Digest-bound prerequisite closure (EVMECH-04)
Source: `staging`, HEAD `2b6301fcf`. Working tree only; no commit/push. Python/git only,
no Rust build. Diff: `freeze_all.py`, `test_freeze_reemit.py`, this receipt. No tracked
`evidence/**` changed.

## A. Closure model
For each selected generator, the driver computes its transitive `requires` closure with
the existing cycle-safe BFS (`_dependency_paths`), then binds each dependency to
`(path, sha256)` entries:

- **not selected** — the committed record at the transaction identity: a file record is
  that blob; a directory record is every file below it (`git cat-file -t`, then
  `git ls-tree -r -z`; blobs streamed through `GitBlobStream.sha256`). `committed`.
- **selected, read through the overlay** — the staged bytes overlaid into each snapshot
  (`row.produced`, later staged for promotion); the dependency's output prefix must
  contain an entry. `overlay` for an overlay consumer, else `staged` (reserved; current
  rules refuse a clean shared pass).
- **cycles** — the BFS terminates on its visited set; reachable SCCs are named by
  `incremental._scc_order` and recorded in `cycles`.

## B. Manifest fields
`_stage_and_promote` records `closure` beside `overlayIdentity`/`overlay`:
```json
"closure": {"A21": {"dependencies": [{"dependency": "A20", "source": "committed",
  "entries": [{"path": "evidence/a20/DECISION.json", "sha256": "…"}]}], "cycles": []}}
```

Each selected generator appears once; entries are sorted by path. A committed
transaction still removes the journal; a rollback journal retains the closure (a test
observes it through an injected promotion failure).

## C. Refusals (exit 2, nothing installed)
- a not-selected dependency whose record is absent or unreadable
  (`_closure_preconditions`, before any snapshot; re-checked in closure build);
- an `overlay` generator whose selected dependency has no staged overlay entries
  (`_overlay_dependency_refusal`, before its snapshot; re-checked in closure build);
- a generator that declares `requires` but whose closure is empty.

Exit codes 0/1/2 and the ordering/overlay read-mode rules are unchanged.

## D. Tests (named modules only — no discovery)
| module | result |
|---|---|
| `test_freeze_reemit` | **34 ran, 34 passed** (28 existing + 6 new) |
| `test_freeze_all` | 10 ran, 10 passed |
| `test_freeze_order` | 12 ran, 12 passed |
| `test_freeze_snapshot` | 18 ran, 18 passed |
| `test_incremental` | 13 ran, 13 passed |

New controls: a clean dependency's committed files are digested and recorded; a selected
overlay dependency is bound to staged bytes, and changing a byte changes the digest and
overlay identity; a missing committed record refuses (exit 2, no snapshot); an overlay
dependency with no staged entries refuses; a synthetic two-node cycle terminates and is
reported (`cycles`, `staged`); a rollback journal records the closure and prints the
compact summary.
## E. Diff boundary
```
M forensics/tools/freeze_all.py                 +283/-3
M forensics/tools/tests/test_freeze_reemit.py   +157/-1
?? forensics/DIGEST-PREREQUISITE-CLOSURE-2026-12-08.md
```

## F. Residual / NOT_RUN
- Digests bind each declared dependency's committed record files (or staged overlay
  bytes), not every file a producer reads internally: a read outside the declared
  record is outside this closure.
- The committed closure is resolved twice (precondition and manifest build): repeated
  read-only digest work, not a second source of truth.
- NOT_RUN: real production re-emission (synthetic fixtures only); full unittest
  discovery (AGENTS §24.3); Rust gates (no Rust change, no toolchain used).
