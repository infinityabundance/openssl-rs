# Transactional `--reemit` publication (2026-12-08)

Source: branch `staging`, HEAD `51a4cb0cc`. Working-tree change only; no commit or
push. Python/git only, no Rust build. Diff bounded to `freeze_all.py`,
`test_freeze_reemit.py`, this receipt. No tracked `evidence/**` record changed.

## Defect closed
`_install_outputs()` wrote targets per generator while it ran, so an interruption
left a partial bundle and earlier bytes published before a later generator
failed. `--reemit` now prepares every selected generator (two deterministic
snapshot runs, byte compare, per-file `added`/`changed`/`unchanged`, no write) and
overlays the **in-memory produced bytes** into the snapshot for downstream
overlay readers. Only when all rows are `PREPARED` does one transactional
promotion run. Ordering/selection semantics are unchanged.

## Journal schema
State dir: `git rev-parse --absolute-git-dir`/`freeze-transactions/<run-id>/`
(never the worktree, so the dirty guard is unaffected). Run-id = UTC time + pid +
8 random hex chars.

```
manifest.json
  schema 1; run_id; kind; identity; created_at
  state       PREPARED -> PROMOTING -> COMMITTED  (or ROLLED_BACK)
  created_directories  repo-relative dirs this transaction must create
  entries[]   generator, target, staged, backup, existed, prior_sha256, sha256
```

`staged/` holds produced files, `backup/` prior target bytes. The manifest is
rewritten atomically (temp + `os.replace`) and fsynced at each state change.
## Promotion (all or nothing)
1. Stage every produced file under `staged/`, read it back, require byte equality
   and the recorded `sha256`; refuse a symlink/non-regular/duplicate target or an
   output escaping the repository; record prior existence + digest.
2. Write `PREPARED` only after staged bytes and digests pass; re-check each
   original still matches `prior_sha256`, else abort.
3. `PROMOTING`: `copy2` each existing target to `backup/` (fsynced), then
   `os.replace(staged, target)`.
4. Write `COMMITTED` last, then remove `staged/`, `backup/` and the journal, so
   success leaves no transaction state.
Atomic rename needs one filesystem; the driver compares `st_dev` of journal root
and worktree and refuses precisely instead of falling back to a copy.
## Rollback and recovery
Any failure (including an injected `OSError` between two `os.replace` calls)
restores, in reverse promotion order, every backed-up original; removes every
newly added target; `rmdir`s only directories this transaction created; writes
`ROLLED_BACK`; removes `staged/`/`backup/`. Restoration is idempotent (backup is
written before its target is replaced). Terminal manifest retained for audit;
exit `1`.

At startup, **before** the dirty-tree check, every `PREPARED`/`PROMOTING` journal
is rolled back (reported as `recovering interrupted freeze transaction`) and
terminal journals are pruned. This ordering matters: interrupted promotion is
exactly the dirt the guard would refuse. A missing/unreadable manifest, wrong
schema, or unknown state is a refusal (`2`) naming the path.
Exit codes unchanged: `0` all prepared+committed, `1` failed / non-deterministic /
rolled back, `2` precondition refused. Snapshot/staging cleanup stays in `finally`.
## Tests (named modules only — no discovery)
| module | result |
|---|---|
| `test_freeze_reemit` | **22 ran, 22 passed** (17 existing + 5 new) |
| `test_freeze_all` | 10 ran, 10 passed |
| `test_freeze_order` | 12 ran, 12 passed |
| `test_freeze_snapshot` | 18 ran, 18 passed |
| `test_pin_resolvability` | 17 ran, 17 passed |

New controls: success commits and leaves the journal empty; a later generator
failing leaves the earlier `NEW.json` uninstalled; an injected third-`os.replace`
failure restores a changed original and removes the freshly written new target,
leaving `ROLLED_BACK`; a synthetic `PROMOTING` journal is recovered (new target
removed) *before* the dirty guard, then new work succeeds; an unchanged
re-emission leaves `git status --porcelain` empty.
## Residuals / NOT_RUN
- Power-loss durability is best-effort: files/manifests are fsynced and directory
  fsync is attempted, but a platform that does not persist directory entries may
  lose the last transition; the journal makes a *process* crash recoverable, not
  media durability.
- A `ROLLED_BACK` journal is retained in `.git` until the next run prunes it (not
  worktree state); unchanged files are re-replaced with identical bytes.
- NOT_RUN: full unittest discovery (AGENTS §24.3); Rust gates (no Rust change).
