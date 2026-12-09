# Snapshot isolation, restricted inputs and overlay identity (2026-12-08)

Source: `staging`, HEAD `58ab32ba0`; working-tree only, no commit/push.
Python/git only, no Rust build. Diff: `forensics/tools/freeze_all.py`,
`tests/test_freeze_reemit.py`, this receipt. No tracked `evidence/**` changed.
Closes EVMECH-01/02/06 for `--reemit`.

## A. Independent snapshots

`reemit_generator` creates two independent worktrees per generator
(`reemit-<commit>-<G>-run1|run2`) at `--identity`; each is removed in a
`finally` before the next is created. The overlay is written into each while
writable, then the tree is made read-only; `HEAD` stays the identity. `_reemit`
holds no snapshot and fails closed if a `reemit-*` directory survives. Nothing
written is `FAILED`; a byte difference is `NONDETERMINISTIC` and installs
nothing. Exit codes (0/1/2) are unchanged. Distinct snapshot paths mean a
producer embedding its own path is now correctly `NONDETERMINISTIC` instead of
masked by reuse; the real producers are identity-bound (A16 refuses an output
embedding `REPO_ROOT`) and none reads `os.environ`.

## B. Read-only isolation and limits

After the overlay, write bits are removed and denial is **verified**
(`_verify_write_denied`: create a probe and write-open an existing input with
the real uid; success refuses with exit 2). A per-snapshot probe then tries
`unshare --user --map-root-user --mount` + `mount --bind` + `remount,bind,ro`,
`cd` into the new mount (a `cwd` inherited from the parent would keep the
writable mount), and writes into the tree; only `EROFS` selects the wrapper.
Observed here: wrapper selected, producer write denied with `errno 30`; the
driver prints which mechanism it got and falls back to mode bits otherwise.

Limits: without the namespace this is **DAC mode bits**, not immutable, and a
root producer would not be denied. In the namespace the producer is mapped root
with `CAP_SYS_ADMIN` in its private namespace (it could deliberately remount
its own view; the host namespace is unaffected). The worktree admin dir outside
the snapshot is not in the read-only view. Unprivileged user namespaces are a
kernel/filesystem policy and may be unavailable.

## C. Restricted inputs

The environment is built from scratch, so `GIT_DIR`, `GIT_WORK_TREE`,
`GIT_INDEX_FILE`, `GIT_OBJECT_DIRECTORY`, `GIT_COMMON_DIR`, `GIT_NAMESPACE`,
`PYTHONPATH`, `PYTHONHOME`, `VIRTUAL_ENV`, … cannot be inherited. Set:
`PATH=/usr/local/bin:/usr/bin:/bin`; per-run `HOME` with `XDG_*` and `TMPDIR`
beneath it; `LC_ALL=C.UTF-8`, `TZ=UTC`, `PYTHONDONTWRITEBYTECODE=1`,
`PYTHONHASHSEED=0`, `PYTHONNOUSERSITE=1`, `GIT_CONFIG_NOSYSTEM=1`,
`GIT_CONFIG_GLOBAL=/dev/null`. `--reproduce` keeps its inherited environment;
isolation tools use fixed absolute paths.

## D. Overlay identity

`_overlay_identity(commit, overlays)` hashes a domain separator, the commit and
every sorted `(path, sha256)` entry. Each row prints the identity its runs read
(`inputs=…`); the invocation prints the cumulative identity and entry count;
the manifest records `overlayIdentity` and `overlay[]`, beside `entries[]`. A
successful commit removes the journal by design (identity remains in output); a
rollback journal retains it. The empty overlay has a defined identity.

## E. Tests (named modules; no discovery)

`test_freeze_reemit` **28/28** (22 existing + 6 new); `test_freeze_all` 10/10;
`test_freeze_order` 12/12; `test_freeze_snapshot` 18/18;
`test_pin_resolvability` 17/17. New controls: two snapshots per generator and a
sentinel in the first tree is absent from the second; a producer write is
denied (`EACCES`/`EROFS`); no inherited override survives and the stable values
are present; live `GIT_DIR`/`GIT_WORK_TREE` are dropped; overlay identity is
stable for equal bytes and changes with bytes/path/commit; the driver reports
it and the rollback manifest records the entries and identity.

## F. Residual / NOT_RUN

Kernel namespace availability is environmental, not proven universal. A real
production re-emission was not run (synthetic fixtures only); full discovery
and Rust gates were not run (no Rust change; AGENTS §24.3).
