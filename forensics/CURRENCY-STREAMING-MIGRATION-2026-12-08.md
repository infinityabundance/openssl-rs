# Receipt — `--freshness` git-blob streaming migration (2026-12-08)

**Source:** `staging` HEAD `5b7481e92f4bff4ec50a40c73bd48c15df208805`.
**Candidate:** `ffb7ec426d65d813dbcd82f1ab2bd3a81dfd9c80`.
**Scope:** `forensics/tools/evidence_currency.py`,
`forensics/tools/git_blob_stream.py`, `forensics/tools/tests/test_git_blob_stream.py`,
this receipt. No evidence record, pin, ledger or `src/` file changed.

## Changed call sites
- `Repo.batch_sha256` now drives one `GitBlobStream` (persistent
  `git cat-file --batch`) inside a `with` block, so the child is always reaped.
- It uses the new `GitBlobStream.sha256_object`, which streams any object type.
  The historical helper hashed `cat-file --batch` bytes for *any* object a spec
  named; `forensics/etp5_crypto/vectors` resolves to a **tree**, so a blob-only
  replacement (which fails closed) was not equivalent. `sha256` stays blob-only
  and still rejects commits/trees; the object-typed path is additive.
- All `batch_sha256` callers migrated by the one change: `classify` (base and
  head digests), `freshness_report` (line ~994), `negative_control` (2 sites).
- `Repo._run` callers: only `tree_paths` (`git ls-tree -r -z`), unrelated to
  blob hashing; left unchanged. Non-blob `_run`-style git calls (`rev-parse`,
  `log`, `merge-base`, `status`) are likewise untouched.
- `record_identity._blob_digests` / `consumer_closure.git_blob_hashes` are
  independent same-pattern helpers, **not** callers of `batch_sha256` or
  `Repo._run`; out of this brief's scope (see residuals).

## API / semantics compatibility (unchanged)
Signature `batch_sha256(self, specs: Iterable[str]) -> dict[str, str | None]`;
duplicates hashed once (`dict.fromkeys`) and returned in first-seen order;
missing object → `None`; protocol/child failures → `ToolError` (fail closed);
empty input → `{}`. Direct equivalence against HEAD's implementation on 304
specs (303 unique: 300 small evidence blobs, `HEAD`, a tree, a missing path,
a duplicate): **dicts equal**, tree/commit digests present, missing → `None`.

## Tests (observed)
- `test_evidence_currency`: **11 ran, 11 OK**.
- `test_git_blob_stream`: **15 ran, 15 OK** (14 prior + 1 new
  `test_object_digest_preserves_tree_and_commit_content`).
- `test_harden` (imports `Repo.candidate`): **71 ran, 71 OK**.
- `test_a21_identity`: **12 ran, 12 OK**.
- `test_record_identity`: 17 ran, **1 pre-existing failure**
  (`test_control_c_...`: `DRIFTED != CURRENT`). Reproduced identically against
  HEAD's unmodified `evidence_currency.py` in a temp dir, so it is unrelated to
  this change; not fixed (out of scope).

## Classification equivalence (`--freshness --list`, HEAD above)
Baseline (brief) vs observed — **exact match, 1255 scanned**:
`CURRENT=11, DRIFTED=14, OBSERVED_ON_OTHER_LINEAGE=25, NO_OBSERVATION=1176,
INCONSISTENT=29`. CURRENT records (11):
`a11/{CONTROLS,DIFFERENTIAL,SCAN}.json`, `a16/{CONTROLS,PROFILE}.json`,
`a19/PROPAGATION.json`, `a20/{DECISION,POLICY-PIN}.json`,
`b8/{ENFORCEMENT,PENDING,SCHEMA}.json`. `tree=dirty` (the edited tool) does not
enter the classification rule; only `is_clean()` metadata.

## Memory / time (one run, explicit cap)
Command: `systemd-run --user --scope -p MemoryMax=8G -p MemorySwapMax=0 --
/usr/bin/python3 /tmp/run_freshness.py` (runs the tool; `free -g` before:
available **38 GiB**, reserve 30 GiB). **One heavy command at a time.**
- cgroup cap: **8 GiB**; **no OOM**, rc **0**, elapsed **27.75 s**.
- observed peak RSS (child `VmHWM`/`ru_maxrss`): **401,308 KiB ≈ 392 MiB**.
- cgroup `memory.peak`: **370,421,760 B ≈ 353 MiB**.
- Baseline: **14.08 GiB** at a 24 GiB cap → reduction ≈ **36× (RSS)** /
  **40× (cgroup)**; ~13.7 GiB less.
- Pre-fix attempt (rc=2, 25.88 s, cgroup peak 298,598,400 B) failed on the tree
  spec above; not an OOM, and a defect fix, not a same-size retry.

## Residual memory growth sources (not eliminated here)
- `record_identity._blob_digests` (`validate` → `_inputs_differ_from_commit`)
  still uses `capture_output=True`, but only when
  `subjectSource == generated_at` and bounded by one record's input set, not
  the population.
- `consumer_closure.git_blob_hashes` has the same buffered pattern but is not
  reached by `--freshness`.
- Per-record JSON parse (`_walk_json`, `canonical_record_digest`) materialises
  one record at a time; reader chunks default to 256 KiB. Neither grows with
  the corpus.

## NOT_RUN
Any Rust build/test, court/Docker, `cargo`, release/publish, or mutation of
evidence/pins/ledger. No commit or push.
