# Receipt — record-identity / consumer-closure blob streaming (2026-12-08)

**Source:** `staging` HEAD `7d2bd4002`, uncommitted (subagent does not commit/push).
**Scope:** `forensics/tools/record_identity.py`, `forensics/tools/consumer_closure.py`, `forensics/tools/tests/test_record_identity.py`, this receipt. No evidence, pin, ledger or `src/` change.

## Changed call sites
- `record_identity._blob_digests` (only from `validate` → `_inputs_differ_from_commit`) drives one context-managed `GitBlobStream`, one object at a time, via `sha256_object` (any type, as before).
- `consumer_closure.git_blob_hashes` (one caller: inventory freshness) uses the same reader via `sha256` (blob-only), keeping its non-blob → `None` rule.
- Both use the established `try: from . import git_blob_stream / except: import …` fallback, as `evidence_currency.py` does.

## API / semantics compatibility
- `_blob_digests(root, commit, paths) -> dict[str, str | None]` unchanged: duplicates hashed once in first-seen order; missing → `None`; any object type hashed (`<rev>:<dir>` is a tree); failed/desynchronised child → every path `None`. No cache existed; none added.
- `git_blob_hashes(repo, commit, files) -> (dict, str | None)` unchanged: missing or non-blob → `None`; error slot still `None`; unread paths stay `None`.
- Equivalence: `_blob_digests` **equal** on 5 specs (tree, missing, duplicate); `git_blob_hashes` **equal** on blob-only specs (missing, duplicate).
- The old `git_blob_hashes` never drained a non-blob body, so a tree spec desynchronised the buffered reader and corrupted later entries (observed: the duplicate `src/lib.rs` digest overwritten with `None`). The reader drains non-blob content, removing that latent defect; inventory specs are files, so no current result changes. Encoding is now `surrogateescape` (old strict UTF-8); a malformed size maps to `None` instead of raising `ValueError` — both fail closed.
- `canonical_record_digest`, `_canonical_bytes`, `identity_key` untouched.

## `test_control_c` diagnosis — category (i), fixture invalidated by the rule
- Reproduced at pristine HEAD in a detached sparse worktree (`7d2bd4002`): **17 ran, 1 fail**, identical `DRIFTED != CURRENT`.
- Cause: the fixture's only commit adds `data.txt`, which touches no `BUILD_RELEVANT_PATHS`, so `Repo.candidate(head)` is `None` (verified directly). `CURRENT` requires a non-`None` candidate and `candidate(observed_at) == candidate(HEAD)` (`evidence_currency.py` ~1092–1100); the record falls to `DRIFTED`. That is deliberate fail-closed behaviour, not a diff defect and not environmental.
- History: test last touched `ca0dae55e` (2026-12-07); the candidate rule landed at `f7a0d33b4` / `93d42fc5e` (2026-12-08).
- Fix: `_write_build_input` (`src/lib.rs`) before the commit, mirroring `test_evidence_currency.FreshnessCandidate`. The control is not weakened: a claimed HEAD with a wrong input is still `INCONSISTENT`; the positive half now has a candidate.

## Tests (observed)
- `test_record_identity`: **17 ran, 17 OK** (was 16 OK + 1 pre-existing failure). `test_git_blob_stream`: **15 ran, 15 OK**. `test_evidence_currency`: **11 ran, 11 OK**.
- `test_absent_tool_not_run` (imports `consumer_closure`): **25 ran, 25 OK**.
- `test_sarif_adapter`: **34 ran, 2 failures** — pre-existing corpus-total assertions (`SAFETY-SITES` 4111 vs 3953; candidate commit), identical at pristine HEAD; no blob hashing involved.
- `test_evidence_preservation`: **25 ran, 1 error** — identical pre-existing `PRESERVATION_REFUSED_EXPORT_FABRICATED` at pristine HEAD.

## Memory
- Control, 8 MiB blob, `tracemalloc` peak: old `_blob_digests` **16.06 MiB** (buffered stdout + `BytesIO` copy) vs new **0.88 MiB** (~18×); new `git_blob_hashes` **0.88 MiB**, bounded by chunk size.
- `evidence_currency.py --freshness --list`, **one** capped run: `available` **37 GiB** immediately before; cap **4 GiB** (AGENTS §24.4 `min(4g, available-8g)`, stricter than the brief's 8 GiB and >10× the post-migration peak); rc **0**, no OOM. Child `ru_maxrss` **401,092 KiB** (391.7 MiB); cgroup `memory.peak` **369,610,752 B** (352.5 MiB); reserve ~33 GiB.
- **1255 scanned**, classifications unchanged: `CURRENT=11, DRIFTED=14, OBSERVED_ON_OTHER_LINEAGE=25, NO_OBSERVATION=1176, INCONSISTENT=29`; candidate `ffb7ec426`; same 11 CURRENT records as the previous receipt.

## Residual
- `record_identity._git_bytes` (rev-parse) and `_is_ancestor` (merge-base) stay buffered but scalar; `consumer_closure` still runs `cat-file -e` (scalar) and one `cat-file blob`. No whole-population git output remains in either module.
- Not addressed: the A16 `lru_cache` blob reader and `preservation.iter_blobs` per-blob materialisation named in `forensics/GIT-BLOB-STREAM-2026-12-08.md`; per-record JSON parse.

## NOT_RUN
Any Rust build/test, court/Docker, `cargo`, publish; mutation of evidence, pins or ledger; commit/push. Freshness elapsed wall time was not instrumented (not an acceptance item).
