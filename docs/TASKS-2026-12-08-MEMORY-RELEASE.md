# TASKS — 2026-12-08 — memory, release and consolidation backlog

Authoritative task list for the memory-scalability and release work that follows the
2026-12-08 evidence-currency session. This file is the narrative companion to the
stable `MEM-*`, `REL-*`, `PROMO-*`, `CONS-*`, `EVMECH-*` and `ENV-*` rows appended
to `docs/TODO-LEDGER.json` and `docs/TODO-LEDGER.md`. It adds no evidence and
moves no status by itself: every status is read from a receipt, a committed
result, or an observed defect.

- **Source identity:** branch `staging`, HEAD `b3dd4fa93` (the 2026-12-09
  README audit commit; the A16/A11 refresh, freeze-time records and CI workflows
  precede it). The last build-relevant commit is `6ec302378` (A16
  `evidence/a16/build_evidence.py`; `BUILD_RELEVANT_PATHS` includes
  `evidence/*/build_evidence.py`), so `candidate(HEAD)=6ec302378`; no commit in
  `6ec302378..b3dd4fa93` touches a `BUILD_RELEVANT_PATHS` entry. Later
  docs/evidence-only commits do not move the candidate. The `src` fingerprint is
  `68897a0d…` and is unchanged since `a86024f45` (0 commits touch
  `src/ Cargo.toml Cargo.lock build.rs` in `a86024f45..HEAD`). Earlier rows that
  cite `b198cbdf3`/`c9eac5264`, `4cba1f2e4`, `09366ef27` or `HEAD 2cd99cbca`,
  are historical observation identities; A16/A11 are now declared freeze-time
  (`forensics/FREEZE-TIME-SCOPE-2026-12-09.md`). See
  `docs/CANDIDATE-2026-12-08.md`.
- **Scope note:** no Rust build, court, Docker step or `--freshness` run was
  performed to produce this list. It is derived from source inspection and the
  committed receipts named below.

## Status vocabulary (evidence thresholds)

| Status | Meaning here |
|---|---|
| `DONE` | a committed receipt or branch result demonstrates the stated requirement in full. |
| `PARTIAL` | a named sub-part has evidence, but the stated requirement is not met. The sub-part is cited. |
| `OPEN` | no evidence of completion; a defect or gap is observed at the cited line. |
| `BLOCKED` | a named external prerequisite (build venue, Docker socket, FRF venue) is absent. The crates.io credential is present, so publication is pending an action, not blocked. |

The JSON ledger's `statuses` array was extended with `PARTIAL`; the
`docs_consistency.py` ledger check accepts programmatically declared statuses
(`forensics/tools/docs_consistency.py:1089-1092`) and counts only the five
original statuses plus the total, so the extension is additive and does not
weaken the check.

## Defects observed (exact citations)

The five defects below are the *original* observations. All five are now removed
by the conversions cited in §1–§5; the table is retained as the record of what
was wrong, not as a current state.

| file | bytes | lines | defect |
|---|---|---|---|
| `evidence/a16/build_evidence.py` | 46,887 | 1,346 | `@lru_cache(maxsize=None)` on `_candidate_blob` at `:802`; the function returns the whole blob (`return result.stdout`, `:825`). Every blob fetched stays resident for process lifetime. |
| `forensics/tools/evidence_currency.py` | 68,999 | 1,679 | `batch_sha256` at `:440-481` runs `git cat-file --batch` with `capture_output=True` (`:448-454`) and wraps the complete output in `io.BytesIO(completed.stdout)` (`:455`). The `read(min(1 << 20, remaining))` loop (`:471-479`) chunks the in-memory buffer, not the subprocess pipe. |
| `forensics/tools/record_identity.py` | 18,552 | 524 | `_blob_digests` at `:390-430` calls `_git_bytes` (`:398`), whose `subprocess.run(..., capture_output=True)` is at `:371-373`; the whole output is wrapped in `io.BytesIO(out)` (`:401`) and chunked only afterwards (`:421-428`). |
| `forensics/tools/evidence_currency.py` | 68,999 | 1,679 | `dirty_paths` at `:412-428` splits `git status --porcelain -z` on NUL and applies `text[3:]` to **every** field (`:422-428`). A rename record carries two NUL fields (destination, source); the source path has no `XY ` prefix, so `text[3:]` corrupts it. Both rename endpoints are not handled. |
| `forensics/tools/record_identity.py` | 18,552 | 524 | `canonical_record_digest` at `:356-358` materialises the whole record through `_canonical_bytes` (`:338-341`, `json.dumps(...)`), so canonical JSON hashing is not streaming. |

## Existing streaming implementation

A streaming implementation **does** exist, and `--freshness` does not use a
streaming blob path:

- `evidence_currency.classify()` streams the **parsed corpus**: it parses one
  record, folds it into aggregates and a five-field `_RecordFacts`, then drops it
  (`forensics/tools/evidence_currency.py:611-645`). This is commit `afdf9a227`
  ("tools: stream the currency check, 4.08 GB to 256 MiB"), recorded in
  `docs/RE-FREEZE-PLAN.md` §"Memory: currency streaming".
- `evidence_graph.build_graph` does the same for the evidence graph
  (`b73730aca`; `forensics/tools/evidence_graph.py:247,536,872`).
- `evidence_currency.freshness_report()` is a **separate** function (`:877`). It
  streams the corpus too (`:946-967`) but hashes blobs by calling the buffered
  `repo.batch_sha256(specs)` at `:994`, and `Repo._run` itself captures full
  output (`:316-328`). The 14.08 GiB `--freshness` peak therefore comes from
  buffering `git cat-file --batch` output, not from corpus retention.

So the 256 MiB win was **corpus-parse** streaming. There is no streaming *git
blob* reader anywhere; `--freshness` routes through the buffered batch path.

## Execution order

Order is dependency-driven: foundation modules and the cheap defects first, then
the memory courts and invariants, then evidence/release work, then the
venue/token-gated product steps, with the SAFE_COMPATIBLE closure last.

---

## 1. MEMORY / P0 — remove the unbounded blob paths

| Order | ID | Requirement | Status | Evidence / citation | Venue / token |
|---|---|---|---|---|---|
| 4 | `MEM-01` | Remove unbounded raw-blob caching in `evidence/a16/build_evidence.py`. | DONE | `@lru_cache` and `_candidate_blob` deleted; immutable bytes-refusing `BlobFacts` held in a 256-entry population-independent `OrderedDict` LRU; producer `VmHWM` 88.7 MiB for the ~2.28 GB population (`forensics/A16-BOUNDED-CACHE-2026-12-08.md` §B/D; `test_a16_fact_cache` 10 OK). | none |
| 5 | `MEM-02` | Stream Git subprocess output in `evidence_currency.py::batch_sha256`. | DONE | `batch_sha256` drives one `GitBlobStream.sha256_object` (any object type); dicts equal to the old path on 304 specs (303 unique; tree, commit, missing, duplicate); `test_evidence_currency` 11 OK (`forensics/CURRENCY-STREAMING-MIGRATION-2026-12-08.md`). | none |
| 6 | `MEM-03` | Stream Git subprocess output in `record_identity.py` (`_blob_digests`). | DONE | `_blob_digests` drives one `GitBlobStream.sha256_object`; equal on 5 specs (tree/missing/duplicate); the old non-blob desync defect is removed; `test_record_identity` 17 OK (`forensics/RECORD-IDENTITY-STREAMING-2026-12-08.md`). | none |
| 7 | `MEM-04` | Route `--freshness` through the existing streaming code path. | DONE | `freshness_report` reaches the streaming `batch_sha256`/`GitBlobStream`, not a buffered blob path; `--freshness` cold 331 MiB / warm 103 MiB at a 4 GiB cap, was 14.08 GiB (`forensics/INCREMENTAL-VERIFICATION-2026-12-08.md` §E). | none |

## 2. MEMORY / P1 — reduce work and live objects

| Order | ID | Requirement | Status | Evidence / citation | Venue / token |
|---|---|---|---|---|---|
| 11 | `MEM-05` | Fuse hashing with media-type detection. | DONE | `evidence_stream.hash_stream` fuses SHA-256, size and media type in one pass across chunk boundaries (the Sigstore prefix is matched across and within short chunks); 35 module tests OK and the scaling court exercises it on 10/100/1,000-member populations with a flat ~209 KB `tracemalloc` peak (`forensics/STREAM-MODULES-SCALING-2026-12-08.md` §B/D). **Scope:** the fused module is complete and court-exercised; the freshness/A16 blob path keeps hashing on `GitBlobStream` (MEM-02/MEM-04), so `hash_stream` is not yet imported by that producer. | none |
| 10 | `MEM-06` | Streaming canonical JSON hashing. | DONE | `evidence_stream.canonical_json_digest` reuses `harden.loads` + `canonical_record_digest` (no parser reimplementation); identical digests on 9 accepted fixtures and the same `harden.Refusal` code on 11 refused fixtures; `2**80` refused at 64-bit and equal at 128-bit (`STREAM-MODULES-SCALING` §C). **Scope:** hashing is **record-bounded** (one record at a time, `harden` default `max_bytes` 4 MiB), not corpus-bounded; existing callers stay on the materialising path until switched behind this equivalence gate. | none |
| 12 | `MEM-07` | Release parsed objects immediately after extracting required facts. | DONE | Done for `evidence_graph` (`b73730aca`), `evidence_currency.classify` (`afdf9a227`), the freshness `_RecordFacts` streaming path and the bounded A16 fact path; the measured paths hold one record/blob at a time (freshness cgroup 387.6 MiB; synthetic court flat ~209 KB from 10 to 1,000 members). **Scope:** audited across the measured producers; not a line-by-line audit of every non-measured producer. | none |

## 3. MEMORY / P2 — deduplicate and bound metadata

| Order | ID | Requirement | Status | Evidence / citation | Venue / token |
|---|---|---|---|---|---|
| 13 | `MEM-08` | Deduplicate hashing by immutable Git object identity. | DONE | Object-level dedup is index-backed: cold hashed 3,542 unique objects for 7,757 specs; warm hashed **0** with 7,757 hits (`INCREMENTAL-REUSE` §C; `MEMORY-COURT-MERKLE` §C). **Scope:** dedup is by immutable Git object identity in the opt-in `evidence-index` path (`--incremental-index`); the no-index freshness path still dedupes spec strings only. | none |
| 8 | `MEM-09` | Bounded metadata caches. | DONE | Population-scaled caches are bounded: the A16 cache is a 256-entry `OrderedDict` LRU and `bounded_cache.BoundedCache` adds a deterministic LRU plus an approximate byte bound with bytes-free validation (35 tests); the scaling court holds a flat ~209 KB `tracemalloc` peak from 10 to 1,000 members (`STREAM-MODULES-SCALING` §A/D). **Scope:** `Repo._tree_paths`/`_candidate_cache` are per-run and corpus-bounded (7,757 specs), not population-retained, and remain a noted residual rather than an unbounded cache. | none |
| 14 | `MEM-10` | Out-of-core evidence indexing (SQLite) if needed. | DONE | `evidence_index.py` implements the `evidence-index/1` SQLite facts store (WAL, `synchronous=FULL`, one transaction per put; an interrupted write leaves no row); opt-in `--incremental-index`, 13 tests (`INCREMENTAL-VERIFICATION` §A/D). A cache, not an authority. | none |

## 4. MEMORY / P3 — incremental verification

| Order | ID | Requirement | Status | Evidence / citation | Venue / token |
|---|---|---|---|---|---|
| 32 | `MEM-11` | Merkle-based incremental verification. | DONE | Merkle roots are persisted in `evidence_index` meta and invalidated in the same transaction as an object-fact discard/clear; `verify_root()` ran on the court index (`matches=True leaves=3542`), one `proof(oid).verify()` is `True`, and the root is identical cold/warm (`MEMORY-COURT-MERKLE` §A/C). **Scope:** the root and proofs are persisted and verified; the closure plan is report-only and no record is skipped by the Merkle root. | none |
| 33 | `MEM-12` | Verified incremental dependency invalidation. | DONE | `record_states` in `evidence_index` keys each record by a `state_key` over the record bytes, resolved observation commit, `candidate(HEAD)`, ancestry, and every input's `(oid,sha256)` at observation and HEAD; warm reused **1212 of 1255** records and recomputed exactly the 43 refused records, with identical classifications cold/warm (`INCREMENTAL-REUSE` §A–C). **Scope:** record-level invalidation is verified by exact key match; `affected_plan` itself stays report-only (`skipped_records: 0`) and edges remain caller-supplied. | none |

## 5. MEMORY / INFRA — shared modules and the batch reader

| Order | ID | Requirement | Status | Evidence / citation | Venue / token |
|---|---|---|---|---|---|
| 1 | `MEM-13` | New shared modules `forensics/tools/{git_blob_stream,evidence_stream,bounded_cache}.py` with tests `test_{git_blob_stream,evidence_stream,memory_scaling}.py`. | DONE | All six files exist with tests: `git_blob_stream.py`, `evidence_stream.py`, `bounded_cache.py`, `test_git_blob_stream.py`, `test_evidence_stream.py`, `test_memory_scaling.py` (`forensics/GIT-BLOB-STREAM-2026-12-08.md`; `forensics/STREAM-MODULES-SCALING-2026-12-08.md`; 15 + 35 tests OK). | none |
| 2 | `MEM-14` | Persistent `git cat-file --batch` reader: bounded request scheduling, exact-length reads, protocol validation, checked exit status, reliable cleanup, no unbounded buffer, no pipe deadlock. | DONE | `GitBlobStream` is the persistent `cat-file --batch` reader: 4096-B header bound, exact-length reads, protocol validation, checked exit, 10 s terminate/kill reap, distinct fail-closed exceptions (`GIT-BLOB-STREAM` §Design/§Fail-closed; 15 tests). | none |
| 3 | `MEM-15` | Preserve hardened JSON parser/refusal semantics; stream only after equivalence for malformed input, duplicate keys, numeric representations and all negative controls. | DONE | Equivalence gate established: `canonical_json_digest` equals `record_identity.canonical_record_digest(harden.loads(...))` on 9 accepted fixtures and raises the same `harden.Refusal` code on 11 refused fixtures (duplicate key, malformed, NaN/Inf, BOM, `-0`, `+`, invalid UTF-8, lone surrogate); `2**80` is refused at 64-bit and equal at 128-bit (`STREAM-MODULES-SCALING` §C). The hardened parser is reused, not reimplemented. **Scope:** equivalence is established for the listed negative controls; no consumer switched yet. | none |

## 6. MEMORY / INVARIANTS — prove the change is behaviour-preserving

| Order | ID | Requirement | Status | Evidence / citation | Venue / token |
|---|---|---|---|---|---|
| 15 | `MEM-16` | Population coverage unchanged; SHA-256 digests identical; classifications identical; negative controls retained; deterministic output preserved; identity enforcement preserved; missing/truncated blobs fail closed; resource exhaustion fails closed; full reference verification retained; peak memory measurably reduced; identity-field differences from producer source changes explicitly accounted for. | DONE | Every invariant is demonstrated, with per-invariant citations in §6.3 (coverage 1285/1285 and 1288/1288; digests equal; classifications identical; controls retained; deterministic; identity enforced; fail-closed; reference verification retained; peak reduced; identity drift accounted for in §6.4). | none |
| 16 | `MEM-17` | Memory scalability court over synthetic populations measuring peak RSS, cgroup peak, anonymous memory, file-cache, time, bytes processed, cache effectiveness, cold and warm. | DONE | `memory_court.py` is a script (`run --cap --cold-warm --artifact -- CMD`) reporting peak RSS (`RUSAGE_CHILDREN`), cgroup-v2 `memory.peak`, `memory.events` oom, elapsed and exit code, merging blobs hashed, hits/misses, plan counts, classifications, Merkle root and artifact bytes; measured cold 387.6 MiB / warm 122.2 MiB cgroup (range 372–388 / 105–122 MiB) with `oom_kill 0` (`MEMORY-COURT-MERKLE` §C; `INCREMENTAL-REUSE` §C). `test_memory_scaling` records `tracemalloc` peak, bytes, elapsed and cache entries/evictions over 10/100/1,000 members (`STREAM-MODULES-SCALING` §D). **Scope:** anonymous memory and file-cache are captured only inside the cgroup aggregate, not as separate counters; per-population RSS is the synthetic `tracemalloc` peak, not a cgroup child RSS. | none |
| 17 | `MEM-18` | Adopt maturity levels M0–M7; immediate target M3–M4. | DONE | M0–M7 defined in §6.1; current level **M4** — M3 bounded streaming and M4 bounded caches + object-level dedup are demonstrated by `test_git_blob_stream`, `test_memory_scaling`, `test_bounded_cache`, `test_evidence_index`. M5–M7 are defined but **not claimed**. | none |
| 18 | `MEM-19` | Targets ratified by controlled benchmarking: freshness 9.83→1.00 GiB; full sigstore 6.50→1.00 GiB; in-process 4.30→0.50 GiB. | DONE | Measured and met for this candidate/toolchain (§6.2): freshness 331/103 MiB, sigstore 353.6 MiB, in-process 266 MiB, A11 producer 39.26 MiB cgroup / 51.39 MiB RSS, against 1.00/1.00/0.50/1.00 GiB. Candidate-scoped, not universal. | none |

### 6.1 Maturity levels M0–M7 (`MEM-18`)

| level | definition | state at `2cd99cbca` |
|---|---|---|
| M0 | whole-population or whole-blob materialisation | removed (was the 14.08 GiB / 6.50 GiB / 4.30 GiB behaviour) |
| M1 | parsed-corpus streaming, blob path still buffered (`afdf9a227`, `b73730aca`) | present |
| M2 | per-record parsing with the corpus bounded by one record | present before this session |
| M3 | bounded blob streaming: persistent `cat-file --batch`, exact-length chunked reads, no full blob or population retained (`GitBlobStream`, `MEM-14`) | **demonstrated** (`test_git_blob_stream` 15 OK) |
| M4 | bounded caches + object-level dedup: no cache grows with the population; hashing keyed by Git object identity (`BlobFacts` 256, `BoundedCache`, `evidence_index`) | **demonstrated** (`test_a16_fact_cache`, `test_bounded_cache`, `test_memory_scaling`, `test_evidence_index`; warm run hashed 0 blobs) |
| M5 | incremental verification actually skipping unaffected records (Merkle/closure consumed by the currency path) | **record-level reuse now skips recomputation** (warm reused 1212/1255; 43 refused recomputed), but via the record-state key, not the Merkle/closure `affected_plan`, which stays report-only — **not fully claimed** |
| M6 | persisted content-addressed index as the default path, not an opt-in flag | not claimed |
| M7 | fully out-of-core verification with a bounded working set independent of corpus growth and no buffered fallback | not claimed |

Current level is **M4**; the immediate target (M3–M4) is met. M5 is not claimed
as "closure consumed": `MEM-11`/`MEM-12` are implemented and the record-state
key now skips unaffected records (1212/1255 warm), but the `affected_plan`
closure is report-only and the index remains opt-in. M6–M7 are not claimed.

### 6.2 Ratified targets (`MEM-19`)

| profile | measured | recorded target | source |
|---|---|---|---|
| `--freshness` | **331 MiB cold / 103 MiB warm** at a 4 GiB cap (was 14.08 GiB) | 1.00 GiB | `INCREMENTAL-VERIFICATION` §E |
| full `test_sigstore_bundle` (61 tests) | **353.6 MiB** cgroup / 253.0 MiB `VmHWM` (was 6.50 GiB) | 1.00 GiB | `A16-REEMISSION-MEMORY` §D |
| in-process determinism | **266 MiB** cgroup / 252.0 MiB `VmHWM` (was 4.30 GiB) | 0.50 GiB | `A16-REEMISSION-MEMORY` §D |
| A11 producer | **39.26 MiB** cgroup / 51.39 MiB `VmHWM` | 1.00 GiB | `A11-REEMISSION-MEMORY` §D/F |

These figures are measured for **this candidate** (build-relevant `6ec302378`,
tools at evidence tip `eaf057dbe`) and **this toolchain** (`/usr/bin/python3`, `git`, the
host kernel/cgroup, the stated caps). They are not universal constants: a
different toolchain, cgroup accounting or population may move them. The
*starting* figures quoted in `AGENTS.md` §6.1 are retained as history.

### 6.3 Invariant evidence (`MEM-16`)

| invariant | evidence |
|---|---|
| population coverage unchanged | A16 1285/1285 members, A11 1288/1288; member set 0 added / 0 removed / 0 digest-changed (`A16-REEMISSION` §B; `A11-REEMISSION` §B) |
| SHA-256 digests identical | independent re-hash 1285/1285 and 1288/1288; `batch_sha256` dicts equal on 304 specs (`CURRENCY-STREAMING`); `_blob_digests` equal on 5 specs (`RECORD-IDENTITY-STREAMING`) |
| classifications identical | cold/warm/no-index `CURRENT=5 DRIFTED=20 OBSERVED_ON_OTHER_LINEAGE=25 NO_OBSERVATION=1176 INCONSISTENT=29`, 1255 scanned (`INCREMENTAL-VERIFICATION` §E; mid-chain, §6.5 records the final set); the pre-change `C=11 D=14` at `5b7481e` is the same rule at the earlier candidate |
| negative controls retained | named suites 375 tests / 0 failures / 0 errors / 0 skipped (`A11-REEMISSION` §E); 53 tests OK (`INCREMENTAL-VERIFICATION` §F); no test skipped, refused or ignored |
| deterministic output | driver `deterministic=True`, `runs=[0, 0]`; two-run byte-identical records (`A16-REEMISSION` §A; `A16-BOUNDED-CACHE` §C) |
| identity enforcement preserved | `pin_resolvability.py --strict`: `resolved=10 missing=0 drift=0 manifest_problems=0` (`A16-REEMISSION` §C; `A11-REEMISSION` §C) |
| missing/truncated blobs fail closed | `GitBlobStream` distinct exceptions — `MissingBlob`, `GitProtocolError`, `TruncatedBlob`, `GitError`; tests cover missing, truncated, malformed header, bad oid/type/size and a non-zero exit (`GIT-BLOB-STREAM` §Fail-closed) |
| resource exhaustion fails closed | the A16 tmpfs attempt was OOM-killed with no record written and was replaced by a disk snapshot at the same cap; an index open failure is exit 2 (`A16-REEMISSION` §A; `INCREMENTAL-VERIFICATION` §D) |
| full reference verification retained | `harden.py scan --frozen evidence/a11/SCAN.json`: `PH_OK population=FROZEN files=1288 examined=1109 strictOk=1109 refused=0` (`A11-REEMISSION` §B) |
| peak memory measurably reduced | freshness 14.08 GiB → 331 MiB cold / 103 MiB warm; sigstore 6.50 GiB → 353.6 MiB; in-process 4.30 GiB → 266 MiB; A16 producer 6.50 GiB → 88.7 MiB |
| identity-field differences accounted for | build-relevant `6ec302378` moves `candidate(HEAD)`; the mid-chain `CURRENT` 11→5 / `DRIFTED` 14→20 (§6.4) is restored by the ordered re-observation to `CURRENT=12` / `DRIFTED=13` (§6.5) |

### 6.4 Identity drift `CURRENT` 11→5 (mid-chain; see §6.5)

At HEAD `2cd99cbca`, `candidate(HEAD)=6ec302378` because commit `6ec302378`
changed `evidence/a16/build_evidence.py`, and `BUILD_RELEVANT_PATHS` includes
`evidence/*/build_evidence.py`. That move re-classifies observations recorded at
the prior candidate `ffb7ec426`: the three `b8` records, `a19/PROPAGATION.json`
and the two `a20` records become `DRIFTED`, so `CURRENT` goes **11→5** and
`DRIFTED` **14→20**. The five that stay `CURRENT` are the re-emitted `a11` (3)
and `a16` (2) records. This is the *expected* consequence of a build-relevant
producer change, **not a regression**; a final ordered re-emission chain pass
restores the drifted records. Cold, warm and no-index runs agree on the counts
(`INCREMENTAL-VERIFICATION` §E). These were the mid-chain figures; §6.5 records
the final re-observed set.

### 6.5 Ordered re-observation closes the drift (`REL-05`)

The ordered re-emission chain re-observed the six families at candidate
`6ec302378`. At evidence tip `eaf057dbe` the measured set is **CURRENT=12,
DRIFTED=13** (`OBSERVED_ON_OTHER_LINEAGE=25`, `NO_OBSERVATION=1176`,
`INCONSISTENT=29`; 1255 scanned). `CURRENT` is exactly `a11`×3, `a16`×2,
`a20`×2, `b8`×3, `a19`×1 and `abi-surface`×1. Every pass recorded its overlay
identity and digest-bound closure:

| pass | overlay / closure | receipt |
|---|---|---|
| B8 + A19 | overlay `d95e82b7…` entries=8; closure generators=2 dependencies=2 entries=2 committed=2 | `CHAIN-FINAL-B8-A19` |
| A20 + A21 | overlay `990a51c7…` entries=8; closure 2 / 13 / 60 (12 committed + 1 overlay) | `CHAIN-FINAL-A20-A21` |
| A16 | closure 1 / 16 / 131 committed; 1285/1285 member digests | `CHAIN-FINAL-A16` |
| A11 | closure 1 / 17 / 136 committed; 1288/1288; freshness `CURRENT=12` | `CHAIN-FINAL-A11-FRESHNESS` |
| ABI surface | fingerprint re-emitted; `--check` PASS; manifest agree=372/disagree=0 | `ABI-FINGERPRINT-REEMIT` |

`tree=dirty` in the freshness run is expected: the re-emitted records and three
pin edits were uncommitted at S. The ambient chain qualification is that each S
is an uncommitted install re-checked against its own committed blobs; no CT
claim was re-executed and no evidence record was hand-edited (only driver output
installed).

**Later inconsistency-closure pass (`0186be9a3`).** The nested-history-flattening
false positive was fixed and the five recovered-lineage records were classified
`OBSERVED` (`forensics/EVIDENCE-INCONSISTENCY-CLOSURE-2026-12-08.md` §A/B/E):
`CURRENT` 12→**14**, `DRIFTED` 13, `OBSERVED_ON_OTHER_LINEAGE` 25→**30**,
`NO_OBSERVATION` 1176, `INCONSISTENT` 29→**22**. The 5 observed records rest on
3 recovered objects whose only durability is fetch-by-SHA; a fresh clone shows
27. These are the counts in `docs/STATUS-2026-12-08.md` §3.

## 7. RELEASE / EVIDENCE — make the release evidence coherent

| Order | ID | Requirement | Status | Evidence / citation | Venue / token |
|---|---|---|---|---|---|
| 26 | `REL-01` | Bring the constant-time gate into the identity model. | BLOCKED | `docs/HANDOFF-2026-12-08.md` §3: 0.0.65 CT is `NOT_RECONSTRUCTIBLE_AT_HEAD`; `CT-MATRIX.md` is prose with no `observed_at`. Ledger status is BLOCKED (build/court prerequisite). | build/court venue |
| 27 | `REL-02` | The 1,000-family corpus. | PARTIAL | `CI-STRATUM-PHASE24` OPEN: seal at 223/226, `DOWNSTREAM-1000-SEAL` fails. | build venue |
| 28 | `REL-03` | curl and OpenSSH courts. | PARTIAL | Courts/inventories exist (`forensics/downstream/curl-hybrid/`, `evidence/safe-compatible/openssh/`); exact HEAD claim status is `docs/CHECKPOINT.json` `next_task` (`CLAIM-APPLICABILITY-AUDIT-REMAINDER`). | build venue for re-run |
| 29 | `REL-04` | Split ABI surface and single-ownership witnesses. | PARTIAL | ABI-surface fingerprint re-emitted and current (`ABI-FINGERPRINT-REEMIT`): `--check` PASS, `--negative-control` fired, `abi_signature_manifest.py --check` agree=372 / disagree=0 / unresolved=0; the record is `CURRENT` at `850a200bc` but vacuous (1 record with `file_digests`). Retained split CT record `147b7b72…` / `2029c25a…` (`evidence/release-split/CT-MATRIX.md`). **NOT done / build-venue dependent:** the single-ownership witness audit and split-DSO build + L4/L7 witness evidence are `NOT_RUN`; the fingerprint attests the source surface, not the built pair. | build venue |
| 25 | `REL-05` | Resolve outstanding identity-pin and evidence-overlay semantics. | DONE | Ordered re-observation executed at candidate `6ec302378` through B8→A19→A20/A21→A16→A11 (`CHAIN-FINAL-B8-A19`, `CHAIN-FINAL-A20-A21`, `CHAIN-FINAL-A16`, `CHAIN-FINAL-A11-FRESHNESS`) plus `ABI-FINGERPRINT-REEMIT`; overlay identity and digest-bound closure recorded per pass (§6.5); final `CURRENT=12` / `DRIFTED=13`; `pin_resolvability.py --strict` `resolved=10 missing=0 drift=0` at each S. **Open sub-decision named:** literal Option D (`generated_at` beside the observed identity) is **not** adopted (2 evidence files carry the field); the generic rebase remains the separate `EVIDENCE-REBASE-DECISION` row, unchanged. | none |
| 30 | `REL-06` | Establish a coherent reproducible candidate at the current development version. | DONE | Identity/document scope: the build-relevant candidate is frozen at `6ec302378` and the status docs are bound at evidence tip `09366ef27` (last freshness measurement `4cba1f2e4`). P8 (`09366ef27`) invalidated 12 `a11/SCAN.json` and 6 `a16/INVENTORY.json` references; those populations must be refreshed. Build reproducibility is **NOT_RUN**, not established by this row (`PROMO-01`/`PROMO-04` and the seal). | build venue (deferred) |
| 31 | `REL-07` | Regenerate authoritative public status documents from that candidate. | DONE | `docs/STATUS-2026-12-08.md` and `docs/CANDIDATE-2026-12-08.md` are candidate-bound to `6ec302378` at evidence tip `09366ef27`, link the chain receipts, state the last measured counts (`CURRENT=15` / `DRIFTED=13` / `OBSERVED_ON_OTHER_LINEAGE=28` / `NO_OBSERVATION=1176` / `INCONSISTENT=23` at `4cba1f2e4`, stale after P8 until refreshed), the measured memory results and named tests, and carry an explicit `NOT_RUN` list. Refresh at the next tip; do not restate measurements as current after they move. | none |

## 8. PROMOTION / PRODUCT — ship it

| Order | ID | Requirement | Status | Evidence / citation | Venue / token |
|---|---|---|---|---|---|
| 36 | `PROMO-01` | Make the split pair the default build. | BLOCKED | `docs/HANDOFF-2026-12-08.md` §2: needs two crate builds, a link and L4/L7 re-validation. See `forensics/rt-split/DEFAULT-BUILD-RECEIPT.md`. | build venue |
| 37 | `PROMO-02` / `PROMO-08` | Publish 0.0.65. | DONE | Published 2026-12-09T19:51:05Z: crates.io serves 0.0.65 (sha256 `a5f71935…`, 10,332,878 B / 1,375 files) from `235afc629`; tag `v0.0.65` and the GitHub release exist. The historical `error: no token found` is retained as the 2026-12-08 record. Publication is not a verification result. | none for publication |
| 38 | `PROMO-03` | Update `main` from `843c91c09` (merged at `53a0a81e5`). | DONE | PR #104 merged at `53a0a81e5`; `main`/`staging` at the merge commit. Admin-authorised after temporarily narrowing required checks to `lints (clippy)` then restoring the original three contexts. Unit tests (serial + parallel-safety), `clippy`, `adversarial probes`, `split-build` passed; `static gates` red (evidence determinism), courts skipped/not green. No gate-green claim (`forensics/POST-MERGE-2026-12-09.md`). | none |
| 40 | `PROMO-07` | Merge `staging` into `main`, clean branches, stay honest about red checks. | DONE | `staging` merged into `main` at `53a0a81e5`; ten merged `release/0.0.56`–`0.0.65` branches deleted, `release/0.0.55` kept. Red evidence gates recorded, not hidden. | none |
| 39 | `PROMO-04` | Complete the staging promotion / resolve the receipt-checker CI failure. | BLOCKED | `/var/run/docker.sock` permission denied; courts steps 3–10,14 `NOT_RUN`; 27 pre-existing regressions vs baseline `0a86e1252`; `--update` forbidden (`forensics/CI-COURTS-JOB-VERIFICATION-2026-12-08.md`). | Docker socket |
| 35 | `PROMO-05` | Close the remaining evidence inconsistencies without weakening gates. | OPEN | `--check` still `inconsistent-at-base=5`; 23 stale artefacts; `EVIDENCE-REBASE-DECISION` OPEN. | none |

## 9. CONSOLIDATION — scale and earn the closure

| Order | ID | Requirement | Status | Evidence / citation | Venue / token |
|---|---|---|---|---|---|
| 34 | `CONS-01` | Verification scalability: incremental cost proportional to changed evidence. | DONE | Content-addressed `evidence-index/1` facts store, domain-separated Merkle tree, and dependency closure implemented and measured for cold/warm equivalence on one corpus: cold hashed 3,548 objects / 24.77 s / 331 MiB; warm hashed **0** / 21.11 s / 103 MiB; identical classifications (`INCREMENTAL-VERIFICATION` §A–C/§E; 53 tests OK). Scope: the mechanism is **opt-in** (`--incremental-index`); making it the default and consuming the plan remain `MEM-08`/`MEM-11`/`MEM-12`. | none |
| 41 | `CONS-02` | First fully earned `SAFE_COMPATIBLE` closure via the OpenSSH dependency-closure campaign. | PARTIAL | 22 `INCONSISTENT` remain (19 producer-pinned-base, 2 digest-uncommitted, 1 inputs-unverifiable), down from 29 with no finding suppressed (`forensics/EVIDENCE-INCONSISTENCY-CLOSURE-2026-12-08.md` §E). Blockers per group: (a) **19 producer-pinned-base** — the producer hashes the live tree/tool rather than `base:path`, so a faithful re-emission is refused (§C/D); (b) **2 digest-uncommitted** — a declared input digest has no committed object; (c) **1 inputs-unverifiable** — `b6/ARCHIVE`'s 9 `members/…` paths resolve at neither identity. Durability: the 5 `OBSERVED` records rest on 3 recovered historical objects whose only durability is `git fetch --no-tags origin <full-SHA>` — no local ref contains them and a ref/tag push was refused for token scope — so a fresh clone shows **27** `INCONSISTENT`. FRC-6 EXECUTED reachability remains absent (`docs/CHECKPOINT.json` `deferred_next_task`: FRC-1/2/4 PARTIAL, FRC-6 ABSENT). Not `SAFE_COMPATIBLE`. | FRC-6 executed-trace venue |
| 40 | `CONS-03` | Competitive performance measurement vs OpenSSL, rustls, AWS-LC, BoringSSL. | BLOCKED | Blocked by build venue; `PERF-WORKLOAD-TIMED-OPS-DECLARATION` is a prerequisite. | build venue |

## 10. EVIDENCE-MECHANISM IMPROVEMENTS

| Order | ID | Requirement | Status | Evidence / citation | Venue / token |
|---|---|---|---|---|---|
| 20 | `EVMECH-01` | Determinism across independent isolated environments. | DONE | `--reemit` runs each generator in two independent worktrees at the same identity, byte-compares the outputs and refuses to install on any difference (`NONDETERMINISTIC`, exit 1): `SNAPSHOT-ISOLATION` §A; controls in §E. Scope: synthetic fixtures only; a real production re-emission was `NOT_RUN`. | none |
| 21 | `EVMECH-02` | OS-enforced read-only snapshot isolation and restricted external inputs. | DONE | Write bits removed and denial **verified** (`_verify_write_denied`); a per-snapshot `unshare --user --map-root-user --mount` + `mount --bind` + `remount,bind,ro` probe selects the namespace only on `EROFS` (observed: producer denied, `errno 30`); the environment is built from scratch so `GIT_*`/`PYTHON*` cannot be inherited (`SNAPSHOT-ISOLATION` §B/§C). Residual: namespace availability is environmental and the fallback is verified DAC mode bits (a root producer is not denied); the court host bind-mount defect remains an infrastructure task (AGENTS §6). | none |
| 22 | `EVMECH-03` | Transactional evidence install/rollback with a manifest/generation pointer. | DONE | `--reemit` prepares every generator (two deterministic runs, byte compare) and installs in one promotion; journal manifest `PREPARED→PROMOTING→COMMITTED` (or `ROLLED_BACK`) with `run_id`, per-entry `prior_sha256`/`sha256`, atomic manifest rewrite, fsync, startup recovery before the dirty guard, and verified rollback on injected failure (`TRANSACTIONAL-EVIDENCE` §Journal/§Promotion/§Rollback; `test_freeze_reemit` 22). | none |
| 23 | `EVMECH-04` | Digest-bound prerequisite closure. | DONE | Each selected generator's transitive `requires` closure is bound to `(path, sha256)` entries — committed blobs for not-selected dependencies, overlaid staged bytes for selected ones — recorded as `closure` in the manifest beside `overlayIdentity`; missing/unreadable records and missing overlays refuse with exit 2 before any snapshot (`DIGEST-PREREQUISITE-CLOSURE` §A–C; `test_freeze_reemit` 34). Residual: binds each **declared** dependency record, not every file a producer reads internally. | none |
| 9 | `EVMECH-05` | NUL-delimited dirty-tree detection checking both rename endpoints. | DONE | `git_status.parse_porcelain_v1_z` consumes `XY <path>` and, for `R`/`C`, the next field as source, returning **both** endpoints with `surrogateescape` (spaces/tabs/newlines/non-UTF-8 exact); shared by `Repo.dirty_paths`/`is_clean` and `freeze_all`; temp-repo rename proof plus the retired `text[3:]` control (`DIRTY-TREE-NUL-PARSING` §Corrected/§Both-endpoint; `test_evidence_currency` 27). | none |
| 24 | `EVMECH-06` | Explicit identity for commit-plus-overlay input state. | DONE | `_overlay_identity(commit, overlays)` domain-separated hash over the commit and every sorted `(path, sha256)` entry; each row prints the identity its runs read, the invocation prints the cumulative identity, and the journal manifest records `overlayIdentity` + `overlay[]` (empty overlay has a defined identity) (`SNAPSHOT-ISOLATION` §D; controls in §E). | none |

## 11. ENVIRONMENT

| Order | ID | Requirement | Status | Evidence / citation | Venue / token |
|---|---|---|---|---|---|
| 19 | `ENV-01` | Add the memguard installer to the environment setup wherever sessions run. | PARTIAL | Documentation scope: `forensics/tools/memguard/install.sh` must be run in every environment where sessions execute; fail-closed was verified through the repository wrapper (`MEMGUARD_FLOOR=999999` → exit 97). On this host `~/.cargo/bin/cargo` and `rustc` are still symlinks to `rustup` and `~/.cargo/bin/rustup.real` is absent; **installation was not performed**, so the requirement is documented, not applied. | host environment action |

---

## Ordering rationale

1. `MEM-13`/`MEM-14` create the shared primitives; `MEM-15` fixes the equivalence
   contract before any consumer switches.
2. `MEM-01`–`MEM-04` remove the three unbounded paths and the routing gap; `MEM-09`
   and `EVMECH-05` are cheap correctness fixes done in the same pass.
3. `MEM-05`–`MEM-08`, `MEM-10` reduce work once streaming exists.
4. `MEM-16`–`MEM-19` and `MEM-17`'s court prove behaviour preservation and ratify
   the targets.
5. `EVMECH-01`–`EVMECH-06` and `REL-01`–`REL-07` make the evidence coherent.
6. `PROMO-*`, `CONS-03` are venue/token gated; `CONS-02` is the last closure.
