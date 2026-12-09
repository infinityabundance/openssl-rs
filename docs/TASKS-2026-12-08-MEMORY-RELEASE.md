# TASKS — 2026-12-08 — memory, release and consolidation backlog

Authoritative task list for the memory-scalability and release work that follows the
2026-12-08 evidence-currency session. This file is the narrative companion to the
stable `MEM-*`, `REL-*`, `PROMO-*`, `CONS-*`, `EVMECH-*` and `ENV-*` rows appended
to `docs/TODO-LEDGER.json` and `docs/TODO-LEDGER.md`. It adds no evidence and
moves no status by itself: every status is read from a receipt, a committed
result, or an observed defect.

- **Source identity:** branch `staging`, HEAD `497d7cfad`. The ledger's
  `integration_head` is `b198cbdf3`; the last build-relevant commit
  (`src/`, `Cargo.toml`, `Cargo.lock`, `build.rs`) is `c9eac5264` and
  `src_fingerprint` is `68897a0d…` (`docs/HANDOFF-2026-12-08.md` §7).
- **Scope note:** no Rust build, court, Docker step or `--freshness` run was
  performed to produce this list. It is derived from source inspection and the
  committed receipts named below.

## Status vocabulary (evidence thresholds)

| Status | Meaning here |
|---|---|
| `DONE` | a committed receipt or branch result demonstrates the stated requirement in full. |
| `PARTIAL` | a named sub-part has evidence, but the stated requirement is not met. The sub-part is cited. |
| `OPEN` | no evidence of completion; a defect or gap is observed at the cited line. |
| `BLOCKED` | a named external prerequisite (build venue, crates.io token, Docker socket, FRF venue) is absent. |

The JSON ledger's `statuses` array was extended with `PARTIAL`; the
`docs_consistency.py` ledger check accepts programmatically declared statuses
(`forensics/tools/docs_consistency.py:1089-1092`) and counts only the five
original statuses plus the total, so the extension is additive and does not
weaken the check.

## Defects observed (exact citations)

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
| 4 | `MEM-01` | Remove unbounded raw-blob caching in `evidence/a16/build_evidence.py`. | OPEN | `@lru_cache(maxsize=None)` at `build_evidence.py:802`; full `result.stdout` cached at `:825`. | none |
| 5 | `MEM-02` | Stream Git subprocess output in `evidence_currency.py::batch_sha256`. | OPEN | `capture_output=True` `:448-454`; `io.BytesIO(completed.stdout)` `:455`. | none |
| 6 | `MEM-03` | Stream Git subprocess output in `record_identity.py` (`_blob_digests`). | OPEN | `_git_bytes` `:366-379`; `io.BytesIO(out)` `:401`. | none |
| 7 | `MEM-04` | Route `--freshness` through the existing streaming code path. | OPEN | `freshness_report` calls buffered `batch_sha256` at `:994`; the `afdf9a227` streamed path is corpus-only (`classify` `:611-645`). | none |

## 2. MEMORY / P1 — reduce work and live objects

| Order | ID | Requirement | Status | Evidence / citation | Venue / token |
|---|---|---|---|---|---|
| 11 | `MEM-05` | Fuse hashing with media-type detection. | OPEN | Hash and media-type are separate passes today (no fused reader exists). | none |
| 10 | `MEM-06` | Streaming canonical JSON hashing. | OPEN | `canonical_record_digest` materialises via `_canonical_bytes` (`record_identity.py:338-358`). | none |
| 12 | `MEM-07` | Release parsed objects immediately after extracting required facts. | PARTIAL | Done for `evidence_graph` (`b73730aca`) and `evidence_currency.classify` (`afdf9a227`); not audited across all producers (e.g. `build_evidence.py`). | none |

## 3. MEMORY / P2 — deduplicate and bound metadata

| Order | ID | Requirement | Status | Evidence / citation | Venue / token |
|---|---|---|---|---|---|
| 13 | `MEM-08` | Deduplicate hashing by immutable Git object identity. | OPEN | Specs are deduplicated by string only (`batch_sha256` `unique`, `:442`); identical blobs at different paths are re-hashed. | none |
| 8 | `MEM-09` | Bounded metadata caches. | OPEN | Unbounded `lru_cache` at `build_evidence.py:802` is the concrete case; `Repo._tree_paths`/`_candidate_cache` are per-run and unbounded (`evidence_currency.py:310-311`). | none |
| 14 | `MEM-10` | Out-of-core evidence indexing (SQLite) if needed. | OPEN | Conditional on `MEM-17` measurements; no index exists. | none |

## 4. MEMORY / P3 — incremental verification

| Order | ID | Requirement | Status | Evidence / citation | Venue / token |
|---|---|---|---|---|---|
| 32 | `MEM-11` | Merkle-based incremental verification. | OPEN | No Merkle structure exists in the currency tools. | none |
| 33 | `MEM-12` | Verified incremental dependency invalidation. | OPEN | `EVIDENCE-REBASE-DECISION` is OPEN; invalidation is whole-corpus today. | none |

## 5. MEMORY / INFRA — shared modules and the batch reader

| Order | ID | Requirement | Status | Evidence / citation | Venue / token |
|---|---|---|---|---|---|
| 1 | `MEM-13` | New shared modules `forensics/tools/{git_blob_stream,evidence_stream,bounded_cache}.py` with tests `test_{git_blob_stream,evidence_stream,memory_scaling}.py`. | OPEN | None of the six files exist (`ls` observed absent). | none |
| 2 | `MEM-14` | Persistent `git cat-file --batch` reader: bounded request scheduling, exact-length reads, protocol validation, checked exit status, reliable cleanup, no unbounded buffer, no pipe deadlock. | OPEN | No persistent reader exists; current callers buffer (`evidence_currency.py:448-455`, `record_identity.py:398-401`). | none |
| 3 | `MEM-15` | Preserve hardened JSON parser/refusal semantics; stream only after equivalence for malformed input, duplicate keys, numeric representations and all negative controls. | OPEN | `forensics/tools/harden.py` (54,477 B) defines `PH_REFUSED_*` (`:89-101`) and `loads` (`:576`); a16 duplicate-key control at `build_evidence.py:456-465`. Equivalence gate not built. | none |

## 6. MEMORY / INVARIANTS — prove the change is behaviour-preserving

| Order | ID | Requirement | Status | Evidence / citation | Venue / token |
|---|---|---|---|---|---|
| 15 | `MEM-16` | Population coverage unchanged; SHA-256 digests identical; classifications identical; negative controls retained; deterministic output preserved; identity enforcement preserved; missing/truncated blobs fail closed; resource exhaustion fails closed; full reference verification retained; peak memory measurably reduced; identity-field differences from producer source changes explicitly accounted for. | OPEN | Acceptance set for `MEM-01`–`MEM-15`; not yet demonstrated. Baselines exist: `docs/RE-FREEZE-PLAN.md` streaming tables. | none |
| 16 | `MEM-17` | Memory scalability court over synthetic populations measuring peak RSS, cgroup peak, anonymous memory, file-cache, time, bytes processed, cache effectiveness, cold and warm. | OPEN | No court exists; `AGENTS.md` §6.1 names peak-RSS/cgroup/`RLIMIT_DATA`/host-reserve as the required quantities. | none |
| 17 | `MEM-18` | Adopt maturity levels M0–M7; immediate target M3–M4. | OPEN | No M0–M7 definition found in the tracked docs. | none |
| 18 | `MEM-19` | Targets ratified by controlled benchmarking: freshness 9.83→1.00 GiB; full sigstore 6.50→1.00 GiB; in-process 4.30→0.50 GiB. | PARTIAL | Starting points recorded in `AGENTS.md` §6.1 (freshness 9.83 GiB; later 14.08 GiB at `d61f3b959`; sigstore 6.50 GiB; in-process 4.30 GiB). Targets not yet ratified. | none |

## 7. RELEASE / EVIDENCE — make the release evidence coherent

| Order | ID | Requirement | Status | Evidence / citation | Venue / token |
|---|---|---|---|---|---|
| 26 | `REL-01` | Bring the constant-time gate into the identity model. | OPEN | `docs/HANDOFF-2026-12-08.md` §3: 0.0.65 CT is `NOT_RECONSTRUCTIBLE_AT_HEAD`; `CT-MATRIX.md` is prose with no `observed_at`. | none (audit); build for re-run |
| 27 | `REL-02` | The 1,000-family corpus. | PARTIAL | `CI-STRATUM-PHASE24` OPEN: seal at 223/226, `DOWNSTREAM-1000-SEAL` fails. | build venue |
| 28 | `REL-03` | curl and OpenSSH courts. | PARTIAL | Courts/inventories exist (`forensics/downstream/curl-hybrid/`, `evidence/safe-compatible/openssh/`); exact HEAD claim status is `docs/CHECKPOINT.json` `next_task` (`CLAIM-APPLICABILITY-AUDIT-REMAINDER`). | build venue for re-run |
| 29 | `REL-04` | Split ABI surface and single-ownership witnesses. | PARTIAL | Retained split CT record `147b7b72…` (`evidence/release-split/CT-MATRIX.md`); witness claim status still pending. | build venue |
| 25 | `REL-05` | Resolve outstanding identity-pin and evidence-overlay semantics. | PARTIAL | Pins reconciled (`d806e58ae`, `resolved=10 missing=0 drift=0`); A20→A21 overlay distinguished (`f06188280`, `eae053dc0`); `EVIDENCE-REBASE-DECISION` still OPEN. | none |
| 30 | `REL-06` | Establish a coherent reproducible candidate at the current development version. | OPEN | `EVIDENCE-DETERMINISM` blocked by the absent external FRF venue (`CI-PROMOTE`). | FRF venue |
| 31 | `REL-07` | Regenerate authoritative public status documents from that candidate. | OPEN | Depends on `REL-06`; status docs are stale relative to `staging`. | FRF venue |

## 8. PROMOTION / PRODUCT — ship it

| Order | ID | Requirement | Status | Evidence / citation | Venue / token |
|---|---|---|---|---|---|
| 36 | `PROMO-01` | Make the split pair the default build. | BLOCKED | `docs/HANDOFF-2026-12-08.md` §2: needs two crate builds, a link and L4/L7 re-validation. See `forensics/rt-split/DEFAULT-BUILD-RECEIPT.md`. | build venue |
| 37 | `PROMO-02` | Publish 0.0.65. | BLOCKED | `evidence/release-0.0.65/PUBLICATION.md:11,16`: `error: no token found`; crates.io serves the previous version. | crates.io token |
| 38 | `PROMO-03` | Update `main` from `843c91c09`. | BLOCKED | `origin/main` is `843c91c09`; `CI-PROMOTE` OPEN (required checks fail: evidence determinism + phase-24 seal). | FRF venue + seal |
| 39 | `PROMO-04` | Complete the staging promotion / resolve the receipt-checker CI failure. | BLOCKED | `/var/run/docker.sock` permission denied; courts steps 3–10,14 `NOT_RUN`; 27 pre-existing regressions vs baseline `0a86e1252`; `--update` forbidden (`forensics/CI-COURTS-JOB-VERIFICATION-2026-12-08.md`). | Docker socket |
| 35 | `PROMO-05` | Close the remaining evidence inconsistencies without weakening gates. | OPEN | `--check` still `inconsistent-at-base=5`; 23 stale artefacts; `EVIDENCE-REBASE-DECISION` OPEN. | none |

## 9. CONSOLIDATION — scale and earn the closure

| Order | ID | Requirement | Status | Evidence / citation | Venue / token |
|---|---|---|---|---|---|
| 34 | `CONS-01` | Verification scalability: incremental cost proportional to changed evidence. | OPEN | Depends on `MEM-11`/`MEM-12`; whole-corpus scans today. | none |
| 41 | `CONS-02` | First fully earned `SAFE_COMPATIBLE` closure via the OpenSSH dependency-closure campaign. | OPEN | `docs/CHECKPOINT.json` `deferred_next_task`: five arithmetic groups `BLOCKED_TECHNICAL` on FRC-1/2/4 PARTIAL and FRC-6 ABSENT. | FRC-6 executed-trace venue |
| 40 | `CONS-03` | Competitive performance measurement vs OpenSSL, rustls, AWS-LC, BoringSSL. | BLOCKED | Blocked by build venue; `PERF-WORKLOAD-TIMED-OPS-DECLARATION` is a prerequisite. | build venue |

## 10. EVIDENCE-MECHANISM IMPROVEMENTS

| Order | ID | Requirement | Status | Evidence / citation | Venue / token |
|---|---|---|---|---|---|
| 20 | `EVMECH-01` | Determinism across independent isolated environments. | OPEN | `EVIDENCE-DETERMINISM` blocked by the absent external FRF venue (`forensics/EVIDENCE-DETERMINISM-DIAGNOSIS-2026-12-08.md`). | FRF venue |
| 21 | `EVMECH-02` | OS-enforced read-only snapshot isolation and restricted external inputs. | PARTIAL | Read-only per-identity worktrees and enforced snapshot execution exist (`5b80d4a42`, `918575ed1`); OS read-only mount and restricted inputs not established, and the court bind-mount defect stands (`AGENTS.md` §6). | build venue |
| 22 | `EVMECH-03` | Transactional evidence install/rollback with a manifest/generation pointer. | OPEN | No install/rollback mechanism exists. | none |
| 23 | `EVMECH-04` | Digest-bound prerequisite closure. | OPEN | Identity-aware check A exists (`e225a46d5`, 845→844) but 844 genuine `unwired_function_in_the_current_stratum` findings remain; not digest-bound. | none |
| 9 | `EVMECH-05` | NUL-delimited dirty-tree detection checking both rename endpoints. | OPEN | Defect at `evidence_currency.py:412-428` (`text[3:]` applied to rename source field). | none |
| 24 | `EVMECH-06` | Explicit identity for commit-plus-overlay input state. | PARTIAL | Overlay distinguished from clean readers (`f06188280`, `eae053dc0`); explicit identity field not adopted (`EVIDENCE-REBASE-DECISION` Option D pending). | none |

## 11. ENVIRONMENT

| Order | ID | Requirement | Status | Evidence / citation | Venue / token |
|---|---|---|---|---|---|
| 19 | `ENV-01` | Add the memguard installer to the environment setup wherever sessions run. | OPEN | On this host `~/.cargo/bin/cargo` and `rustc` are symlinks to `rustup` and `~/.cargo/bin/rustup.real` is absent; `forensics/tools/memguard/install.sh` exists but was not applied. Per `AGENTS.md` §26 the wrapper fails closed. | none |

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
