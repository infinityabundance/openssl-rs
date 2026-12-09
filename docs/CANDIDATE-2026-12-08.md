# CANDIDATE — 2026-12-08 — memory/release re-observation

Status document for the ordered evidence re-observation recorded on `staging` at
evidence tip `eaf057dbe`. It states only what was measured in this session's
receipts; it is **not** a promotion, qualification or `SAFE_COMPATIBLE` claim.

## 1. Identity

| quantity | value |
|---|---|
| branch / evidence tip (HEAD) | `staging` @ `eaf057dbe` (`eaf057dbec5232b70fc96b7454d31337f513aae3`, "evidence: final chain pass A11 and fresh CURRENT set") |
| build-relevant commit `S` | `6ec302378` (`6ec302378594cbe44c01c9986ca9df528a5a93b7`, "evidence: replace A16 unbounded blob cache with bounded facts") |
| candidate rule | `candidate(X)` = newest build-relevant commit at or before `X`; later evidence-only commits do not move it (`93d42fc5e`) |
| last `src/`-tree commit | `c9eac5264`; **0** commits touch `src/ Cargo.toml Cargo.lock build.rs` in `a86024f45..HEAD` (verified) |
| `src_fingerprint` | `68897a0ddbed557c967852ab04ef17464b3866447ddcfece42a74437b2f7336f` (from `docs/HANDOFF-2026-12-08.md`; not recomputed here, unchanged by the commit range above) |

The build-relevant move is `6ec302378`, which changed
`evidence/a16/build_evidence.py`; `evidence_currency.BUILD_RELEVANT_PATHS`
includes `evidence/*/build_evidence.py`. That is why the candidate is `6ec302378`
rather than the later evidence commits.

## 2. Measured results obtained this session

All values are observed outputs cited in the receipts; no value is inferred.

### 2.1 Evidence currency (candidate `6ec302378`)

Measured at `S = 1550dedf5` in the A11 pass, committed as `eaf057dbe`
(`forensics/CHAIN-FINAL-A11-FRESHNESS-2026-12-08.md` §E):

| quantity | value |
|---|---|
| records scanned | 1255 |
| with an observation / pre-work markers | 79 / 16 |
| `CURRENT` | **12** (`a11`×3, `a16`×2, `a20`×2, `b8`×3, `a19`×1, `abi-surface`×1) |
| `DRIFTED` | **13** (no chain record; changed inputs `0/13`; b3×1, frc×2, frc3×2, frc4×4, frc8×1, frc9×1, safe-compatible×2) |
| `OBSERVED_ON_OTHER_LINEAGE` | 25 |
| `NO_OBSERVATION` | 1176 |
| `INCONSISTENT` | 29 (pre-existing; A21 records declare no observation commit) |
| peak | cgroup `memory.peak` 380,096,512 B (362.5 MiB) at a 4 GiB cap; `oom 0`, `oom_kill 0`, exit 0 |

The later evidence-inconsistency closure (`0186be9a3`) moved this to
`CURRENT=14`, `OBSERVED_ON_OTHER_LINEAGE=30`, `INCONSISTENT=22`; those are the
counts in `docs/STATUS-2026-12-08.md` §3.

### 2.2 Population and re-emission results

| family | measured | source |
|---|---|---|
| A16 | 1285/1285 member digests equal committed `S` blobs **and** the installed tree; 42/42 certificate members; 0 added / 0 removed; 13 digest-changed (exactly the chain records); no absolute paths | `CHAIN-FINAL-A16` §B |
| A11 | 1288/1288 unique members; 1288/1288 digest match; `harden.py scan --frozen` `files=1288 examined=1109 strictOk=1109 refused=0 newSinceRecord=0` | `CHAIN-FINAL-A11-FRESHNESS` §B |
| B8 + A19 | rc 0, both `deterministic=True`; closure 2 / 2 / 2 (committed); diff 7 files, 15+/15− (identity fields, B8 gate digest, A19 envelope re-signature); absolute-path scan none | `CHAIN-FINAL-B8-A19` |
| A20 + A21 | rc 0, both `deterministic=True`; closure 2 / 13 / 60 (12 committed + 1 overlay); A20 `DECISION.json` sha256 == A21 `decisionDigest`; diff 5 files, 12+/12− identity fields | `CHAIN-FINAL-A20-A21` |
| ABI surface | `--check` PASS; `--negative-control` fired; `abi_signature_manifest.py --check` agree=372 / disagree=0 / unresolved=0; record `CURRENT` (vacuous: 1) | `ABI-FINGERPRINT-REEMIT` |
| pins | `pin_resolvability.py --strict` `resolved=10 missing=0 drift=0 manifest_problems=0` at each S | chain receipts |

### 2.3 Memory peaks (candidate-scoped, toolchain-scoped)

| profile | peak | cap / result | source |
|---|---|---|---|
| `--freshness` cold | cgroup 387.6 MiB (range 372.0–387.6 MiB across the two runs), peak RSS 402.6 MiB; 3,542 blobs hashed | 4 GiB, `oom_kill 0` | `INCREMENTAL-REUSE` §C; `MEMORY-COURT-MERKLE` §C |
| `--freshness` warm | cgroup 122.2 MiB (range 105.3–122.2 MiB across the two runs), peak RSS 126.2 MiB; **0** blobs hashed, **1212 / 1255** records reused (43 recomputed/unreusable) | 4 GiB, `oom_kill 0` | `INCREMENTAL-REUSE` §C; `MEMORY-COURT-MERKLE` §C |
| A11 re-emission | cgroup 4,294,967,296 B (= cap; page cache) | 4 GiB, `oom 0` | `CHAIN-FINAL-A11-FRESHNESS` §A |
| A16 re-emission | cgroup 4 G (= cap; checkout page cache) | 4 GiB, no OOM | `CHAIN-FINAL-A16` §A |
| A16 population verification | 246,734,848 B | 2 GiB, `oom 0` | `CHAIN-FINAL-A16` §B |
| A16 `test_sigstore_bundle` (61 tests) | cgroup 355,348,480 B | 2 GiB scope | `CHAIN-FINAL-A16` §D |
| A16 producer, 1285 members (~2.28 GB ×2) | `VmHWM` 90,824 KiB (88.7 MiB) | in-process | `A16-BOUNDED-CACHE` §D/E |
| ABI fingerprint run | maxrss 107,252 KiB; cgroup 369,672,192 B (352 MiB) | 16 GiB, no OOM | `ABI-FINGERPRINT-REEMIT` §B |
| incremental index footprint | 3,026,944 B | — | `INCREMENTAL-VERIFICATION` §E |

The two `--freshness` rows are **tool-scoped**: measured with the
incremental-reuse tool state committed at HEAD `46597aa33` (`2bf893e33` memory
court, `38b0acb45` record reuse, `46597aa33` sound classifications;
`forensics/INCREMENTAL-REUSE-2026-12-08.md`, `forensics/MEMORY-COURT-MERKLE-2026-12-08.md`).
The build-relevant candidate `S=6ec302378` and `src/` are unchanged by those
tool commits; the values describe the tool at that HEAD, not a new candidate.
The cold and warm runs agree on classifications
(`CURRENT=14, DRIFTED=13, OBSERVED_ON_OTHER_LINEAGE=30, NO_OBSERVATION=1176,
INCONSISTENT=22`; 1255 scanned) and on the Merkle root.

### 2.4 Tests actually executed (named modules; no discovery)

| set | observed | source |
|---|---|---|
| A11 named matrix | **409 tests, 0 failures, 0 errors, 0 skipped** | `CHAIN-FINAL-A11-FRESHNESS` §D |
| B8 + A19 named modules | 188 tests, 0 failures | `CHAIN-FINAL-B8-A19` |
| A20 + A21 named modules | 167 tests, 0 failures | `CHAIN-FINAL-A20-A21` |
| incremental/index/Merkle/closure | 53 tests OK | `INCREMENTAL-VERIFICATION` §F |
| `test_freeze_reemit` after EVMECH work | 34 pass (22 → 28 → 34 as the mechanisms landed) | `DIGEST-PREREQUISITE-CLOSURE` §D |
| ABI surface | `test_split_artifact_check` 9 OK; `test_abi_signature_manifest` 20 OK | `ABI-FINGERPRINT-REEMIT` §C |

## 3. What was NOT re-measured

These are `NOT_RUN` for this candidate/evidence tip and must not be read as
passing:

- **Rust library test suite** — no `cargo test --lib` ran; the last recorded floor
  is 2823 passed / 0 failed / 56 ignored (`docs/TODO-LEDGER.md`), not re-observed.
- **Rust build / fmt / clippy** — no crate compiled or linted this session.
- **Courts** — no CI court, downstream 1,000-family seal, curl or OpenSSH court ran.
- **CT execution** — no CT gate was executed. The 0.0.65 CT claim remains
  `NOT_RECONSTRUCTIBLE_AT_HEAD`; the split rebind `147b7b72…`/`2029c25a…` is
  retained and record-level only (see `CHECKPOINT.json` `evidence_applicability`).
- **Performance** — no competitive measurement vs OpenSSL/rustls/AWS-LC/BoringSSL.
- **Split-pair build/link** — no two-crate build or L4/L7 re-validation
  (`PROMO-01`/`PROMO-03`/`PROMO-04` remain blocked).
- **Full unittest discovery** — forbidden by `AGENTS.md` §24.3 without a bounded
  run; only the named modules above ran.
- **Real production re-emission** — the EVMECH mechanisms were exercised on
  synthetic fixtures; no real production re-emission was run.
- **`src_fingerprint` recomputation** — quoted from the handoff, not recomputed.
- **`--freshness` at `eaf057dbe` exactly** — measured at `S = 1550dedf5` and
  committed as `eaf057dbe`; the two are the same source state for this purpose.

## 4. What this document does not claim

It does not claim a reproducible build, a qualified release, a green court, a CT
result, or `SAFE_COMPATIBLE`. It records a re-observed evidence identity and the
measurements taken while establishing it. Any promotion or release decision is
governed by `docs/CHECKPOINT.json` `next_task` and the `PROMO-*` ledger rows.
