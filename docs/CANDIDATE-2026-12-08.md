# CANDIDATE — 2026-12-08 — memory/release re-observation

Status document for the ordered evidence re-observation recorded on `staging` at
evidence tip `b3dd4fa93`. It states only what was measured in this session's
receipts; it is **not** a promotion, qualification or `SAFE_COMPATIBLE` claim.
The docs/evidence-only commits that carry the documentation audits do not move
the build-relevant candidate.

## 1. Identity

| quantity | value |
|---|---|
| branch / evidence tip (HEAD) | `staging` @ `b3dd4fa93` (`b3dd4fa937e4e98ff9b86d6ce9d9b8d2659fa8fd`, "docs: refresh the README against recorded identities") |
| build-relevant commit `S` | `6ec302378` (`6ec302378594cbe44c01c9986ca9df528a5a93b7`, "evidence: replace A16 unbounded blob cache with bounded facts") |
| last freshness measurement | freeze-time run at `587d093c7` (`forensics/FREEZE-TIME-SCOPE-2026-12-09.md`): A16/A11 are `CURRENT` and declared freeze-time |
| candidate rule | `candidate(X)` = newest build-relevant commit at or before `X`; later evidence-only commits do not move it (`93d42fc5e`) |
| last `src/`-tree commit | `c9eac5264`; **0** commits touch `src/ Cargo.toml Cargo.lock build.rs` in `a86024f45..HEAD` (re-read at `b3dd4fa93`) |
| `src_fingerprint` | `68897a0ddbed557c967852ab04ef17464b3866447ddcfece42a74437b2f7336f` (from `docs/HANDOFF-2026-12-08.md`; not recomputed here, unchanged by the commit range above) |

The build-relevant move is `6ec302378`, which changed
`evidence/a16/build_evidence.py`; `evidence_currency.BUILD_RELEVANT_PATHS`
includes `evidence/*/build_evidence.py`. That is why the candidate is `6ec302378`
rather than the later evidence commits.

**Post-release update (2026-12-09).** The published source commit is
`235afc629` ("evidence: release-candidate A11"), the commit recorded in the
published `0.0.65` crate; the post-release merge then moved `staging`/`main` to
`53a0a81e5` (§ below). `b3dd4fa93..235afc629` contains two build-relevant
commits:
`4242681ad` (removes six stray `src/*.rs"` files) and `b25eab9f1` (`Cargo.toml`
package excludes). The build-relevant candidate is therefore **`b25eab9f1`**
(`b25eab9f11f366925c6f198d0333585605bd8528`). crates.io serves `0.0.65` (sha256
`a5f71935…`, published `.crate` 10,332,878 B / 1,375 files) from `235afc629`;
tag `v0.0.65` dereferences to `235afc629`. Every measurement below remains bound
to the identity it names; none was re-run at `b25eab9f1`, and publication is not
a verification result. Release URL:
https://github.com/infinityabundance/openssl-rs/releases/tag/v0.0.65; ten merged
`release/0.0.56`–`0.0.65` branches were deleted (`release/0.0.55` kept). PR #104
was then **merged** at `53a0a81e5` ("Merge staging (0.0.65) with recorded red
evidence gates") and `staging` was fast-forwarded to it; the merge was
admin-authorised after the required checks were temporarily narrowed to the
passing `lints (clippy)` context and then restored to the original three
contexts. Unit tests (serial and parallel-safety), `clippy`, `adversarial
probes` and `split-build` passed; `static gates` was red (evidence determinism)
and the courts were skipped / not green. `.github/workflows/split-build.yml` and
`release-assets.yml` are observed green. A13, CT re-execution, the
evidence-determinism seal and `release_state` `RS_TREE_EQUIVALENCE_UNPROVEN`
remain open. The merge is not a gate-green or verification result.

## 2. Measured results obtained this session

All values are observed outputs cited in the receipts; no value is inferred.

### 2.1 Evidence currency (candidate `6ec302378`)

Measured by `evidence_currency.py --freshness` in the freeze-time run at HEAD
`587d093c7` (`forensics/FREEZE-TIME-SCOPE-2026-12-09.md`), 1255 records scanned,
exit 0. The 6 A16/A11 records are refreshed, declared freeze-time and `CURRENT`;
the P8 SHA invalidations were cleared by that refresh (`587d093c7`). A verified
freeze-time record whose candidate moved is `FREEZE_TIME`, not `DRIFTED`; a
digest mismatch or unresolved observation remains `INCONSISTENT` and is never
excused. The counts are **identical** to the earlier `52cba1ea5`/`4cba1f2e4`
runs (`forensics/FINAL-GATES-2026-12-08.md` §B,
`forensics/FINAL-BLOCKERS-2026-12-08.md` §A): the A16/A11 refreshes and the
stable-tool manifest refreeze moved the evidence tip without changing any
classification.

| quantity | value |
|---|---|
| records scanned | 1255 |
| with an observation / pre-work markers | 79 / 16 |
| `CURRENT` | **15** |
| `DRIFTED` | **13** (no chain record; changed inputs `0/13`) |
| `FREEZE_TIME` | **0** (no declared freeze-time record is non-`CURRENT`) |
| `OBSERVED_ON_OTHER_LINEAGE` | **28** |
| `NO_OBSERVATION` | **1176** |
| `INCONSISTENT` | **23** |
| peak | peak RSS 405,762,048 B (387.0 MiB); cgroup `memory.peak` 396,058,624 B (377.7 MiB); 27.04 s; `oom_kill 0`; exit 0 |

The 15 `CURRENT` records are `evidence/a11/{CONTROLS,DIFFERENTIAL,SCAN}.json`,
`evidence/a16/{CONTROLS,INVENTORY,PROFILE}.json`,
`evidence/a19/{EVENTS,PROPAGATION}.json`, `evidence/a20/{DECISION,POLICY-PIN}.json`,
`evidence/b8/{ENFORCEMENT,PENDING,SCHEMA}.json`,
`evidence/abi-surface/fingerprint.json` and `evidence/etp6/MANIFEST.json`.

The last known counts at `46597aa33` were `CURRENT=14, DRIFTED=13,
OBSERVED_ON_OTHER_LINEAGE=30, NO_OBSERVATION=1176, INCONSISTENT=22`; the delta is
`+1/−2/+1`, caused by `etp6/MANIFEST` moving `OBSERVED`→`CURRENT` (refreeze
`6661f5b37` bound an ancestor `candidate.commit=43d15c9b7`) and by
`etp-t9/DEPENDENCIES` moving `OBSERVED`→`INCONSISTENT` (the re-pin `8e4daa883`
declares manifest `46073ce9…` while `recorded_at_commit=26c127262` holds
`d41a740f…`). See `docs/STATUS-2026-12-08.md` §3.

### 2.1a Docs-consistency gate (red)

`docs_consistency.py` exits **1** at `84e4c4744` (the last measured run;
`forensics/FINAL-CERTIFICATION-2026-12-08.md`; the post-`84e4c4744` commits were
not re-gated). One
failing class (`instrument-controls-baseline`), **2 NEW findings**, both the A13
edge: `evidence/a13/ARTEFACT.json -> evidence/etp-t12/RUN.json`
(consumer-cascade) and `evidence/a13/ARTEFACT.json :: evidence/etp-t12/RUN.json`
(digest/overshoot), declared `e199607d…` vs actual `5a0312c8…`. The four
`etp6/MANIFEST`→tool overshoots seen at `52cba1ea5` are gone after the stable-tool
refreeze (`ce49eab34`). Nothing was baselined. A13 stays generated and needs the
recorded DSO rebuilt; exact steps in `STATUS-2026-12-08.md` §3.1. Editing the
aligned documents (`STATUS`, `CANDIDATE`, `CHECKPOINT`, `TASKS`, `HANDOFF`,
`TODO-LEDGER.{json,md}`) re-dirties their `etp6/MANIFEST` pins; the earlier
five-document edit measured 7 new findings, and this alignment's count is
**NOT_RUN**. The required order is **`--refreeze` → `etp-t9`/`etp-t12` → A16 →
A11 → gate**, after the A13 build edge. Full table:
`forensics/FINAL-BLOCKERS-2026-12-08.md` §B.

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
| `docs_consistency.py` (2026-12-09 post-edit at `4cba1f2e4`) | peak RSS 263,581,696 B (251.4 MiB); cgroup 285,581,312 B (272.4 MiB) | 4 GiB, `oom_kill 0`, exit 1 | `FINAL-BLOCKERS-2026-12-08` §B |
| `--freshness --list` (2026-12-09 at `4cba1f2e4`) | peak RSS 405,762,048 B (387.0 MiB); cgroup 396,058,624 B (377.7 MiB) | 4 GiB, `oom_kill 0`, exit 0 | `FINAL-BLOCKERS-2026-12-08` §A |
| `--freshness --list` (prior at `52cba1ea5`) | peak RSS 401,492 KiB (392.1 MiB) | 4 GiB, exit 0 | `FINAL-GATES-2026-12-08` §B |
| A11 re-emission | cgroup 4,294,967,296 B (= cap; page cache) | 4 GiB, `oom 0` | `CHAIN-FINAL-A11-FRESHNESS` §A |
| A16 re-emission | cgroup 4 G (= cap; checkout page cache) | 4 GiB, no OOM | `CHAIN-FINAL-A16` §A |
| A16 population verification | 246,734,848 B | 2 GiB, `oom 0` | `CHAIN-FINAL-A16` §B |
| A16 `test_sigstore_bundle` (61 tests) | cgroup 355,348,480 B | 2 GiB scope | `CHAIN-FINAL-A16` §D |
| A16 producer, 1285 members (~2.28 GB ×2) | `VmHWM` 90,824 KiB (88.7 MiB) | in-process | `A16-BOUNDED-CACHE` §D/E |
| ABI fingerprint run | maxrss 107,252 KiB; cgroup 369,672,192 B (352 MiB) | 16 GiB, no OOM | `ABI-FINGERPRINT-REEMIT` §B |
| incremental index footprint | 3,026,944 B | — | `INCREMENTAL-VERIFICATION` §E |

The `--freshness` cold and warm rows are **tool-scoped**: measured with the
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
| latest chain: A11 data-pin matrix at `d443fcb65` | **269 tests, 0 failures/errors/skips** | `DATA-PIN-A11-2026-12-08.md` §D |
| earlier: consolidated 37-module set at `015e88e50` | **795 tests, 0 failures/errors** | `CONSOLIDATED-VERIFICATION-2026-12-08.md` |
| B8 + A19 named modules | 188 tests, 0 failures | `CHAIN-FINAL-B8-A19` |
| A20 + A21 named modules | 167 tests, 0 failures | `CHAIN-FINAL-A20-A21` |
| incremental/index/Merkle/closure | 53 tests OK | `INCREMENTAL-VERIFICATION` §F |
| `test_freeze_reemit` after EVMECH work | 34 pass (22 → 28 → 34 as the mechanisms landed) | `DIGEST-PREREQUISITE-CLOSURE` §D |
| ABI surface | `test_split_artifact_check` 9 OK; `test_abi_signature_manifest` 20 OK | `ABI-FINGERPRINT-REEMIT` §C |

## 3. What was NOT re-measured

These are `NOT_RUN` for this candidate/evidence tip (`b3dd4fa93`) and must not be
read as passing; the concrete measurements cited above were taken at their named
identities, not re-observed at HEAD. The published candidate `b25eab9f1` is also
unmeasured: no build, test, `clippy`, court or CT ran for it, and publication of
`0.0.65` is not a verification event.

- **Rust library test suite** — no `cargo test --lib` ran. The ledger's
  `current_test_floor` is 2823 passed / 0 failed / 56 ignored; the highest
  recorded full-library runs are 2,831 (0.0.65 gate) and 2,833 (CT-T8 / split
  milestone). None was re-observed at HEAD.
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
- **A13 artefact re-emission** — not run. Rebuild
  `artifacts/phase2/install/lib/libcrypto.so.3` to `fd25cc9e…` (16,863,992 B),
  run `python3 evidence/a13/build_evidence.py --out evidence/a13`, then the
  A13 → A16 → A11 → A19 chain (`docs/STATUS-2026-12-08.md` §3.1).
- **Docs-consistency gate green** — not achieved; it exits 1 with 2 new findings,
  both the A13 edge (§2.1a).
- **`src_fingerprint` recomputation** — quoted from the handoff, not recomputed.
- **`--freshness` at `eaf057dbe` exactly** — measured at `S = 1550dedf5` and
  committed as `eaf057dbe`; the two are the same source state for this purpose.

## 4. What this document does not claim

It does not claim a reproducible build, a qualified release, a green court, a CT
result, or `SAFE_COMPATIBLE`. It records a re-observed evidence identity and the
measurements taken while establishing it. Publishing `0.0.65` does not verify
anything in this document. Any promotion or release decision is governed by
`docs/CHECKPOINT.json` `next_task` and the `PROMO-*` ledger rows.
