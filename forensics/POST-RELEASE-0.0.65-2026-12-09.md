# Post-release receipt — openssl-rs 0.0.65 — 2026-12-09

Status: **published; documentation/ledger only.** No build, test, clippy, fmt, court or CT ran. Publication is a packaging fact, not a verification, gate-green or `SAFE_COMPATIBLE` result.

## A. Published identity
| quantity | observed value | source |
|---|---|---|
| version | `0.0.65` | crates.io registry API |
| published | `2026-12-09T19:51:05.036523Z` | crates.io registry API |
| crate sha256 | `a5f71935b664c7ea377e43ddaa249260a71cb9a2baf07927ef84fa3835902f31` | registry API + downloaded `.crate` |
| published `.crate` | **10,332,878 B / 1,375 files** | downloaded `.crate` |
| source commit | `235afc6296203b7508b90e1b49622754dd2abc67` | published `.cargo_vcs_info.json` |
| yanked / prerelease | no / no | crates.io registry API |
| GitHub release | https://github.com/infinityabundance/openssl-rs/releases/tag/v0.0.65 | `gh release view` |

**Correction to the brief.** The earlier dry run (at `4242681ad`) produced a **10,327,905 B / 1,370-file** `.crate` (sha256 `28ec5cf9…`; `forensics/PACKAGE-DRYRUN-2026-12-09.md`).
The **published** crate is **10,332,878 B / 1,375 files** (sha256 `a5f71935…`); included files changed after the dry run.
Both published values are measured from the published bytes, not copied from the dry run.

## B. Tag, branches, PR, workflows
- Tag: annotated `v0.0.65` (object `6548bc89…`) dereferences to `235afc629`; its message records "supersedes development tag at 3ac87e83e" (force re-point).
- Branches: `release/0.0.56`–`0.0.65` (10 merged, 0 unique) deleted; `release/0.0.55` kept for unique unmerged evidence (`docs/BRANCH-CLEANUP-2026-12-09.md`).
- PR #104 (head `235afc629`): **OPEN**, `MERGEABLE`, `BLOCKED`. Observed 2026-12-09T19:53Z: `lints (clippy)` passed; `adversarial probes` passed (not required); `static gates` and `every active stratum's courts` pending; `split-build` pending/in progress. Not merged.
- Workflows: `.github/workflows/split-build.yml` (push/pull_request/workflow_dispatch/workflow_call) and `.github/workflows/release-assets.yml` (`push: tags: v*`, `contents: write`) exist and were **not observed green**. The `v0.0.65` tag push started a `release-assets` run, in progress at observation; no run URL, asset or digest is claimed.

## C. Host-run deviation
The dry-run/actual publish ran on the **host** under an explicit `systemd-run` 8 GiB scope because the court container was unavailable (`docker.sock` denied).
Dry-run cgroup peak **3,354,984,448 B (~3.12 GiB)**, `oom_kill 0`; the actual upload's peak was not separately captured. A recorded deviation, not an excuse.

## D. Ledger and docs changes
`TODO-LEDGER.json`/`.md`: `PROMO-08` and `PROMO-02` `OPEN→DONE`; `PROMO-07` evidence updated (not mergeable; branches cleaned); `PROMO-06`/`REL-09` stay `PARTIAL` pending first observed runs; `PROMO-03` evidence updated.
Counts: **DONE 111 / OPEN 32 / PARTIAL 8 / CLOSED 4 / NOT_RUN 3 / BLOCKED 9** (167).
`CHECKPOINT.json`, `STATUS-2026-12-08.md`, `CANDIDATE-2026-12-08.md`, `README.md` and `BRANCH-CLEANUP-2026-12-09.md` record the publication.
The build-relevant candidate is now **`b25eab9f1`** (`4242681ad` stray src removal, `b25eab9f1` `Cargo.toml` excludes); earlier measurements stay bound to `6ec302378`/`b3dd4fa93`.

## E. Validation and residual
- JSON parses (`CHECKPOINT.json`, `TODO-LEDGER.json`); `docs_consistency.ledger_findings` reports 0 failures (1 pre-existing note: 2 curated alias rows); edited-document relative links resolve.
- **Expected docs-gate residual (NOT_RUN):** the A13→`etp-t12` edge plus `etp6/MANIFEST` staleness for the 7 edited pinned documents.
  No `atlas-refresh/publish-0.0.65.json` receipt exists, so `release_state` cannot bind the README prose to a receipt. The gate is **not** claimed green.
