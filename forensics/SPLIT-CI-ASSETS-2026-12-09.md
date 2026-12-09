# SPLIT-CI-ASSETS-2026-12-09 — split build venue + digest-addressed release assets

Source: `staging` @ `c9874d008` (2026-12-09). Status: **workflow added; no run observed.**
No CI, compatibility, safety or CT result is claimed. This records what was added and
what the first run must still establish.

## 1. Added files
| file | role |
|---|---|
| `.github/workflows/split-build.yml` | canonical split-pair build + split/pair/ABI checks + phase-2 courts |
| `.github/workflows/release-assets.yml` | attach digest-named pair to a `v*` GitHub release (REL-09/PFP-95) |
| `docs/PERFORMANCE-FRONTIER-TODO.md` | PFP-95 → PARTIAL (workflow added) |
| `docs/TODO-LEDGER.{json,md}` | `PROMO-06`/`REL-09` → PARTIAL; counts 33 OPEN / 8 PARTIAL |
| `forensics/SPLIT-CI-ASSETS-2026-12-09.md` | this receipt |

## 2. `split-build.yml`
- Triggers: push `staging`/`main`, `pull_request`, `workflow_dispatch`, `workflow_call`.
- `ubuntu-latest` (16 GB), `timeout-minutes: 150`, `concurrency: split-build-<ref>`,
  `cancel-in-progress: false`; top-level `contents: read`; no stored secret.
- Toolchain installed by the court image (pinned Rust 1.98.1) and asserted. The court
  is required: `build_phase2.sh` sources `require_court.sh` (exit 97 outside a
  container), and the image also provides `cc`/`binutils`/`python3` and the memory cap.
- Commands (inside `docker/openssl-rs-court.sh exec`, `GITHUB_ACTIONS=true`,
  `CARGO_BUILD_JOBS=4`):
  1. `authority_acquire.py --all`; `authority_build.py --all`
  2. `build_phase2.sh` — crate config 1: shell + `libcrypto.so.3`
  3. `split_build.sh court/split` — crate config 2 (`--cfg ossl_rs_artifact_ssl`) + split link
  4. `split_artifact_check.py --scope split`
  5. `pair_contract_check.py`
  6. `abi_surface_fingerprint.py --check evidence/abi-surface/fingerprint.json`
  7. `abi_signature_manifest.py --check`
  8. `phase2_courts.py`, then an explicit gate on `artifacts/phase2/COURTS.json`
     `all_pass` (the runner exits 0 on a failing court, so the gate is separate).
- Digests: a step writes `court/artifact/IDENTITY.json` (commit, run URL, runner,
  toolchain, both sha256+size, checks executed) and `SHA256SUMS`.
- Artifact `split-pair` (upload-artifact v4, `if-no-files-found: error`): both DSOs,
  `IDENTITY.json`, `SHA256SUMS`.

## 3. `release-assets.yml`
- Trigger tags `v*`; `contents: write` (the called build job is `contents: read`);
  only `github.token`, no stored secret; `GH_REPO` set because there is no checkout.
- Calls `split-build.yml` (same-run bytes), downloads `split-pair`, renames to
  `libcrypto-<sha256>.so.3`, `libssl-<sha256>.so.3`,
  `split-pair-identity-<libssl-sha256>.json`, regenerates `SHA256SUMS`, then
  `gh release create` (if absent) and `gh release upload --clobber`.
- No `cargo publish`: crates.io stays manual/credentialed (`PROMO-02`/`PROMO-08`).
- Recorded limit: the 493 committed builds and deleted PFP-54 targets cannot be
  uploaded; this makes *future* CT attestations name a retrievable digest, not
  create absent evidence.
## 4. Policy / ledger
PFP-95 records the release-asset policy and its limits, status PARTIAL. `REL-09` and
`PROMO-06` moved OPEN→PARTIAL with evidence/next pointing at the unobserved first run.
JSON/MD recount verified: DONE 109 / OPEN 33 / PARTIAL 8 / CLOSED 4 / NOT_RUN 3 /
BLOCKED 10 (167 items).

## 5. Validation
- Both workflows parse (PyYAML 6.0.4 `yaml.safe_load`); triggers/jobs/permissions
  inspected. (`on:` reads as boolean `True` in YAML 1.1; not a defect.)
- No `secrets.`, no `pull_request_target`, no `git add/commit/push`.
- Embedded Python (identity manifest, court gate) and the release digest-naming shell
  ran against synthetic inputs: correct `IDENTITY.json`/`SHA256SUMS`, gate exits 1 on
  `all_pass:false`. Ledger JSON/MD recount checked directly.

## 6. Runner prerequisites (first run)
Docker with container create/run; network for image/rustup/authority; disk for image +
authority + `target/` (shallow checkout avoids ~2.8 GB history); ~16 GB RAM (court cap
8 GiB); `gh` CLI (preinstalled). Absent → the job fails; nothing is skipped.

## 7. First-run evidence still required (all NOT_RUN)
1. A `split-build` run URL, both digests, and the checks + court gate observed passing
   (or the exact failure recorded).
2. A tag run of `release-assets` plus a retrieval re-hashing each asset to its digest.
3. L7 consumer evidence for the split pair — not produced by these workflows.

## 8. Caveat
The canonical scripts regenerate tracked build evidence (`forensics/atlas/implemented-
surface.json`, `artifacts/phase2/{COURTS.json,SHELL_MANIFEST.json}`, tracked
`artifacts/phase2/install/lib/*`), as the existing courts job already does. A final
step fails if a tracked source (`src`, `Cargo.toml`, `build.rs`, `rust-toolchain.toml`,
`.github`) changed; outputs are uploaded, never committed, and no git write is run.
