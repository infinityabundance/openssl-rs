# A13 CI rebuild plan — 2026-12-09

Read-only verification subagent. Branch `staging`, HEAD `91ce5e2d5`. **No build run, no commit, no push.** Grounded in `evidence/a13/build_evidence.py`, `forensics/tools/build_phase2.sh`, `forensics/memory-safety/campaign/safe-c33/atlas-refresh/build-0.0.49.json`, `evidence/a4/INSTANCES.json` and `.github/workflows/split-build.yml` (run 48390698009).

## A. What the A13 producer needs

`build_evidence.py` is pure read-only Python (no `subprocess`, `cargo` or `rustc`). It **requires a prebuilt DSO; it cannot build one.**
- `DSO_PATH = artifacts/phase2/install/lib/libcrypto.so.3` (`:69`), `DSO_RECORD = evidence/a4/INSTANCES.json` (`:70`), `T12_RUN = evidence/etp-t12/RUN.json` (`:71`).
- It reads the DSO bytes, reads `a4["candidate"]["libcrypto"]["sha256"]` and **asserts equality** (`:338-344`). Expected: `fd25cc9e6424ea79aaaff05df22b3f6e1d46aa22d5666cfe7589dce95ffd88a9`.
- It requires the T12 `rebuild` step to be `NOT_RUN` (`:252-255`, `:358-359`); a successful DSO rebuild is therefore **not** promoted to a reproducibility claim.
- Invocation: `python3 evidence/a13/build_evidence.py --out <dir> [--source-commit <c>]` (`:896-901`); `BASE_COMMIT=6b33f1caa`, `AS_OF=2026-11-24` (`:40-41`).
- Emits **four** JSON records (`:882-887`): `SIGNATURE.json`, `ARTEFACT.json`, `CLASSIFICATION.json`, `CONTROLS.json`. `ARTEFACT.json` carries the `etp-t12/RUN.json` pin (the red edge). `RECEIPT.md` is hand-written and must not be replaced.
- Other live inputs: `a1/SARIF.json`, `a5/ADMISSION.json`, `a7/DELTA.json`, `a8/SHARD-000.sarif`, `a9/STATEMENTS/*`, `a10/ENVELOPES/*`, `a4/INSTANCES.json`, `gate-reliability/RECEIPT.md` (`:50-72`, `:311-372`).

## B. Provenance of `fd25cc9e…`

`build-0.0.49.json` binds the DSO to: source/release commit `1e7c221f0229ea7ae7d3a55ff2ce8aa9db242134` (`:8,13`), source tree digest `ca7d39b9…` (`:17`), recipe `bash forensics/tools/build_phase2.sh` (`:27`), court image `openssl-rs-court:1` (`:28-29`), rustc `1.98.1 (48a229cea)`, cc `12.2.0`, authority `openssl-3.6.4-production` (`:38-42`); artefact path/sha/size at `:55-56`; `publish-0.0.49.json:16` repeats it.
- The commit is reachable as annotated tag `v0.0.49` (`git rev-parse v0.0.49^{commit}` = `1e7c221f0`); the DSO is **tracked** at that tag.
- `evidence/a4/INSTANCES.json:4` repeats the digest; `build_instances.py:47` hardcodes it; the A4 record was repaired at `5f868b04f` (unreachable from any ref, but the DSO bytes are at `v0.0.49`).
- Recipe mechanics: `/work` (`build_phase2.sh:36`), `cargo build --release` (`:60`), regenerate shell (`:66-67`), link/install into `artifacts/phase2/install` (`:198-206`); version metadata comes from the authority pkgconfig (`:232-234`).
- **Hybrid required:** at `v0.0.49` the DSO and build tree exist, but A13's evidence inputs (`a1`, `a5`, `a9`, `a10`, `a4`, `t12`, gate receipt) are absent. Build at `v0.0.49`; run the producer on the current tree.
- Reproducibility is **not verified in this session**; the digest gate below is the only test. Do not assert it from the record.

## C. Smallest legitimate CI path

One `workflow_dispatch` job (hosted 16 GB runner, Docker), modelled on `split-build.yml`: check out `v0.0.49` into a second path, build the canonical DSO in the court, gate on the exact digest, overlay only that DSO onto the current tree, run the producer twice, upload, and refuse on any mismatch. No CI commit or push.

## D. Exact workflow steps and post-run apply

1. `actions/checkout@v4` — current ref, `fetch-depth: 1`; record `S=$(git rev-parse HEAD)`.
2. `actions/checkout@v4` — `path: a13-src`, `ref: v0.0.49`, `fetch-depth: 1` (tag is reachable).
3. `bash a13-src/docker/openssl-rs-court.sh build && ... up && ... verify` (image from `v0.0.49`'s Dockerfile; `PROJECT_DIR` = `a13-src`, bind `-v $PROJECT_DIR:/work`).
4. `... exec env GITHUB_ACTIONS=true python3 forensics/tools/authority_acquire.py --all`, then `authority_build.py --all` (network; as `split-build.yml`).
5. `... exec env GITHUB_ACTIONS=true CARGO_BUILD_JOBS=4 bash forensics/tools/build_phase2.sh`.
6. `cp a13-src/artifacts/phase2/install/lib/libcrypto.so.3 court/a13/libcrypto.so.3`; `sha256sum` it.
7. **Gate:** require `fd25cc9e6424ea79aaaff05df22b3f6e1d46aa22d5666cfe7589dce95ffd88a9`; otherwise `exit 1` before any producer run.
8. In the current workspace: `cp court/a13/libcrypto.so.3 artifacts/phase2/install/lib/libcrypto.so.3`.
9. `python3 evidence/a13/build_evidence.py --out court/a13/run1` and `... --out court/a13/run2` (keep the default `--source-commit 6b33f1caa` so `pin_manifest.json`'s `declared` field is unchanged; record `S` in the run manifest/commit message).
10. `diff -r court/a13/run1 court/a13/run2` (must be empty); re-check the overlaid DSO digest.
11. Write `court/a13/INPUTS.json`: DSO sha256+size, `S`, `v0.0.49` commit, rustc/cc versions, run URL.
12. `actions/upload-artifact@v4` — name `a13-records`, path `court/a13/` (run1, run2, `libcrypto.so.3`, `INPUTS.json`); `if-no-files-found: error`.
13. `... down` under `if: always()`.

**Post-run (local, no CI commit):** download `a13-records`; verify `INPUTS.json` digest is `fd25cc9e…` and `run1 == run2`; on a `stage/...` branch copy `run1/*.json` over `evidence/a13/`; keep `INPUTS.json` as a `forensics/` receipt, not in `evidence/a13`; run `python3 forensics/tools/docs_consistency.py` and require the `a13/ARTEFACT -> etp-t12/RUN` pair absent; commit evidence-only, then follow the documented order (A13 → A16 → A11 → A19, `--refreeze` last) only if the gate shows manifest re-dirtying.

## E. Determinism

The producer sorts keys, uses a fixed `AS_OF`, and derives every digest from bytes (`:92-118`); two runs on the same tree must be byte-identical. The DSO build's determinism rests on the pinned toolchain/image/authority and is proven only by the exact-digest gate; the record claims an incremental re-run produced the same bytes, but that is not re-established here.

## F. Refusal conditions (job must fail, never substitute)

- DSO digest ≠ `fd25cc9e…`, or build/court/authority acquisition fails → fail before the producer.
- `run1 != run2`, or any producer assertion fails (DSO/A4 mismatch, T12 no longer `NOT_RUN`) → fail.
- Never substitute the on-disk `0ba5490f…`, a HEAD rebuild, or a hand-edited JSON; never edit `a4/INSTANCES.json` or consumer pins.

## G. Residual risk

- Provenance is a record, not a re-verified fact: the digest depends on the `v0.0.49` Dockerfile's pinned base image, rustup's `1.98.1`, Debian `cc 12.2.0`, GNU ld build-id behaviour and the acquired `openssl-3.6.4` source; any drift makes the gate fail by design. The original `openssl-rs-court:1` image content identity is not recorded, so building from the tag's Dockerfile is the best available reconstruction.
- Re-emission refreshes A13's other input pins to current HEAD bytes (today `a1/SARIF.json` declared `5c0cfee6…` vs HEAD `9373750f…`; `a5/ADMISSION.json` `d4871ec9…` vs `333141b2…`) — expected, but a wider delta than the single `t12` edge.
- A13 remains `ARTEFACT_NOT_REBUILT` / `SR_REFUSED_REBUILD_NOT_RUN`; the digest match is not a reproducibility claim. A reproducibility claim needs two independent `build_reproducibility.sh` builds (T12) — a separate, still-`NOT_RUN` task.
- Network (authority acquisition) and a Docker-capable hosted runner are required; no safety, compatibility or cryptographic claim is changed.
