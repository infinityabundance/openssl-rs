# openssl-rs 0.0.57 — RELEASE CANDIDATE

**Status: DEVELOPMENT SNAPSHOT / RELEASE CANDIDATE, not a release
qualification.** Prepared 2026-12-04 on branch `release/0.0.57`, cut from
`staging` HEAD `7ca409908`. The version bump, the witness re-bind, this document
and `evidence/release-0.0.57/` are **uncommitted** at preparation time; the
orchestrator commits and publishes.

## Identity

| | |
|---|---|
| Version | `0.0.57` (`Cargo.toml`, `Cargo.lock`; no source version constant exists) |
| Branch | `release/0.0.57`, cut from `staging` HEAD `7ca409908` |
| Base commit | `7ca409908edb3f07b0d577458be0d5636a527314` |
| Working tree | version bump, `forensics/tools/ct_release_gate.py` witness re-bind, package excludes below, this document, `evidence/release-0.0.57/` — all uncommitted (intentional) |
| Court | reused `openssl-rs-court` (`openssl-rs-court:1`), cgroup cap **4 GiB**, `RLIMIT_DATA` **4 GiB**, `CARGO_BUILD_JOBS<=4` |

Version references handled: `Cargo.toml` and `Cargo.lock` moved `0.0.56 ->
0.0.57`. A repository search found no source constant asserting the version; the
`0.0.56:` comment in `Cargo.toml` and historical evidence/docs are left as
identity-bound records (`AGENTS.md` §22), not rewritten.

### Court deviation and memory record (§24.4 reuse clause)

`free -g` before work reported **available 10 GiB** (brief), and **8–9 GiB**
measured before the heavy commands. The §24.4 derivation
`cap = min(4g, available - 8g)` would fall below the `2g` floor, so no *new*
court was created. A running court was reused under the reuse clause, which
permits it when the declared peak is below half of available (≈ 4.5 GiB at
9.0 GiB available). Recorded quantities:

- **cgroup cap:** 4,294,967,296 B (4 GiB); `RLIMIT_DATA` 4 GiB.
- **cgroup `memory.peak`:** 4,294,967,296 B (4.0 GiB); `oom 0`, `oom_kill 0`
  (`max 29197` reclaim events).
- **host reserve:** ~8–9 GiB `MemAvailable` before each heavy command.
- **observed peak RSS:** not separately sampled; the cgroup aggregate above is
  the bound.

**Build abort recorded, not hidden.** The first `cargo test --lib` build
aborted with `rustc-LLVM ERROR: out of memory` (SIGABRT) against the 4 GiB
`RLIMIT_DATA`; it was **not** a cgroup OOM (`oom_kill=0`). The suite was rerun
once in a reduced configuration — `CARGO_PROFILE_TEST_DEBUG=0`,
`CARGO_INCREMENTAL=0`, `CARGO_BUILD_JOBS=2` — which passed. This is the
documented abort mitigation, not a retry at the same size.

## Gate at the exact tree

Run in the court, one heavy command at a time:

| Command | Result |
|---|---|
| `cargo fmt --all -- --check` | exit 0, clean |
| `cargo clippy --all-targets -- -D warnings` | exit 0, no warnings |
| `cargo test --lib -- --test-threads=4` (`CARGO_PROFILE_TEST_DEBUG=0`) | **2798 passed, 0 failed, 56 ignored**, 136.01 s |

Floor is 2798 / 0 / 56: met exactly, **no newly ignored tests**. The local gate
is development feedback (`AGENTS.md` §6), not a safety certificate.

## Distribution pair and constant-time artefact gate

The pair was built at this tree with `forensics/tools/build_phase2.sh`; its
Phase-2 ABI courts report `all_pass=True`.

| Artefact | SHA-256 |
|---|---|
| `artifacts/phase2/libcrypto.so.3` | `3192f5f13b240987fbd5c7826de9156ea2b35c2eaf7655fc2bc9b50fcfc1cc4d` |
| `artifacts/phase2/libssl.so.3` | `4e2a0c14def0d80023d0ae044543b584c3795afab9cd3ace6a80eccf1a2107e4` |
| memory-borne canary (`build_canary.sh ci memory`) | `045bd8055f5345a04cba22b5422511508af5823c672d99b8899cffa85f8c9bbb` |

`forensics/tools/ct_release_gate.py` was run against these exact digests with
the mandatory matrix (no implicit current build).

- **Witnesses: re-bound, not reused.** Both the subject and canary digests were
  absent from `WITNESSES` (0 prior entries). The pre-bind run at identity
  **`01568dc62a24ca70`** returned exit **3 UNCLASSIFIED** — the gate failing
  closed, not a pass — and retained its raw output. `ct_witness_record.py`
  recorded **40 witnesses** (160 literal lines) from that run, appended to
  `WITNESSES` while preserving all prior bindings. The gate file therefore
  carries an uncommitted change the orchestrator must commit.
- **Final result: PASS, exit 0.** Gate identity **`23e7783d54129892`**.
- Matrix complete: `bn-modexp`; RSA `crt`, `crt_exp`, `crt_primes`, `crt_dec`,
  `noncrt`; `ecdsa-sign`; `mlkem-decap-{512,768,1024}`.
- **0** carrier, **0** recombination, **0** unclassified contexts. Controls
  behaved: `cmpcmp` silent, `cmpnaive` fired, length control fired without a
  carrier, recombination control silent, memory-borne canary fired (2
  `key::decap` contexts). Reported residue (`rsa*`, ML-KEM `matrix_expand`) is
  classified, not certified clean.
- Identity-bound raw output retained under
  `evidence/release-0.0.57/gate-runs/23e7783d54129892/`; JSON at
  `evidence/release-0.0.57/ct-gate-report.json`; the pre-bind run and its
  recorded witnesses are retained alongside it.

## Packaging

`cargo package --allow-dirty` (exit 0). `--allow-dirty` is required only
because the version bump and evidence are intentionally left uncommitted.

Two packaging-only excludes were added in `Cargo.toml` so the recorded digest
does not depend on post-archive or local scratch:

- `docs/RELEASE-*-CANDIDATE.md` — this note postdates the archive; shipping it
  would change the digest it records.
- `forensics/mlkem-ct/raw/canary-ci-*` — untracked scratch regenerated by every
  canary run.

Neither is read by `build.rs`, `src/**` or `tests/**`, and neither affects the
distribution pair or the CT gate (it is a `cargo package` input only).

| | |
|---|---|
| `.crate` | `target/package/openssl-rs-0.0.57.crate` |
| Size | **10,292,332 B = 9.815 MiB** (under the 10 MiB cap) |
| SHA-256 | `a9803da9bb7987a642461e13e3da8b7f57a1754f4d5f3e475adb78c9899f83c2` |
| Files | 1315 (46.2 MiB unpacked) |

Confirmed from the file list: **zero** paths under `evidence/**`, **zero** under
`forensics/ct-*`, zero canary-`ci` scratch, and no release-candidate note.
`Cargo.lock` and every `src/**/testdata/` vector are packaged.

**Test-time includes.** Every `include_str!`/`include_bytes!` that the packaged
source compiles resolves **inside** the package (`src/runtime/testdata`,
`src/mac/testdata`, `src/ml_dsa/testdata`, `src/ml_kem/testdata`,
`src/provider/testdata`, `src/slh_dsa/testdata`, and source-relative files).
The ten ML-KEM authority recipe paths in `src/ml_kem/tests.rs` do **not** ship;
they are behind `#[cfg(ossl_rs_authority_vectors)]`, which `build.rs` emits only
when all ten files are present. In a package without the authority tree the
cfg is unset, so those items are not compiled (the design recorded in
`docs/DECISIONS.md` D414, which explicitly rejects relocating authority vectors
as a second transcription). Relocating them would add ~5.68 MB compressed
against ~0.2 MB of headroom and breach the cap.

**Re-proof outside the repository.** The `.crate` was extracted to
`/tmp/crate0057/openssl-0.0.57` (container-local, outside `/work`) and
`CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=2 cargo test
--lib --no-run` finished in **23.44 s, exit 0**.

## Non-claims

This candidate claims **none** of the following:

- **no verified-release** status, and no completion of `docs/RELEASE_GATES.md`
  §8 (ETP-7 release gate, FRF regeneration, `render_docs.py --check`, fresh
  candidate freeze — all `NOT_RUN`);
- **no `SAFE_COMPATIBLE`** graduation for any consumer family;
- **no whole-library constant-time claim**;
- **no parity claim** of any kind (memory-safety, ABI, downstream or
  cryptographic), and no FIPS validation.

What the CT gate does cover: artefact-level ctgrind on these exact
`libcrypto.so.3`/`libssl.so.3` for the ten required entry points, fail-closed
per-context classification, the recombination-sensitivity control, and a
memory-borne ML-KEM canary that must fire. It establishes that no
carrier/recombination context and no unclassified secret-bearing context
appeared on those paths in that build. It does **not** cover algorithms, modes
or call sites outside the matrix; timing not expressed as a memcheck
conditional/jump; physical or statistical timing; other architectures,
compilers, feature dispatch or profiles; memory safety; or any statement beyond
the compiled object code measured. Absence of detected carrier contexts is
**not** a proof of constant-time behaviour (`AGENTS.md` §5.2, §8, §11).

## Publish hand-off

A crates.io token is present on this host (`~/.cargo/credentials.toml` exists;
the value was not read or printed). The orchestrator publishes; the preparing
agent did not commit, push or publish.

```sh
# 1. Restore reproducible, crate-excluded build outputs so the tree is clean.
git checkout -- artifacts/phase2 forensics/atlas/implemented-surface.json

# 2. Commit only the release inputs and evidence (not build outputs).
git add Cargo.toml Cargo.lock forensics/tools/ct_release_gate.py \
        docs/RELEASE-0.0.57-CANDIDATE.md evidence/release-0.0.57
git commit -m "release: 0.0.57 development snapshot"

# 3. Tag and push.
git tag -a v0.0.57 -m "openssl-rs 0.0.57 (development snapshot)"
git push origin release/0.0.57
git push origin v0.0.57

# 4. Publish. The tree may still carry excluded untracked scratch
#    (artifacts/install-*, forensics/mlkem-ct/raw/canary-ci-*), so --allow-dirty
#    is safe: none of it is in the archive.
cargo publish --allow-dirty
```

The `.crate` digest above was measured with this document present and the two
excludes in place; re-running `cargo package` is reproducible and should yield
the same SHA-256. If it differs, stop and report — do not publish a different
archive.


## Published

`openssl-rs v0.0.57` was uploaded to crates.io on 2026-12-04 from
`release/0.0.57` at `2f7785ef0`, tag `v0.0.57`.

- `cargo publish` packaged 1315 files, 46.2 MiB uncompressed and 9.8 MiB
  compressed, verified the crate by compiling it (22.93 s), and uploaded.
- The archive contains no `evidence/**` and no `forensics/ct-*` entries.
- `release/0.0.57` was fast-forwarded into `staging`.

The non-claims stand unchanged after publication: development snapshot, not
a verified release, not `SAFE_COMPATIBLE`, no whole-library constant-time or
parity claim.
