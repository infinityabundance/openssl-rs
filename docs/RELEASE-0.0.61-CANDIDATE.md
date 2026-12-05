# openssl-rs 0.0.61 — RELEASE CANDIDATE

**Status: DEVELOPMENT SNAPSHOT / RELEASE CANDIDATE, not a release
qualification.** Prepared 2026-12-05 on branch `release/0.0.61`, cut from
`staging` HEAD `b99392c1c`. The frozen source candidate `S` is the version-bump
commit the orchestrator creates on top of that base; this preparing agent did
not commit, push, tag or publish (`AGENTS.md` §22). The evidence commit `E` —
this document, the witness append in `forensics/tools/ct_release_gate.py`, and
`evidence/release-0.0.61/` — names that same `S` and the artefact digests
measured from the tree.

## Identity

| | |
|---|---|
| Version | `0.0.61` (`Cargo.toml` line 35, `Cargo.lock` line 114; no source version constant exists) |
| Branch | `release/0.0.61`, cut from `staging` HEAD `b99392c1c` |
| Base commit | `b99392c1c569e90d950f28bded1d2c2f89b699f4` |
| Previous release base | `d9085b7b7` (`v0.0.60`, tag) |
| Frozen source candidate `S` | `2baa02ffcf231834d6e40555ea8f853b18c0f233` (version bump on top of the base) |
| Evidence commit `E` | the commit carrying this document; it names `S` and the digests below |
| Court | reused `openssl-rs-court` (`openssl-rs-court:1`) for build/package/test and `openssl-rs-court-58-tools` (`openssl-rs-court-tools:1`, valgrind) for the CT gate; each cgroup cap **4 GiB**, `RLIMIT_DATA` **4 GiB**, `CARGO_BUILD_JOBS<=4` |

Version references handled: `Cargo.toml` (line 35) and `Cargo.lock` (line 114)
moved `0.0.60 -> 0.0.61`. No source constant asserts the version, and no literal
`0.0.61` string is embedded in `libcrypto.so.3`; the version bump nevertheless
changes the DSO digest because it is the only build-relevant delta from the
`cdf26521` candidate (see the gate section).

## What this release carries

The three commits in `d9085b7b7..HEAD` (`d9085b7b7` is the `v0.0.60` tag) are:

| Commit | Subject | Role in this release |
|---|---|---|
| `f2f41f28f60cebd68bba47d01383cd59ea6e76ad` | `bn: write the blinding operands at width, and drop the length carrier` | Producer-side width fix. `fixed_mont_mul` takes an explicit public width and uses width-defined operands directly (no `pad_to` on that path); the RSA non-CRT modexp result and `BN_BLINDING`'s `a`/`ai` are stored width-defined at creation. |
| `088afa080992a0930e5617dca26403270992a8a7` | `ct: rsa-noncrt-blind is a mandatory gate entry` | Adds `rsa-noncrt-blind` to `REQUIRED_ENTRIES` (now **13**), and binds the `cdf26521` witness table (42 = 39 subject + 3 canary) plus the superseded-context record. |
| `b99392c1c569e90d950f28bded1d2c2f89b699f4` | `downstream: rebind OpenSSH and curl to 0.0.60` | Downstream rebind record only. |

Effect of the width fix, with no relocation: `noncrt_blind` **11 -> 3**
contexts (all `BN_bn2binpad`; the `fixed_mont_mul` carrier, the
`bn_mod_mul_montgomery_fixed_top` wrapper and the six `memmove` tops are gone),
and `rsa-noncrt` **9 -> 3** (the six length/bounds `BN_bn2binpad` sites become
defined by the public-width producer). Source, since `f2f41f28f`, is unchanged
by the other two commits; neither touches `src/`.

## Distribution pair and six digests

Built at this tree with `forensics/tools/build_phase2.sh` (Phase-2 ABI courts
`all_pass=True`, 11/11); the canary is built by `build_canary.sh ci memory`
inside the CT gate. The pair was built **after** the version bump; the DSO
digest reflects the bumped package.

| Artefact | SHA-256 |
|---|---|
| `artifacts/phase2/libcrypto.so.3` | `c96d3738470a9cd9a1e8d8d2a5d32627634847e6cc027fb0413b6cd26c528601` |
| `artifacts/phase2/libssl.so.3` | `7dfb54dc6c9c6f6381dc14082cbe061430ee237f1e3766e889ca47591a2c126f` |
| `artifacts/phase2/install/lib/libcrypto.a` | `8d041fec9268e3de886ef2d0e6ee4fff32dd1461bd09fea4f1823a70d1336222` |
| `artifacts/phase2/install/lib/libssl.a` | `c8be08a97118f8aee86081061257434c75e5cddcdad78dd26937ba89647b11f5` |
| `artifacts/phase2/legacy.so` | `1f7552516e9f48cd93f647333b594ef262f73946cf5a666bfd832faca1051cc0` |
| memory-borne canary (`build_canary.sh ci memory`) | `e0faf078dc2dd7cd15ccd0eda371eb0b081590810eb8baf822417a1b4de98cc6` |

The canary is built by `build_canary.sh` from `git archive HEAD` (committed
`b99392c1c`, whose `Cargo.toml` still says `0.0.60` because the bump is
uncommitted). Its digest is therefore unchanged from the `cdf26521` candidate;
the gate binds it by digest.

## Court and memory record (§24.4)

`free -g` measured **27–30 GiB available** before each heavy command, so
`cap = min(4g, available - 12g)` was **4 GiB** on every run. Both courts were
already capped at **4 GiB** memory and **4 GiB** memory-swap (no swap), with
`RLIMIT_DATA` **4 GiB**. One heavy command ran at a time.

- **Minimal court** (build, package, tests): cgroup cap **4,294,967,296 B**,
  `memory.peak` **4,294,967,296 B**, `oom 0`, `oom_kill 0`.
- **Tools court** (CT gate): cgroup cap **4,294,967,296 B**, `memory.peak`
  **4,294,967,296 B**, `oom 0`, `oom_kill 0`.
- **Host reserve:** 27–30 GiB `MemAvailable` before each heavy command.
- **Observed peak RSS:** not separately sampled; the cgroup figures are the
  bound.

No `RLIMIT_DATA` abort and no OOM kill occurred. The library suite ran in the
documented reduced test profile (`CARGO_PROFILE_TEST_DEBUG=0`,
`CARGO_INCREMENTAL=0`, `CARGO_BUILD_JOBS=4`); this changes neither the source
identity nor the test count.

## Witness delta and constant-time artefact gate

The new `libcrypto` digest **differs** from the `cdf26521` candidate
(`c96d3738` vs `cdf26521`). The pre-bind gate at identity
**`018085bb5c9b9f75`** returned exit **3 UNCLASSIFIED** (fail-closed), retained
under `evidence/release-0.0.61/gate-runs-pre/018085bb5c9b9f75/`. The delta was
printed **before** appending:

Baseline `evidence/release-0.0.60/gate-noncrt-blind/witnesses-cdf26521.json`
(42 records):

```
witness delta: 42 now, 42 in the baseline
  unchanged: 3
  added:     0
  removed:   0
  chains:    11 (caller chain changed -- review these)
  moved:     11 (address ranges shifted -- expected on a new build)
```

**0 added, 0 removed, address moves only.** No added context and no category
change occurred, so the STOP condition was not triggered. The 11 `CHAIN` lines
carry unchanged frame names and order; only address ranges shift. The three
`unchanged` records are the memory-borne canary witnesses (same canary digest).

- **Witnesses appended, data only.** The 39 subject records
  (`dso_sha256 = c96d3738…`) were inserted into `ct_release_gate.py`
  `WITNESSES`: **156 insertions, 0 deletions**, no logic change. The three
  canary records were already present for `e0faf078…` and were not duplicated;
  nothing was removed.
- **Final result: PASS, exit 0.** Gate identity **`8fb16105c9d00f53`**, matrix
  **13/13**, **0 carrier, 0 recombination, 0 unclassified**.

### 13-entry matrix (PASS at `8fb16105c9d00f53`)

| Entry | Contexts | Verdict |
|---|---|---|
| `bn-modexp` | 0 | PASS |
| `rsa-crt` | 4 | PASS |
| `rsa-crt-exp` | 4 | PASS |
| `rsa-crt-primes` | 4 | PASS |
| `rsa-crt-dec` | 1 | PASS |
| `rsa-crt-blind` | 4 | PASS |
| `rsa-crt-dec-blind` | 1 | PASS |
| `rsa-noncrt` | 3 | PASS |
| `rsa-noncrt-blind` | 3 | PASS |
| `ecdsa-sign` | 6 | PASS |
| `mlkem-decap-512` | 3 | PASS |
| `mlkem-decap-768` | 3 | PASS |
| `mlkem-decap-1024` | 3 | PASS |

Controls: `control-bn-cmpcmp` **PASS** (silent, 0); `control-bn-cmpnaive`
**FIRED** (1); `control-length-taint` **PASS** (fires, 5); `control-recomb`
**SILENT** (1 non-recombination); `control-canary-B` **FIRED** (5 contexts, 2
carrier, 2 decap). Residue is reported and not certified clean.

Raw output retained under `evidence/release-0.0.61/`:
`gate-pre-bind-console.log`, `ct-gate-report-unclassified.json`,
`witnesses-018085bb5c9b9f75.json`, `witness-delta.txt`,
`witnesses-python-literal.txt`, `gate-runs-pre/018085bb5c9b9f75/`,
`gate-post-bind-console.log`, `ct-gate-report.json`,
`gate-runs/8fb16105c9d00f53/`.

## Gate at the exact tree

| Command | Result |
|---|---|
| `cargo fmt --all -- --check` | exit **0**, clean |
| `cargo test --lib -- --test-threads=4` (`CARGO_PROFILE_TEST_DEBUG=0`) | **2813 passed, 0 failed, 56 ignored**, 124.32 s |
| `cargo clippy --all-targets -- -D warnings` | exit **0**, clean |
| `cargo package --allow-dirty` | exit **0** |
| extracted `.crate`: `cargo test --lib --no-run` | **exit 0** (test binary built) |

Floor is 2813 / 0 / 56: met exactly, no newly ignored tests. The local gate is
development feedback (`AGENTS.md` §6), not a safety certificate.

## Packaging

`cargo package --allow-dirty` (exit 0; `--allow-dirty` only because the version
bump and evidence are intentionally left uncommitted).

| | |
|---|---|
| `.crate` | `target/package/openssl-rs-0.0.61.crate` |
| Size | **10,378,282 B = 9.898 MiB** (under the 10 MiB cap) |
| SHA-256 | `9d0e8af9e8e86a6e90668b8ab9ff1394c35de5e39c9ad4318b9890137a3bf169` |
| Files | 1324 |

**Re-proof outside the repository.** The `.crate` was extracted to
`/tmp/crate0061/openssl-rs-0.0.61` (container-local, outside `/work`) and
`CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=4 cargo test
--lib --no-run` **exited 0** (the test binary built). This retires the 0.0.60
packaging blocker: the implicit-flow registry `src/bn/implicit_flow.sites.whitelist`
is present in the extracted crate. Evidence: `package-extract-test.log`.

## Non-claims

This candidate claims **none** of the following:

- **no verified-release** status, and no completion of `docs/RELEASE_GATES.md`
  §8 (all `NOT_RUN`);
- **no qualified or comprehensively verified release**, and the candidate is
  **not published**;
- **no `SAFE_COMPATIBLE`** graduation for any consumer family;
- **no whole-library constant-time claim**;
- **no parity claim** of any kind (memory-safety, ABI, downstream or
  cryptographic), and no FIPS validation.

Specific to this release:

- The gate's context counts are **ctgrind context counts, not statistical timing
  evidence** and not a proof of constant time (`AGENTS.md` §5.2, §8, §11).
- **The gate still does not taint the blinding factor.** The blinding path is
  covered **structurally and by in-crate tests**, not by the matrix; the matrix
  entries around it do not taint `BN_BLINDING`'s `a`/`ai`.
- The `noncrt_blind`/`rsa-noncrt` reduction from 11/9 to 3 is a **context-count
  change**, not a constant-time certificate; the surviving contexts are
  classified residue.
- dudect, BINSEC and physical channels remain `NOT_RUN`.

## Publish hand-off

The preparing agent did not commit, push, tag or publish. Publication requires
committing the release inputs and evidence; do not publish from this working
tree.

```sh
# 1. Restore build-generated outputs (not release inputs).
git checkout -- artifacts/phase2 forensics/atlas/implemented-surface.json
# 2. Commit the release inputs and evidence.
git add Cargo.toml Cargo.lock forensics/tools/ct_release_gate.py \
        docs/RELEASE-0.0.61-CANDIDATE.md evidence/release-0.0.61
git commit -m "release: 0.0.61 development snapshot"
git tag -a v0.0.61 -m "openssl-rs 0.0.61 (development snapshot)"
git push origin release/0.0.61
git push origin v0.0.61
```

Re-running `cargo package` on the committed `S` should yield the same SHA-256
modulo the version-bump commit identity; if it differs, stop and report.
