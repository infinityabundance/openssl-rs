# openssl-rs 0.0.62 — RELEASE CANDIDATE

**Status: DEVELOPMENT SNAPSHOT / RELEASE CANDIDATE, not a release
qualification.** Prepared 2026-12-05 on branch `release/0.0.62`, cut from
`staging` HEAD `d7d542f99`. The frozen source candidate `S` is the version-bump
commit the orchestrator creates on top of that base; this preparing agent did
not commit, push, tag or publish (`AGENTS.md` §22). The evidence commit `E` —
this document, the witness append in `forensics/tools/ct_release_gate.py`, and
`evidence/release-0.0.62/` — names that same `S` and the artefact digests
measured from the tree.

## Identity

| | |
|---|---|
| Version | `0.0.62` (`Cargo.toml` line 35, `Cargo.lock` line 114; no source version constant exists) |
| Branch | `release/0.0.62`, cut from `staging` HEAD `d7d542f99` |
| Base commit | `d7d542f999123edc70733c3c7bfc43afb979eca1` |
| Previous release base | `1f173a71b47b3fe7f995e0a709fc43fae0602c70` (`v0.0.61`, tag) |
| Frozen source candidate `S` | `c0afe56482a368307bec985eefb83b3b9505cc71` (version bump, packaging excludes and fixture whitelist) |
| Evidence commit `E` | the commit carrying this document; it names `S` and the digests below |
| Court | reused `openssl-rs-court` (`openssl-rs-court:1`) for build/package/test and `openssl-rs-court-58-tools` (`openssl-rs-court-tools:1`, valgrind) for the CT gate; each cgroup cap **4 GiB**, `RLIMIT_DATA` **4 GiB**, `CARGO_BUILD_JOBS<=4` |

Version references handled: `Cargo.toml` (line 35) and `Cargo.lock` (line 114)
moved `0.0.61 -> 0.0.62`. No source constant asserts the version. The version
bump changes the DSO digest because it is the only build-relevant delta from
the base.

## What this release carries

The twelve commits in `1f173a71b..HEAD` (`1f173a71b` is the `v0.0.61` tag)
are:

| Commit | Subject | Role in this release |
|---|---|---|
| `5f28be722297dcdbbc7fb9a87a8c23d76fe339a1` | `ct: audit PQC control flow for the leaks the instruments cannot see` | CT audit record. |
| `e1258583d4052fa74e8437647f2803e6884b8f9d` | `rt-split: measure the archive split instead of describing it` | Split measurement. |
| `66d69a0dc7de087f5f77e0b33e720f926760558e` | `rt-split: separate stateless from stateful before sharing anything` | Separation increment. |
| `7a1d12477db4a06ce20a09b106ba861fde8cef2f` | `rt-split: classify the runtime references before repointing any` | Reference classification. |
| `8280eca875adbd81ee323fbbe60620af3e0f770d` | `rt-split: the boundary is smaller than the reference count suggested` | Boundary correction. |
| `2a19c037dac9cf14b1ff5bd9e2f5979845351193` | `rt-split: record the third label the classification needs` | Classification label. |
| `5aaf09a3f228559995711276779560e3b7d2f3f1` | `rt-split: label the stateful surface by what the split can actually do` | Stateful-surface labelling. |
| `4b4b165b67b7297122190351c398c38479e726ea` | `rt-split: declare twelve more exported runtime symbols at the boundary` | Twelve further runtime symbols declared at the libssl/libcrypto boundary (all authority symbols). |
| `263720ab99ab0ce0a559a4519574c9b616c3e1a1` | `rt-split: give SSL a C entry to raise_with` | The SSL error path is repointed off the private `raise_with` onto a C entry point. |
| `1dc0bf352ab0783632bc2714a133cfbc61445539` | `rt-split: export the new symbol, and declare internal cross-DSO exports` | Adds `openssl_rs_err_raise_with` as an exported symbol and the declared internal-export mechanism (`forensics/tools/internal_exports.py`), with the ABI-SYMBOL court’s scoped widening (see below). |
| `fc29467c84b63a9aad4c9a5ab42317d6abebd964` | `rt-split: make the ASN.1 flags a leaf module` | `src/asn1_flags.rs` is introduced as a stateless leaf module. |
| `d7d542f999123edc70733c3c7bfc43afb979eca1` | `rt-split: count every crypto subtree, not only runtime` | Extended dependency census. Tool/data only (`forensics/tools/split_owner_deps.py`, `forensics/rt-split/SPLIT-OWNER-DEPS.tsv`, `docs/CI.md`, `RT-ALLOC.md`); **not shipped**. |

### Added exported symbol

**This release ADDS one exported symbol relative to the OpenSSL authority:**
`openssl_rs_err_raise_with`, exported in version node **`OPENSSL_3.0.0`** as
`T openssl_rs_err_raise_with@@OPENSSL_3.0.0` (exports **5896 -> 5897**). It is
declared in `forensics/tools/internal_exports.py` and admitted by the generated
version script. The authority never exports it; `phase2_courts.court_abi_symbol`
now demands parity over the authority set, presence-and-type over the declared
internal set, and still fails on any symbol that is neither. That is a declared,
scoped widening, not a blanket one — exact authority symbol parity is
deliberately no longer claimed (see Non-claims).

## Distribution pair and six digests

Built at this tree with `forensics/tools/build_phase2.sh` (Phase-2 ABI courts
`all_pass=True`, 11/11); the canary is built by `build_canary.sh ci memory`
inside the CT gate. The pair was built **after** the version bump; the DSO
digest reflects the bumped package.

| Artefact | SHA-256 |
|---|---|
| `artifacts/phase2/libcrypto.so.3` | `5d4cd0fd64b46ae9a3fad7f3257135d3061cf94353258fb2ffa332b754644caf` |
| `artifacts/phase2/libssl.so.3` | `ef254428a052db57b865089ec2759ecd9c73dde70722ff1848dd11cfe3667fe7` |
| `artifacts/phase2/install/lib/libcrypto.a` | `be58dfeba6ec622ac59fad3dad1aa16f38d7c99da1c37497ab01334e47611e92` |
| `artifacts/phase2/install/lib/libssl.a` | `f27ac94013495b29cb58657b010e6df522e93e50c1f86d61393a71d53edd7b4e` |
| `artifacts/phase2/legacy.so` | `f41c6b1f7fdc65d9c5ba02d05ebe0748f8bf0436f04440a7534e6fb676cda917` |
| memory-borne canary (`build_canary.sh ci memory`) | `a5c4096d6ec440e4c1dffdda327cb7a4851bf3377ea63de5693bc36f8c59feef` |

The canary is built by `build_canary.sh` from `git archive HEAD` (committed
`d7d542f99`, whose `Cargo.toml` still says `0.0.61` because the bump is
uncommitted). Its digest therefore differs from the `0.0.61` canary
(`a5c4096d` vs `e0faf078`) because the twelve commits changed the source it is
built from; the gate binds it by digest.

## Court and memory record (§24.4)

`free -g` measured **24–25 GiB available** before each heavy command, so
`cap = min(4g, available - 12g)` was **4 GiB** on every run. Both courts were
already capped at **4 GiB** memory and **4 GiB** memory-swap (no swap), with
`RLIMIT_DATA` **4 GiB**. One heavy command ran at a time.

- **Minimal court** (build, package, tests): cgroup cap **4,294,967,296 B**,
  `memory.peak` **4,294,967,296 B**, `oom 0`, `oom_kill 0`.
- **Tools court** (CT gate): cgroup cap **4,294,967,296 B**, `memory.peak`
  **4,294,967,296 B**, `oom 0`, `oom_kill 0`.
- **Host reserve:** 24–25 GiB `MemAvailable` before each heavy command.
- **Observed peak RSS:** not separately sampled; the cgroup figures are the
  bound.

No `RLIMIT_DATA` abort and no OOM kill occurred. The library suite ran in the
documented reduced test profile (`CARGO_PROFILE_TEST_DEBUG=0`,
`CARGO_INCREMENTAL=0`, `CARGO_BUILD_JOBS=4`); this changes neither the source
identity nor the test count.

## Witness delta and constant-time artefact gate

The new `libcrypto` digest **differs** from the `0.0.61` candidate
(`5d4cd0fd` vs `c96d3738`). The pre-bind gate at identity
**`9881df92fd8d8bb2`** returned exit **3 UNCLASSIFIED** (fail-closed), retained
under `evidence/release-0.0.62/gate-runs-pre/9881df92fd8d8bb2/`. The delta was
printed **before** appending:

Baseline `evidence/release-0.0.61/witnesses-018085bb5c9b9f75.json`
(42 records):

```
witness delta: 42 now, 42 in the baseline
  unchanged: 1
  added:     0
  removed:   0
  chains:    13 (caller chain changed -- review these)
  moved:     13 (address ranges shifted -- expected on a new build)
```

**0 added, 0 removed, address moves only.** No added context and no category
change occurred, so the STOP condition was not triggered. All thirteen `CHAIN`
entries carry unchanged frame names and order; only address ranges shift.

- **Witnesses appended, data only.** The 42 subject-plus-canary records
  (`dso_sha256 = 5d4cd0fd…` for the 39 subject records, `a5c4096d…` for the 3
  canary records) were inserted into `ct_release_gate.py` `WITNESSES`:
  **168 insertions, 0 deletions**, no logic change. Nothing was removed.
- **Final result: PASS, exit 0.** Gate identity **`1f62fe2ac37e476c`**, matrix
  **13/13**, **0 carrier, 0 recombination, 0 unclassified**, canary fired.

### 13-entry matrix (PASS at `1f62fe2ac37e476c`)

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

Raw output retained under `evidence/release-0.0.62/`:
`gate-pre-bind-console.log`, `ct-gate-report-unclassified.json`,
`witnesses-9881df92fd8d8bb2.json`, `witness-delta.txt`,
`witnesses-python-literal.txt`, `witness-record.err`,
`gate-runs-pre/9881df92fd8d8bb2/`, `gate-post-bind-console.log`,
`ct-gate-report.json`, `ct-gate-summary.txt`, `gate-runs/1f62fe2ac37e476c/`,
`canary-ci-build.txt`.

## Gate at the exact tree

| Command | Result |
|---|---|
| `cargo fmt --all -- --check` | exit **0**, clean |
| `cargo test --lib -- --test-threads=4` (`CARGO_PROFILE_TEST_DEBUG=0`) | **2814 passed, 0 failed, 56 ignored**, 128.31 s |
| `cargo clippy --all-targets -- -D warnings` | exit **0**, clean |
| `cargo package --allow-dirty` | exit **0** |
| extracted `.crate`: `cargo test --lib --no-run` | **exit 0** (test binary built) |

Floor moved `2813 -> 2814` (one new in-crate test from the runtime-partition
increments); 0 failed, 56 ignored, no newly ignored tests. The local gate is
development feedback (`AGENTS.md` §6), not a safety certificate.

## Packaging

`cargo package --no-verify --allow-dirty` (exit 0; `--no-verify` because the
extracted-crate build re-proves the archive, `--allow-dirty` only because the
version bump and evidence are intentionally left uncommitted).

| | |
|---|---|
| `.crate` | `target/package/openssl-rs-0.0.62.crate` |
| Size | **10,285,323 B = 9.81 MiB** (under the 10 MiB / 10,485,760 B cap; +1,930 B over 0.0.61) |
| SHA-256 | `d155bbca591da0a7229a23cf6b071d0335742bfe42527bf628387a693359083f` |
| Files | 1318 |

The pre-trim crate was 10,578,770 B (10.09 MiB), over the cap. The 11 files
(295,377 compressed bytes) removed to fit are derived campaign evidence, not
product or test inputs: **`forensics/rt-split/**`** (the `d7d542f99` census,
including the 1.37 MB `SPLIT-OWNER-DEPS.tsv`; that commit is itself recorded
"not shipped"), **`forensics/authority-lineage.json`**, and
**`forensics/release-catalog.json`**. This is safe because none is read by
`build.rs`, `src/**`, or `tests/**` — there is no `include_str!`/`include_bytes!`
for them, no `fs::read*`, and no `build.rs` reference; only prose doc-comments
cite their paths. Excluding them does **not** change any source, the DSO, or the
six artefact digests above, so the DSO was **not** rebuilt and the gate was
**not** re-run.

**Re-proof outside the repository.** The `.crate` was extracted to
`/tmp/crate-fix/openssl-rs-0.0.62` (container-local, outside `/work`) and
`CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=4 cargo test
--lib -- --test-threads=4` ran the **full packaged suite**: **2810 passed, 0
failed, 56 ignored** (138.42 s) — the packaged suite now passes on its own. The
four-test difference from the in-repo 2814 is the `ossl_rs_authority_vectors`
CFG: the ML-KEM embedding tests are not compiled in a package (the authority
source tree is excluded), exactly as documented in `build.rs`. The
`the_external_length_channel_is_measured` target test was confirmed to run and
pass in the extracted tree (1 passed, 0 failed).

**Fix in this revision.** The earlier packaging run reported **2809 passed, 1
failed**: `rsa::ossl::tests::the_external_length_channel_is_measured` reads the
2,950 B pinned `forensics/etp5_crypto/vectors/rsa_key.json` via
`test_support::manifest_path`, and `forensics/etp5_crypto/**` excluded it. The
file is small and genuinely needed (the reproducibility of the length-channel
population depends on the fixed key), so the archive now re-admits exactly that
one file with a gitignore negation (`!forensics/etp5_crypto/vectors/rsa_key.json`)
after the directory exclusion; `cargo package --list` confirms it is the **only**
`etp5_crypto` path shipped. This changes no source and no DSO, so the DSO was
**not** rebuilt and the CT gate was **not** re-run.

## Non-claims

This candidate claims **none** of the following:

- **no verified-release** status, and no completion of `docs/RELEASE_GATES.md`
  §8 (all `NOT_RUN`);
- **no qualified or comprehensively verified release**, and the candidate is
  **not published**;
- **no `SAFE_COMPATIBLE`** graduation for any consumer family;
- **no whole-library constant-time claim**;
- **no exact authority parity**: the ABI is the authority’s symbol set **plus
  one declared internal symbol** (`openssl_rs_err_raise_with@@OPENSSL_3.0.0`),
  so exact authority symbol parity is no longer claimed;
- no memory-safety, downstream or cryptographic parity claim, and no FIPS
  validation.

Specific to this release:

- The gate’s context counts are **ctgrind context counts, not statistical timing
  evidence** and not a proof of constant time (`AGENTS.md` §5.2, §8, §11).
- The added symbol is a **declared internal export**, not an authority export;
  its presence is a divergence from the authority’s dynamic symbol table.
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
        docs/RELEASE-0.0.62-CANDIDATE.md evidence/release-0.0.62 \
        docs/TODO-LEDGER.md docs/TODO-LEDGER.json
git commit -m "release: 0.0.62 development snapshot"
git tag -a v0.0.62 -m "openssl-rs 0.0.62 (development snapshot)"
git push origin release/0.0.62
git push origin v0.0.62
```

Re-running `cargo package` on the committed `S` should yield the same SHA-256
modulo the version-bump commit identity; if it differs, stop and report.
