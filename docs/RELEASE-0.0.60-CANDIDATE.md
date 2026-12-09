# openssl-rs 0.0.60 — RELEASE CANDIDATE

**Status: DEVELOPMENT SNAPSHOT / RELEASE CANDIDATE, not a release
qualification. `NOT PUBLISHABLE` as prepared — see Packaging.** Prepared
2026-12-05 on branch `release/0.0.60`, cut from `staging` HEAD `22c27eded`. The
frozen source candidate is `S`, the version-bump commit the orchestrator creates
on top of that base; this preparing agent did not commit (`AGENTS.md` §22). The
evidence commit `E` — this document, the witness append in
`forensics/tools/ct_release_gate.py`, and `evidence/release-0.0.60/` — names that
same `S` and the artefact digests measured from the tree.

## Identity

| | |
|---|---|
| Version | `0.0.60` (`Cargo.toml` line 35, `Cargo.lock` line 114; no source version constant exists) |
| Branch | `release/0.0.60`, cut from `staging` HEAD `22c27eded` |
| Base commit | `22c27eded834729a830328f57256620eff4fd108` |
| Frozen source candidate `S` | `1e107eaa7d439756debb172ff53e8110041e2e8c` (version bump plus the test-path packaging fix) |
| Evidence commit `E` | the commit carrying this document; it names `S` and the digests below |
| Court | reused `openssl-rs-court` (`openssl-rs-court:1`) for build/package/test and `openssl-rs-court-58-tools` (`openssl-rs-court-tools:1`, valgrind) for the CT gate; each cgroup cap **4 GiB**, `RLIMIT_DATA` **4 GiB**, `CARGO_BUILD_JOBS<=4` |

Version references handled: `Cargo.toml` (line 35) and `Cargo.lock` (line 114)
moved `0.0.59 -> 0.0.60`. No source constant asserts the version.

## What this release carries

**Carried forward, already released in 0.0.59:** `1136a2e8c8d13f94315515dd4ad562ef05c6633c`
(`rsa: unblind on a fixed-top Montgomery product`) is an ancestor of this base
and was part of `v0.0.59`. It is not a new 0.0.60 fix.

The 21 commits in `39cc384b8..HEAD` (where `39cc384b8` is the `v0.0.59` tag) are:

| Commit | Subject | Role in this release |
|---|---|---|
| `0657c142f7221dfdd780566108518ffeeca8db0b` | `ct: put the blinding path inside the release gate` | Makes `rsa-crt-blind` / `rsa-crt-dec-blind` mandatory gate entries with the pre-fix control (evidence `evidence/release-0.0.59/gate-blinding/`, `forensics/tools/ct_blinding_gate_control.py`). |
| `6dbc5fc63c2b2cd2d9511d183d248c9181878c05` | `ct: rank the residue, reclassify the non-CRT blinding set, and void a harness` | Residue ranking. |
| `80ebd9ec85596fb1aa23c2f4cf93d5509a5fed16` | `ct: repair the authority taint harness, and correct what it contradicted` | Authority-harness layout repair. |
| `c3c25dad8cab950787c8d27c1d94eed0274add2b` | `bn: keep the Barrett residue in secret storage, and enforce the width contract` | Barrett residue ownership and width-contract fix. |
| `ad62e369ba24dd72fd78ecfd1076efb0b933a978` | `bn: prove the Barrett ownership refactor behaviourally` | Behavioural proof for the Barrett refactor. |
| `dbe42ba12490fe80ea1b2dc45a373d371f68a331` | `ct: audit the symmetric primitives for secret-indexed lookups` | Symmetric-primitives audit. |
| `db654e07ef113aa8ad1093112fc6b166eab1fe3d` | `docs: reproduce the 0.0.59 artefacts from the tagged tree` | Reproduction record. |
| `3b8830fd1f4c4f294accd3bf07d4009d22593339` | `miri: first run, scoped to the ownership and storage abstractions` | Miri first run. |
| `426d442e075fac99b8c21a97c935ea36fb0e4344` | `miri: repair the test defects the first run exposed` | Miri test repairs. |
| `cc83fe98ecabae0eac909fd7832c6159dd7590f0` | `bn: free the objects the mont aliasing test allocates` | Further Miri/test repair. |
| `4db7f07cc0914cbca491467bb86fe253a0c48d89` | `ct: audit every foreign-binary taint harness and the claims resting on it` | Harness audit. |
| `af32794903038ce88b5539d6f6b80e67195d6dcc` | `bn: trip on secret normalisation in test builds` | Adds the implicit-flow tripwire (the source of the packaging defect below). |
| `d4657af2d3b34d1e4487444bf49d9a1c5bbef0d5` | `ec/dsa: triage the implicit-flow sources, fix the reachable ones` | DSA nonce `add_fixed_width` and the reachable implicit-flow fixes. |
| `5318f39b84c45d5a7cff41cd5e9d8023cb676dce` | `ec: fixed-width plain-field product and inverse for P-256` | P-256 fixed-width plain product/inverse. |
| `8d134e91652ff981b0658d26262a5f5298e25998` | `ec: admit SM2 to the fixed Montgomery ladder` | SM2 admitted to the fixed Montgomery ladder. |
| `67b222544fb9dc0c912fb0611e9846403e7ee06e` | `ct: close the implicit-flow source registry with an SM2 ECDH case` | Closes the implicit-flow source registry (the `SITES.whitelist`). |
| `ff539ad1933c2137feea3116d448168496b803b9` | `ct: record that the blinding factor is not taintable from outside` | Research record of the fixture limit. |
| `b31c650959100093ee4f35f8985833b2aa9883fe` | `ct: measure a secret blinding factor in-crate, and find update leaking it` | In-crate blinding-factor ctgrind tests and their control. |
| `91e84972267ec812864f6b18cc3f23b74a47a402` | `bn: close the blinding-factor normalising path` | `BN_BLINDING_update`'s two squares and `BN_BLINDING_convert_ex` now use `bn_mod_mul_montgomery_fixed_top`. |
| `76ae90eead9646ded6028cc8cbfdfe30664adc21` | `ct: adding noncrt_blind to the matrix exposes a real carrier` | Investigation only: the non-CRT blinded trial exposed a carrier and was **not shipped** as a gate entry. |
| `22c27eded834729a830328f57256620eff4fd108` | `bn: rule out the caller-side width slice for fixed_mont_mul` | Investigation only: records why the caller-side width slice is not the carrier; no gate entry shipped. |

No fix is claimed that is not in this range.

## Packaging fix (previous blocker)

**The packaged crate now builds its own tests.** The former blocker was a
`#[cfg(test)]` `include_str!` in `src/bn/implicit_flow.rs` of
`forensics/ct-implicit-flow/SITES.whitelist`, which the `forensics/ct-*/**`
exclude in `Cargo.toml` omitted from the `.crate`. The registry was **moved** to
`src/bn/implicit_flow.sites.whitelist` (next to the module, inside the packaged
`src/` tree), and the `include_str!` now names `implicit_flow.sites.whitelist`.
No `Cargo.toml` `include`/`exclude` exception was added, so packaging is not
widened. `forensics/ct-implicit-flow/TRIPWIRE.md` now points at the
authoritative path and records its SHA-256; no forensics-side duplicate is kept,
so the two cannot drift.

The edit is `#[cfg(test)]`-only: it changes neither the library source that
produces `libcrypto.so.3`/`libssl.so.3` nor any ABI. The six artefact digests
below are therefore **unchanged**, and the DSO and CT gate were deliberately
**not rebuilt or re-run**.

## Court and memory record (§24.4)

`free -g` measured **21–24 GiB available** before each heavy command, so
`cap = min(4g, available - 8g)` was **4 GiB** and the `2g` floor was met on every
run. Release builds are a measured profile, so the 12 GiB headroom applied and
was met. One heavy command ran at a time.

- **Minimal court** (build, package, tests): cgroup cap **4,294,967,296 B**,
  `memory.peak` **4,294,967,296 B**, `oom 0`, `oom_kill 0`.
- **Tools court** (CT gate): cgroup cap **4,294,967,296 B**, `memory.peak`
  **4,294,967,296 B**, `oom 0`, `oom_kill 0`.
- **Host reserve:** 21–24 GiB `MemAvailable` before each heavy command.
- **Observed peak RSS:** not separately sampled; the cgroup figures are the
  bound.

No `RLIMIT_DATA` abort and no OOM kill occurred. The library suite ran in the
documented reduced test profile (`CARGO_PROFILE_TEST_DEBUG=0`,
`CARGO_INCREMENTAL=0`, `CARGO_BUILD_JOBS=4`) to stay inside the 4 GiB cap; this
changes neither the source identity nor the test count.

## Gate at the exact tree

| Command | Result |
|---|---|
| `cargo fmt --all -- --check` | exit 0, clean |
| `cargo test --lib -- --test-threads=4` (`CARGO_PROFILE_TEST_DEBUG=0`) | **2813 passed, 0 failed, 56 ignored**, 135.03 s |
| `cargo clippy --all-targets -- -D warnings` | exit 0, clean |
| `cargo package --allow-dirty` | exit 0 |
| extracted `.crate`: `cargo test --lib --no-run` | **exit 101 — FAILED** (packaging blocker above) |

Floor is 2813 / 0 / 56: met exactly, no newly ignored tests. The local gate is
development feedback (`AGENTS.md` §6), not a safety certificate.

## Distribution pair and constant-time artefact gate

The pair was built at this tree with `forensics/tools/build_phase2.sh`; its
Phase-2 ABI courts report `all_pass=True` (11/11).

| Artefact | SHA-256 |
|---|---|
| `artifacts/phase2/libcrypto.so.3` | `4ce7a722cde86414da2961be2ff02161adcff17f7176e85166cd6d3478c8f44a` |
| `artifacts/phase2/libssl.so.3` | `cf7eca43c8c809f9dff64d96ddb4e8235b677e2ef2601a8b7555db415ba25a63` |
| `artifacts/phase2/install/lib/libcrypto.a` | `936704b88ff9658a081e4d424830b386dc76c0c8418f9224c15a5f03aa133b0c` |
| `artifacts/phase2/install/lib/libssl.a` | `67d344d4d6715df6adc79364a9d875ccf42813f2df3bb5a60165e664f5ebd7de` |
| `artifacts/phase2/legacy.so` | `c106724ae6e02a94a8e828aa62ed0eacf36d843c481c2ada85a300812ff1ff03` |
| memory-borne canary (`build_canary.sh ci memory`) | `6071fb634a1e515f82943a40e9f5bc9adc2e449a8e2a1ecb01d7d84a1599482b` |

The canary is built by `build_canary.sh` from `git archive HEAD`; since the
version bump is deliberately uncommitted, that archive is the base commit
`22c27eded`, not the bumped tree. The version string does not reach the canary's
key-selection patch and the gate binds the canary by digest.

`ct_release_gate.py` was run against these exact digests with the mandatory
matrix (12 entries): `bn-modexp`; RSA `crt`, `crt_exp`, `crt_primes`, `crt_dec`,
`crt_blind`, `crt_dec_blind`, `noncrt`; `ecdsa-sign`; `mlkem-decap-{512,768,1024}`.

- **Witnesses: re-bound, data only.** The new digests were absent from
  `WITNESSES`. The pre-bind run at identity **`ad5ebc48da3a82cf`** returned exit
  **3 UNCLASSIFIED** (fail-closed) and is retained. `ct_witness_record.py`
  proposed **45 witnesses**, appended as **180 insertions, 0 deletions** (data
  only, zero logic).
- **Final result: PASS, exit 0.** Gate identity **`6b15a9a0ad9ec2ce`**.
- All entry rows: **0 carrier, 0 recombination, 0 unclassified**. Controls:
  `cmpcmp` silent, `cmpnaive` FIRED, length control PASS, recombination control
  SILENT, memory-borne canary FIRED (2 `key::decap` carrier contexts). Residue
  is reported and not certified clean.

### Witness delta against the named 0.0.59 baseline

Baseline: `evidence/release-0.0.59/witnesses-8ab3a0a3f0939937.json` (40 records).
`ct_witness_record.py --baseline` over the pre-bind run reports:

```
witness delta: 45 now, 40 in the baseline
  unchanged: 1
  added:     2
  removed:   0
  chains:    11 (caller chain changed -- review these)
  moved:     11 (address ranges shifted -- expected on a new build)
  ADDED   rsa_blind/authorised-boundary \bBN_bn2binpad\b 0x20b304..0x20b304
  ADDED   rsa_blind/inherent-fault-decision rsa_ossl_mod_exp 0x1df624..0x1df624
```

The two ADDED keys are **the `rsa_blind` profile itself**, absent because that
40-record baseline predates the blinding matrix. They are not contexts created by
this release. Against the blinding-inclusive 0.0.59 table
(`evidence/release-0.0.59/gate-blinding/pre-append-witnesses.json`), the same run
gives:

```
witness delta: 45 now, 45 in the baseline
  added: 0   removed: 0   chains: 13   moved: 13
```

Every `CHAIN` line carries unchanged frame names and order; only address ranges
shift. **No context was added and no category changed by this release.** No
context was removed either: the 0.0.59 blinding baseline was already the
fixed-unblinding candidate (`crt_blind` 4, `crt_dec_blind` 1), and the
update/convert operands are not secret-derived under this taint set, so the 0.0.60
blinding change does not move the gate's context sets.

The consequence is an obligation, not a footnote: **the non-CRT blinded path is
not in the matrix.** The trial in `76ae90eea` measured a real carrier
(`fixed_mont_mul`, `src/bn/mont.rs`) and six `memmove` tops that cannot be
witnessed; no witness was appended and no `rsa-noncrt-blind` entry is shipped.
`REQUIRED_ENTRIES` is **12**. Ledger `CT-GATE-NONCRT-BLIND-MATRIX` remains
**OPEN**; evidence `evidence/release-0.0.59/gate-noncrt-blind/`.

Raw output retained under `evidence/release-0.0.60/`:
`gate-runs-pre/ad5ebc48da3a82cf/`, `witnesses-ad5ebc48da3a82cf.json`,
`ct-gate-report-unclassified.json`, `witness-delta.txt`,
`witness-delta-vs-blinding-baseline.txt`, `gate-runs/6b15a9a0ad9ec2ce/`,
`ct-gate-report.json`.

## Packaging

`cargo package --allow-dirty` (exit 0). `--allow-dirty` is required only because
the version bump and evidence are intentionally left uncommitted.

| | |
|---|---|
| `.crate` | `target/package/openssl-rs-0.0.60.crate` |
| Size | **10,375,030 B = 9.894 MiB** (under the 10 MiB cap) |
| SHA-256 | `8476a435184dd1264e70cb75ad20dac95c31ee12d36fca11221c0df9ff2161b2` |
| Files | 1324 |

Confirmed from `cargo package --list`: the registry
`src/bn/implicit_flow.sites.whitelist` is present, **zero** paths are under
`evidence/**`, **zero** under `artifacts/**`, zero under `forensics/ct-*`, and
there is no release-candidate note.

**Re-proof outside the repository.** The `.crate` was extracted to
`/tmp/crate0060fix/openssl-rs-0.0.60` (container-local, outside `/work`) and
`CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=4 cargo test
--lib --no-run` **exited 0** (the test binary built). This is the fix for the
previous `SITES.whitelist` defect: the registry now ships inside `src/bn/`.

## Non-claims

This candidate claims **none** of the following:

- **no verified-release** status, and no completion of `docs/RELEASE_GATES.md`
  §8 (all `NOT_RUN`);
- **no qualified or comprehensively verified release**, and the candidate is
  **not published**; the packaged-test defect is now fixed (see above);
- **no `SAFE_COMPATIBLE`** graduation for any consumer family;
- **no whole-library constant-time claim**;
- **no parity claim** of any kind (memory-safety, ABI, downstream or
  cryptographic), and no FIPS validation.

Specific to this release:

- The gate's context counts are **ctgrind context counts, not statistical timing
  evidence** and not a proof of constant time (`AGENTS.md` §5.2, §8, §11).
- **The non-CRT blinded path still has an unfixed carrier and is NOT in the
  mandatory matrix.** `rsa-noncrt-blind` is not a required entry; its
  `fixed_mont_mul` carrier and the six `memmove` tops remain.
- The blinding-factor update/convert result is an in-crate ctgrind measurement;
  dudect and physical channels remain `NOT_RUN`.

What the release gate covers: artefact-level ctgrind on these exact
`libcrypto.so.3`/`libssl.so.3` for the twelve required entry points, fail-closed
per-context classification, the recombination-sensitivity control, and a
memory-borne ML-KEM canary that must fire. It does not cover algorithms, modes or
call sites outside the matrix; timing not expressed as a memcheck
conditional/jump; implicit flows; physical or statistical timing; other
architectures, compilers, feature dispatch or profiles; memory safety; or any
statement beyond the compiled object code measured.

## Publish hand-off

The preparing agent did not commit, push, tag or publish. The packaged-test
defect is fixed in this working tree: the registry is now
`src/bn/implicit_flow.sites.whitelist` and the extracted `.crate` compiles its
test target (exit 0). The edit is `#[cfg(test)]`-only, so the six artefact
digests are unchanged and no DSO/CT-gate rebuild was required. Publication still
requires committing the release inputs and evidence; do not publish from this
working tree.

```sh
# After the packaging fix (which changes S):
# 1. Restore build-generated outputs (not release inputs).
git checkout -- artifacts/phase2 forensics/atlas/implemented-surface.json \
                forensics/mlkem-ct/raw/canary-ci-build.txt
# 2. Commit the release inputs and evidence.
git add Cargo.toml Cargo.lock docs/TODO-LEDGER.md \
        forensics/tools/ct_release_gate.py \
        docs/RELEASE-0.0.60-CANDIDATE.md evidence/release-0.0.60
git commit -m "release: 0.0.60 development snapshot"
git tag -a v0.0.60 -m "openssl-rs 0.0.60 (development snapshot)"
git push origin release/0.0.60
git push origin v0.0.60
```

Re-running `cargo package` on the committed `S` should yield the same SHA-256
modulo the version-bump commit identity; if it differs, stop and report.
