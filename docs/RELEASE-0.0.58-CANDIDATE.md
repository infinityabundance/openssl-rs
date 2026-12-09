# openssl-rs 0.0.58 — RELEASE CANDIDATE

**Status: DEVELOPMENT SNAPSHOT / RELEASE CANDIDATE, not a release
qualification.** Prepared 2026-12-04 on branch `release/0.0.58`, cut from
`staging` HEAD `f8ba04f53`. The frozen source candidate is `S = 30415da43`
(the version bump). The evidence in this commit (`E`) — the witness append in
`forensics/tools/ct_release_gate.py`, this document, the canary record and
`evidence/release-0.0.58/` — names that same `S` and the artefact digests
measured from it (`AGENTS.md` §22).

## Identity

| | |
|---|---|
| Version | `0.0.58` (`Cargo.toml`, `Cargo.lock`; no source version constant exists) |
| Branch | `release/0.0.58`, cut from `staging` HEAD `f8ba04f53` |
| Base commit | `f8ba04f53c66ca3700538bea14e243978d8944ab` |
| Frozen source candidate `S` | `30415da439166b29e98ad7a6dfc6560f7d9d9c9a` (version bump on top of base) |
| Evidence commit `E` | the commit carrying this document; it names `S` and the digests below |
| Court | reused `openssl-rs-court` (`openssl-rs-court:1`) for build/test, plus `openssl-rs-court-58-tools` (`openssl-rs-court-tools:1`) for the valgrind gate; each cgroup cap **4 GiB**, `RLIMIT_DATA` **4 GiB**, `CARGO_BUILD_JOBS<=4` |

Version references handled: `Cargo.toml` and `Cargo.lock` moved `0.0.57 ->
0.0.58`. A repository search found no source constant asserting the version. The
`0.0.57:` comments in `Cargo.toml` and historical evidence/docs are left as
identity-bound records (`AGENTS.md` §22), not rewritten.

## What this release carries

0.0.57 normalised the internally generated ECDSA nonce **after** masking, so on
P-521 the masked nonce could shrink to 8 limbs when its top 9 bits were zero
(about 1 signature in 512) — a Minerva-class leading-zero leak. This release
carries the structural correction and two adjacent records that are on `staging`
but were not on crates.io in 0.0.57:

| Commit | Subject | Role in this release |
|---|---|---|
| `0c48b5203d83dd0184d155dfacf1cb16d727793a` | `ec: keep the masked nonce at the public width, closing the P-521 length channel` | The fix. `sn/ossl_bn_mask_bits_fixed_top` now iterates the public mask width `ceil(n/64)` into `store_consttime_fixed`, so the masked nonce keeps its public limb extent. |
| `6990d282857e77ceb0498a9cdc7a56f4db7c98f2` | `rt-split: route libssl's ERR_* through the crypto ABI boundary` | The `ERR_*` crypto-ABI boundary move. |
| `437dea839ecf62703a0bc4a31897ea5aa809f5e4` | `ct: record the implicit-flow blind spot and close the nonce length channel` | Records the constant-time instrument's implicit-flow limitation (see non-claims). |

No other source change is included.

## Court and memory record (§24.4)

`free -g` measured **28–30 GiB available** before the heavy commands, so
`cap = min(4g, available - 8g)` was **4 GiB** and the `2g` floor was met on every
run. One heavy command ran at a time; the two courts were never both active on
heavy work.

- **Minimal court** (build + tests): cgroup cap **4,294,967,296 B**, `RLIMIT_DATA`
  4 GiB, cgroup `memory.peak` **4,294,967,296 B** (cumulative), `oom 0`,
  `oom_kill 0`.
- **Tools court** (valgrind gate): cgroup cap **4,294,967,296 B**, `memory.peak`
  **145,084,416 B**, `oom 0`, `oom_kill 0`.
- **Host reserve:** 28–30 GiB `MemAvailable` before each heavy command.
- **Observed peak RSS:** not separately sampled; the cgroup aggregates above are
  the bound.

No `RLIMIT_DATA` abort occurred. The library suite was run in the documented
reduced test profile (`CARGO_PROFILE_TEST_DEBUG=0`, `CARGO_INCREMENTAL=0`,
`CARGO_BUILD_JOBS=2`) to stay inside the 4 GiB per-process cap; this changes
neither the source identity nor the test count.

## Gate at the exact tree

| Command | Result |
|---|---|
| `cargo fmt --all -- --check` | exit 0, clean |
| `cargo test --lib -- --test-threads=4` (`CARGO_PROFILE_TEST_DEBUG=0`) | **2804 passed, 0 failed, 56 ignored**, 133.59 s |
| `cargo clippy --all-targets -- -D warnings` | **NOT_RUN** (not part of this brief) |

Floor is 2804 / 0 / 56: met exactly, **no newly ignored tests**. The local gate
is development feedback (`AGENTS.md` §6), not a safety certificate.

## Distribution pair and constant-time artefact gate

The pair was built at this tree with `forensics/tools/build_phase2.sh`; its
Phase-2 ABI courts report `all_pass=True`.

| Artefact | SHA-256 |
|---|---|
| `artifacts/phase2/libcrypto.so.3` | `0d5bdb7e9935be6edb384f3bb51cdba651dd080c77ce5f504fd9547cc55cdd5d` |
| `artifacts/phase2/libssl.so.3` | `b31be2f405df9e5c9d7ec050e01a115a3d8ae34d04e54d14132fb051858773fb` |
| `artifacts/phase2/install/lib/libcrypto.a` | `eb02b6be414e13960fc349efdda6a70d258393fd2f136271efbaa9d11fc74881` |
| `artifacts/phase2/install/lib/libssl.a` | `d790582a4acd432f1f5fc5ca2be3a36bf4c6ed2499bff01baaa7a84c7153ec42` |
| `artifacts/phase2/legacy.so` | `6c551487e38a1ef1f38095f0b71c5079d493c56dbb033e07c4253ec05bc8d730` |
| memory-borne canary (`build_canary.sh ci memory`) | `176f8b3e4682530d99d29b1710ac8105e48898268c686c23e59231bfb4d789a6` |

`forensics/tools/ct_release_gate.py` was run against these exact digests with
the mandatory matrix (no implicit current build).

- **Witnesses: re-bound, not reused.** The subject and canary digests were absent
  from `WITNESSES`. The pre-bind run at identity **`95781e92acdbf1ad`** returned
  exit **3 UNCLASSIFIED** — the gate failing closed, not a pass — and retained
  its raw output. `ct_witness_record.py` recorded **40 witnesses** (160 literal
  lines) from that run, appended to `WITNESSES` while preserving all prior
  bindings. The gate file therefore carries an uncommitted change the
  orchestrator must commit.
- **Final result: PASS, exit 0.** Gate identity **`79ae3169f042864d`**.
- Matrix complete: `bn-modexp`; RSA `crt`, `crt_exp`, `crt_primes`, `crt_dec`,
  `noncrt`; `ecdsa-sign`; `mlkem-decap-{512,768,1024}`.
- **0** carrier, **0** recombination, **0** unclassified contexts. Controls
  behaved: `cmpcmp` silent, `cmpnaive` fired, length control fired without a
  carrier, recombination control silent, memory-borne canary fired (2
  `key::decap` contexts). Reported residue (`rsa*`, ML-KEM `matrix_expand`) is
  classified, not certified clean.

### Witness delta against the 0.0.57 baseline

Baseline table: `evidence/release-0.0.57/witnesses-01568dc62a24ca70.json` — the
table 0.0.57 was accepted against. `ct_witness_record.py --baseline` over the
0.0.58 PASS run reports:

```
witness delta: 40 now, 40 in the baseline
  unchanged: 1
  added:     0
  removed:   0
  chains:    11 (caller chain changed -- review these)
  moved:     11 (address ranges shifted -- expected on a new build)
```

- **Added contexts: 0. Removed contexts: 0.** A category change would appear as
  both an addition and a removal; none did, so the classification set is
  unchanged.
- **Changed caller chains: 11.** The 11 `CHAIN` lines name the same frameworks in
  the same order as the baseline; the comparison includes caller-frame address
  ranges, so these are the same **11** address shifts reported as `moved`, not
  semantic caller changes (the ECDSA nonce path, ML-KEM import/pairwise, RSA
  `BN_bn2binpad`/mod-exp, and the modexp core).
- Identity-bound raw output retained under
  `evidence/release-0.0.58/gate-runs/79ae3169f042864d/`; JSON at
  `evidence/release-0.0.58/ct-gate-report.json`; the pre-bind run and its recorded
  witnesses are retained alongside it.

**The ctgrind delta is not the evidence for the nonce fix.** The corrected
nonce length is derived through a path that the instrument models as an implicit
flow; the blind spot is recorded in `437dea839`. The nonce fix is structural
(source and unit-test evidence), not a claim from this gate.

## Packaging

`cargo package --allow-dirty` (exit 0). `--allow-dirty` is required only
because the version bump and evidence are intentionally left uncommitted.

The existing `Cargo.toml` excludes already cover every hygiene requirement; **no
new exclude rule was added**:

- `artifacts/**` excludes the untracked `artifacts/install-*` directories (they
  are neither tracked nor gitignored, so an exclude is what keeps them out).
- `evidence/**` excludes the release evidence.
- `docs/RELEASE-*-CANDIDATE.md` excludes this note, so shipping it cannot change
  the digest it records.
- `forensics/ct-*/**` excludes the constant-time raw records.

Neither is read by `build.rs`, `src/**` or `tests/**`.

| | |
|---|---|
| `.crate` | `target/package/openssl-rs-0.0.58.crate` |
| Size | **10,327,027 B = 9.849 MiB** (under the 10 MiB cap) |
| SHA-256 | `7906f2516242415e5123525d51cb994a539e470bbf21cbf9a64a11ad4a1f58aa` |
| Files | 1319 (46.4 MiB unpacked; 9.8 MiB compressed) |

Confirmed from `cargo package --list`: **zero** paths under `evidence/**`,
**zero** under `artifacts/**`, zero under `forensics/ct-*`, and no
release-candidate note. `Cargo.lock` and every `src/**/testdata/` vector are
packaged.

**Reserved-name warnings.** The four `prn.rs` warnings (`src/dh`, `src/dsa`,
`src/ec`, `src/rsa`) are present and unchanged; they are a Windows-filename
diagnostic, not a packaging error.

**Re-proof outside the repository.** The `.crate` was extracted to
`/tmp/crate0058/openssl-rs-0.0.58` (container-local, outside `/work`) and
`CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=2 cargo test
--lib --no-run` finished in **20.04 s, exit 0**.

## Non-claims

This candidate claims **none** of the following:

- **no verified-release** status, and no completion of `docs/RELEASE_GATES.md`
  §8 (ETP-7 release gate, FRF regeneration, `render_docs.py --check`, fresh
  candidate freeze — all `NOT_RUN`);
- **no qualified or comprehensively verified release**;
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
conditional/jump; **implicit flows** (the recorded blind spot at `437dea839`);
physical or statistical timing; other architectures, compilers, feature dispatch
or profiles; memory safety; or any statement beyond the compiled object code
measured. Absence of detected carrier contexts is **not** a proof of
constant-time behaviour (`AGENTS.md` §5.2, §8, §11).

In particular, the CT gate's delta against 0.0.57 is **not** the evidence for the
ECDSA nonce fix: the corrected nonce length is an implicit flow, which the
instrument does not model. That fix stands on its structural change and unit
tests.

## Publish hand-off

A crates.io token is present on this host (`~/.cargo/credentials.toml` exists;
the value was not read or printed). The orchestrator publishes; the preparing
agent did not commit, push or publish.

```sh
# 1. Restore reproducible, crate-excluded build outputs so the tree is clean.
git checkout -- artifacts/phase2 forensics/atlas/implemented-surface.json

# 2. Commit only the release inputs and evidence (not build outputs).
git add Cargo.toml Cargo.lock forensics/tools/ct_release_gate.py \
        docs/RELEASE-0.0.58-CANDIDATE.md evidence/release-0.0.58
git commit -m "release: 0.0.58 development snapshot"

# 3. Tag and push.
git tag -a v0.0.58 -m "openssl-rs 0.0.58 (development snapshot)"
git push origin release/0.0.58
git push origin v0.0.58

# 4. Publish. The tree may still carry excluded untracked scratch
#    (artifacts/install-*, forensics/mlkem-ct/raw/canary-ci-*), so --allow-dirty
#    is safe: none of it is in the archive.
cargo publish --allow-dirty
```

The `.crate` digest above was measured with this document present and the
existing excludes in place; re-running `cargo package` is reproducible and
should yield the same SHA-256. If it differs, stop and report — do not publish a
different archive.
