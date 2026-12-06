# openssl-rs 0.0.63 — RELEASE CANDIDATE

**Status: DEVELOPMENT SNAPSHOT / RELEASE CANDIDATE, not a release
qualification.** Prepared 2026-12-05 on branch `release/0.0.63`, cut from
`staging` HEAD `175fb0d96`. The frozen source candidate `S` is the version-bump
commit the orchestrator creates on top of that base; this preparing agent did
not commit, push, tag or publish (`AGENTS.md` §22). The evidence commit `E` —
this document, the witness append in `forensics/tools/ct_release_gate.py`, the
seven rebind edits in `forensics/rt-split/*.c`, and `evidence/release-0.0.63/` —
names that same `S` and the artefact digests measured from the tree.

## Identity

| | |
|---|---|
| Version | `0.0.63` (`Cargo.toml` line 35, `Cargo.lock` line 114; no source version constant exists) |
| Branch | `release/0.0.63`, cut from `staging` HEAD `175fb0d96` |
| Base commit | `175fb0d96885c10c9fdf85113e6e34c906d8b6b1` |
| Previous release | `v0.0.62` (annotated tag; evidence commit `8122614cbd2bce457ae1ffa73303f3419e769176`) |
| Frozen source candidate `S` | `f9c48c2988d8f9a1bad5af222e6d17495d02b981` (version bump) |
| Evidence commit `E` | the commit carrying this document; it names `S` and the digests below |
| Court | `openssl-rs-court` (`openssl-rs-court:1`) for build/package/test and `openssl-rs-court-58-tools` (`openssl-rs-court-tools:1`, valgrind) for the CT gate; each cgroup cap **4 GiB**, `RLIMIT_DATA` **4 GiB**, `CARGO_BUILD_JOBS<=4` |

Version references handled: `Cargo.toml` (line 35) and `Cargo.lock` (line 114)
moved `0.0.62 -> 0.0.63`. No source constant asserts the version; the bump is the
only build-relevant delta from the base, so it changes the DSO digests.

## What this release carries

`8122614cb..HEAD` contains **56 commits** beyond the `v0.0.62` evidence commit.
This release carries the runtime-ownership fixes that close the seven witnessed
state classes of the archive split, the runtime witnesses themselves, and a
scoped widening of the export set.

### Runtime-ownership fixes (cited by commit)

| Commit | Change |
|---|---|
| `7fcec0c5b7b8bb1aef4d7e81c69e7c4726a6f0da` | The duplicated error queue is shared at runtime (the author's earlier claim was wrong). |
| `9cc861b7532c68e72e4c1a5487d95ce69f244652` | The allocator is shared too, conditionally on itself. |
| `00e33bb2b526f27a65a12579c88aac1304dbb65c` | The OBJ/NID table is genuinely split and consumer-visible (the first witnessed live defect). |
| `e25b3a414dabd67eba8a982858f9382898e80678` | Interposing the allocator switches sharing off (the precondition the SONAME fix removes). |
| `456e0c8d95db03d0b88cb596f422f06dbf2fcbe4` | Sibling resolution is by **SONAME**, so `LD_PRELOAD` interposition cannot split the allocator/error queue. |
| `363c717c6475a005ed52b00fe6bbc2bf9cf2e5cc` | The OBJ/NID table is bridged, closing the first witnessed live defect. |
| `9163b6c46e5e5bd47f82eed79023da5aea11a02e` | The primary DRBG is shared; the per-thread secondaries still split (measured, not assumed). |
| `6c8bd9e88553ff8176a82761e9f92782d2122359` | The provider store is one object across both DSOs. |
| `4685ee1d1a35faf23fead9f32a15401f1f0fa320` | Init is conditional and thread events are split (witness added). |
| `cc7bf62857cbb90617716807c2dadcac63d492d3` | The per-thread key is shared, closing the thread-event and RNG splits; adds the four internal cross-DSO exports. |
| `d46ea0151f8dd821027f6fe528d7220489cdedf8` | The initialization bridge is closed, the last split state class (no re-init after cleanup). |
| `175fb0d96885c10c9fdf85113e6e34c906d8b6b1` | `OBJ_new_nid` and `OBJ_add_object` share one counter. |

### Runtime witnesses (seven state classes)

Each witness `.c` was introduced with the class it measures, and is rebound in
this release to the distribution pair's digests (below):

| State class | Witness | Added by |
|---|---|---|
| error queue | `forensics/rt-split/runtime-witness.c` | `7fcec0c5b` |
| allocator | `forensics/rt-split/allocator-witness.c` | `9cc861b75` |
| OBJ/NID | `forensics/rt-split/obj-witness.c` | `00e33bb2b` |
| interposition | `forensics/rt-split/interposition-probe.c` | `e25b3a414` (with `456e0c8d9`) |
| RNG/DRBG | `forensics/rt-split/rng-witness.c` | `9163b6c46` |
| provider | `forensics/rt-split/provider-witness.c` | `6c8bd9e88` |
| init/thread | `forensics/rt-split/init-thread-witness.c` | `4685ee1d1` |

### Added exported symbols — authority set plus four declared internals

**This release re-adds four crate-internal cross-DSO exports** (they are not
authority symbols): `openssl_rs_thread_local_get_ex`,
`openssl_rs_thread_local_set_ex`, `openssl_rs_thread_event_key`,
`openssl_rs_thread_event_register`, all in version node **`OPENSSL_3.0.0`**.
`readelf --dyn-syms` shows each as `FUNC GLOBAL DEFAULT` at
`@@OPENSSL_3.0.0`. They are declared in `forensics/tools/internal_exports.py`;
`phase2_courts.court_abi_symbol` demands parity over the authority set,
presence-and-type over the declared internal set, and still fails on any symbol
that is neither. **The export set is therefore the authority set plus four
declared internals, not exact parity** — exact authority symbol parity is not
claimed.

## Distribution pair and six digests

Built at this tree with `forensics/tools/build_phase2.sh` (Phase-2 ABI courts
`all_pass=True`, **11/11**); the canary is built by
`build_canary.sh ci memory` inside the CT gate. The pair was built **after** the
version bump.

| Artefact | SHA-256 |
|---|---|
| `artifacts/phase2/libcrypto.so.3` | `745f72da0d4d162cbc26f9c184a3bc1bd704228ce18b7b4163fa5f3c9762a219` |
| `artifacts/phase2/libssl.so.3` | `f34f6bf20685d5d9e69d8a43da802fe9ed22e51150ca99dc2d50c453ab89137a` |
| `artifacts/phase2/install/lib/libcrypto.a` | `b74450473fb3a8f42ade98d72ec0969b500488c147297feb9c244fd06fc11564` |
| `artifacts/phase2/install/lib/libssl.a` | `9f67d193e118efaa924a42e84c5cef14e92df97da1b3144373af116dd45cf63a` |
| `artifacts/phase2/legacy.so` | `f09cb44683537bccaf0652b7744770cad0dd95e0d53ad187d88efd8a152b6b8c` |
| memory-borne canary (`build_canary.sh ci memory`) | `83c9d750097ca837902f7c8ca27b92d595f1e103751934ee41630ec49a21b51d` |

The canary is built by `build_canary.sh` from the committed tree at `175fb0d96`,
whose `Cargo.toml` still says `0.0.62` because the bump is uncommitted; its
digest differs from the `0.0.62` canary (`a5c4096d`) because the source changed.

## Court and memory record (§24.4)

`free -g` measured **33–35 GiB available** before each heavy command, so
`cap = min(4g, available - 8g)` was **4 GiB** on every run. Both courts were
capped at **4 GiB** memory and **4 GiB** memory-swap, with `RLIMIT_DATA`
**4 GiB**. One heavy command ran at a time.

- **Minimal court** (build, package, tests): cgroup cap **4,294,967,296 B**,
  `memory.peak` **4,294,967,296 B**, `oom 0`, `oom_kill 0`.
- **Tools court** (CT gate, witnesses): cgroup cap **4,294,967,296 B**; the
  measured lifetime peak is the cap, `oom 0`, `oom_kill 0`.
- **Host reserve:** 33–35 GiB `MemAvailable` before each heavy command.
- **Observed peak RSS:** not separately sampled; the cgroup figures are the bound.

No `RLIMIT_DATA` abort and no OOM kill occurred. The library suite ran in the
documented reduced test profile (`CARGO_PROFILE_TEST_DEBUG=0`,
`CARGO_INCREMENTAL=0`, `CARGO_BUILD_JOBS=4`); this changes neither the source
identity nor the test count.

## Witness delta and constant-time artefact gate

The new `libcrypto` digest **differs** from the `0.0.62` candidate
(`745f72da` vs `5d4cd0fd`). The pre-bind gate at identity **`9cc4bf0a5ee9dcfe`**
returned exit **3 UNCLASSIFIED** (fail-closed), retained under
`evidence/release-0.0.63/gate-runs-pre/9cc4bf0a5ee9dcfe/`. The delta was printed
**before** appending:

Baseline `evidence/release-0.0.62/witnesses-9881df92fd8d8bb2.json` (42 records):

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
entries carry unchanged frame names and order; only the address ranges inside
the frames shift.

- **Witnesses appended, data only.** The 42 subject-plus-canary records
  (`dso_sha256 = 745f72da…` for the 39 subject records, `83c9d750…` for the 3
  canary records) were inserted into `ct_release_gate.py` `WITNESSES`:
  **168 insertions, 0 deletions**, no logic change.
- **Final result: PASS, exit 0.** Gate identity **`64bd72ea5d8f011b`**, matrix
  **13/13**, **0 carrier, 0 recombination, 0 unclassified**, canary fired.

### 13-entry matrix (PASS at `64bd72ea5d8f011b`)

`bn-modexp` 0 PASS · `rsa-crt` 4 PASS · `rsa-crt-exp` 4 PASS ·
`rsa-crt-primes` 4 PASS · `rsa-crt-dec` 1 PASS · `rsa-crt-blind` 4 PASS ·
`rsa-crt-dec-blind` 1 PASS · `rsa-noncrt` 3 PASS · `rsa-noncrt-blind` 3 PASS ·
`ecdsa-sign` 6 PASS · `mlkem-decap-512` 3 PASS · `mlkem-decap-768` 3 PASS ·
`mlkem-decap-1024` 3 PASS. Controls: `control-bn-cmpcmp` PASS (silent, 0);
`control-bn-cmpnaive` **FIRED** (1); `control-length-taint` PASS (fires, 5);
`control-recomb` **SILENT** (1 non-recombination);
`control-canary-B` **FIRED** (5 contexts, 2 carrier, 2 decap). Residue is
reported and is not certified clean.

## Runtime witnesses at the released digests

The seven witnesses were **re-run against this release pair**, not the earlier
build: all offsets and digest bindings were re-read from
`libcrypto.so.3 745f72da…` / `libssl.so.3 f34f6bf2…`, and each program's
hardcoded `st_value` offsets and digest headers were updated to that pair before
compilation. Outputs are saved under
`evidence/release-0.0.63/runtime-witnesses/`. Every program exited **0**.

| State class | Verdict at `745f72da` / `f34f6bf2` |
|---|---|
| error queue (`runtime-witness`) | **SHARED** — v2=`0x400004d2`, v3=`0x4000162e`, v5=`0x0a0000c3`, each read through the opposite DSO; one queue. |
| OBJ/NID (`obj-witness`) | **SHARED** — OID `1.3.6.1.4.1.99999.1` created via libcrypto returns NID 1501 and is seen by libssl's LOCAL lookup; `OBJ_new_nid` counter 1502 via libcrypto then 1503 via libssl LOCAL (successor). |
| RNG/DRBG (`rng-witness`) | **SHARED** — `default_ctx_equal=1 primary_equal=1 public_equal=1 private_equal=1 status_agree=1`. |
| init/thread (`init-thread-witness`) | **SHARED / no re-init after cleanup** — `GOT[ASYNC→init]` LOCAL on both sides; after libssl's LOCAL `ASYNC_init_thread` both copies report the same thread-event register pointer; after `OPENSSL_cleanup`, `OPENSSL_init_crypto=0`, `OPENSSL_init_ssl=0`, libssl LOCAL init=0; libssl's static init duplicates are dead (BASE_INITED stays 0, the live state is libcrypto's). |
| provider (`provider-witness`) | **SHARED** — `default_ctx_equal=1 store_equal=1 store_null_equal=1`; `second_load_same_object=1`; availability transitions mirrored 0/0→1/1→0/0→1/1. |
| interposition (`interposition-probe`) | **SHARED survives `LD_PRELOAD`** — under the shim `dlsym(RTLD_DEFAULT,"CRYPTO_malloc") ≠` libcrypto-own (`interposed`), yet `triple all-sibling=1`, libssl LOCAL `CRYPTO_malloc` routes to the same recorder (shim not entered for the sibling call), and `queue shared=1`. Control mode shares too. |
| allocator (`allocator-witness`) | **SHARED (conditional)** — default: entry points equal and `is_shared()=1`; install: wrapper fires through libssl LOCAL and cross-free routes to the same table, `is_shared()=1`. The libssl static hook-slot storage still reads 0/nil (a dead duplicate) while the effective shared branch is on. |

## Gate at the exact tree

| Command | Result |
|---|---|
| `cargo fmt --all -- --check` | exit **0**, clean |
| `cargo test --lib -- --test-threads=4` (`CARGO_PROFILE_TEST_DEBUG=0`) | **2817 passed, 0 failed, 56 ignored**, 129.75 s |
| `cargo clippy --all-targets -- -D warnings` | exit **0**, clean |
| `cargo package --no-verify --allow-dirty` | exit **0** |
| extracted `.crate`: `cargo test --lib --no-run` | **exit 0** (test binary built) |

Floor `2817` is met exactly (56 ignored, no newly ignored tests). The local gate
is development feedback (`AGENTS.md` §6), not a safety certificate.

## Packaging

`cargo package --no-verify --allow-dirty` (exit 0; `--no-verify` because the
extracted-crate build re-proves the archive, `--allow-dirty` only because the
version bump and evidence are intentionally left uncommitted).

| | |
|---|---|
| `.crate` | `target/package/openssl-rs-0.0.63.crate` |
| Size | **10,335,176 B = 9.86 MiB** (under the 10 MiB / 10,485,760 B cap) |
| SHA-256 | `dbaea3851df9751945cd7563a81b23089967808d4560eac484aded2d6a2cca90` |
| Files | 1324 |

**Re-proof outside the repository.** The `.crate` was extracted to
`/tmp/crate-063/openssl-rs-0.0.63` (container-local, outside `/work`) and
`cargo test --lib --no-run` built the test binary: **exit 0**. The packaged
suite has fewer tests than the in-repo 2817 because the `ossl_rs_authority_vectors`
CFG excludes the authority source tree (four ML-KEM embedding tests), exactly as
documented in `build.rs`.

## Non-claims

This candidate claims **none** of the following:

- **no verified-release** status, and no completion of `docs/RELEASE_GATES.md`
  §8 (all `NOT_RUN`);
- **no qualified or comprehensively verified release**, and the candidate is
  **not published**;
- **no `SAFE_COMPATIBLE`** graduation for any consumer family;
- **no whole-library constant-time claim**;
- **no exact authority parity**: the ABI is the authority symbol set **plus four
  declared internal symbols** (`openssl_rs_thread_local_get_ex`,
  `openssl_rs_thread_local_set_ex`, `openssl_rs_thread_event_key`,
  `openssl_rs_thread_event_register`, all `@@OPENSSL_3.0.0`), so exact authority
  symbol parity is not claimed;
- no memory-safety, downstream or cryptographic parity claim, and no FIPS
  validation.

Specific to this release:

- The gate's context counts are **ctgrind context counts, not statistical timing
  evidence** and not a proof of constant time (`AGENTS.md` §5.2, §8, §11).
- The four added symbols are **declared internal exports**, not authority
  exports; their presence is a divergence from the authority's dynamic symbol
  table.
- The init/RNG witnesses do **not** cover fork behaviour or provider-thread-stop
  ordering.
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
        forensics/rt-split/runtime-witness.c forensics/rt-split/obj-witness.c \
        forensics/rt-split/rng-witness.c forensics/rt-split/init-thread-witness.c \
        forensics/rt-split/provider-witness.c forensics/rt-split/interposition-probe.c \
        forensics/rt-split/allocator-witness.c \
        docs/RELEASE-0.0.63-CANDIDATE.md evidence/release-0.0.63
git commit -m "release: 0.0.63 development snapshot"
git tag -a v0.0.63 -m "openssl-rs 0.0.63 (development snapshot)"
git push origin release/0.0.63
git push origin v0.0.63
```

Re-running `cargo package` on the committed `S` should yield the same SHA-256
modulo the version-bump commit identity; if it differs, stop and report.
