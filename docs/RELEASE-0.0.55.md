# openssl-rs 0.0.55 — DEVELOPMENT SNAPSHOT

**Status: DEVELOPMENT SNAPSHOT, not a release qualification.** Prepared
2026-12-03 on branch `release/0.0.55`, working tree atop commit
`1f72e518397e1575ef23f44c8681a3157a22a2b5`. The changes described here are
**uncommitted**; nothing was published.

## Claim boundary (read this first)

Candidate-bound evidence is evidence about an **exact candidate identity**, not
about the crate version number (`AGENTS.md` §22). The candidate identity,
dependency closures, courts and Phase-25 seal that were established at
**0.0.54 are NOT claimed for 0.0.55**. They remain valid only for the identity
they name, and no 0.0.54 receipt is reinterpreted as evidence for this tree. A
new freeze (`S` source candidate plus `E` evidence commit) would be required to
bind any of them to 0.0.55.

Accordingly, this snapshot claims **none** of the following:

- no `SAFE_COMPATIBLE` graduation for any consumer family;
- no memory-safety parity, and no claim that memory safety is established;
- no FIPS validation and no universal-parity claim;
- no downstream or compatibility result beyond what is stated below.

The 0.0.55 release sequence in `docs/RELEASE_GATES.md` §8 — the ETP-7 release
gate, FRF generator regeneration, `render_docs.py --check` and a fresh
re-freeze — is **NOT_RUN**. The local gate below is development feedback
(`AGENTS.md` §6), not a safety certificate.

## Changes in this snapshot

### Version

`Cargo.toml` and `Cargo.lock`: `0.0.54` → `0.0.55`.

### Packaging: the ML-KEM cross-language vector now ships

The test `src/ml_kem/tests.rs::decaps_matches_reference_vector` embeds a vector
with `include_str!` at compile time. The vector previously lived under
`evidence/build-window-2026-12-02/mlkem-reference-vector.json`, but `evidence/**`
is excluded from the crate (`Cargo.toml`), so a packaged source tree could not
compile the test.

The vector was **moved** to `src/ml_kem/testdata/mlkem-reference-vector.json`
(sha256 `e3f0fbc97e4ff47e5a3565e0c94089433daff4fd377c1dc582143f1208789c13`),
and the `include_str!` path plus the test's documentation were updated to
`testdata/mlkem-reference-vector.json`. `src/**` ships by default, so no
`include` list was needed and the carefully curated exclusion policy is
unchanged. `cargo package` verifies the library and the packaged `.crate`
contains the vector byte-identically.

A packaged-source **test** build still cannot compile, for a pre-existing and
separate reason: other test-only `include_str!` inputs point at `courts/**`
(excluded) and the gitignored authority source tree
(`forensics/authorities/src/openssl-3.6.4`). `build.rs` records this as a known
constraint (`build.rs` lines 137–152): a published crate has no authority source
tree and the release library does not read those files. This snapshot does not
change that broader packaging limitation.

### Repairs summarised

- **ML-DSA signing-entropy cleansing** (`src/provider/ml_dsa_sig.rs`). The two
  32-byte entropy temporaries now live in the existing
  `CleanseOnDrop<32>` owner, so `OPENSSL_cleanse` runs on every exit path,
  including RNG failure after a partial write, the `ossl_ml_dsa_mu_finalize`
  failure return, success, and panic unwinding. The per-return success-path
  cleanses were removed because the owner now covers them. Regression tests
  `rng_failure_in_sign_cleanses_entropy_buffer` and
  `rng_failure_in_message_sign_final_cleanses_entropy_buffer` fail on the
  pre-change tree and pass after it (before/after evidence in
  `evidence/build-window-2026-12-02/mldsa-rng-cleanup-*.txt`). The live
  post-cleanse observer and its mutation control are retained.
- **`ssl` unsafe-budget reduction** (3 files, behaviour-neutral).
  `raise_ssl` is now a safe `fn` (its thread-local error-queue operation stays
  inside a documented `unsafe` block), and
  `tls13_buffered_handshake_type` now takes `&Ssl` instead of `*const Ssl` and
  derives the reference in its caller. 68 now-unnecessary `unsafe { raise_ssl(…) }`
  wrappers were unwrapped. Shipped `ssl` unsafe sites fell **3739 → 3668**
  against an unchanged recorded bound of **3735**; crate-wide shipped unsafe
  sites fell **58158 → 58087**. No public ABI, layout or allocator-seam change.
- **ML-KEM cross-language differential.** An independent Python FIPS 203 model
  (`forensics/reference/mlkem_kem_ref.py`) generated a deterministic ML-KEM-512
  vector from fixed `(d, z, m)`. The crate imports the external `ek` and `dk`,
  re-encodes the public key, and decapsulates the external ciphertext; it must
  reproduce the model's shared secret `K` and the tampered-ciphertext implicit
  rejection `J(z || c')` byte-for-byte. This is the Rust↔model link recorded as
  `NOT_RUN` in `docs/CAMPAIGN-B/REFINEMENT-CHAIN.md`. The 11 ML-KEM tests pass.
- **Phase 25 memory-safety stratum.** The Phase-25 courts were re-run at the
  current head in a 4 GiB court: the runner record is **22/22 pass**. The derived
  `MS-SEAL` nevertheless records **`passed = false`** because 196 externally
  reachable sites carry tool state `UNSUPPORTED`, and its parity status is
  `WITHHELD` (`docs/PHASE-25-MEMORY-SAFETY-SEAL.md`). A green court registry is
  not a memory-safety parity claim, and this snapshot does not make one.

## Local gate (development feedback only)

Run in the court container (`docker/openssl-rs-court.sh exec`), 4 GiB cgroup and
4 GiB `RLIMIT_DATA`, one heavy command at a time, `CARGO_BUILD_JOBS=4`:

| Command | Result | Evidence |
|---|---|---|
| `cargo fmt --all -- --check` | exit 0, clean | `release-0.0.55-fmt.txt` |
| `cargo clippy --all-targets -- -D warnings` | exit 0, no warnings | `release-0.0.55-clippy.txt` |
| `cargo test --lib -- --test-threads=4` | **2689 passed, 0 failed, 56 ignored**, 138.97 s | `release-0.0.55-tests.txt` |
| `cargo package --allow-dirty` | exit 0; 1260 files, 44.5 MiB (9.3 MiB compressed); verify build ok | `release-0.0.55-package.txt` |

The observed library-test floor was 1962 passed / 42 ignored at `a8676158f`;
this snapshot has 2689 passed / 56 ignored with no failures. The higher ignored
count is recorded as an observation, not adjudicated here.

## Deferred (NOT_RUN)

- ETP-7 release gate (`forensics/tools/release_gate.py`).
- FRF generator regeneration and `--check`; `render_docs.py --check`. The
  generated README version block and the FRF court `version_or_commit` carriers
  therefore still name 0.0.54 until that regeneration runs.
- Candidate freeze/re-freeze and any 0.0.55-bound closure, court or seal.
- A packaged-source full test profile (blocked by the pre-existing `courts/**`
  and authority-tree `include_str!` inputs described above).

No commit and no publish were performed.
