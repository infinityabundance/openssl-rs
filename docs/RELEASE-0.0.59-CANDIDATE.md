# openssl-rs 0.0.59 — RELEASE CANDIDATE

**Status: DEVELOPMENT SNAPSHOT / RELEASE CANDIDATE, not a release
qualification.** Prepared 2026-12-04 on branch `release/0.0.59`, cut from
`staging` HEAD `262d2f140`. The frozen source candidate is `S`, the version-bump
commit the orchestrator creates on top of that base; this preparing agent did not
commit (`AGENTS.md` §22). The evidence commit `E` — this document, the witness
append in `forensics/tools/ct_release_gate.py`, and `evidence/release-0.0.59/` —
names that same `S` and the artefact digests measured from the tree.

## Identity

| | |
|---|---|
| Version | `0.0.59` (`Cargo.toml`, `Cargo.lock`; no source version constant exists) |
| Branch | `release/0.0.59`, cut from `staging` HEAD `262d2f140` |
| Base commit | `262d2f140c56a04fef7dfb450da2a2e8b92448d9` |
| Frozen source candidate `S` | `d97aca7d19807c93323d47e4a87d0addffa7c52d` (version bump on top of base) |
| Evidence commit `E` | the commit carrying this document; it names `S` and the digests below |
| Court | reused `openssl-rs-court` (`openssl-rs-court:1`) for build/package/test, plus `openssl-rs-court-58-tools` (`openssl-rs-court-tools:1`) for the valgrind gate; each cgroup cap **4 GiB**, `RLIMIT_DATA` **4 GiB**, `CARGO_BUILD_JOBS<=4` |

Version references handled: `Cargo.toml` (line 35) and `Cargo.lock` (line 114)
moved `0.0.58 -> 0.0.59`. No source constant asserts the version. The `0.0.58:`
comments in `Cargo.toml` and historical evidence/docs are left as identity-bound
records (`AGENTS.md` §22), not rewritten.

## What this release carries

| Commit | Subject | Role in this release |
|---|---|---|
| `1136a2e8c8d13f94315515dd4ad562ef05c6633c` | `rsa: unblind on a fixed-top Montgomery product` | The fix. `BN_BLINDING_invert_ex`'s Montgomery arm now unblinds through `bn_mod_mul_montgomery_fixed_top` (fixed `SecretBuf`-padded operands, REDC scratch, `store_consttime_fixed` at the modulus' public limb count) instead of `BN_mod_mul_montgomery`, whose store normalises by popping zero limbs in a value-dependent loop. The former value-dependent normalise on `(blinded_result * Ai) mod n` only exists once blinding is on. |
| `262d2f140c56a04fef7dfb450da2a2e8b92448d9` | `ct: exercise the blinding update path -- measured negative` | Adds the repeated-operation fixture `crt_blind_repeat` (8 private ops on one RSA object) and a regression test that 8 update-driven operations on one blinded key are byte-identical to a fresh blinding per operation. Suite is now 2805. |

With blinding enabled, the ctgrind context counts moved `crt_blind 5 -> 4`,
`crt_dec_blind 2 -> 1`, `crt_exp_blind 5 -> 4`. `crt_blind_repeat` measured
**4 contexts**, the same four shapes and offsets as `crt_blind` (1
`rsa_ossl_mod_exp`, 3 `BN_bn2binpad`); zero on update or convert, with callgrind
confirming the path ran (update 7, convert 8, invert 8). That zero is a
**fixture limit**, not evidence of constant time: update squares the DRBG-drawn
blinding factor and convert multiplies the message by it, so neither operand is
secret-derived key material.

No other source change is included.

## Court and memory record (§24.4)

`free -g` measured **26–29 GiB available** before the heavy commands, so
`cap = min(4g, available - 8g)` was **4 GiB** and the `2g` floor was met on every
run. One heavy command ran at a time.

- **Minimal court** (build, package, tests): cgroup cap **4,294,967,296 B**,
  `RLIMIT_DATA` 4 GiB, cgroup `memory.peak` **4,294,967,296 B** (lifetime
  high-water), `oom 0`, `oom_kill 0`.
- **Tools court** (valgrind gate): cgroup cap **4,294,967,296 B**, `memory.peak`
  **4,294,967,296 B** (lifetime high-water), `oom 0`, `oom_kill 0`.
- **Host reserve:** 26–29 GiB `MemAvailable` before each heavy command.
- **Observed peak RSS:** not separately sampled; the cgroup figures above are the
  bound.

No `RLIMIT_DATA` abort and no OOM kill occurred. The library suite was run in the
documented reduced test profile (`CARGO_PROFILE_TEST_DEBUG=0`,
`CARGO_INCREMENTAL=0`, `CARGO_BUILD_JOBS=2`) to stay inside the 4 GiB per-process
cap; this changes neither the source identity nor the test count.

## Gate at the exact tree

| Command | Result |
|---|---|
| `cargo fmt --all -- --check` | exit 0, clean |
| `cargo test --lib -- --test-threads=4` (`CARGO_PROFILE_TEST_DEBUG=0`) | **2805 passed, 0 failed, 56 ignored**, 137.57 s |
| `cargo clippy --all-targets -- -D warnings` | exit 0, clean |
| `cargo package --allow-dirty` | exit 0 |
| extracted `.crate`: `cargo test --lib --no-run` | exit 0, 19.60 s |

Floor is 2805 / 0 / 56: met exactly, **no newly ignored tests**. The local gate
is development feedback (`AGENTS.md` §6), not a safety certificate.

## Distribution pair and constant-time artefact gate

The pair was built at this tree with `forensics/tools/build_phase2.sh`; its
Phase-2 ABI courts report `all_pass=True`.

| Artefact | SHA-256 |
|---|---|
| `artifacts/phase2/libcrypto.so.3` | `a83bc08931748a6351f64daa209b3412419d365f695af6ac4eadc2040d5d4f0d` |
| `artifacts/phase2/libssl.so.3` | `5aa91bf6609ab9acb54d7fcbe5be4c83697ab340a14f6257904ac22276defc72` |
| `artifacts/phase2/install/lib/libcrypto.a` | `350381932da0a93a7475cb95280a8277fa4d42aa7a1206eca0c1f082bcc9cfc8` |
| `artifacts/phase2/install/lib/libssl.a` | `e5a07c254eee3a70d2d40cd822709ca24ba8bc64005d707efb1c46508003ba54` |
| `artifacts/phase2/legacy.so` | `892fee149f24d03a1cdd8b895fc0e01d02ddc892730b18d7ed921db13c68c35d` |
| memory-borne canary (`build_canary.sh ci memory`) | `290f39c273fb55c3b012d8e455a00e666e48435f8f640068be01323356ee13ef` |

The canary is built by `build_canary.sh` from `git archive HEAD`; since the
version bump is deliberately uncommitted in this preparation, that archive is the
base commit `262d2f140`, not the bumped tree. The version string does not reach
the canary's key-selection patch and the gate binds the canary by digest.

`forensics/tools/ct_release_gate.py` was run against these exact digests with
the mandatory matrix (no implicit current build).

- **Witnesses: re-bound, not reused.** The new digests were absent from
  `WITNESSES`. The pre-bind run at identity **`8ab3a0a3f0939937`** returned exit
  **3 UNCLASSIFIED** — the gate failing closed, not a pass — and is retained.
  `ct_witness_record.py` proposed **40 witnesses** from that run, appended to
  `WITNESSES` while preserving all prior bindings. The diff to
  `forensics/tools/ct_release_gate.py` is **160 insertions, 0 deletions** (data
  only, zero logic changes).
- **Final result: PASS, exit 0.** Gate identity **`41b8ca623cb44d70`**.
- Matrix complete: `bn-modexp`; RSA `crt`, `crt_exp`, `crt_primes`, `crt_dec`,
  `noncrt`; `ecdsa-sign`; `mlkem-decap-{512,768,1024}`.
- **0** carrier, **0** recombination, **0** unclassified contexts. Controls
  behaved: `cmpcmp` silent, `cmpnaive` fired, length control fired without a
  carrier, recombination control silent, memory-borne canary fired (2
  `key::decap` contexts). Reported residue (`rsa*`, ML-KEM `matrix_expand`) is
  classified, not certified clean.

### Witness delta against the 0.0.58 baseline

Baseline table: `evidence/release-0.0.58/witnesses-79ae3169f042864d.json`.
`ct_witness_record.py --baseline` over the 0.0.59 pre-bind run reports:

```
witness delta: 40 now, 40 in the baseline
  unchanged: 1
  added:     0
  removed:   0
  chains:    11 (caller chain changed -- review these)
  moved:     11 (address ranges shifted -- expected on a new build)
```

- **Added contexts: 0. Removed contexts: 0.** No category changed: the delta is
  keyed on `(profile, pattern, category)`, and every `CHAIN` line carries the
  same category as its baseline entry.
- **11 caller-chain and 11 address moves** are the same frames at shifted
  ranges: the delta compares caller-frame address ranges, so an address shift
  registers as both. The frames and their order are unchanged (ECDSA nonce path,
  ML-KEM import/pairwise, RSA `BN_bn2binpad`/mod-exp, and the modexp core).
- This is exactly the predicted shape for this change. The context the fix
  removed exists only with blinding enabled, and the gate matrix does not run
  blinding, so the release gate sees no added context and no category change.

Identity-bound raw output retained under `evidence/release-0.0.59/gate-runs/`;
JSON at `evidence/release-0.0.59/ct-gate-report.json`, pre-bind JSON at
`evidence/release-0.0.59/ct-gate-report-unclassified.json`, the witness table at
`evidence/release-0.0.59/witnesses-8ab3a0a3f0939937.json`, and the delta at
`evidence/release-0.0.59/witness-delta.txt`.

**The ctgrind delta is not the evidence for the blinding fix.** The release
gate's matrix does not enable blinding; the fix's context-count movement was
measured by the separate `forensics/ct-rsa-blinding` fixtures.

The consequence is an obligation, not a footnote: **the site this release fixes
is outside the release gate's coverage**. A future change to
`BN_BLINDING_invert_ex` could reintroduce the value-dependent normalise and the
gate would still pass, because no matrix entry runs with blinding enabled.
Tracked as `CT-GATE-BLINDING-MATRIX`: add at least `rsa-crt-blind` and
`rsa-crt-dec-blind` to the mandatory matrix, with witnesses, so the blinding
path is guarded the way the unblinded path already is.

## Packaging

`cargo package --allow-dirty` (exit 0). `--allow-dirty` is required only because
the version bump and evidence are intentionally left uncommitted.

No new exclude rule was added; the existing `Cargo.toml` excludes cover
`artifacts/**`, `evidence/**`, `docs/RELEASE-*-CANDIDATE.md` and
`forensics/ct-*/**`.

| | |
|---|---|
| `.crate` | `target/package/openssl-rs-0.0.59.crate` |
| Size | **10,331,514 B = 9.852 MiB** (under the 10 MiB cap) |
| SHA-256 | `a011f878a4dbaa9c488a97197e97ad6056090e31ff1b13dc1cf8944d90e42ee9` |
| Files | 1319 |

Confirmed from `cargo package --list`: **zero** paths under `evidence/**`,
**zero** under `artifacts/**`, zero under `forensics/ct-*`, and no
release-candidate note.

**Re-proof outside the repository.** The `.crate` was extracted to
`/tmp/crate0059/openssl-rs-0.0.59` (container-local, outside `/work`) and
`CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=2 cargo test
--lib --no-run` finished in **19.60 s, exit 0**.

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

Specific to this release:

- The blinding result (`crt_blind 5 -> 4`, `crt_dec_blind 2 -> 1`,
  `crt_exp_blind 5 -> 4`) is a **ctgrind context count**, not statistical timing
  evidence and not a proof of constant time (`AGENTS.md` §5.2, §8, §11).
- The `crt_blind_repeat` zero on update/convert is a **measured negative with a
  taint-set limitation**: the operands are not secret-derived in that fixture, so
  nothing there would have measured them if they were.
- **Update and convert remain unmeasured for secret-derived operands.**

What the release gate covers: artefact-level ctgrind on these exact
`libcrypto.so.3`/`libssl.so.3` for the ten required entry points, fail-closed
per-context classification, the recombination-sensitivity control, and a
memory-borne ML-KEM canary that must fire. It does not cover algorithms, modes or
call sites outside the matrix; timing not expressed as a memcheck
conditional/jump; implicit flows; physical or statistical timing; other
architectures, compilers, feature dispatch or profiles; memory safety; or any
statement beyond the compiled object code measured.

## Publish hand-off

The preparing agent did not commit, push, tag or publish; the orchestrator does.

```sh
# 1. Restore reproducible, crate-excluded build outputs so the tree is clean.
git checkout -- artifacts/phase2 forensics/atlas/implemented-surface.json

# 2. Commit only the release inputs and evidence (not build outputs).
git add Cargo.toml Cargo.lock forensics/tools/ct_release_gate.py \
        docs/RELEASE-0.0.59-CANDIDATE.md evidence/release-0.0.59
git commit -m "release: 0.0.59 development snapshot"

# 3. Tag and push.
git tag -a v0.0.59 -m "openssl-rs 0.0.59 (development snapshot)"
git push origin release/0.0.59
git push origin v0.0.59
```

Re-running `cargo package` on the committed `S` should yield the same SHA-256
modulo the version-bump commit identity; if it differs, stop and report — do not
publish a different archive.
