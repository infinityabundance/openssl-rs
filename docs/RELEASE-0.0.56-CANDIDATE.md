# openssl-rs 0.0.56 — RELEASE CANDIDATE

**Status: DEVELOPMENT SNAPSHOT / RELEASE CANDIDATE, not a release
qualification.** Prepared 2026-12-04 on branch `release/0.0.56`, cut from
`staging` HEAD `4134f2f5a`. The version bump and this document are
**uncommitted** at preparation time; the orchestrator commits and publishes.

> **TWO PACKAGING BLOCKERS (read first).** `cargo package` succeeds, but the
> candidate is **not publishable as built**:
>
> 1. **Size.** The `.crate` is **20.6 MiB compressed**, above crates.io's
>    documented **10 MiB** upload cap (`Cargo.toml`, the `0.0.50` note). The
>    cause is tracked CT raw evidence shipped by the exclude list — chiefly
>    `forensics/ct-rsa-crt/raw-tailsub/before/libcrypto.so.3` (17,290,056 B)
>    and `libssl.so.3` (17,003,128 B). `cargo publish` will be rejected.
> 2. **Evidence dependency.** The packaged sources are **not**
>    `evidence/**`-independent: `src/ml_kem/tests.rs:959` embeds
>    `include_str!("../../evidence/build-window-2026-12-02/mlkem-reference-vector.json")`,
>    an excluded path. The requested confirmation therefore **fails**. The
>    0.0.55 release branch fixed exactly this (moved the vector to
>    `src/ml_kem/testdata/`, commit `512dc1644`), but that fix is **not on
>    `staging`**.
>
> Neither fix was applied here: both change build-relevant inputs, so the gate,
> distribution pair, CT gate and package below are bound to the exact untrimmed
> tree measured and would all have to be re-run. See "Packaging".

## Identity

| | |
|---|---|
| Version | `0.0.56` (`Cargo.toml`, `Cargo.lock`) |
| Branch | `release/0.0.56` |
| Base commit | `4134f2f5a` (`staging` HEAD) |
| Working tree | version bump + this document uncommitted (intentional) |
| Court | `openssl-rs-court-tools:1`, cgroup cap **8 GiB**, `RLIMIT_DATA` **8 GiB**, `CARGO_BUILD_JOBS=4` |
| Observed peak | cgroup `memory.peak` **4,115,578,880 B (3.83 GiB)**; `oom=0 oom_kill=0`, no `RLIMIT_DATA` abort |
| Host `available` before work | 29 GiB (8 GiB cap authorised at ≥28 GiB) |

Version references found and handled: `Cargo.toml` and `Cargo.lock` moved
`0.0.54 → 0.0.56`. No source version constant exists. The README's generated
release block and the `0.0.54` mentions in historical evidence are **not**
rewritten: they are evidence bound to the 0.0.54 identity (`AGENTS.md` §22) and
`render_docs.py --check` derives the block from build/publish receipts, not a
hand edit.

## Gate at the exact tree

Run in the court, one heavy command at a time:

| Command | Result |
|---|---|
| `cargo fmt --all -- --check` | exit 0, clean |
| `cargo clippy --all-targets -- -D warnings` | exit 0, no warnings |
| `cargo test --lib -- --test-threads=4` | **2781 passed, 0 failed, 56 ignored**, 175.04 s |

Floor is 2781 / 0 / 56: met exactly, **no newly ignored tests**. The local gate
is development feedback (`AGENTS.md` §6), not a safety certificate.

## Distribution pair and constant-time artefact gate

The pair was built at this tree with `forensics/tools/build_phase2.sh`
(canonical Phase-2 build; its Phase-2 ABI courts also report `all_pass=True`).

| Artefact | SHA-256 |
|---|---|
| `artifacts/phase2/libcrypto.so.3` | `4e91efc6a044a85b0783e5f54b318957a10fc555b55f35d6dcd81558fd2d471e` |
| `artifacts/phase2/libssl.so.3` | `6d59feea6330c107b620254d146a93d48387eb23020af8e17a5bf0dc57b57ceb` |

`forensics/tools/ct_release_gate.py` was run against these exact digests with
the mandatory matrix (no implicit current build). **Result: PASS, exit 0.**

- Gate identity: **`d9c4dca390e7179f`**
- Source commit `4134f2f5a`; `src` fingerprint
  `eb6fcd9e9f7b2ffe51d999216a2ae127888d4f3cd69007229cd181d0c7dafd8d`
- Canary `9905dc99f9bb77720a09440463474fa2367ba98e46b94024f292451b202e8b86`
  (memory-borne canary **fired**, 2 `key::decap` contexts)
- Matrix complete: `bn-modexp`; RSA `crt`, `crt_exp`, `crt_primes`, `crt_dec`,
  `noncrt`; `ecdsa-sign`; `mlkem-decap-{512,768,1024}`
- **0** carrier, **0** recombination, **0** unclassified contexts; controls
  behaved (`cmpcmp` silent, `cmpnaive` fired, length control fired without a
  carrier, recombination control silent)
- Identity-bound raw output retained under
  `evidence/release-0.0.56/gate-runs/d9c4dca390e7179f/`; console and JSON at
  `evidence/release-0.0.56/ct-gate-{console.txt,report.json}`

## Packaging

`cargo package --allow-dirty` (exit 0). `--allow-dirty` is genuinely required:
the version bump is intentionally left uncommitted for the orchestrator, and
the tree carries untracked release evidence; no other dirty state exists in the
crate inputs.

| | |
|---|---|
| `.crate` | `target/package/openssl-rs-0.0.56.crate` |
| SHA-256 | `42a9ba033deb096cab3da8079d1d1337585c74adc28c3f887c4692160cbde9c0` |
| Files | 1869 (88.9 MiB unpacked, **20.6 MiB compressed**) |
| Packaged list | `evidence/release-0.0.56/crate-list.txt` |

Confirmed: `src/ml_dsa/testdata/mldsa-acvp.json` **is** packaged, and the
`.crate` file list contains **zero** paths under `evidence/**`. The crate's only
`build.rs` forensic inputs remain `forensics/authorities/AUTHORITIES.json` and
`forensics/multitrack/default-authority.json`.

**Not confirmed: `evidence/**`-independence of the packaged sources.** The file
list excludes `evidence/**`, but the packaged **test** code still reads it. All
`include_str!` targets outside `src/`:

| source | embedded path | packaged? |
|---|---|---|
| `src/ml_kem/tests.rs:959` | `evidence/build-window-2026-12-02/mlkem-reference-vector.json` | **no** |
| `src/runtime/constant_time.rs:291` | `courts/phase8/ct_expectations.txt` | no |
| `src/mac/ssl3_cbc.rs:688` | `courts/phase8/ssl3_cbc_expectations.txt` | no |
| `src/slh_dsa/tests.rs` | `forensics/authorities/src/openssl-3.6.4/test/slh_dsa.inc` | no |

`cargo package` still exits 0 because it verifies only the **library** build,
not the test profile. A packaged-source `cargo test` therefore fails to compile.
The `courts/**` and authority-tree inputs are the pre-existing limitation
documented in `docs/RELEASE-0.0.55.md`; the `evidence/**` input is **newly
outstanding on `staging`** and is the one this candidate was asked to rule out.

Recommended fix: port the 0.0.55 move — place the 512 vector at
`src/ml_kem/testdata/mlkem-reference-vector.json` and point the `include_str!`
there — then re-run the full gate, rebuild the pair, re-run the CT gate and
re-package. The `courts/**`/authority inputs remain a separate, already-recorded
packaging limitation.

### Blocker and recommended fix

20.6 MiB compressed exceeds crates.io's 10 MiB cap. The largest shipped
non-product files are tracked CT campaign evidence:

- `forensics/ct-rsa-crt/raw-tailsub/before/libcrypto.so.3` — 17,290,056 B
- `forensics/ct-rsa-crt/raw-tailsub/before/libssl.so.3` — 17,003,128 B
- `forensics/ct-ec-field-coord-width/raw/*.log`, `forensics/ct-current-digest/raw/*`,
  `forensics/ct-release-gate/raw/**`, `forensics/repro/**`

Recommended minimal, exclude-only change (aligned with the documented intent
that only implementation, constitution and tests ship):

```toml
"forensics/ct-*/**",
"forensics/repro/**",
```

Because that changes a build-relevant input, the full gate, the distribution
pair, the CT gate and `cargo package` must be re-run at the new tree; the
digests above are valid only for the untrimmed tree recorded here.

## Non-claims

This candidate claims **none** of the following:

- **no verified-release** status, and no completion of `docs/RELEASE_GATES.md`
  §8 (ETP-7 release gate, FRF regeneration, `render_docs.py --check`, fresh
  candidate freeze/re-freeze — all `NOT_RUN`);
- **no `SAFE_COMPATIBLE`** graduation for any consumer family;
- **no whole-library constant-time claim**;
- **no parity claim** of any kind (memory-safety, ABI, downstream or
  cryptographic), and no FIPS validation.

What the CT gate **does** cover: artefact-level ctgrind on the exact built
`libcrypto.so.3`/`libssl.so.3` for the ten required entry points, a fail-closed
per-context classification, the recombination-sensitivity control, and a
memory-borne ML-KEM canary that must fire. It establishes that no
carrier/recombination context and no unclassified secret-bearing context
appeared on those paths in that build.

What it **does not** cover: algorithms, modes and call sites outside the
matrix; timing/leakage not expressed as a memcheck conditional/jump; physical
or statistical timing (dudect/BINSEC); other architectures, compilers, feature
dispatch or build profiles; memory safety; or any statement about the source
beyond the compiled object code measured. Absence of detected carrier contexts
is **not** a proof of constant-time behaviour (`AGENTS.md` §5.2, §8, §11).

## Publish hand-off

A crates.io token is present on this host (`~/.cargo/credentials.toml` exists
and contains a token key; the value was not read or printed).

Do **not** publish until the packaging blocker is resolved and the tree is
re-gated. Once it is, the orchestrator sequence is:

```sh
git add Cargo.toml Cargo.lock docs/RELEASE-0.0.56-CANDIDATE.md evidence/release-0.0.56
git commit -m "release: 0.0.56 development snapshot"
git tag -a v0.0.56 -m "openssl-rs 0.0.56 (development snapshot)"
git push origin release/0.0.56
git push origin v0.0.56
cargo publish          # WILL FAIL at 20.6 MiB until the crate is trimmed
```

**Hold `cargo publish`** until both blockers are resolved and the tree is
re-gated; the SHA-256 above names the untrimmed, evidence-dependent crate and
must not be published.


## Published

`openssl-rs v0.0.56` was uploaded to crates.io on 2026-12-04 from
`release/0.0.56` at `8db300573`, tag `v0.0.56`.

- `cargo publish` packaged 1315 files, 46.0 MiB uncompressed and 9.8 MiB
  compressed, verified the crate by compiling it (17.64 s), and uploaded.
- The archive contains no `evidence/**` and no `forensics/ct-*` entries.
- Distribution pair at the packaged tree: libcrypto `01b3a2b8`, libssl
  `10e9b5e8`; ct release gate PASS, identity `7bbd64c1`, 0 carrier, 0
  recombination, 0 unclassified, memory-borne canary fired.
- Library gate at the packaged tree: fmt, clippy `-D warnings`, 2781 passed
  / 0 failed / 56 ignored.

Warnings observed and recorded rather than suppressed: four `src/*/prn.rs`
paths are reserved filenames on Windows, so those files will not be usable
there; and `pin-project-lite v0.2.17` in `Cargo.lock` is yanked, which
affects lock reproduction, not this crate's sources.

The non-claims above still hold after publication: this is a development
snapshot. It is not a verified release, not `SAFE_COMPATIBLE`, and not a
whole-library constant-time or parity claim.
