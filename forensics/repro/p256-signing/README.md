# P-256 signing assurance chain — single-entry reproduction path

This directory is the compact reproduction path requested for release-gate item
5 and the FRC review of 2026-11-30 (evening). It is one entry point over the
existing P-256 signing evidence: it does not reimplement an instrument, and it
does not add a second copy of a measurement.

**Subject.** Candidate stripped DSO
`2ec587d7bfe3441322e9bb29604b802c562d640ebb741619e4cf272d38a933bb`
(build-id `9ec9249d…`), source commit
`d6b0c395cc348a3d1f9cc9a8cc252d04825d78ac`, evidence tree `f6cf959b…`.
The path was built and run at `staging` = `e73b9de0`.

**Scope.** The chain is specification → candidate identity → build receipt →
reproducibility → test-seam absence → P-256 specification/reference checks →
functional/representation court coverage → allocation/serialization → ctgrind →
relational/address → adjudication. It is **not** a safety discharge, a
`SAFE_COMPATIBLE` graduation, a constant-time proof or an external package.

## Entry point

```sh
python3 forensics/repro/p256-signing/reproduce.py list
python3 forensics/repro/p256-signing/reproduce.py claims --json
python3 forensics/repro/p256-signing/reproduce.py claims --write   # regenerate CLAIMS.json
python3 forensics/repro/p256-signing/reproduce.py run proofs
python3 forensics/repro/p256-signing/reproduce.py run input-identity seam-scan --json
python3 forensics/repro/p256-signing/reproduce.py run --all --json --out /tmp/p256.json
```

`run` accepts any subset of the ten stage names, or `--all`. Every stage is
independently invocable and bounded; no stage depends on another stage having
run in the same process. `--json` emits the machine-readable document, `--out`
also writes it to a file, and the default is a short human summary.

**Exit codes.** `0` every selected stage is `PASS` or `RECORD_VERIFIED`; `1` a
stage executed now and failed; `3` no failure, but at least one stage is
`PARTIAL`, `NOT_RUN` or `UNAVAILABLE`; `2` usage error. `3` is a deferral, not
a pass, and is the expected result when an instrument is unavailable or a
required record is absent.

## Status vocabulary

| status | meaning |
|---|---|
| `PASS` | the stage executed now and every check passed |
| `RECORD_VERIFIED` | the committed record or source artefact was checked; its instrument was not re-run |
| `PARTIAL` | some subchecks passed and at least one failed; the failure is an outstanding obligation |
| `FAIL` | a check executed now failed |
| `NOT_RUN` | deliberately not executed; the reason is recorded |
| `UNAVAILABLE` | the instrument is absent in this venue; the stage cannot be executed |

An unavailable instrument is never silent. The stage emits `UNAVAILABLE` with
the missing tool, and the corresponding obligation is named.

## Stages and the existing evidence they drive

| stage | mode | existing tool/record | what the stage establishes |
|---|---|---|---|
| `input-identity` | execute | `sha256`, `forensics/tools/build_identity.py` | retained artifacts match the emitted receipt; source/input-family roots are present; release manifest check is reported separately |
| `candidate-build` | execute | `readelf`, `objcopy`, emitted candidate receipt | build-id, profile `release`/`debug=2`, split `VERIFIED`, and `.text` digest re-derive to the receipt |
| `reproducibility` | record | `evidence/frc4/REPRODUCTION-2ec587d7.json` | 10/10 recorded checks match with 0 mismatches; recorded digests agree with the emitted receipt |
| `seam-scan` | execute | `forensics/tools/frc_seam_scan.py` | release artifacts, archive, `.text` and DWARF names contain no seam token; positive and negative controls fire |
| `proofs` | execute | `forensics/tools/p256_spec_check.py`, `p256_ecdsa_model.py --self-test` | P-256 domain/group-law checks and the independent ECDSA reference self-test |
| `courts` | record | `evidence/frc3/REPRESENTATION-INVARIANCE.md`, `src/bn/invariance.rs` | the representation-invariance court and its named test exist and cover the extended public `BN_*` surface |
| `allocation` | record | `evidence/frc3/ALLOC-FAILURE-2ec587d7.json` | 0 aborts, 7/7 shared seam coordinates, 0 leak delta, passing no-failure controls |
| `ctgrind` | record | `evidence/frc3/dso/CTGRIND-2ec587d7.json` | five taint populations, 28 runs at rc 0, must-not-fire 0 and must-fire 4,096 errors |
| `relational` | record | `evidence/frc4/MEASUREMENTS-2ec587d7.json`, `RELATIONAL-…`, `EFFECTIVE-ADDRESS-…` | 19 secret pairs at 0 differing instruction addresses/arcs, and the effective-address result |
| `adjudication` | record | `evidence/frc4/PROMOTION-ADJUDICATION-2ec587d7.md`, `RESIDUALS-FINAL.md` | the five promotion decisions are separated; decision 1 is MET for `2ec587d7` and decisions 2–5 are NOT MET; the nonce residual is recorded |

Record stages check the record's subject identity, key counts and controls; they
do not present a record as a re-run. Execute stages invoke the named tool now.
The `courts` stage checks the court document and test source; it does not run
`cargo test`.

## Claim index

`CLAIMS.json` is the committed claim index (schema
`openssl-rs.p256-claim-index/1`). It has **12 claims** and **10 outstanding
obligations**, mapping each assertion to:

- subject;
- evidence file(s);
- reproduction command;
- preconditions;
- expected control behaviour;
- limitations;
- verification status (`VERIFIED_EXECUTED`, `VERIFIED_RECORD` for claims;
  `BLOCKED`, `NOT_RUN`, `NOT_MET`, `UNAVAILABLE`, `UNKNOWN` for obligations).

The run document keeps them separate:

- `verified_claims`: claims the selected stages established, each with
  `basis: EXECUTED_NOW` or `basis: RECORD_CHECKED`;
- `outstanding_obligations`: every obligation, each with
  `assessed_by_this_run: true|false`;
- `not_assessed_claims`: claims whose stage was not selected by a partial run.

`claims --write` regenerates `CLAIMS.json` from the single source in
`reproduce.py`; the file is committed so a reviewer can read the index without
running the path.

## Verified claims (12)

`P256-C01` artifact identity; `P256-C02` build receipt/build-id/`.text`;
`P256-C03` reproducibility record; `P256-C04` test-seam absence; `P256-C05`
P-256 specification checks; `P256-C06` reference-model self-test; `P256-C07`
representation-invariance coverage; `P256-C08` allocation/serialization record;
`P256-C09` ctgrind record; `P256-C10` relational/address record; `P256-C11`
promotion decision 1 MET for `2ec587d7`; `P256-C12` decisions 2–5 NOT MET and
no `SAFE_COMPATIBLE`.

## Outstanding obligations (10)

`P256-O01` (release-profile build-input manifest for 0.0.54) is **closed**: the
manifest is committed and `build_identity.py --check --profile release` now
reports `build-inputs: ok`. The remaining obligations are: `P256-O02` the
representation-invariance court is not re-executed (`cargo test --lib` is a
BATCH gate); `P256-O03` the caller-supplied nonce-inverse residual is BLOCKED
(`RG_AUDIT_SECRET_ADDRESS` at `stage_magnitude`); `P256-O04` ctgrind,
allocation/serialization and relational/address are record-verified only because
the court has no valgrind; `P256-O05` external-host reproduction is NOT_RUN;
`P256-O06` consumer closure/L7 replay is NOT_RUN, FRC-5 is 0/99, no
`SAFE_COMPATIBLE`; `P256-O07` promotion decisions 2–5 are NOT MET; `P256-O08`
external package/independent review is not established (release-gate item 5);
`P256-O09` the FRC-10 source-to-machine-code refinement chain does not compose;
`P256-O10` non-P-256 variable-length BIGNUM arithmetic is out of scope/BLOCKED;
`P256-O11` a fresh candidate build and second-build reproduction are not
re-executed by this audit.

## What is unavailable in this venue

- **valgrind** is absent from the running `openssl-rs-court` image. The ctgrind,
  allocation and relational records therefore cannot be re-executed here; the
  stage emits `UNAVAILABLE`/`RECORD_VERIFIED` and names `P256-O04`.
- **A Rust build** is not run. `candidate-build` verifies the emitted receipt
  and artifacts; `reproducibility` checks the recorded second build. A fresh
  build is `P256-O11`. `courts` does not run `cargo test` (`P256-O02`).
- **A second host** does not exist here; external-host reproduction is
  `P256-O05`.
- **An external package and independent reviewer** do not exist; gate item 5 is
  still not supplied (`P256-O08`). This path is a prerequisite for such a
  package, not the package.

## Court and memory rule

The lightweight stage executions were run inside the already-running
`openssl-rs-court` container (`python3` 3.11.2, 4 GiB cgroup cap, no valgrind),
one command at a time. No build, link, test or benchmark was run on the host.
Any future execution of a heavy stage must use `docker/openssl-rs-court.sh` under
`AGENTS.md` §6.1: read `free -g` first, set the cap from live availability (floor
2 GiB), build with `CARGO_BUILD_JOBS=4` and test with
`cargo test --lib -- --test-threads=4`.

## Demonstration

Observed on 2026-12-01 at `staging` = `e6abe821`:

```sh
python3 forensics/repro/p256-signing/reproduce.py run --all \
  --out /tmp/p256-all.json
```

Result: ten stages selected, **5 `PASS`**, **5 `RECORD_VERIFIED`**, **0
`PARTIAL`**, **0 `FAIL`**, **0 `UNAVAILABLE`**; **12 verified claims**, **10
outstanding obligations**, **0 not assessed**. Exit status **0**: the
release-profile manifest is now present, so `input-identity` and
`candidate-build` both pass and no stage is deferred.

The four stages executed now and their results:

| stage | result |
|---|---|
| `input-identity` | five artifact hashes/sizes match the emitted receipt; source and three input-family roots match; `build_identity.py --check --profile release` passes `build-inputs: ok` against the committed 0.0.54 manifest |
| `candidate-build` | build-id `9ec9249d…`, profile `release`/`debug=2`, split `VERIFIED`, `.text` digest `6c827665…` re-derived |
| `seam-scan` | verdict `ABSENT`, every release subject zero, positive controls fire, negative control `533` symbols / `1572` strings / `1995` raw bytes |
| `proofs` | `p256-spec: 19/19 checks passed`; `p256-model: 9/9 checks passed` |

The complete machine-readable output is retained as
`forensics/repro/p256-signing/DEMONSTRATION-2ec587d7.json`.

## Non-claims

This path does not establish `SAFE_COMPATIBLE`, a safety discharge, constant-time
behaviour, source-to-machine-code refinement, consumer compatibility, external
reproduction or an external package. It reproduces and separates what the
existing evidence says from what remains open; it does not upgrade either.
