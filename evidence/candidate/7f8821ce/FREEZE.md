# Candidate freeze `7f8821ce` / `774e912d` — a NEW candidate, not a promotion

```yaml
task:            re-freeze at HEAD after the ec conversion, so the frozen pair and the
                 rebuilt Phase-2 shell both correspond to the current source (0.0.54)
candidate:       libcrypto 7f8821ceb6f52872317163b623cb92352a0027cd436bc3ea162005ec22529486
                 libssl   774e912d1c1aab499dfdfb9d51909d744f87c680201eeff44fed4a186b9ecdab
source_commit:   5aea05098433d1ee98ebeb21e817e391227c5d87
source_tree:     1321d2434e77c5f2d3765e223f0b67a60762c49f
crate_version:   0.0.54 (Cargo.toml; the corpus label must match this, not the other way round)
predecessor:     libcrypto 8f61f271 / libssl 2829b9f4 (source f9c722d39, 51 commits before HEAD)
reproduction:    IDENTICAL — both DSOs byte-identical from two separate build roots
verdict:         FROZEN. Evidence for 8f61f271 and 2ec587d7 is retained for its own identity;
                 nothing here authorises a release or a SAFE_COMPATIBLE claim.
date:            2026-12-01
```

This receipt was produced by the repository's canonical candidate build
(`forensics/tools/frc_canonical_build.sh`), which emits its machine receipt
(`CANDIDATE-7f8821ce.json`) from the bytes it wrote. The applicability analysis
and the identity-chain status below are this unit's additions.

---

## 1. Source identity and why this re-freeze is needed

`HEAD` is `5aea05098` (tree `1321d2434e`, crate `0.0.54`). The tracked tree is
clean: `git diff` and `git diff --cached` are empty. `git status --porcelain`
shows only two **pre-existing untracked** `artifacts/install-*` directories
(`3ddeb977`/`64f3447a`, `64e8a439`/`99d2b637`) that predate this unit and are not
build inputs; the machine receipt records `source.clean = false` solely for them.

The predecessor pair `8f61f271`/`2829b9f4` was built at `f9c722d39`, 51 commits
before `9425a140f` (the ec conversion). Naming it current would repeat the §22
identity error. The pair `2ec587d7`/`adc238f3` is worse: it was built at
`d6b0c395`, whose `Cargo.toml` named `0.0.53`, while the Phase-17 corpus labelled
the linked prefix `candidate: "0.0.54"`. This unit produces a pair that is
`0.0.54` at the source, so the label and the bytes agree.

## 2. Build and reproduction

Entry point: `forensics/tools/frc_canonical_build.sh` (release profile,
`debug = 2`, remapped source/target prefixes, `cc -ffile-prefix-map`,
deterministic `ar "${op}D"`, `SOURCE_DATE_EPOCH=1609459200`, `--offline`), run
inside `docker/openssl-rs-court.sh` with `CARGO_BUILD_JOBS=4`,
`CARGO_PROFILE_TEST_DEBUG=0`, `CARGO_INCREMENTAL=0` on the exec line.

```
build A: frc_canonical_build.sh refreeze-a /work/court/phase20-refreeze/build-a /work/court/phase20-refreeze/target-a --receipt-dir /work/evidence/candidate
build B: frc_canonical_build.sh refreeze-b /work/court/phase20-refreeze/build-b /work/court/phase20-refreeze/target-b \
           --reproduce-of CANDIDATE-7f8821ce.json --reproduce-out /work/evidence/candidate
```

`cargo build --release --lib` wall time: **30.61 s (A)**, ~30 s (B).

Second-build verdict (computed by the build, not transcribed): **libcrypto
`IDENTICAL` (10 checks, 0 mismatches); libssl `IDENTICAL` (5 checks, 0
mismatches); pair `IDENTICAL`.**

| artefact | sha256 | size | build-id | SONAME |
|---|---|---|---|---|
| libcrypto stripped | `7f8821ce…a86` | 12,538,216 | `84c54b3d4a4511d75aa1a06455b6bf99767c5387` | `libcrypto.so.3` |
| libssl stripped | `774e912d…dab` | 12,247,192 | `cad16ac55a68e20142b3d5bedefd7139146ee9b8` | `libssl.so.3` |

**Exported symbols vs the authority.** `readelf --dyn-syms`, GLOBAL & defined:

| | new | authority `openssl-3.6.4-production` |
|---|---|---|
| libcrypto (total / `STT_FUNC`) | 5906 / 5896 | 5906 / 5896 |
| libssl (total / `STT_FUNC`) | 608 / 603 | 608 / 603 |

**Input manifest.** 923 source inputs in three families (source, cargo-index,
packaging); `manifest_root`
`addb14ada3ad166d8b3d52beed91fe66b72e9a92fba0f7da706daa62a2f87ba4`; source-family
root `b09776d7df6cd678966e20c1368de82168a1d1c48db07624987db13c57bc6c17`.

**Toolchain.** rustc 1.98.1 (`48a229cea`, 2026-09-01); cargo 1.98.1
(`797e8a9bc`, 2026-08-05); cc `Debian 12.2.0-14+deb12u1` 12.2.0; GNU ld 2.40.

## 3. Resource evidence (four quantities)

The re-used `openssl-rs-court` container is capped at **4 GiB** cgroup memory
(`memory.max = memory.swap.max = 4,294,967,296 B`), `RLIMIT_DATA` 4 GiB.

| quantity | build A | build B |
|---|---|---|
| **cap** | 4,294,967,296 B | 4,294,967,296 B |
| **observed peak** (sampled `memory.current`, 0.5 s) | **2,402,824,192 B (2.24 GiB)** | **2,311,614,464 B (2.15 GiB)** |
| **cgroup `memory.peak`** | 4,294,967,296 B — the cap, a monotonic lifetime high-water; reset is not writable (`peak_attributable=no`), so it is **not** this run's peak | same |
| **`memory.events` `oom`/`oom_kill`** | **0 / 0** | **0 / 0** |
| **host reserve** | `MemAvailable` 12.0 GiB before A; 12.2 GiB before B; ~11–12 GiB after | — |

The Phase-2 rebuild and the three-phase gate were run in the same court with the
same cap; `memory.events` `oom 0 / oom_kill 0`, `docker OOMKilled=false` at every
snapshot. Those steps carry no `.peak` sampler (they are not the canonical build),
so their observed peak is **not sampled**; the cgroup `memory.peak` reads the cap
and is not attributable to them. No OOM kill occurred in any command.

## 4. Phase-2 shell rebuilt at HEAD, and it reproduces

`bash forensics/tools/build_phase2.sh` was run twice from HEAD inside the court.
All 11 ABI courts pass on both runs. The two runs are byte-identical:

| artefact | sha256 (run1 = run2 = gate run) |
|---|---|
| `artifacts/phase2/install/lib/libcrypto.so.3` | `836b367539246e4b30e62d97859a2db4b72c5805718a62d5d57818075aa7b6c7` |
| `artifacts/phase2/install/lib/libssl.so.3` | `11ec312106d0dc9ea221fae4224acf18ed01463fb2b20a1eddb54f56f817be36` |
| `artifacts/phase2/install/lib/ossl-modules/legacy.so` | `d3eac3d70c1172f3d2e846d98c06bb169fb125c79af5d39b908f449cb9c21a6e` |
| `artifacts/phase2/install/bin/openssl` | `29332c24f339bc75101257aed1a09dd4bd22fcd4003cb6c2dd53ea773434902b` |
| `artifacts/phase2/COURTS.json` | `07ed4b78909ae394fc81ca3ddc321304e0c7219fb853da4e290cfbbfa137104e` (unchanged) |

The Phase-2 rebuild therefore **does reproduce what it commits**: run1 == run2 ==
the run `run_courts.py --phase 2` performed, which reported "the committed record
is exactly what this run wrote, in every field".

## 5. Install prefix

`artifacts/install-7f8821ce-774e912d/` — a consumer-shaped prefix mirroring
`install-8f61f271-2829b9f4`: `include/` (143 OpenSSL 3.6.4 headers incl.
`PROVENANCE-NOTICE.h`), the two **stripped** DSOs with `libcrypto.so` /
`libssl.so` symlinks, `lib/pkgconfig/{libcrypto,libssl,openssl}.pc` (prefix
`/work/artifacts/install-7f8821ce-774e912d`), `README.md`, and
`INSTALL-IDENTITY.json`. **151 manifest entries** (150 files + 1 record;
`INSTALL-IDENTITY.json` excluded), manifest root
`78ecde7d70d9ddaa8e004b314ead599f8a6d1e1bc4ed5675a66b0d4d3f8879a9`, computed by
`sha256` over sorted `path\0sha256\n` lines (regular files by content, symlinks by
target; identical to `forensics/tools/build_identity.py:_root`).

## 6. Identity chains — NOT rebound, and why (honest)

This unit re-froze the source at HEAD and rebuilt the Phase-2 shell so both
correspond to `0.0.54`. It did **not** rejoin the two Phase-20 identity chains,
because each rejoinder needs a measurement this unit cannot honestly make:

- **`RT-SUBSTITUTION-WITNESS` — remains `fail`.** The two ABI witnesses now target
  the rebuilt Phase-2 distribution (`artifacts/phase2/install`, `artifacts/phase2`),
  whose bytes are the HEAD candidate. The Phase-17 corpus still records its
  measured link against `artifacts/install-2ec587d7-adc238f3` (the `0.0.53` pair).
  The corpus `link.detail` is a **measurement** (`ldd` of each of the six
  programs), not a typed value. Rebinding it to the new pair requires re-running
  the six-program downstream harness
  (`courts/phase17/downstream/run_all.sh --build`: curl 8.22.0, nginx 1.26.3,
  haproxy 3.0.29, CPython 3.12.15, git 2.56.0, OpenSSH 10.5p1, all built from
  source), which is multi-hour and exceeds this unit's bound. **Editing the
  recorded link without that re-measurement would repeat the §22 identity error,
  so it was not done.** No evidence record for the predecessor pairs was deleted
  or rewritten; they remain valid for their own identities.
- **`RT-RECEIPT-CLOSURE` — remains `fail`.** The FRF store's covering claim
  (`.frf/claims/d12f64cf….json`) records `candidate.version_or_commit = 0.0.46`
  with identity hash `e4f60d8b…`, so no zero-blocker `sensitivity-backed` claim
  records `0.0.54`; 0 of 6516 implemented obligations join. Regenerating the
  store at the new candidate needs the external `frf` compiler
  (`frf --root .frf court run` / `receipt emit` / `claim compile`) in the FRF
  tooling container. **That tool is absent here: `frf` is not on `PATH`, there is
  no `openssl-rs-frf-*` image (`docker images` shows none), and `docker/` is out
  of scope for this unit.** The claim was **not** hand-edited; a hand-edited
  identity would be fabrication. Named blocker: FRF compiler + tooling image
  absent.

Both items therefore remain `fail` and their CI-quarantine entries were
**retained, not re-signed** (the failure signatures matched exactly:
`3fd01c20…` for receipt-closure, `f794ce5b…` for substitution-witness).

## 7. Obligations

- **Discharged (this unit):** the candidate is frozen and reproduced (both DSOs
  byte-identical, 10/10 + 5/5 checks); the install prefix is bound to it with a
  machine-verified identity; the Phase-2 shell is rebuilt at HEAD and reproduces
  byte-identically across two runs and the gate run; the three-phase gate was
  re-derived (`phases 2, 17, 20`), with phases 2 and 17 matching the committed
  records in every field.
- **Retained:** every population verdict `MUST_RE-RUN` from the `8f61f271` freeze
  (ctgrind, KEYCLASS, relational traces, full allocation sweep, `v3_asid` probe);
  valgrind leak-check; provider-sharing cases; the two identity chains above.
  All FRC-1/2/4/5/6 safety statuses are unchanged; nothing here promotes a claim.
- **Newly introduced:** none. This unit adds no `unsafe` code and no source
  change. It rebuilds tracked Phase-2 evidence at HEAD (expected; the shell was
  stale) and adds a new frozen pair.
- **Hidden obligations: 0.** The `memory.peak` attribution caveat (§3) and the
  two named chain blockers (§6) are stated, not hidden.

## 8. Status (explicit)

This is a **new candidate**, not a promotion. `0.0.54` remains a development
snapshot; **nothing here authorises a release or a `SAFE_COMPATIBLE` claim.**
FRC-5 remains 0/99 discharged; FRC-6 is unchanged.

## 9. Uncommitted paths (for the orchestrator)

New (untracked): `artifacts/install-7f8821ce-774e912d/`,
`evidence/candidate/7f8821ce/`. Modified (tracked, from the Phase-2 rebuild):
`artifacts/phase2/install/bin/openssl`,
`artifacts/phase2/install/lib/libcrypto.{a,so,so.3}`,
`artifacts/phase2/install/lib/libssl.{a,so,so.3}`,
`artifacts/phase2/install/lib/ossl-modules/legacy.so`, `artifacts/phase2/openssl`,
`forensics/atlas/implemented-surface.json`, and `docs/CHECKPOINT.json`.
Pre-existing (untracked, not this unit's):
`artifacts/install-3ddeb977cdf80d62-64f3447a0a303a41/`,
`artifacts/install-64e8a439-99d2b637/`. Scratch under gitignored
`court/phase20-refreeze/` and `court/registry-backup/`.

## 10. Next measurement

Re-run the six-program Phase-17 downstream harness against
`artifacts/install-7f8821ce-774e912d` (or against `artifacts/phase2/install`) and
re-measure each program's `link.detail`, then regenerate
`forensics/atlas/downstream-corpus.json`; and regenerate the FRF store at
`0.0.54` in the FRF tooling container. Those two actions are the only way to move
`RT-SUBSTITUTION-WITNESS` and `RT-RECEIPT-CLOSURE` from `fail`.
