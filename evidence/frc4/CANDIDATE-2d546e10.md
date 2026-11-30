# FRC-4 candidate `2d546e10` — machine-readable receipt

Machine record: `evidence/frc4/CANDIDATE-2d546e10.json`. Every digest below was
recomputed from the bytes in this tree before it was written; the recorded values
in the build logs and `evidence/frc3/ALLOC-FAILURE-DIFFERENTIAL.md` §13 were
checked against those bytes and all matched.

```yaml
candidate:        stripped DSO sha256 2d546e10774a1d60216836b648c4296f62ac1235eb4ad7f475a53fdd081c9072
status:           SUPERSEDED (measurement-only debug=1 build)
source:           HEAD f8c58f07 + seven modified src files (committed as 6834d9e8; proven by construction, see §1/§4)
build-id:         d5353a71e6c634b94d31e4c30d11099488416c75
build-input root: 5115e6d9… (923 inputs: 917 files + 6 environment entries)
baseline:         release debug=1, CARGO_INCREMENTAL=0
reproduction:     PASS — two independent rebuilds of 6834d9e8; every digest identical
measurements:     post-fix allocation sweep; no aborts; leak probe 0/0
```

This is the **post-fix allocation-sweep DSO**. It is not a deployment candidate:
the canonical profile is `debug = 2`, while this build is `debug = 1`, a
deliberate reduction after incident `2026-11-29-2`. Its sweep result remains
true of this exact artifact. It is superseded as a candidate by `1d3aac93`
(same fixes, canonical profile) and then by the `44ed26db`/`e44afcdb` build.

## 1. Source identity

Build-time `HEAD` was `f8c58f07e471dc7fb7f73f5d2ae03396c8dd34be`
(tree `f149e7ab…`). `court/frc4/postfix/logs/postfix.git` records seven modified
files under `src/`:

| file | sha256 (from `6834d9e8`) |
|---|---|
| `src/bn/bignum.rs` | `b2cac021c5672bba7bde7f5f1e9b506dda00b2cc3de322393ca9839b7bab21e5` |
| `src/bn/ctx.rs` | `8f1b9c376ffc6b745af1619b1fbd0258511fc8b652f7b391e88e8ad369ef06dc` |
| `src/context/namemap.rs` | `f7a78db72b5522483eafc63729732a1087b360c8eef4ba4170ed937bf9caed6b` |
| `src/ec/asn1.rs` | `6db9aed9920e95798c3b82db268997ceceb6fe9a475aebf24f07acb70372fedd` |
| `src/ec/smpl.rs` | `cec560abc0ac9eccb4b75613c0b2ec4de1d856f213dd7f9f9f461cebf44139f4` |
| `src/runtime/alloc.rs` | `08f4afcde759fdc87fcd61272a42e383f1d707dadd644750b337f9d3734243be` |
| `src/runtime/mem.rs` | `23adbdb8e517e0cac6b0570c7948f17cb55138462e00c12ac8b026ee8c6beecb` |

`rand_lib.rs` is not in this working-tree change: it was already part of
`f8c58f07`. Eight minutes after the build, the same seven-file change was
committed as `6834d9e8` (parent exactly `f8c58f07`; `git diff f8c58f07..6834d9e8
-- src` names exactly these seven files).

**The binding to `6834d9e8` was originally inferred, not byte-proven:**
`postfix_build.sh` did not generate a build-input manifest and the build-time
file bytes were not retained. That inference (parent, identical seven-file set,
eight-minute gap) is retained here as the prior state.

**It is now proven by construction (2026-11-30).** Two independent rebuilds from
a `git archive` of `6834d9e8` reproduce all seven recorded digests exactly and
derive the same build-input root, `5115e6d9…` — the root already recorded for
source `6834d9e8` by candidate `1d3aac93`. The artifact binding therefore no
longer rests on an argument about the parent and timing; see §4.

## 2. Build configuration

| | value |
|---|---|
| profile | release |
| debug | **1** (`CARGO_PROFILE_RELEASE_DEBUG=1`) |
| incremental | `CARGO_INCREMENTAL=0` |
| overflow checks | true |
| panic | unwind |
| features / dependencies | none / none (`loom` is `cfg(loom)` dev-only) |
| remap | `/work → /build/src`, `court/frc4/postfix-target → /build/target` |
| wrappers | CC `8c026076…`, AR `8700355b…` |
| env | `LC_ALL=C.UTF-8`, `LANG=C.UTF-8`, `SOURCE_DATE_EPOCH=1609459200`, `CARGO_BUILD_JOBS=4`, `--offline` |
| shell | **reused** from `court/frc4/fix/shell` (the `8e48150a` build), not regenerated; `libcrypto.ld` `75fb6eff…`, shell object `4588ed8b…` |

Toolchain: `rustc 1.98.1 (48a229cea 2026-09-01)`, `cargo 1.98.1 (797e8a9bc
2026-08-05)`, `cc (Debian 12.2.0-14+deb12u1) 12.2.0`, GNU ld 2.40.

**The build-input manifest was missing for the original single build;**
`postfix.git` recorded file names, not hashes. It has now been generated from
the reproduced build (2026-11-30) with the repository's own tool:

```
$ python3 forensics/tools/build_identity.py --write --profile release \
    --root <git-archive of 6834d9e8> --target-dir <that build's target>
build-inputs: wrote … (923 inputs, root 5115e6d93b33098c0749ebfd678877c6697cdd2b06d3fb1303b83e682841008c)
```

Both independent builds produced the identical manifest (sha256 `b35efda8…`),
retained at `evidence/frc4/BUILD-INPUTS-2d546e10.json`. The root is the same
identity already recorded for `6834d9e8` by `1d3aac93`; the release input set
does not depend on the debug profile. The six environment entries record
`<unset>` as in `44ed26db`; the CC/AR wrapper contents are bound separately.

## 3. Artifacts — all present and verified against bytes

| role | path | sha256 | size |
|---|---|---|---|
| archive | `court/frc4/postfix-target/release/libopenssl_rs.a` | `f3d87c809c0bfd5d43cccfb8646e1af40227d1f62cbf791f3d7d9215d048b091` | 93,051,890 B |
| rlib | `court/frc4/postfix-target/release/libopenssl_rs.rlib` | `c266c646f66e80b0ed0d9360d9aebd715b9c2eb48f7ef2065fa369be3848d158` | 106,003,864 B |
| unstripped DSO | `court/frc4/postfix/candidate/libcrypto.so.3.unstripped` (and `libcrypto.so.3`) | `fb1817fd2b9144b8a280e58d84f006c31242cfff129a7958a7395c936a44ffef` | 36,894,760 B |
| detached DWARF | `court/frc4/postfix/candidate/libcrypto.so.3.debug` | `266bc4985c3417ef711ca4dd902965722e8b6fc3387c4ee3c6351bb5b6d3aac6` | 27,456,336 B |
| stripped DSO | `court/frc4/postfix/candidate/libcrypto.so.3.stripped` (deployment copy `court/frc4/postfix/lib/libcrypto.so.3`) | `2d546e10774a1d60216836b648c4296f62ac1235eb4ad7f475a53fdd081c9072` | 12,436,144 B |

No copy of this candidate is committed under `evidence/`; all bytes live in the
gitignored `court/`. No duplicate build was found elsewhere under `court/`.

GNU build-id `d5353a71e6c634b94d31e4c30d11099488416c75` is identical in the
unstripped, detached-DWARF and stripped forms.

Executable sections are byte-identical before and after stripping:

| section | size | sha256 |
|---|---:|---|
| `.init` | 23 | `8782a20952fa5367f40ec47f713e6aa1fa5802e56c75d04f5e0ef9c5aaaf9755` |
| `.plt` | 160 | `fd6daefe3d07ee4d505ec000bbe565815b44781b6ad3769992836e0d6bd71466` |
| `.plt.got` | 88 | `d701d11353f5f103423d5159f66e8ec44faeddada70e94fbf6d805aa39f82839` |
| `.text` | 5,314,526 | `24ab91f785eef15fd72872351d90eb8d9b60432a260b1508d2a5e66ea401170e` |
| `.fini` | 9 | `66e6f54550612182b4ad78f30b140dd08318b968db3878de2db65fef87dc04d7` |

Exactly the eight `.debug_*` sections were removed; no section was added and no
non-debug section was removed. `SPLIT_VERIFIED`
(`court/frc4/postfix/candidate/split-report.json`, verdict `VERIFIED`). The
detached DWARF carries the executable sections as `NOBITS`.

## 4. Reproduction

**PASS (2026-11-30).** Two independent builds from a `git archive` of the
committed source `6834d9e8`, each into its own source/output/target directory,
with the recorded recipe (release, `CARGO_PROFILE_RELEASE_DEBUG=1`,
`CARGO_INCREMENTAL=0`, remapped `/build/src` and `/build/target`, reused
`court/frc4/fix/shell`). Every recorded digest matched exactly, in both builds
and between them.

| artefact | recorded | build `2d-a` | build `2d-b` | verdict |
|---|---|---|---|---|
| archive | `f3d87c80…` | `f3d87c80…` | `f3d87c80…` | **MATCH** |
| rlib | `c266c646…` | `c266c646…` | `c266c646…` | **MATCH** |
| unstripped DSO | `fb1817fd…` | `fb1817fd…` | `fb1817fd…` | **MATCH** |
| detached DWARF | `266bc498…` | `266bc498…` | `266bc498…` | **MATCH** |
| stripped DSO | `2d546e10…` | `2d546e10…` | `2d546e10…` | **MATCH** |
| GNU build-id | `d5353a71…` | `d5353a71…` | `d5353a71…` | **MATCH** |
| `.text` | `24ab91f7…`, 5,314,526 B | `24ab91f7…`, 5,314,526 B | `24ab91f7…`, 5,314,526 B | **MATCH** |
| build-input root | — | `5115e6d9…` (923 inputs) | `5115e6d9…` (923 inputs) | identical |

Memory (court `openssl-rs-frc4repro`, cap 4g, `RLIMIT_DATA` 4 GiB, one heavy
command at a time; `memory.peak` is read-only so a per-build peak is the 0.5 s
`memory.current` high-water):

| build | sampled peak | cgroup high-water after | oom / oom_kill |
|---|---:|---:|---:|
| `2d-a` | 2,672,975,872 B / 2.49 GiB | 2,696,642,560 B / 2.51 GiB | 0 / 0 |
| `2d-b` | 2,894,446,592 B / 2.70 GiB | 2,902,704,128 B / 2.70 GiB | 0 / 0 |

No `RLIMIT_DATA` abort occurred. Host `MemAvailable` was ~18.2 GiB at each
start, leaving ~14 GiB of host reserve outside the 4 GiB cap.

**Environment restoration.** A first `2d-a` attempt failed before compiling: the
fresh court had no crates.io index cache, so `cargo build --offline` could not
resolve the locked dev-dependency `loom`. The index metadata (not package
sources; `Cargo.lock` still pins every version) was restored from a sibling
court, after which the build was identical to the record. This is an environment
dependency of offline resolution, not a source or toolchain difference.

**Tests: NOT_RUN.** No test-suite gate is required for this batch; it changes no
source, only evidence.

## 5. Measurements bound to this artifact

| measurement | result | evidence |
|---|---|---|
| post-fix allocation sweep | `sign` 20 allocations (21 indices), `sign_setup` 26 (27), `sign_buf` 24 (25); counts stable; **all 73 rows `process_status=ok`, 0 aborts** | `evidence/frc3/alloc-failure/postfix/postfix-sweep.json` |
| valgrind leak probe | `n1` and `n3`: definitely lost **0**, indirectly lost **0** | same record; `postfix/valgrind/` |
| seam-axis regression | seven shared coordinates, all `same: true` (5 `sign`, 2 `sign_setup`) | same record |
| gate (source-bound) | fmt 0; clippy 0; **2645 passed / 0 failed / 56 ignored** on the final tree with the reduced test profile | `ALLOC-FAILURE-DIFFERENTIAL.md` §13.1; `evidence/incidents/2026-11-29-2/RECEIPT.md` |

The gate is a check on the source tree, not on this debug=1 DSO. ctgrind,
KEYCLASS and a test-seam scan were **not run** on this artifact.

## 6. Status and cross-references

* **Status: `SUPERSEDED`** — a measurement-only `debug=1` build, superseded as a
  candidate by `1d3aac93` (same source, canonical `debug=2`) and then by the
  `44ed26db`/`e44afcdb` build.
* `CANDIDATE-1d3aac93` — retained; that candidate is the canonical build of the
  source this working tree became (`6834d9e8`). This receipt does not supersede
  its measurements.
* `CANDIDATE-8e48150a`, `CANONICAL-BUILD.md` (`606b63c3`) — retained.

## 7. Digest chain

```
606b63c3  source 19363b7b  stripped 606b63c3…  build-id a01fb203…  .text 40dae03d… (5,312,574 B)
8e48150a  source 196889d8  stripped 8e48150a…  build-id 9102166a…  .text 172d1254… (5,316,958 B)
1d3aac93  source 6834d9e8  stripped 1d3aac93…  build-id 93245d13…  .text 80c0d0a0… (5,311,870 B)
2d546e10  source f8c58f07 + 7-file change (= 6834d9e8; proven by construction), debug=1
          stripped 2d546e10…  build-id d5353a71…  .text 24ab91f7… (5,314,526 B)
          reproduced twice from 6834d9e8 (2026-11-30); build-input root 5115e6d9…
```

## 8. Not determined / retained obligations

* The original build-time working tree was not retained; its byte equality to
  `6834d9e8` is now proven by construction (§4): a rebuild from `6834d9e8`
  reproduces every digest.
* Reproduction is `PASS` (two independent builds, 2026-11-30).
* The six environment entries in the manifest record `<unset>`, not values.
* The detached DWARF's executable sections are `NOBITS`.
* No ctgrind, KEYCLASS, Miri, ASan or test-seam scan was run on this artifact.
* No exploitability is shown or claimed.
