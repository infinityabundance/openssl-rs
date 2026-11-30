# FRC-4 candidate `44ed26db` — machine-readable receipt

Machine record: `evidence/frc4/CANDIDATE-44ed26db.json`. Every digest below was
recomputed from the bytes in this tree before it was written; the recorded values
in the build logs and `evidence/frc3/ADJUDICATION-1d3aac93.md` §12 were checked
against those bytes and all matched.

```yaml
candidate:        unstripped DSO sha256 44ed26db2737f0b5d04ee9878e0a5f39b2b83dd8d65c26be7821ba5e12f00941
stripped sibling: e44afcdb80909da2a649272da5ea4e782b0cb2792d72ca0e7de61c8555681619
status:           CANONICAL (current candidate build)
source:           eea6f810 = build HEAD 9d90f09f + five-file fixed-width ingress
build-id:         7678ec50919585f93226e7dc43ed7bef680d5672
build-input root: 750827b0… (923 inputs: 917 files + 6 environment entries; 917/917 match)
baseline:         release debug=2
reproduction:     PASS — two independent rebuilds of eea6f810; every digest and the manifest root identical
```

**This is one build, not two.** `44ed26db` is the **unstripped** DSO; its
stripped deployment/measurement artifact is `e44afcdb`. The two files have
byte-identical `.text` and the same build-id. `e44afcdb` has its own receipt
(`CANDIDATE-e44afcdb.*`) because the task names it separately, but it is not an
independent candidate. All runtime measurements (sweep, ctgrind, KEYCLASS) ran
on the stripped file; `44ed26db` is the disassembly and DWARF companion.

## 1. Source identity

Build-time `HEAD` was `9d90f09fa8b95828621d99cd31480b4264352683`
(tree `560ab814…`). `court/frc4/mech01fix/logs/mech01fix.git` records five
modified files under `src/`:

| file | sha256 (from `eea6f810`) |
|---|---|
| `src/bn/bignum.rs` | `1ae5776cb99eeafd5b3d45909947915cbc4a1ad8d94e1553705958e75fd884db` |
| `src/ec/backend.rs` | `96dba08b7af7f7c82707fc4dab7c39e643946721e9da8d7304429e8ec66e4d51` |
| `src/ec/ecdsa_ossl.rs` | `bed89d04f7e7deb5624361fad235f356d748eba3ad0342821b38b6e868a2d3ad` |
| `src/ec/key.rs` | `f119100afcd4fd91c8c7e20abbfb87fad79d1dc96ba850ed8f9b013bb060e31a` |
| `src/ec/p256/fixed_base.rs` | `398bfc3cde3537954e794b636d23252585994bf4e544f504bb8784fc374d36b8` |

The five-file change was committed as
`eea6f81071cf2a1c3d2176c0c2cdd77a54c10117`
(tree `2fc9e74b…`, subject “FRC-3: an explicit leakage model, and the private
scalar now enters at fixed width”). `git diff 9d90f09f..eea6f810 -- src` names
exactly these five files, and each build-time manifest sha256 equals
`git show eea6f810:<path>`. **The source binding is verified for the changed
files.**

## 2. Build-input manifest — 923 inputs, 0 mismatches

The build-time manifest is `court/frc4/mech01fix/logs/mech01fix.build-inputs.json`
(written by `forensics/tools/build_identity.py` and copied out of the tracked
atlas path by `court/frc4/canon2_build.sh`):

```
root        750827b099702836b2b001d29b7a63e05c85185d7c0c9118354a2c59d7f10866
inputs      923 (917 files + 6 environment entries)
verification 917/917 file inputs re-hashed from the current tree: 0 mismatches, 0 missing
             root recomputed from the file's own entries: 750827b0… (matches)
```

The tracked atlas manifest currently holds `5115e6d9…` (the `1d3aac93` build)
because it was restored to `HEAD` after this build; the court copy is the
build-time record.

**Recorded limitation.** The six environment inputs (`AR`, `CC`,
`OPENSSL_RS_COMPAT`, `OPENSSL_RS_ENGINESDIR`, `OPENSSL_RS_MODULESDIR`,
`OPENSSL_RS_OPENSSLDIR`) carry the sha256 of the literal `<unset>`
(`5a42f60a…`): the generator runs outside the `env -i` build subshell. The
manifest binds their names, not their values; the CC/AR wrapper contents are
bound separately below.

## 3. Toolchain and configuration

`rustc 1.98.1 (48a229cea 2026-09-01)`, `cargo 1.98.1 (797e8a9bc 2026-08-05)`,
`cc (Debian 12.2.0-14+deb12u1) 12.2.0`, GNU ld 2.40; pinned channel `1.98.1`.
Profile `release`, `CARGO_PROFILE_RELEASE_DEBUG=2`, `overflow-checks = true`,
`panic = unwind`, no features, no dependencies. `RUSTFLAGS` remap
`/work → /build/src` and `court/frc4/mech01fix-target → /build/target`;
`LC_ALL=C.UTF-8`, `LANG=C.UTF-8`, `SOURCE_DATE_EPOCH=1609459200`,
`CARGO_BUILD_JOBS=4`, `--offline`.

| wrapper | content | sha256 |
|---|---|---|
| CC | `exec cc -ffile-prefix-map=/work=/build/src "$@"` | `8c026076786dd0b3be4f3e515f02226e0cba3178b10ee4f3f5f7c565d0812ee5` |
| AR | `exec ar "${op}D" "$@"` | `8700355bb8af3732c93659e859f8c70de30d745bbfbcbb3e8fe619fdaca0d14c` |

Machinery: `court/frc4/canon2_build.sh <TAG> <OUT> <TARGET>` (same procedure as
`1d3aac93`). The shell was regenerated from this archive: `libcrypto.ld`
`75fb6eff…`, shell object `4588ed8b…`.

## 4. Artifacts — all present and verified against bytes

| role | path | sha256 | size |
|---|---|---|---|
| archive | `court/frc4/mech01fix-target/release/libopenssl_rs.a` | `563817bc79acd667020eec428794b26a87ce6f0add358c660ccfbbb7d6292b92` | 170,341,366 B |
| rlib | `court/frc4/mech01fix-target/release/libopenssl_rs.rlib` (copy in `candidate/`) | `f3cf4df72f1b5a914b7f0c330645543e4da9274b2665f0b0dabd483fb2c00855` | 183,312,294 B |
| unstripped DSO | `court/frc4/mech01fix/candidate/libcrypto.so.3.unstripped` (and `libcrypto.so.3`) | `44ed26db2737f0b5d04ee9878e0a5f39b2b83dd8d65c26be7821ba5e12f00941` | 73,075,680 B |
| detached DWARF | `court/frc4/mech01fix/candidate/libcrypto.so.3.debug` | `c39aeb18dbde3bcb97c1da63983d815aef21d7890227ff22c3a1d80888954113` | 63,637,256 B |
| stripped DSO | `court/frc4/mech01fix/candidate/libcrypto.so.3.stripped` (deployment copy `court/frc4/mech01fix/lib/libcrypto.so.3`) | `e44afcdb80909da2a649272da5ea4e782b0cb2792d72ca0e7de61c8555681619` | 12,429,152 B |

No copy of this candidate is committed under `evidence/`; all bytes live in the
gitignored `court/`. No duplicate build was found elsewhere under `court/`.

GNU build-id `7678ec50919585f93226e7dc43ed7bef680d5672` is identical in the
unstripped, detached-DWARF and stripped forms.

Executable sections are byte-identical before and after stripping (and between
the two receipts of this build):

| section | size | sha256 |
|---|---:|---|
| `.init` | 23 | `1533f6ba956865bd0afc4e56c23125fee46ad17b309141b931fab27b5095d724` |
| `.plt` | 160 | `264e3ea937cc677edf1371d386b963efdec193de3bf4fb21ff81aaba40e1da67` |
| `.plt.got` | 88 | `44d371f086e195d4c880098f2d2312bd6729895a681af4d754e33fbaedbc46e9` |
| `.text` | 5,315,422 | `3f9f3883fa0ece27c4574b710b182c554277fe3be5a0b39f61d8e33c61087ff5` |
| `.fini` | 9 | `66e6f54550612182b4ad78f30b140dd08318b968db3878de2db65fef87dc04d7` |

Exactly the eight `.debug_*` sections were removed; no section was added and no
non-debug section was removed. `SPLIT_VERIFIED`
(`court/frc4/mech01fix/candidate/split-report.json`, verdict `VERIFIED`).

## 5. Reproduction

**PASS (2026-11-30).** Two independent builds from a `git archive` of the
committed source `eea6f810`, each into its own source/output/target directory,
with the recorded canon2 recipe (release, `CARGO_PROFILE_RELEASE_DEBUG=2`, remapped
`/build/src` and `/build/target`, shell regenerated from the new archive). Every
recorded digest matched exactly, in both builds and between them, and both
derived the recorded build-input root.

| artefact | recorded | build `44-a` | build `44-b` | verdict |
|---|---|---|---|---|
| archive | `563817bc…` | `563817bc…` | `563817bc…` | **MATCH** |
| rlib | `f3cf4df7…` | `f3cf4df7…` | `f3cf4df7…` | **MATCH** |
| unstripped DSO | `44ed26db…` | `44ed26db…` | `44ed26db…` | **MATCH** |
| detached DWARF | `c39aeb18…` | `c39aeb18…` | `c39aeb18…` | **MATCH** |
| stripped DSO | `e44afcdb…` | `e44afcdb…` | `e44afcdb…` | **MATCH** |
| GNU build-id | `7678ec50…` | `7678ec50…` | `7678ec50…` | **MATCH** |
| `.text` | `3f9f3883…`, 5,315,422 B | `3f9f3883…`, 5,315,422 B | `3f9f3883…`, 5,315,422 B | **MATCH** |
| build-input root | `750827b0…` | `750827b0…` (923 inputs) | `750827b0…` (923 inputs) | **MATCH** |

Memory (court `openssl-rs-frc4repro`, cap 4g, `RLIMIT_DATA` 4 GiB, one heavy
command at a time; `memory.peak` is read-only so a per-build peak is the 0.5 s
`memory.current` high-water):

| build | sampled peak | cgroup high-water after | oom / oom_kill |
|---|---:|---:|---:|
| `44-a` | 2,890,153,984 B / 2.69 GiB | 2,965,721,088 B / 2.76 GiB | 0 / 0 |
| `44-b` | 3,908,403,200 B / 3.64 GiB | 4,013,658,112 B / 3.74 GiB | 0 / 0 |

No `RLIMIT_DATA` abort occurred, and the 4 GiB cgroup cap was not reached
(high-water 3.74 GiB). Host `MemAvailable` was ~18.2 GiB at each start, leaving
~14 GiB of host reserve outside the cap. The fresh court needed the crates.io
index metadata (restored from a sibling court) for offline resolution of the
locked `loom` dev-dependency; `Cargo.lock` still pins every version.

**Tests: NOT_RUN.** No test-suite gate is required for this batch; it changes no
source, only evidence.

## 6. Measurements bound to this build

All runtime measurements loaded the **stripped** file `e44afcdb`
(`court/frc4/mech01fix/lib`), whose `.text` is byte-identical to `44ed26db`.
`44ed26db` is the disassembly subject and the DWARF companion.

| measurement | result | evidence |
|---|---|---|
| allocation-failure rerun | `sign` 20, `sign_setup` 26, `sign_buf` 24 allocations; all counts stable; 73/73 rows `ok`, **0 aborts**; seven seam coordinates all `same: true` | `evidence/frc3/alloc-failure/mech01fix/postfix-sweep.json` |
| leak probe | `n1`/`n3`: definitely lost **0**, indirectly lost **0** | same record |
| ctgrind | 28 runs, all `rc=0`; P1 7/42, P1b **8/8**, P2 2/12, P2b 3/18, P3 15/90, probe **4/7**, cmpnaive 1/4096, cmpcmp 0/0 | `court/frc4/mech01fix/ctgrind/attribution.json`; `ADJUDICATION-1d3aac93.md` §12.5 |
| KEYCLASS campaign 1 | `limb2` **1/20** (one non-reproducible outlier, Z +12.3), `len` 0/20, `negctl` 0/20 | `court/frc4/mech01fix/keyclass/summary.md` |
| KEYCLASS campaign 2 | `limb2` **0/20** (Z −0.3), `len` 0/20, `negctl` 0/20; calibration discriminates | `court/frc4/mech01fix/keyclass2/summary.md` |
| disassembly | `stage_private_scalar` inlined into `adopts_scalar` @ `0x5b1f40` and `admit_private_scalar` @ `0x5b5100`; constant displacements `0x0, 0x8, 0x10, 0x18`; no value/length-derived index | `ADJUDICATION-1d3aac93.md` §12.4 |
| gate (source-bound) | fmt 0; clippy 0; **2647 passed / 0 failed / 56 ignored** | `ADJUDICATION-1d3aac93.md` §12.7 |

**Evidence inconsistency found.** `court/frc4/mech01fix/ctgrind/summary.json`
still carries the pre-fix counts (`P1b` 9/9, probe 5/8), while
`attribution.json` and the adjudication carry the post-fix counts (8/8, 4/7).
The summary file is stale. This is reported, not silently reconciled; the
attribution JSON is the measurement record.

## 7. Status and cross-references

* **Status: `CANONICAL`** — the current candidate build.
* `CANDIDATE-e44afcdb` — the stripped deployment/measurement artifact of the
  **same** build, not an independent candidate.
* `CANDIDATE-1d3aac93` — retained prior canonical candidate.
* `CANDIDATE-2d546e10` — retained debug=1 allocation-sweep build.
* `CANONICAL-BUILD.md` / `606b63c3` — retained committed frc3 deployment subject.

## 8. Digest chain

```
606b63c3  source 19363b7b  stripped 606b63c3…  build-id a01fb203…  .text 40dae03d… (5,312,574 B)
8e48150a  source 196889d8  stripped 8e48150a…  build-id 9102166a…  .text 172d1254… (5,316,958 B)
1d3aac93  source 6834d9e8  stripped 1d3aac93…  build-id 93245d13…  .text 80c0d0a0… (5,311,870 B)
2d546e10  source f8c58f07 + 7-file change (= 6834d9e8; proven by construction 2026-11-30), debug=1
          stripped 2d546e10…  build-id d5353a71…  .text 24ab91f7… (5,314,526 B)
44ed26db/e44afcdb  source eea6f810 (HEAD 9d90f09f + five-file change), debug=2
          unstripped 44ed26db…  stripped e44afcdb…  build-id 7678ec50…  .text 3f9f3883… (5,315,422 B)
          reproduced twice from eea6f810 (2026-11-30); build-input root 750827b0…
```

## 9. Not determined / retained obligations

* Reproduction is `PASS` (two independent builds, 2026-11-30); the prior
  `NOT_RUN` state is superseded by this update, not erased.
* The six environment inputs record `<unset>`, not their values.
* The `ctgrind/summary.json` stale-count inconsistency (§6).
* The single `limb2` dudect fire in campaign 1 did not reproduce; it is not a
  pass.
* The detached DWARF's executable sections are `NOBITS`.
* Miri, ASan, a full `strip --strip-unneeded`, and DSSE/Rekor attestation were
  not run.
* No exploitability is shown or claimed.
