# FRC candidate `7f8821ce` — machine-readable receipt

**This receipt was emitted by the build, not written afterwards.** `forensics/tools/frc_candidate_receipt.py`, invoked by `forensics/tools/frc_canonical_build.sh`, computed every field below from the artifacts it had just written. Machine record: `CANDIDATE-7f8821ce.json`.

Derivation: every digest is the SHA-256 of the file bytes at the recorded path, computed by this build after the file was written; no expected value is read during emission (expected-value comparison is --reproduce-of).

```yaml
candidate:        stripped DSO sha256 7f8821ceb6f52872317163b623cb92352a0027cd436bc3ea162005ec22529486
source commit:    5aea05098433d1ee98ebeb21e817e391227c5d87
source tree:      1321d2434e77c5f2d3765e223f0b67a60762c49f
source root:      b09776d7df6cd678966e20c1368de82168a1d1c48db07624987db13c57bc6c17 (923 inputs)
cargo-index root: 9126251117836e0be4b26e48e6c292a16583ade7db85add03136b972608f1977 (31 inputs)
packaging root:   5c82e8e675db9e2fdc113ae7057f74360cb36fc72b963a8aa7547d0dde4fb958 (17 inputs)
manifest root:    addb14ada3ad166d8b3d52beed91fe66b72e9a92fba0f7da706daa62a2f87ba4
build-id:         84c54b3d4a4511d75aa1a06455b6bf99767c5387
split:            VERIFIED
reproduction:     IDENTICAL (slot REPRODUCTION-7f8821ce.json)
```

## 1. Source identity

- commit `5aea05098433d1ee98ebeb21e817e391227c5d87`
- tree `1321d2434e77c5f2d3765e223f0b67a60762c49f`
- working tree clean at build: `False`
- `git status --porcelain` at build:

```
?? artifacts/install-3ddeb977cdf80d62-64f3447a0a303a41/
?? artifacts/install-64e8a439-99d2b637/
```

## 2. The three input families

Derived by `build_identity.py` (source: cargo dep-info and build-script outputs; cargo-index: the vendored sparse-index metadata; packaging: the declared DSO packaging inputs and their import closure).

| family | root | inputs | tree root |
|---|---|---:|---|
| `source` | `b09776d7df6cd678966e20c1368de82168a1d1c48db07624987db13c57bc6c17` | 923 | `—` |
| `cargo-index` | `9126251117836e0be4b26e48e6c292a16583ade7db85add03136b972608f1977` | 31 | `ce44d55b313b5fd7ddde862837654d16f1616f4df13eb201f99d11b30f51d4fe` |
| `packaging` | `5c82e8e675db9e2fdc113ae7057f74360cb36fc72b963a8aa7547d0dde4fb958` | 17 | `—` |

Manifest root (all three families): `addb14ada3ad166d8b3d52beed91fe66b72e9a92fba0f7da706daa62a2f87ba4`.

## 3. Toolchain and configuration

- profile `release`, debug `2`, incremental `false (cargo release default; CARGO_INCREMENTAL unset)`, overflow-checks `True`, panic `unwind (crate default)`
- features `[]`, dependencies `[]`, offline `True`
- remap `['/work=/build/src', '/work/court/phase20-refreeze/target-a=/build/target', '/work/court/phase20-refreeze/build-a/shell=/build/src']`
- `SOURCE_DATE_EPOCH=1609459200`, `CARGO_BUILD_JOBS=4`

| tool | version |
|---|---|
| `rustc` | `rustc 1.98.1 (48a229cea 2026-09-01)` |
| `cargo` | `cargo 1.98.1 (797e8a9bc 2026-08-05)` |
| `cc` | `cc (Debian 12.2.0-14+deb12u1) 12.2.0` |
| `ld` | `GNU ld (GNU Binutils for Debian) 2.40` |

| wrapper | sha256 | content |
|---|---|---|
| `cc` | `8c026076786dd0b3be4f3e515f02226e0cba3178b10ee4f3f5f7c565d0812ee5` | `#!/bin/sh
exec cc -ffile-prefix-map=/work=/build/src "$@"` |
| `ar` | `8700355bb8af3732c93659e859f8c70de30d745bbfbcbb3e8fe619fdaca0d14c` | `#!/bin/sh
op=$1; shift; exec ar "${op}D" "$@"` |

| packaging tool | sha256 |
|---|---|
| `phase2_shell` | `25678eee6cc2ba2e04ccd460511d309df34a2e3ce38710e7534c45ded54830d8` |
| `implemented_surface` | `f5df950e8f08b14777ef427e5ee5cca07e54880fd0599d17c9adb15e2d87401a` |
| `split_strip` | `e9443c872c0f290b3d5c56205468e1141a196c06709bf578673e64ebfaded6d9` |
| `build_identity` | `a053375ef076e41f1fb94af2579ec680fec67ef026bed280c4ff3590f41df07b` |
| version script | `75fb6eff05e5cf7677f46f03fb8ed6e7bbaa24a96f1e20702f74c524e1b51275` |
| implemented-surface used for the link | `fc26ffaece66622a88fde3e070345da0b07443d0043d1f469fa461b2b5872aea` |

## 4. Artifacts (digests read from the bytes on disk)

| role | path | sha256 | size |
|---|---|---|---:|
| archive | `court/phase20-refreeze/target-a/release/libopenssl_rs.a` | `924c8eb3d7f8d44c8b4baa05941fa3a6a97c0ab45b70eae82e382701a9f06550` | 167,063,536 B |
| rlib | `court/phase20-refreeze/target-a/release/libopenssl_rs.rlib` | `1ce632805f158550f2169356db637b556c439d4ee865419d971c0d5c6b5a9662` | 180,065,790 B |
| unstripped_dso | `court/phase20-refreeze/build-a/candidate/libcrypto.so.3.unstripped` | `dc1497bd339b5f84ec195f3b17f96aa7f27b15382f850ede002ad8a759440b71` | 71,515,344 B |
| detached_dwarf | `court/phase20-refreeze/build-a/candidate/libcrypto.so.3.debug` | `819c74ce1cfd92b726c97276070062e45d2fb7631df6ea40822bc2a0605ce597` | 61,978,640 B |
| stripped_dso | `court/phase20-refreeze/build-a/candidate/libcrypto.so.3.stripped` | `7f8821ceb6f52872317163b623cb92352a0027cd436bc3ea162005ec22529486` | 12,538,216 B |
| libssl_unstripped_dso | `court/phase20-refreeze/build-a/candidate/libssl.so.3.unstripped` | `537231e02678c1b64f98402554a74fadfa9f8af901932c9ad0675a1cf6d87e7d` | 71,224,320 B |
| libssl_detached_dwarf | `court/phase20-refreeze/build-a/candidate/libssl.so.3.debug` | `3dee93cf915c51b4d0cf7b89fa5df8c31e021781a0c7cc83602ec75d12ffe63e` | 61,978,448 B |
| libssl_stripped_dso | `court/phase20-refreeze/build-a/candidate/libssl.so.3.stripped` | `774e912d1c1aab499dfdfb9d51909d744f87c680201eeff44fed4a186b9ecdab` | 12,247,192 B |

GNU build-id `84c54b3d4a4511d75aa1a06455b6bf99767c5387` is identical in the unstripped, detached-DWARF and stripped forms.

### The distribution pair

`libcrypto.so.3` (`7f8821ceb6f52872317163b623cb92352a0027cd436bc3ea162005ec22529486`) and `libssl.so.3` (`774e912d1c1aab499dfdfb9d51909d744f87c680201eeff44fed4a186b9ecdab`) are produced by this one canonical build, from one source tree and one static archive. A consumer claim that names either digest must name both.

libssl build-id `cad16ac55a68e20142b3d5bedefd7139146ee9b8`; split `VERIFIED`; non-debug sections removed `[]`.

## 5. Executable sections

| section | sha256 | stripped sha256 | identical |
|---|---|---|---|
| `.fini` | `66e6f54550612182b4ad78f30b140dd08318b968db3878de2db65fef87dc04d7` | `66e6f54550612182b4ad78f30b140dd08318b968db3878de2db65fef87dc04d7` | `True` |
| `.init` | `3338baa3f5bb130187735873508ca90a5b2b5556cca23aea7f154dec8d21f48e` | `3338baa3f5bb130187735873508ca90a5b2b5556cca23aea7f154dec8d21f48e` | `True` |
| `.plt` | `3cef09e1197fe34a180c4db327f1418f411e7ec1d29b79fb5b35f7e59e17aaab` | `3cef09e1197fe34a180c4db327f1418f411e7ec1d29b79fb5b35f7e59e17aaab` | `True` |
| `.plt.got` | `154b7203f523e9adde7e5d5dec6663938d9464b2c1e09ba48ef49eb68c4d730f` | `154b7203f523e9adde7e5d5dec6663938d9464b2c1e09ba48ef49eb68c4d730f` | `True` |
| `.text` | `af2e5424aad48ac68e7fc2bd3ddc02e1e8fbe4dd84d5134461361b8d62ae0b64` | `af2e5424aad48ac68e7fc2bd3ddc02e1e8fbe4dd84d5134461361b8d62ae0b64` | `True` |

Removed sections (exactly the debug set): `['.debug_abbrev', '.debug_aranges', '.debug_frame', '.debug_info', '.debug_line', '.debug_loc', '.debug_ranges', '.debug_str']`. Added: `[]`. Non-debug removed: `[]`.

## 6. Reproduction

- slot: `REPRODUCTION-7f8821ce.json`
- status: `IDENTICAL`
- second_build_out: `/work/court/phase20-refreeze/build-b/candidate`
- digests_match: `True`
- checks: `10`
- mismatches: `[]`

## 7. Cross-references

Predecessor receipts present at emission (retained; this receipt does not replace them):

- `evidence/frc4/CANDIDATE-1d3aac93.json`
- `evidence/frc4/CANDIDATE-2d546e10.json`
- `evidence/frc4/CANDIDATE-2ec587d7.json`
- `evidence/frc4/CANDIDATE-44ed26db.json`
- `evidence/frc4/CANDIDATE-6054e5a7.json`
- `evidence/frc4/CANDIDATE-6179ff38.json`
- `evidence/frc4/CANDIDATE-642d3e74.json`
- `evidence/frc4/CANDIDATE-8e48150a.json`
- `evidence/frc4/CANDIDATE-e44afcdb.json`

## 8. Retention

Content-addressed copies of this candidate pair are retained on the build host outside the package, following `evidence/frc3/dso/RETENTION.md`. `libcrypto.so.3` and `libssl.so.3` are one pair: retaining or citing one without the other is not a candidate identity. The tracked shipped DSOs `artifacts/phase2/install/lib/{libcrypto,libssl}.so.3` are not overwritten by this batch; replacing them is a deliberate promotion that updates every script naming them.

