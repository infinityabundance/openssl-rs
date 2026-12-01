# FRC candidate `6054e5a7` — machine-readable receipt

**This receipt was emitted by the build, not written afterwards.** `forensics/tools/frc_candidate_receipt.py`, invoked by `forensics/tools/frc_canonical_build.sh`, computed every field below from the artifacts it had just written. Machine record: `CANDIDATE-6054e5a7.json`.

Derivation: every digest is the SHA-256 of the file bytes at the recorded path, computed by this build after the file was written; no expected value is read during emission (expected-value comparison is --reproduce-of).

```yaml
candidate:        stripped DSO sha256 6054e5a7aad4bfbd2fa265758e6ebbb699ac927017396357032b7bd9368d385f
source commit:    6c091db580e28a7cc748a561c4b4f78dedf30697
source tree:      b860addefc4018f879eb0ac1139972af9a19d4c5
source root:      76d37f509e2d58b85002cd000dc956cef6bb83cfac3554cd9ebb1fcff9a33b03 (923 inputs)
cargo-index root: 9126251117836e0be4b26e48e6c292a16583ade7db85add03136b972608f1977 (31 inputs)
packaging root:   abd87c970649ecf47122419cd0bcdcc36d8e4ba1e43b192369b177b189946e1a (15 inputs)
manifest root:    19954dc7a0319f749d7a49ed36167a1e62dd2ce52166f7305a96fc8db717ff29
build-id:         bc83b305351b8542dd86d7d2f7b7bdb879d97e8b
split:            VERIFIED
reproduction:     IDENTICAL (slot REPRODUCTION-6054e5a7.json)
```

## 1. Source identity

- commit `6c091db580e28a7cc748a561c4b4f78dedf30697`
- tree `b860addefc4018f879eb0ac1139972af9a19d4c5`
- working tree clean at build: `True`

## 2. The three input families

Derived by `build_identity.py` (source: cargo dep-info and build-script outputs; cargo-index: the vendored sparse-index metadata; packaging: the declared DSO packaging inputs and their import closure).

| family | root | inputs | tree root |
|---|---|---:|---|
| `source` | `76d37f509e2d58b85002cd000dc956cef6bb83cfac3554cd9ebb1fcff9a33b03` | 923 | `—` |
| `cargo-index` | `9126251117836e0be4b26e48e6c292a16583ade7db85add03136b972608f1977` | 31 | `ce44d55b313b5fd7ddde862837654d16f1616f4df13eb201f99d11b30f51d4fe` |
| `packaging` | `abd87c970649ecf47122419cd0bcdcc36d8e4ba1e43b192369b177b189946e1a` | 15 | `—` |

Manifest root (all three families): `19954dc7a0319f749d7a49ed36167a1e62dd2ce52166f7305a96fc8db717ff29`.

## 3. Toolchain and configuration

- profile `release`, debug `2`, incremental `false (cargo release default; CARGO_INCREMENTAL unset)`, overflow-checks `True`, panic `unwind (crate default)`
- features `[]`, dependencies `[]`, offline `True`
- remap `['/work=/build/src', '/work/court/frc4/cand6a09-target=/build/target', '/work/court/frc4/cand6a09/shell=/build/src']`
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
| `phase2_shell` | `151d703f30c9d4437258680a5dfc2bf67a2bd360dc84a61a76e9159c30b80ed7` |
| `implemented_surface` | `f5df950e8f08b14777ef427e5ee5cca07e54880fd0599d17c9adb15e2d87401a` |
| `split_strip` | `f9a381fa2d48bc6cb08a7118bc3d45a5362a9ae98d16d680c60b3d69f61aed58` |
| `build_identity` | `a053375ef076e41f1fb94af2579ec680fec67ef026bed280c4ff3590f41df07b` |
| version script | `75fb6eff05e5cf7677f46f03fb8ed6e7bbaa24a96f1e20702f74c524e1b51275` |
| implemented-surface used for the link | `d84f774cf18811835359db15376cbc14940617d7cf0b7bc154fb9e317b5bd93b` |

## 4. Artifacts (digests read from the bytes on disk)

| role | path | sha256 | size |
|---|---|---|---:|
| archive | `court/frc4/cand6a09-target/release/libopenssl_rs.a` | `5da5c538e840d6f2fa533fdfcae214430613f7d1051ee52b98929bd9a6d46ffa` | 170,948,192 B |
| rlib | `court/frc4/cand6a09-target/release/libopenssl_rs.rlib` | `f92c9bb5b2cc6708d1701a88bd02d337effb3c2d9d7e899c0b6742e4a94f5b74` | 183,932,888 B |
| unstripped_dso | `court/frc4/cand6a09/candidate/libcrypto.so.3.unstripped` | `df5a82316969b705f701d403c2a2170a9538c47743f9b2e190c030fb5567ecf1` | 73,293,048 B |
| detached_dwarf | `court/frc4/cand6a09/candidate/libcrypto.so.3.debug` | `70780691a732f8d72896b4d2046da868a9a7013b81d74cb132f5324904b64c18` | 63,846,448 B |
| stripped_dso | `court/frc4/cand6a09/candidate/libcrypto.so.3.stripped` | `6054e5a7aad4bfbd2fa265758e6ebbb699ac927017396357032b7bd9368d385f` | 12,435,152 B |

GNU build-id `bc83b305351b8542dd86d7d2f7b7bdb879d97e8b` is identical in the unstripped, detached-DWARF and stripped forms.

## 5. Executable sections

| section | sha256 | stripped sha256 | identical |
|---|---|---|---|
| `.fini` | `66e6f54550612182b4ad78f30b140dd08318b968db3878de2db65fef87dc04d7` | `66e6f54550612182b4ad78f30b140dd08318b968db3878de2db65fef87dc04d7` | `True` |
| `.init` | `8ed74c341b152dad59c63b632e97f605ce77f14f67aa8f5128feaa23fa8fc9f3` | `8ed74c341b152dad59c63b632e97f605ce77f14f67aa8f5128feaa23fa8fc9f3` | `True` |
| `.plt` | `cf35f76c4e1b5a83a9ed83ec6b20e9b62643214486176b71b77489a137ca1347` | `cf35f76c4e1b5a83a9ed83ec6b20e9b62643214486176b71b77489a137ca1347` | `True` |
| `.plt.got` | `f0bd3eba4db26db295430717094373ea454e39d0046dbd09beb25da02ca11f5e` | `f0bd3eba4db26db295430717094373ea454e39d0046dbd09beb25da02ca11f5e` | `True` |
| `.text` | `616c5055fe5f66bb41ae653c07cc9af10de6e6c3e7b9e4827d0904bf832881c4` | `616c5055fe5f66bb41ae653c07cc9af10de6e6c3e7b9e4827d0904bf832881c4` | `True` |

Removed sections (exactly the debug set): `['.debug_abbrev', '.debug_aranges', '.debug_frame', '.debug_info', '.debug_line', '.debug_loc', '.debug_ranges', '.debug_str']`. Added: `[]`. Non-debug removed: `[]`.

## 6. Reproduction

- slot: `REPRODUCTION-6054e5a7.json`
- status: `IDENTICAL`
- second_build_out: `/work/court/frc4/cand6a09b/candidate`
- digests_match: `True`
- checks: `10`
- mismatches: `[]`

## 7. Cross-references

Predecessor receipts present at emission (retained; this receipt does not replace them):

- `evidence/frc4/CANDIDATE-1d3aac93.json`
- `evidence/frc4/CANDIDATE-2d546e10.json`
- `evidence/frc4/CANDIDATE-44ed26db.json`
- `evidence/frc4/CANDIDATE-6179ff38.json`
- `evidence/frc4/CANDIDATE-642d3e74.json`
- `evidence/frc4/CANDIDATE-8e48150a.json`
- `evidence/frc4/CANDIDATE-e44afcdb.json`

## 8. Retention

Content-addressed copies of this candidate are retained on the build host outside the package, following `evidence/frc3/dso/RETENTION.md`. The tracked shipped DSO `artifacts/phase2/install/lib/libcrypto.so.3` is not overwritten by this batch; replacing it is a deliberate promotion that updates every script naming it.

