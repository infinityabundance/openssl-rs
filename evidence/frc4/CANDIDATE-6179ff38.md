# FRC candidate `6179ff38` — machine-readable receipt

**This receipt was emitted by the build, not written afterwards.** `forensics/tools/frc_candidate_receipt.py`, invoked by `forensics/tools/frc_canonical_build.sh`, computed every field below from the artifacts it had just written. Machine record: `CANDIDATE-6179ff38.json`.

Derivation: every digest is the SHA-256 of the file bytes at the recorded path, computed by this build after the file was written; no expected value is read during emission (expected-value comparison is --reproduce-of).

```yaml
candidate:        stripped DSO sha256 6179ff3803fbca7854e7fe5d25f3a1c5ee7cd91d1c272634a3c35eb68c95ad41
source commit:    2046885963367dd1a3b22a23188c03f95e257803
source tree:      2602ce5e1e4c72ef68ddf3d468328e5b1e45ab5f
source root:      c3bafbc77bcbf74b67a1c703fc01a8eec588225a82edaf7f609926cfc548ce4d (923 inputs)
cargo-index root: 9126251117836e0be4b26e48e6c292a16583ade7db85add03136b972608f1977 (31 inputs)
packaging root:   abd87c970649ecf47122419cd0bcdcc36d8e4ba1e43b192369b177b189946e1a (15 inputs)
manifest root:    ecbf577069669196c64b30e03db5d90ae5adebb738368537f7dcdcb35deee81c
build-id:         4780399939974da7df8ab5db9b50f7c5cd2a5261
split:            VERIFIED
reproduction:     IDENTICAL (slot REPRODUCTION-6179ff38.json)
```

## 1. Source identity

- commit `2046885963367dd1a3b22a23188c03f95e257803`
- tree `2602ce5e1e4c72ef68ddf3d468328e5b1e45ab5f`
- working tree clean at build: `False`
- `git status --porcelain` at build:

```
?? forensics/tools/frc_candidate_receipt.py
?? forensics/tools/frc_canonical_build.sh
```

## 2. The three input families

Derived by `build_identity.py` (source: cargo dep-info and build-script outputs; cargo-index: the vendored sparse-index metadata; packaging: the declared DSO packaging inputs and their import closure).

| family | root | inputs | tree root |
|---|---|---:|---|
| `source` | `c3bafbc77bcbf74b67a1c703fc01a8eec588225a82edaf7f609926cfc548ce4d` | 923 | `—` |
| `cargo-index` | `9126251117836e0be4b26e48e6c292a16583ade7db85add03136b972608f1977` | 31 | `ce44d55b313b5fd7ddde862837654d16f1616f4df13eb201f99d11b30f51d4fe` |
| `packaging` | `abd87c970649ecf47122419cd0bcdcc36d8e4ba1e43b192369b177b189946e1a` | 15 | `—` |

Manifest root (all three families): `ecbf577069669196c64b30e03db5d90ae5adebb738368537f7dcdcb35deee81c`.

## 3. Toolchain and configuration

- profile `release`, debug `2`, incremental `false (cargo release default; CARGO_INCREMENTAL unset)`, overflow-checks `True`, panic `unwind (crate default)`
- features `[]`, dependencies `[]`, offline `True`
- remap `['/work=/build/src', '/work/court/frc4/cand2046-target=/build/target', '/work/court/frc4/cand2046/shell=/build/src']`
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
| implemented-surface used for the link | `87dbc4d8426f85cd9c62d84c211b6aa4d897436555cb1a738686134ff32eaebd` |

## 4. Artifacts (digests read from the bytes on disk)

| role | path | sha256 | size |
|---|---|---|---:|
| archive | `court/frc4/cand2046-target/release/libopenssl_rs.a` | `22ecdb0699eed4cea425443ce74a9ebd5fd8cd4fed25144d37fb936e61876220` | 170,681,908 B |
| rlib | `court/frc4/cand2046-target/release/libopenssl_rs.rlib` | `f193d84fad5c6ff3b62d16ee07899fcbd712e2fb154e3708454af1185b7b7e46` | 183,661,436 B |
| unstripped_dso | `court/frc4/cand2046/candidate/libcrypto.so.3.unstripped` | `b08afe659f3768f060ab79ad4d9a96edf14417ea9c8ac56be2f9a6d8827c8246` | 73,167,512 B |
| detached_dwarf | `court/frc4/cand2046/candidate/libcrypto.so.3.debug` | `6e05b2b912bd247a915493698e173a38e072510f8bb033476da1cc8b1b7baad0` | 63,720,896 B |
| stripped_dso | `court/frc4/cand2046/candidate/libcrypto.so.3.stripped` | `6179ff3803fbca7854e7fe5d25f3a1c5ee7cd91d1c272634a3c35eb68c95ad41` | 12,442,888 B |

GNU build-id `4780399939974da7df8ab5db9b50f7c5cd2a5261` is identical in the unstripped, detached-DWARF and stripped forms.

## 5. Executable sections

| section | sha256 | stripped sha256 | identical |
|---|---|---|---|
| `.fini` | `66e6f54550612182b4ad78f30b140dd08318b968db3878de2db65fef87dc04d7` | `66e6f54550612182b4ad78f30b140dd08318b968db3878de2db65fef87dc04d7` | `True` |
| `.init` | `aa596b8af077670dfa9772c2e8a45a1e5e6e9e7ff0603b5ed1f1a115288457c5` | `aa596b8af077670dfa9772c2e8a45a1e5e6e9e7ff0603b5ed1f1a115288457c5` | `True` |
| `.plt` | `cf35f76c4e1b5a83a9ed83ec6b20e9b62643214486176b71b77489a137ca1347` | `cf35f76c4e1b5a83a9ed83ec6b20e9b62643214486176b71b77489a137ca1347` | `True` |
| `.plt.got` | `e6a1bec911b17ba0f87e24a76d31d5425d36eeeb86d486af9ea96007ae1801d0` | `e6a1bec911b17ba0f87e24a76d31d5425d36eeeb86d486af9ea96007ae1801d0` | `True` |
| `.text` | `a91745054bfbb5f621cb4735f42ec5cd9308746a752be68ac50ce04972bc9ab7` | `a91745054bfbb5f621cb4735f42ec5cd9308746a752be68ac50ce04972bc9ab7` | `True` |

Removed sections (exactly the debug set): `['.debug_abbrev', '.debug_aranges', '.debug_frame', '.debug_info', '.debug_line', '.debug_loc', '.debug_ranges', '.debug_str']`. Added: `[]`. Non-debug removed: `[]`.

## 6. Reproduction

- slot: `REPRODUCTION-6179ff38.json`
- status: `IDENTICAL`
- second_build_out: `/work/court/frc4/cand2046d/candidate`
- digests_match: `True`
- checks: `10`
- mismatches: `[]`

## 7. Cross-references

Predecessor receipts present at emission (retained; this receipt does not replace them):

- `evidence/frc4/CANDIDATE-1d3aac93.json`
- `evidence/frc4/CANDIDATE-2d546e10.json`
- `evidence/frc4/CANDIDATE-44ed26db.json`
- `evidence/frc4/CANDIDATE-8e48150a.json`
- `evidence/frc4/CANDIDATE-e44afcdb.json`

## 8. Retention

Content-addressed copies of this candidate are retained on the build host outside the package, following `evidence/frc3/dso/RETENTION.md`. The tracked shipped DSO `artifacts/phase2/install/lib/libcrypto.so.3` is not overwritten by this batch; replacing it is a deliberate promotion that updates every script naming it.

