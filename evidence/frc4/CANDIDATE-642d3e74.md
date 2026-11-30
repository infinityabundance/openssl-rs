# FRC candidate `642d3e74` — machine-readable receipt

**This receipt was emitted by the build, not written afterwards.** `forensics/tools/frc_candidate_receipt.py`, invoked by `forensics/tools/frc_canonical_build.sh`, computed every field below from the artifacts it had just written. Machine record: `CANDIDATE-642d3e74.json`.

Derivation: every digest is the SHA-256 of the file bytes at the recorded path, computed by this build after the file was written; no expected value is read during emission (expected-value comparison is --reproduce-of).

```yaml
candidate:        stripped DSO sha256 642d3e74955112149bf0a74eb6968a9f74106cf0242943c12133690e3098bb52
source commit:    df5952ee512fc09400c4b36dbc6ac386002cbd87
source tree:      6f1107c7432494054bd5dad83087209ff53ea05f
source root:      58c6d79ada3701b0054094a9a67ec40a446678b5e7bb3b784497cc311ce1301e (923 inputs)
cargo-index root: 9126251117836e0be4b26e48e6c292a16583ade7db85add03136b972608f1977 (31 inputs)
packaging root:   abd87c970649ecf47122419cd0bcdcc36d8e4ba1e43b192369b177b189946e1a (15 inputs)
manifest root:    4431f0128b2c9c0c26df3383ce3b7499f1fddc543805bc3403323f386efda2d8
build-id:         d4d2ffc5e70e2ee0fc6e7f4123c5ef84c9eabf35
split:            VERIFIED
reproduction:     IDENTICAL (slot REPRODUCTION-642d3e74.json)
```

## 1. Source identity

- commit `df5952ee512fc09400c4b36dbc6ac386002cbd87`
- tree `6f1107c7432494054bd5dad83087209ff53ea05f`
- working tree clean at build: `True`

## 2. The three input families

Derived by `build_identity.py` (source: cargo dep-info and build-script outputs; cargo-index: the vendored sparse-index metadata; packaging: the declared DSO packaging inputs and their import closure).

| family | root | inputs | tree root |
|---|---|---:|---|
| `source` | `58c6d79ada3701b0054094a9a67ec40a446678b5e7bb3b784497cc311ce1301e` | 923 | `—` |
| `cargo-index` | `9126251117836e0be4b26e48e6c292a16583ade7db85add03136b972608f1977` | 31 | `ce44d55b313b5fd7ddde862837654d16f1616f4df13eb201f99d11b30f51d4fe` |
| `packaging` | `abd87c970649ecf47122419cd0bcdcc36d8e4ba1e43b192369b177b189946e1a` | 15 | `—` |

Manifest root (all three families): `4431f0128b2c9c0c26df3383ce3b7499f1fddc543805bc3403323f386efda2d8`.

## 3. Toolchain and configuration

- profile `release`, debug `2`, incremental `false (cargo release default; CARGO_INCREMENTAL unset)`, overflow-checks `True`, panic `unwind (crate default)`
- features `[]`, dependencies `[]`, offline `True`
- remap `['/work=/build/src', '/work/court/frc4/canddf59-target=/build/target', '/work/court/frc4/canddf59/shell=/build/src']`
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
| implemented-surface used for the link | `7441444b11cf1f60e6aaddd89cff7e699e91ecb5a46f0a817c89f1d1788957de` |

## 4. Artifacts (digests read from the bytes on disk)

| role | path | sha256 | size |
|---|---|---|---:|
| archive | `court/frc4/canddf59-target/release/libopenssl_rs.a` | `1429d2280508b84d2275f0c9177ce502d65e62abc25cfc4b4bca6149af3cb506` | 170,687,008 B |
| rlib | `court/frc4/canddf59-target/release/libopenssl_rs.rlib` | `9233c82737626cfd0b7fa8f9a0715dda7a04058839010a01ff1dc93aaaebcaae` | 183,666,982 B |
| unstripped_dso | `court/frc4/canddf59/candidate/libcrypto.so.3.unstripped` | `68e753eeaf68a9d53e7c31b231fb637f6a429475464ac864ad3815bb2c8aaf14` | 73,154,584 B |
| detached_dwarf | `court/frc4/canddf59/candidate/libcrypto.so.3.debug` | `3f10ce9f29dd830042602464d2d8cf79201b20392f62027a3c245e20012fa63c` | 63,712,064 B |
| stripped_dso | `court/frc4/canddf59/candidate/libcrypto.so.3.stripped` | `642d3e74955112149bf0a74eb6968a9f74106cf0242943c12133690e3098bb52` | 12,435,784 B |

GNU build-id `d4d2ffc5e70e2ee0fc6e7f4123c5ef84c9eabf35` is identical in the unstripped, detached-DWARF and stripped forms.

## 5. Executable sections

| section | sha256 | stripped sha256 | identical |
|---|---|---|---|
| `.fini` | `66e6f54550612182b4ad78f30b140dd08318b968db3878de2db65fef87dc04d7` | `66e6f54550612182b4ad78f30b140dd08318b968db3878de2db65fef87dc04d7` | `True` |
| `.init` | `8ed74c341b152dad59c63b632e97f605ce77f14f67aa8f5128feaa23fa8fc9f3` | `8ed74c341b152dad59c63b632e97f605ce77f14f67aa8f5128feaa23fa8fc9f3` | `True` |
| `.plt` | `cf35f76c4e1b5a83a9ed83ec6b20e9b62643214486176b71b77489a137ca1347` | `cf35f76c4e1b5a83a9ed83ec6b20e9b62643214486176b71b77489a137ca1347` | `True` |
| `.plt.got` | `b3f57237cfdacefd19cd43220e93ae30f569327804ff0fce354f22a5efb856a0` | `b3f57237cfdacefd19cd43220e93ae30f569327804ff0fce354f22a5efb856a0` | `True` |
| `.text` | `18c4d1f8d2a5d71bbb903b5427e0c399025ff5521e7d7b1eee14ff2b29c88f94` | `18c4d1f8d2a5d71bbb903b5427e0c399025ff5521e7d7b1eee14ff2b29c88f94` | `True` |

Removed sections (exactly the debug set): `['.debug_abbrev', '.debug_aranges', '.debug_frame', '.debug_info', '.debug_line', '.debug_loc', '.debug_ranges', '.debug_str']`. Added: `[]`. Non-debug removed: `[]`.

## 6. Reproduction

- slot: `REPRODUCTION-642d3e74.json`
- status: `IDENTICAL`
- second_build_out: `/work/court/frc4/canddf59b/candidate`
- digests_match: `True`
- checks: `10`
- mismatches: `[]`

## 7. Cross-references

Predecessor receipts present at emission (retained; this receipt does not replace them):

- `evidence/frc4/CANDIDATE-1d3aac93.json`
- `evidence/frc4/CANDIDATE-2d546e10.json`
- `evidence/frc4/CANDIDATE-44ed26db.json`
- `evidence/frc4/CANDIDATE-6179ff38.json`
- `evidence/frc4/CANDIDATE-8e48150a.json`
- `evidence/frc4/CANDIDATE-e44afcdb.json`

## 8. Retention

Content-addressed copies of this candidate are retained on the build host outside the package, following `evidence/frc3/dso/RETENTION.md`. The tracked shipped DSO `artifacts/phase2/install/lib/libcrypto.so.3` is not overwritten by this batch; replacing it is a deliberate promotion that updates every script naming it.

