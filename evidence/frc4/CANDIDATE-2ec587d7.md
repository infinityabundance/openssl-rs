# FRC candidate `2ec587d7` — machine-readable receipt

**This receipt was emitted by the build, not written afterwards.** `forensics/tools/frc_candidate_receipt.py`, invoked by `forensics/tools/frc_canonical_build.sh`, computed every field below from the artifacts it had just written. Machine record: `CANDIDATE-2ec587d7.json`.

Derivation: every digest is the SHA-256 of the file bytes at the recorded path, computed by this build after the file was written; no expected value is read during emission (expected-value comparison is --reproduce-of).

```yaml
candidate:        stripped DSO sha256 2ec587d7bfe3441322e9bb29604b802c562d640ebb741619e4cf272d38a933bb
source commit:    d6b0c395cc348a3d1f9cc9a8cc252d04825d78ac
source tree:      f6cf959b7db1307ed4af89086adff6ff6bcba14a
source root:      24857a21b5e47d75a0ad315d6c40466a49a1f143a190dd2f9b1ac1c7a1bb8430 (923 inputs)
cargo-index root: 9126251117836e0be4b26e48e6c292a16583ade7db85add03136b972608f1977 (31 inputs)
packaging root:   abd87c970649ecf47122419cd0bcdcc36d8e4ba1e43b192369b177b189946e1a (15 inputs)
manifest root:    7e9228d29a2755130df6f619ae76a8e42e38372055123bace8e4a35ed161462f
build-id:         9ec9249d7f40ba2a7e6491cc8489e16964759aa0
split:            VERIFIED
reproduction:     IDENTICAL (slot REPRODUCTION-2ec587d7.json)
```

## 1. Source identity

- commit `d6b0c395cc348a3d1f9cc9a8cc252d04825d78ac`
- tree `f6cf959b7db1307ed4af89086adff6ff6bcba14a`
- working tree clean at build: `True`

## 2. The three input families

Derived by `build_identity.py` (source: cargo dep-info and build-script outputs; cargo-index: the vendored sparse-index metadata; packaging: the declared DSO packaging inputs and their import closure).

| family | root | inputs | tree root |
|---|---|---:|---|
| `source` | `24857a21b5e47d75a0ad315d6c40466a49a1f143a190dd2f9b1ac1c7a1bb8430` | 923 | `—` |
| `cargo-index` | `9126251117836e0be4b26e48e6c292a16583ade7db85add03136b972608f1977` | 31 | `ce44d55b313b5fd7ddde862837654d16f1616f4df13eb201f99d11b30f51d4fe` |
| `packaging` | `abd87c970649ecf47122419cd0bcdcc36d8e4ba1e43b192369b177b189946e1a` | 15 | `—` |

Manifest root (all three families): `7e9228d29a2755130df6f619ae76a8e42e38372055123bace8e4a35ed161462f`.

## 3. Toolchain and configuration

- profile `release`, debug `2`, incremental `false (cargo release default; CARGO_INCREMENTAL unset)`, overflow-checks `True`, panic `unwind (crate default)`
- features `[]`, dependencies `[]`, offline `True`
- remap `['/work=/build/src', '/work/court/frc4/u1d6b0-target=/build/target', '/work/court/frc4/u1d6b0/shell=/build/src']`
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
| implemented-surface used for the link | `71f6c554c0e0dd400ab288ff4f612c4dcc8fcf70cf306d4b1d82abaef39a44f0` |

## 4. Artifacts (digests read from the bytes on disk)

| role | path | sha256 | size |
|---|---|---|---:|
| archive | `court/frc4/u1d6b0-target/release/libopenssl_rs.a` | `eea3c464ddb1ae543c7433ded81e1241f01d515de7f0a0910afd4843a4143d70` | 170,890,794 B |
| rlib | `court/frc4/u1d6b0-target/release/libopenssl_rs.rlib` | `8c4251c8dd8e5a243bc6727017f96fee8c6b61eaa45b0bb373d6bd13b750a39f` | 183,876,578 B |
| unstripped_dso | `court/frc4/u1d6b0/candidate/libcrypto.so.3.unstripped` | `4af90245311f17a3206d80cb8d8baaf017e592ed327117c6e68880502945c0c6` | 73,255,816 B |
| detached_dwarf | `court/frc4/u1d6b0/candidate/libcrypto.so.3.debug` | `b3e3a28ec0071b9d4423b165858d70b1cf245f56601e81732f12855ca6b5f77a` | 63,813,304 B |
| stripped_dso | `court/frc4/u1d6b0/candidate/libcrypto.so.3.stripped` | `2ec587d7bfe3441322e9bb29604b802c562d640ebb741619e4cf272d38a933bb` | 12,421,144 B |

GNU build-id `9ec9249d7f40ba2a7e6491cc8489e16964759aa0` is identical in the unstripped, detached-DWARF and stripped forms.

## 5. Executable sections

| section | sha256 | stripped sha256 | identical |
|---|---|---|---|
| `.fini` | `66e6f54550612182b4ad78f30b140dd08318b968db3878de2db65fef87dc04d7` | `66e6f54550612182b4ad78f30b140dd08318b968db3878de2db65fef87dc04d7` | `True` |
| `.init` | `8ed74c341b152dad59c63b632e97f605ce77f14f67aa8f5128feaa23fa8fc9f3` | `8ed74c341b152dad59c63b632e97f605ce77f14f67aa8f5128feaa23fa8fc9f3` | `True` |
| `.plt` | `cf35f76c4e1b5a83a9ed83ec6b20e9b62643214486176b71b77489a137ca1347` | `cf35f76c4e1b5a83a9ed83ec6b20e9b62643214486176b71b77489a137ca1347` | `True` |
| `.plt.got` | `1af0c9311473277b01b4189d7a62451f626d5791e76baf76ff01ee5eca672db9` | `1af0c9311473277b01b4189d7a62451f626d5791e76baf76ff01ee5eca672db9` | `True` |
| `.text` | `6c8276658ec16fd008e48fc92d694a1a138dffba3289130f38873066cb2aebab` | `6c8276658ec16fd008e48fc92d694a1a138dffba3289130f38873066cb2aebab` | `True` |

Removed sections (exactly the debug set): `['.debug_abbrev', '.debug_aranges', '.debug_frame', '.debug_info', '.debug_line', '.debug_loc', '.debug_ranges', '.debug_str']`. Added: `[]`. Non-debug removed: `[]`.

## 6. Reproduction

- slot: `REPRODUCTION-2ec587d7.json`
- status: `IDENTICAL`
- second_build_out: `/work/court/frc4/u1d6b0c/candidate`
- digests_match: `True`
- checks: `10`
- mismatches: `[]`

## 7. Cross-references

Predecessor receipts present at emission (retained; this receipt does not replace them):

- `evidence/frc4/CANDIDATE-1d3aac93.json`
- `evidence/frc4/CANDIDATE-2d546e10.json`
- `evidence/frc4/CANDIDATE-44ed26db.json`
- `evidence/frc4/CANDIDATE-6054e5a7.json`
- `evidence/frc4/CANDIDATE-6179ff38.json`
- `evidence/frc4/CANDIDATE-642d3e74.json`
- `evidence/frc4/CANDIDATE-8e48150a.json`
- `evidence/frc4/CANDIDATE-e44afcdb.json`

## 8. Retention

Content-addressed copies of this candidate are retained on the build host outside the package, following `evidence/frc3/dso/RETENTION.md`. The tracked shipped DSO `artifacts/phase2/install/lib/libcrypto.so.3` is not overwritten by this batch; replacing it is a deliberate promotion that updates every script naming it.

