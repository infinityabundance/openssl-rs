# FRC candidate `2ec587d7` — machine-readable receipt

**This receipt was emitted by the build, not written afterwards.** `forensics/tools/frc_candidate_receipt.py`, invoked by `forensics/tools/frc_canonical_build.sh`, computed every field below from the artifacts it had just written. Machine record: `CANDIDATE-2ec587d7.json`.

Derivation: every digest is the SHA-256 of the file bytes at the recorded path, computed by this build after the file was written; no expected value is read during emission (expected-value comparison is --reproduce-of).

```yaml
candidate:        stripped DSO sha256 2ec587d7bfe3441322e9bb29604b802c562d640ebb741619e4cf272d38a933bb
source commit:    d6b0c395cc348a3d1f9cc9a8cc252d04825d78ac
source tree:      f6cf959b7db1307ed4af89086adff6ff6bcba14a
source root:      24857a21b5e47d75a0ad315d6c40466a49a1f143a190dd2f9b1ac1c7a1bb8430 (923 inputs)
cargo-index root: 9126251117836e0be4b26e48e6c292a16583ade7db85add03136b972608f1977 (31 inputs)
packaging root:   5c82e8e675db9e2fdc113ae7057f74360cb36fc72b963a8aa7547d0dde4fb958 (17 inputs)
manifest root:    acd466ca06b9ab7c78f334083feaa22b32fd66ceb73ceaea9aa352a975989d7e
build-id:         9ec9249d7f40ba2a7e6491cc8489e16964759aa0
split:            VERIFIED
reproduction:     IDENTICAL (slot REPRODUCTION-2ec587d7.json)
```

## 1. Source identity

- commit `d6b0c395cc348a3d1f9cc9a8cc252d04825d78ac`
- tree `f6cf959b7db1307ed4af89086adff6ff6bcba14a`
- working tree clean at build: `False`
- `git status --porcelain` at build:

```
M evidence/frc4/split_strip.py
 M forensics/repro/PACKAGING-INPUTS.json
 M forensics/tools/frc_candidate_receipt.py
 M forensics/tools/frc_canonical_build.sh
 M forensics/tools/phase2_shell.py
?? evidence/frc4/CANDIDATE-2ec587d7.json
?? evidence/frc4/CANDIDATE-2ec587d7.md
?? evidence/frc4/MEASUREMENTS-2ec587d7.json
?? evidence/frc4/PROMOTION-ADJUDICATION-2ec587d7.md
?? evidence/frc4/REPRODUCTION-2ec587d7-NOTE.md
?? evidence/frc4/REPRODUCTION-2ec587d7-libssl.json
?? evidence/frc4/REPRODUCTION-2ec587d7.json
?? evidence/frc4/RESOURCES-2ec587d7.json
?? evidence/frc4/SEAM-SCAN-2ec587d7.json
?? evidence/frc4/branch-audit-2ec587d7/
?? evidence/frc4/l7-2ec587d7/
```

## 2. The three input families

Derived by `build_identity.py` (source: cargo dep-info and build-script outputs; cargo-index: the vendored sparse-index metadata; packaging: the declared DSO packaging inputs and their import closure).

| family | root | inputs | tree root |
|---|---|---:|---|
| `source` | `24857a21b5e47d75a0ad315d6c40466a49a1f143a190dd2f9b1ac1c7a1bb8430` | 923 | `—` |
| `cargo-index` | `9126251117836e0be4b26e48e6c292a16583ade7db85add03136b972608f1977` | 31 | `ce44d55b313b5fd7ddde862837654d16f1616f4df13eb201f99d11b30f51d4fe` |
| `packaging` | `5c82e8e675db9e2fdc113ae7057f74360cb36fc72b963a8aa7547d0dde4fb958` | 17 | `—` |

Manifest root (all three families): `acd466ca06b9ab7c78f334083feaa22b32fd66ceb73ceaea9aa352a975989d7e`.

## 3. Toolchain and configuration

- profile `release`, debug `2`, incremental `false (cargo release default; CARGO_INCREMENTAL unset)`, overflow-checks `True`, panic `unwind (crate default)`
- features `[]`, dependencies `[]`, offline `True`
- remap `['/work/court/frc4/pair-src=/build/src', '/work/court/frc4/pair-src/court/frc4/pair-a-target=/build/target', '/work/court/frc4/pair-src/court/frc4/pair-a/shell=/build/src']`
- `SOURCE_DATE_EPOCH=1609459200`, `CARGO_BUILD_JOBS=4`

| tool | version |
|---|---|
| `rustc` | `rustc 1.98.1 (48a229cea 2026-09-01)` |
| `cargo` | `cargo 1.98.1 (797e8a9bc 2026-08-05)` |
| `cc` | `cc (Debian 12.2.0-14+deb12u1) 12.2.0` |
| `ld` | `GNU ld (GNU Binutils for Debian) 2.40` |

| wrapper | sha256 | content |
|---|---|---|
| `cc` | `be001b3e001484f3c1e0a8cbaf2f2f0421417c46b514a3a79844daa6a8ccc581` | `#!/bin/sh
exec cc -ffile-prefix-map=/work/court/frc4/pair-src=/build/src "$@"` |
| `ar` | `8700355bb8af3732c93659e859f8c70de30d745bbfbcbb3e8fe619fdaca0d14c` | `#!/bin/sh
op=$1; shift; exec ar "${op}D" "$@"` |

| packaging tool | sha256 |
|---|---|
| `phase2_shell` | `25678eee6cc2ba2e04ccd460511d309df34a2e3ce38710e7534c45ded54830d8` |
| `implemented_surface` | `f5df950e8f08b14777ef427e5ee5cca07e54880fd0599d17c9adb15e2d87401a` |
| `split_strip` | `e9443c872c0f290b3d5c56205468e1141a196c06709bf578673e64ebfaded6d9` |
| `build_identity` | `a053375ef076e41f1fb94af2579ec680fec67ef026bed280c4ff3590f41df07b` |
| version script | `75fb6eff05e5cf7677f46f03fb8ed6e7bbaa24a96f1e20702f74c524e1b51275` |
| implemented-surface used for the link | `f6c2592c0eb39b56dbe8f1481f78e2e3638f122c432c2b7779c4ff9a7f7fc96d` |

## 4. Artifacts (digests read from the bytes on disk)

| role | path | sha256 | size |
|---|---|---|---:|
| archive | `court/frc4/pair-a-target/release/libopenssl_rs.a` | `eea3c464ddb1ae543c7433ded81e1241f01d515de7f0a0910afd4843a4143d70` | 170,890,794 B |
| rlib | `court/frc4/pair-a-target/release/libopenssl_rs.rlib` | `8c4251c8dd8e5a243bc6727017f96fee8c6b61eaa45b0bb373d6bd13b750a39f` | 183,876,578 B |
| unstripped_dso | `court/frc4/pair-a/candidate/libcrypto.so.3.unstripped` | `4af90245311f17a3206d80cb8d8baaf017e592ed327117c6e68880502945c0c6` | 73,255,816 B |
| detached_dwarf | `court/frc4/pair-a/candidate/libcrypto.so.3.debug` | `b3e3a28ec0071b9d4423b165858d70b1cf245f56601e81732f12855ca6b5f77a` | 63,813,304 B |
| stripped_dso | `court/frc4/pair-a/candidate/libcrypto.so.3.stripped` | `2ec587d7bfe3441322e9bb29604b802c562d640ebb741619e4cf272d38a933bb` | 12,421,144 B |
| libssl_unstripped_dso | `court/frc4/pair-a/candidate/libssl.so.3.unstripped` | `1b0b05c9608ee75b57ea2ba932ef066a88968e1f1fd36f71ab925f46211aebf3` | 72,968,888 B |
| libssl_detached_dwarf | `court/frc4/pair-a/candidate/libssl.so.3.debug` | `f0ca1e62abe483368130140352990bde5a13dc43dd6f63ecf0a5ce6c3dab44bb` | 63,813,112 B |
| libssl_stripped_dso | `court/frc4/pair-a/candidate/libssl.so.3.stripped` | `adc238f399dae2c191f40f87c1fb6e88b564166ca2220a0c4233cacf873028ac` | 12,134,216 B |

GNU build-id `9ec9249d7f40ba2a7e6491cc8489e16964759aa0` is identical in the unstripped, detached-DWARF and stripped forms.

### The distribution pair

`libcrypto.so.3` (`2ec587d7bfe3441322e9bb29604b802c562d640ebb741619e4cf272d38a933bb`) and `libssl.so.3` (`adc238f399dae2c191f40f87c1fb6e88b564166ca2220a0c4233cacf873028ac`) are produced by this one canonical build, from one source tree and one static archive. A consumer claim that names either digest must name both.

libssl build-id `9d99245edb5d200b3e9224b4dc03a04e677bc673`; split `VERIFIED`; non-debug sections removed `[]`.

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
- second_build_out: `/work/court/frc4/pair-src/court/frc4/pair-b/candidate`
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

Content-addressed copies of this candidate pair are retained on the build host outside the package, following `evidence/frc3/dso/RETENTION.md`. `libcrypto.so.3` and `libssl.so.3` are one pair: retaining or citing one without the other is not a candidate identity. The tracked shipped DSOs `artifacts/phase2/install/lib/{libcrypto,libssl}.so.3` are not overwritten by this batch; replacing them is a deliberate promotion that updates every script naming them.

