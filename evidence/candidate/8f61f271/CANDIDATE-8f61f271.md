# FRC candidate `8f61f271` — machine-readable receipt

**This receipt was emitted by the build, not written afterwards.** `forensics/tools/frc_candidate_receipt.py`, invoked by `forensics/tools/frc_canonical_build.sh`, computed every field below from the artifacts it had just written. Machine record: `CANDIDATE-8f61f271.json`.

Derivation: every digest is the SHA-256 of the file bytes at the recorded path, computed by this build after the file was written; no expected value is read during emission (expected-value comparison is --reproduce-of).

```yaml
candidate:        stripped DSO sha256 8f61f271f14845b717dbff83a938e1d06c092022c7f139546e7e4425c881a89f
source commit:    f9c722d39aa20f97005835249cc83b04e051765e
source tree:      7e5cc48f9cf8fe65c5a4b83fd648341a5eed61cf
source root:      add89448205018d7ab0ec998e5d161ef41d63ed4963893c88afbe81a60cb52b7 (923 inputs)
cargo-index root: 9126251117836e0be4b26e48e6c292a16583ade7db85add03136b972608f1977 (31 inputs)
packaging root:   5c82e8e675db9e2fdc113ae7057f74360cb36fc72b963a8aa7547d0dde4fb958 (17 inputs)
manifest root:    7a1475234834c16ac3c6d4147006d2843a6af6b9962bc02022c82dfdb1acde2e
build-id:         bf7e87b45867af30ce151515e88cd6b005005892
split:            VERIFIED
reproduction:     IDENTICAL (slot REPRODUCTION-8f61f271.json)
```

## 1. Source identity

- commit `f9c722d39aa20f97005835249cc83b04e051765e`
- tree `7e5cc48f9cf8fe65c5a4b83fd648341a5eed61cf`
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
| `source` | `add89448205018d7ab0ec998e5d161ef41d63ed4963893c88afbe81a60cb52b7` | 923 | `—` |
| `cargo-index` | `9126251117836e0be4b26e48e6c292a16583ade7db85add03136b972608f1977` | 31 | `ce44d55b313b5fd7ddde862837654d16f1616f4df13eb201f99d11b30f51d4fe` |
| `packaging` | `5c82e8e675db9e2fdc113ae7057f74360cb36fc72b963a8aa7547d0dde4fb958` | 17 | `—` |

Manifest root (all three families): `7a1475234834c16ac3c6d4147006d2843a6af6b9962bc02022c82dfdb1acde2e`.

## 3. Toolchain and configuration

- profile `release`, debug `2`, incremental `false (cargo release default; CARGO_INCREMENTAL unset)`, overflow-checks `True`, panic `unwind (crate default)`
- features `[]`, dependencies `[]`, offline `True`
- remap `['/work=/build/src', '/work/court/freeze-f9c7/target-a=/build/target', '/work/court/freeze-f9c7/build-a/shell=/build/src']`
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
| implemented-surface used for the link | `89dc0f42c973dc7b11915069647cbc46fbf1e3e3047a4b543bbc386ecffcebcd` |

## 4. Artifacts (digests read from the bytes on disk)

| role | path | sha256 | size |
|---|---|---|---:|
| archive | `court/freeze-f9c7/target-a/release/libopenssl_rs.a` | `c8dca34714cbf1363bedf0fe41b4d2fa6a3207b1af98b27f7c5fe76906b7ba43` | 170,250,712 B |
| rlib | `court/freeze-f9c7/target-a/release/libopenssl_rs.rlib` | `d05c2d7509550dc7d9510fb1f50c1637871abacf727e1f7ee1ffc67ae858ca73` | 183,250,006 B |
| unstripped_dso | `court/freeze-f9c7/build-a/candidate/libcrypto.so.3.unstripped` | `c8349dde42fb4203e6a0894d04bdb93b6da73c5fcd3df1326557ff077cebd37f` | 72,898,864 B |
| detached_dwarf | `court/freeze-f9c7/build-a/candidate/libcrypto.so.3.debug` | `a77e2fffd74ff24a85ba713d035f909a86012adb34707e523957e716b58571db` | 63,255,656 B |
| stripped_dso | `court/freeze-f9c7/build-a/candidate/libcrypto.so.3.stripped` | `8f61f271f14845b717dbff83a938e1d06c092022c7f139546e7e4425c881a89f` | 12,642,768 B |
| libssl_unstripped_dso | `court/freeze-f9c7/build-a/candidate/libssl.so.3.unstripped` | `89618dfada34ef21ef1838289eb8ea3d997af8356f8330ca85dc287a0b7eb616` | 72,607,840 B |
| libssl_detached_dwarf | `court/freeze-f9c7/build-a/candidate/libssl.so.3.debug` | `7f13fc6e378b1837fd2c14cabd4be94c8ed10746bee98c280a736f56c52d9661` | 63,255,464 B |
| libssl_stripped_dso | `court/freeze-f9c7/build-a/candidate/libssl.so.3.stripped` | `2829b9f4a3104cf0dd8821a97bb58c4953863878ccaeb8b697c9d17fc5da3ad1` | 12,351,744 B |

GNU build-id `bf7e87b45867af30ce151515e88cd6b005005892` is identical in the unstripped, detached-DWARF and stripped forms.

### The distribution pair

`libcrypto.so.3` (`8f61f271f14845b717dbff83a938e1d06c092022c7f139546e7e4425c881a89f`) and `libssl.so.3` (`2829b9f4a3104cf0dd8821a97bb58c4953863878ccaeb8b697c9d17fc5da3ad1`) are produced by this one canonical build, from one source tree and one static archive. A consumer claim that names either digest must name both.

libssl build-id `96492a805fad986f417c548655706d3d485b2504`; split `VERIFIED`; non-debug sections removed `[]`.

## 5. Executable sections

| section | sha256 | stripped sha256 | identical |
|---|---|---|---|
| `.fini` | `66e6f54550612182b4ad78f30b140dd08318b968db3878de2db65fef87dc04d7` | `66e6f54550612182b4ad78f30b140dd08318b968db3878de2db65fef87dc04d7` | `True` |
| `.init` | `bf670d23885fecee82f243351f35b72eee0fc43119fe4fab54915763dc44ed94` | `bf670d23885fecee82f243351f35b72eee0fc43119fe4fab54915763dc44ed94` | `True` |
| `.plt` | `8c18678c8fc86ddcb00543343d7dae8c1a7da518222d3c150046c161460338a9` | `8c18678c8fc86ddcb00543343d7dae8c1a7da518222d3c150046c161460338a9` | `True` |
| `.plt.got` | `72e7e10017128ba0953a5b9971c15bd233008c64d939d23f5d055b3120d7fbbb` | `72e7e10017128ba0953a5b9971c15bd233008c64d939d23f5d055b3120d7fbbb` | `True` |
| `.text` | `c50aab3b14d6333b589a6400a264fc27debe1afa5fcdc380a2e50dab182ff9a5` | `c50aab3b14d6333b589a6400a264fc27debe1afa5fcdc380a2e50dab182ff9a5` | `True` |

Removed sections (exactly the debug set): `['.debug_abbrev', '.debug_aranges', '.debug_frame', '.debug_info', '.debug_line', '.debug_loc', '.debug_ranges', '.debug_str']`. Added: `[]`. Non-debug removed: `[]`.

## 6. Reproduction

- slot: `REPRODUCTION-8f61f271.json`
- status: `IDENTICAL`
- second_build_out: `/work/court/freeze-f9c7/build-b/candidate`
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

