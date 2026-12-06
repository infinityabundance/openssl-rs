# FRC candidate `aa4f64f9` — machine-readable receipt

**This receipt was emitted by the build, not written afterwards.** `forensics/tools/frc_candidate_receipt.py`, invoked by `forensics/tools/frc_canonical_build.sh`, computed every field below from the artifacts it had just written. Machine record: `CANDIDATE-aa4f64f9.json`.

Derivation: every digest is the SHA-256 of the file bytes at the recorded path, computed by this build after the file was written; no expected value is read during emission (expected-value comparison is --reproduce-of).

```yaml
candidate:        stripped DSO sha256 aa4f64f9dd55972eb1484b8d37842b819b6e33b77c0ec9d25c1a93b59e8d9455
source commit:    9e5b7df634b8bc76facfaa19e0a3ceffc93ad7b4
source tree:      78ac38d1a18d3fab15184e2fa023c70901a45ab9
source root:      2f939b545cbbec8909a4d75c17aa1848374abc5576df3811aadf6583d6e754e1 (923 inputs)
cargo-index root: 9126251117836e0be4b26e48e6c292a16583ade7db85add03136b972608f1977 (31 inputs)
packaging root:   c56adde3f6bf6aa60cf1f995a24c742237e6c558577e33805c0d846d1282fa06 (17 inputs)
manifest root:    136868003a76d2e0b0c3881d117d181a749b1d73dbfe43d83559f5fb7a81fb50
build-id:         7e285b704f387b644d3b4bcdb45d4e1d2bd8f9d6
split:            VERIFIED
reproduction:     AWAITING_SECOND_BUILD (slot REPRODUCTION-aa4f64f9.json)
```

## 1. Source identity

- commit `9e5b7df634b8bc76facfaa19e0a3ceffc93ad7b4`
- tree `78ac38d1a18d3fab15184e2fa023c70901a45ab9`
- working tree clean at build: `False`
- `git status --porcelain` at build:

```
?? .phase25-miri-sysroot
?? artifacts/install-3ddeb977cdf80d62-64f3447a0a303a41/
?? artifacts/install-64e8a439-99d2b637/
?? artifacts/install-b240aa41-b3968391/
?? evidence/build-window-2026-12-02/gate-out/
?? forensics/reference/mldsa_sig_ref.py
?? forensics/reference/vectors/
```

## 2. The three input families

Derived by `build_identity.py` (source: cargo dep-info and build-script outputs; cargo-index: the vendored sparse-index metadata; packaging: the declared DSO packaging inputs and their import closure).

| family | root | inputs | tree root |
|---|---|---:|---|
| `source` | `2f939b545cbbec8909a4d75c17aa1848374abc5576df3811aadf6583d6e754e1` | 923 | `—` |
| `cargo-index` | `9126251117836e0be4b26e48e6c292a16583ade7db85add03136b972608f1977` | 31 | `ce44d55b313b5fd7ddde862837654d16f1616f4df13eb201f99d11b30f51d4fe` |
| `packaging` | `c56adde3f6bf6aa60cf1f995a24c742237e6c558577e33805c0d846d1282fa06` | 17 | `—` |

Manifest root (all three families): `136868003a76d2e0b0c3881d117d181a749b1d73dbfe43d83559f5fb7a81fb50`.

## 3. Toolchain and configuration

- profile `release`, debug `2`, incremental `false (cargo release default; CARGO_INCREMENTAL unset)`, overflow-checks `True`, panic `unwind (crate default)`
- features `[]`, dependencies `[]`, offline `True`
- remap `['/work=/build/src', '/work/court/frc4/bw-mlkem-target=/build/target', '/work/court/frc4/bw-mlkem/shell=/build/src']`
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
| implemented-surface used for the link | `165d0c3686280cbe4853030c153855a0a4be09e3a7a670423f55e14163f64288` |

## 4. Artifacts (digests read from the bytes on disk)

| role | path | sha256 | size |
|---|---|---|---:|
| archive | `court/frc4/bw-mlkem-target/release/libopenssl_rs.a` | `5c2aa6983ae60d6bf2741823b56459d0b129cf9ed23b4eccaeedb227e1a48b4e` | 164,301,580 B |
| rlib | `court/frc4/bw-mlkem-target/release/libopenssl_rs.rlib` | `596aa1adb8678351098724817382b488660848b64207302f1b0d966da0cc56fb` | 177,326,586 B |
| unstripped_dso | `court/frc4/bw-mlkem/candidate/libcrypto.so.3.unstripped` | `88b43671198fddc35d69797d3923dad4bd00c978a79a38f06c81d444bade815e` | 70,432,528 B |
| detached_dwarf | `court/frc4/bw-mlkem/candidate/libcrypto.so.3.debug` | `9765699ab65a62a83060145bcf3bc06e54fbc88de9fe8d21ade473821b69e3e6` | 61,018,680 B |
| stripped_dso | `court/frc4/bw-mlkem/candidate/libcrypto.so.3.stripped` | `aa4f64f9dd55972eb1484b8d37842b819b6e33b77c0ec9d25c1a93b59e8d9455` | 12,420,104 B |
| libssl_unstripped_dso | `court/frc4/bw-mlkem/candidate/libssl.so.3.unstripped` | `cbdc5b268623f1b576adb822a9a79e9e9c2393a78cae125e2b12441f96104cec` | 70,141,504 B |
| libssl_detached_dwarf | `court/frc4/bw-mlkem/candidate/libssl.so.3.debug` | `c7c5dbe949f44172993f00bba1486ef399f352ae18a852d97e3d92dba3d3379d` | 61,018,488 B |
| libssl_stripped_dso | `court/frc4/bw-mlkem/candidate/libssl.so.3.stripped` | `9c4e4e2faaad809b54550314a28015ffa848aeec4e13e0fdfba96ae953ed1b0c` | 12,129,088 B |

GNU build-id `7e285b704f387b644d3b4bcdb45d4e1d2bd8f9d6` is identical in the unstripped, detached-DWARF and stripped forms.

### The distribution pair

`libcrypto.so.3` (`aa4f64f9dd55972eb1484b8d37842b819b6e33b77c0ec9d25c1a93b59e8d9455`) and `libssl.so.3` (`9c4e4e2faaad809b54550314a28015ffa848aeec4e13e0fdfba96ae953ed1b0c`) are produced by this one canonical build, from one source tree and one static archive. A consumer claim that names either digest must name both.

libssl build-id `e8a42f71e5b9332f6ee9f4371158ab85be4154a6`; split `VERIFIED`; non-debug sections removed `[]`.

## 5. Executable sections

| section | sha256 | stripped sha256 | identical |
|---|---|---|---|
| `.fini` | `66e6f54550612182b4ad78f30b140dd08318b968db3878de2db65fef87dc04d7` | `66e6f54550612182b4ad78f30b140dd08318b968db3878de2db65fef87dc04d7` | `True` |
| `.init` | `711e1f78867e8d9776ba1014e9a1a35d2834fca9574a24bb6c7db6576b57debb` | `711e1f78867e8d9776ba1014e9a1a35d2834fca9574a24bb6c7db6576b57debb` | `True` |
| `.plt` | `b180ea6b888a499a8604a0b6cbd568c08fe2a57cc571a7e2234beda17df07a4a` | `b180ea6b888a499a8604a0b6cbd568c08fe2a57cc571a7e2234beda17df07a4a` | `True` |
| `.plt.got` | `1059816bec5d40af82d6cbcb7cb8762616b422aac9b521ef0f81bc14707e958d` | `1059816bec5d40af82d6cbcb7cb8762616b422aac9b521ef0f81bc14707e958d` | `True` |
| `.text` | `37624b42d13d9430984c189236ad4d5df28462d05dc6c5bbf74f24311d9a21fc` | `37624b42d13d9430984c189236ad4d5df28462d05dc6c5bbf74f24311d9a21fc` | `True` |

Removed sections (exactly the debug set): `['.debug_abbrev', '.debug_aranges', '.debug_frame', '.debug_info', '.debug_line', '.debug_loc', '.debug_ranges', '.debug_str']`. Added: `[]`. Non-debug removed: `[]`.

## 6. Reproduction

- slot: `REPRODUCTION-aa4f64f9.json`
- status: `AWAITING_SECOND_BUILD`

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

