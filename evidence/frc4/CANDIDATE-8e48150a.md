# FRC-4 candidate `8e48150a` — machine-readable receipt

Machine record: `evidence/frc4/CANDIDATE-8e48150a.json`. Every digest below was
recomputed from the bytes in this tree before it was written; nothing is copied
from the commit message unless it also matches the bytes.

```yaml
candidate:        stripped DSO sha256 8e48150adca1ca1e17b5f0a6c5d0378fff70f552b4e1003f13c9fb406e453511
source commit:    196889d8ae32d647e448177bf6ab89b799f2ad07
source tree:      1f95c19cfd4d0a1d6caabbcb31096a62ba922950
build worktree:   49451a88 + src/ec/p256/fixed_base.rs, src/runtime/constant_time.rs
build-id:         9102166a617bb2aa89b714dae9e0df84e19a6d57
reproduction:     IDENTICAL across two target directories
measurements:     deployment ctgrind (7/42 d, 2/12 kinv, 3/18 joint, 15/90 digest) and KEYCLASS before/after
```

## 1. Source identity

The commit message recorded the chain but not the receipt. The commit is
`196889d8`; the build itself ran from its parent `49451a88` plus the two
modified source files. Their sha256 values equal the blobs at `196889d8`:

| file | sha256 (196889d8 and working tree) |
|---|---|
| `src/ec/p256/fixed_base.rs` | `b2d53430105a50f7d7905f6c48444c3e9677ebc6e9740584d3602b84fb2c7aab` |
| `src/runtime/constant_time.rs` | `8f075bbf44490b0c24d9a72ef988e2a65d9ba003db244fa003a943f9a42101a5` |

`196889d8`'s tree additionally contains evidence; the build-relevant source is
the same two-file change.

## 2. Build-input manifest — 923 inputs, with a root that is path-dependent

The full release manifest has **923 inputs** (917 files + 6 environment
entries). The fresh-build manifest at
`court/frc4/fresh/logs/build-inputs-release.json` has root:

```
e883806010c87d66604cea7067ebc2bfb17718d35850b2b87bf39472faf5a333
```

and the fix-build manifest at `court/frc4/fix/logs/build-inputs-release.json`
has root:

```
41bcdf6087e7f9ee65604e57075a5592c1914570c5d6e3c594adacb651c1446e
```

Both were recomputed from their own entries and each is self-consistent. The
difference is **entirely** the absolute `CC`/`AR` wrapper paths, which are
hashed as `<env:CC>` / `<env:AR>` inputs; all 917 file inputs are identical.
The root therefore describes a build directory, not an artifact.

All 917 non-environment inputs were checked against actual bytes: 905 tracked
inputs against the bytes at `196889d8` (via `git cat-file --batch`) and 12
untracked `forensics/authorities/src` inputs against disk. **0 mismatches, 0
missing.**

**Finding.** Both build logs print yet a third root,
`e6055724ad3b3a259a35a0110fe9d3d2d8d21e76287ff376fff444b787d61527`, which
neither stored manifest reproduces. It is recorded as an unresolved
discrepancy, not as a verified value.

## 3. Toolchain and configuration

`rustc 1.98.1 (48a229cea 2026-09-01)`, `cargo 1.98.1 (797e8a9bc 2026-08-05)`,
`cc (Debian 12.2.0-14+deb12u1) 12.2.0`, GNU ld 2.40; pinned channel `1.98.1`.
Profile `release` with `CARGO_PROFILE_RELEASE_DEBUG=2`, `overflow-checks = true`,
`panic = unwind`, no features and no dependencies. `RUSTFLAGS` remap
`/work → /build/src` and the target directory → `/build/target`; the CC wrapper
is `cc -ffile-prefix-map=/work=/build/src` (sha256
`8c026076786dd0b3be4f3e515f02226e0cba3178b10ee4f3f5f7c565d0812ee5`) and the AR
wrapper is deterministic `ar "${op}D"` (sha256
`8700355bb8af3732c93659e859f8c70de30d745bbfbcbb3e8fe619fdaca0d14c`).

## 4. Artifacts (all verified against bytes)

| role | sha256 | size | present |
|---|---|---|---|
| archive | `a59567ce5844881e4e3972a51085133a909968d6eeeb25709610530518fe2d4e` | 171,252,536 B | yes |
| unstripped DSO | `01d1e4bae6ff36ba84fd014790253d8df82d2ebd7dcf82e6e87c7650ea939344` | 73,335,152 B | yes |
| detached DWARF | `c124dcd546023e35264f4d6bceb6ad5574ef011ebae9b5aa3ccc1e62afb1fbb4` | 63,892,640 B | yes |
| stripped DSO | `8e48150adca1ca1e17b5f0a6c5d0378fff70f552b4e1003f13c9fb406e453511` | 12,442,304 B | yes |

GNU build-id `9102166a617bb2aa89b714dae9e0df84e19a6d57` is present in all
three forms. Executable sections are byte-identical between the unstripped and
stripped forms:

| section | size | sha256 |
|---|---:|---|
| `.init` | 23 | `9c5fcf1af9eddaf7655d7bdc07bfcd78e998051d581ba78c1995d7c0b7552887` |
| `.plt` | 160 | `fd6daefe3d07ee4d505ec000bbe565815b44781b6ad3769992836e0d6bd71466` |
| `.plt.got` | 88 | `f35e63f5e02e7df6fd78914eb8e90a21f09b19fc15d75342d196e16e83ad16ee` |
| `.text` | 5,316,958 | `172d1254f8085e743cca582de7cbd50e723a8521eef34e1ad65ef75d7f5ca155` |
| `.fini` | 9 | `66e6f54550612182b4ad78f30b140dd08318b968db3878de2db65fef87dc04d7` |

The `--only-keep-debug` form carries those sections as `NOBITS`, so it has no
executable content to hash; that is expected, not an absent artifact.

## 5. Reproduction

The `fix` and `fresh` builds used different target directories and produced
byte-identical artifacts and the same build-id. The commit message's
`peak 3.95 GiB` equals the fresh build's sampled `memory.current` maximum
`3,952,009,216 B` **in decimal GB (3.95 GB = 3.68 GiB)**; the unit in the
message is wrong. No cgroup `memory.peak` was retained for these builds, so
only the sampled maximum is recorded.

## 6. Measurement populations bound to this candidate

**Deployment ctgrind** (`court/frc4/fix/ctgrind/attribution.json`, DWARF
`c124dcd5`):

| population | contexts | errors |
|---|---:|---:|
| `P1-sign-tainted-d` | 7 | 42 |
| `P1b-sign-with-setup` | 9 | 9 |
| `P2-ex-tainted-kinv` | 2 | 12 |
| `P2b-ex-tainted-kinv-and-d` | 3 | 18 |
| `P3-tainted-digest` | 15 | 90 |
| `control-positive-cmpnaive` | 1 | 4,096 |
| `control-negative-cmpcmp` | 0 | 0 |

**KEYCLASS** before (`606b63c3`, `evidence/frc3/dso/KEYCLASS.md`) and after
(`8e48150a`, `court/frc4/fix/keyclass/logs/keyclass_headline.json`):

| experiment | before | after |
|---|---|---|
| `limb2` (4 vs 2 limbs) | 5 fires, 20/0, Z +31.4, +1.265 TSC | 0 fires, 8/12, Z −1.386, −0.057 TSC |
| `len` (4 vs 3) | 6 fires, 16/4, Z +22.2, +0.495 TSC | 0 fires, 11/9, Z −0.131, +0.007 TSC |
| `negctl` (same key) | 0 fires, 7/13, Z −1.6, −0.041 TSC | 0 fires, 9/11, Z +0.310, −0.017 TSC |

The after-run calibration still discriminates: `cmpcmp` states `1,1,1`
(must not fire) and `cmpnaive` states `0,0,0` (must fire). Before and after are
two different artifacts, not one binary.

## 7. Test-seam scan

The seam patterns (`deterministic_test_source`, `ArmedStream`,
`arm_forced_nonce_zero`, `take_forced_nonce_zero`, `typed_draw_count`,
`typed_nonce_count`, `CTGRIND`, `VALGRIND_MAKE_MEM_DEFINED`, `ctgrind`,
`forced_nonce`, `forced_redraw`, `openssl_rs_test_seam`) were searched in the
stripped DSOs:

| subject | strings | symtab (`nm -a`) | raw bytes |
|---|---:|---:|---:|
| `evidence/frc3/dso/lib/libcrypto.so.3` (`606b63c3`) | 0 | 0 | 0 |
| this candidate, stripped `8e48150a` | 0 | 0 | 0 |

Both binaries predate the thread-binding guard change, which is `#[cfg(test)]`.
The guard is absent from a release build by construction. A rebuilt `debug=2`
DSO containing that change does **not** exist in this tree, so post-change seam
absence is `NOT_RUN`; the gate is the canonical build, split, strip and seam
scan of `evidence/frc4/CANONICAL-BUILD.md` §6 at the candidate that includes
the change. These zero counts are not evidence for the new change.

## 8. Not determined

* The logged manifest root `e6055724` is unreproduced (see §2).
* The commit message's callgrind instruction counts are not re-verified: the
  retained callgrind corpus has `.data` but no annotate text for the final run,
  so they are not restated.
* No exploitability is shown or claimed for any channel.
