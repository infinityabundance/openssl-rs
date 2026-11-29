# FRC-3 DSO evidence — retention and rebuild

This directory is self-contained for the deployment subject. The measurement
was taken against a stripped shared object; the same bytes are committed here as
a **regular file**, so a fresh clone can re-hash the subject without the
build-host retention directory.

## Committed

| role | path | sha256 | size | identity |
|---|---|---|---|---|
| stripped deployment DSO | `evidence/frc3/dso/lib/libcrypto.so.3` | `606b63c33611811accaf030775808f65ef06b928bcedb3b5386c72348d82d348` | 12,435,696 B | ELF64 LSB x86-64 `DYN`, GNU build-id `a01fb20392f806b7bfbf99931d03db9b919bb428` |

The file is mode `0755` and is the link-time name the harnesses need
(`DT_NEEDED` is the soname `libcrypto.so.3`); the harnesses load it through
`LD_LIBRARY_PATH=evidence/frc3/dso/lib`. Verify with:

```sh
sha256sum evidence/frc3/dso/lib/libcrypto.so.3
# 606b63c33611811accaf030775808f65ef06b928bcedb3b5386c72348d82d348
readelf -n evidence/frc3/dso/lib/libcrypto.so.3 | sed -n 's/.*Build ID: //p'
# a01fb20392f806b7bfbf99931d03db9b919bb428
```

At measurement time this path was a symlink into `court/`; it is now a copy of
the same file (verified with `cmp` and by sha256). `MANIFEST.json` and
`REPORT.md` record the measurement-time symlink; that is a historical
description, not a requirement to resolve the link again.

## Not committed (digests only)

| role | sha256 | size |
|---|---|---|
| unstripped DSO (`libcrypto.so.3.unstripped-…`) | `6a38e84f8b254f9c40871a138e191a4bbdc8f859a666ba4a55e4bafa8bf28fba` | 73,270,360 B |
| detached DWARF (`libcrypto.so.3.debug-…`) | `2c505973307fbcaf3c0c34d0419934f68debed73c5ea1b4a5ff732d543ddecc0` | 63,831,944 B |
| static archive (`libopenssl_rs.a-…`, listed in `SUBJECTS.sha256`) | `29252eeecc31e152171382951a50076edd20f45cef66dc18c9eac5e2e4065b5f` | 171,157,812 B |

These are too large to commit (63 MB of DWARF and a 171 MB archive would burden
every clone) and are retained **outside the repository**, on the build host, at:

```
court/frc4/canonical-candidate/
  libcrypto.so.3.unstripped-6a38e84f…
  libcrypto.so.3.debug-2c505973…
  libcrypto.so.3-606b63c3…                 (same bytes as the committed copy)
  libopenssl_rs.a-29252eee…
  SHA256SUMS
  logs/{canon.build.log,canon.archive,canon.dso,canon.toolchain,canon.git,
        sandbox.build.log,split-report.json,build-inputs-0.0.53-release.json}
```

`court/` is gitignored and is not part of the package. The digests above are the
citable identity; the files must be obtained from a host that retained them (or
rebuilt with the recipe below) and checked against these sums.

`artifacts/phase2/install/lib/libcrypto.so.3` (`6188dbdc…`) is the shipped
artefact and is a **different** file; it was not modified by this measurement.

`SUBJECTS.sha256` records the four subject digests by their retention paths. Its
first line hashes the committed copy as well; the remaining three can only be
checked where the retention directory above exists.

## Rebuild recipe

The canonical candidate and its split are recorded in full in
`evidence/frc4/CANONICAL-BUILD.md` §2–§3. Condensed, the recipe is:

```sh
# 1. Source identity
#    HEAD 19363b7bab248d746421188d21b6c92b31de855f
#    tree 6e7dced0514654d4bf46fd2144770dcf0e6076f3
#    plus the working-tree change recorded by the build-input manifest
#    root 3430a3ceb3b4f95d7904a17e1c5331bb3b0e44282f36752f1de72fc945be8f20
#    (923 inputs; court/frc4/canonical-candidate/logs/build-inputs-0.0.53-release.json)

# 2. Build (inside docker/openssl-rs-court.sh, one heavy command at a time)
export LC_ALL=C.UTF-8 SOURCE_DATE_EPOCH=1609459200 CARGO_BUILD_JOBS=4
export CARGO_PROFILE_RELEASE_DEBUG=2
export RUSTFLAGS="--remap-path-prefix=/work=/build/src --remap-path-prefix=/work/court/frc4/canon-target=/build/target"
# CC wrapper: exec cc -ffile-prefix-map=/work=/build/src "$@"
#             sha256 8c026076786dd0b3be4f3e515f02226e0cba3178b10ee4f3f5f7c565d0812ee5
# AR wrapper: exec ar "${op}D" "$@"   (deterministic archive mode)
#             sha256 8700355bb8af3732c93659e859f8c70de30d745bbfbbbc3e8fe619fdaca0d14c
cargo build --release --lib --offline --target-dir /work/court/frc4/canon-target

python3 forensics/tools/build_identity.py --write --profile release \
    --target-dir /work/court/frc4/canon-target

# 3. Derive the implemented surface from the canonical archive, generate and
#    link the ABI shell exactly as forensics/tools/build_phase2.sh §1–3 does
#    (implemented_surface.py --archive <archive>; phase2_shell.py; cc -shared
#    with artifacts/phase2/libcrypto.ld). The result is the unstripped DSO.

# 4. Split and strip, verifying the split
python3 evidence/frc4/split_strip.py <unstripped-dso> \
    --out-dir court/frc4/canonical-candidate
```

Recorded toolchain: `rustc 1.98.1 (48a229cea 2026-09-01)`,
`cargo 1.98.1 (797e8a9bc 2026-08-05)`, `cc (Debian 12.2.0-14+deb12u1) 12.2.0`,
GNU ld 2.40.

Expected results, reproduced from two independent source directories:

| artefact | sha256 |
|---|---|
| static archive | `29252eeecc31e152171382951a50076edd20f45cef66dc18c9eac5e2e4065b5f` |
| unstripped DSO | `6a38e84f8b254f9c40871a138e191a4bbdc8f859a666ba4a55e4bafa8bf28fba` |
| detached DWARF | `2c505973307fbcaf3c0c34d0419934f68debed73c5ea1b4a5ff732d543ddecc0` |
| stripped DSO | `606b63c33611811accaf030775808f65ef06b928bcedb3b5386c72348d82d348` |

GNU build-id `a01fb20392f806b7bfbf99931d03db9b919bb428` is identical in all
three DSO forms. The split report (retained at
`court/frc4/canonical-candidate/logs/split-report.json`) records which sections
were removed, that only `.debug_*` sections were removed, and that every
executable section is byte-identical before and after stripping.
