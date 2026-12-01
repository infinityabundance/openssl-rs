# FRC-3 DSO evidence — retention and rebuild

This directory is self-contained for the libcrypto member of the deployment
subject. The measurement was taken against a stripped shared object; the same
bytes are committed here as a **regular file**, so a fresh clone can re-hash the
subject without the build-host retention directory.

The deployment subject is the **pair**: `evidence/frc3/dso/lib/libcrypto.so.3`
(committed here) and its canonical `libssl.so.3` partner, whose bytes are
retained by digest below.

## The distribution pair (2026-12-01)

`libcrypto.so.3` and `libssl.so.3` are **one candidate**. The canonical build
(`forensics/tools/frc_canonical_build.sh`) links both from the same source tree
and the same static archive, splits and strips both, and emits both digests into
`evidence/frc4/CANDIDATE-2ec587d7.json` (`pair.libcrypto` / `pair.libssl`). A
consumer claim that names either digest must name both.

| role | sha256 | size | build-id |
|---|---|---|---|
| libcrypto stripped (committed at the link path) | `2ec587d7bfe3441322e9bb29604b802c562d640ebb741619e4cf272d38a933bb` | 12,421,144 B | `9ec9249d7f40ba2a7e6491cc8489e16964759aa0` |
| libssl stripped (deployment form) | `adc238f399dae2c191f40f87c1fb6e88b564166ca2220a0c4233cacf873028ac` | 12,134,216 B | `9d99245edb5d200b3e9224b4dc03a04e677bc673` |
| libssl unstripped | `1b0b05c9608ee75b57ea2ba932ef066a88968e1f1fd36f71ab925f46211aebf3` | 72,968,888 B | `9d99245edb5d200b3e9224b4dc03a04e677bc673` |
| libssl detached DWARF | `f0ca1e62abe483368130140352990bde5a13dc43dd6f63ecf0a5ce6c3dab44bb` | 63,813,112 B | `9d99245edb5d200b3e9224b4dc03a04e677bc673` |

The two builds of the pair were byte-identical: libcrypto reproduction is
`IDENTICAL` on 10 checks and libssl on 5 (`evidence/frc4/REPRODUCTION-2ec587d7.json`,
`evidence/frc4/REPRODUCTION-2ec587d7-libssl.json`). The libcrypto artefacts match
the historical `2ec587d7` / `4af90245…` / `b3e3a28e…` / `eea3c464…` digests
exactly; the libssl unstripped form matches the earlier derived relink
`1b0b05c9` exactly.

The stripped libssl deployment bytes are retained outside the package at
`court/frc4/pair-a/candidate/libssl.so.3.stripped`, with its unstripped and
DWARF companions in the same directory and the second build under
`court/frc4/pair-b/`. They are gitignored like the other retained forms and are
citable by the digests above plus the canonical build recipe.

Why the pair matters: `libssl.so.3` is whole-archive linked, so it carries its
own copy of the crate's handshake primitives (`EVP_*`, `BN_*`, `EC_*`). A curl
handshake executes that copy, not the libcrypto DSO. Freezing libcrypto alone
froze the provider, not the handshake path; both digests are required to identify
the code a TLS consumer runs.

## Committed

| role | path | sha256 | size | identity |
|---|---|---|---|---|
| canonical stripped deployment DSO | `evidence/frc3/dso/lib/libcrypto.so.3` | `2ec587d7bfe3441322e9bb29604b802c562d640ebb741619e4cf272d38a933bb` | 12,421,144 B | ELF64 LSB x86-64 `DYN`, GNU build-id `9ec9249d7f40ba2a7e6491cc8489e16964759aa0` |
| retained historical stripped DSO | `evidence/frc3/dso/lib/retained/libcrypto.so.3` | `606b63c33611811accaf030775808f65ef06b928bcedb3b5386c72348d82d348` | 12,435,696 B | ELF64 LSB x86-64 `DYN`, GNU build-id `a01fb20392f806b7bfbf99931d03db9b919bb428` |

The canonical file is mode `0755` and is the link-time name the harnesses need
(`DT_NEEDED` is the soname `libcrypto.so.3`); the harnesses load it through
`LD_LIBRARY_PATH=evidence/frc3/dso/lib`. The committed bytes are the libcrypto
member of the pair; the paired libssl deployment bytes are recorded in “The
distribution pair” above and retained by digest, not committed. The retained
file is the historical
subject of the earlier ctgrind/KEYCLASS/allocation measurements; it lives in the
clearly named `retained/` directory (with its own `SHA256`) and **must not be
deleted**, so every historical record that names `606b63c3` stays re-verifiable.
Verify with:

```sh
sha256sum evidence/frc3/dso/lib/libcrypto.so.3
# 2ec587d7bfe3441322e9bb29604b802c562d640ebb741619e4cf272d38a933bb
readelf -n evidence/frc3/dso/lib/libcrypto.so.3 | sed -n 's/.*Build ID: //p'
# 9ec9249d7f40ba2a7e6491cc8489e16964759aa0
sha256sum evidence/frc3/dso/lib/retained/libcrypto.so.3
# 606b63c33611811accaf030775808f65ef06b928bcedb3b5386c72348d82d348
```

At measurement time the canonical path was a symlink into `court/`; it is now
committed as a regular file (verified by sha256), and the earlier subject is
committed beside it under `retained/`. `MANIFEST.json` and `REPORT.md` retain
their own subject descriptions; `REPORT.md` describes the historical
measurement, not a requirement to resolve an old link.

## Not committed (digests only)

| role | sha256 | size |
|---|---|---|
| unstripped DSO (`libcrypto.so.3.unstripped-…`) | `6a38e84f8b254f9c40871a138e191a4bbdc8f859a666ba4a55e4bafa8bf28fba` | 73,270,360 B |
| detached DWARF (`libcrypto.so.3.debug-…`) | `2c505973307fbcaf3c0c34d0419934f68debed73c5ea1b4a5ff732d543ddecc0` | 63,831,944 B |
| static archive (`libopenssl_rs.a-…`, listed in `SUBJECTS.sha256`) | `29252eeecc31e152171382951a50076edd20f45cef66dc18c9eac5e2e4065b5f` | 171,157,812 B |

These are too large to commit (63 MB of DWARF and a 171 MB archive would burden
every clone) and belong to the **retained `606b63c3` subject**; they are retained
**outside the repository**, on the build host, at:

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

The canonical subject's non-committed companions are the `2ec587d7` build's
forms, recorded in `evidence/frc4/CANDIDATE-2ec587d7.json`: unstripped
`4af90245…` (73,255,816 B), detached DWARF `b3e3a28e…` (63,813,304 B) and static
archive `eea3c464…` (170,890,794 B). They are retained on the build host under
`court/frc4/u1d6b0/` and `court/frc4/u1d6b0-target/` and are not committed.

`SUBJECTS.sha256` records the two committed subject digests by their committed
paths, plus the three non-committed companion digests by their retention paths.
The committed lines can be checked in a fresh clone; the others only where the
retention directory exists.

## Candidate retention policy (updated 2026-11-30)

**Exactly one canonical candidate pair is the deployment subject:**
`evidence/frc3/dso/lib/libcrypto.so.3`, sha256
`2ec587d7bfe3441322e9bb29604b802c562d640ebb741619e4cf272d38a933bb`, 12,421,144 B
(12 MB), together with its paired `libssl.so.3`,
`adc238f399dae2c191f40f87c1fb6e88b564166ca2220a0c4233cacf873028ac`, 12,134,216 B.
The libcrypto bytes are committed at the link path; the libssl deployment bytes
are retained by digest at `court/frc4/pair-a/candidate/libssl.so.3.stripped` and
named in the candidate receipt's `pair` object. The libcrypto file is the
deployment subject to which the newly generated subject records are bound and
the file the frc3 scripts reference; libssl is its required partner.

**The historical subject `606b63c3` is additionally retained as bytes** at
`evidence/frc3/dso/lib/retained/libcrypto.so.3` (12,435,696 B) because it is the
subject of the earlier ctgrind/KEYCLASS/allocation measurements. It must not be
deleted. This is the one deliberate exception to the former "exactly one
committed DSO" wording: the canonical path holds the promoted subject and the
`retained/` path holds the history that the promotion must not strand. No
superseded candidate beyond these two is committed as bytes.

**Superseded and measurement-only candidates are retained by digest plus their
reproducible build recipe, not as bytes.** The current records are:

| candidate | build-id | source | stripped DSO | unstripped | DWARF | status |
|---|---|---|---|---|---|---|
| `606b63c3` | `a01fb203…` | `19363b7b` | `606b63c3…` 12,435,696 B (committed at `lib/retained/`) | `6a38e84f…` 73,270,360 B | `2c505973…` 63,831,944 B | retained historical subject (must not be deleted) |
| `2ec587d7` | `9ec9249d…` | `d6b0c395` | `2ec587d7…` 12,421,144 B (committed canonical subject) | `4af90245…` 73,255,816 B | `b3e3a28e…` 63,813,304 B | **current canonical subject**, reproduced `IDENTICAL` |
| `8e48150a` | `9102166a…` | `196889d8` | `8e48150a…` 12,442,304 B | `01d1e4ba…` 73,335,152 B | `c124dcd5…` 63,892,640 B | superseded |
| `1d3aac93` | `93245d13…` | `6834d9e8` | `1d3aac93…` 12,434,040 B | `9100818d…` 73,250,480 B | `a2efb3af…` 63,816,160 B | superseded (3 builds identical) |
| `2d546e10` | `d5353a71…` | `f8c58f07` + 7-file change (inferred = `6834d9e8`) | `2d546e10…` 12,436,144 B | `fb1817fd…` 36,894,760 B | `266bc498…` 27,456,336 B | superseded, debug=1 measurement build |
| `44ed26db` / `e44afcdb` | `7678ec50…` | `eea6f810` (build HEAD `9d90f09f` + 5-file change) | `e44afcdb…` 12,429,152 B | `44ed26db…` 73,075,680 B | `c39aeb18…` 63,637,256 B | superseded (single build) |
| `6179ff38` | `47803999…` | `20468859` | `6179ff38…` 12,442,888 B | `b08afe65…` 73,167,512 B | `6e05b2b9…` 63,720,896 B | predecessor of `2ec587d7`, two builds identical |

`44ed26db` and `e44afcdb` are the unstripped and stripped forms of **one** build,
not two candidates. Their `.text` is byte-identical
(`3f9f3883…`, 5,315,422 B) and their build-id is the same. The receipts are
`evidence/frc4/CANDIDATE-44ed26db.*` and `CANDIDATE-e44afcdb.*`; the earlier
`CANDIDATE-8e48150a.*` and `CANDIDATE-1d3aac93.*` remain valid records of their
own subjects and are not deleted.

The canonical subject was **promoted to `2ec587d7`** (build-id `9ec9249d…`) on
2026-11-30, per `evidence/frc4/PROMOTION-ADJUDICATION-2ec587d7.md`: source
`d6b0c395`, reproduction `IDENTICAL`, split/strip `VERIFIED`, seam scan `ABSENT`.
The bytes at `evidence/frc3/dso/lib/libcrypto.so.3` were replaced with the
`2ec587d7` stripped form, and the earlier `606b63c3` bytes were moved to
`evidence/frc3/dso/lib/retained/libcrypto.so.3` (the historical subject of the
ctgrind/KEYCLASS/allocation measurements; must not be deleted). The
subject-pinning scripts, `MANIFEST.json`, `SUBJECTS.sha256` and
`evidence/frc/PACKAGE.json` were updated in the same change. This supersedes the
description of `6179ff38` as the deployment subject; `6179ff38` remains a valid
record of its own subject and is a predecessor of `2ec587d7`.

**Citable-evidence rule.** A candidate's evidence is citable only while its
digest is reproducible from the named source. Reproducibility status is part of
the identity: `1d3aac93` was reproduced byte-identically from three independent
output/target directories; `2d546e10` and the `7678ec50` build are **single
builds**, so their digests are verified against their own build logs and
artifacts but independent reproduction is `NOT_RUN`. A receipt for a single
build is citable as the identity of that exact artifact; it must not be
presented as reproduced.

**No second 12 MB DSO was added in this batch.** The current frc4 candidate is
retained by digest and recipe because: (a) the committed `606b63c3` is not merely
superseded — it is the hard-coded subject of the committed frc3 measurement
scripts, and removing/replacing its bytes would invalidate that evidence; (b)
adding `e44afcdb` beside it would make two committed 12 MB DSOs, contrary to the
one-candidate rule; and (c) the candidate's build-input manifest (923 inputs,
root `750827b0…`, 917/917 file inputs matching) and recipe are already enough to
reproduce and check the digest. If the campaign promotes the `7678ec50` build to
the committed deployment subject, **replace, do not add**: commit only the
stripped `e44afcdb` (12,429,152 B, the same order as the existing file and the
only form a loader needs), and retain `606b63c3` by digest. Never commit the
unstripped `44ed26db` (73,075,680 B) or its DWARF (63,637,256 B). That promotion
is a separate, deliberate change: it must update every script that names the old
digest (§“Scripts that name the committed DSO”), not change them silently. The
2026-11-30 promotion of `2ec587d7` is that deliberate change: it replaced the
canonical bytes, retained `606b63c3` as bytes under `retained/`, and updated the
scripts and generated records.

### Scripts that name the committed DSO

After the 2026-11-30 promotion, `evidence/frc3/dso/lib/libcrypto.so.3` hashes to
`2ec587d7` and build-id `9ec9249d…`; the scripts below were updated in the same
change. The set was re-derived by searching the tree for the old digest
`606b63c3` and the committed subject path `evidence/frc3/dso/lib` (excluding the
gitignored `court/` copies). It is **10 scripts**, not the "seven" of the
adjudication or the "eleven" table rows of the earlier proposal:

- **Re-identified to `2ec587d7` (7):** `evidence/frc3/dso/scripts/build.sh`,
  `scripts/make_manifest.py`, `scripts/attribute.py` (`DSO_BASE` now matches the
  soname), and `keyclass/scripts/{build_keyclass,run_keyclass,confirm_keyclass,rand_extend}.sh`.
- **Re-pointed to the retained `606b63c3` bytes (2):**
  `evidence/frc3/alloc-failure/scripts/build.sh` (`B_LIB`) and `sweep.py`
  (subject B `lib`). Their digest, build-id and label are unchanged, so the
  historical allocation-failure B arm stays runnable and is not re-identified.
- **Historical comparison label, unchanged (1):**
  `evidence/frc3/dso/ctgrind-2ec587d7/report.py` mentions `606b63c3` only as a
  function-identical older subject; it is not a pin.

The adjudication's "seven" is the first group. The proposal's "eleven" was a
raw table-row count that included two `machine-relational` scripts pinning the
different candidate `642d3e74` and the two generated records, while omitting
`alloc-failure/build.sh`. The `machine-relational` scripts are unaffected by this
replacement. `MANIFEST.json`, `SUBJECTS.sha256` and `evidence/frc/PACKAGE.json`
are regenerated records, not scripts.

## Rebuild recipe

The recipe below rebuilds the **retained historical** `606b63c3` subject (source
HEAD `19363b7b`). The **canonical** `2ec587d7` subject was built from source
`d6b0c395`; its emitted receipt `evidence/frc4/CANDIDATE-2ec587d7.json` records
the full toolchain, input roots and artifact digests, and
`REPRODUCTION-2ec587d7.json` records the identical second build. The recipe shape
is the same; only the source identity and remap target directory differ.

`evidence/frc4/CANONICAL-BUILD.md` §2–§3 records the historical candidate and
its split in full. Condensed, the `606b63c3` recipe is:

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

## FRC-3 keyclass-outlier raw evidence (2026-11-29)

The `limb2` keyclass outlier study (`evidence/frc3/dso/KEYCLASS-OUTLIER.md`)
produced ≈247 MB of raw measurement bytes. Those bytes are retained **outside**
the repository, following the `court/` pattern above, and are not committed:

```
court/frc3/keyclass-outlier-raw/
  <same relative paths as evidence/frc3/dso/keyclass-outlier/>
```

| role | value |
|---|---|
| durable root | `court/frc3/keyclass-outlier-raw/` |
| raw files | 1609 |
| total size | 259,428,473 B (247.4 MiB) |
| raw CSV samples | 791 `.csv.gz`, 258,626,550 B |
| per-run logs | 799 `.log`, 494,387 B |
| callgrind raw parts | 16 `.data`/`.data.1`, 158,992 B |
| compiled harness binaries | 3, 148,544 B |
| manifest | `evidence/frc3/dso/keyclass-outlier/RAW-MANIFEST.json` |
| manifest root | `69f483dc6c9c5324933f4d530143ecac603b4118bc095cfcebd87d0de69055f0` |

The manifest lists every raw file with path, category, size and sha256; the root
is the sha256 over `path\0sha256\n` for entries sorted by path. The repository
keeps the ≈1.2 MB interpretation-and-reproduction subset — report, analysis
JSON/Markdown, per-run `run_index_*.txt` summary rows, harness `*.c` sources,
scripts, processed callgrind `.annotate.txt`, and `logs/build.{identity,binaries}`.
`court/` is gitignored and is not referenced by `evidence/frc/PACKAGE.json`.
Reproduction commands are in `KEYCLASS-OUTLIER.md` §10; the location and
verification recipe are in §11.
