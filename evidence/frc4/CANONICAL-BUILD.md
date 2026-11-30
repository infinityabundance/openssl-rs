# FRC-4 — the canonical deployment candidate (release, `debug = 2`)

```yaml
task:              FRC-4 canonical artefact, steps 1–5 (docs/HANDOFF-FRC3-MECH03.md §6.2)
source_identity:   HEAD 19363b7bab248d746421188d21b6c92b31de855f, tree 6e7dced0514654d4bf46fd2144770dcf0e6076f3
                  (+ the uncommitted working-tree change recorded by the build-input manifest)
build_input_root:  3430a3ceb3b4f95d7904a17e1c5331bb3b0e44282f36752f1de72fc945be8f20  (release profile, 923 inputs)
authority_root:    27d9917bd7c63d9bb056e674cc08c809b44cde50f9e474cd30041b8b66385432  (openssl-3.6.4, 5,873 files, 135,093,194 B)
toolchain:         rustc 1.98.1 (48a229cea 2026-09-01), cargo 1.98.1 (797e8a9bc 2026-08-05),
                   cc (Debian 12.2.0-14+deb12u1) 12.2.0, GNU ld 2.40
candidate (unstripped): 6a38e84f8b254f9c40871a138e191a4bbdc8f859a666ba4a55e4bafa8bf28fba  73,270,360 B
candidate (detached DWARF): 2c505973307fbcaf3c0c34d0419934f68debed73c5ea1b4a5ff732d543ddecc0  63,831,944 B
candidate (stripped DSO): 606b63c33611811accaf030775808f65ef06b928bcedb3b5386c72348d82d348  12,435,696 B
gnu_build_id:      a01fb20392f806b7bfbf99931d03db9b919bb428   (identical in all three files)
reproduction:      IDENTICAL — archive and DSO byte-identical from two different source directories
seam_check:        ABSENT (0 symbol/string/DWARF hits; negative control fires)
shipped_dso:       6188dbdcdcb6d6883a258d53347a9615ca37954d15e808f00cdc5a11269dad52 — untouched
verdict:           CANDIDATE PRODUCED AND REPRODUCED; taint measurement NOT_RUN (next batch)
date:              2026-11-29
```

All heavy work ran inside `docker/openssl-rs-court.sh`, one command at a time, with
`CARGO_BUILD_JOBS=4`. A dedicated court (`openssl-rs-frc4canon`) was created so the
`memory.peak` reading is attributable to this run rather than to the shared court's history
(which had already hit its 4 GiB ceiling twice: `memory.events oom_kill 2`).

---

## 1. Freeze and the input-manifest gap

### 1.1 Build-script audit

`build.rs` reads exactly: the thirteen constitution documents, `forensics/authorities/AUTHORITIES.json`,
`forensics/multitrack/default-authority.json`, `forensics/multitrack/abi-facades.json`,
`src/compat/layout_generated.rs`, the seven C adapter sources, and the environment
(`OPENSSL_RS_MODULESDIR`, `OPENSSL_RS_OPENSSLDIR`, `OPENSSL_RS_ENGINESDIR`,
`OPENSSL_RS_COMPAT`). Every one of those already had a `rerun-if-changed` / `rerun-if-env-changed`
emission; there was **no omission in the files `build.rs` itself reads**.

The omission the reviewers found is a different class: files the *compiler* reads. `src/ml_kem/tests.rs`,
`src/slh_dsa/tests.rs` and `src/provider/kdf.rs` embed twelve files from
`forensics/authorities/src/openssl-3.6.4` with `include_str!`. That tree is gitignored, so the build
worked only because it happened to be on disk; it was not a declared input.

### 1.2 What was changed

| file | change |
|---|---|
| `forensics/authorities/AUTHORITY_BUILD_INPUTS.3.6.4.txt` | **new** — declared, content-addressed list: the twelve compile-time files with their sha256, plus the whole tree's `root_hash`/`file_count`/`total_bytes` from `SOURCE_MANIFEST.3.6.4.json` |
| `build.rs` | reads that declaration, emits `rerun-if-changed` for each declared file, and fails when the tree is present but a declared file is missing; also declares `rerun-if-env-changed=CC`/`AR` (the archiver/compiler selection is an input). An absent tree (published-crate build) is recorded, not required: the release library does not read these files |
| `forensics/tools/authority_source_check.py` | **new** — recomputes the tree root hash exactly as `authority_acquire.source_manifest` does (`sorted(root.rglob("*"))`, not a string sort) and verifies every declared file against the tracked manifest and the bytes on disk |
| `src/test_support.rs` + 18 call sites | the package root is resolved at **run time**; `env!("CARGO_MANIFEST_DIR")` is gone (see §1.3) |

Verification:

```
$ python3 forensics/tools/authority_source_check.py --check
authority-source: ok: 12 declared inputs and the whole tree match the registry
(root 27d9917bd7c63d9bb056e674cc08c809b44cde50f9e474cd30041b8b66385432, 5873 files, 135093194 bytes)
```

The release build-input manifest was regenerated with the repository's own tool from the exact
candidate build (not hand-maintained):

```
$ python3 forensics/tools/build_identity.py --write --profile release \
    --target-dir /work/court/frc4/canon-target
build-inputs: wrote .../build-inputs-0.0.53-release.json (923 inputs, root 3430a3ce…)
```

923 = 917 files + 6 environment entries. The 14 authority entries are present, including all twelve
`include_str!` files; this is the reviewers' gap closed by derivation, not by prose.

### 1.3 Removing the path dependence

Eighteen `concat!(env!("CARGO_MANIFEST_DIR"), …)` strings in test modules baked the absolute
checkout path into the test binary. They now call `crate::test_support::manifest_path(…)`, which
reads `CARGO_MANIFEST_DIR` at run time (`cargo test` sets it in the test process) and falls back to
walking `current_exe()` ancestors for `Cargo.toml`. No absolute path is compiled in.

Measured: the old recorded debug artefact embedded `/work` **19** times; the new test binary built
from the canonical tree embeds `/work` **2** times — one test-only source literal
(`AUTHORITY_OPENSSLDIR`, `src/runtime/conf/modparse.rs`) and one `DW_AT_comp_dir`, both of which the
remapped build normalises and neither of which is in the release DSO (`/work` occurrences in the
stripped DSO: **0**).

---

## 2. Build, configuration, and the completeness experiment

Procedure: the commands of `forensics/tools/build_phase2.sh` §1–3 (`cargo build --release --lib`;
derive the implemented surface; `phase2_shell.py`; compile the shell object; `cc -shared` with the
recorded version script and flags). Two deliberate, recorded deviations, both to protect the shipped
artefact:

* outputs were redirected to `/court/frc4/` and `court/frc4/` instead of `artifacts/phase2/`, because
  the brief forbids overwriting `artifacts/phase2/install/lib/libcrypto.so.3`;
* `implemented_surface.py` was run with `--archive <the canonical archive>` so the shell is derived
  from the build being measured. (The tool's default is `target/release/libopenssl_rs.a`; that default
  would have read a stale archive. The DSO is invariant across the two derivations because the
  implemented-symbol sets are identical — 5,896 libcrypto / 603 libssl, symmetric difference 0 — and
  the relinked DSO was byte-identical: `DSO_UNCHANGED`.)

Complete configuration:

| item | value |
|---|---|
| profile | `release`, `overflow-checks = true`, `panic = unwind` (the crate default), `debug = 2` via `CARGO_PROFILE_RELEASE_DEBUG` |
| features | none (`Cargo.toml` has no features, no dependencies) |
| `RUSTFLAGS` | `--remap-path-prefix=<root>=/build/src --remap-path-prefix=<target>=/build/target` |
| `CC` | wrapper `exec cc -ffile-prefix-map=<root>=/build/src "$@"` — sha256 `8c026076786dd0b3be4f3e515f02226e0cba3178b10ee4f3f5f7c565d0812ee5` |
| `AR` | wrapper `exec ar "${op}D" "$@"` (deterministic archive mode) — sha256 `8700355bb8af3732c93659e859f8c70de30d745bbfbbbc3e8fe619fdaca0d14c` |
| env | `LC_ALL=C.UTF-8`, `SOURCE_DATE_EPOCH=1609459200`, `CARGO_BUILD_JOBS=4`, `--offline` |
| shell generator | `forensics/tools/phase2_shell.py` sha256 `151d703f30c9d4437258680a5dfc2bf67a2bd360dc84a61a76e9159c30b80ed7` |
| surface tool | `forensics/tools/implemented_surface.py` sha256 `f5df950e8f08b14777ef427e5ee5cca07e54880fd0599d17c9adb15e2d87401a` |
| surface used for the link | `implemented-surface.json` derived from the canonical archive: sha256 `962b4b6a2586a20502dc7bf1bc73ab3d7220d031fa963cd0dea53b5e478bdf73`; the stale derivation was `b798c3f1…` and produced the same DSO |
| linker script | `artifacts/phase2/libcrypto.ld` sha256 `75fb6eff05e5cf7677f46f03fb8ed6e7bbaa24a96f1e20702f74c524e1b51275` |
| atlas inputs | `symbols-libcrypto.json` `487c963a…`, `symbols-libssl.json` `3e4ff935…` |

The `implemented-surface.json` tracked file was modified by the procedure (it is regenerated from the
archive) and was restored to `HEAD` (`29211fa1…`) after the link; the digest above is the regenerated
content the DSO was linked against.

### 2.1 Completeness control by experiment

A sandbox was populated with **only** the 917 file entries the release manifest names (the 6 entries
are environment values) and built from that other directory:

```
copied 917 manifest inputs; sandbox files: 917  bytes: 48,316,566
Compiling openssl-rs v0.0.53 (/court/frc4/sandbox)
Finished `release` profile [optimized + debuginfo] in 27.94s
sandbox_archive_sha = 29252eeecc31e152171382951a50076edd20f45cef66dc18c9eac5e2e4065b5f
canonical_archive_sha = 29252eeecc31e152171382951a50076edd20f45cef66dc18c9eac5e2e4065b5f
```

It succeeded and reproduced the digest, so the release manifest is complete **by construction** for
the release library. The experiment also found a real gap, in the *test* profile: the release
dep-info does not name 22 `#[cfg(test)]`/research source modules, two `include_str!` files, or the
RSA population fixture. The sandbox named `src/runtime/bio/owned_ctx_model.rs`; the full set is
enumerated in `court/frc4/test_path_independence.sh`. With those 25 declared, a 942-file sandbox
built the test binary and reproduced it (§4). **The release manifest is not a test-profile
manifest**; `build_identity.py` currently understands only the `dep-lib-openssl_rs` unit. Making it
learn the test unit is recorded as follow-up, not claimed done.

**Postscript (2026-11-30).** The manifest schema is now
`openssl-rs.build-input-identity/v2` and declares three families: the source
family unchanged (`inputs`/`root`/`input_count` keep their meaning), the vendored
crates.io index metadata (F1), and the DSO packaging inputs (F4). The sandbox
above was complete for the *library* unit; a later experiment reproduces the
whole candidate — archive, rlib, unstripped, DWARF, stripped and build-id — from
963 manifest-listed files with an empty cargo cache and no network. See
`INDEPENDENT-REPRODUCTION.md` §10. The test-profile limitation in this paragraph
is unchanged.

---

## 3. Split and strip

`evidence/frc4/split_strip.py` performs `objcopy --only-keep-debug` and `objcopy --strip-debug` and
checks the result. Report (retained at `court/frc4/canonical-candidate/logs/split-report.json`):

| file | sha256 | size |
|---|---|---|
| unstripped | `6a38e84f…` | 73,270,360 B |
| detached DWARF | `2c505973…` | 63,831,944 B |
| stripped DSO | `606b63c3…` | 12,435,696 B |

* GNU build-id `a01fb203…` is **identical** in all three files.
* `.text`: sha256 `40dae03dbc394449583193b652023799559e1d9703cd931891b0411c39b08c60`,
  5,312,574 B, byte-identical before and after stripping.
* Executable sections — `.init`, `.plt`, `.plt.got`, `.text`, `.fini` — every one retained with
  identical size and content digest.
* Removed set is exactly eight `.debug_*` sections (`.debug_aranges`, `.debug_info`, `.debug_abbrev`,
  `.debug_line`, `.debug_frame`, `.debug_str`, `.debug_loc`, `.debug_ranges`); no section was added;
  no non-debug section was removed.
* The whole-file digests differ (`6a38e84f…` vs `606b63c3…`), and the difference is accounted for
  solely by those removed sections. File offsets after the removed sections shift, as they must;
  the check compares section contents, not offsets.
* `.symtab` is retained (`--strip-debug`, not a full `strip`). That is intentional: it is how §5's
  symbol search is performed. Removing it (`--strip-unneeded`) would not touch any executable
  section; that stronger strip was **not run**.

The first run of this tool reported `SPLIT_VERIFIED` with an empty section list: its `objdump -h`
parser treated the alignment column (`2**N`) as hexadecimal. That verdict was vacuous and is
withdrawn; the parser was fixed and the run above is the valid one.

---

## 4. Reproduction

Two independent builds from **different source directories**, identical flags and remaps:

| artefact | canonical (`/work`) | sandbox (`/court/frc4/sandbox`) |
|---|---|---|
| static archive | `29252eee…` | `29252eee…` |
| DSO | `6a38e84f…` | `6a38e84f…` |
| build-id | `a01fb203…` | `a01fb203…` |

`ARCHIVE_IDENTICAL`, `DSO_IDENTICAL`. A second canonical build with the target directory moved
(`/court/...` → `/work/court/...`) also produced `29252eee…`/`6a38e84f…`/`a01fb203…`.

Test artefact (the 18-string fix), built `--no-run` from two directories with
`CARGO_INCREMENTAL=0`, `debug = 2`, identical remaps:

| | canonical | sandbox |
|---|---|---|
| test binary | `908709d6…`, 111,936,752 B | `908709d6…`, 111,936,752 B |

`TEST_BINARY_IDENTICAL`; the sandbox binary contains `test-sandbox` 0 times, the canonical binary
contains `/work/src` 0 times. The earlier non-incremental attempt at a 4 GiB per-process limit
failed with `rustc-LLVM ERROR: out of memory / Allocation failed` at cgroup peak
4,502,618,112 B — the per-process `RLIMIT_DATA`, not the cgroup (oom/oom_kill stayed 0). It is
recorded as a bounded failure; the retry used `OPENSSL_RS_COURT_DATA=8388608` (8 GiB) and an 8 GiB
cgroup and succeeded.

---

## 5. Retention

Content-addressed copies on the host tree, outside `target/` and outside the launcher's hygiene
block (`court/**` is excluded from the package), in the `court/frc3/typednonce-guard-binary/` style:

```
court/frc4/canonical-candidate/
  libcrypto.so.3.unstripped-6a38e84f…   73,270,360 B
  libcrypto.so.3.debug-2c505973…        63,831,944 B
  libcrypto.so.3-606b63c3…              12,435,696 B   (the stripped deployment DSO)
  libopenssl_rs.a-29252eee…            171,157,812 B
  SHA256SUMS
  logs/{canon.build.log,canon.archive,canon.dso,canon.toolchain,canon.git,sandbox.build.log,
        split-report.json,build-inputs-0.0.53-release.json}
```

`artifacts/phase2/install/lib/libcrypto.so.3` is untouched: `6188dbdc…`, as shipped.

---

## 6. Test-seam absence

The release DSO must not contain the deterministic RNG source, the forced-redraw/forced-nonce seams,
or the ctgrind declassification helpers. Pattern (symbols, dynamic symbols, raw strings, and DWARF
names):

```
deterministic_test_source | arm_forced_nonce_zero | take_forced_nonce_zero |
typed_draw_count | typed_nonce_count | CTGRIND | VALGRIND_MAKE_MEM_DEFINED |
ctgrind | forced_nonce | forced_redraw | openssl_rs_test_seam
```

| subject | symtab | dynsym | strings | DWARF |
|---|---:|---:|---:|---:|
| unstripped DSO `6a38e84f…` | 0 | 0 | 0 | 0 |
| stripped DSO `606b63c3…` | 0 | 0 | 0 | 0 |
| archive `libopenssl_rs.a` | 0 | 0 | 0 | 0 |
| `.text` alone | — | — | 0 | — |

This is not a vacuous grep:

* **Negative control fires**: the same pattern against the preserved test binary
  `court/frc3/typednonce-guard-binary/openssl_rs-f7189eb519a6b0ec` matches **115 symbols** and **122
  strings** (including `deterministic_test_source::arm`/`fill`, `CTGRIND_CONTROL` and the
  forced-nonce helpers).
* **Positive control visible**: the production symbol `ossl_ecdsa_deterministic_sign` is found in the
  unstripped DSO's symbol table, so symbols are searchable.

The seam is `#[cfg(test)]` (module and call site), so it is absent by construction; the scan confirms
the construction held in the built artefact.

---

## 7. Measured peaks (this amends AGENTS.md §6.1)

Dedicated court `openssl-rs-frc4canon`, one heavy command at a time, `CARGO_BUILD_JOBS=4`. Peaks are
cgroup `memory.peak`/`memory.current` (the cgroup includes reclaimable page cache; the sampled column
is the high-water `memory.current` at 0.5 s).

| attempt | cap | RLIMIT_DATA | result | cgroup peak | sampled max | oom / oom_kill |
|---|---:|---:|---|---:|---:|---:|
| release `debug=2`, target on container overlay | 4g | 4 GiB | **success** (28.19 s) | 3,160,031,232 B / **2.94 GiB** | 3,118,092,288 B / 2.90 GiB | 0 / 0 |
| release `debug=2`, target on the bind mount | 4g | 4 GiB | **success** (27.72 s) | 3,822,895,104 B / **3.56 GiB** | 3,749,584,896 B / 3.49 GiB | 0 / 0 |
| release `debug=2`, sandbox (`--lib`) | 4g | 4 GiB | **success** (27.94 s) | not sampled | not sampled | 0 / 0 |
| full library suite (debug test build + run) | 6g | 4 GiB | **success** (2635/0/56, 133.2 s) | 4,331,245,568 B / **4.03 GiB** | 4,132,446,208 B / 3.85 GiB | 0 / 0 |
| test binary, first two-dir attempt | 6g | 4 GiB | **failed**: LLVM allocation failure (SIGABRT) | 4,502,618,112 B / 4.19 GiB | — | 0 / 0 |
| test binary, retry (both dirs) | 8g | 8 GiB | **success** (18.9 s each) | 4,583,415,808 B / **4.27 GiB** | — | 0 / 0 |

Conclusion for §6.1: the release profile with `debug = 2` peaks at **3.56 GiB** (cgroup, including
page cache; 3.49 GiB sampled) under a 4 GiB cap and does not need the 24 GiB floor. The debug test
profile is the larger user at ~4.03 GiB and is limited by the court's per-process `RLIMIT_DATA`
(4 GiB), not the cgroup.

---

## 8. Digest chain

```
source        19363b7b (tree 6e7dced0) + working-tree change (input root 3430a3ce, 923 inputs)
  └─ static archive  29252eee…  171,157,812 B
  └─ rlib            cdd2f1b9…  184,116,428 B
  └─ DSO unstripped  6a38e84f…   73,270,360 B   build-id a01fb203…
       ├─ detached DWARF  2c505973…  63,831,944 B   build-id a01fb203…
       └─ stripped DSO    606b63c3…  12,435,696 B   build-id a01fb203…  .text 40dae03d… (identical)
  └─ sandbox archive  29252eee…  (identical)
  └─ sandbox DSO      6a38e84f…  (identical)
test binary (both dirs)  908709d6…  111,936,752 B
```

---

## 9. Not determined / not run

* **Taint measurement against the deployment DSO** — explicitly the next batch, per the brief.
* **Full suite against the exact remapped canonical artefact** — the suite ran (2635 passed / 0 failed
  / 56 ignored) on `/work` without the remap; it validates the source change, not the remapped DSO.
  No test was removed or newly ignored. The suite count grew from the previously recorded 2,624.
* **DWARF inline-extent resolution** for `mont_n0` / `mul_add_carry` — the detached companion now
  exists, but resolving extents and the correspondence question is FRC-4's next step, not this one.
* **Full `strip --strip-unneeded`** on the deployment DSO — not run; `.symtab` retained deliberately.
* **Miri/ASan/ctgrind** on the candidate — not run.
* **Test-profile build-input manifest** — the 25 extra inputs are declared in the experiment and the
  receipt, but `build_identity.py` does not yet derive the test unit's dep-info; follow-up.
* **DSSE/Rekor attestation** of the digest chain — not run.
