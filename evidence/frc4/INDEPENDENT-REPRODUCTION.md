# FRC-4 — reproduction in a separately provisioned environment [INDEPENDENT-REPRODUCTION]

**Question.** Every reproduction of the FRC-4 candidate so far happened on this
host, in this court image, from this checkout. That demonstrates repeatability,
not independence. This batch asks what independence is *actually available* here
and produces the strongest set of variations the machine allows.

**Short answer.** No second physical machine exists in this environment, so
**independent reproduction in the strong sense — a different host, kernel and
CPU — was not achieved and is not claimed.** What was achieved is a reproduction
in a *separately provisioned* venue that differs from every earlier run in image
build, base-image digest, user/uid, home, filesystem locations, hostname,
locale, timezone, temporary directory, umask, cargo cache and network access,
plus a manifest-only sandbox — **all on one physical host (kernel
`7.3.5-2-cachyos`, x86-64)**. It also produced five findings (F1–F5) and one
retention inconsistency (F6) that the earlier, same-environment reproductions
could not have exposed.

```yaml
candidate reproduced:  stripped DSO e44afcdb80909da2a649272da5ea4e782b0cb2792d72ca0e7de61c8555681619
                       unstripped 44ed26db2737f0b5d04ee9878e0a5f39b2b83dd8d65c26be7821ba5e12f00941
                       DWARF      c39aeb18dbde3bcb97c1da63983d815aef21d7890227ff22c3a1d80888954113
                       archive    563817bc79acd667020eec428794b26a87ce6f0add358c660ccfbbb7d6292b92
                       rlib       f3cf4df72f1b5a914b7f0c330645543e4da9274b2665f0b0dabd483fb2c00855
                       build-id   7678ec50919585f93226e7dc43ed7bef680d5672
source:                eea6f81071cf2a1c3d2176c0c2cdd77a54c10117 (tree 2fc9e74b2c2a186c8ab9583e5e87e8ac7e19532c)
build-input root:      750827b099702836b2b001d29b7a63e05c85185d7c0c9118354a2c59d7f10866 (923 inputs)
verdict:               artifacts + build-id IDENTICAL in 7 of 7 builds; build-input root IDENTICAL in 6 of 7
                       (A omits the gitignored authority tree — F5, explained)
findings:              F1 empty cargo cache cannot resolve the lock — **RESOLVED 2026-11-30 (§10)**;
                       F2 the path remap is load-bearing;
                       F3 the artifact is toolchain-bound;
                       F4 the manifest covered the library, not the packaging — **RESOLVED 2026-11-30 (§10)**;
                       F5 the authority tree changes the input root; F6 a receipt's archive path no longer matches its digest
closure:               the candidate is reproduced byte-for-byte from 963 manifest-listed files (961 unique)
                       with an empty cargo cache and no network (§10): archive, rlib, unstripped, DWARF,
                       stripped and build-id identical, source root 750827b0 identical
self-limits:           one physical host, one kernel, one CPU architecture, one compiler/linker version
```

The analysed checkout is `staging` = `a6b3282d` (tree `67f070e7`, clean). The
candidate's source is the ancestor `eea6f810`; **`HEAD` is not the candidate
source** — `a6b3282d`, `15c4551e`, `3d33b301` and the other post-candidate
commits change `src/`, so building `HEAD` would (correctly) produce a different
artifact. Every run below built `eea6f810`, obtained as `git archive` of that
commit (tar commit id checked with `git get-tar-commit-id`).

All heavy work ran inside containers capped at **4 GiB** cgroup (`--memory=4g
--memory-swap=4g --memory-reservation=4g`), one command at a time,
`CARGO_BUILD_JOBS=4`. Host `available` was 14–15 GiB before every run (12 GiB
before the two toolchain probes), so `cap = min(4g, available−8g) = 4g` with the
2 GiB floor met and a host reserve of 8–11 GiB. Driver and recipe:
`court/frc4/indep/{Dockerfile.derived, Dockerfile.altbase, run.sh, build.sh}`
(gitignored scratch; `docker/` was not modified).

---

## 1. What independence was and was not achievable

| dimension | status |
|---|---|
| a second **physical machine** | **not available.** No second host, SSH target, VM host or cloud credential exists in this environment. |
| a different **kernel** | not available (one host, kernel `7.3.5-2-cachyos`). |
| a different **CPU microarchitecture** | not available (one x86-64 machine). |
| a **freshly built image** (no cached layer) | **exercised** — `--no-cache` rebuild of `docker/openssl-rs-court.Dockerfile`, every step re-executed, including a fresh `apt-get update` and a fresh rustup download. |
| a **different base image digest** | **exercised** — `debian@sha256:734a72b3…` in place of the recipe's pinned `debian@sha256:88200866…`. Caveat in §3/F-f. |
| a different **user and uid / home** | **exercised** — `indep` uid/gid 2001, home `/home/indep`, instead of root/`/root`. |
| different **filesystem locations** | **exercised** — checkout, target and output under `/srv/indep/<run>/`, on container volumes, instead of `/work/…`. |
| different **locale / timezone / hostname** | **exercised** — `de_DE.UTF-8` (generated with `locale-gen`, not a fallback), `Pacific/Kiritimati` (+14), `indep-<run>`. |
| different **temporary directory and umask** | **exercised** — `TMPDIR=/srv/indep/<run>/tmp`; umask 022 (primary) and 077 (probe C). |
| a **clean cargo cache / empty index** | **exercised, and it FAILS** — see finding **F1**; with index metadata only (no crate sources) it reproduces. |
| a different **toolchain** | **exercised** — rustc/cargo 1.97.0; refused by `rust-version`, and forced it produces a different artifact (**F3**). |
| network **disabled for the build** | **exercised for every build** — `--network none`; identity records `net_interfaces=lo` and `getent hosts static.crates.io = NXDOMAIN`. |
| **manifest-only sandbox** under variation | **exercised** — four artifacts reproduced from the 917 manifest-listed files plus the recipe's generators (**F4**). |

---

## 2. The venue as provisioned

Three images were built for this batch; the cached court image was **not** used
to produce any artifact.

| image | id | provenance |
|---|---|---|
| `openssl-rs-court-indep:1` | `sha256:b935396a…` | `docker build --no-cache` of `docker/openssl-rs-court.Dockerfile` (`FROM debian@sha256:88200866…`), 2026-11-30 |
| `openssl-rs-court-indep:2` | `sha256:d321d5d1…` | derived: `locales` + `locale-gen de_DE.UTF-8 fr_FR.UTF-8`; user `indep` uid/gid 2001, home `/home/indep`; `/court` 0777; rustup 1.97.0 added |
| `openssl-rs-court-altbase:1` | `sha256:b2080f1b…` | the same Dockerfile body with `FROM debian@sha256:734a72b3…` (a different base manifest held locally), `--no-cache` |
| cached `openssl-rs-court:1` | `sha256:4971bb7a…` | used only as the pristine-court control (F1) and for section inspection |

The three images do **not** have a different compiler: `gcc-12`
`75e997ec62297a64…`, `ld.bfd` `f6d71a1bcd457645…`, `ar` `3acbee2794e3668a…`,
`rustc` `859254978c0a0402…` are byte-identical in all of them, because the
recipe pins the toolchain version and Debian's archive currently serves the same
package versions (`gcc-12 12.2.0-14+deb12u1`, `binutils 2.40-2`, `libc6
2.36-9+deb12u14`). Image variation therefore tested layer/image provenance and
the base filesystem, **not** a different compiler. A different *compiler* is
what probe E measures, and it does not reproduce (F3).

Source provenance: `git archive eea6f810` (4.7 GB, 23,055 tracked files) with the
gitignored authority tree `forensics/authorities/src/openssl-3.6.4`
(5,873 files, root `27d9917b…`, verified with
`forensics/tools/authority_source_check.py --check`) appended when the run needed
it. Extracted inside the container, never bind-mounted read-write from the
checkout.

---

## 3. Variation table

Each run rebuilt the whole artifact set (archive, rlib, DSO, split, strip) from
a fresh container and a fresh cgroup. “digest” means the four artifacts + build
id.

| # | input varied | hypothesis it tests | run | outcome |
|---|---|---|---|---|
| V1 | image freshly built, no cached layer, vs the cached court image | the cached image layer is not an input | A2/A3/A4 (fresh) vs earlier repros (cached) | **no change**; all digests equal; compiler bytes identical |
| V2 | base image digest `734a72b3…` vs recipe's `88200866…` | base layer / image provenance | F | **no change**; all digests equal |
| V3 | user/uid/gid: root → `indep` 2001:2001 | ownership and permission inputs | A2/A3/A4, F | **no change** |
| V4 | home `/root` → `/home/indep` | ambient home state | all | **no change** |
| V5 | paths `/work/…` → `/srv/indep/<run>/…` (source, target, out) | path leakage into the artifact, given the remap | all | **no change**; see F2 for what happens *without* the remap |
| V6 | locale `C.UTF-8` → `de_DE.UTF-8` (real, generated) | locale-dependent sorting/messages in cargo, `ar`, python generators | all | **no change** |
| V7 | timezone `UTC` → `Pacific/Kiritimati` (+14) | clock/localtime inputs | all | **no change** |
| V8 | hostname `<court>` → `indep-<run>` | hostname in build metadata | all | **no change** |
| V9 | `TMPDIR` default → `/srv/indep/<run>/tmp` | intermediate files outside the target dir | all | **no change** |
| V10 | umask 022 → 077 | file modes recorded in the archives | C | **no change** (C reproduces all five digests) |
| V11 | cargo cache: empty | is the build self-contained without registry metadata? | A-emptycache | **FAILS** — `no matching package named 'loom'` (**F1**) |
| V12 | cargo cache: index metadata only, 31 files / 1,625,540 B | resolution metadata is sufficient; no crate source is compiled | A, A2, A3, A4, B3, C, D, E2, F | **sufficient**; not named by the manifest (**F1**) |
| V13 | toolchain 1.97.0 | is the artifact toolchain-bound? | E, E2 | **refused**, then **different** when forced (**F3**) |
| V14 | network bridge → `--network none` | the build needs no network | all | **no change** (offline throughout) |
| V15 | bind-mounted checkout → `git archive` snapshot (no `.git`) | VCS metadata is not an input | all | **no change** |
| V16 | authority source tree absent → present | a gitignored tree declared as an input | A vs A2/A3/A4/B3/C/D/E2/F | artifacts **no change**; build-input root **changes** (**F5**) |
| V17 | source set: full checkout → 917 manifest-listed files + recipe tools | manifest completeness under variation | B, B2, B3 | **reproduces** (B3), after recipe inputs added (**F4**) |

---

## 4. Digest comparisons

Recorded candidate constants (from `CANDIDATE-44ed26db.md` /
`CANDIDATE-e44afcdb.md`): archive `563817bc…`, rlib `f3cf4df7…`, unstripped
`44ed26db…`, DWARF `c39aeb18…`, stripped `e44afcdb…`, build-id `7678ec50…`,
build-input root `750827b0…`.

### 4.1 Reproduction runs

| run | image | how the source was supplied | archive | rlib | unstripped | DWARF | stripped | build-id | input root |
|---|---|---|---|---|---|---|---|---|---|
| A | indep:2 | full tree, authority tree absent | `563817bc` | `f3cf4df7` | `44ed26db` | `c39aeb18` | `e44afcdb` | `7678ec50` | `05e176b8` (911)¹ |
| A2 | indep:2 | full tree + authority tree | `563817bc` | `f3cf4df7` | `44ed26db` | `c39aeb18` | `e44afcdb` | `7678ec50` | `750827b0` (923) |
| A3 | indep:2 | full tree + authority tree | `563817bc` | `f3cf4df7` | `44ed26db` | `c39aeb18` | `e44afcdb` | `7678ec50` | `750827b0` (923) |
| A4 | indep:2 | full tree + authority tree, **all four copied out and re-hashed on the host** | `563817bc` | `f3cf4df7` | `44ed26db` | `c39aeb18` | `e44afcdb` | `7678ec50` | `750827b0` (923) |
| B3 | indep:2 | **917 manifest files + recipe tools only** | `563817bc` | `f3cf4df7` | `44ed26db` | `c39aeb18` | `e44afcdb` | `7678ec50` | `750827b0` (923) |
| C | indep:2, umask 077 | full tree + authority tree | `563817bc` | `f3cf4df7` | `44ed26db` | `c39aeb18` | `e44afcdb` | `7678ec50` | `750827b0` (923) |
| F | altbase:1 (different base digest) | full tree + authority tree | `563817bc` | `f3cf4df7` | `44ed26db` | `c39aeb18` | `e44afcdb` | `7678ec50` | `750827b0` (923) |

¹ A's root differs **only** because the gitignored authority tree was absent
(F5). The 12 missing inputs are exactly the `include_str!` files under
`forensics/authorities/src/openssl-3.6.4/test/…`; the six environment entries
carry the same `<unset>` sentinel (`5a42f60a…`) in every run.

`.text` in every reproduction run: `3f9f3883fa0ece27c4574b710b182c554277fe3be5a0b39f61d8e33c61087ff5`,
5,315,422 B, identical before and after stripping.

For A4 the four artifacts were copied out of the container and hashed **on the
host** (not merely inside it): all five digests match the recorded constants, and
`cmp` reports the three DSO forms and the rlib **byte-identical to the retained
candidate copies** in `court/frc4/mech01fix/candidate/`.

### 4.2 Negative controls (deliberately out-of-recipe runs)

| probe | what differs | result |
|---|---|---|
| **D** — no remap at all (`RUSTFLAGS` empty, CC without `-ffile-prefix-map`) | path handling | all four digests **differ**: archive `e034488b…`, rlib `55ceb33a…`, unstripped `6c26e9f5…` (73,076,024 B), DWARF `ab5277ae…` (63,637,600 B), stripped `11b6b21c…` (12,429,480 B), build-id `df9bc013…`. `.text` is **byte-identical** to the reproduction (`3f9f3883…`, 5,315,422 B) |
| **E/E2** — rustc/cargo 1.97.0 with `--ignore-rust-version` | toolchain | all four differ: archive `4c466d9b…`, unstripped `9c5833a1…` (74,281,240 B), DWARF `4ef856eb…`, stripped `f3dcfcc0…` (12,463,576 B), build-id `b9108b30…`; **`.text` itself differs** (`40b0afc1…`, 5,354,430 B) |
| **A-emptycache** — empty `CARGO_HOME`, network disabled | resolver metadata | build aborts before compiling: `error: no matching package named 'loom' found; location searched: crates.io index` (rc 101) |

---

## 5. Findings

### F1 (build-blocking; an environment input the manifest did not name — RESOLVED 2026-11-30)

An empty cargo home is **not sufficient** to build this crate, even though the
release library has no dependencies:

```
$ cargo build --release --lib --offline        # CARGO_HOME = empty directory
error: no matching package named `loom` found
location searched: crates.io index
required by package `openssl-rs v0.0.53`
```

The manifest declares `[target.'cfg(loom)'.dev-dependencies] loom = "0.7"` and
`Cargo.lock` pins `loom 0.7.2`; cargo resolves the full lock graph (including
dev-dependencies) even for `--lib`, and needs the **registry index summary** for
a locked package because `Cargo.lock` records versions and checksums but not
features/dependency lists.

This is exactly the dependency the brief warned about, and it is now measured
rather than suspected:

* A **pristine container of the cached court image** with
  `CARGO_HOME=/usr/local/cargo` fails identically (`cargo metadata` and
  `cargo build` both), and the image contains no `registry/` at all. The earlier
  reproductions must therefore have found the index in **court container state**
  rather than in the image or the recipe. That is an **inference**, not an
  observation: the historical containers' writable layers could not be read from
  this account, and are not needed — the brief's own record that the earlier
  batch "had to restore index metadata from a sibling court" is consistent with
  it, and the pristine-image control shows the dependency is real either way.
* The build-input manifest cannot name it: its six environment entries are the
  `<unset>` sentinel `5a42f60a…`, and `CARGO_HOME` contents are not inputs.
* **Index metadata alone is sufficient.** A fresh, independent
  `cargo fetch --locked` on the host (crates.io, not any court) produced a
  1,625,540 B sparse-index cache of 31 files, root
  `9126251117836e0be4b26e48e6c292a16583ade7db85add03136b972608f1977`. Seeding
  only `registry/index` (deleting `registry/cache` and `registry/src`) builds
  every artifact identically — **no crate source is downloaded or compiled**.
* Consequence for the claim: reproduction requires this metadata. It does not
  change the artifact (resolution happens before codegen and the lock pins the
  graph), and every run in §4 used the same index-only seed, so the digest
  equality is not an artifact of it — but an environment that starts with an
  empty cache cannot reproduce the build until the metadata is supplied.
  Recommended (not done here): declare the index metadata as an input of the
  recipe, or make the lock-only resolution possible (`--config` vending), so the
  hidden input becomes a named one.

**Resolved (2026-11-30).** The recommendation above was implemented rather than
left as advice. The 1,625,540 B / 31-file `registry/index` tree is now vendored
at `forensics/repro/crates-index/registry/index` (a fresh clone contains it, so
no fetch step is required), and `build_identity.py` derives it as the
**cargo-index** input family by walking the tree — it is not a hand-maintained
list. Each file is content-addressed at the position it occupies inside
`CARGO_HOME` (`registry/index/…`), so the family root is exactly the root
recorded in this finding, `9126251117836e0be4b26e48e6c292a16583ade7db85add03136b972608f1977`.
`--check` refuses an absent or empty family (`BI_FAMILY_MISSING`) and any
digest drift (`BI_FAMILY_DRIFT`). Proof by experiment, not argument: the sandbox
of §10, with an empty cargo cache and `--network none`, resolves `loom 0.7.2`
from these bytes alone and builds the artifact; the same sandbox without them
still fails with exactly the `no matching package named 'loom'` error quoted
above.

### F2 (the path remap is load-bearing, and only for non-executable content)

Without `--remap-path-prefix` (probe D), the artifacts do not reproduce, but the
**code is unchanged**: `.text`, `.rodata`, `.eh_frame`, `.data.rel.ro`,
`.dynsym`, `.dynstr` and `.comment` hash identically. The differences are
confined to:

* `.debug_str` +11 B (and the DWARF that references it),
* `.strtab` +327 B, and `.symtab` from entry 10319 onward — a path-bearing local
  symbol name,
* `.note.gnu.build-id`, which follows from the above.

So the claim "the artifact is path-independent" is true **only because the recipe
remaps the checkout path to `/build/src`**. The remap is part of the recipe, not
an incidental convenience; without it, the deployment DSO's bytes carry the
build path even after `--strip-debug` (the retained `.symtab`/`.strtab` are the
carrier — the earlier decision to keep `.symtab` is why the stripped form is
sensitive too).

### F3 (the toolchain is a hard input, enforced by the manifest)

```
$ cargo +1.97.0 build --release --lib --offline
error: rustc 1.97.0 is not supported by the following packages:
  openssl-rs@0.0.53 requires rustc 1.98.1
```

With `--ignore-rust-version` the build completes and **every artifact differs**,
including `.text` (5,354,430 B vs 5,315,422 B). Digest equality is therefore not
claimed across compiler versions, and there is no evidence that it could hold:
the artifact is bound to `rustc 1.98.1 (48a229cea 2026-09-01)`. `rust-version`
and `rust-toolchain.toml` are part of the identity, and the refusal is the
desired behaviour.

### F4 (manifest completeness was true for the rustc unit and false for the packaging step — RESOLVED 2026-11-30)

The sandbox experiment was run three times because it kept finding real,
different things:

* **B** — 917 manifest files + `forensics/tools/{build_identity,implemented_surface,phase2_shell}.py`,
  `evidence/frc4/split_strip.py`, `artifacts/phase2/libcrypto.ld`: the archive
  and the **build-input root `750827b0`** reproduced, then the packaging step
  died with `ModuleNotFoundError: No module named 'atlas_common'`.
* **B2** — with the rest of `forensics/tools/` and the authority symbol atlas:
  same result, then `atlas_common.AtlasError: build records missing:
  forensics/atlas/BUILD_RECORDS.json`.
* **B3** — with `forensics/atlas/` (minus `phase22/`) added: **all four artifacts
  and the build-input root reproduce**.

Conclusion, stated precisely: the release **build-input manifest is complete for
the rustc/archive unit under this variation** (917 inputs suffice to reproduce
`563817bc…` and re-derive root `750827b0…`), but the DSO is produced by a
packaging step whose inputs — the generators, the authority symbol atlas,
`BUILD_RECORDS.json` and the version script — are **outside** the manifest. This
extends the limitation already recorded in `CANONICAL-BUILD.md` §2.1 ("the
release manifest is not a test-profile manifest"): it is also not a
DSO-packaging manifest. A consumer reproducing only the library needs the 917
files; a consumer reproducing the deployment DSO additionally needs the named
recipe artefacts, which `build_identity.py` does not enumerate.

**Resolved (2026-11-30).** The packaging inputs are now a declared family.
`forensics/repro/PACKAGING-INPUTS.json` names the entry points
(`implemented_surface.py`, `phase2_shell.py`, `build_identity.py`,
`build_phase2.sh`, `split_strip.py`) and the data files (the authority registry,
the default-authority alias, `BUILD_RECORDS.json`, the implemented-surface seed,
the two authority symbol atlases, and `artifacts/phase2/libcrypto.ld`).
`build_identity.py` derives the **Python import closure** of the entry points
itself, so `atlas_common` and `elf_symbols` are inputs because they are imported,
not because a human remembered them; the family is 15 files with root
`b8277dc7…` for the current candidate and `ecab9017…` for source `eea6f810`.
An absent declaration, an absent entry point or an absent data file is a named
refusal, never an omission. §10 reproduces the DSO from exactly these files.

### F5 (a gitignored tree is part of the build-input identity)

| authority tree | inputs | root |
|---|---|---|
| absent (git archive alone) | 911 (905 files + 6 env) | `05e176b8c4cdb192c232da027347caaa5f8302c65868dd87a5c43183a7f95628` |
| present (verified root `27d9917b…`, 5,873 files) | 923 (917 + 6) | `750827b099702836b2b001d29b7a63e05c85185d7c0c9118354a2c59d7f10866` |

The 12 extra entries are exactly the `include_str!` files
(`…/test/recipes/30-test_evp_data/evpkdf_argon2.txt`, ten ML-KEM/ML-DSA vectors,
`test/slh_dsa.inc`). The artifacts are identical either way — the release library
never reads them — but the **build-input root is not path/environment-independent
of this gitignored tree**. A reproduction that does not restore the tree gets
the correct DSO and a *different* input root; that must be stated rather than
silently reconciled. This is the same class of declared-but-unshipped input
`CANONICAL-BUILD.md` §1.1 identified.

### F6 (retention inconsistency, not caused by this batch)

`CANDIDATE-44ed26db.md` §3 names the archive at
`court/frc4/mech01fix-target/release/libopenssl_rs.a` with
`563817bc…` / 170,341,366 B. That path now holds
`136bf0f48f7a19fa3e99322c912067dd2c942c1f127057c0c48ec79ed3324488`
(170,493,728 B, mtime 2026-11-29 22:37), i.e. it was rebuilt after the receipt's
build (21:35) by a later job in the same target directory. The **retained
candidate copies** in `court/frc4/mech01fix/candidate/` still match the receipt
(`44ed26db…`, `c39aeb18…`, `e44afcdb…`, rlib `f3cf4df7…`), and this batch's A4
outputs are byte-identical to those copies. Reported, not repaired: the receipt's
path is not content-addressed even though its digest is.

---

## 6. Memory (four quantities, separately)

Every build container: cgroup cap **4 GiB** (4,294,967,296 B), `--memory-swap=4g`,
`--memory-reservation=4g`, `--pids-limit=2048`, `--cpus=4`. Observed peaks are
cgroup `memory.peak` read **inside** the build container after `cargo build`
(preceded by a 0.5 s `memory.current` sampler whose maximum is also shown).
`oom`, `oom_kill` and `oom_group_kill` were **0 in every run**.

| run | cgroup `memory.peak` | sampled max (`memory.current`) | cap | host reserve² |
|---|---:|---:|---:|---:|
| A | 2,328,305,664 B / 2.17 GiB | 2,293,243,904 B / 2.14 GiB | 4 GiB | ≈10 GiB |
| A2 | not persisted³ | 2,344,390,656 B / 2.18 GiB | 4 GiB | ≈11 GiB |
| A3 | 2,744,152,064 B / 2.56 GiB | 2,701,692,928 B / 2.52 GiB | 4 GiB | ≈10 GiB |
| A4 | 2,810,310,656 B / 2.62 GiB | 2,783,838,208 B / 2.59 GiB | 4 GiB | ≈11 GiB |
| B (archive only) | 2,295,914,496 B / 2.14 GiB | 2,269,245,440 B / 2.11 GiB | 4 GiB | ≈11 GiB |
| B2 (archive only) | 2,376,060,928 B / 2.21 GiB | 2,361,925,632 B / 2.20 GiB | 4 GiB | ≈11 GiB |
| B3 (four artifacts) | not persisted³ | 2,313,011,200 B / 2.15 GiB | 4 GiB | ≈11 GiB |
| C (umask 077) | 2,297,638,912 B / 2.14 GiB | 2,243,223,552 B / 2.09 GiB | 4 GiB | ≈10 GiB |
| D (no remap) | 2,315,632,640 B / 2.16 GiB | 2,295,914,496 B / 2.14 GiB | 4 GiB | ≈10 GiB |
| E (1.97.0, archive) | 2,672,119,808 B / 2.49 GiB | 2,635,829,248 B / 2.46 GiB | 4 GiB | ≈8 GiB |
| E2 (1.97.0, four artifacts) | 2,449,293,312 B / 2.28 GiB | 2,419,326,976 B / 2.25 GiB | 4 GiB | ≈8 GiB |
| F (altbase) | 2,504,216,576 B / 2.33 GiB | 2,481,561,600 B / 2.31 GiB | 4 GiB | ≈10 GiB |
| A-emptycache (failed) | 49,025,024 B / 0.05 GiB | — | 4 GiB | ≈10 GiB |

² host reserve = host `MemAvailable` measured before the run (14–15 GiB;
12 GiB before E/E2) minus the 4 GiB cap. `MemAvailable` recorded inside each
container at build start was 15.2–15.6 GiB.

³ Only A4's cgroup peak was persisted (`logs/A4.memory`); the other peaks were
printed by `build.sh` to each run's output and are quoted from it. The retained
per-run artefacts are the `memory.current` sampler maximum (`logs/<tag>.mem`) and
the `memory.events` line, which shows `oom 0 / oom_kill 0` for every run.

**`RLIMIT_DATA`.** No per-process data limit was set in these runs
(`rlimit_data_kib=unlimited`); the cgroup cap was the only ceiling and no run
approached it (max 2.62 GiB). This differs from the court's 4 GiB
`RLIMIT_DATA`; **no `RLIMIT_DATA` abort occurred**, and none is being reported.
The largest observed peak (2.81 GB) is consistent with the recorded release
profile peak (2.69 GiB cgroup) and remains under the 4 GiB `AGENTS.md` §6.1 row.

---

## 7. Not exercised, and why

* **A second physical machine, kernel or CPU** — none exists here. This is the
  whole of the independence that could not be achieved.
* **A different compiler/linker version** — exercised only in the *failing*
  direction (1.97.0). No configuration produced the digest with a different
  compiler, and none is claimed.
* **A different OS distribution** — not attempted: the recipe pins a Debian
  base image; changing the distribution is a recipe change and would confound
  “environment” with “different toolchain” for a result already shown to be
  sensitive to the compiler.
* **cgroup v1, a different filesystem type (overlay vs ext4 vs tmpfs), a
  different CPU count, a different clock (wall-time/NTP skew), SELinux/AppArmor**
  — not varied. `TZ` and the hostname were (V7/V8); the wall clock was not.
* **Miri/ASan/ctgrind on this artifact** — not run here; not this batch's axis.
* **DSSE/Rekor attestation of this evidence** — not run.

---

## 8. The strongest defensible claim

> The FRC-4 deployment candidate (stripped DSO `e44afcdb…`, build-id
> `7678ec50…`) and its three companions (`44ed26db…`, `c39aeb18…`,
> `563817bc…`) reproduce **byte-for-byte, with the same build-input root
> (`750827b0…`)**, from source `eea6f810` in six independently provisioned
> container venues that differ in image build, base-image digest, uid/gid,
> home, filesystem locations, hostname, locale, timezone, `TMPDIR`, umask,
> container instance and cgroup, with the crate cache empty of sources and the
> network disabled — and also from a sandbox containing only the 917
> manifest-listed build inputs plus the recipe's generators.

> **This is not independent reproduction.** It is one physical host, one
> kernel, one CPU architecture and one compiler/linker/runtime version. The
> artifact is demonstrably bound to that toolchain (F3), and the reproduction
> additionally depends on a named-but-unnamed-in-the-manifest input: 1.7 MB of
> crates.io **index metadata** (F1), because an empty cargo cache cannot resolve
> the locked `loom` dev-dependency offline. The identity of the artifact is
> also path-dependent unless the recipe's remap is applied (F2).

A claim of “independently reproduced” would require a second host with a
different kernel and, ideally, a different compiler build, and would still have
to carry F2 and the authority-tree acquisition (§10) as named conditions.
Neither is available here, and none is asserted. F1 is no longer one of the
conditions: §10 reproduces the candidate from 963 manifest-listed files with an
empty cargo cache and no network, so the registry metadata is a declared input
rather than an undocumented dependency.

---

## 9. Re-running this batch

```sh
# source snapshot (recreates the two inputs used above)
git archive --format=tar eea6f810 -o court/frc4/indep/src-eea6f810.tar
cp court/frc4/indep/src-eea6f810.tar court/frc4/indep/src-eea6f810-authority.tar
tar -rf court/frc4/indep/src-eea6f810-authority.tar -C . \
    forensics/authorities/src/openssl-3.6.4      # verified: root 27d9917b…, 5,873 files

# index-only cargo seed (independent of any court)
docker run --rm --network bridge --memory=4g --memory-swap=4g \
  -v "$PWD/court/frc4/indep/cargo-seed:/seed" -v "$PWD/court/frc4/indep/../repro/44-a/src:/src:ro" \
  -e CARGO_HOME=/seed -w /src openssl-rs-court-indep:1 cargo fetch --locked
# keep only /seed/registry/index (root 91262511…, 31 files)

sh court/frc4/indep/run.sh A4 openssl-rs-court-indep:2 de_DE.UTF-8 \
  Pacific/Kiritimati indep-a4 022 1 "" \
  court/frc4/indep/src-eea6f810-authority.tar \
  /abs/path/court/frc4/indep/cargo-seed
```

`run.sh` provisions a docker volume, extracts the tar as root, chowns it to uid
2001, then starts a **new** container (clean cgroup) as `2001:2001` with
`--network none`, the varied environment, and `build.sh <tag> <src> <out>
<target> <remap> [toolchain]`. Logs, per-section evidence and the four artifacts
land in `court/frc4/indep/<tag>/out/` (gitignored). The record of every run in
this document is in `court/frc4/indep/<tag>/out/logs/`.

---

## 10. F1 and F4 closed by declaration and by experiment (2026-11-30)

This section is a later batch, prepared on `staging` = `a8cf0734` plus the
tooling and evidence changes it describes. It changes no Rust source, so no
library-test gate applies; the tool tests and the experiments below are the
evidence.

### 10.1 What was declared, and where

| input family | declaration | content-addressed by |
|---|---|---|
| **source** (unchanged) | cargo dep-info + `build.rs` output + mandatory manifests | `build_identity.py` top-level `inputs`/`root` |
| **cargo-index** (new, F1) | the files themselves, vendored at `forensics/repro/crates-index/registry/index` | `build_identity.py` family `cargo-index`, per-file sha256 at the `CARGO_HOME` position `registry/index/…` |
| **packaging** (new, F4) | `forensics/repro/PACKAGING-INPUTS.json` (entry points + data files) | `build_identity.py` family `packaging`, per-file sha256 plus the Python import closure it derives |

The manifest schema is now `openssl-rs.build-input-identity/v2`. The top-level
`inputs`/`root`/`input_count` keep their previous meaning (the source family), so
every earlier receipt's source identity is unchanged; `families`,
`total_input_count` and `manifest_root` are additive. `build_identity.py --check`
compares every family, refuses an absent family (`BI_FAMILY_MISSING`) and any
family drift (`BI_FAMILY_DRIFT`), and returns 0 on the current candidate.

| family | files | root |
|---|---:|---|
| source (`eea6f810`, authority tree present) | 923 (917 files + 6 env) | `750827b0…` (unchanged) |
| source (current candidate) | 923 (917 files + 6 env) | `e0becc2c…` |
| cargo-index | 31 (1,625,540 B) | `91262511…` (the F1 root, reproduced); tree root `ce44d55b…` |
| packaging (`eea6f810` tool bytes) | 15 | `ecab9017…` |
| packaging (current candidate) | 15 | `abd87c97…` |

Why the index is vendored rather than fetched: 1.6 MB is small enough that
committing it makes a fresh clone genuinely self-sufficient, and a fetch would
reintroduce a network input into the reproducibility claim. The bytes are stable
(the sparse-index cache carries an `etag`, not a timestamp);
`forensics/repro/crates-index/README.md` gives the install command, the
re-obtaining procedure and both roots for a third party.

### 10.2 Iterations: three, each finding one thing

Sandbox = a fresh docker volume containing **only manifest-listed files**,
seeded with the vendored index (or not, for the negative control), run with
`--network none` and an empty cargo cache. Reference = the same source built in
the varied venue. Every run is at the 4 GiB cgroup cap, `CARGO_BUILD_JOBS=4`,
one at a time.

| iteration | sandbox contained | outcome | what it added |
|---|---|---|---|
| SB1 | source family only (917 files) | **fails** `error: no matching package named 'loom' found; location searched: crates.io index` | nothing — this is F1 reproduced |
| SB2 | + cargo-index (948 files) | archive and rlib reproduce; manifest step **fails** `python3: can't open file '…/forensics/tools/build_identity.py'` | + cargo-index (31 files) |
| SB3 | + packaging (963 files) | **succeeds**: all five digests and both roots identical | + packaging (15 files) |

The manifest tool now reports the packaging gap itself: in SB2 it stops at the
first missing packaging input (`forensics/tools/build_identity.py`) instead of
the later `ModuleNotFoundError: atlas_common`. For source `eea6f810`, SB5 needed
**one** sandbox iteration because the three families were already complete; no
new input was discovered.

### 10.3 Digests

| run | venue / input | archive | rlib | unstripped | DWARF | stripped | build-id | source root | manifest root |
|---|---|---|---|---|---|---|---|---|---|
| V2 | current candidate, full tree (tool bytes D1) | `e5925f85` | `3453b5c3` | `304575af` | `1c926ac7` | `34d5ae15` | `d9b19e55` | `e0becc2c` | `6e4002ad` |
| SB3 | current candidate, 963 files (D1) | `e5925f85` | `3453b5c3` | `304575af` | `1c926ac7` | `34d5ae15` | `d9b19e55` | `e0becc2c` | `6e4002ad` |
| SB4 | current candidate, 963 files, altbase + umask 077 (D1) | `e5925f85` | `3453b5c3` | `304575af` | `1c926ac7` | `34d5ae15` | `d9b19e55` | `e0becc2c` | `6e4002ad` |
| **SB6** | current candidate, 963 files, **final tool bytes D2** | `e5925f85` | `3453b5c3` | `304575af` | `1c926ac7` | `34d5ae15` | `d9b19e55` | `e0becc2c` | `f82c952c` |
| V3 | `eea6f810`, authority tree **absent** | `563817bc` | `f3cf4df7` | `44ed26db` | `c39aeb18` | `e44afcdb` | `7678ec50` | `05e176b8` (911) | `5a94e757` |
| V4 | `eea6f810`, authority tree present | `563817bc` | `f3cf4df7` | `44ed26db` | `c39aeb18` | `e44afcdb` | `7678ec50` | `750827b0` (923) | `55c6154a` |
| **SB5** | `eea6f810`, **963 files (961 unique)** | `563817bc` | `f3cf4df7` | `44ed26db` | `c39aeb18` | `e44afcdb` | `7678ec50` | `750827b0` (923) | `55c6154a` |

SB5's four DSO/rlib outputs are `cmp`-identical to the retained candidate in
`court/frc4/mech01fix/candidate/`, and `.text` is
`3f9f3883…` / 5,315,422 B, as recorded in §4. V3/V4 also reproduce the F5
result: the authority tree changes the source root and not the artifact.

**D1/D2.** `build_identity.py` is itself a declared packaging input, which is the
correct behaviour but has a visible consequence: the `tree_root` field added in
the final edit moved the packaging root from `b8277dc7…` (D1, used by
V2/SB3/SB4) to `abd87c97…` (D2) and the current manifest root to `f82c952c…`.
The artifact is unchanged, and **SB6** re-runs the whole experiment from the
D2 manifest so the completeness claim is bound to the final bytes, not to the
earlier ones.

The manifest for source `eea6f810` is committed at
`evidence/frc4/BUILD-INPUTS-eea6f810.json`; the manifest `build_identity.py
--check` validates is the tracked `…/atlas-refresh/build-inputs-0.0.53-release.json`
(current candidate, root `e0becc2c…`).

### 10.4 Variation on the completed manifest

* **SB3** is the completed current-candidate manifest under the full variation:
  user/uid 2001, `/srv/indep/…` paths, `de_DE.UTF-8`, `Pacific/Kiritimati`,
  hostname `indep-sb3`, `TMPDIR` inside the volume, umask 022, empty cargo cache,
  `--network none`, a fresh image and cgroup.
* **SB4** repeats it on the **different base-image digest** (`openssl-rs-court-altbase:1`),
  `fr_FR.UTF-8`, `Europe/Paris`, hostname `indep-sb4` and **umask 077**.
* **SB5** repeats it for source `eea6f810` on `openssl-rs-court-indep:2`.
* **SB6** is the final-byte binding: the same variation as SB3, run from the
  manifest regenerated after the last tool edit (`f82c952c…`).

All four reproduce the same digests. `getent hosts static.crates.io` and
`github.com` return NXDOMAIN in every build identity record.

### 10.5 Memory (four quantities, separately)

Every build container: cgroup cap **4 GiB** (4,294,967,296 B),
`--memory-swap=4g`, `--memory-reservation=4g`, `--pids-limit=2048`, `--cpus=4`.
Host `available` was **14 GiB** immediately before every run, so
`cap = min(4g, available − 8g) = 4g`, host reserve ≈10 GiB. `RLIMIT_DATA` was
unlimited in these containers; no `RLIMIT_DATA` abort occurred. `oom`,
`oom_kill` and `oom_group_kill` were **0** in every run.

| run | observed peak (cgroup `memory.peak`) | sampled max (`memory.current`) | cgroup cap | host reserve |
|---|---:|---:|---:|---:|
| V2 (current, full) | 2,660,478,976 B / 2.48 GiB | 2,611,265,536 B / 2.43 GiB | 4 GiB | ≈10 GiB |
| SB1 (fails at resolve) | 39,325,696 B / 0.04 GiB | — | 4 GiB | ≈10 GiB |
| SB2 (fails at manifest) | 2,735,968,256 B / 2.55 GiB | 2,677,272,576 B / 2.49 GiB | 4 GiB | ≈10 GiB |
| SB3 (success) | 2,652,008,448 B / 2.47 GiB | 2,583,162,880 B / 2.41 GiB | 4 GiB | ≈10 GiB |
| SB4 (success, altbase) | 2,978,406,400 B / 2.77 GiB | 2,923,741,184 B / 2.72 GiB | 4 GiB | ≈10 GiB |
| V3 (`eea6f810`, 911) | 2,794,557,440 B / 2.60 GiB | 2,702,884,864 B / 2.52 GiB | 4 GiB | ≈10 GiB |
| V4 (`eea6f810`, 923) | 2,633,887,744 B / 2.45 GiB | 2,608,324,608 B / 2.43 GiB | 4 GiB | ≈10 GiB |
| SB5 (success, `eea6f810`) | 2,572,910,592 B / 2.40 GiB | 2,527,633,408 B / 2.35 GiB | 4 GiB | ≈10 GiB |
| SB6 (success, final bytes) | 2,622,636,032 B / 2.44 GiB | 2,571,661,312 B / 2.39 GiB | 4 GiB | ≈10 GiB |

The largest observed peak in this batch (2.98 GB) is below the recorded release
profile peak row in `AGENTS.md` §6.1 and well below the 4 GiB cap.

### 10.6 The new completeness claim, and what is still undeclared

> **Claim.** The FRC-4 candidate (stripped DSO `e44afcdb…`, build-id
> `7678ec50…`) and its companions reproduce byte-for-byte with source root
> `750827b0…` from a sandbox containing **only the 963 files named by the
> extended manifest** (961 unique paths), with an empty cargo cache, the
> crates.io index supplied only as the vendored metadata, and the network
> disabled. The same construction reproduces the current candidate
> (`34d5ae15…`, build-id `d9b19e55…`, source root `e0becc2c…`) from the final
> manifest bytes (SB6).

> **Fresh clone.** For everything the repository contains, a fresh clone plus
> the manifest is now sufficient: crate sources, the packaging tools and the
> registry index are all tracked, so there is **no fetch step** for them. The
> artifact itself reproduces from 911 source files without the authority tree
> (V3). The **input root `750827b0…`** additionally requires the gitignored
> authority tree (F5); that is a documented acquisition step
> (`forensics/authorities/SOURCE_MANIFEST.3.6.4.json`, `authority_acquire.py`,
> verified by `authority_source_check.py`, root `27d9917b…`, 5,873 files), not an
> omission. No other network step remains.

The phrase “sufficient” is about **inputs**, not about skipping the build:
`build_identity.py --check` deliberately requires cargo's dep-info, so a fresh
clone builds once and then checks (an underivable set is `BI_DEPINFO_MISSING`, a
refusal). Only `forensics/repro/crates-index/registry/index` is installed into
`CARGO_HOME`; the README beside it is documentation and is not part of the
cargo-index root.

Still undeclared, stated rather than hidden:

* the **host-side harness** (`court/frc4/indep/run.sh`, `build.sh`) is gitignored
  scratch, not a candidate input. The commands it runs are tracked
  (`forensics/tools/build_phase2.sh`, `evidence/frc4/split_strip.py`), and both
  are in the packaging family; the harness itself must be re-typed by a third
  party.
* **cargo's own `.fingerprint` dep-info and build-script output** are read to
  *derive* the source family, but they are build output, not inputs. They are
  regenerated by the build.
* `implemented-surface.json` is both a declared seed and an output of the
  packaging step. The recipe runs `build_identity.py --write` before
  `implemented_surface.py` regenerates it, so the manifest records the seed; the
  regenerated content is a deterministic function of the archive and the
  declared symbol atlas, and SB3/SB5 show the DSO does not depend on the seed's
  identity beyond that.
* the manifest is not a **test-profile** manifest (`CANONICAL-BUILD.md` §2.1);
  this batch did not change that limitation.

### 10.7 Checks run

```
$ python3 -m unittest forensics.tools.tests.test_build_identity -v   # 20 tests, OK
$ python3 forensics/tools/build_identity.py --check --profile release
build-inputs: ok: the candidate's build-input root matches its manifest    # rc 0
$ python3 forensics/tools/frc_package.py --write && … --check              # rc 0
```

No Rust source changed in this batch, so `cargo test --lib` was not required
and is reported as **NOT_RUN** for this section; the artifact equality above is
stronger evidence about the build than a unit-test pass would be.
