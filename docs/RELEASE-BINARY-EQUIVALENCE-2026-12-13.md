# Release/debug binary equivalence — 2026-12-13 (revised)

> **Revision note.** The analysis in §§1–9 below compares two *independently
> compiled* binaries (`ecc96ff1…` release, `1a9ced35…` debug-split) and was
> correct to refuse them. It is retained as **historical evidence at the 0.0.66
> identity**. Under the canonical-build decision in §0, a release is now always
> built at `debug = 2`, its DWARF is split out, and the **shipped file is the
> stripped sibling of one single build**. §§10–13 record the new evidence.

**Question.** The constant-time (CT) gate measured the **release-profile**
`libcrypto.so.3` with SHA-256 `ecc96ff1…` (run `49055469973`). The consumer
closures measured the **debug-split** `libcrypto.so.3` with SHA-256
`1a9ced35…` (runs `49053682790` / `49053685252`). Both derive from source tree
`5819ad05b`. May a release claim combine properties measured on the two
binaries as if they were one binary?

**Answer: no — not on this pair.** The executable sections are **not**
byte-identical, so the tool refuses and emits **no** equivalence witness. The
CT result is a property of `ecc96ff1…`; the closure results are properties of
`1a9ced35…`. They are different code.

---

## 0. Canonical-build decision (superseding update)

The review's decision is adopted: **stop trying to equate independently
compiled binaries.** The canonical build (`forensics/tools/build_phase2.sh`)
now always builds the release with `CARGO_PROFILE_RELEASE_DEBUG=2` (exported
`${CARGO_PROFILE_RELEASE_DEBUG:-2}`), splits the DWARF with
`evidence/frc4/split_strip.py`, installs/ships the **stripped** DSO, and retains
the unstripped debug-bearing sibling and `.debug` sidecar under
`artifacts/phase2/split/`.

Consequences:

* The release identity is the **shipped stripped DSO**. CT, closures and any
  other measurement must be taken on that file, not on a separately built
  release.
* The same-build pair (shipped stripped ↔ unstripped debug-bearing) is what
  `build_equivalence.py` compares; it is byte-identical in its executable
  sections by construction and is verified below (§11).
* The `0.0.66` pair in §§1–9 remains valid **at its own digests** and is not
  evidence about the new build.

---

## 1. Artefacts examined

| role | SHA-256 | size (bytes) | GNU build-id | run | source commit |
|---|---|---:|---|---|---|
| release DSO | `ecc96ff17fbe767dbc80ef8e9be6329e89eb35e3dd46412d1e00e0f9f5faa8e8` | 17,382,032 | `bc8ca4ec83b1f957a4fbc3b932dcaabc5a56d682` | `49055469973` | `b84e87da092a38657d9ebd7d0b396cf842ea1d9a` |
| debug-split DSO (stripped) | `1a9ced35a3fb4de28df2554ace8e3352056935d8a972146d528d3970960b3fd8` | 12,536,368 | `c67933900360ecb3a923e2a411637dfd280a8cab` | `49053682790` | `5819ad05bb8bb7336b751307ae9ff79833cd9377` |

The split report in the closure artefact (`closure/split/libcrypto.split-report.json`)
binds the unstripped input `864d02ee…`, the debug sidecar `20f7a983…`, and the
stripped DSO `1a9ced35…` to build-id `c679…`. The release DSO carries a
different build-id (`bc8c…`), so they are independent builds, not two views of
one build.

The companion closure run `49053685252` is named in the brief but was not
re-downloaded here; the candidate compared is the one in run `49053682790`,
whose digest matches the `1a9ced35…` named for both runs.

The CT run executes at commit `b84e87da…`, one commit after the closure run's
`5819ad05b…`. That is **not** a source divergence: both commits, and the
current `HEAD` (`a0fc31865…`), reproduce the same build-relevant digest
`76fb5e03b7b781ac5cfafeca8647b42865906cf4c835e2bf785251d2b5770ac2`
(see §3).

---

## 2. Method

New tool: `forensics/tools/build_equivalence.py`.

* ELF section parsing is reused from `forensics/tools/debug_sidecar_binding.py`
  (`Elf`, `Section`, `stream_equal`, `sha256_file`).
* For every section carrying `SHF_EXECINSTR` in either DSO (`.init`, `.plt`,
  `.plt.got`, `.text`, `.fini`), the tool requires the same name on both sides,
  file-backed bytes on both sides, and a byte-for-byte equality check. A
  missing section, a `SHT_NOBITS` section, a size mismatch, or a single
  differing byte is a refusal that names the section and counts the differing
  bytes and the first differing offset.
* Non-executable differences are listed and classified (build-id, debug info,
  toolchain comment, symbol table, relocation, hash/version, other). They are
  reported, not refused, because a release DSO and a debug-split DSO are
  expected to differ there.
* On success the tool emits an `equivalence_witness` whose
  `build_relevant_digest` is the digest recomputed by
  `claim_consistency.current_build_relevant_digest` over `src/`,
  `Cargo.toml`, `Cargo.lock`, `build.rs`, and the other build-relevant inputs,
  with `inputs` listing every path with its git object id and content SHA-256 so
  the aggregate can be re-derived. The witness is only emitted when the byte
  comparison succeeds.

The comparison ran with the admission cap `min(4 GiB, available − 8 GiB)`; on
the day `available` was 38 GiB, so the cap was 4 GiB.

---

## 3. Source-tree identity

`claim_consistency.current_build_relevant_digest` was evaluated at both run
commits and at `HEAD`:

| commit | build-relevant digest |
|---|---|
| `b84e87da092a38657d9ebd7d0b396cf842ea1d9a` (CT run) | `76fb5e03b7b781ac5cfafeca8647b42865906cf4c835e2bf785251d2b5770ac2` |
| `5819ad05bb8bb7336b751307ae9ff79833cd9377` (closure run) | `76fb5e03b7b781ac5cfafeca8647b42865906cf4c835e2bf785251d2b5770ac2` |
| `a0fc31865b5751a40aad3369105c4658d4848f0e` (`HEAD`) | `76fb5e03b7b781ac5cfafeca8647b42865906cf4c835e2bf785251d2b5770ac2` |

The source inputs are identical. The difference is the **build profile /
selection** (release vs debug-split), not the source. This is exactly why a
source-identity argument cannot substitute for a binary-equivalence argument:
the same build-relevant inputs produced different machine code.

---

## 4. Result: REFUSED — executable sections differ

The tool exits `1` (`REFUSED`) and emits no `equivalence_witness`.

| section | release size | debug size | differing bytes | first diff offset | identical |
|---|---:|---:|---:|---:|---|
| `.init` | 23 | 23 | 2 | 7 | **no** |
| `.plt` | 176 | 176 | 12 | 3 | **no** |
| `.plt.got` | 88 | 88 | 26 | 2 | **no** |
| `.text` | 5,360,910 | 5,371,406 | 5,178,231 | 0 | **no** |
| `.fini` | 9 | 9 | 0 | — | **yes** |

Section digests:

| section | release SHA-256 | debug SHA-256 |
|---|---|---|
| `.init` | `288b6d14d3eb8e851a2d9ddbdb5533ac79d8211c8e55cf65a2421481d88b12f3` | `9ee3b12cfb977058b621d78df8b5aa20928af36a19f59efaf1345f670093ac8d` |
| `.plt` | `2357d1d722afeacfafada075bd4af988848076045a4ec816995bb833bfbde1e3` | `a88cf517811f077fedd30308b3fa0fe9604f60449cec860421bbf5b438561b10` |
| `.plt.got` | `070c46ed8bf329986fdb667b3283a8dc879430b3e57bb3cfab13542dbbbdd947` | `d3a32531f6d8800c5fea71917a0164ce6012848353bf8c890af004644cf0b16a` |
| `.text` | `0821d05128848fca444a6106aeda9b951e3de78417ced95234e33e77801724bd` | `3da807924d1c0b2ac3eb2b2725b4ff05c8b3001f1d08fcb1cfb8b072d94c36d1` |
| `.fini` | `66e6f54550612182b4ad78f30b140dd08318b968db3878de2db65fef87dc04d7` | `66e6f54550612182b4ad78f30b140dd08318b968db3878de2db65fef87dc04d7` |

`.text` alone differs in 5,178,231 of the release section's 5,360,910 bytes
(the debug section is 10,496 bytes larger). `.fini` being identical confirms
the check is discriminating rather than a blanket rejection.

Refusals emitted (four, one per differing section):

```json
[
  {"code":"EXEC_SECTION_MISMATCH","section":".init","release_size":23,"debug_size":23,"differing_bytes":2,"first_difference_offset":7},
  {"code":"EXEC_SECTION_MISMATCH","section":".plt","release_size":176,"debug_size":176,"differing_bytes":12,"first_difference_offset":3},
  {"code":"EXEC_SECTION_MISMATCH","section":".plt.got","release_size":88,"debug_size":88,"differing_bytes":26,"first_difference_offset":2},
  {"code":"EXEC_SECTION_MISMATCH","section":".text","release_size":5360910,"debug_size":5371406,"differing_bytes":5178231,"first_difference_offset":0}
]
```

### Non-executable differences (reported, not a refusal)

28 non-executable sections differ; 8 are identical, including `.gnu.hash`,
`.gnu.version`, `.gnu.version_d`, `.gnu.version_r`, `.tdata`, `.tbss`,
`.comment`, and the unnamed null section.

Expected/explained differences:

* **`.note.gnu.build-id`** — 36 bytes both, 20 bytes differ at offset 16; the
  two independent builds have different build-ids (`bc8c…` vs `c679…`).
* **Debug information** — the release DSO retains eight `.debug_*` sections
  (`.debug_aranges`, `.debug_info` 1,405,537 B, `.debug_abbrev`, `.debug_line`,
  `.debug_frame`, `.debug_str` 2,011,056 B, `.debug_loc`, `.debug_ranges`); the
  debug-split stripped DSO has none. Expected: splitting removes debug info.
* **`.comment`** — identical (same toolchain string).

Size/layout differences that follow from different code and debug content:
`.rodata` (607,683 vs 609,363; 584,876 bytes differ), `.data.rel.ro`,
`.rela.dyn`, `.rela.plt`, `.eh_frame`, `.eh_frame_hdr`, `.gcc_except_table`,
`.dynamic`, `.got`, `.got.plt`, `.data`, `.init_array`, `.fini_array`,
`.dynsym`, `.dynstr`, `.symtab`, `.strtab`, `.shstrtab`, and `.bss`
(12,416 vs 12,408, `SHT_NOBITS`).

These are consistent with two different builds. They do not by themselves
prove the code differs — that is what §4 does.

---

## 5. What this means for combining CT and closure

Because `.text` (and `.init`, `.plt`, `.plt.got`) differ, the CT timing result
and the consumer-closure results are measurements of **different instruction
streams**. They may not be presented as properties of "one binary".

To make a combined claim admissible, one of the following is required:

1. rerun the CT gate against the exact closure DSO (`1a9ced35…`); or
2. rerun the consumer closures against the exact CT DSO (`ecc96ff1…`); or
3. supply an equivalence argument for the exact pair that actually holds.

Option 3 is unavailable for this pair: the tool's byte comparison fails, and
`forensics/tools/build_equivalence.py` will refuse any future invocation on
these digests unless the artefacts change. An appeal to the shared
build-relevant digest (`76fb5e03…`) does not help: identical source inputs
under different build profiles are precisely how two different binaries arise
from one tree.

The machine-readable report lives at `/var/tmp/m7-equivalence-report.json`
(working artefact) with `"verdict": "REFUSED"`,
`"executable_sections_identical": false`, and no `equivalence_witness` key.

---

## 6. Honest scope

This result proves, for these two exact digests:

* the executable sections are **not** byte-identical;
* therefore the two binaries do not carry the same code, so properties of one
  cannot be transferred to the other without a new measurement.

It does **not** prove either build is or is not reproducible from scratch, and
it says nothing about the debug sidecar (`20f7a983…`) or the unstripped
split-pair (`864d02ee…`) beyond the split report's own binding.

Had the executable sections matched, the emitted witness would prove **only**
code-section equality at the two digests. It would still not prove
reproducibility from scratch, equality of non-executable sections
(relocations, data, exception tables, symbol versioning), or behavioural
equivalence of the two profiles. Those are separate claims requiring separate
evidence; they are not implied by a witness and are not made here.

---

## 7. Reproduction

```sh
free -g                       # available 38 GiB -> cap = min(4, 38-8) = 4 GiB
gh run download 49055469973 -D /var/tmp/m7-ct
gh run download 49053682790 -D /var/tmp/m7-ssh

systemd-run --user --scope -p MemoryMax=4G -p MemorySwapMax=0 -- \
  env TMPDIR=/var/tmp python3 forensics/tools/build_equivalence.py \
    --release /var/tmp/m7-ct/ct-release-gate-b84e87da092a38657d9ebd7d0b396cf842ea1d9a/artifacts/phase2/libcrypto.so.3 \
    --debug   /var/tmp/m7-ssh/consumer-closure-49053682790/closure/split/libcrypto.so.3.stripped \
    --source-commit b84e87da092a38657d9ebd7d0b396cf842ea1d9a \
    --source-commit 5819ad05bb8bb7336b751307ae9ff79833cd9377 \
    --report /var/tmp/m7-equivalence-report.json
# exit status 1: REFUSED, no witness
```

---

## 8. Tests

All Python ran under `systemd-run --user --scope -p MemoryMax=4G
-p MemorySwapMax=0` with `TMPDIR=/var/tmp`.

| check | result |
|---|---|
| `python3 -m py_compile forensics/tools/build_equivalence.py` | OK |
| `python3 forensics/tools/tests/test_build_equivalence.py -v` | **4 tests, OK** |
| `python3 -m unittest forensics.tools.tests.test_build_equivalence -v` | **4 tests, OK** |
| `python3 forensics/tools/tests/test_debug_sidecar_binding.py` (baseline, unchanged parser) | **12 tests, OK** |
| real-artefact run | exit 1, `REFUSED` |

The four control tests build synthetic ELFs and prove:

1. identical executable sections (with different build-id, `.comment`, and
   debug presence) produce a witness whose `build_relevant_digest` equals the
   digest `claim_consistency` recomputes and whose `inputs` re-derive it;
2. a **single differing byte** in `.text` refuses, names `.text` with
   `differing_bytes == 1`, and emits **no** witness;
3. an executable section present on only one side is refused
   (`EXEC_SECTION_MISSING`);
4. the CLI exit status matches the verdict (`0` equivalent, `1` refused).

---

## 9. Decision

* No equivalence witness is emitted for `ecc96ff1…` ↔ `1a9ced35…`.
* Do not combine the CT release measurement and the debug-split closure
  measurements in one release claim.
* Any future claim that crosses the two runs must carry either a new
  measurement on the exact DSO it cites, or a witness that
  `forensics/tools/build_equivalence.py` emits for the exact pair. On these
  digests the tool refuses.

---

## 10. New canonical build and its identity

Built from `staging` HEAD `bf113e671eba214079897815f9322b36d2677f29`, source
build-relevant digest
`76fb5e03b7b781ac5cfafeca8647b42865906cf4c835e2bf785251d2b5770ac2`.

The canonical script now performs one `debug = 2` build and derives two views
per library. `split_strip.py` records, in `<lib>.split-report.json`, the
whole-file digest of the retained unstripped file, the sidecar and the shipped
stripped file, the GNU build-id common to all three, and a digest of every
executable section plus an aggregate `executable_section_set_digest`.

| role | SHA-256 | size (bytes) | build-id |
|---|---|---:|---|
| libcrypto **shipped (stripped)** | `5424bfd717686b32277347bfcf041bfbe8ff02a731fdfbd1794f515a2c221fbb` | 12,553,120 | `54bca4c65b9092f49f96244b2d6d2675c7352672` |
| libcrypto unstripped (DWARF-bearing) | `c7cee99b0e53f1f6d2fc6d5d1b71405f6f21c7ecd2781b84dd97191b34e84e6b` | 71,769,952 | `54bca4c6…` |
| libcrypto `.debug` sidecar | `5aecdfe5dcf9c6bfa6daa8107a9362668bae17235f3c2e42a2507d09274fc83c` | 62,245,568 | `54bca4c6…` |
| libssl **shipped (stripped)** | `9b52169a0e0c0c3044210061c855b047cfa529422c7fe8aa540616d6c57e15a0` | 2,161,224 | `c4ee513a8abdc1746ec1f90e185d3ecd8b1d8977` |
| libssl unstripped (DWARF-bearing) | `26c353543f46a1185bfb48fe9b7786fff8ea0584842a556ac1f0607a749110e8` | 11,738,208 | `c4ee513a…` |
| libssl `.debug` sidecar | `3fb6dc7b3abc47c48f64b82df271676616804f555fe05587caa5b690b1c438bc` | 10,114,112 | `c4ee513a…` |

libcrypto executable-section digests: `.init`
`64bfc4847a02f3fe746465bd1ae893b444dd28957408d3fb251e536b18402d32`, `.plt`
`2afdd85f29d4e9f8706df9e5ca33e3a209d4b3a5b40a7f52f72651efe6dc9e38`, `.plt.got`
`03faaabf440e41a4d9c2cb1891ecdbabefbac4bf91aa44f1a9ca513c81a01a7b`, `.text`
`ec388309cae5a7537619f8c1b2112fe1e4703d0144c4305f3ef143803fa97091`, `.fini`
`6a4f3e5efc7c1f7ee7d6f21afd9ed040ba1d7f0b97bb12b016f5b176cc558bd8`; aggregate
`e89eaa14401a7ecf6eca4b444acf3b122c782f426fbbde65a1c302a792ccb843`.
libssl aggregate executable set
`3539d0159a3bad0df2f0320905d6488ac9563f627cfa37ed2b06de4e698d9f35`.

## 11. Same-build equivalence witness

`build_equivalence.py` was run with `--release` = shipped stripped,
`--debug` = retained unstripped:

| pair | verdict | compared executable sections | differing bytes |
|---|---|---|---|
| libcrypto | **EQUIVALENT** | `.init`, `.plt`, `.plt.got`, `.text`, `.fini` | 0 in every section |
| libssl | **EQUIVALENT** | `.init`, `.plt`, `.text`, `.fini` | 0 in every section |

The tool emitted an `equivalence_witness` for both (exit 0), binding
`source_commit` `bf113e671eba214079897815f9322b36d2677f29` and build-relevant
digest `76fb5e03…`. The bound artefacts are the digests in §10; both sides share
one build-id because they are one link. Reports:
`/var/tmp/n1b-evidence/equiv-libcrypto-pinned.json`,
`/var/tmp/n1b-evidence/equiv-libssl-pinned.json`.

**Scope (unchanged):** this proves code-section equality at those digests only.
It does not prove reproducibility from scratch, equality of non-executable
sections, or behavioural equivalence of two profiles.

## 12. Cost of `debug = 2` (indicative)

Same source, same pinned toolchain 1.98.1, same host, separate clean target
dirs, `CARGO_BUILD_JOBS=4`, one build at a time:

| profile | clean build | `libopenssl_rs.a` |
|---|---:|---:|
| `debug = 0` | 21.94 s | 45,575,936 B |
| `debug = 2` | 26.09 s | 167,194,248 B (+121,618,312 B, ×3.67) |

The *shipped* artefact does not grow: the stripped libcrypto DSO is
12,553,120 B, versus 17,392,824 B for a `debug = 0` DSO linked from the same
source. The cost is in the retained evidence: 71,769,952 B unstripped plus
62,245,568 B sidecar per library.

A short SHA-256 microbench (4 KiB buffer, 800k iterations, 5 interleaved runs,
taskset-pinned) gave best-of-five 1966.7 ns/op for the `debug = 0` DSO and
1970.6 ns/op for the shipped `debug = 2` DSO (**ratio 1.002**). **This is
indicative only.** Debug info does not change optimisation; a small layout-only
difference is expected, and this is **not** a performance claim.

## 13. Infrastructure deviation (honest scope)

These builds ran **outside the pinned court**, in a `bwrap` sandbox with a
**header-only** authority prefix
(`/var/tmp/authprefix-n1/openssl-3.6.4-production`, headers only), the pinned
Rust 1.98.1 via absolute toolchain paths, under `systemd-run`
`MemoryMax=8G`/`MemorySwapMax=0` (builds) and `4G` (Python/link). The canonical
script's Phase-2 court step aborted at `court_abi_version` because a header-only
authority has no `lib/libcrypto`; it exited 1 **after** producing and installing
the split pair. Therefore:

* the digests above are a **local build identity**, not a court-reproduced
  release identity;
* the pinned court build (built authority, pinned image) must be re-run at the
  frozen commit before any release claim cites these bytes;
* after committing the script/tool changes, the freeze must be regenerated so
  the witness's source identity covers the new build tooling.
