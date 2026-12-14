# Debug-sidecar binding — build-id + executable-section equality + digest (2026-12-12)

An external review asked that the detached DWARF sidecar be bound to the closure
subject by more than a GNU build-id (plus a SHA-256 recorded elsewhere). A
build-id is an **identifier**, not a content proof: a different build can share
it, and a build can forge it. This note records the added content checks, the
refusal codes, the evidence, and the honest limit of what they establish.

It does not change any safety or compatibility claim; it hardens the identity
binding of an analysis input. `safe_compatible` is unchanged.

## 1. What was added

`forensics/tools/debug_sidecar_binding.py` is a self-contained verifier (ELF
section headers parsed in Python; `readelf -S -W` is at most a cross-check, never
the parser of record). Given the stripped DSO, its detached sidecar, optionally
the unstripped input, and a recorded digest, it asserts four independent checks:

| check | what it asserts |
|---|---|
| `build_id` | the GNU build-id is identical in the stripped DSO, the sidecar, and (when given) the unstripped input. |
| `executable_sections` | for every section with `SHF_EXECINSTR` in the stripped DSO, the same-named section in the input that bears the sidecar has **byte-identical** contents (streamed, never materialised). |
| `debug_digest` | the sidecar's SHA-256 equals the digest recorded in the receipt/identity (e.g. the split report's `whole_file.debug.sha256`). |
| `section_table` | the allocatable, non-`SHT_NOBITS` section names and sizes agree between the stripped DSO and the non-debug sections of the input, with debug sections excluded by name (`.debug_*`, `.zdebug_*`, `.gnu_debuglink`). |

The verifier is wired into `.github/workflows/split-build.yml` after the existing
sha256/build-id checks (inside the `closure_debug=split` sidecar-install gate), so
a mismatch fails the job before any consumer analysis binds DWARF to the
subject. The pre-existing checks are kept unchanged.

## 2. Refusal codes

Each failure is distinct, both as a stable string and as a process status
(`EXIT_CODES` in the tool):

| code | exit | meaning |
|---|---:|---|
| `SIDECAR_UNREADABLE` | 2 | the sidecar cannot be read |
| `INPUT_UNREADABLE` | 3 | the stripped DSO or input cannot be read |
| `SIDECAR_NOT_ELF` | 4 | the sidecar is not an ELF file |
| `NOT_ELF` | 5 | a stripped DSO / input is not an ELF file |
| `NO_SECTION_TABLE` | 6 | no usable section header table |
| `RECEIPT_UNREADABLE` | 7 | the receipt is absent or not JSON |
| `BUILD_ID_ABSENT` | 8 | a required GNU build-id is missing |
| `BUILD_ID_MISMATCH` | 9 | build-ids disagree |
| `EXEC_SECTION_MISSING` | 10 | an executable section is absent from the input |
| `EXEC_SECTION_UNAVAILABLE` | 11 | bytes are unavailable (`SHT_NOBITS`); pass `--input` |
| `EXEC_SECTION_MISMATCH` | 12 | executable-section bytes differ |
| `SECTION_TABLE_MISMATCH` | 13 | allocatable section names/sizes disagree |
| `DEBUG_DIGEST_ABSENT` | 14 | no expected sidecar digest was supplied/recorded |
| `DEBUG_DIGEST_MISMATCH` | 15 | the sidecar SHA-256 differs from the record |

The tool fails closed: an unreadable input, a missing build-id, or a missing
digest is a refusal, never a silent pass. Without `--input` it can still prove
build-id and digest, but executable byte equality is refused with
`EXEC_SECTION_UNAVAILABLE`, because `objcopy --only-keep-debug` replaces
non-debug section contents with `SHT_NOBITS`.

## 3. Evidence

### Unit controls — `forensics/tools/tests/test_debug_sidecar_binding.py`

Synthetic ELF fixtures built by hand (no external tools). **12 tests, all
passing**, covering:

1. a correct pair verifies (all four checks);
2. **the key negative control**: the same build-id with a different `.text`
   verifies the build-id check yet is refused with `EXEC_SECTION_MISMATCH`;
3. a wrong recorded digest is refused with `DEBUG_DIGEST_MISMATCH`;
4. a nonexistent stripped DSO is refused with `INPUT_UNREADABLE`, a nonexistent
   sidecar with `SIDECAR_UNREADABLE`, and a non-ELF file with `NOT_ELF`;
5. build-id mismatch, section-table size mismatch, executable section missing,
   missing-input byte-equality refusal, receipt digest honoured, and a missing
   receipt key refused.

The negative control is the point: a build-id-only binding accepts test 2; this
verifier rejects it.

### Retained real pair — `/var/tmp/cl-48970797497/…/closure/split/`

Run against the retained split from run `48970797497`, using the unstripped
input at `/var/tmp/cl-48970797497/split-pair/` (its SHA-256 equals the split
report's `whole_file.unstripped.sha256`). Both members **VERIFIED**:

| member | build-id | `.text` size | `.text` sha256 | sidecar sha256 |
|---|---|---:|---|---|
| libcrypto | `5c1050ca29bc2a87d02c0f59391a98a87be063e7` | 5,394,510 | `bf040ceb…1436` | `d2f323c9…5691` |
| libssl | `ff269f19336534471579f439c83a319c17bc5657` | 1,037,940 | `ed2f3556…e3a9` | `520f925c…7cbd` |

`.init`, `.plt`, `.plt.got`, `.text` and `.fini` were byte-identical in each
pair; each sidecar digest equalled its split report's `whole_file.debug.sha256`.

## 4. What this proves, and what it does not

**Establishes.** For the exact pair under test: (a) the build-id is shared by
the stripped DSO, the sidecar and the unstripped input; (b) every executable
section kept in the stripped DSO has the same bytes in the input the sidecar was
split from; (c) the allocatable non-debug section table is consistent; and
(d) the sidecar is the exact file whose digest the receipt records. Together
these make a build-id-only (or forged-build-id-only) pairing insufficient: the
content must also agree.

**Does not establish.**

- It does not prove the sidecar and the stripped DSO came from the **same link**
  if an adversary controls both and forges the build-id *and* supplies a
  matching input with the claimed `.text`. It raises the cost from "share an
  identifier" to "reproduce the executable bytes the receipt names" — it is not
  a signature and not a provenance proof.
- It does not re-derive or validate the DWARF, and it does not prove the
  sidecar's debug sections correspond to the executable sections; that is the
  attribution question (`LIMIT-0001`), not this binding.
- It does not make the input's identity trustworthy: `--input` is trusted to be
  the file the sidecar was split from. On the workflow path that link is the
  build output `artifacts/phase2/<lib>.so.3`, whose digest the split report also
  records as `whole_file.unstripped.sha256`.
- It does not replace the receipt and build-id assertions; it is retained
  alongside them.

## 5. Reproduce

```sh
python3 forensics/tools/debug_sidecar_binding.py \
  --stripped court/closure/split/libcrypto.so.3.stripped \
  --sidecar court/closure/split/libcrypto.so.3.debug \
  --input   artifacts/phase2/libcrypto.so.3 \
  --receipt court/closure/split/libcrypto.split-report.json \
  --receipt-key whole_file.debug.sha256 \
  --report  court/closure/split/libcrypto.sidecar-binding.json
```

Run the tool and its controls inside the memory-capped court, per the standing
OOM rules; the verifier streams section bytes and whole-file digests, so its
peak is bounded by its chunk size, not by the DSO size.
