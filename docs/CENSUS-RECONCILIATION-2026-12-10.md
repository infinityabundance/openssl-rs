# Memory-safety census reconciliation — 2026-12-10

**Scope.** Reconcile the two memory-safety census instruments used by the
`safe-c33` campaign at the 2026-12-10 staging state: the published text census
(`unsafe_census.py --write-delta`) and the compiler-backed inventory
(`v1_census.py --compiler-json`). This document records the agreement between
them and the one classification difference. It is **not** a new safety claim.

## A. The two instruments

| | text census | compiler-backed inventory |
|---|---|---|
| tool | `forensics/memory-safety/campaign/safe-c33/unsafe_census.py --write-delta` (deterministic) | `forensics/memory-safety/campaign/safe-c33/atlas-refresh/v1_census.py --compiler-json` |
| input | source walk, comment/literal-stripped | `cargo clippy --lib --tests --message-format=json -- -W unsafe_code` (the inventory's recorded `commands` field also names `clippy::undocumented_unsafe_blocks` and `clippy::missing_safety_doc`) |
| record | committed `forensics/memory-safety/campaign/safe-c33/atlas-refresh/post-census-delta.json` | scratch `/var/tmp/v1-candidate-freeze.json` |
| recorded identity | `source_head 921d1f384`; pinned census `c09eef8b9` | `source_head baf0302dc`; libcrypto `0ba5490f…`; libssl `2db69850…` |
| population | `current_tree.src_rs_files = 941` | `identity.src_rs_files = 941` |

Both records report the same **941-file** source population. They name different
generation identities, so nothing here asserts that the two runs hashed
byte-identical trees; the reconciliation rests on the shared 941-file population
and on the class agreement in §B–§C.

The compiler inventory resolved **62,897 unique compiler sites** from the clippy
JSON — `UNSAFE_BLOCK` 48,775, `UNSAFE_FN_DEF` 13,718, `UNSAFE_IMPL` 342,
`UNSAFE_TRAIT` 10, `UNSAFE_EXTERN_BLOCK` 52 — and **75,037 lexical
operations**. These site and operation counts describe inventory size; they are
not a safety result.

## B. Where the instruments agree

Both instruments enumerate the same **941 files** and agree exactly on the
safety-positive classes:

| class | text census | compiler inventory (`partition.recomputed.partition_test_first`) |
|---|---:|---:|
| `ZERO_UNSAFE` | 118 | 118 |
| `BOUNDARY_COVERED` | 15 | 15 |
| safety-positive total | 133 | 133 |

`ZERO_UNSAFE` + `BOUNDARY_COVERED` is 133 in both. The text census also records
`unaccounted_files = 0`.

## C. The one difference: two files between `PARTIAL` and `TEST_ONLY`

| class | text census | compiler inventory |
|---|---:|---:|
| `PARTIAL` | 786 | 788 |
| `TEST_ONLY` | 22 | 20 |
| total | 941 | 941 |

The residual divergence is exactly **two files**, and it lies entirely between
`PARTIAL` and `TEST_ONLY`: the compiler-backed test-first partition places two
files in `PARTIAL` that the text census classifies as `TEST_ONLY` (788 − 786 =
2; 22 − 20 = 2). `ZERO_UNSAFE` and `BOUNDARY_COVERED` are unchanged (118 / 15).

This is a test-detection/classification-method difference — test-first
attribution in the compiler inventory versus the text census's `cfg(test)`
gating — **not a source change**. The numbers are arithmetic identities from the
two partitions; this document does not adjudicate which classifier is
authoritative for those two files.

## D. The recorded 877 partition is historical

The compiler inventory's `partition.recorded` is **877 files = 92
`ZERO_UNSAFE` / 18 `BOUNDARY_COVERED` / 761 `PARTIAL` / 6 `TEST_ONLY`**, sourced
from `ATTRIBUTION.md` / `post-census-delta.json` (census `c09eef8b9` plus a
9-file delta). That is a historical bookkeeping partition, pre-dating the
2026-12 delta. It is **not** the fresh measurement and must not be compared with
the 941-file partition as though `92 → 118` were a change: the two cover
different populations with different instrumentation. The fresh measurement is
the 941-file `partition.recomputed` in §B–§C.

## E. The "54 closure-zero-production files" figure is a different metric

The release-facing **54 closure-zero-production files** figure is a different
metric — *closure-zero-production*, not `ZERO_UNSAFE`. It is not reconciled here
and must not be compared with 92 or 118 as though the three were the same count.

**2026-12-12 addendum (reconciled at HEAD `f37d1ec86`).** The 54 is the subset
of the **646-file union of the nine mechanism path closures** that has zero
production operations, computed by the text census at this HEAD: 46
`ZERO_UNSAFE` + 8 `TEST_ONLY`. It is a subset of the 137 files the same scan
finds with zero production operations (118 `ZERO_UNSAFE` + 19 `TEST_ONLY`; the
other 3 of the 22 `TEST_ONLY` files carry production operations), not a rival
count. Published in `ATTRIBUTION.md` §“Published baseline —
2026-12-12”.

## F. Conclusion

- Both instruments measure the same **941-file** population and agree on the
  safety-positive classes: **118 `ZERO_UNSAFE`** and **15 `BOUNDARY_COVERED`**.
- The only difference is a **2-file `PARTIAL`/`TEST_ONLY` split**, attributable
  to a test-detection/classification-method difference, not a source change.
- The 877 recorded partition is historical; the fresh measurements are the
  941-file population.

This is a **reconciliation, not a new safety claim**. It does not establish
`SAFETY_DISCHARGED` or `SAFE_COMPATIBLE`, does not discharge any per-site
obligation, and is **not** a claim that the 941-file figures are a published
release qualification. Two instruments agreeing on a population count and a
class partition is not proof that any individual site's contract holds.

## G. Reproduction and references

- Text census: `unsafe_census.py --write-delta` →
  `forensics/memory-safety/campaign/safe-c33/atlas-refresh/post-census-delta.json`
  (`combined_partition`, `unaccounted_files`).
- Compiler inventory: `v1_census.py --compiler-json` from
  `cargo clippy --lib --tests --message-format=json -- -W unsafe_code` →
  `/var/tmp/v1-candidate-freeze.json` (`census.method`,
  `partition.recomputed`, `partition.recorded`).
- Release note: `docs/RELEASE-0.0.66.md`.

## H. Contract backlog (2026-12-10)

A bounded `# Safety`-contract pass landed **174 unsafe functions** across five
commits: `crypto_abi` 48, `x509` 32, context/BIO/EVP/SSL 43, provider 51. Per
the corrected scanner the production undocumented-unsafe baseline fell from
**233 to 182**; the pass recorded **0 refusals** — every function could carry a
truthful contract — and no test was newly ignored.

This is progress on the contract backlog, not a discharge. A `# Safety` comment
is not a validated precondition, and **182 production unsafe functions remain
undocumented**. The **next census freeze** is what must confirm both the count
and the class partition; until then this figure is the corrected scanner's, not
a frozen identity.
