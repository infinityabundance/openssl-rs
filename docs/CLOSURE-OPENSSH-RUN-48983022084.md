# OpenSSH consumer-closure run `48983022084` — intermediate v2 result

**An intermediate v2 measurement, not the authoritative graduation evidence.**
This run is at source `1ad739e6`, which **predates** the `strndup`/`memdup`
ownership change `a3276c0c6`. The derived `safe_compatible` is `true` under the
v2 closure discipline, but the source identity is not the frozen source the
graduation will be adjudicated at. The authoritative evidence will be the
frozen-source re-run **`48986414219`** (head `a34bc679b`), which contains
`a3276c0c6`; at recording time that run is **in progress**.

- Recorded: 2026-12-12. Repository branch `staging`, HEAD `32f09012e`
  (`c3ae24c50` plus one docs-only commit). Nothing here is committed by the
  adjudicator.
- Run: `48983022084`, workflow `split-build`, ref `ci/closure`, event
  `workflow_dispatch`, created `2026-12-12T14:02:02Z`, completed
  `2026-12-12T14:53:46Z`, conclusion **success**.
- `closure_debug=split`, family `openssh`; `L4_L7_ENABLED: false` (no L4/L7
  functional lane in this run).
- Artifacts: `consumer-closure-48983022084` (id `16622611665`) and `split-pair`
  (id `16622253831`).

## 1. Identity (recomputed from the retained bytes)

The receipt's own candidate identity is the **stripped, same-link** DSO whose
DWARF lives in the external `.debug` sidecar. The artifact retains every
derivation plus the split reports.

| role | file in artifact | size (B) | sha256 (recomputed) | receipt field |
|---|---|---:|---|---|
| candidate `libcrypto.so.3` | `closure/split/libcrypto.so.3.stripped` | 12,556,536 | `f334726806e5111aba03d51081845275f2f003c871c25eaf59f503111f2e4787` | `candidate_identity.libcrypto_so_3_sha256` — **match** |
| candidate `libssl.so.3` | `closure/split/libssl.so.3.stripped` | 2,161,224 | `ee88148ca1e34c325e0d5c383b7c8ada9d93084f6d91aece55a8bff71c44c1ad` | `candidate_identity.libssl_so_3_sha256` — **match** |
| `libcrypto` DWARF sidecar | `closure/split/libcrypto.so.3.debug` | 62,213,768 | `d2f323c959e97abc7a80f4c7db3a9c09ad283a9262b7a7f0505e8055038a5691` | `candidate_identity.debug_file.sha256` — **match** |
| `libssl` DWARF sidecar | `closure/split/libssl.so.3.debug` | 10,081,232 | `520f925cf697c2cb849f7225b16346d3029a9e8058b6de40922b9ce428eb7cbd` | not a receipt field; matches `libssl.split-report.json` |
| analysed consumer `ssh` | `tmp/openssh-closure/closure-48983022084/install/bin/ssh` | 981,704 | `59f9b7529885599b9eba049963da8d50d432e8aee13e1f492be1c273a3aa545d` | `artifact_identity.sha256` — **match** |

- GNU build-id: `libcrypto` `5c1050ca29bc2a87d02c0f59391a98a87be063e7`, identical
  across unstripped/debug/stripped; `libssl`
  `ff269f19336534471579f439c83a319c17bc5657`, likewise. Both split reports are
  `verdict: VERIFIED` with `retained_section_mismatches: []`,
  `added_sections: []`.
- The separate `split-pair/` artifact holds the **unstripped pre-strip** inputs,
  bound by `IDENTITY.json` to source `1ad739e6`: `libcrypto.so.3`
  `5e1d630967d0ac449f1d97093b4cf30760d443f09a7ba919bbab6537c8f39aec`
  (71,758,704 B) and `libssl.so.3`
  `c65e02ad75b25f0b8dce27e2c844d6234117d2dde5e50dbfb0345f6109cd0e39`
  (11,705,336 B). These match `SHA256SUMS` and `IDENTITY.json`. They are the
  same build as the stripped candidates but are **not** the candidate digests
  and must not be quoted as such.
- Source identity: head `1ad739e6ce2441e80693eccb5a67d8cbd0f17734`, branch
  `ci/closure`; `tracked_tree_dirty: true`,
  `tracked_tree_dirty_build_relevant: false`,
  `build_relevant_dirty_path_count: 0` (12 tracked-dirty paths, all
  `artifacts/phase2/*` build outputs or `forensics/atlas/*` registers).
- Analysis tool: `forensics/tools/consumer_closure.py` v7, sha256
  `9fe2c630161b89e191aa8c93f36f65f81c975c68f358a5594612bb80101c1d63`
  (recomputed from the `1ad739e6` blob — **match** to `tool.sha256`), schema
  `openssl-rs/campaign/safe-c33/consumer-closure/v2`; generated
  `2026-12-12T14:53:09Z`.

## 2. Verdict

| field | value |
|---|---|
| `verdict.state` | **`ACCEPTED`** |
| `verdict.safe_compatible` | **`true`** |
| `verdict.reason` | `no refusal condition fired; all safe-compatible conditions hold; declared non-claims: LIMIT-0003` |
| `verdict.safe_compatible_failing_conditions` | `[]` |
| `verdict.material_non_claims` | `[]` |
| `refusals` (top level) | `[]` |
| reachable production obligations | **5 total, 5 `DISCHARGED`** (all `C_ABI_CONTRACT`) |
| `BLOCKED` / `UNKNOWN` | **0 / 0** |
| `counts.reachable_files` | 649 |
| `closure_discipline.exclusion_rows` | **246** |

All five derived conditions (the tool's `value` is the derived pass; `observed`
is the raw predicate):

| condition | `value` | `observed` |
|---|---|---|
| `no_refusals` | **true** | `0` |
| `no_blocked_or_unknown_obligations` | **true** | `{"BLOCKED": 0, "UNKNOWN": 0}` |
| `no_failing_exclusions` | **true** | `0` |
| `disposition_conflicts_not_enforced` | **true** | `false` (no conflict enforced) |
| `build_relevant_tree_clean` | **true** | `false` (build-relevant tree not dirty) |

## 3. Closure discipline

| field | value |
|---|---|
| `exclusions_failing` | **0** |
| `failing_ids` | **`[]`** |
| `exclusions_explained_by_declaration` | `{"count": 1, "ids": ["EX-OPENSSH-LIMIT-0003"]}` |
| `refused_non_claims` | `[]` |

Category breakdown (`closure_discipline.categories`):

| category | rows | passing | failing |
|---|---:|---:|---:|
| `production-operation-exclusions` | 5 | 5 | 0 |
| `documented-enrolment-exclusions` | 37 | 37 | 0 |
| `indirect-target-drops` | 0 | 0 | 0 |
| `unresolved-indirect-sites` | 201 | 201 | 0 |
| `analysis-limit-omissions` | 3 | 2 | 0 (`non_claim: 1`, `explained_by_declaration: 1`) |

Declared non-claims carried by the verdict:

| `id` | `material_limit` | statement |
|---|---|---|
| `LIMIT-0003` | **`false`** | the residual bound is a may-bound, not a completeness proof |

Its `claim_impact` is that an over-approximation admits more targets and cannot
remove a reachable one, so it cannot hide reachable code; the falsifier is a
reachable function found with no materialised-address source admitted by the
bound. `material_limit: false` is what the receipt records; the limitation is
made legible, not waived.

## 4. Residual-site index verification

The receipt's `edge_provenance.residual_site_index` is
`schema openssl-rs/campaign/safe-c33/residual-site-index/v1`,
`algorithm sha256-ordered-digest-chain/v1`, `shard_size 1000`,
`shard_count 3`, `total_records 2557`, root
`137136330e385c4247133fe0f8d1b8fe0e7c10c7da78b21005af15799432ac17`, over
`court/tmp/v4-consumer-closure/edge-records.59f9b7529885599b.residual-{ordinal:05d}.jsonl`.

The run receipt does not serialize the verifier's `verified` boolean (only the
row counts are embedded). The verifier was therefore **re-run** here with
`forensics/tools/closure_discipline.py::residual_site_index`, whose blob is
byte-identical at `1ad739e6` and `staging` HEAD
(`sha256 9fec3c5e31c43edd818325ad271de43d65113e23846beec2d5c6b2a6861642cb`), against
the retained shards and sidecar. Result:

| field | value |
|---|---|
| `present` | `true` |
| `verified` | **`true`** |
| `root` / `recomputed_root` | `137136330e385c…432ac17` / **identical** |
| `shard_count` / `shards_verified` | 3 / **3** |
| `total_records` | 2,557 |
| `population_size` / `population_identities` | 2,557 / **2,557** |
| `identity_count` | 2,557 |
| `matches_population` | **true** |
| `reachable_functions` | 9,102 |
| `duplicate_identities`, `missing_identities`, `unexpected_identities` | `[]`, `[]`, `[]` |
| `refusals` | **`[]`** |

**No `CD_RESIDUAL_INDEX_*` refusal occurred.** The sidecar digest
(`f4de5d2a…`), its 51,206 lines, and the reachability-ledger digest
(`90b47500…`) all verified. The records now carry the canonical top-level
`dso_sha256` equal to the candidate digest — a retained shard record begins:

```json
{"call_site": …, "class": …, "dso": "libcrypto.so.3",
 "dso_sha256": "f334726806e5111aba03d51081845275f2f003c871c25eaf59f503111f2e4787",
 "function": "0x16bc40", …}
```

This is the defect recorded in the "Superseded check" section of
`docs/CLOSURE-OPENSSH-RUN-48970797497.md` (that receipt carried no `dso_sha256`
and would now refuse) **resolved at this identity**: records are bound by
artifact digest, not by module name.

Scope, as the verifier's own docstring states: this establishes exact set
equality between the shard records and the population *the analysis derived*
(the receipt's reachable-function ledger and edge-record sidecar). It does not
prove the reachability analysis itself is complete; a site omitted from both the
sidecar and the ledger is invisible to it.

## 5. Precision

`precision.inlined_ranges.totals`:

| field | value |
|---|---|
| `files` | 1,222 |
| `ranges` | 294,657 |
| `inlined_instances` | 405,073 |
| `attributed_instances` | **405,073** |
| `unattributed_instances` | **0** |
| `unattributed_breakdown` | all six counters `0` |
| `unattributed_samples` | `[]` |
| `abstract_subprograms` | 83,000 |

`precision.analysis_read_set`:

| field | value |
|---|---|
| `read_set.read_set_complete` | **true** |
| `read_set.input_count` / `expected_count` | 6 / 6 |
| `read_set.missing` / `extra` | `[]` / `[]` |
| `read_set.candidate_binding.all_match` | **true** (1 row: `libcrypto.so.3`, recorded / installed / inventory sha256 all `f3347268…`, `match: true`) |
| `declared_union_section_count` / `observed_section_count` | 27 / 25 |
| `undeclared` | `[]` |
| `declared_not_observed` | `.bss`, `.tbss` (declared but not read — expected) |
| `within_declared` / `declaration_covers_observed` | **true** / **true** |
| `read_set.root` | `733068efbaeffe838e8382138d9450da59de4f6ba77c3d3cff114696cf268686` |

`precision.totals`: 51,206 indirect sites, 47,886 resolved, 3,320 unresolved,
**2,557 reachable unresolved**, 1,974 target-bounded, 545 contract-bounded, 38
closed-target-set, **0 unclassified**.

Closure graph: `converged: true`, 2 rounds, 9,102 reachable functions,
`reachable_functions_sha256 90b47500…`.

## 6. What this run is — and is not

**It is** a v2-discipline measurement at `1ad739e6` in which all five recorded
conditions hold, 5/5 production obligations are `DISCHARGED`, 0 of 246
exclusions fail, attribution is 405,073/405,073, the read-set is complete and
candidate-bound, and the residual-site index now verifies with digest-bearing
records.

**It is not** the authoritative graduation evidence, because the source predates
`a3276c0c6` (`refactor: construct 18 strndup/memdup owners from the seam call,
removing raw adoption`). Confirmed mechanically: `a3276c0c6` is a **descendant**
of `1ad739e6` (`git merge-base --is-ancestor 1ad739e6 a3276c0c6` → true; the
reverse → false). The run also predates `4314fcac1` (sidecar binding by
executable-section bytes), `902b65999` (independent `openat` read-set trace) and
`5f9ddf3c3`/`a34bc679b` (later CT witness and ABI-refreeze commits). None of
those is claimed here.

The receipt's own `non_claims` also constrain the reading, verbatim:

> "This is a reachability measurement, not a memory-safety proof and not a
> SAFE_COMPATIBLE promotion."

> "DISCHARGED means an existing committed receipt covers the exact site; this
> tool did not re-audit, re-run or independently review that receipt."

Also: no crate build, test, Miri, ASan or cryptographic court was run by
`consumer_closure.py`; the upper bound is a function-level linked-code
over-approximation, not a whole-program call graph; the analysis identity is
over `.text` and the symbol table, not byte-for-byte reproducibility; the
dynamic-trace axis is absent; and this receipt is `family: openssh` only, so no
other consumer family is affected. `L4_L7_ENABLED` was `false`, so there is no
L7 functional evidence in this run either.

**Adjudication independence.** This record is author-adjudicated (the maintainer
and the same trust domain), not independently adjudicated (`AGENTS.md` §15,
§23 article 5).

## 7. The authoritative evidence

The frozen-source re-run is **`48986414219`** (workflow `split-build`, ref
`ci/closure`, head `a34bc679b72a32b146c4e88d4063570950665a24`), started
`2026-12-12T14:36:41Z` and **in progress** at the time of recording. `a34bc679b`
contains `a3276c0c6`. The graduation verdict should be taken from that run, at
its own artifact digests, when it completes — not from this intermediate result
and not by carrying this run's digests forward.

## 8. Validation performed for this record

No Rust build, test or benchmark was run. `gh`, `jq`, `sha256sum` and the
residual-index verifier were the only tools.

- `gh run download 48983022084 -D /var/tmp/cl-48983022084` — success; receipt
  `closure/openssh-split-debug-closure.json` (28,003,866 B), the split
  derivations, the `ssh` binary, the three residual shards and the 1,416,951,095
  B sidecar present.
- `sha256sum` of the retained stripped DSOs, debug sidecars and `ssh` — all
  match the receipt (§1); `split-pair/SHA256SUMS` and `IDENTITY.json` match the
  unstripped inputs.
- `jq` extraction of `verdict`, `closure_discipline`, `precision.inlined_ranges`,
  `precision.analysis_read_set`, `precision.totals`, `graph.closure`,
  `edge_provenance`, `counts`, `refusals` — values transcribed above.
- Residual-index verifier run under `systemd-run --user --scope`
  (`MemoryMax=4G`, `MemorySwapMax=0`, `TMPDIR=/var/tmp`), with
  `available = 23 GiB` measured immediately before it and host reserve
  `≈ 19 GiB`; `verified: true`, `refusals: []`.
- `git status --short` at the end of the recording: only the documentation
  changes named in the session TODO edit.
