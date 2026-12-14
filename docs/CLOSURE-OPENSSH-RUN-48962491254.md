# OpenSSH consumer-closure run `48962491254` — ACCEPTED at 7 failing exclusions

Status: **run record only.** It advances no `SAFE_COMPATIBLE` claim, discharges no
obligation by being written, and does not graduate OpenSSH. The derived
`safe_compatible` is **`false`** and the one failing condition is named.

- Date recorded: 2026-12-12. Repository branch at recording: `staging`, HEAD
  `14f6733d9`. Nothing here is committed.
- Run: `48962491254` (workflow `split-build`, ref `ci/closure`, head
  `58a66d890feba1c45ec5eca947b2160bce73ffe6`). Inputs `closure=true`,
  `closure_debug=split`, `l4_l7=false`. Job result: **success**.
- This is the first **debug-split** OpenSSH closure carrying both (a) the
  `DW_AT_specification` attribution fix and (b) the streaming readelf fix
  (`58a66d890`, which superseded the run that died with `MemoryError` on a
  `readelf` dump above 4 GiB).
- Predecessor: `docs/CLOSURE-OPENSSH-RUN-48908178554.md` (3 failing, head
  `f7082dac9`). The failing count rose to 7, but the row **granularity changed**:
  see §4 — the comparison is not like-for-like.

## 1. Identity (independently verified against the artifact's own DSO bytes)

The receipt's candidate is the **stripped, same-link** DSO whose DWARF lives in
the external `.debug` sidecar. The artifact retains all three derivations of each
DSO (unstripped, debug, stripped) plus the split report that binds them.

| role | file in artifact | sha256 (recomputed) | receipt field |
|---|---|---|---|
| candidate `libcrypto.so.3` | `closure/split/libcrypto.so.3.stripped` (12,519,392 B) | `9a578a41e61644b323cbff903c1787b9155088493afcfae7f298f274783a9ea5` | `candidate_identity.libcrypto_so_3_sha256` — **match** |
| candidate `libssl.so.3` | `closure/split/libssl.so.3.stripped` (2,161,224 B) | `ee88148ca1e34c325e0d5c383b7c8ada9d93084f6d91aece55a8bff71c44c1ad` | `candidate_identity.libssl_so_3_sha256` — **match** |
| `libcrypto` DWARF sidecar | `closure/split/libcrypto.so.3.debug` (61,736,296 B) | `ec235057c13b7fb2a4a824f495fd5c3141f4acf5f7e386d8b1251c01265ef4ef` | `candidate_identity.debug_file.sha256` — **match** |
| `libssh` analysed binary | `tmp/openssh-closure/.../install/bin/ssh` (981,704 B) | `95d5fdcf59f640314e0785e7ebd3a98cb0fdf1d7389bc3ec4ec7eab8b65c5dd6` | `artifact_identity.sha256` — **match** |

- GNU build-id for the `libcrypto` trio is `7a2c9f09955f5961ae6ee771098bdf1e15ea6529`,
  identical across unstripped/debug/stripped (`libcrypto.split-report.json`,
  `verdict: VERIFIED`). The receipt records the same `debug_file.gnu_build_id`
  and `shipped_dso_gnu_build_id`, and `candidate_is_stripped_same_link: true`.
- The separate `split-pair/` artifact holds the **unstripped pre-strip** inputs:
  `libcrypto.so.3 = 217977da3ace81e14b113dbf5a3fb238ca31254485c65ac1ee6e9e7392c26584`
  (71,244,352 B) and
  `libssl.so.3 = c65e02ad75b25f0b8dce27e2c844d6234117d2dde5e50dbfb0345f6109cd0e39`
  (11,705,336 B). `libcrypto.split-report.json` / `libssl.split-report.json` bind
  these to the stripped candidates above as the same build (same build-id,
  `retained_section_mismatches: []`, `added_sections: []`). They are therefore
  **not** the candidate digests and must not be quoted as such.
- Source identity: head `58a66d890feba1c45ec5eca947b2160bce73ffe6`, branch
  `ci/closure`; `tracked_tree_dirty_build_relevant: false`,
  `build_relevant_dirty_path_count: 0`. The 12 tracked-dirty paths are build
  outputs under `artifacts/` and two `forensics/atlas/*` registers, none
  build-relevant.
- Analysis tool: `forensics/tools/consumer_closure.py` v7,
  `sha256 657e499900db6cb1fa625a8b8094d155bab4b4a75adaeed58ed3cc8971a6356d`,
  schema `openssl-rs/campaign/safe-c33/consumer-closure/v2`; generated
  `2026-12-12T11:30:59Z`.

## 2. Verdict

| field | value |
|---|---|
| `verdict.state` | `ACCEPTED` |
| `verdict.safe_compatible` | **`false`** |
| `verdict.safe_compatible_failing_conditions` | `["no_failing_exclusions"]` |
| `verdict.reason` | `no refusal condition fired; safe-compatible conditions failing: no_failing_exclusions; declared non-claims: LIMIT-0003` |
| `refusals` | `[]` |
| reachable production obligations | **5 total, 5 `DISCHARGED`** (all `C_ABI_CONTRACT`) |
| `BLOCKED` / `UNKNOWN` | **0 / 0** |
| v1 uncontracted operations | 202 |
| exclusion rows (`closure_discipline.exclusion_rows`) | **246** |
| `closure_discipline.exclusions_failing` | **7** |
| `exclusions_explained_by_declaration` | `{count: 1, ids: ["EX-OPENSSH-LIMIT-0003"]}` |

All five derived conditions, with the tool's `value` (derived pass) and
`observed` (raw predicate; from `safe_compatible_conditions` in
`consumer_closure.py`, `value: true` for `disposition_conflicts_not_enforced`
means `enforced is False`, and `value: true` for `build_relevant_tree_clean`
means `build_dirty is False`):

| condition | `value` | `observed` |
|---|---|---|
| `no_refusals` | **true** | `0` |
| `no_blocked_or_unknown_obligations` | **true** | `{BLOCKED: 0, UNKNOWN: 0}` |
| `no_failing_exclusions` | **false** | `7` |
| `disposition_conflicts_not_enforced` | **true** | `false` (no conflict enforced) |
| `build_relevant_tree_clean` | **true** | `false` (build tree not dirty) |

Declared non-claim carried by the verdict: `LIMIT-0003` (residual may-bound),
`material_limit: false`; `verdict.material_non_claims` is `[]`. It is emitted in
`verdict.declared_non_claims` and named in the reason; it is made *legible*, not
waived.

## 3. The seven remaining rows

Category breakdown (`closure_discipline.categories`):

| category | rows | passing | failing |
|---|---|---|---|
| `production-operation-exclusions` | 5 | 5 | 0 |
| `documented-enrolment-exclusions` | 37 | 37 | 0 |
| `indirect-target-drops` | 0 | 0 | 0 |
| `unresolved-indirect-sites` | 201 | 194 | **7** |
| `analysis-limit-omissions` | 3 | 2 | 0 (`non_claim: 1`, `explained_by_declaration: 1`) |

`closure_discipline.failing_ids` is present and is exactly:

```
EX-OPENSSH-RESID-0010
EX-OPENSSH-RESID-0011
EX-OPENSSH-RESID-0076
EX-OPENSSH-RESID-0081
EX-OPENSSH-RESID-0082
EX-OPENSSH-RESID-0092
EX-OPENSSH-RESID-0193
```

All seven are `unresolved-indirect-sites`: concrete, materialised `reg-top`
indirect `call *%rax` / `jmp *%rax` sites in `libcrypto.so.3` with no per-site
target resolution (e.g. `idx 10`: function `0x170160`, call site `0x1701cc`,
`jmp *%rax`; `idx 193`: function `0x1cefb0`, call site `0x1cf476`). They are
**rows, not dropped omissions**: each names the exact edge, and none is covered by
a declared non-claim.

`EX-OPENSSH-LIMIT-0001` **does not appear** in `failing_ids` (nor anywhere else in
the receipt); `EX-OPENSSH-COV-0001` and `EX-OPENSSH-LIMIT-0004` likewise no longer
appear as failing rows.

## 4. Inlined-range attribution (`precision.inlined_ranges`)

The receipt field is `precision.inlined_ranges.totals`:

| field | value |
|---|---|
| `files` | 1,219 |
| `ranges` | 289,259 |
| `inlined_instances` | 398,757 |
| `attributed_instances` | **398,757** |
| `unattributed_instances` | **0** |
| `abstract_subprograms` | 83,067 |
| `unattributed_breakdown` | `unresolvable_decl_file: 0`, `unresolvable_file_index: 0`, `unresolvable_call_file: 0`, `abstract_origin_missing: 0`, `instance_without_ranges: 0`, `abstract_without_instance: 0` |
| `unattributed_samples` | `[]` |

Attribution rule recorded: *abstract `DW_AT_decl_file` index, with a bounded
`DW_AT_specification` fallback, resolved through the carrying unit's
`.debug_line` file-name table; `DW_AT_call_file` resolved as a completeness
check*. So `LIMIT-0001` is satisfied **by attribution** (every inlined instance
has a file), not by admission, and the `analysis-limit-omissions` category shows
`failing: 0` for that row. (The run reports 398,757 total instances; this is the
figure for this sidecar and is not asserted equal to the 408,775 that
`docs/LIMIT-0001-DWARF-SPEC-CHAIN-2026-12-12.md` recorded for its retained
sidecar.)

## 5. Analysis read-set witness

Field `precision.analysis_read_set.read_set`:

| field | value |
|---|---|
| `read_set_complete` | **true** |
| `missing` | `[]` |
| `extra` | `[]` |
| `candidate_binding.all_match` | **true** |
| `candidate_binding.rows` | 1 row: `libcrypto.so.3` — recorded / installed / inventory sha256 all `9a578a41…`, `match: true` |

The read-set is complete (no declared input unobserved, no undeclared input
observed) and every recorded candidate DSO digest equals the installed and
inventory digests.

## 6. The streamed residual-site index (streaming fix)

`edge_provenance.residual_site_index` is present:
`schema openssl-rs/campaign/safe-c33/residual-site-index/v1`,
`algorithm sha256-ordered-digest-chain/v1`, `shard_size 1000`, `shard_count 3`,
`total_records 2517`, `root 7e6eb4b95b37c18d7cb2e8921be656f7d25bd3162eabdbcd63fba51596b2674f`.
`total_records` equals `precision.totals.reachable_unresolved_sites` (2517). The
artifact retains all three shards
(`edge-records.95d5fdcf59f64031.residual-00000/00001/00002.jsonl`) plus the full
sidecar (`edge-records.95d5fdcf59f64031.jsonl`, 1,443,714,809 B), so the
upload-glob caveat from run `48908178554` is satisfied here.

This explains the 3 → 7 count change honestly. The predecessor's single coverage
row (`EX-OPENSSH-COV-0001`, a truncated sample) is gone; the streamed index now
enumerates the reachable unresolved sites exactly, and seven concrete `reg-top`
sites are reported **individually** as failing rows. The result is finer-grained,
not a claim that the code became less safe: the same population (2,517) is now
enumerated, of which the embedded 200-site sample surfaces seven unresolved
`reg-top` edges.

## 7. What this does not establish

- **`ACCEPTED` is not `SAFE_COMPATIBLE`.** No refusal fired, but
  `safe_compatible` is a separate derived predicate and is **`false`** on
  `no_failing_exclusions` at 7.
- **`SAFE_COMPATIBLE` is not true; A7 is not done.** Exactly one condition is not
  met: `no_failing_exclusions` (`value: false`, `observed: 7`). The other four
  conditions are `true`. See `docs/SESSION-TODO-2026-12-12.md` A7.
- **Declared non-claims are part of the claim.** `LIMIT-0003` remains emitted and
  named; it is not an exemption.
- **Seven concrete rows still fail the independently checkable bar.** They are
  `unresolved-indirect-sites`; resolving them is real work, not admission.
- **One consumer.** OpenSSH only. `l4_l7=false`: no L7/functional claim, no
  independent review, no cryptographic or constant-time result.
- **The receipt is cited, not committed.** See §9.

## 8. The sentence to quote

> At run `48962491254` (`58a66d890`, first debug-split OpenSSH closure with the
> `DW_AT_specification` attribution fix and the streaming readelf fix),
> `closure_discipline.exclusions_failing` was **7 of 246** with
> `verdict.state` `ACCEPTED`, `refusals` `[]`, 5/5 production obligations
> `DISCHARGED`, inlined attribution **398,757/398,757** with **0 unattributed**,
> and a complete read-set (`all_match: true`); `safe_compatible` remained
> **`false`** solely on `no_failing_exclusions`, so `SAFE_COMPATIBLE` is **not**
> established.

## 9. Artifact and validation

The receipt is `openssh-split-debug-closure.json` (27,488,532 B), in workflow
artifact **`consumer-closure-48962491254`**; the same run also produced artifact
**`split-pair`** (unstripped pair + `IDENTITY.json` + `SHA256SUMS`). Run URL:
<https://github.com/infinityabundance/openssl-rs/actions/runs/48962491254>.

Per the CI-run convention (the six sibling `docs/CLOSURE-OPENSSH-RUN-*.md` records
and their 13–27 MB receipts are cited, not committed), the receipt is **not**
copied into the repository; it is identified by artifact name and run URL, and the
measured fields above are transcribed from it. The local `evidence/closure-ssh-*.json`
files are a separate (tool-v6, local b-series) convention and do not apply to this
CI run.

Recorded for this documentation change (no Rust build, test or benchmark was run;
`jq`, `sha256sum`, `gh` need no memory cap):

- `gh run download 48962491254 -D /var/tmp/cl-48962491254` — success; receipt and
  the DSO derivations listed in §1 present.
- `sha256sum` of the retained `.stripped` DSOs, the `.debug` sidecar and the
  analysed `ssh` binary — all match the receipt digests (§1).
- `jq` extraction of `verdict`, `closure_discipline`, `precision.inlined_ranges`,
  `precision.analysis_read_set.read_set`, `edge_provenance.residual_site_index`,
  `counts`, `refusals` — values transcribed above.
- `git status --short` — clean before this change; the only additions are this
  document and the `docs/SESSION-TODO-2026-12-12.md` edit.
