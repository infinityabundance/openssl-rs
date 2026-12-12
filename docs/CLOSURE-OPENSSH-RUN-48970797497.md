# OpenSSH consumer-closure run `48970797497` — ACCEPTED at 0 failing exclusions

**Graduation with named non-claims.** This is the first run in the
`docs/CLOSURE-OPENSSH-RUN-*.md` series whose derived `safe_compatible` is
**`true`**. Under the consumer-closure discipline (`AGENTS.md` §7, as
operationalised by `forensics/tools/consumer_closure.py`), all five recorded
conditions hold against the exact candidate identity named in §1, so OpenSSH is
recorded as **`SAFE_COMPATIBLE`** with one named, non-material declared
non-claim (`LIMIT-0003`). This is a closure-discipline result, not a
whole-library memory-safety proof; see §7 for the precise scope.

- Date recorded: 2026-12-12. Repository branch at recording: `staging`, HEAD
  `466be92ed9935dc9748e79c04a1e3838f565ab3a`. Nothing here is committed by the
  adjudicator.
- Run: `48970797497` (workflow `split-build`, ref `ci/closure`, head
  `734ab3827c08b11ada6a9436bce47f1fe1650d16`). Inputs `closure=true`,
  `closure_debug=split`, `l4_l7=false`. Job result: **success**.
- This run includes the resolver rules for the seven `reg-top` sites (commit
  `734ab3827`).
- Predecessor: `docs/CLOSURE-OPENSSH-RUN-48962491254.md` (head `58a66d890`,
  `safe_compatible` **`false`**, `exclusions_failing` **7 of 246**, all seven
  `EX-OPENSSH-RESID-*` `reg-top` unresolved indirect sites in `libcrypto`). The
  seven concrete rows that failed there now pass here: `exclusions_failing`
  moved **7 → 0** without changing the row population (still 246 rows).

## 1. Identity (independently verified against the artifact's own bytes)

The receipt's candidate is the **stripped, same-link** DSO whose DWARF lives in
the external `.debug` sidecar. The artifact retains all three derivations of
each DSO (unstripped, debug, stripped) plus the split report that binds them.

| role | file in artifact | size (B) | sha256 (recomputed) | receipt field |
|---|---|---|---|---|
| candidate `libcrypto.so.3` | `closure/split/libcrypto.so.3.stripped` | 12,556,536 | `f334726806e5111aba03d51081845275f2f003c871c25eaf59f503111f2e4787` | `candidate_identity.libcrypto_so_3_sha256` — **match** |
| candidate `libssl.so.3` | `closure/split/libssl.so.3.stripped` | 2,161,224 | `ee88148ca1e34c325e0d5c383b7c8ada9d93084f6d91aece55a8bff71c44c1ad` | `candidate_identity.libssl_so_3_sha256` — **match** |
| `libcrypto` DWARF sidecar | `closure/split/libcrypto.so.3.debug` | 62,213,768 | `d2f323c959e97abc7a80f4c7db3a9c09ad283a9262b7a7f0505e8055038a5691` | `candidate_identity.debug_file.sha256` — **match** |
| analysed consumer binary | `tmp/openssh-closure/.../install/bin/ssh` | 981,704 | `952a4a4217340f303db6f856ad083f1f711455ed4897a029f5cb321738f807da` | `artifact_identity.sha256` — **match** |

- GNU build-id for the `libcrypto` trio is `5c1050ca29bc2a87d02c0f59391a98a87be063e7`,
  identical across unstripped/debug/stripped (`libcrypto.split-report.json`,
  `verdict: VERIFIED`, `retained_section_mismatches: []`,
  `added_sections: []`). The receipt records the same
  `debug_file.gnu_build_id` and `shipped_dso_gnu_build_id`, and
  `candidate_is_stripped_same_link: true`. `libssl` splits report
  `verdict: VERIFIED` at build-id `ff269f19336534471579f439c83a319c17bc5657`.
- The separate `split-pair/` artifact holds the **unstripped pre-strip** inputs:
  `libcrypto.so.3 = 5e1d630967d0ac449f1d97093b4cf30760d443f09a7ba919bbab6537c8f39aec`
  (71,758,704 B) and
  `libssl.so.3 = c65e02ad75b25f0b8dce27e2c844d6234117d2dde5e50dbfb0345f6109cd0e39`
  (11,705,336 B). `IDENTITY.json` binds both to source commit `734ab3827`. They
  are the same build as the stripped candidates but are **not** the candidate
  digests and must not be quoted as such.
- Source identity: head `734ab3827c08b11ada6a9436bce47f1fe1650d16`, branch
  `ci/closure`; `tracked_tree_dirty: true` but
  `tracked_tree_dirty_build_relevant: false` and
  `build_relevant_dirty_path_count: 0` (the 12 tracked-dirty paths are
  `artifacts/phase2/*` build outputs and two `forensics/atlas/*` registers).
- Analysis tool: `forensics/tools/consumer_closure.py` v7,
  `sha256 c58651ddba6f713136163c753c5ab7d7dda750f8fc8d10adaf497591ffd0c26c`,
  schema `openssl-rs/campaign/safe-c33/consumer-closure/v2`; generated
  `2026-12-12T13:24:51Z`.

## 2. Verdict

| field | value |
|---|---|
| `verdict.state` | `ACCEPTED` |
| `verdict.safe_compatible` | **`true`** |
| `verdict.reason` | `no refusal condition fired; all safe-compatible conditions hold; declared non-claims: LIMIT-0003` |
| `verdict.safe_compatible_failing_conditions` | `[]` |
| `verdict.material_non_claims` | `[]` |
| `refusals` | `[]` |
| reachable production obligations | **5 total, 5 `DISCHARGED`** (all `C_ABI_CONTRACT`) |
| `BLOCKED` / `UNKNOWN` | **0 / 0** |
| v1 uncontracted operations | 202 |
| `closure_discipline.exclusion_rows` | **246** |
| `closure_discipline.exclusions_failing` | **0** |
| `closure_discipline.failing_ids` | **`[]`** |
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
| `no_failing_exclusions` | **true** | `0` |
| `disposition_conflicts_not_enforced` | **true** | `false` (no conflict enforced) |
| `build_relevant_tree_clean` | **true** | `false` (build tree not dirty) |

Declared non-claim carried by the verdict: `LIMIT-0003` (residual may-bound),
`material_limit: false` — see §7. It is emitted in `verdict.declared_non_claims`
and named in `verdict.reason`; it is made *legible*, not waived.

## 3. The zero failing rows (7 → 0)

Category breakdown (`closure_discipline.categories`):

| category | rows | passing | failing |
|---|---|---|---|
| `production-operation-exclusions` | 5 | 5 | 0 |
| `documented-enrolment-exclusions` | 37 | 37 | 0 |
| `indirect-target-drops` | 0 | 0 | 0 |
| `unresolved-indirect-sites` | 201 | 201 | **0** |
| `analysis-limit-omissions` | 3 | 2 | 0 (`non_claim: 1`, `explained_by_declaration: 1`) |

`closure_discipline.failing_ids` is present and empty. In the predecessor run
`48962491254` the failing rows were exactly
`EX-OPENSSH-RESID-0010`, `-0011`, `-0076`, `-0081`, `-0082`, `-0092`, `-0193`
(seven concrete materialised `reg-top` indirect `call *%rax` / `jmp *%rax`
sites in `libcrypto.so.3`). With the resolver rules at `734ab3827` applied,
those `unresolved-indirect-sites` rows now pass: the category reports 201
passing, 0 failing, and none appears in `failing_ids`.

## 4. Inlined-range attribution (`precision.inlined_ranges`)

Field `precision.inlined_ranges.totals`:

| field | value |
|---|---|
| `files` | 1,222 |
| `ranges` | 294,657 |
| `inlined_instances` | 405,073 |
| `attributed_instances` | **405,073** |
| `unattributed_instances` | **0** |
| `abstract_subprograms` | 83,000 |
| `unattributed_breakdown` | `unresolvable_decl_file: 0`, `unresolvable_file_index: 0`, `unresolvable_call_file: 0`, `abstract_origin_missing: 0`, `instance_without_ranges: 0`, `abstract_without_instance: 0` |
| `unattributed_samples` | `[]` |

Attribution rule recorded (`precision.inlined_ranges.attribution`): *abstract
`DW_AT_decl_file` index, with a bounded `DW_AT_specification` fallback,
resolved through the carrying unit's `.debug_line` file-name table;
`DW_AT_call_file` resolved as a completeness check*. Every inlined instance is
attributed to a file; `LIMIT-0001` is satisfied by attribution, not admission,
and the `analysis-limit-omissions` category records `failing: 0` for it.

## 5. Analysis read-set witness

Field `precision.analysis_read_set.read_set`:

| field | value |
|---|---|
| `read_set_complete` | **true** |
| `missing` | `[]` |
| `extra` | `[]` |
| `candidate_binding.all_match` | **true** |
| `candidate_binding.rows` | 1 row: `libcrypto.so.3` — recorded / installed / inventory sha256 all `f334726806e5…`, `match: true` |
| `root` | `c3c0e21ee26e82afad8fac5429fb883be58082889cc72a1b3452d0699c17c52f` |

The read-set is complete (no declared input unobserved, no undeclared input
observed) and every recorded candidate DSO digest equals the installed and
inventory digests. `declaration_covers_observed: true`, `undeclared: []`; the
two `declared_not_observed` entries are `libcrypto.so.3` sections `.bss` and
`.tbss` (declared but not read), which is expected.

## 6. The residual-site index

`edge_provenance.residual_site_index`:
`schema openssl-rs/campaign/safe-c33/residual-site-index/v1`,
`algorithm sha256-ordered-digest-chain/v1`, `shard_size 1000`,
`shard_count 3`, `total_records 2557`,
`root 6d2d16878cb615ec3bc07305c3d7819074c3c591ff11c6fe97b8a3d1ffb3283a`,
`shard_pattern court/tmp/v4-consumer-closure/edge-records.952a4a4217340f30.residual-{ordinal:05d}.jsonl`.

`precision.residual_sites` embeds **200** of the **2,557** reachable unresolved
indirect sites (`residual_sites_bound.status: TRUNCATED_BOUNDED`,
`population_size: 2557`, `omitted_members: 2357`). The artifact retains all
three shard files
(`edge-records.952a4a4217340f30.residual-00000/00001/00002.jsonl`) plus the full
sidecar (`edge-records.952a4a4217340f30.jsonl`, 1,412,752,203 B), so the
omitted members are independently recoverable and the shard root verifies them.

## 7. What this graduation claims — and what it does not

**Claims.** Under the consumer-closure discipline of `AGENTS.md` §7, against the
exact candidate identity in §1 (source `734ab3827`; `libcrypto`
`f334726806e5111aba03d51081845275f2f003c871c25eaf59f503111f2e4787`; `libssl`
`ee88148ca1e34c325e0d5c383b7c8ada9d93084f6d91aece55a8bff71c44c1ad`; consumer
`ssh` `952a4a4217340f303db6f856ad083f1f711455ed4897a029f5cb321738f807da`):
`verdict.safe_compatible` is `true`; every applicable mechanism in the
conservatively established dependency closure is `DISCHARGED` (5/5, 0
`BLOCKED`, 0 `UNKNOWN`); no exclusion in the closure fails the independently
checkable bar (0 of 246); the read-set is complete and candidate-bound; and the
one declared non-claim (`LIMIT-0003`) is non-material
(`material_limit: false`). OpenSSH is therefore recorded **`SAFE_COMPATIBLE`**
with that named non-claim.

**Does not claim.**

- **Not a whole-library memory-safety proof.** The receipt's static
  `non_claims[0]` states: *"This is a reachability measurement, not a
  memory-safety proof and not a SAFE_COMPATIBLE promotion."* The promotion is
  the derived five-condition conjunction above, not the reachability graph
  itself; the graph is the evidence that feeds it.
- **Not an L7 functional, cryptographic or constant-time result.** The run has
  `l4_l7=false`: it carries no L7/functional court, no independent review, and
  no cryptographic or constant-time evidence. L4 build/link and L7 functional
  evidence remain separate (`AGENTS.md` §7).
- **Not a completeness proof.** `LIMIT-0003` is a monotone may-bound over the
  linked image plus the resolved OpenSSL DSOs, not a whole-program call graph.
  It cannot admit a target that no materialised-address evidence names, so an
  over-approximation cannot hide a reachable one; but it is a bound, not a
  census of future code.
- **Not other consumer families.** This receipt is `family: openssh` only.
  Other families are unaffected and are not graduated by this result.
- **Disposition conflicts are diagnostic-only here.** `disposition_conflicts`
  records 7 obligations (one with a superseded conflicting boundary), but
  `enforced: false`, so no conflict refuses or changes status. Recorded, not
  waived, and not counted as a pass of an enforcement gate that was not run.
- **No byte-for-byte reproducibility, no data-section coverage.** The analysis
  identity is over `.text` and the symbol table.

A declared non-claim is part of the claim, not an exemption from it: `LIMIT-0003`
is named in `verdict.reason` and repeated here.

## 8. The sentence to quote

> At run `48970797497` (`734ab3827`, first OpenSSH closure carrying the
> `reg-top` resolver rules), `closure_discipline.exclusions_failing` was
> **0 of 246** with `verdict.state` `ACCEPTED`, `refusals` `[]`, 5/5 production
> obligations `DISCHARGED`, `BLOCKED`/`UNKNOWN` **0/0**, inlined attribution
> **405,073/405,073** with **0 unattributed**, and a complete candidate-bound
> read-set (`all_match: true`); `verdict.safe_compatible` is therefore
> **`true`** and OpenSSH is recorded **`SAFE_COMPATIBLE`**, graduated with the
> one named non-material non-claim `LIMIT-0003` (residual may-bound). **This
> graduation was later refuted** — see the *Superseded check* section below.
> This is not a whole-library memory-safety proof, and other consumer families
> are unaffected.

## 9. Artifact and validation

The receipt is `openssh-split-debug-closure.json` (28,003,866 B), in workflow
artifact **`consumer-closure-48970797497`**; the same run also produced artifact
**`split-pair`** (unstripped pair + `IDENTITY.json` + `SHA256SUMS`). Run URL:
<https://github.com/infinityabundance/openssl-rs/actions/runs/48970797497>.

Per the CI-run convention (the seven sibling `docs/CLOSURE-OPENSSH-RUN-*.md`
records and their multi-MB receipts are cited, not committed), the receipt is
**not** copied into the repository; it is identified by artifact name and run
URL, and the measured fields above are transcribed from it.

Recorded for this documentation change (no Rust build, test or benchmark was
run; `jq`, `sha256sum`, `gh` need no memory cap):

- `gh run download 48970797497 -D /var/tmp/cl-48970797497` — success; receipt
  and the DSO derivations listed in §1 present.
- `sha256sum` of the retained `.stripped` DSOs, the `.debug` sidecar and the
  analysed `ssh` binary — all match the receipt digests (§1).
- `jq` extraction of `verdict`, `closure_discipline`, `precision.inlined_ranges`,
  `precision.analysis_read_set.read_set`, `precision.residual_sites(_bound)`,
  `edge_provenance.residual_site_index`, `counts`, `refusals` — values
  transcribed above.
- `git status --short` — clean before this change; the only additions are this
  document, the `docs/SESSION-TODO-2026-12-12.md` A7 edit, and the ledger row
  update.

## Superseded check — coverage identity binding (2026-12-12, later)

The residual-site coverage verifier used for this run compared a record's
module name to the candidate mapping and accepted it when no artifact digest
was present. A later review found that a record from a different build with
the same module name and no digest would not be refused, and that an empty
candidate mapping passed. The verifier was strengthened so that:

- an empty candidate mapping refuses;
- every residual record must carry an artifact digest equal to the
  candidate's digest for that module (module name alone is not identity);
- the sidecar digest and the reachability-ledger digest are recomputed and
  compared in both directions;
- a different build with the same module name is a negative control.

Under the strengthened rule this receipt is **not verified**: its shard
records carry no `dso_sha256` (53,763 `CD_RESIDUAL_INDEX_CANDIDATE_DIGEST`
refusals; the sidecar and ledger digests did match). The producer now emits
`dso_sha256` per record.

**Consequence for the verdict.** The five-condition conjunction was true
under verifier v1. It is **not re-established** under v2 until the closure is
re-run at a candidate built with the strengthened producer and verifier. This
document is retained as the historical v1 measurement, not as a current
`SAFE_COMPATIBLE` credential. The graduation claim is therefore **pending
re-execution**; `docs/SESSION-TODO-2026-12-12.md` A7 records the downgrade.

## Adjudication independence (2026-12-12, later)

This result was **author-adjudicated**. The evidence-adjudicator role was
performed inside the same trust domain (the maintainer and the same agent
session that produced the evidence), not by an independent reviewer.
AGENTS.md §15 requires that the agent writing a safety claim not be the sole
authority deciding whether its evidence proves the claim, and §23 article 5
forbids asserting independence without a distinct trust domain.

Accordingly: no independent adjudication is claimed. The graduation, when
re-established under verifier v2, remains **author-adjudicated** until a
distinct reviewer reproduces the evidence. This is recorded as a limitation,
not as a pass.
