# OpenSSH exclusion bar — failure structure and the only sound route

Status: **analysis record only.** It advances no `SAFE_COMPATIBLE` claim,
discharges no obligation by being written, and does not make a failing exclusion
pass. The recorded failure stands.

- Date recorded: 2026-12-10.
- Branch / HEAD at recording: `staging`, `8c3c2861f`.
- Evidence input: `/var/tmp/closure-6/closure/openssh-closure.json` (6,113,420
  bytes), schema `openssl-rs/campaign/safe-c33/consumer-closure/v2`, tool
  `forensics/tools/consumer_closure.py` v6
  (`60cece9cc4f9092b871236259247e5cd97519741b9272f45c9644605fcc2d7b0`),
  generated `2026-12-11T02:59:34Z`.
- Candidate identity in that receipt: source `3a14163a8c78d510b84a6631429a36efe0f674a0`,
  libcrypto `d816b9fcd70868ebed62cebf2f83f023141fc0c11daad81726964673d51d3e32`,
  libssl `74c29ca925ff67ab0343a49f44d0a616118fb912b74f474fa76a7214a1227ec0`,
  analysed `ssh` `597f0d5d01a072c88a79a49abc5125bc0cd3b383dfd6263c9fb91686f8ae68d6`.
  These are the pair as built in the closure run, not the on-disk install pair
  (`0ba5490f…`) and not the `0.0.66` asset (`c98ebb0a…`).

This is the same run family recorded in
`docs/CLOSURE-OPENSSH-RUN-48688359679.md`; that document records the `ACCEPTED`
verdict and the derived `safe_compatible=false`. This document records *why*
the one failing condition, `no_failing_exclusions`, fails, and what could
actually clear it.

## 1. The bar

`closure_discipline` requires every exclusion row to be independently
checkable. The bar is `_evaluate_bar` in `forensics/tools/closure_discipline.py`,
five checks:

| check | requirement |
|---|---|
| `edge_identity` | the exact omitted edge is named, not only a count |
| `reason` | the argument states why the omission cannot affect the claim |
| `procedure` | a reproducible procedure a third party can run is named |
| `identity_binding` | the procedure is bound to the recorded candidate identity |
| `checkable_result` | the procedure's inputs are present at the recorded identity and the receipt records the observed result |

A row passes only if `missing` is empty. Anything less is either an `ASSERTION`
or an `ADMITTED_LIMITATION`, never a passing exclusion.

For unresolved indirect sites, `_residual_site_scoped` is the additional gate:
it accepts **only** a `CLOSED_TARGET_SET_*` class or a complete
`ABI_CONTRACT_*` class whose contract record exists and has no missing fields.
Any other class — `field`, `materialised`, or an `ABI_*` class with no contract —
"has no argument, so it is recorded as failing rather than admitted" (the
function's own docstring).

## 2. Counts at this receipt

| quantity | value |
|---|---|
| exclusion rows | **247** |
| passing | **104** |
| failing | **143** |
| `failing_ids` | 143 (ids `EX-OPENSSH-…`) |

By category (`closure_discipline.categories`):

| category | rows | passing | failing |
|---|---:|---:|---:|
| `production-operation-exclusions` | 6 | 6 | 0 |
| `documented-enrolment-exclusions` | 37 | 37 | 0 |
| `indirect-target-drops` | 0 | 0 | 0 |
| `unresolved-indirect-sites` | 201 | 61 | **140** |
| `analysis-limit-omissions` | 3 | 0 | **3** |
| **total** | **247** | **104** | **143** |

So all 143 failures are in two categories: 140 unresolved indirect sites and 3
analysis-limit omissions. The 6 production-operation and 37 documented-enrolment
rows are not part of the problem.

## 3. Failure structure: only two missing-field combinations

`reason` and `checkable_result` are missing in **143 of 143** failing rows. Only
two combinations occur:

| missing set | rows | what they are |
|---|---:|---|
| `{reason, checkable_result}` | **139** | 134 `materialised` + 5 `field` residual sites |
| `{edge_identity, reason, procedure, checkable_result}` | **4** | 3 analysis-limit omissions (`ADMITTED`) + 1 coverage truncation (`ASSERTION`) |

`139 / 143 = 97.2%` (reported as 97%). The four rows in the second combination
do not report `identity_binding` as missing because `_evaluate_bar` short-circuits
on the absent `procedure`; the row still fails.

The 139-row shape follows directly from `_residual_rows`: for a class that
`_residual_site_scoped` rejects, it writes `reason=""` and then sets
`check["result"] = None`, while still recording the edge, the procedure text and
the candidate identity. That is exactly `{reason, checkable_result}`.

## 4. Class breakdown of the 143 failures

| class / reason | rows | share of 143 |
|---|---:|---:|
| `materialised` / `reg-top` | **134** | **93.7%** |
| `field` / `static-instance-refused:unproven-cohort-store` | 5 | 3.5% |
| analysis-limit omissions: inlining, residual-may-bound, input-completeness | 3 | 2.1% |
| coverage truncation (`COV`) | 1 | 0.7% |
| **total** | **143** | 100% |

Reconciling with `precision`:

- `precision.residual_sites` holds **200** per-site records: 134 `materialised`,
  5 `field`, and 61 `ABI_CONTRACT_*` rows (41 `DSO_EXPORT`, 11 `PROVIDER_HW_TABLE`,
  6 `PROVIDER`, 2 `STORE_LOADER`, 1 `EXPORT_CALLBACK`). The 61 contract rows are
  the 61 passing rows in `unresolved-indirect-sites`.
- `precision.totals.reachable_unresolved_sites` is **2,591**; only 200 have a
  per-site record, so the one `COV` row says: **2,391 of 2,591 reachable
  unresolved indirect sites have no per-site record**. That row remains no matter
  what is done to the 134.
- `graph.limits` yields the 3 analysis-limit rows (`_analysis_limit_kind`:
  inlining, residual-may-bound, input-completeness); the other three limits are
  `non-claim` and are skipped.

## 5. Representative rows

| row | class | reason | recorded detail |
|---|---|---|---|
| `EX-OPENSSH-RESID-0001` | `materialised` | `reg-top` | `libcrypto.so.3`, function `0x16ad90`, call `0x16afea`, instruction `call *%rax` |
| `EX-OPENSSH-RESID-0039` | `materialised` | `reg-top` | `libcrypto.so.3`, function `0x17cf50`, call `0x17d071`; the largest reg-top cluster (7 sites) |
| `EX-OPENSSH-RESID-0133` | `field` | `static-instance-refused:unproven-cohort-store` | `libcrypto.so.3`, function `0x19e1f0`, call `0x19e24c`, instruction `call *(%rax)` |

Every one of the 134 `materialised` rows is a `reg-top` compiler-materialised
indirect call. That shared shape is the only reason a class-level argument is
even conceivable; it is not itself proof.

## 6. The sound route

**One class-level bound for `materialised` / `reg-top`** — enumerated in §6.1 as
**two contracts plus two sites**. It would clear 134 of 143 failing rows if and
only if it is genuinely proven per site. There are two acceptable proof forms:

1. **A per-call-site-witness `ABI_CONTRACT_*`.** The contract registry entry must
   connect *this specific* reg-top dispatch slot to *this specific* documented
   ABI contract: where the slot is written, by which reachable code, and which
   documented interface fills it. A generic contract class that could absorb an
   unrelated internal callback is a verifier defect, not a proof; the witness,
   not the class name, is the evidence.
2. **A proven `CLOSED_TARGET_SET_*` for that dispatch.** The in-image target set
   must be enumerated, and the re-enumeration procedure must be reproducible by
   a third party against the recorded candidate DSO. The set must be closed
   (every possible target is in it), not merely small.

Either form makes `_residual_site_scoped` true for those rows *and* supplies the
`reason` and checkable `result` the bar requires. The class-level argument must
still be applied per site: a site whose target set falls outside the argued
structure is not covered by it.

The remaining **9** rows need per-site work, not a class argument:

- 5 `field` rows (`static-instance-refused:unproven-cohort-store`);
- 3 analysis-limit omissions (inlining, residual-may-bound, input-completeness);
- 1 `COV` truncation (2,391 unrecorded reachable sites).

`134 + 9 = 143`.

## 6.1 Enumeration of the 134 `materialised` / `reg-top` sites

Recorded 2026-12-10 at `staging` `a1e7988b1`, from the CI-built pair in run
`48688359679` (source `3a14163a8`, libcrypto
`d816b9fcd70868ebed62cebf2f83f023141fc0c11daad81726964673d51d3e32`). All **134**
`materialised` / `reg-top` rows were classified mechanically, not sampled. `.text`
VMA equals file offset in these DSOs, so each recorded function address is valid
as both a virtual address and a file offset.

**132 sites are `mov reg, [rip+slot]` loads**, split by slot:

| slot | sites | what the slot is | writer | source |
|---|---:|---|---|---|
| `0x90dd60` | **114** | `runtime::mem::FREE_FN` — a BSS function-pointer slot | `CRYPTO_set_mem_functions` stores the caller's free hook; a conditional `lea 0x3f2a00` supplies the `runtime::mem::default_free` fallback | `src/runtime/mem.rs:1238` (writer), `mem.rs:490` (`free_fn()` / `default_free` fallback) |
| `0x90da88` | **18** | `runtime::dso_shared::OBJ_NID2SN` — a lazily resolved sibling symbol pointer | `shared_obj_nid2sn` via `LazySymbol::resolve("OBJ_nid2sn")`; resolves the sibling's exported `OBJ_nid2sn@@OPENSSL_3.0.0`, otherwise null so the local body runs | `src/runtime/dso_shared.rs:1367` (helper), `:1318` (`shared_obj`) |

**2 sites are `mov reg, [reg+off]` struct-field loads**, both inside
`OSSL_STORE_open_ex`, at `0xb8(%r14)` and `0x50(%r14)`. These are not a global
slot; they are fields of a store-method structure, so their origin must be traced
from the method table rather than from a named writer.

**Verdict.** The earlier "one class-level bound" is corrected: the class is **two
contracts plus two sites**, not 134 independent analyses.

- **Contract A — allocator hook (114 sites).** The `FREE_FN` slot is written by
  `CRYPTO_set_mem_functions` (`mem.rs:1238`) and falls back to
  `runtime::mem::default_free` (`mem.rs:490`). One contract with a per-slot writer
  witness (`FREE_FN`) and the documented `CRYPTO_set_mem_functions` interface
  covers all 114, provided every reader row cites that witness.
- **Contract B — sibling export (18 sites).** The `OBJ_NID2SN` slot resolves to
  **exactly one named symbol**, `OBJ_nid2sn@@OPENSSL_3.0.0`, through
  `shared_obj_nid2sn` (`dso_shared.rs:1367`) and `shared_obj` (`dso_shared.rs:1318`),
  which returns null for the local body. One contract, one target.
- **Two sites — store-method fields.** `OSSL_STORE_open_ex` `0xb8(%r14)` and
  `0x50(%r14)` need a field-origin trace through the store-method table.

The full cost is therefore **two slot writers to audit plus one field-origin
trace**, not 134 independent analyses. `114 + 18 + 2 = 134`.

**Limitation.** This is instruction-pattern classification, not a semantic proof.
The resolver must still accept a per-slot writer witness, and every reader row
should cite it; a reader whose slot is not one of the two named here is not
covered by these contracts.

## 7. What is refused, and why

**We refuse to clear the number by writing `reason` text or relabelling the
class.** Doing either would satisfy `_evaluate_bar` — it checks only that
`reason` is non-empty, `check["available"] is True`, and `check["result"] is not
None` — while asserting nothing:

- A `reason` string is not a proof that the omission cannot affect the claim.
- Relabelling `materialised` as an `ABI_CONTRACT_*` name without a contract
  record and a per-call-site witness is a label, not a bound; the verifier was
  changed to require the witness precisely because a permissive class is a
  defect.
- `checkable_result` requires a **recorded observed result**. A procedure that is
  described but never run cannot produce one, and a fabricated result is worse
  than an open failure.
- The `COV` truncation row remains regardless: 2,391 reachable unresolved sites
  still have no per-site record, so relabelling the 134 does not make the
  exclusion set complete.

A number that falls because the bar was satisfied by words is not evidence. The
only acceptable movement is a proven bound and a recorded observation.

## 8. What would falsify this plan

- **The 134 reg-top sites do not share a target-set structure** — for example,
  their targets are not a bounded enumerated set and cannot be covered by one
  contract with per-call-site witnesses. Then there is no class-level bound and
  the 134 must be worked individually.
- **The sites share a label but not a dispatch mechanism** — e.g. `reg-top`
  groups calls whose slots are written by different unreachable/unproved code
  paths, so one witness cannot cover another site. The class-level argument then
  proves nothing about the sites it does not name.
- **A `CLOSED_TARGET_SET_*` enumeration cannot be reproduced** against the
  recorded DSO, or is shown not to be closed. It then fails form 2.
- **A contract entry cannot carry a per-call-site witness** (it is a generic
  class, or the slot's writer cannot be identified). It then fails form 1.
- **Any reg-top site's target set is shown to include a target outside the
  argued set.** The bound is unsound for the class and the covered count drops
  accordingly.

None of these is observed at the recorded receipt; they are the checks that
would turn the plan into a per-site effort.

## 9. What this document does not establish

- It does not make any of the 143 rows pass, and does not change
  `no_failing_exclusions`.
- It does not claim `SAFE_COMPATIBLE`; status remains `OPEN` in
  `DS-SAFECOMPAT-OPENSSH`.
- It does not establish that the five `C_ABI_CONTRACT` obligations elsewhere in
  the closure are a whole-library safety result.
- It is bound to the candidate identity in the header; nothing here transfers to
  the install pair or the `0.0.66` asset without a new run.

## 10. Validation

Recorded for this documentation change:

- `python3 forensics/tools/render_docs.py --check` — clean.
- `python3 -m forensics.tools.docs_consistency` — exit 0, 0 `FAIL`.
- `python3` recount of `docs/TODO-LEDGER.json` `summary` against the `items`
  statuses — unchanged at 176 items (DONE 124 / OPEN 30 / PARTIAL 10 / CLOSED 5 /
  NOT_RUN 3 / BLOCKED 4).
- `git --no-pager diff --stat` — see the session report.

### Enumeration section (2026-12-10, `staging` `a1e7988b1`)

Recorded for the §6.1 change:

- `python3 forensics/tools/render_docs.py --check` — clean.
- `python3 -m forensics.tools.docs_consistency` — exit 1, **1 `FAIL`**: the sole
  failure is `instrument-controls-baseline` (a STALE baseline over evidence
  `FREEZE_TIME` edges), which reads `evidence/` and the instrument tool and is
  unrelated to these docs edits; `todo-ledger-consistency` reports only its two
  curated-alias notes and the rendered blocks are clean.
- `python3` recount of `docs/TODO-LEDGER.json` `summary` against the `items`
  statuses — unchanged at 176 items (DONE 124 / OPEN 30 / PARTIAL 10 / CLOSED 5 /
  NOT_RUN 3 / BLOCKED 4); `DS-SAFECOMPAT-OPENSSH` remains `OPEN`.
- `git --no-pager diff --stat` — see the session report.

### Enforcement update (2026-12-11, run `48748026235` at `c13c3fce5`)

This section records what happened to the failure structure above in the next
enforcement run; §§1–6 remain the analysis of the earlier receipt and are not
rewritten.

Run `48748026235` (split-build, `closure=true`, 1h59m; `consumer_closure.py` step
1h41m49s) is **`ACCEPTED`** with `refusals=[]`, **5/5** production obligations
`DISCHARGED` (0 `BLOCKED`, 0 `UNKNOWN`), libcrypto `f5f99035…`, libssl
`f52a3528…`, analysed `ssh` `acbd50af…`. `exclusions_failing` is **11 of 246**
(235 passing): production 5/5, documented-enrolment 37/37,
unresolved-indirect-sites **201 rows / 193 pass / 8 fail**, analysis-limit
**3 rows / 0 pass / 3 fail**. `safe_compatible` remains **`false`** on
`no_failing_exclusions`.

**The eight indirect failures.** Seven are `materialised` — rows `RESID-0107`,
`0114`, `0117`, `0118`, `0119`, `0129`, `0130` — and one is the coverage row
`COV-0001` (2,345 of 2,545 reachable unresolved sites without a per-site record).

**Six of the seven load the `OBJ_NID2SN` slot at `0x916528`.** Its target set is
exactly `{OBJ_nid2sn@@OPENSSL_3.0.0}`. The contract existed and named that one
symbol, but — unlike the allocator-hook entry — it had **no symbol matcher** and
carried a literal slot address from an older build, so a relocated slot was never
recognised even though the target set was closed. Commit `3da01d373` adds the
matcher (`runtime10dso_shared10OBJ_NID2SN`) and makes the literal slot
non-authoritative on a match, exactly as the allocator entry already behaved; it
also records the **observed** slot in the checkable result instead of the
registry's address. Writer attribution and target-set equality still fail closed.
Verified against the real candidate DSO `f5f99035…`: **186** genuine
load-to-indirect-call sites accept with **zero refusals**, each recording observed
slot `0x916528`; the six receipt sites are a subset. Four tests pin it; 78 pass.

**The seventh** loads `OsslStoreLoader::closefn` at offset `0x50`, an
application-supplied pointer for which no closed target set exists. Its refusal
**stands**; it was not relabelled.

**The three analysis limits.** From `_analysis_rows` and `_analysis_limit_kind`
in `forensics/tools/closure_discipline.py`, with `docs/CLOSURE-DISCIPLINE.md`:

| id | limit | closure route |
|---|---|---|
| `LIMIT-0001` | inlined callees have no out-of-line function node | DWARF `DW_TAG_inlined_subroutine` plus `.debug_line` file attribution |
| `LIMIT-0003` | the residual bound is a may-bound | none; a conservative over-approximation |
| `LIMIT-0004` | analysis identity is not proof of input completeness | a read-set witness against `analysis_identity.included_sections` |

(`LIMIT-0002` is a non-claim and is skipped; ids follow position in
`graph.limits`.)

`LIMIT-0001` and `LIMIT-0004` are closable **only by real work**, and both would
lose their evidence on stripped binaries. `LIMIT-0003` cannot remove a reachable
function, so it could in principle be declared a `NON_CLAIM` — but `NON_CLAIM` is
documented and **never emitted by the producer**, and flipping it without an
explicit claim-impact statement would lower the bar to move the number.

**Decision: do not reclassify now.** The three limits are recorded so the work is
specified rather than the count massaged. A related design question is noted and
not acted on: the closure's own `non_claims` repeats the residual and identity
limitations, so an admitted limitation counted as a failing row may be double
counted; no row was changed for it.

With `3da01d373`, the expected composition at a HEAD carrying it is **1 refused
`closefn` + 1 coverage truncation + 3 analysis limits ≈ 5** — a **prediction**,
not an observation. The next action is the three limits and the coverage
truncation; `COV-0001` still needs 2,345 reachable sites given per-site records.

### Progression to 5 (2026-12-11, run `48891495261` at `526ba13ec`)

§§1–7 and the enforcement update above remain the analysis of their own
receipts; this section records the next observation and does not rewrite them.

| run | head | rows | passing | failing |
|---|---|---:|---:|---:|
| `48688359679` | `3a14163a8` | 247 | 104 | **143** |
| `48720837625` | `982af8bb6` | 246 | 226 | **20** |
| `48748026235` | `c13c3fce5` | 246 | 235 | **11** |
| `48891495261` | `526ba13ec` | 246 | 241 | **5** |

Run `48891495261` is **`ACCEPTED`** with `refusals=[]` and 5/5 production
obligations `DISCHARGED` (0 `BLOCKED`, 0 `UNKNOWN`); `safe_compatible` is still
**`false`** solely on `no_failing_exclusions`. Identity: libcrypto `f5f99035…`,
libssl `f52a3528…`, analysed `ssh` `f3882c65…`. Categories: production 5/5,
documented-enrolment 37/37, unresolved-indirect-sites **201/199/2**,
analysis-limit **3/0/3**.

The five failing rows are `RESID-0114` (the refused `closefn` site),
`COV-0001` (2,350 of 2,550 reachable unresolved sites without a per-site
record), and the three analysis limits `LIMIT-0001`, `LIMIT-0003`,
`LIMIT-0004`. The `OBJ_NID2SN` fix removed six rows; the 199 passing indirect
rows are 117 `materialised` sites plus 82 `ABI_CONTRACT_*` contract rows. Nothing
was relabelled and no reason text was written to satisfy `_evaluate_bar`. Full
record: `docs/CLOSURE-OPENSSH-RUN-48891495261.md`.

### The non-claim design (`fef26c7d5`)

The double-counting question noted in the enforcement update is now answered in
the producer rather than by moving a row. Before `fef26c7d5`, `NON_CLAIM` was
documented and never emitted: a limitation appeared once as a `non_claims`
sentence and again as a failing row. The mechanism now emits it, with
integrity conditions that keep a declaration from becoming a waiver:

- a declaration requires a non-empty **`claim_impact`** (what the limitation does
  and does not assert about the claim) and a non-empty **`falsifier`** (the
  evidence that would overturn it);
- the **failing row is derived from the same declaration**, so the limitation is
  counted once, not twice;
- the declaration is written to **`verdict.declared_non_claims`** and its id is
  named in **`verdict.reason`**;
- a marker without the statements is **refused** and the row stays failing; a
  declaration matches on **observed evidence** (limit kind, observed field
  offset), never on a row ordinal;
- the historical document builder keeps declarations off, so older receipts are
  not retroactively reclassified.

Exactly two declarations exist:

| id | claim impact | falsifier |
|---|---|---|
| `LIMIT-0003` (residual may-bound) | an over-approximation admits more targets and cannot remove a reachable one, so it cannot hide reachable code | a reachable function found with no materialised-address source admitted by the bound |
| `RESID-0114` (`closefn`, offset `0x50`) | the callback is an external trust boundary supplied by the application through the public `OSS_STORE_LOADER_set_close`; the claim asserts the boundary is identified and documented, not that its target set is closed | an in-image writer of offset `0x50` that the analysis missed |

`LIMIT-0001`, `LIMIT-0004` and `COV-0001` are deliberately **not** declared:
DWARF inline attribution, a read-set witness and streamed per-site receipts are
real work, and declaring any of them would lower the bar.

A declared non-claim is part of the claim, not an exemption from it: it states
what the limitation does **not** assert and what would overturn it, and the
limitation remains named in the verdict. Against a run carrying `fef26c7d5` the
expected count is **5 → 3** (`COV-0001`, `LIMIT-0001`, `LIMIT-0004`), with
`safe_compatible` still `false`. That is a **prediction**, not an observation.

### Progression to 3 and the streamed index (2026-12-11, run `48908178554` at `f7082dac9`)

| run | head | rows | passing | failing |
|---|---|---:|---:|---:|
| `48688359679` | `3a14163a8` | 247 | 104 | **143** |
| `48720837625` | `982af8bb6` | 246 | 226 | **20** |
| `48748026235` | `c13c3fce5` | 246 | 235 | **11** |
| `48891495261` | `526ba13ec` | 246 | 241 | **5** |
| `48908178554` | `f7082dac9` | 246 | 243 | **3** |

The progression is **143 → 20 → 11 → 5 → 3**. (The brief for this record
described the first figure as 149; the committed record and this table say 143
of 247, and `149` appears elsewhere only as a substring of run id `48891495261`.)

Run `48908178554` is the first production run of the declared non-claim
mechanism (`fef26c7d5`): `verdict.declared_non_claims` is exactly
`["LIMIT-0003", "RESID-0114"]`, both ids are named in `verdict.reason`, and the
three remaining failing rows are `COV-0001`, `LIMIT-0001`, `LIMIT-0004`.
`verdict.state` is `ACCEPTED`, `refusals` is `[]`, 5/5 production obligations are
`DISCHARGED` (0 `BLOCKED`, 0 `UNKNOWN`), and `safe_compatible` is still `false`
solely on `no_failing_exclusions`. The predicted 5 → 3 held exactly. Full record:
`docs/CLOSURE-OPENSSH-RUN-48908178554.md`.

**The streamed residual-site index (`7c27c315d`).** The sidecar writer emits
residual sites into fixed-size shards as it streams, recording each shard's
digest and count and a domain-separated chain root, and retaining only the open
shard plus one entry per closed shard. The receipt gains one additive field,
`edge_provenance.residual_site_index` (`schema`, `algorithm`, `shard_size`,
`shard_count`, `total_records`, `root`, `shard_pattern`, `rule`). The discipline
re-derives the root by streaming the shards, requires `total_records` to equal
the reachable count and the shard line counts to sum to it, and only then passes
the coverage row with a checkable result; a truncated index or a moved shard
digest still fails by name. Peak RSS on the record-production path at the
recorded scale was 34,980 → 35,456 KB (+1.4%); the existing receipt fields are
unchanged (self-test and sidecar summary byte-identical), so the change is
additive.

**Upload-glob caveat.** The CI upload path list contains
`court/tmp/v4-consumer-closure/edge-records.*.jsonl`, which matches
`edge-records.<sha>.residual-NNNNN.jsonl` only if the producer writes the shards
into that directory; `if-no-files-found: warn` makes a miss silent. A
verification step must confirm the shards are in the artifact.

**Prediction.** A run at `867ccdf2c` should report `exclusions_failing` 2, with
`COV-0001` passing on the index and `LIMIT-0001` and `LIMIT-0004` remaining.
That is a **prediction**, not an observation.

### LIMIT-0001 build-profile finding (2026-12-11)

`LIMIT-0001` cannot be closed for the current candidate by parser work. The candidate
DSO carries DWARF v4 (`.debug_info` 1,405,537 B; 19,759 `DW_TAG_subprogram` and 53,927
`DW_TAG_inlined_subroutine` DIEs), but all 644 CUs are std/core/alloc/
compiler-builtins/hashbrown/libc/memchr and none is a crate CU, so no inlined range for a
crate file exists to attribute. The limit is a property of the **build profile**, not of
the analysis: the closure candidate must be built with crate debug info
(`CARGO_PROFILE_RELEASE_DEBUG=1`, detached, as PFP-54 does) before PFP-54's parsers plus
`.debug_line` file-table resolution can attribute inlined ranges per file. The read-set
witness for `LIMIT-0004` landed at `6dec56de8` with a stated scope. Full record:
`docs/LIMIT-0001-DWARF-2026-12-11.md`.

### Exact-set coverage verifier (`5a07dc541`, 2026-12-11)

The shard-chain verifier proved that the committed bytes were the bytes it
committed to. It did **not** prove that those bytes covered every reachable
site: a duplicate record could meet the total count while omitting a genuine
site, a well-formed record for a different site would pass, and a malformed or
foreign-candidate record would also pass. Integrity was being accepted as
completeness.

The verifier now establishes four things before a coverage row passes:

1. **Well-formedness** — every shard and sidecar record carries a module, a
   function and a call site as `0x`-hex addresses; a malformed record is a
   refusal, not a skip.
2. **Uniqueness** — no two records share a site identity, named on failure.
3. **Exact set equality** — the shard identities must equal the identities the
   edge-record sidecar independently reports as unresolved, with the first
   omitted and the first unexpected identity both named, plus a count-drift
   refusal.
4. **Candidate binding** — a record whose module is not the receipt's candidate
   fails, so one candidate's evidence cannot be presented as another's.

The comparison runs through a temporary on-disk SQLite index with the journal
off and the temp store on file, so both streams are inserted and differenced
without building a population-sized set. Peak memory is flat: **25,600 KB at
2,545 records across three shards and 26,624 KB at 100,000** (a four percent
difference, not a proportional one).

**Controls.** Five: duplicated record with a genuine record omitted; a
substituted well-formed record; a malformed address; a foreign candidate
module; and the unmodified shards verifying with the identity count, shard count
and root. **101 tests pass.**

**Scope.** This makes the coverage check a completeness check rather than a
digest check; it does not by itself make a closure run pass, and the `COV-0001`
row still depends on the records the producer actually emits. One strengthening
falls out: population equality is taken from the sidecar's unresolved records,
which is stricter than the producer's reachable subset, so a sidecar carrying
non-reachable unresolved records now refuses.
