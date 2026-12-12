# OpenSSH consumer-closure run `48891495261` — ACCEPTED at 5 failing exclusions

Status: **run record only.** It advances no `SAFE_COMPATIBLE` claim, discharges no
obligation by being written, and does not graduate OpenSSH. The derived
`safe_compatible` is **`false`** and the one failing condition is named.

- Date recorded: 2026-12-11 (receipt generated `2026-12-12T00:01:19Z`).
- Repository branch at recording: `staging`, HEAD `fef26c7d5` (evidence commit
  over source candidate `S = 526ba13ec`). Nothing here is committed.
- Run: `48891495261` (split-build, `closure=true`), head `526ba13ec`. Job result:
  **success**. This is the first run carrying **both** the memory fix
  (`8e70e18d1`, worklist as indices) and the resolver speed-ups
  (`cc2a2c0cd`, `08158fc24`).
- Predecessors: `docs/CLOSURE-OPENSSH-RUN-48748026235.md` (11 failing) and
  `docs/CLOSURE-OPENSSH-RUN-48720837625.md` (20 failing). The failure structure
  and the sound route are analysed in
  `docs/CLOSURE-OPENSSH-EXCLUSION-BAR.md`.
- The attempt between the 11-row run and this one failed with `MemoryError`
  (`48775243946` at `a41668e5e`); it is recorded in
  `docs/INCIDENT-CLOSURE-MEMORY-2026-12-11.md` and wrote no receipt.

## 1. Identity

| field | value |
|---|---|
| source candidate `S` | `526ba13ec` |
| candidate identity (receipt) | `libcrypto.so.3` sha256 `f5f99035a9600223ca9cc840d0f5d617b5e851eecd02b980500a5365e44f99ff` |
| | `libssl.so.3` sha256 `f52a352879ae515452c528f7c7e87bdc1b62a2ed1f4db99f97e2efab0ec83a9a` |
| | basis: loader-resolved `DT_NEEDED` (crypto), admitted-install `lib/libssl.so.3` (ssl); all OpenSSL under `artifacts/phase2/install` |
| analysed consumer | OpenSSH (family `openssh`), `ssh` sha256 `f3882c6597dc28d0e4c9221581c2006366da4abfc8ad21a581a8b897195cc2b8` |
| ssh path | `court/tmp/openssh-closure/closure-48891495261/install/bin/ssh` (`libcrypto.so.3`, `libz.so.1`, `libc.so.6`) |
| tool | `forensics/tools/consumer_closure.py` v6, sha256 `a5e7c7991ec18940d7cd78e02908d3ce9287584207186bb40b1f6cc104af7386` |
| schema | `openssl-rs/campaign/safe-c33/consumer-closure/v2` |

These are the artefact digests **as built in that CI run**, joined to the
inventory at the inventory's own source head. They do not transfer to the
on-disk install pair (`0ba5490f…` / `2db69850…`) or the `0.0.66` asset
(`c98ebb0a…`) without a new run.

**Tree state.** `tracked_tree_dirty` is **true** with
`tracked_dirty_path_count` **12**, but `tracked_tree_dirty_build_relevant` is
**false** and `build_relevant_dirty_path_count` is **0**. The twelve dirty paths
are the `artifacts/phase2` install binaries and the two L4/L7 atlases
(`BUILD_RECORDS.json`, `implemented-surface.json`) the lane rewrites; none is
build-relevant. The `build_relevant_tree_clean` condition therefore holds, and
the build-relevant view is recorded separately from the dirty flag.

## 2. Verdict

| field | value |
|---|---|
| `verdict.state` | `ACCEPTED` |
| `verdict.reason` | `no refusal condition fired; safe-compatible conditions failing: no_failing_exclusions` |
| `refusals` | `[]` |
| `safe_compatible` | **`false`** |
| `safe_compatible_failing_conditions` | `["no_failing_exclusions"]` (observed 5) |
| reachable production obligations | **5 total, 5 `DISCHARGED`** |
| `BLOCKED` | **0** |
| `UNKNOWN` | **0** |
| mechanism of all 5 | `C_ABI_CONTRACT` |

The census behind the obligations: 655 reachable files, 5 v1 production
operations, 193 v1 uncontracted operations, 0 stale-discharge rejections, 0
carried-forward removals. The only failing safe-compatible condition is
`no_failing_exclusions`; the other four conditions (`no_refusals`,
`no_blocked_or_unknown_obligations`, `disposition_conflicts_not_enforced`,
`build_relevant_tree_clean`) hold.

## 3. Exclusion counts — the 11 → 5 progression

| quantity | `48720837625` | `48748026235` | `48891495261` |
|---|---:|---:|---:|
| exclusion rows | 246 | 246 | **246** |
| passing | 226 | 235 | **241** |
| failing (`exclusions_failing`) | 20 | 11 | **5** |

Four runs back the count was 143 of 247. The row total is unchanged across the
last three (246), so the comparison is like-for-like.

| category | rows | passing | failing |
|---|---:|---:|---:|
| `production-operation-exclusions` | 5 | 5 | 0 |
| `documented-enrolment-exclusions` | 37 | 37 | 0 |
| `unresolved-indirect-sites` | 201 | **199** | **2** |
| `analysis-limit-omissions` | 3 | 0 | **3** |
| **total** | **246** | **241** | **5** |

Production and documented-enrolment remain clean. The five failures are two
indirect rows (one refused site, one coverage truncation) and the three admitted
analysis limits.

## 4. The five failing rows

| id | category / class | disposition | what it records |
|---|---|---|---|
| `EX-OPENSSH-RESID-0114` | `unresolved-indirect-sites` / `materialised` (`reg-top`) | `ASSERTION` (failing) | the one remaining refused indirect site: `OsslStoreLoader::closefn`, offset `0x50`, an application-supplied callback; no contract or closed-target-set bound applies |
| `EX-OPENSSH-COV-0001` | `unresolved-indirect-sites` / coverage truncation | `ASSERTION` (failing) | **2,350 of 2,550** reachable unresolved indirect sites have no per-site record (the receipt records 200; `residual_sites` is `TRUNCATED_BOUNDED`, sample 200, population 2,550, omitted 2,350) |
| `EX-OPENSSH-LIMIT-0001` | `analysis-limit-omissions` / inlining | `ADMITTED_LIMITATION` | inlined callees have no out-of-line function node; a source file whose only contribution is inlined has no node of its own |
| `EX-OPENSSH-LIMIT-0003` | `analysis-limit-omissions` / residual may-bound | `ADMITTED_LIMITATION` | the residual bound is class-independent and monotone, but still a may-bound: monotonicity is not completeness |
| `EX-OPENSSH-LIMIT-0004` | `analysis-limit-omissions` / input completeness | `ADMITTED_LIMITATION` | the analysis identity binds the enumerated inputs; it is not a proof of input completeness |

All five still fail the independently checkable bar (`reason` and
`checkable_result` absent; the three limits can be admitted but not passed).
They are counted, not dropped.

The 199 passing indirect rows are 117 `materialised` sites whose contract
witnesses were observed on this candidate DSO plus 82 `ABI_CONTRACT_*` contract
rows (`DSO_EXPORT`, `PROVIDER_HW_TABLE`, `STORE_LOADER`, `EXPORT_CALLBACK`,
`LEGACY_EVP_CIPHER_DATA`). The `OBJ_NID2SN` fix (`3da01d373`) is inside that 117;
the site that remains refused is `closefn`, and no class was relabelled to move
it.

## 5. Duration

| analysis step | duration |
|---|---|
| `48748026235` (`c13c3fce5`) | **6,109 s** (≈1 h 41 m 49 s) |
| `48891495261` (`526ba13ec`) | **3,682 s** (≈1 h 01 m 22 s) |
| change | **−2,427 s, 39.7% shorter** |

The intervening attempt died with `MemoryError` and wrote no receipt; the
reduction is measured **with the memory bound restored** (`8e70e18d1`) and the
resolver optimisations in the same candidate.

**This is one measured pair, not a distribution.** Two runs at different heads
on a shared CI runner; the step includes different amounts of the work the
resolver optimisations target, and the pair does not isolate a single cause. It
is consistent with the optimisations and the restored bound, and it is not an
attribution beyond that.

## 6. The declared non-claim mechanism (`fef26c7d5`)

Before this commit the bar counted a declared limitation twice: once as a
`non_claims` sentence in the receipt and once as a failing exclusion row, in two
different accounting surfaces. `NON_CLAIM` was documented but never emitted. The
commit implements it with the conditions that keep it honest:

- a limitation may be declared **only** with a non-empty `claim_impact` (what the
  limitation does and does not assert about the claim) and a non-empty
  `falsifier` (the evidence that would overturn it);
- the failing row is **derived from the same declaration**, so the limitation
  appears once, not once per accounting surface;
- the emitted declaration is written to `verdict.declared_non_claims` and its id
  is named in `verdict.reason`;
- a declaration missing either statement is **refused**, and the row it names
  stays failing — a marker alone never removes a row;
- declarations match on **observed evidence** (the limit kind, and the field
  offset observed in the candidate DSO), never on a row ordinal.

The historical document builder keeps declarations off, so prior receipts
(`48720837625`, `48748026235`) are unchanged and are not retroactively
reclassified. Six new controls in `forensics/tools/tests/test_closure_discipline.py`
pin the behaviour (missing claim impact refused, missing falsifier refused, a
valid declaration emitted once and not counted failing, a marker alone does not
remove a row, offset `0x50` accepted and `0xb8` not); 84 tests pass.

The registry is closed and holds exactly two declarations. Both are quoted
verbatim from `DECLARED_NON_CLAIMS`:

**`LIMIT-0003`**

- `statement`: "the residual bound is a may-bound, not a completeness proof"
- `claim_impact`: "an over-approximation admits more targets and cannot remove a
  reachable one, so it cannot hide reachable code"
- `falsifier`: "a reachable function found with no materialised-address source
  admitted by the bound."
- selector: `{"kind": "analysis", "limit_kind": "residual-may-bound"}`

**`RESID-0114`**

- `statement`: "OsslStoreLoader::closefn is an application-supplied callback,
  written only by OSS_STORE_LOADER_set_close"
- `claim_impact`: "the callback is an external trust boundary supplied by the
  application through the public `OSS_STORE_LOADER_set_close`; the claim asserts
  the boundary is identified and documented, not that its target set is closed"
- `falsifier`: "an in-image writer of offset 0x50 that the analysis missed."
- selector: `{"kind": "residual", "field": "closefn"}` (matched only against the
  **observed** offset `0x50`)

### The three deliberately not declared

| id | why not | what would close it |
|---|---|---|
| `LIMIT-0001` | needs real work, not a reclassification: DWARF `DW_TAG_inlined_subroutine` plus `.debug_line` file attribution | the attribution, with the evidence lost on stripped binaries recorded |
| `LIMIT-0004` | needs real work: a read-set witness against `analysis_identity.included_sections` | the witness, at the recorded identity |
| `COV-0001` | needs streamed, independently verifiable per-site receipts, or a proven bound on the omission | per-site records for the 2,350 omitted reachable sites (raising `RESIDUAL_SITE_RECORD_LIMIT` would only turn one row into ~2,350) |

Declaring any of the three would be lowering the bar: none of them is provably
outside the claim, and none carries a falsifier that the current evidence
supports.

## 7. Expected effect at a new run

At a run carrying `fef26c7d5` (or a descendant) **and** the same evidence, with
no other change:

| quantity | now | expected |
|---|---:|---:|
| `exclusions_failing` | 5 | **3** |
| remaining failing ids | 5 | `COV-0001`, `LIMIT-0001`, `LIMIT-0004` |
| `safe_compatible` | false | **still false** (`no_failing_exclusions` fails at 3) |

This is a **prediction**, not a result. It becomes a result only when a closure
run observes it, and the run must be bound to the exact candidate identity as
this record is.

## 8. What this does not establish

- **`ACCEPTED` is not `SAFE_COMPATIBLE`.** The verdict accepts that no refusal
  condition fired; `safe_compatible` is a separate derived predicate and it is
  `false` on `no_failing_exclusions` at 5.
- **A declared non-claim is part of the claim, not an exemption from it.** It
  states precisely what the limitation does not assert and what would overturn
  it. The limitation is still recorded, still named in the verdict reason, and
  still visible in any graduation report — it is made *legible*, not waived.
- **The declarations are scoped mechanisms.** `LIMIT-0003` is scoped to the
  may-bound's monotonicity argument; `RESID-0114` is scoped to one observed field
  offset in one candidate DSO. Neither covers another limit, another offset, or a
  different binary. A declaration that stopped matching its observed evidence
  would not fire.
- **A reduction is not a discharge.** 241 rows pass; 5 still fail the
  independently checkable bar and are counted.
- **The 39.7% is one measured pair**, not a distribution or an isolated cause.
- **One consumer.** OpenSSH only. No L7/functional claim beyond what the run
  recorded, no independent review, and no cryptographic or constant-time result.
- **The five discharged obligations are `C_ABI_CONTRACT` sites**; discharging
  them does not discharge the refused `closefn` boundary or the coverage
  truncation.

## 9. The sentence to quote

> At run `48891495261` (`526ba13ec`), `closure_discipline.exclusions_failing`
> reached **5 of 246** — from 11 and from 143 four runs earlier — with
> `verdict.state` `ACCEPTED`, `refusals` `[]` and 5/5 production obligations
> `DISCHARGED`, but `safe_compatible` remained `false` solely on
> `no_failing_exclusions`; the two declared non-claims (`LIMIT-0003`,
> `RESID-0114`) are part of the claim, not an exemption from it, and the
> expected 5 → 3 at a new run is a prediction.

## 10. Validation

Recorded for this documentation change:

- `python3 forensics/tools/render_docs.py --check` — clean.
- `python3 -m forensics.tools.docs_consistency` — **exit 0**, after recording 7
  known-class receipt-overshoot findings in
  `forensics/instrument-controls-baseline.json`: `evidence/etp6/MANIFEST.json`
  declares digests of the files this batch changed (three tool/test files from
  `fef26c7d5`, plus `docs/CLOSURE-OPENSSH-EXCLUSION-BAR.md`,
  `docs/SESSION-TODO-2026-12-11.md` and the two `TODO-LEDGER` files). They are
  recorded as known, **not** as passes; repairing them would re-pin the evidence
  manifest, which is a refreeze and out of scope here.
- ledger recount of `docs/TODO-LEDGER.json` `summary` against the `items`
  statuses — 178 items (DONE 126 / OPEN 29 / PARTIAL 11 / CLOSED 5 / NOT_RUN 3 /
  BLOCKED 4), unchanged.
- `git --no-pager diff --stat`.
