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

**One class-level bound for `materialised` / `reg-top`.** It would clear 134 of
143 failing rows if and only if it is genuinely proven per site. There are two
acceptable proof forms:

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
