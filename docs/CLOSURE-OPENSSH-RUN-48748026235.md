# OpenSSH consumer-closure run `48748026235` — ACCEPTED, exclusion bar improved to 11

Status: **run record only.** It advances no `SAFE_COMPATIBLE` claim, discharges no
obligation by being written, and does not graduate OpenSSH. The derived
`safe_compatible` is **`false`** and the one failing condition is named.

- Date recorded: 2026-12-11.
- Repository branch at recording: `staging`, HEAD `a41668e5e`.
- Run: `48748026235` (split-build, `closure=true`), head `c13c3fce5`.
  Job result: **success**. Total wall time **1h59m**; the
  `consumer_closure.py` step itself took **1h41m49s**.
- Predecessor: `docs/CLOSURE-OPENSSH-RUN-48720837625.md` (20 failing rows). The
  failure structure and the sound route are analysed in
  `docs/CLOSURE-OPENSSH-EXCLUSION-BAR.md`.

## 1. Identity

| field | value |
|---|---|
| source candidate `S` | `c13c3fce5` |
| libcrypto | `f5f99035…` (recorded prefix) |
| libssl | `f52a3528…` (recorded prefix) |
| analysed consumer | OpenSSH (family `openssh`), `ssh` `acbd50af…` |
| run | `48748026235` |

These are the library digests **as built in that CI run**. Nothing here transfers
to the on-disk install pair or a release asset without a new run.

## 2. Verdict

| field | value |
|---|---|
| `verdict.state` | `ACCEPTED` |
| `refusals` | `[]` |
| `safe_compatible` | **`false`** |
| reachable production obligations | **5 total, 5 `DISCHARGED`** |
| `BLOCKED` | **0** |
| `UNKNOWN` | **0** |

The only failing safe-compatible condition is still `no_failing_exclusions`.

## 3. Exclusion counts

| quantity | run `48720837625` | run `48748026235` |
|---|---:|---:|
| exclusion rows | 246 | **246** |
| passing | 226 | **235** |
| failing (`exclusions_failing`) | 20 | **11** |
| drop | — | **−9** |

The row total is unchanged, so the comparison is like-for-like.

## 4. Category table at this run

| category | rows | passing | failing |
|---|---:|---:|---:|
| `production-operation-exclusions` | 5 | 5 | 0 |
| `documented-enrolment-exclusions` | 37 | 37 | 0 |
| `unresolved-indirect-sites` | 201 | 193 | **8** |
| `analysis-limit-omissions` | 3 | 0 | **3** |
| **total** | **246** | **235** | **11** |

Production and documented-enrolment remain clean. The 11 failures are eight
indirect sites plus the three admitted analysis limits.

## 5. The eight indirect failures

Seven were `materialised` sites — `RESID-0107`, `0114`, `0117`, `0118`, `0119`,
`0129`, `0130` — and one is the coverage row `COV-0001` (2,345 of 2,545 reachable
unresolved sites have no per-site record).

**Six of the seven load the `OBJ_NID2SN` slot.** In this binary the slot is at
`0x916528`, and its target set is exactly
`{OBJ_nid2sn@@OPENSSL_3.0.0}`. The contract for this slot already existed and
already named that single symbol, but unlike the allocator-hook entry it had **no
symbol matcher**: the registry carried a literal address from an older build, so
a relocated slot was never recognised and the six rows failed even though the
target set was closed.

**The seventh** loads `OsslStoreLoader::closefn` at offset `0x50`. That field
takes an application-supplied pointer, so no closed target set can be enumerated
for it. Its refusal stands and is not relabelled.

## 6. The symbol-matcher fix (`3da01d373`)

Commit `3da01d373` adds the symbol matcher to the sibling-export contract
(matching `runtime10dso_shared10OBJ_NID2SN`) and makes the literal slot
non-authoritative when the matcher fires — the behaviour the allocator entry
already had. It also fixes the reporting defect so the checkable result names the
slot the binary **actually loaded**, not the registry's stale address.

Nothing is loosened: writer attribution and target-set equality still run and
still fail closed, and the allocator entry is untouched. Verified against the
real candidate DSO `f5f99035…`: **186** genuine load-to-indirect-call sites of
that slot accept with **zero refusals**, each recording observed slot `0x916528`;
the six receipt sites are a subset. Four tests pin the behaviour (relocated slot
matched by symbol, non-matching symbol refused, matched symbol with a wrong target
set refused, the `closefn` refusal still failing its row); 78 tests pass.

## 7. The three analysis limits — classification and decision

Read from `_analysis_rows` / `_analysis_limit_kind` in
`forensics/tools/closure_discipline.py` and `docs/CLOSURE-DISCIPLINE.md`:

| id | limit | what would close it |
|---|---|---|
| `LIMIT-0001` | inlined callees have no out-of-line function node | DWARF `DW_TAG_inlined_subroutine` plus `.debug_line` file attribution |
| `LIMIT-0003` | the residual bound is a may-bound | no real closure; it is a conservative over-approximation |
| `LIMIT-0004` | the analysis identity is not proof of input completeness | a read-set witness against `analysis_identity.included_sections` |

(`LIMIT-0002` is a non-claim and is skipped by the producer, which numbers rows by
their position in `graph.limits`.)

`LIMIT-0001` and `LIMIT-0004` are closable **only by real work**, and both would
lose their evidence on stripped binaries: the first needs DWARF attribution the
binary may not carry, the second a read-set witness against the recorded included
sections.

`LIMIT-0003` is a conservative over-approximation; it cannot remove a reachable
function, so it could in principle be declared a `NON_CLAIM`. **We did not
reclassify it.** `NON_CLAIM` is documented but never emitted by the producer, and
flipping this one without an explicit claim-impact statement would be lowering the
bar to move a number. The decision is to record the analysis so the work is
specified, not to massage the count.

## 8. A design question, noted and not acted on

The closure's own `non_claims` already repeats the residual and identity
limitations. An admitted limitation that is also a failing exclusion row is
therefore arguably counted twice. This is recorded as a design question about how
`non_claims` and `analysis-limit-omissions` relate; no row was changed, no status
flipped, and nothing in this run's count was adjusted for it.

## 9. What this does not establish

- **`ACCEPTED` is not `SAFE_COMPATIBLE`.** `safe_compatible` is `false` on
  `no_failing_exclusions` at 11.
- **A reduction is not a discharge.** 235 rows pass; 11 still fail the
  independently checkable bar and are still counted.
- **The symbol-matcher result is a recomputation against `f5f99035…`**, not a new
  closure run; the two runs' counts are separate observations.
- **The remaining 1 refused `closefn`, 1 coverage truncation and 3 analysis limits
  are unresolved.** Roughly 5 remaining at a HEAD carrying `3da01d373` is a
  **prediction**, unless a successor run observes it.
- **One consumer.** OpenSSH only.
- **No independent review and no cryptographic/constant-time result.**

## 10. The sentence to quote

> At run `48748026235` (`c13c3fce5`), `closure_discipline.exclusions_failing`
> fell from 20 to 11 of 246 rows — driven by a symbol matcher for the
> `OBJ_NID2SN` slot at `3da01d373`, not by relabelling — but `safe_compatible`
> remained `false` because 11 rows still fail the independently checkable
> `no_failing_exclusions` bar; the three analysis limits were deliberately **not**
> reclassified as non-claims.

## 11. Validation

Recorded for this documentation change:

- `python3 forensics/tools/render_docs.py --check`
- `python3 -m forensics.tools.docs_consistency`
- ledger recount of `docs/TODO-LEDGER.json` `summary` against the `items`
  statuses
- `git --no-pager diff --stat`
