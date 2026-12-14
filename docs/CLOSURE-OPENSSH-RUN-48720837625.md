# OpenSSH consumer-closure run `48720837625` — ACCEPTED, exclusion bar improved to 20

Status: **run record only.** It advances no `SAFE_COMPATIBLE` claim, discharges no
obligation by being written, and does not graduate OpenSSH. The derived
`safe_compatible` is **`false`** and the one failing condition is named.

- Date recorded: 2026-12-11.
- Repository branch at recording: `staging`, HEAD `2054c8e57`.
- Run: `48720837625` (split-build, `closure=true`), dispatched at `982af8bb6`.
  Job result: **success**. Total wall time **2h34m56s**; the
  `consumer_closure.py` step itself took **2h11m47s**.
- This is a successor to `docs/CLOSURE-OPENSSH-RUN-48688359679.md` (the
  `ACCEPTED` verdict on the previous contract set) and follows the analysis in
  `docs/CLOSURE-OPENSSH-EXCLUSION-BAR.md` (the 143-row failure structure). It
  records the enforcement run that first drove the exclusion count down.

## 1. Identity

| field | value |
|---|---|
| source candidate `S` | `982af8bb6` |
| libcrypto | `7164db01dc40d99cae34978172566337743770df1bc72a19ca20fea67bda6092` |
| libssl | `f52a3528…` (recorded prefix) |
| analysed consumer | OpenSSH (family `openssh`) |
| compile-shape fix commit | `2054c8e57` (current `staging` HEAD) |

These are the two library digests **as built in that CI run**. The compile-shape
fix was made **after** the run, at `2054c8e57`; the recomputation in §5 is bound
to the *same* DSO (`7164db01…`), not to a new binary. Nothing here transfers to
the on-disk install pair or the `0.0.66` asset without a new run.

## 2. Verdict

| field | value |
|---|---|
| `verdict.state` | `ACCEPTED` |
| `reason` | "no refusal condition fired" |
| `refusals` | `[]` |
| `safe_compatible` | **`false`** |
| reachable production obligations | **5 total, 5 `DISCHARGED`** |
| `BLOCKED` | **0** |
| `UNKNOWN` | **0** |

The only failing safe-compatible condition is still `no_failing_exclusions`.

## 3. Exclusion counts before and after

| quantity | before (run `48688359679`) | after (run `48720837625`) |
|---|---:|---:|
| exclusion rows | 247 | **246** |
| passing | 104 | **226** |
| failing (`exclusions_failing`) | **143** | **20** |
| drop | — | **−123** |

The row total moved by one between the two receipts (247 → 246); the comparison
is of failing counts, not of a frozen denominator.

## 4. Category table at this run

| category | rows | passing | failing |
|---|---:|---:|---:|
| `production-operation-exclusions` | 5 | 5 | 0 |
| `documented-enrolment-exclusions` | 37 | 37 | 0 |
| `unresolved-indirect-sites` | 201 | 184 | **17** |
| `analysis-limit-omissions` | 3 | 0 | **3** |
| **total** | **246** | **226** | **20** |

The production and documented-enrolment categories are clean. All 20 remaining
failures are in the two indirect/analysis categories.

## 5. Contract acceptance

| contract | accepted | total | note |
|---|---:|---:|---|
| Contract B (sibling export) | **18** | 18 | all accepted |
| Contract A (allocator hook) | **105** | 114 | nine misses, all compile shapes |

The nine Contract A misses were **compile shapes**, in two forms:

- **four** register-copy instructions emitted after a `cmov`;
- **five** hoisted fallbacks across a `jmp`.

These have since been fixed at `2054c8e57`. A **recomputation against the same
DSO** (`7164db01…`) with the fix reports:

- **9/9** of the nine shapes now accepted;
- **114/114** fallback shapes and **18/18** load shapes;
- **no regression**;
- residual indirect failures **16 → 6**.

The recomputation is a computation against the recorded DSO, **not** a new
closure run, and it does not by itself change `exclusions_failing`.

## 6. The 20 remaining classes at this run

| class | rows | detail |
|---|---:|---|
| `materialised` | **11** | 9 allocator shapes (since fixed at `2054c8e57`) + 2 struct-field loads |
| `field` | **5** | `static-instance-refused:unproven-cohort-store` |
| coverage truncation | **1** | `COV`: 2,391 of 2,591 reachable unresolved sites have no per-site record |
| analysis-limit omissions | **3** | inlining, residual-may-bound, input-completeness |
| **total** | **20** | |

## 7. Predicted ~10 at HEAD — a prediction, not a result

Once the compile-shape fix (`2054c8e57`) and the `p_close` field contract are in
the **same** closure run, the working expectation is about **10** remaining
rows:

- **5** `field`;
- **3** analysis-limit omissions;
- **1** coverage truncation;
- **1** refused `closefn`.

**This is a prediction.** It has not been observed in a closure receipt. The
observed result is the 20 of §6.

## 8. Dirty-tree scoping

The run recorded `tracked_tree_dirty = true` but
`tracked_tree_dirty_build_relevant = false`: **12 dirty paths, none
build-relevant**. They are the L4/L7 lane's atlas rewrites. This confirms the
build-relevant scoping works — the dirty tracked tree did **not** make the
candidate's build inputs dirty.

## 9. What this does not establish

- **`ACCEPTED` is not `SAFE_COMPATIBLE`.** The verdict means no refusal fired;
  the derived `safe_compatible` is `false` because `no_failing_exclusions`
  still fails at 20.
- **A reduction is not a discharge.** 123 rows stopped failing; the remaining 20
  still fail the independently checkable bar and are still counted.
- **The ~10 at HEAD is a prediction**, not a measured result (§7).
- **The nine-shape recomputation is not a closure run.** The 9/9, 114/114, 18/18
  and 16 → 6 figures are a recomputation against `7164db01…`, not a new receipt.
- **One consumer.** This is OpenSSH only; curl and the other families are
  untouched.
- **Obligations are mechanism-scoped.** The five `DISCHARGED` rows are
  `C_ABI_CONTRACT` sites, not a whole-library safety proof.
- **Identity is the CI-built pair.** Engine `f52a3528…` / libcrypto `7164db01…`
  as built in this run; nothing transfers to other binaries.
- **No independent review and no cryptographic/constant-time result.**

## 10. The sentence to quote

> At run `48720837625` (`982af8bb6`), `closure_discipline.exclusions_failing`
> fell from 143 to 20 out of 246 rows — a reduction of 123 failing exclusion
> rows — but `safe_compatible` remained `false` because 20 rows still fail the
> independently checkable `no_failing_exclusions` bar, so this is progress on
> one failing condition, **not** a `SAFE_COMPATIBLE` graduation.

## 11. Validation

Recorded for this documentation change:

- `python3 forensics/tools/render_docs.py --check`
- `python3 -m forensics.tools.docs_consistency`
- ledger recount of `docs/TODO-LEDGER.json` `summary` against the `items`
  statuses
- `git --no-pager diff --stat`
