# OpenSSH consumer-closure run `48688359679` — ACCEPTED

Status: **ACCEPTED verdict — not a `SAFE_COMPATIBLE` graduation.** This document
records what the run measured and, deliberately, what it does not establish. It
adds no `SAFE_COMPATIBLE` claim, discharges no obligation by being written, and
does not graduate OpenSSH.

- Date recorded: 2026-12-10.
- Repository branch at recording: `staging`, HEAD `22530f01f`.
- Run: `48688359679` (split-build, `closure=true`), dispatched at `3a14163a8`,
  wall time 01:13Z–02:59Z; the `consumer_closure.py` step itself took
  **90m50s**.
- Job result: **green**. A green job here means the step ran to completion and
  wrote a receipt with verdict `ACCEPTED`; it does not mean the consumer is safe.

## 1. Identity

| field | value |
|---|---|
| source candidate `S` | `3a14163a8` |
| libcrypto | `d816b9fcd70868ebed62cebf2f83f023141fc0c11daad81726964673d51d3e32` |
| libssl | `74c29ca925ff67ab0343a49f44d0a616118fb912b74f474fa76a7214a1227ec0` |
| run artifact | `consumer-closure-48688359679` |
| analysed consumer | OpenSSH (family `openssh`) |
| contract-supplying commit | `3a14163a8` |

These are the two library digests **as built in that CI run**. This libcrypto is
a different binary from both the on-disk install pair
(`0ba5490f8e1a2d7b070714efd614b21fb7682a67f6e3a792091a3f37c2d7f3a9`) and the
`0.0.66` release asset
(`c98ebb0ac0947a35914c0c00442b71ca33a7961101a1c99e91773c666ef2678b`). A
conclusion recorded here is bound to the CI-built pair and may not be carried to
either other pair without a new run.

## 2. Verdict

| field | value |
|---|---|
| `verdict.state` | `ACCEPTED` |
| `reason` | "no refusal condition fired" |
| `refusals` | `[]` |
| `safe_compatible` | `false` — see §3; this is the corrected predicate, not the
  historical literal |
| reachable production obligations | **5 total** |
| `DISCHARGED` | **5** |
| `BLOCKED` | **0** |
| `UNKNOWN` | **0** |
| mechanism | `C_ABI_CONTRACT` |

### 2.1 The five reachable production obligations

| obligation | state | mechanism |
|---|---|---|
| `src/engine/eng_dyn.rs:416` | `DISCHARGED` | `C_ABI_CONTRACT` |
| `src/engine/eng_fat.rs:201` | `DISCHARGED` | `C_ABI_CONTRACT` |
| `src/engine/eng_list.rs:158` | `DISCHARGED` | `C_ABI_CONTRACT` |
| `src/runtime/confmod/mod.rs:404` | `DISCHARGED` | `C_ABI_CONTRACT` |
| `src/ui/ui_util.rs:205` | `DISCHARGED` | `C_ABI_CONTRACT` |

The two obligations that blocked run `48672696591` —
`src/bn/mont.rs::bn_mod_exp_mont_impl_store` and
`src/rsa/ossl.rs::rsa_setup_blinding_with_mont` — **do not appear as obligations
in this run.** The `# Safety` contracts added at `3a14163a8` changed the census
outcome ("block-level `SAFETY:` present but no `# Safety` fn contract" no longer
holds), so the census no longer raises them.

This is *not* a re-adjudication of the old receipt and *not* a claim that a
reader discharged them. It says only: at the census taken for this run at
`3a14163a8`, those two sites are not reachable production obligations. The
obligations that remain are five `C_ABI_CONTRACT` rows.

## 3. The hardcoded `safe_compatible` field, and its correction

In the predecessor run the `safe_compatible` field was written as a **hardcoded
literal** (`false`), not derived from any evidence. A literal can be right by
accident; it is not a verdict. That is now fixed: `safe_compatible` is derived
from five recorded conditions, and the failing condition is **named** in the
receipt rather than folded into a bare boolean.

| condition | state at this run |
|---|---|
| `no_refusals` | pass (`refusals = []`) |
| `no_blocked_or_unknown_obligations` | pass (5/5 `DISCHARGED`) |
| `no_failing_exclusions` | **FAIL — see §4** |
| `disposition_conflicts_not_enforced` | pass |
| `build_relevant_tree_clean` | pass (see §5) |

The derived value of `safe_compatible` at this run is therefore `false`, and the
condition that makes it false is `no_failing_exclusions`. The correction is a
tooling fix: it makes the field follow evidence. It graduates nothing and
changes no safety state.

## 4. The remaining obstacle: 143 of 247 exclusion rows fail

`no_failing_exclusions` fails. **Of the 247 closure-discipline rows, 143 fail
the independently checkable bar; 104 pass.**

That is the actual remaining obstacle to an OpenSSH graduation, and it must not
be read as a pass:

- The verdict `ACCEPTED` means **no refusal condition fired** in the closure's
  own refusal set. It does **not** mean the exclusions are acceptable. The
  exclusion condition is a separate, recorded condition, and it fails.
- 143 rows are `ASSERTION`, `ADMITTED_LIMITATION` or otherwise missing at least
  one of the five requirements in `docs/CLOSURE-DISCIPLINE.md` §2
  (`edge_identity`, `reason`, `procedure`, `identity_binding`,
  `checkable_result`). A row is counted failing; none is removed to make the
  closure look complete.
- The closure is not "almost done" on this axis: more than half the rows fail.
  The next concrete target is to make those rows independently checkable, not to
  re-word the verdict.

## 5. Dirty-tree scoping

The run recorded `tracked_tree_dirty: true`. The cause was the L4/L7 lane
rewriting two tracked evidence atlases, not a source change. The receipt now
records the **build-relevant view separately**, and that view was **clean**.

So: the run's tracked tree was dirty in evidence atlases; its build-relevant
inputs were not. The dirty-tree flag is not a build-input change, and the atlas
rewrite is not described as part of the candidate. It remains a hygiene residual:
two atlases were rewritten outside the candidate identity.

## 6. What this does not establish

- **`ACCEPTED` is not `SAFE_COMPATIBLE`.** The verdict is accepted because no
  refusal fired; the derived `safe_compatible` is `false` because
  `no_failing_exclusions` fails.
- **The exclusion bar is not met.** 143 of 247 rows fail the independently
  checkable bar (§4). This is a real remaining obstacle, not a formality.
- **One consumer.** This is OpenSSH only. curl and the other consumer families
  are untouched by this run.
- **Obligations are mechanism-scoped.** The five `DISCHARGED` rows are
  `C_ABI_CONTRACT` sites at named `file:line` locations. They are not a
  whole-library safety proof, say nothing about mechanisms not in the reachable
  set, and do not establish that unreached code is safe or unreachable.
- **Identity is the CI-built pair.** The digests in §1 are the pair as built in
  run `48688359679`. They match neither the install pair nor the `0.0.66` asset;
  nothing here transfers to those binaries.
- **No independent review.** This is a run record, not an independent
  adjudication, and no independence is claimed.
- **No cryptographic or constant-time result.** A consumer closure measures
  reachable unsafe operations; it is not cryptographic assurance.

## 7. Validation and a pre-existing tooling note

Documentation gates run for this record:

- `python3 forensics/tools/render_docs.py --check`
- `python3 -m forensics.tools.docs_consistency`
- ledger recount against `docs/TODO-LEDGER.json` (see `TODO-LEDGER.md` summary)
- `git --no-pager diff --stat`

**Pre-existing tooling note (recorded so it is neither mistaken for a new
regression nor silently forgotten):** `python3 -m unittest
forensics.tools.tests.test_sarif_adapter` and
`forensics.tools.tests.test_evidence_preservation` currently show **2 failures
and 1 error**, reading committed `SAFETY-SITES.json` / export totals. Observed
at this recording: `test_sarif_adapter` ran 34 tests and reported 2 failures
(`test_populations_match_the_known_totals`: 4111 vs 3953, and a digest
mismatch); `test_evidence_preservation` ran 25 tests and raised 1 error
(`PRESERVATION_REFUSED_EXPORT_FABRICATED`, 1012 members absent from the native
record). These are **pre-existing** and **not caused by this work** (this work
writes only a docs record and ledger entries; it does not touch
`SAFETY-SITES.json` or any evidence export). They remain open and need their own
adjudication.
