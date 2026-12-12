# OpenSSH consumer-closure run `48908178554` — ACCEPTED at 3 failing exclusions

Status: **run record only.** It advances no `SAFE_COMPATIBLE` claim, discharges no
obligation by being written, and does not graduate OpenSSH. The derived
`safe_compatible` is **`false`** and the one failing condition is named.

- Date recorded: 2026-12-11. Repository branch at recording: `staging`, HEAD
  `867ccdf2c` (the refreeze of `7c27c315d`). Nothing here is committed.
- Run: `48908178554` (split-build, `closure=true`), head `f7082dac9` (a refreeze
  after `c1a1bb1e9`). Job result: **success**. This is the **first production run
  of the declared non-claim mechanism** (`fef26c7d5`): for the first time
  `verdict.declared_non_claims` is non-empty and the declared ids are named in
  `verdict.reason`.
- Predecessor: `docs/CLOSURE-OPENSSH-RUN-48891495261.md` (5 failing; its receipt
  predated `fef26c7d5`, so it carried no `verdict.declared_non_claims`). The
  failure structure and the sound route are analysed in
  `docs/CLOSURE-OPENSSH-EXCLUSION-BAR.md`.
- Commit ordering that matters: `f7082dac9` (this run) → `7c27c315d` (streamed
  residual-site index) → `867ccdf2c` (current HEAD). The run at `f7082dac9`
  therefore predates the index, which is why `COV-0001` still fails here.

## 1. Identity

| field | value |
|---|---|
| source candidate / head | `f7082dac9` |
| run | `48908178554` (split-build, `closure=true`) |
| job result | success |
| analysed consumer | OpenSSH (family `openssh`) |

The receipt's binary and consumer digests are in the uploaded artifact; this
record does not restate digests it did not read. It binds the result to the run
id and the head `f7082dac9`.

## 2. Verdict

| field | value |
|---|---|
| `verdict.state` | `ACCEPTED` |
| `verdict.reason` | `no refusal condition fired; safe-compatible conditions failing: no_failing_exclusions; declared non-claims: LIMIT-0003, RESID-0114` |
| `verdict.declared_non_claims` | exactly `["LIMIT-0003", "RESID-0114"]` |
| `refusals` | `[]` |
| `safe_compatible` | **`false`** |
| `safe_compatible_failing_conditions` | `["no_failing_exclusions"]` |
| exclusion rows | **246** |
| `exclusions_failing` | **3** (from 5) |
| reachable production obligations | **5 total, 5 `DISCHARGED`** |
| `BLOCKED` | **0** |
| `UNKNOWN` | **0** |
| v1 uncontracted operations | **193** |

The mechanism landed at `fef26c7d5` works as designed: `LIMIT-0003` and
`RESID-0114` are no longer counted as failing rows; the failing row is derived
from the declaration, the declaration is emitted in `verdict.declared_non_claims`,
and the ids are named in `verdict.reason`. This is the first production
observation of that behaviour, and the predicted **5 → 3** held exactly.

## 3. The three remaining rows

| id | category / class | disposition | what it records |
|---|---|---|---|
| `EX-OPENSSH-COV-0001` | `unresolved-indirect-sites` / coverage truncation | `ASSERTION` (failing) | the reachable unresolved sites without a per-site record; the run predates `7c27c315d`, so `residual_sites` is still a bounded embedded sample and the omission is a failing count |
| `EX-OPENSSH-LIMIT-0001` | `analysis-limit-omissions` / inlining | `ADMITTED_LIMITATION` | inlined callees have no out-of-line function node; a source file whose only contribution is inlined has no node of its own |
| `EX-OPENSSH-LIMIT-0004` | `analysis-limit-omissions` / input completeness | `ADMITTED_LIMITATION` | the analysis identity binds the enumerated inputs; it is not a proof of input completeness |

`RESID-0114` (`closefn`) and `LIMIT-0003` (the residual may-bound) are the two
declared non-claims; they are no longer failing rows and they remain part of the
claim (§6).

## 4. Duration

| analysis step | duration |
|---|---|
| `48891495261` (`526ba13ec`) | 3,682 s |
| `48908178554` (`f7082dac9`) | **4,649 s** |
| difference | +967 s (+26.3%) |

This is one measured pair on a shared CI runner, not a distribution; the
difference is recorded, not attributed to the declared-non-claim emission.

## 5. The streamed residual-site index (`7c27c315d`)

The coverage row was the last item that needed a real mechanism, not a declared
limitation. The sidecar writer now emits residual sites into **fixed-size shards
as it streams**, retaining only the open shard plus one entry per closed shard —
no shard's records are held in memory, so the writer's footprint is independent
of the population size. Each shard records its digest and count, and the shard
digests are chained in order under a **domain-separated root**.

The receipt gains one **additive** field,
`edge_provenance.residual_site_index`, carrying `schema`, `algorithm`,
`shard_size`, `shard_count`, `total_records`, `root`, `shard_pattern` and `rule`.

The discipline independently **re-derives** the root by streaming the shards: it
re-hashes each shard, requires `total_records` to equal
`precision.totals.reachable_unresolved_sites`, requires the shard line counts to
sum to that total, and requires the ordered chain of shard digests to equal the
recorded root. Only then does the coverage row pass with a checkable result. A
truncated index or a moved shard digest still fails by name
(`CD_RESIDUAL_INDEX_*`).

Measured effect: peak RSS on the record-production path at the recorded scale was
**34,980 → 35,456 KB (+1.4%)**. The existing receipt fields are unchanged — the
self-test output and the sidecar summary are byte-identical — so the change is
additive.

### Upload-glob caveat

The CI upload step uses a path list containing the glob
`court/tmp/v4-consumer-closure/edge-records.*.jsonl`, which matches
`edge-records.<sha>.residual-NNNNN.jsonl` **only if the producer writes the
shards into that directory**. `if-no-files-found: warn` means a miss would be
**silent**. A verification step must confirm the shards are in the artifact; the
index alone does not prove the shard bytes were retained.

## 6. What this does not establish

- **`ACCEPTED` is not `SAFE_COMPATIBLE`.** The verdict accepts that no refusal
  condition fired; `safe_compatible` is a separate derived predicate and it is
  `false` on `no_failing_exclusions` at 3.
- **A declared non-claim is part of the claim, not an exemption from it.**
  `LIMIT-0003` and `RESID-0114` are still emitted and named in the verdict
  reason; they are made *legible*, not waived.
- **The 3 → 2 is a prediction, not a result.** A run at `867ccdf2c` should report
  `exclusions_failing` 2, with `COV-0001` passing on the streamed index and
  `LIMIT-0001` and `LIMIT-0004` remaining. It becomes a result only when a
  closure run observes it at the exact candidate.
- **The index mechanism is additive and bounded.** It makes the coverage
  population independently enumerable and checkable; it does not by itself
  assert that every target is safe.
- **The shard bytes must be retained.** See the upload-glob caveat in §5.
- **One consumer.** OpenSSH only. No L7/functional claim beyond what the run
  recorded, no independent review, and no cryptographic or constant-time result.
- **Rows are counted, not dropped.** Three rows still fail the independently
  checkable bar.

## 7. The sentence to quote

> At run `48908178554` (`f7082dac9`), the first production run of the declared
> non-claim mechanism, `closure_discipline.exclusions_failing` reached **3 of
> 246** — from 5 — with `verdict.state` `ACCEPTED`, `refusals` `[]`,
> `verdict.declared_non_claims` exactly `[LIMIT-0003, RESID-0114]` and 5/5
> production obligations `DISCHARGED`, while `safe_compatible` remained `false`
> solely on `no_failing_exclusions`; the predicted 5 → 3 held exactly, and the
> predicted 3 → 2 at `867ccdf2c` depends on the streamed residual-site index
> (`7c27c315d`) whose shards must be confirmed present in the artifact.

## 8. Validation

Recorded for this documentation change (no Rust build, test or benchmark was
run):

- `python3 forensics/tools/render_docs.py --check` — clean, exit 0.
- `python3 -m forensics.tools.docs_consistency` — **exit 1**, with 4 new
  instrument-control findings absent from
  `forensics/instrument-controls-baseline.json`. They are of the known
  receipt-overshoot class: `evidence/etp6/MANIFEST.json` pins the digests of the
  four files this batch re-changed. This is **not a pass**; repairing it needs a
  baseline edit or a manifest re-pin, both out of scope for this note.
- Ledger recount: **179 items** (DONE 126 / OPEN 29 / PARTIAL 12 / CLOSED 5 /
  NOT_RUN 3 / BLOCKED 4), matching the JSON `summary` and the `.md` summary
  line.
- `git --no-pager diff --stat`: 4 files changed, 56 insertions, 9 deletions,
  plus this new untracked document.
