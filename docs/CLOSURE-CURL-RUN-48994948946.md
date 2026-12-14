# curl closure — run 48994948946 (source `6838a666f`)

Status: **adjudication record only. NOT a `SAFE_COMPATIBLE` graduation.**
The receipt's `verdict.safe_compatible` is **`false`**: this run records **3 failing
exclusion rows**, all in `unresolved-indirect-sites`. The single failing condition
is `no_failing_exclusions` (`observed: 3`). This record reports the failing rows and
does **not** graduate the family.

- Date recorded: 2026-12-12.
- Adjudicating tree: `staging`, HEAD `6ed58e22c` (clean).
- Run: **48994948946**, workflow `split-build`, event `workflow_dispatch`, ref
  `ci/curl`, head **`6838a666ffca7375e3a82056eaa30f398375f85e`** (the fixed
  image-derived resolver). Conclusion: **success**.
- Receipt: `consumer-closure-48994948946/closure/curl-split-debug-closure.json`
  (28,431,426 bytes), schema `openssl-rs/campaign/safe-c33/consumer-closure/v2`,
  `generated_utc: 2026-12-12T17:02:17Z`, tool `forensics/tools/consumer_closure.py`
  v7 (`7e577477f48127acc62a7385db5347eef4252808862c1b37e9d0536085c9fedc`,
  record schema `edge-record/v1.4`).
- Download: `gh run download 48994948946 -D /var/tmp/cl-curl-48994948946`.
- Receipt-independent digest verification: done by this adjudicator with
  `sha256sum` over the retained bytes (§2).

## 1. Retained artifacts

```
consumer-closure-48994948946/closure/curl-split-debug-closure.json      <- the receipt
consumer-closure-48994948946/closure/read-set-trace.json
consumer-closure-48994948946/closure/v1-candidate-freeze.json
consumer-closure-48994948946/closure/split/libcrypto.so.3.stripped
consumer-closure-48994948946/closure/split/libcrypto.so.3.debug
consumer-closure-48994948946/closure/split/libssl.so.3.stripped
consumer-closure-48994948946/closure/split/libssl.so.3.debug
consumer-closure-48994948946/closure/split/libcrypto.split-report.json
consumer-closure-48994948946/closure/split/libssl.split-report.json
consumer-closure-48994948946/tmp/curl-closure/closure-48994948946/build-record.json
consumer-closure-48994948946/tmp/v4-consumer-closure/edge-records.7dfe9b54e8a477d1.jsonl
consumer-closure-48994948946/tmp/v4-consumer-closure/edge-records.7dfe9b54e8a477d1.residual-00000.jsonl
consumer-closure-48994948946/tmp/v4-consumer-closure/edge-records.7dfe9b54e8a477d1.residual-00001.jsonl
consumer-closure-48994948946/tmp/v4-consumer-closure/edge-records.7dfe9b54e8a477d1.residual-00002.jsonl
split-pair/IDENTITY.json
split-pair/libcrypto.so.3          (unstripped split-pair build)
split-pair/libssl.so.3             (unstripped split-pair build)
split-pair/SHA256SUMS
```

**The analysed consumer `libcurl.so.4.8.0` is not retained in the artifact.** Only
its build record, path and digest are (see §2).

## 2. Identity (independently recomputed)

`source_identity.repository_head` = `6838a666ffca7375e3a82056eaa30f398375f85e`
(branch `ci/curl`); `inventory_source_head`, `span_source_commit` and
`inventory_is_ancestor_or_equal: true` agree. `tracked_tree_dirty_build_relevant`
= **false** (`build_relevant_dirty_path_count` = 0); the 12 tracked-dirty paths are
`artifacts/phase2/*` build outputs and `forensics/atlas/*` registers.

`sha256sum` of the retained bytes (this adjudicator):

| file | recomputed sha256 | receipt field | match |
|---|---|---|---|
| `split/libcrypto.so.3.stripped` | `3b8c497c6dd03dfa064f91cd9a7abc36c28e9690e53c57f7866eb2fdeb69f864` | `candidate_identity.libcrypto_so_3_sha256` | **yes** |
| `split/libssl.so.3.stripped` | `a97e1475f6c19728d895b0560674dc3e428cce143f9a2240a2bf2dd648fc2cf7` | `candidate_identity.libssl_so_3_sha256` | **yes** |
| `split/libcrypto.so.3.debug` | `d11b374b99646153bbe6a9f876dbd291bbf1d3a8112492965b534f1c7b0daf3d` | `candidate_identity.debug_file.sha256` | **yes** |
| `split-pair/libcrypto.so.3` (unstripped) | `deb43274309715714fc0bed3bfc31edffb38813ccf9dad12cdac1b878c8d4797` | matches `SHA256SUMS`/`IDENTITY.json`; **not** the candidate digest | n/a |
| `split-pair/libssl.so.3` (unstripped) | `49cd113acc7a8938254ea2521252cbe665b3c224af63cbc530efa1c6b72852af` | matches `SHA256SUMS`/`IDENTITY.json`; **not** the candidate digest | n/a |
| `libcurl.so.4.8.0` (consumer) | **not retained — not hashed** | `artifact_identity.sha256` / `build_record.artifact_sha256` = `7dfe9b54e8a477d1e60aeb3359ea94e7cedd6d3023f5bad600cd23bcea844d59` | **NOT independently verified** |

The closure subject is the **stripped same-link** install pair
(`candidate_is_stripped_same_link: true`) with DWARF in the external
`libcrypto.so.3.debug` sidecar; GNU build-id
`79f290d06a821887b6e29a3f3ef56b463c3bcecf` matches between shipped DSO and
sidecar. The `split-pair/*.so.3` files are the **unstripped pre-strip inputs of
the same build** and are **not** the candidate digests.

**`libcurl` limitation, stated explicitly.** The analysed `libcurl.so.4.8.0`
(781,280 bytes recorded) is **not present** in the artifact. `7dfe9b54…4d59` is a
receipt-recorded digest, **not** one this adjudicator re-derived. Corroborating
bindings, all records rather than independent hashes: `build-record.json`
`artifact_sha256 = 7dfe9b54…`; the residual sidecar filename prefix
(`edge-records.7dfe9b54e8a477d1…`) matches; the read-set input row carries the same
digest and `artifact_sha256_matches: true`. Do **not** describe the consumer binary
as verified here.

The consumer's `artifact_identity` records `soname` `libcurl.so.4`, `DT_NEEDED`
`libssl.so.3`, `libcrypto.so.3`, `libz.so.1`, `libc.so.6`, RUNPATH
`/work/artifacts/phase2/install/lib`.

**Identity nuance (retained).** `ledger_record.artifact_matches_this_build` is
**`false`** (`artifact_sha256_recorded` `e13a4fbd…`, vs this build's `7dfe9b54…`),
and `level` is `L4-linked`. The L4 ledger row was carried forward, not
re-established here; `l4_l7=false` for this run.

## 3. Verdict and the five safe-compatible conditions

`verdict.state` = **`ACCEPTED`** (no refusal fired); `verdict.safe_compatible` =
**`false`**; `verdict.reason` = `no refusal condition fired; safe-compatible
conditions failing: no_failing_exclusions; declared non-claims: LIMIT-0003`;
`verdict.safe_compatible_failing_conditions` = `["no_failing_exclusions"]`;
`verdict.material_non_claims` = `[]`; top-level `refusals` = `[]`.

| condition | `value` | `observed` |
|---|---|---|
| `no_refusals` | **true** | `0` |
| `no_blocked_or_unknown_obligations` | **true** | `{"BLOCKED": 0, "UNKNOWN": 0}` |
| `no_failing_exclusions` | **false** | **`3`** |
| `disposition_conflicts_not_enforced` | **true** | `false` |
| `build_relevant_tree_clean` | **true** | `false` (build-relevant tree not dirty) |

Obligation counts: **5** reachable production obligations, **5 `DISCHARGED`**, 0
`BLOCKED`, 0 `UNKNOWN`, all `C_ABI_CONTRACT`; `counts.reachable_files` = 663.
`verdict.state` is `ACCEPTED` because no *refusal* fired — acceptance is not
graduation.

`declared_non_claims` = one: `LIMIT-0003` — "the residual bound is a may-bound,
not a completeness proof" — `material_limit: **false**`, selector
`analysis/residual-may-bound`, row `EX-CURL-LIMIT-0003`. `refused_non_claims` =
`[]`.

## 4. Exclusions

`closure_discipline.exclusion_rows` = **246**; `exclusions_failing` = **3**;
`exclusions_explained_by_declaration` = `{count: 1, ids: ["EX-CURL-LIMIT-0003"]}`.

| category | rows | passing | failing |
|---|---:|---:|---:|
| `production-operation-exclusions` | 5 | 5 | 0 |
| `documented-enrolment-exclusions` | 37 | 37 | 0 |
| `indirect-target-drops` | 0 | 0 | 0 |
| `unresolved-indirect-sites` | 201 | 198 | **3** |
| `analysis-limit-omissions` | 3 | 2 | 0 (1 non-claim) |

**The 3 failing rows (`failing_ids`, all `unresolved-indirect-sites`):**

```
EX-CURL-RESID-0098
EX-CURL-RESID-0149
EX-CURL-RESID-0150
```

Their site records in the embedded prefix (`precision.residual_sites[ordinal-1]`):

| id | dso | function | call_site | text | class | reason |
|---|---|---|---|---|---|---|
| `EX-CURL-RESID-0098` | `libcrypto.so.3` | `0x19f9c0` | `0x1a01b4` | `call *%rax` | `materialised` | `reg-top` |
| `EX-CURL-RESID-0149` | `libcrypto.so.3` | `0x1a51e0` | `0x1a521f` | `jmp *%rax` | `materialised` | `reg-top` |
| `EX-CURL-RESID-0150` | `libcrypto.so.3` | `0x1a52f0` | `0x1a533e` | `jmp *%rax` | `materialised` | `reg-top` |

Each is a `materialised` register-top indirect transfer with no registered-slot or
struct-field contract binding it, so `closure_discipline._slot_contract_check`
returns `None`, the row carries no checkable bound, and it fails the
independently-checkable exclusion bar. A failing row is recorded, never dropped.
(These are the same three libcrypto sites that remain failing in the OpenSSH run
`48994945569`; both consumers link the identical `libcrypto` DSO.)

### Sampling caveat (G11 — open) — must be read with §4

`closure_discipline.exclusion_population` is **absent**. The exclusion audit (and
therefore `exclusions_failing` and `failing_ids`) is computed over the **embedded
200-row prefix** of the residual population, not the whole population. The receipt
states this in `precision.residual_sites_bound`:

- `status: TRUNCATED_BOUNDED`, `sample_size: 200`, `population_size: 2515`,
  `omitted_members: 2315`, `omitted_members_recorded: false`;
- the selection is a **sorted prefix** ("never a census and never a sample drawn
  to be representative"), not a random sample;
- the whole population is in the `--edge-records` shard sidecar.

Therefore `exclusions_failing = 3` means **"3 among the embedded 200-row prefix"**.
A site at population position 201+ that is unresolved would not be counted. Until
the exclusion rows are streamed from the full shard population
(`exclusion_population: streamed-population`), **G11 is open** and this number is
not a population-wide failure count.

## 5. Attribution

`precision.inlined_ranges.totals`: **1,224** files, **293,958** ranges,
**404,504** inlined instances, **404,504 attributed**, **0 unattributed** (all six
`unattributed_breakdown` counters are 0; `unattributed_samples` empty); 83,073
abstract subprograms. Inlined-instance attribution is complete.

`edge_provenance`: `count` **61,235** indirect sites — `PROVED_TARGET_SET` 57,137,
`CONTRACT_BOUNDED` 921, `UNRESOLVED` 3,177; `defects_total` 0,
`defects_complete: true`. Demotions: 820 vacuous target sets, 29 no-defining-symbol.
Refutation admissions: 27 (`method-store-callsite-caller`). `records_sha256`
`e29fe6d4174434103858e696081967e6a2fa549211d817c52d135d7f4e210b99`,
`sidecar_lines` 61,235. Every shard/sidecar record carries `dso_sha256`, binding
residual records to the exact candidate artifact.

## 6. Residual population

`precision.totals`: indirect sites **61,235**, resolved **57,986**, unresolved
**3,249**, **reachable unresolved 2,515** — of which `reachable_target_bounded`
1,898, `reachable_contract_bounded` 578, `reachable_closed_target_set` 39,
`unclassified_reachable` **0**. (1,898 + 578 + 39 = 2,515.)

`edge_provenance.residual_site_index`: schema
`openssl-rs/campaign/safe-c33/residual-site-index/v1`, algorithm
`sha256-ordered-digest-chain/v1`, `root`
`8499d01414a98f43fef632738f35da8cdaf6575d733f667e8aadd8fae8543daa`,
`shard_count` 3, `shard_size` 1000, `total_records` **2,515**,
`population_scope` `analysis-derived`, `completeness_proven` **false**.

Structural check by this adjudicator (non-cryptographic): the retained shards
contain **1000 + 1000 + 515 = 2,515** records, matching `total_records`; the
sidecar has 61,235 lines. This is a count consistency check, **not** the
digest-chain verification.

## 7. Coverage verification (verifier re-run) — NOT_RUN

The residual verifier was **not** re-run. Reason: python admission is not met.
`free -g` reported `available = 9` GiB, so `cap = min(4, available − 8) = 1 GiB <
floor 2 GiB`; the command did not run.

- **`verified`: NOT_RUN** (no independent digest-chain recomputation).
- Recorded root (receipt): `8499d014…543daa`; `total_records` 2,515.
- An un-run verification is `NOT_RUN`, never `PASS`.

The receipt's scope marker applies regardless: `completeness_proven: false`,
`population_scope: analysis-derived`, and the three completeness axes are **not
established**. Exact set equality over the analysis-derived population is not a
proof that the analysis enumerated every call edge.

## 8. Read set

`precision.analysis_read_set.read_set`:
- root `f57759e13aee0e182807abb99e5c3717c9679f62ba5164fd843190e045895e50`,
  `input_count` 7, `expected_count` 7 (the 6 OpenSSH inputs plus `libssl.so.3`);
- **`read_set_complete`: true**; `missing: []`, `extra: []`;
- `candidate_binding.all_match`: **true** — `libcrypto.so.3` recorded = installed =
  inventory = `3b8c497c…f864`; libssl `a97e1475…2cf7`;
- `within_declared` true, `undeclared: []`;
- **`traced`: false** (`read_set.traced`) — status `TRACE_NOT_RUN`. This is **not a
  pass**; the witness scopes the declared inputs but does not prove the
  declaration exhaustive.

## 9. Delta vs the prior curl run 48986416926 (35 failing)

The prior curl closure **48986416926** (head `a34bc679b`) recorded
`exclusions_failing = 35` (same id list as the OpenSSH frozen run). This run
records **3**. The libcrypto/libssl candidate digests are identical; the
difference is the resolver/analysis tool (prior tool sha `9fe2c630…`, this run
`7e577477…`) and the resulting reachable set (residual population 2,518 → 2,515).

Id-level: of the prior **35** ids, **34** are absent from the new `failing_ids`,
**1** (`EX-CURL-RESID-0149`) is present, and **2** (`0098`, `0150`) are newly
present. **Ordinal ids are not stable site identities** (the embedded list is a
sorted prefix that shifted between builds), so the id-string overlap is spurious
— it is the G11 prefix-shift effect.

Site-level (matching the 35 prior `(function, call_site)` sites against the full
new shard population):

| outcome for the prior 35 sites | count | detail |
|---|---:|---|
| now **contract-bounded** (passes) | **29** | reclassified to `ABI_CONTRACT_DSO_EXPORT` / `ABI_CONTRACT_SIBLING_ALLOCATOR` |
| **absent** from the new residual population | **3** | prior ids `0039`, `0091`, `0100` |
| still **`materialised`** (still failing) | **3** | prior ids `0101`, `0152`, `0153` |

The real delta is **35 → 3**, and the 3 remaining failing sites are the same three
pre-existing libcrypto sites, at new ordinal ids:

| prior id | new id | function | call_site |
|---|---|---|---|
| `EX-CURL-RESID-0101` | `EX-CURL-RESID-0098` | `0x19f9c0` | `0x1a01b4` |
| `EX-CURL-RESID-0152` | `EX-CURL-RESID-0149` | `0x1a51e0` | `0x1a521f` |
| `EX-CURL-RESID-0153` | `EX-CURL-RESID-0150` | `0x1a52f0` | `0x1a533e` |

**No new failing sites** were introduced: all 3 failing sites are among the prior
35. The defensible statement is the count drop 35 → 3 with the site mapping above;
"the 35 ids cleared" is not supportable at id level because of the prefix shift.

## 10. Scope and caveats

- This is a **reachability measurement**, not a memory-safety proof and **not a
  whole-library proof** of safety.
- These are **build/link + closure** facts at source `6838a666f`; they are **not**
  L7 functional evidence (`l4_l7=false`). An L4 pass is not an L7 pass.
- The adjudication is **author-adjudicated**, not independently adjudicated (G8).
- The residual equality proves only that the shards cover the population *the
  analysis derived*; `completeness_proven` is **false** and the three completeness
  axes are not established.
- The residual bound is a **may-bound**, declared as the non-material non-claim
  `LIMIT-0003`.
- The dynamic read-set trace did not run (`TRACE_NOT_RUN`); `NOT_RUN`, never `PASS`.
- The residual verifier re-run is `NOT_RUN` (§7).
- **The analysed `libcurl` binary was not retained and its digest is not
  independently verified** (§2).
- **G11 is open**: `exclusions_failing` is computed over the embedded 200-row
  prefix, not the 2,515-site population.

## 11. Disposition

**No graduation.** `verdict.safe_compatible` is `false` and one condition
(`no_failing_exclusions`) is false, so `SAFE_COMPATIBLE` may not be claimed. This
record makes **no ledger change**. The curl closure execution is now measured and
adjudicated (G6), but the family does **not** graduate: 3 pre-existing exclusion
rows remain failing and G11 is open. Clearing the claim requires bounding those
three `materialised`/`reg-top` sites or streaming the exclusion audit over the full
population and confirming zero — and, until G11 is settled, the figure must be
read as "among the embedded 200".

## 12. Retention change (post-run — not a fact about this run)

This run did **not** retain the analysed `libcurl.so.4.8.0`; the limitation in §1
stands and its digest remains recorded-only. The cause is not a glob mismatch:
the driver builds the DSO under the **hidden** directory `lib/.libs/`
(`court/tmp/curl-closure/<tag>/curl-8.10.1/lib/.libs/libcurl.so.4.8.0`), and
`actions/upload-artifact@v4` excludes hidden files by default. The upload
therefore dropped the binary while the non-hidden `build-record.json` survived.

`split-build.yml` now sets `include-hidden-files: true` on the upload, adds a
guard step that resolves the consumer with the same glob and fails the job if it
is absent, and writes a `RETENTION.json` beside the build tree (resolved path,
sha256, size). The **next curl closure run is the proof**; this record's
`libcurl` digest is still not independently verified. See `docs/CI.md`
§"Consumer-closure artifact retention".
