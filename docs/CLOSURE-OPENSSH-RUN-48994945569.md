# OpenSSH closure — run 48994945569 (source `6838a666f`)

Status: **adjudication record only. NOT a `SAFE_COMPATIBLE` graduation.**
The receipt's `verdict.safe_compatible` is **`false`**: this run records **3 failing
exclusion rows**, all in `unresolved-indirect-sites`. The single failing condition
is `no_failing_exclusions` (`observed: 3`). Per the adjudication rule this record
reports the failing rows and does **not** graduate the family. The ledger row
`DS-SAFECOMPAT-OPENSSH` therefore stays **`PARTIAL`** (see §11).

- Date recorded: 2026-12-12.
- Adjudicating tree: `staging`, HEAD `6ed58e22c` (clean).
- Run: **48994945569**, workflow `split-build`, event `workflow_dispatch`, ref
  `ci/closure`, head **`6838a666ffca7375e3a82056eaa30f398375f85e`** (the fixed
  image-derived resolver). Conclusion: **success**.
- Receipt: `consumer-closure-48994945569/closure/openssh-split-debug-closure.json`
  (28,201,302 bytes), schema `openssl-rs/campaign/safe-c33/consumer-closure/v2`,
  `generated_utc: 2026-12-12T16:55:49Z`, tool `forensics/tools/consumer_closure.py`
  v7 (`7e577477f48127acc62a7385db5347eef4252808862c1b37e9d0536085c9fedc`,
  record schema `edge-record/v1.4`).
- Download: `gh run download 48994945569 -D /var/tmp/cl-48994945569`.
- Receipt-independent digest verification: done by this adjudicator with
  `sha256sum` over the retained bytes (§2).

## 1. Retained artifacts

```
consumer-closure-48994945569/closure/openssh-split-debug-closure.json      <- the receipt
consumer-closure-48994945569/closure/read-set-trace.json
consumer-closure-48994945569/closure/v1-candidate-freeze.json
consumer-closure-48994945569/closure/split/libcrypto.so.3.stripped
consumer-closure-48994945569/closure/split/libcrypto.so.3.debug
consumer-closure-48994945569/closure/split/libssl.so.3.stripped
consumer-closure-48994945569/closure/split/libssl.so.3.debug
consumer-closure-48994945569/closure/split/libcrypto.split-report.json
consumer-closure-48994945569/closure/split/libssl.split-report.json
consumer-closure-48994945569/tmp/openssh-closure/closure-48994945569/install/bin/ssh
consumer-closure-48994945569/tmp/v4-consumer-closure/edge-records.8b92ffcbf92c03e0.jsonl
consumer-closure-48994945569/tmp/v4-consumer-closure/edge-records.8b92ffcbf92c03e0.residual-00000.jsonl
consumer-closure-48994945569/tmp/v4-consumer-closure/edge-records.8b92ffcbf92c03e0.residual-00001.jsonl
consumer-closure-48994945569/tmp/v4-consumer-closure/edge-records.8b92ffcbf92c03e0.residual-00002.jsonl
split-pair/IDENTITY.json
split-pair/libcrypto.so.3          (unstripped split-pair build)
split-pair/libssl.so.3             (unstripped split-pair build)
split-pair/SHA256SUMS
```

## 2. Identity (independently recomputed)

`source_identity.repository_head` = `6838a666ffca7375e3a82056eaa30f398375f85e`
(branch `ci/closure`); `inventory_source_head`, `span_source_commit` and
`inventory_is_ancestor_or_equal: true` agree. `tracked_tree_dirty_build_relevant`
= **false** (`build_relevant_dirty_path_count` = 0); the 12 tracked-dirty paths are
`artifacts/phase2/*` build outputs and `forensics/atlas/*` registers, not `src/`,
`Cargo.*`, `build.rs` or `build_evidence.py`.

`sha256sum` of the retained bytes (this adjudicator):

| file | recomputed sha256 | receipt field | match |
|---|---|---|---|
| `split/libcrypto.so.3.stripped` | `3b8c497c6dd03dfa064f91cd9a7abc36c28e9690e53c57f7866eb2fdeb69f864` | `candidate_identity.libcrypto_so_3_sha256` | **yes** |
| `split/libssl.so.3.stripped` | `a97e1475f6c19728d895b0560674dc3e428cce143f9a2240a2bf2dd648fc2cf7` | `candidate_identity.libssl_so_3_sha256` | **yes** |
| `split/libcrypto.so.3.debug` | `d11b374b99646153bbe6a9f876dbd291bbf1d3a8112492965b534f1c7b0daf3d` | `candidate_identity.debug_file.sha256` | **yes** |
| `install/bin/ssh` | `8b92ffcbf92c03e0cd4c60c2f9f46b960816797cecadc8c374429e1244f76147` | `artifact_identity.sha256` | **yes** |
| `split-pair/libcrypto.so.3` (unstripped) | `deb43274309715714fc0bed3bfc31edffb38813ccf9dad12cdac1b878c8d4797` | matches `SHA256SUMS`/`IDENTITY.json`; **not** the candidate digest | n/a |
| `split-pair/libssl.so.3` (unstripped) | `49cd113acc7a8938254ea2521252cbe665b3c224af63cbc530efa1c6b72852af` | matches `SHA256SUMS`/`IDENTITY.json`; **not** the candidate digest | n/a |

The closure subject is the **stripped same-link** install pair
(`candidate_is_stripped_same_link: true`) with DWARF in the external
`libcrypto.so.3.debug` sidecar; GNU build-id
`79f290d06a821887b6e29a3f3ef56b463c3bcecf` matches between shipped DSO and
sidecar. The `split-pair/*.so.3` files are the **unstripped pre-strip inputs of
the same build** (71,803,560 / 11,704,560 bytes) and are **not** the candidate
digests; quoting them as the candidate would be wrong. `split-pair/IDENTITY.json`
binds `source_commit = 6838a666f…` and toolchain `cargo/rustc 1.98.1`.

The analysed `ssh` (981,704 bytes) has `DT_NEEDED` `libcrypto.so.3`, `libz.so.1`,
`libc.so.6`, RUNPATH `/work/artifacts/phase2/install/lib`.

**Identity nuance (retained).** `ledger_record.artifact_matches_this_build` is
**`false`** (`artifact_sha256_recorded` `45da459f…`, vs this build's
`8b92ffcb…`), and `level` is `L4-linked`. The L4 ledger row was carried forward,
not re-established here; `l4_l7=false` for this run.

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
`BLOCKED`, 0 `UNKNOWN`, all `C_ABI_CONTRACT`; `counts.reachable_files` = 651.
`verdict.state` is `ACCEPTED` because no *refusal* fired — acceptance is not
graduation.

`declared_non_claims` = one: `LIMIT-0003` — "the residual bound is a may-bound,
not a completeness proof" — `material_limit: **false**`, selector
`analysis/residual-may-bound`, row `EX-OPENSSH-LIMIT-0003`. `refused_non_claims` =
`[]`.

## 4. Exclusions

`closure_discipline.exclusion_rows` = **246**; `exclusions_failing` = **3**;
`exclusions_explained_by_declaration` = `{count: 1, ids: ["EX-OPENSSH-LIMIT-0003"]}`.

| category | rows | passing | failing |
|---|---:|---:|---:|
| `production-operation-exclusions` | 5 | 5 | 0 |
| `documented-enrolment-exclusions` | 37 | 37 | 0 |
| `indirect-target-drops` | 0 | 0 | 0 |
| `unresolved-indirect-sites` | 201 | 198 | **3** |
| `analysis-limit-omissions` | 3 | 2 | 0 (1 non-claim) |

**The 3 failing rows (`failing_ids`, all `unresolved-indirect-sites`):**

```
EX-OPENSSH-RESID-0098
EX-OPENSSH-RESID-0149
EX-OPENSSH-RESID-0150
```

Their site records in the embedded prefix (`precision.residual_sites[ordinal-1]`):

| id | dso | function | call_site | text | class | reason |
|---|---|---|---|---|---|---|
| `EX-OPENSSH-RESID-0098` | `libcrypto.so.3` | `0x19f9c0` | `0x1a01b4` | `call *%rax` | `materialised` | `reg-top` |
| `EX-OPENSSH-RESID-0149` | `libcrypto.so.3` | `0x1a51e0` | `0x1a521f` | `jmp *%rax` | `materialised` | `reg-top` |
| `EX-OPENSSH-RESID-0150` | `libcrypto.so.3` | `0x1a52f0` | `0x1a533e` | `jmp *%rax` | `materialised` | `reg-top` |

Each is a `materialised` register-top indirect transfer with no registered-slot or
struct-field contract binding it, so `closure_discipline._slot_contract_check`
returns `None`, `_residual_site_scoped("materialised")` is false, the row carries no
checkable bound, and it fails the independently-checkable exclusion bar (all five
of `edge_identity`, `reason`, `procedure`, `identity_binding`, `checkable_result`
must hold). A failing row is recorded, never dropped.

### Sampling caveat (G11 — open) — must be read with §4

`closure_discipline.exclusion_population` is **absent** from the receipt. The
exclusion audit (and therefore `exclusions_failing` and `failing_ids`) is computed
over the **embedded 200-row prefix** of the residual population, not the whole
population. The receipt states this itself in
`precision.residual_sites_bound`:

- `status: TRUNCATED_BOUNDED`, `sample_size: 200`, `population_size: 2515`,
  `omitted_members: 2315`, `omitted_members_recorded: false`;
- the selection is a **sorted prefix** ("sorted by (dso name, function start
  address, call-site address) and the first 200 members are embedded … never a
  census and never a sample drawn to be representative"), not a random sample;
- the whole population is written to the `--edge-records` shard sidecar.

Therefore `exclusions_failing = 3` means **"3 among the embedded 200-row prefix"**.
A site at population position 201+ that is unresolved would not be counted here.
Until the exclusion rows are streamed from the full shard population
(`exclusion_population: streamed-population`), **G11 is open** and this number is
not a population-wide failure count. The sharded index covers all 2,515 sites
(§7); the exclusion audit does not.

## 5. Attribution

`precision.inlined_ranges.totals`: **1,224** files, **293,958** ranges,
**404,504** inlined instances, **404,504 attributed**, **0 unattributed** (all six
`unattributed_breakdown` counters are 0; `unattributed_samples` empty); 83,073
abstract subprograms. Inlined-instance attribution is complete.

`edge_provenance`: `count` **51,071** indirect sites — `PROVED_TARGET_SET` 47,159,
`CONTRACT_BOUNDED` 921, `UNRESOLVED` 2,991; `defects_total` 0,
`defects_complete: true`. Demotions: 642 vacuous target sets, 22 no-defining-symbol
(demoted to `UNRESOLVED`, not counted as proved). Refutation admissions: 27
(`method-store-callsite-caller`). `records_sha256`
`7470296bc52190d087064cdbe693fa58a5c77896a12f6eff765a479c4c6d90ab`,
`sidecar_lines` 51,071. Every shard/sidecar record carries `dso_sha256`, so
residual records bind to the exact candidate artifact.

## 6. Residual population

`precision.totals`: indirect sites **51,071**, resolved **47,823**, unresolved
**3,248**, **reachable unresolved 2,515** — of which `reachable_target_bounded`
1,898, `reachable_contract_bounded` 578, `reachable_closed_target_set` 39,
`unclassified_reachable` **0**. (1,898 + 578 + 39 = 2,515.)

`edge_provenance.residual_site_index`: schema
`openssl-rs/campaign/safe-c33/residual-site-index/v1`, algorithm
`sha256-ordered-digest-chain/v1`, `root`
`91c7b022f955a208dd3041a33bc431be77508e69b3c832e00fcc2260ee17ebfd`,
`shard_count` 3, `shard_size` 1000, `total_records` **2,515**,
`population_scope` `analysis-derived`, `completeness_proven` **false**.

Structural check by this adjudicator (non-cryptographic, no verifier run): the
retained shards contain **1000 + 1000 + 515 = 2,515** records, matching
`total_records`; the sidecar has 51,071 lines. This is a count consistency check,
**not** the digest-chain verification.

## 7. Coverage verification (verifier re-run) — NOT_RUN

The residual verifier was **not** re-run against the retained shards/sidecar.
Reason: python admission is not met under the memory rule. Immediately before the
attempt, `free -g` reported `available = 9` GiB, so
`cap = min(4, available − 8) = 1 GiB < floor 2 GiB`; the command did not run.

- **`verified`: NOT_RUN** (no independent digest-chain recomputation).
- Recorded root (receipt): `91c7b022…17ebfd`; `total_records` 2,515.
- An un-run verification is `NOT_RUN`, never `PASS`. The only independent evidence
  here is the shard/sidecar **count** match in §6.

The receipt's own scope marker applies regardless:
`completeness_proven: false`, `population_scope: analysis-derived`, and the three
completeness axes (`analysis-derivation-complete`,
`whole-binary-call-graph-soundness`, `dynamic-indirect-call-trace`) are **not
established** (`established: false`). Exact set equality over the analysis-derived
population is not a proof that the analysis enumerated every call edge.

## 8. Read set

`precision.analysis_read_set.read_set`:
- root `6a7231203f2d49ba03a4a608d309b6b1869d7a780f68b5be1e8c0a7dad6cfbef`,
  `input_count` 6, `expected_count` 6;
- **`read_set_complete`: true**; `missing: []`, `extra: []`;
- `candidate_binding.all_match`: **true** — `libcrypto.so.3` recorded = installed =
  inventory = `3b8c497c…f864`; libssl likewise `a97e1475…2cf7`;
- `within_declared` true, `undeclared: []`;
- **`traced`: false** — `read-set-trace.json` status `TRACE_NOT_RUN`. This is
  **not a pass** and the receipt is annotated `traced: false`; the witness scopes
  the declared inputs but does not prove the declaration exhaustive.

## 9. Delta vs the prior frozen run 48986414219 (35 failing)

The prior frozen-source run **48986414219** (head `a34bc679b`) recorded
`exclusions_failing = 35`. This run records **3**. The libcrypto/libssl candidate
digests are **identical** (`3b8c497c…`, `a97e1475…`); the difference is the
resolver/analysis tool (prior tool sha `9fe2c630…`, this run `7e577477…`) and the
resulting reachable set (residual population 2,518 → 2,515), not the crypto DSO.

Id-level comparison (ordinal ids over the embedded prefix):

- Of the prior **35** ids, **34** are absent from the new `failing_ids`; **1**
  (`EX-OPENSSH-RESID-0149`) is present; **2** ids (`0098`, `0150`) are newly
  present. So by id: 35 → 3, one overlapping id.

**But ordinal ids are not stable site identities.** The embedded list is a sorted
prefix, and the prefix shifted between builds: prior ordinal 97/148/149 were sites
`0x19fc55`/`0x1a4bcc`/`0x1a4d3e`, whereas this run's ordinal 97/148/149 are
`0x1a01b4`/`0x1a521f`/`0x1a533e`. The id-string overlap (`0149`) is therefore
**spurious**; it is the G11 prefix-shift effect, not the same site.

Site-level comparison (this adjudicator matched all 35 prior `(function, call_site)`
sites against the full new shard population):

| outcome for the prior 35 sites | count | detail |
|---|---:|---|
| now **contract-bounded** (passes) | **29** | reclassified to `ABI_CONTRACT_DSO_EXPORT` / `ABI_CONTRACT_SIBLING_ALLOCATOR` |
| **absent** from the new residual population | **3** | prior ids `0039`, `0091`, `0100` |
| still **`materialised`** (still failing) | **3** | prior ids `0101`, `0152`, `0153` |

So the real delta is: **35 → 3**, and the 3 remaining failing sites are **the same
three pre-existing libcrypto sites** as before, merely at new ordinal ids:

| prior id | new id | function | call_site |
|---|---|---|---|
| `EX-OPENSSH-RESID-0101` | `EX-OPENSSH-RESID-0098` | `0x19f9c0` | `0x1a01b4` |
| `EX-OPENSSH-RESID-0152` | `EX-OPENSSH-RESID-0149` | `0x1a51e0` | `0x1a521f` |
| `EX-OPENSSH-RESID-0153` | `EX-OPENSSH-RESID-0150` | `0x1a52f0` | `0x1a533e` |

**No new failing sites** were introduced: all 3 failing sites are among the prior
35. The resolver's contract classification cleared 29 of the prior 35 sites and 3
left the reachable residual set; 3 remain with no contract bound. Because of the
prefix shift, the prior "35 ids" cannot be said to have individually "cleared" by
id; the defensible statement is the count drop 35 → 3 with the site mapping above.

## 10. Scope and caveats

- This is a **reachability measurement**, not a memory-safety proof and **not a
  whole-library proof** of safety.
- These are **build/link + closure** facts at source `6838a666f`; they are **not**
  L7 functional evidence (`l4_l7=false`). An L4 pass is not an L7 pass.
- The adjudication is **author-adjudicated**, not independently adjudicated (G8).
- The residual equality proves only that the shards cover the population *the
  analysis derived*; `completeness_proven` is **false** and the three completeness
  axes are not established. A reachability omission inside the analysis is
  reproduced, not detected.
- The residual bound is a **may-bound**, declared as the non-material non-claim
  `LIMIT-0003`; it cannot hide reachable code but is not a completeness proof.
- The dynamic read-set trace did not run (`TRACE_NOT_RUN`); it is `NOT_RUN`, never
  `PASS`.
- The residual verifier re-run is `NOT_RUN` (§7).
- **G11 is open**: `exclusions_failing` is computed over the embedded 200-row
  prefix, not the 2,515-site population.

## 11. Disposition

**No graduation.** `verdict.safe_compatible` is `false` (literal value, not merely
a failing condition), and one condition (`no_failing_exclusions`) is false, so
`SAFE_COMPATIBLE` may not be claimed. The ledger row **`DS-SAFECOMPAT-OPENSSH`
stays `PARTIAL`** and this record makes **no ledger change**. The residual is now
**3** failing exclusion rows (down from 35), all pre-existing sites; clearing the
claim requires either bounding those three `materialised`/`reg-top` sites or
streaming the exclusion audit over the full population and confirming zero — and,
until G11 is settled, the `exclusions_failing` figure must be read as "among the
embedded 200".
