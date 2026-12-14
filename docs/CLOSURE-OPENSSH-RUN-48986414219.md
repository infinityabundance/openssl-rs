# OpenSSH closure — run 48986414219 (frozen source `a34bc679b`)

Status: **adjudication record only. NOT a `SAFE_COMPATIBLE` graduation.**
The receipt's `verdict.safe_compatible` is **`false`**: the frozen-source v2 run
records **35 failing exclusion rows**, all in `unresolved-indirect-sites`. The
single failing condition is `no_failing_exclusions` (`observed: 35`). Per the
adjudication rule this record reports the failing rows and does **not** graduate
the family.

- Date recorded: 2026-12-12.
- Adjudicating tree: `staging`, HEAD `d208d10c1` (clean at start).
- Run: **48986414219**, workflow `split-build`, ref `ci/closure`, head
  **`a34bc679b72a32b146c4e88d4063570950665a24`** (contains the `strndup`/`memdup`
  change `a3276c0c6`). Workflow outcome: success, `closure=true`,
  `closure_family=openssh`, `closure_debug=split`, `l4_l7=false`.
- Receipt: `consumer-closure-48986414219/closure/openssh-split-debug-closure.json`
  (28,157,188 bytes), schema `openssl-rs/campaign/safe-c33/consumer-closure/v2`,
  tool `forensics/tools/consumer_closure.py` v7
  (`9fe2c630161b89e191aa8c93f36f65f81c975c68f358a5594612bb80101c1d63`,
  record schema `edge-record/v1.4`), generated `2026-12-12T15:30:22Z`.
- Download: `gh run download 48986414219 -D /var/tmp/cl-48986414219`.

## 1. Retained artifacts

```
consumer-closure-48986414219/closure/openssh-split-debug-closure.json      <- the receipt
consumer-closure-48986414219/closure/read-set-trace.json
consumer-closure-48986414219/closure/v1-candidate-freeze.json
consumer-closure-48986414219/closure/split/libcrypto.so.3.stripped
consumer-closure-48986414219/closure/split/libcrypto.so.3.debug
consumer-closure-48986414219/closure/split/libssl.so.3.stripped
consumer-closure-48986414219/closure/split/libssl.so.3.debug
consumer-closure-48986414219/closure/split/libcrypto.split-report.json
consumer-closure-48986414219/closure/split/libssl.split-report.json
consumer-closure-48986414219/tmp/openssh-closure/closure-48986414219/install/bin/ssh
consumer-closure-48986414219/tmp/v4-consumer-closure/edge-records.c87602e65bb94cc8.jsonl
consumer-closure-48986414219/tmp/v4-consumer-closure/edge-records.c87602e65bb94cc8.residual-00000.jsonl
consumer-closure-48986414219/tmp/v4-consumer-closure/edge-records.c87602e65bb94cc8.residual-00001.jsonl
consumer-closure-48986414219/tmp/v4-consumer-closure/edge-records.c87602e65bb94cc8.residual-00002.jsonl
split-pair/IDENTITY.json
split-pair/libcrypto.so.3          (unstripped split-pair build)
split-pair/libssl.so.3             (unstripped split-pair build)
split-pair/SHA256SUMS
```

## 2. Identity (independently recomputed)

`source_identity.repository_head` = `a34bc679b72a32b146c4e88d4063570950665a24`
(branch `ci/closure`); `inventory_source_head` and `span_source_commit` are the
same commit. `tracked_tree_dirty_build_relevant` = **false**
(`build_relevant_dirty_path_count` = 0); the 12 dirty paths are built artifacts
and atlas rows only, not `src/`, `Cargo.*`, `build.rs` or `build_evidence.py`.

`sha256sum` of the retained stripped closure candidate and analysed binary:

| file | recomputed sha256 | receipt field | match |
|---|---|---|---|
| `split/libcrypto.so.3.stripped` | `3b8c497c6dd03dfa064f91cd9a7abc36c28e9690e53c57f7866eb2fdeb69f864` | `candidate_identity.libcrypto_so_3_sha256` | yes |
| `split/libssl.so.3.stripped` | `a97e1475f6c19728d895b0560674dc3e428cce143f9a2240a2bf2dd648fc2cf7` | `candidate_identity.libssl_so_3_sha256` | yes |
| `install/bin/ssh` | `c87602e65bb94cc83d5cb0c1b81f620ef17ab4b91c15ade9b0c9b70d08e02a21` | `artifact_identity.sha256` | yes |
| `split/libcrypto.so.3.debug` | `d11b374b99646153bbe6a9f876dbd291bbf1d3a8112492965b534f1c7b0daf3d` | `candidate_identity.debug_file.sha256` | yes |
| `tmp/v4-consumer-closure/edge-records.c87602e65bb94cc8.jsonl` | `64dc0903dbbaa9d2e6609a148571b95394cd278b3b8ee94b4d03852dab3eec91` | `edge_provenance.records_sha256` | yes |

The closure candidate is the **stripped same-link** install pair
(`candidate_is_stripped_same_link: true`) with DWARF in the external
`libcrypto.so.3.debug` sidecar; GNU build-id `79f290d06a821887b6e29a3f3ef56b463c3bcecf`
matches between shipped DSO and sidecar. The `split-pair/` artifacts are a
**different (unstripped) build of the same source** and are **not** the closure
candidate: their digests are libcrypto
`deb43274309715714fc0bed3bfc31edffb38813ccf9dad12cdac1b878c8d4797` and libssl
`49cd113acc7a8938254ea2521252cbe665b3c224af63cbc530efa1c6b72852af`, and
`split-pair/IDENTITY.json` binds `source_commit = a34bc679b…`. The ssh binary's
`DT_NEEDED` is `libcrypto.so.3`, `libz.so.1`, `libc.so.6` with RUNPATH
`/work/artifacts/phase2/install/lib`.

## 3. Verdict and the five safe-compatible conditions

`verdict.state` = **`ACCEPTED`** (no refusal condition fired);
`verdict.safe_compatible` = **`false`**;
`verdict.reason` = `no refusal condition fired; safe-compatible conditions
failing: no_failing_exclusions; declared non-claims: LIMIT-0003`.

| condition | value | observed |
|---|---|---|
| `no_refusals` | **true** | `0` |
| `no_blocked_or_unknown_obligations` | **true** | `{BLOCKED: 0, UNKNOWN: 0}` |
| `no_failing_exclusions` | **false** | **`35`** |
| `disposition_conflicts_not_enforced` | **true** | `false` |
| `build_relevant_tree_clean` | **true** | `false` (i.e. `tracked_tree_dirty_build_relevant=false`) |

`verdict.safe_compatible_failing_conditions` = `["no_failing_exclusions"]`.
Obligation counts: 5 reachable production obligations, **5 DISCHARGED**, 0
BLOCKED, 0 UNKNOWN, all `C_ABI_CONTRACT`; `reachable_files` 651.

## 4. Exclusions

`closure_discipline.exclusion_rows` = **246**; `exclusions_failing` = **35**.

| category | rows | passing | failing |
|---|---:|---:|---:|
| `production-operation-exclusions` | 5 | 5 | 0 |
| `documented-enrolment-exclusions` | 37 | 37 | 0 |
| `indirect-target-drops` | 0 | 0 | 0 |
| `unresolved-indirect-sites` | 201 | 166 | **35** |
| `analysis-limit-omissions` | 3 | 2 | 0 (1 non-claim) |

`exclusions_explained_by_declaration` = `{count: 1, ids: ["EX-OPENSSH-LIMIT-0003"]}`.
Declared non-claim: `LIMIT-0003` — "the residual bound is a may-bound, not a
completeness proof" — `material_limit: **false**`, selector `residual-may-bound`.
`refused_non_claims` = `[]`. The declared non-claim is the only row explained by
declaration; it is **not** material and does not block on its own.

**The 35 failing rows (complete `failing_ids`, all `unresolved-indirect-sites`):**

```
EX-OPENSSH-RESID-0026  EX-OPENSSH-RESID-0027  EX-OPENSSH-RESID-0029
EX-OPENSSH-RESID-0039  EX-OPENSSH-RESID-0091  EX-OPENSSH-RESID-0100
EX-OPENSSH-RESID-0101  EX-OPENSSH-RESID-0104  EX-OPENSSH-RESID-0108
EX-OPENSSH-RESID-0109  EX-OPENSSH-RESID-0118  EX-OPENSSH-RESID-0119
EX-OPENSSH-RESID-0120  EX-OPENSSH-RESID-0121  EX-OPENSSH-RESID-0122
EX-OPENSSH-RESID-0124  EX-OPENSSH-RESID-0125  EX-OPENSSH-RESID-0137
EX-OPENSSH-RESID-0138  EX-OPENSSH-RESID-0140  EX-OPENSSH-RESID-0141
EX-OPENSSH-RESID-0143  EX-OPENSSH-RESID-0145  EX-OPENSSH-RESID-0149
EX-OPENSSH-RESID-0152  EX-OPENSSH-RESID-0153  EX-OPENSSH-RESID-0168
EX-OPENSSH-RESID-0169  EX-OPENSSH-RESID-0172  EX-OPENSSH-RESID-0173
EX-OPENSSH-RESID-0174  EX-OPENSSH-RESID-0175  EX-OPENSSH-RESID-0176
EX-OPENSSH-RESID-0177  EX-OPENSSH-RESID-0178
```

Each fails the independently-checkable exclusion bar (AGENTS.md §7): a row passes
only when all five requirements — `edge_identity`, `reason`, `procedure`,
`identity_binding`, `checkable_result` — hold. The receipt carries the failing
identities and the category aggregate; a failing row is recorded, never dropped.
These are unresolved indirect sites that do not carry a complete argument, so
`no_failing_exclusions` cannot be satisfied and the family cannot graduate at this
source.

## 5. Attribution

`precision.inlined_ranges.totals`: **1,224** files, **293,958** ranges,
**404,504** inlined instances, **404,504 attributed**, **0 unattributed**
(all six `unattributed_breakdown` counters 0; `unattributed_samples` empty);
83,073 abstract subprograms. Inlined-instance attribution is complete.

`edge_provenance`: **51,071** indirect sites — `PROVED_TARGET_SET` 47,156,
`CONTRACT_BOUNDED` 882, `UNRESOLVED` 3,033; `defects_total` 0,
`defects_complete` true. Demotions: 642 vacuous target sets, 22 no-defining-symbol
(records demoted to `UNRESOLVED`, not counted as proved). Refutation admissions:
27 (`method-store-callsite-caller`), admitting `OSSL_ENCODER_free`,
`OSSL_STORE_LOADER_free`, `_RNvNt…decoder_meth12free_decoder`. Every shard/sidecar
record carries `dso_sha256`, so residual records are attributed to the exact
candidate artifact, not merely a module name.

## 6. Read set

`precision.analysis_read_set.read_set`:
- root `0ffcfb5b5b2088a197e411275751bf6d93b28fc611e6b8b667b77181adcd6008`,
  `input_count` 6, `expected_count` 6;
- **`read_set_complete`: true**; `missing: []`, `extra: []`;
- `candidate_binding.all_match`: **true** — `libcrypto.so.3` recorded =
  installed = inventory = `3b8c497c…f864`;
- **`traced`: false** — `read-set-trace.json` status `TRACE_NOT_RUN`
  (`reason: "strace absent"`). This is **not a pass** and the receipt is annotated
  `traced: false`; the witness scopes the declared inputs but does not prove the
  declaration exhaustive over future code.

## 7. Coverage verification (independent re-run)

The residual-site index was re-verified read-only against the retained shards and
the 1.4 GB edge-record sidecar, using the verifier at HEAD `d208d10c1` (whose
`residual_site_index` differs from the `a34bc679b` tool only by the added scope
block — a 77-line insertion adding `population_scope` and the completeness axes;
the decision logic is byte-identical). The `a34bc679b` tool predates the
`population_scope` field (`012886e87`), so the receipt itself carries no
`population_scope`; this is a **receipt-field delta only**, not a verification
delta.

Re-run result:

| quantity | value |
|---|---|
| `present` | true |
| **`verified`** | **true** |
| `root` | `39c47e59909487f8b00b2f56773203135ee828d517ff707a5dde669a90a0afd7` |
| `recomputed_root` | `39c47e59…a0afd7` (**matches**) |
| `shard_count` / `shards_verified` | 3 / **3** |
| `total_records` | 2,518 |
| `population_size` | 2,518 (`matches_population: true`) |
| `identity_count` | 2,518 |
| `population_identities` | 2,518 |
| `reachable_functions` | 9,153 |
| `duplicate_identities` | `[]` |
| `missing_identities` | `[]` |
| `unexpected_identities` | `[]` |
| `refusals` | `[]` — **no `CD_RESIDUAL_INDEX_*` refusal** |
| `population_scope` | `analysis-derived` |
| `completeness_proven` | **false** |

`edge_provenance.residual_site_index`: schema
`openssl-rs/campaign/safe-c33/residual-site-index/v1`, algorithm
`sha256-ordered-digest-chain/v1`, `shard_size` 1000, `shard_count` 3,
`total_records` 2,518. `precision.residual_sites` is a **200-record prefix**
(`residual_sites_bound.status: TRUNCATED_BOUNDED`, `population_size` 2,518,
`omitted_members` 2,318); the omitted members live in the sidecar and are named by
count only. `precision.residual_site_index` is **absent** at the `precision` level;
the index lives at `edge_provenance.residual_site_index`.

## 8. Scope and caveats

- This is a **reachability measurement**, not a memory-safety proof and not a
  whole-library proof of safety.
- These are **build/link + closure** facts at source `a34bc679b`; they are **not**
  L7 functional evidence (`l4_l7=false`). An L4 pass is not an L7 pass.
- The adjudication is **author-adjudicated** (the agent writing the claim is the
  one deciding it), not independently adjudicated.
- The residual equality proves only that the shards cover the population *the
  analysis derived*: `completeness_proven` is **false**, `population_scope` is
  `analysis-derived`, and the three completeness axes
  (`analysis-derivation-complete`, `whole-binary-call-graph-soundness`,
  `dynamic-indirect-call-trace`) are **not established**. A reachability omission
  inside the analysis is reproduced, not detected.
- The residual bound is a **may-bound**, declared as the non-material non-claim
  `LIMIT-0003`; it cannot hide reachable code but is not a completeness proof.
- The dynamic read-set trace did not run (`TRACE_NOT_RUN`, "strace absent"); it is
  `NOT_RUN`, never `PASS`.

## 9. Disposition

**No graduation.** `safe_compatible` is `false`, so the ledger row
`DS-SAFECOMPAT-OPENSSH` stays `PARTIAL` and no ledger change is made by this
record. The prior interim v2 measurement at `1ad739e6c` (run 48983022084) had
`safe_compatible: true` with 0 failing exclusions; `a34bc679b` is a **later**
commit (`1ad739e6c` is its ancestor) that contains `a3276c0c6`, and at that frozen
source the 35 `EX-OPENSSH-RESID-*` exclusions fail the bar. The frozen-source
re-run therefore **refutes** the interim graduation at the frozen identity rather
than confirming it. Clearing it requires repairing the 35 unresolved-indirect-site
exclusions at the frozen (or a newer) source and re-running the closure to a
measured `exclusions_failing = 0` with all five conditions true.
