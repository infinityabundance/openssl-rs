# curl consumer-closure run `48986416926` — first completed curl closure

**Verdict: `ACCEPTED`, but `safe_compatible` is `false`.** This is the first
completed curl consumer-closure run at a frozen source in the `split-build`
lane. It is **not** a `SAFE_COMPATIBLE` graduation: 35 exclusion rows fail the
independently checkable bar (all reachable, unresolved, `materialised`
indirect sites with `reg-top` provenance). The receipt says so itself
(`verdict.safe_compatible: false`, failing condition `no_failing_exclusions`,
observed 35); this record repeats that, it does not soften it.

- Recorded: 2026-12-12. Repository branch `staging`, HEAD `012886e87`
  (the run's source `a34bc679b` plus later evidence/docs commits, including
  `012886e87`). Nothing here is committed by the adjudicator.
- Run: `48986416926`, workflow `split-build`, ref `ci/curl`, created
  `2026-12-12T14:36:42Z`, completed `2026-12-12T15:19:46Z`, conclusion
  **success**. Head `a34bc679b72a32b146c4e88d4063570950665a24`.
- `CLOSURE_FAMILY: curl`, `closure_debug=split`; `L4_L7_ENABLED: false` (no
  L4/L7 functional lane in this run).
- Artifacts: `consumer-closure-48986416926` (id `16623936032`) and `split-pair`
  (id `16623752230`).

## 1. Identity (recomputed from the retained bytes)

The closure subject is the **stripped, same-link** DSO whose DWARF lives in the
external `.debug` sidecar. The `split-pair/` artifact holds the **unstripped
pre-strip** inputs of the same build; those are not the candidate digests and
must not be quoted as such.

| role | file in artifact | size (B) | sha256 (recomputed) | receipt field |
|---|---|---:|---|---|
| candidate `libcrypto.so.3` | `closure/split/libcrypto.so.3.stripped` | 12,550,040 | `3b8c497c6dd03dfa064f91cd9a7abc36c28e9690e53c57f7866eb2fdeb69f864` | `candidate_identity.libcrypto_so_3_sha256` — **match** |
| candidate `libssl.so.3` | `closure/split/libssl.so.3.stripped` | 2,160,456 | `a97e1475f6c19728d895b0560674dc3e428cce143f9a2240a2bf2dd648fc2cf7` | `candidate_identity.libssl_so_3_sha256` — **match** |
| `libcrypto` DWARF sidecar | `closure/split/libcrypto.so.3.debug` | 62,266,816 | `d11b374b99646153bbe6a9f876dbd291bbf1d3a8112492965b534f1c7b0daf3d` | `candidate_identity.debug_file.sha256` — **match** |
| `libssl` DWARF sidecar | `closure/split/libssl.so.3.debug` | 10,080,464 | `624126af4c09c63ca11fd2d81f68c7cbd6763c651e215ec9b8e92c2f1dcd5aff` | not a receipt field; matches `libssl.split-report.json` |
| pre-strip `libcrypto.so.3` | `split-pair/libcrypto.so.3` | 71,803,560 | `deb43274309715714fc0bed3bfc31edffb38813ccf9dad12cdac1b878c8d4797` | matches `SHA256SUMS`, `IDENTITY.json` and `libcrypto.split-report.json` (`whole_file.unstripped`) |
| pre-strip `libssl.so.3` | `split-pair/libssl.so.3` | 11,704,560 | `49cd113acc7a8938254ea2521252cbe665b3c224af63cbc530efa1c6b72852af` | matches `SHA256SUMS`, `IDENTITY.json` and `libssl.split-report.json` (`whole_file.unstripped`) |
| analysed consumer `libcurl` | **not retained** in the artifact | 781,280 (recorded) | `7dfe9b54e8a477d1e60aeb3359ea94e7cedd6d3023f5bad600cd23bcea844d59` (recorded) | `artifact_identity.sha256` and `build_record.artifact_sha256` — **not independently hashed** |

- GNU build-id: `libcrypto` `79f290d06a821887b6e29a3f3ef56b463c3bcecf`, identical
  across unstripped/debug/stripped; `libssl`
  `dde5a3d267670c540c40497df41b7cc199dc58f6`, likewise. Both split reports are
  `verdict: VERIFIED` with `retained_section_mismatches: []` and
  `added_sections: []`.
- The read-set candidate binding independently matches the stripped digests:
  `libcrypto` `3b8c497c…` and `libssl` `a97e1475…` for recorded, installed and
  inventory rows (`all_match: true`).
- **`libcurl` limitation, stated explicitly.** The analysed `libcurl.so.4.8.0`
  is *not* present in either artifact; only its build record, its digest and its
  path are. `7dfe9b54…` is therefore a receipt-recorded digest, not one this
  adjudicator re-derived. The residual sidecar filename prefix
  (`edge-records.7dfe9b54e8a477d1…`) matches the digest, and the build record
  says the built file hashed to it, but that is a record binding, not an
  independent hash of the analysed binary. Do not describe it as verified here.
- Source identity: head `a34bc679b72a32b146c4e88d4063570950665a24`, branch
  `ci/curl`; `tracked_tree_dirty: true`, `tracked_tree_dirty_build_relevant:
  false`, `build_relevant_dirty_path_count: 0` (12 tracked-dirty paths, all
  `artifacts/phase2/*` build outputs or `forensics/atlas/*` registers).
- Analysis tool: `forensics/tools/consumer_closure.py` v7, sha256
  `9fe2c630161b89e191aa8c93f36f65f81c975c68f358a5594612bb80101c1d63`
  (recomputed from the `a34bc679b` blob — **match** to `tool.sha256`), schema
  `openssl-rs/campaign/safe-c33/consumer-closure/v2`; generated
  `2026-12-12T15:19:04Z`.
- Verifier: `forensics/tools/closure_discipline.py` at `a34bc679b` is
  `9fec3c5e31c43edd818325ad271de43d65113e23846beec2d5c6b2a6861642cb`. The
  working-tree (`012886e87`) verifier is newer and adds
  `population_scope`/`completeness_proven`; this receipt predates that change,
  so those fields are **absent** here (see §4).

## 2. Verdict

| field | value |
|---|---|
| `verdict.state` | **`ACCEPTED`** |
| `verdict.safe_compatible` | **`false`** |
| `verdict.reason` | `no refusal condition fired; safe-compatible conditions failing: no_failing_exclusions; declared non-claims: LIMIT-0003` |
| `verdict.safe_compatible_failing_conditions` | `["no_failing_exclusions"]` |
| `verdict.material_non_claims` | `[]` |
| `refusals` (top level) | `[]` |
| reachable production obligations | **5 total, 5 `DISCHARGED`** (all `C_ABI_CONTRACT`) |
| `BLOCKED` / `UNKNOWN` | **0 / 0** |
| `counts.reachable_files` | 663 |
| `closure_discipline.exclusion_rows` | **246** |

All five derived conditions (the tool's `value` is the derived pass; `observed`
is the raw predicate):

| condition | `value` | `observed` |
|---|---|---|
| `no_refusals` | **true** | `0` |
| `no_blocked_or_unknown_obligations` | **true** | `{"BLOCKED": 0, "UNKNOWN": 0}` |
| `no_failing_exclusions` | **false** | `35` |
| `disposition_conflicts_not_enforced` | **true** | `false` (no conflict enforced) |
| `build_relevant_tree_clean` | **true** | `false` (build-relevant tree not dirty) |

`verdict.state` is `ACCEPTED` because no *refusal* fired; acceptance is not
graduation. The unsafe→safe closure discipline deliberately separates "the
analysis ran and is internally consistent" from "every exclusion meets the bar",
and this run fails the second.

## 3. Closure discipline

| field | value |
|---|---|
| `exclusions_failing` | **35** |
| `failing_ids` | see below |
| `exclusions_explained_by_declaration` | `{"count": 1, "ids": ["EX-CURL-LIMIT-0003"]}` |
| `refused_non_claims` | `[]` |

`failing_ids` (35 rows):

```
EX-CURL-RESID-0026 EX-CURL-RESID-0027 EX-CURL-RESID-0029 EX-CURL-RESID-0039
EX-CURL-RESID-0091 EX-CURL-RESID-0100 EX-CURL-RESID-0101 EX-CURL-RESID-0104
EX-CURL-RESID-0108 EX-CURL-RESID-0109 EX-CURL-RESID-0118 EX-CURL-RESID-0119
EX-CURL-RESID-0120 EX-CURL-RESID-0121 EX-CURL-RESID-0122 EX-CURL-RESID-0124
EX-CURL-RESID-0125 EX-CURL-RESID-0137 EX-CURL-RESID-0138 EX-CURL-RESID-0140
EX-CURL-RESID-0141 EX-CURL-RESID-0143 EX-CURL-RESID-0145 EX-CURL-RESID-0149
EX-CURL-RESID-0152 EX-CURL-RESID-0153 EX-CURL-RESID-0168 EX-CURL-RESID-0169
EX-CURL-RESID-0172 EX-CURL-RESID-0173 EX-CURL-RESID-0174 EX-CURL-RESID-0175
EX-CURL-RESID-0176 EX-CURL-RESID-0177 EX-CURL-RESID-0178
```

Category breakdown (`closure_discipline.categories`):

| category | rows | passing | failing |
|---|---:|---:|---:|
| `production-operation-exclusions` | 5 | 5 | 0 |
| `documented-enrolment-exclusions` | 37 | 37 | 0 |
| `indirect-target-drops` | 0 | 0 | 0 |
| `unresolved-indirect-sites` | 201 | 166 | **35** |
| `analysis-limit-omissions` | 3 | 2 | 0 (`non_claim: 1`, `explained_by_declaration: 1`) |

**Attribution of the 35 failures.** Each failing id maps to the embedded
residual site at the same ordinal (`EX-CURL-RESID-NNNN` → `residual_sites[NNNN-1]`).
All 35 are class **`materialised`** with reason **`reg-top`**: an indirect call
through a register whose value has no per-call-site witness for a documented ABI
contract and no bounded stored-value provenance (`semantic_store_target_bounding`
or `reachable_caller_target_bounding`). `_residual_site_scoped` admits only
`CLOSED_TARGET_SET_*` and `ABI_CONTRACT_*` rows; a `materialised` row with no
bounding witness is recorded as failing, never dropped. The 35 are therefore
not administrative: they are the exact sites that keep curl out of
`SAFE_COMPATIBLE` at this identity. Bounding each site (or eliminating the
indirection) is the next claim-changing work.

Declared non-claims carried by the verdict:

| `id` | `material_limit` | statement |
|---|---|---|
| `LIMIT-0003` | **`false`** | the residual bound is a may-bound, not a completeness proof |

Its `claim_impact` is that an over-approximation admits more targets and cannot
remove a reachable one, so it cannot hide reachable code; the falsifier is a
reachable function found with no materialised-address source admitted by the
bound. `material_limit: false` is what the receipt records; the limitation is
made legible, not waived.

## 4. Residual-site index verification

The receipt's `edge_provenance.residual_site_index` is
`schema openssl-rs/campaign/safe-c33/residual-site-index/v1`,
`algorithm sha256-ordered-digest-chain/v1`, `shard_size 1000`,
`shard_count 3`, `total_records 2518`, root
`bcb9719617431583c3d976d71726854a23ba1c53206f84cc53e060e87c7e1167`, over
`court/tmp/v4-consumer-closure/edge-records.7dfe9b54e8a477d1.residual-{ordinal:05d}.jsonl`.

The receipt does not serialize the verifier's `verified` boolean, so the
verifier was **re-run** here, read-only, against the retained shards and
sidecar. To keep the evidence bound to the run's identity, the verifier blob was
taken from `a34bc679b` (`closure_discipline.py` sha256
`9fec3c5e…`, `finding_identity.py` `29e9ac46…`), not from the newer HEAD.
Result (exit 0):

| field | value |
|---|---|
| `present` | `true` |
| `verified` | **`true`** |
| `root` / `recomputed_root` | `bcb97196…7e1167` / **identical** |
| `shard_count` / `shards_verified` | 3 / **3** |
| `total_records` | 2,518 |
| `population_size` / `population_identities` | 2,518 / **2,518** |
| `identity_count` | 2,518 |
| `matches_population` | **true** |
| `reachable_functions` | 10,546 |
| `duplicate_identities`, `missing_identities`, `unexpected_identities` | `[]`, `[]`, `[]` |
| `refusals` | **`[]`** |

Shard digests (recomputed): `ff1fc1b3…8f5d` (1,000 lines), `55ceb8c2…c6d8`
(1,000 lines), `3921456c…f9a3` (518 lines). The edge-record sidecar
`edge-records.7dfe9b54e8a477d1.jsonl` hashes to
`57cbb9ef72ba9a15443ae660d36f981944cad916e7282aa123263c23ace323ff`, equal to
`edge_provenance.records_sha256`; its 1,533,432,531 bytes and 61,235 lines match
`records_bytes`/`sidecar_lines`.

**Scope — what `verified: true` does and does not mean.** The verifier establishes
exact set equality between the shard records and the population *the analysis
derived* (the receipt's reachable-function ledger joined to its edge-record
sidecar). It does **not** prove that the reachability analysis enumerated every
call edge. An edge the analysis never resolved to a target does not admit its
target, so a site reachable only through it is absent from the ledger and from
both sides of the equality. Equality can hold while the true population is
larger.

**Identity gap on this exact request.** The brief asked for
`precision.residual_site_index` (`population_scope`, `completeness_proven`) *if
present*. It is **not present** in this receipt: `precision.residual_site_index`
is `null`, and the receipt's index carries no scope marker. The run's source
`a34bc679b` predates commit `012886e87` ("emit the analysis-derived population
scope with `completeness_proven=false`"), which added those fields to the
verifier. The current verifier would emit `population_scope:
"analysis-derived"` and `completeness_proven: false`; this run must be read
with that limitation stated, not back-filled.

**Read-set trace is `NOT_RUN`.** The independent `openat` trace is
`status: TRACE_NOT_RUN`, `traced: false`, `reason: "strace absent"`. Read-set
completeness below is therefore declaration-against-observation within the
derivation, not an independent syscall trace. That is recorded as `NOT_RUN`,
never as a pass.

## 5. Precision

`precision.inlined_ranges.totals`:

| field | value |
|---|---|
| `files` | 1,224 |
| `ranges` | 293,958 |
| `inlined_instances` | 404,504 |
| `attributed_instances` | **404,504** |
| `unattributed_instances` | **0** |
| `unattributed_breakdown` | all six counters `0` |
| `unattributed_samples` | `[]` |
| `abstract_subprograms` | 83,073 |

`precision.analysis_read_set.read_set`:

| field | value |
|---|---|
| `read_set_complete` | **true** |
| `input_count` / `expected_count` | 7 / 7 |
| `missing` / `extra` | `[]` / `[]` |
| `candidate_binding.all_match` | **true** (2 rows: `libcrypto.so.3` and `libssl.so.3`; recorded = installed = inventory = the stripped candidate digests) |
| `root` | `7ce09c07e559a09e19518ea15448abab296f57ca2c1b5f5c0382f20a9dfee1e2` |
| `traced` | **false** (`TRACE_NOT_RUN`) |

`precision.totals`: 61,235 indirect sites, 57,983 resolved, 3,252 unresolved,
**2,518 reachable unresolved**, 1,931 target-bounded, 548 contract-bounded, 39
closed-target-set, **0 unclassified**.

`precision.residual_sites` is a 200-row prefix of a 2,518-site population
(`residual_sites_bound`: `status TRUNCATED_BOUNDED`, `sample_size 200`,
`population_size 2518`, `omitted_members 2318`); the omitted members are written
to the shard/sidecar set whose index verifies in §4. The embedded classes are
133 `materialised`, 40 `ABI_CONTRACT_DSO_EXPORT`, 21
`ABI_CONTRACT_EXPORT_CALLBACK`, 3 `ABI_CONTRACT_PROVIDER`, 2
`ABI_CONTRACT_CORE_DISPATCH`, 1 `ABI_CONTRACT_EXPORT_CALLBACK_DEFAULT`.

Closure graph: `converged: true`, 10,546 reachable functions,
`reachable_functions_sha256 05b544949e9ef09f9ad4807fd7283dd43a9a776e9547a72e93940cf7ffefdcca`;
`boundary_coverage.reachable_files_without_receipt` is **0**.

## 6. What this run is — and is not

**It is** the first completed curl consumer-closure run at a frozen source in
this CI lane: all five reachable production obligations are `DISCHARGED`, every
inlined instance is attributed (404,504/404,504), the read-set is complete and
candidate-bound, the residual-site index verifies with an empty refusal list,
and no refusal or `BLOCKED`/`UNKNOWN` obligation fired. Those are real results at
`a34bc679b`.

**It is not** a `SAFE_COMPATIBLE` graduation, and this record does not claim one.
`verdict.safe_compatible` is `false`; 35 exclusions fail; the failing rows are
reachable unresolved `materialised`/`reg-top` indirect sites that the closure
discipline refuses to admit without a bounding witness. The earlier
`docs/CURL-CLOSURE-2026-12-08.md` is a different, non-CI court at a different
identity; this is the first *completed* curl closure run, not the first curl
document in the repository.

The receipt's own `non_claims` also constrain the reading, verbatim:

> "This is a reachability measurement, not a memory-safety proof and not a
> SAFE_COMPATIBLE promotion."

> "DISCHARGED means an existing committed receipt covers the exact site; this
> tool did not re-audit, re-run or independently review that receipt."

Also: no crate build, test, Miri, ASan or cryptographic court was run by
`consumer_closure.py`; the upper bound is a function-level linked-code
over-approximation, not a whole-program call graph; the analysis identity is
over `.text` and the symbol table, not byte-for-byte reproducibility; the
dynamic-trace axis is `NOT_RUN`; the analysed `libcurl` digest is recorded but
its bytes were not retained; and this receipt is `family: curl` only, so no other
consumer family is affected. `L4_L7_ENABLED` was `false`, so there is no L7
functional evidence in this run either.

**Adjudication independence.** This record is author-adjudicated (the maintainer
and the same trust domain), not independently adjudicated (`AGENTS.md` §15,
§23 article 5). It also does not adjudicate any *other* curl run or any prior
curl claim.

## 7. Validation performed for this record

No Rust build, test or benchmark was run; `docker/` was not touched. `gh`, `jq`,
`sha256sum` and the residual-index verifier were the only tools.

- `gh run download 48986416926 -D /var/tmp/cl-curl-48986416926` — success;
  receipt `closure/curl-split-debug-closure.json` (28,387,216 B), the split
  derivations, the two DSO pairs and the three residual shards plus the
  1.5 GB sidecar present.
- `sha256sum` of the retained stripped DSOs, pre-strip DSOs and debug sidecars —
  all match §1; `split-pair/SHA256SUMS` and `IDENTITY.json` match the pre-strip
  inputs. `libcurl` is absent, so its digest is recorded, not verified.
- `jq` extraction of `verdict`, `closure_discipline`, `precision.inlined_ranges`,
  `precision.analysis_read_set`, `precision.totals`,
  `precision.residual_sites_bound`, `edge_provenance`, `graph.closure`,
  `counts`, `refusals` — values transcribed above.
- Residual-index verifier run under `systemd-run --user --scope`
  (`MemoryMax=4G`, `MemorySwapMax=0`, `TMPDIR=/var/tmp`), with `available =
  20 GiB` measured immediately before it (cap `min(4, 20-8) = 4 GiB`; host
  reserve `≈ 16 GiB`); exit 0, `verified: true`, `refusals: []`. No OOM was
  observed; the scope's `memory.peak` was not captured, so no peak RSS figure is
  claimed.
- `git status --short` at the end of the recording: only the documentation
  files named in this session.

## 8. Retention change (post-run — not a fact about this run)

This run did **not** retain the analysed `libcurl.so.4.8.0`; the limitation in §1
stands and its digest remains recorded-only. The cause is now identified and is
not a glob mismatch: the driver builds the DSO under the **hidden** directory
`lib/.libs/`
(`court/tmp/curl-closure/<tag>/curl-8.10.1/lib/.libs/libcurl.so.4.8.0`), and
`actions/upload-artifact@v4` excludes hidden files by default. The upload
therefore dropped the binary while the non-hidden `build-record.json` survived.

`split-build.yml` now sets `include-hidden-files: true` on the upload, adds a
guard step that resolves the consumer with the same glob and fails the job if it
is absent, and writes a `RETENTION.json` beside the build tree (resolved path,
sha256, size). The **next curl closure run is the proof**; this record's
`libcurl` digest is still not independently verified. See `docs/CI.md`
§"Consumer-closure artifact retention".
