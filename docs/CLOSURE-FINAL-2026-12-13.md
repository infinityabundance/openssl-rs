# Final closure — frozen source `b424983b8` (OpenSSH run 49041028000 / curl run 49041030826)

Status: **adjudication record only. NOT a `SAFE_COMPATIBLE` graduation.** Both
receipts carry `verdict.state` = **`ACCEPTED`** but `verdict.safe_compatible` =
**`false`**. In both cases the single failing condition is `no_failing_exclusions`,
with **34** failing rows for OpenSSH and **33** for curl. Neither consumer is
`SAFE_COMPATIBLE` (see §7). This record reports the counts, the invariant, and the
retention proof; it does not graduate either family.

- Date recorded: 2026-12-13.
- Adjudicating tree: `staging`, HEAD `b424983b8b84939de5013491ed414ccc3f59e738`
  (clean; the only changes after adjudication are docs, see end).
- Frozen source: **`b424983b8`** — the source carrying the public-only P-256
  policy and the retention fix. Both workflows dispatch this exact head:
  `source_head_subject` = "ci: write the retention record to host-writable
  court/closure (container-owned court/tmp caused EACCES)",
  `src_content_sha256` = `98c8e598672a6458fd976d9c5ea7b31a74fc3c58389fa84e13bc74dc49ef6c8f`,
  `crate_version` = `0.0.66` (identical in both `v1-candidate-freeze.json`).
- Both workflow runs: `split-build`, event `workflow_dispatch`, head
  **`b424983b8b84939de5013491ed414ccc3f59e738`**, conclusion **success**.
  - OpenSSH: run **49041028000**, ref `ci/final-ssh`.
  - curl: run **49041030826**, ref `ci/final-curl`.
- Retained artifacts: `gh run download 49041028000 -D /var/tmp/fin-ssh`;
  `gh run download 49041030826 -D /var/tmp/fin-curl`.
- Digest verification: done by this adjudicator with `sha256sum` over the retained
  bytes (§3, §4).

## 1. Population-wide counts and the invariant

The `closure_discipline` blocks differ only in the one population member that also
changes the failing count (see §1.2):

| field | OpenSSH (49041028000) | curl (49041030826) |
|---|---|---|
| `exclusion_population` | `streamed-population` | `streamed-population` |
| `population_covered` | **2,506** | **2,505** |
| `population_wide` | **true** | **true** |
| `exclusion_invariant_holds` | **true** | **true** |
| `exclusions_passing_total` | **2,432** | **2,432** |
| `exclusions_failing_total` | **34** | **33** |
| `exclusions_failing` | **34** | **33** |
| `exclusions_scoped_total` | **40** | **40** |
| `failing_ids_truncated` | **true** (20 of 34) | **true** (20 of 33) |

**Invariants (both hold):**

- OpenSSH: `2,432 (pass) + 34 (fail) + 40 (scoped) = 2,506` = `population_covered`,
  and `exclusion_invariant_holds: true`.
- curl: `2,432 (pass) + 33 (fail) + 40 (scoped) = 2,505` = `population_covered`,
  and `exclusion_invariant_holds: true`.

The streamed category `unresolved-indirect-sites` carries the whole population:
OpenSSH `rows 2,506 / passing 2,432 / failing 34 / non_claim 40`; curl
`rows 2,505 / passing 2,432 / failing 33 / non_claim 40`. `analysis-limit-omissions`
is `3 rows / 2 passing / 0 failing / non_claim 1` (`LIMIT-0003`) for both.
`exclusion_rows` = **246** for both (the discrete-exclusion row count; the
population-wide bar is the `streamed-population` category above, not the 246).

### 1.1 Failing ids (first 5, truncated)

First five, identical for both runs and all `RESID:libcrypto.so.3:*`:

```
RESID:libcrypto.so.3:0x236440:0x236a39
RESID:libcrypto.so.3:0x246330:0x2465db
RESID:libcrypto.so.3:0x266e90:0x266f41
RESID:libcrypto.so.3:0x2677a0:0x267847
RESID:libcrypto.so.3:0x2677a0:0x2679ef
```

`failing_ids` is a 20-element prefix in both receipts (`failing_ids_truncated:
true`); every displayed id is `RESID:libcrypto.so.3:*`. The two prefixes share
their first **12** entries and diverge at index **12**. Because the arrays are
truncated, this record does **not** claim the full failing sets are identical —
only that the counts are 34 (OpenSSH) and 33 (curl), and one population member
differs.

### 1.2 Display bound vs the bar

`precision.residual_sites_bound` is `TRUNCATED_BOUNDED` for both — OpenSSH
`sample_size 200 / population_size 2,506 / omitted_members 2,306`; curl
`sample_size 200 / population_size 2,505 / omitted_members 2,305`. The embedded
`residual_sites` array is a 200-row prefix (a display truncation). The **exclusion
classification is over the whole streamed population** (`population_wide: true`,
invariant holds, §1), so the 200-row prefix is not the bar's domain.

The residual-site index is independently named: OpenSSH `total_records 2,506`,
3 shards, root `fe570e9d594ceb9cdf007a3da75ffc069c9d87934bc6d8e9c770b4a3cd06ce0c`;
curl `total_records 2,505`, 3 shards, root
`c6955b12e4c1a7b934a97c474b917fb1e1b325efa39b5a1413bdb6f4dabae419`.

## 2. Verdicts and the five safe-compatible conditions

Identical for both runs: `verdict.state` = **`ACCEPTED`**; `refusals` = `[]`;
`verdict.safe_compatible` = **`false`**; `verdict.reason` = `no refusal condition
fired; safe-compatible conditions failing: no_failing_exclusions; declared
non-claims: LIMIT-0003`; `verdict.safe_compatible_failing_conditions` =
`["no_failing_exclusions"]`; `verdict.material_non_claims` = `[]`.

| condition | OpenSSH `value` / `observed` | curl `value` / `observed` |
|---|---|---|
| `no_refusals` | **true** / `0` | **true** / `0` |
| `no_blocked_or_unknown_obligations` | **true** / `{"BLOCKED":0,"UNKNOWN":0}` | **true** / `{"BLOCKED":0,"UNKNOWN":0}` |
| `no_failing_exclusions` | **false** / **`34`** | **false** / **`33`** |
| `disposition_conflicts_not_enforced` | **true** / `false` | **true** / `false` |
| `build_relevant_tree_clean` | **true** / `false` (build-relevant tree not dirty) | **true** / `false` |

Production obligations: **5/5 `DISCHARGED`**, `BLOCKED` 0, `UNKNOWN` 0, all
`C_ABI_CONTRACT` (OpenSSH `reachable_files` 653; curl 666). `verdict.state` is
`ACCEPTED` because no *refusal* fired — acceptance is **not** graduation.

## 3. Identity (independently recomputed)

`source_identity.repository_head` = `b424983b8b84939de5013491ed414ccc3f59e738`
for both (branches `ci/final-ssh` / `ci/final-curl`). `tracked_tree_dirty_build_relevant`
= **false** for both (`build_relevant_dirty_path_count` = 0); the 12 tracked-dirty
paths are `artifacts/phase2/*` build outputs and `forensics/atlas/*` registers, not
`src/`, `Cargo.*`, `build.rs`, or `build_evidence.py`.

Candidate `sha256` (from `candidate_identity`, **identical for both runs**):

| field | digest |
|---|---|
| `libcrypto_so_3_sha256` (stripped) | `76ba9b57729b8f1e3daa072cdb5910a63f1fa305ba4e3cbee666aab5a4f774a0` |
| `libssl_so_3_sha256` (stripped) | `a97e1475f6c19728d895b0560674dc3e428cce143f9a2240a2bf2dd648fc2cf7` |
| `debug_file.sha256` (`libcrypto.so.3.debug`) | `59a36f9b210c8dca3ba1fba7ac9b0b62e7bafdf4d669326f824704c6b1884398` |

`debug_file.gnu_build_id` = `68a91f40512dbe13c2c280f4bbfb18baf66984be`, equal to
`shipped_dso_gnu_build_id`; `candidate_is_stripped_same_link: true`,
`candidate_is_self_contained: false`.

Consumer artifact digests (from `artifact_identity`):

| family | path | `sha256` |
|---|---|---|
| OpenSSH | `…/install/bin/ssh` | `4ca52553efb155df038bf2915e40479d6f37568f23a2f0f87a3c1d219d8994bd` |
| curl | `…/lib/.libs/libcurl.so.4.8.0` | `7dfe9b54e8a477d1e60aeb3359ea94e7cedd6d3023f5bad600cd23bcea844d59` |

`sha256sum` of the retained bytes (this adjudicator):

| file | recomputed sha256 | receipt field | match |
|---|---|---|---|
| `split/libcrypto.so.3.stripped` (both) | `76ba9b57…f774a0` | `candidate_identity.libcrypto_so_3_sha256` | **yes** |
| `split/libssl.so.3.stripped` (both) | `a97e1475…fc2cf7` | `candidate_identity.libssl_so_3_sha256` | **yes** |
| `split/libcrypto.so.3.debug` (both) | `59a36f9b…884398` | `candidate_identity.debug_file.sha256` | **yes** |
| `split/libssl.so.3.debug` (both) | `624126af…1dcd5aff` | `libssl.split-report.whole_file.debug.sha256` | **yes** |
| `install/bin/ssh` (OpenSSH) | `4ca52553…9d8994bd` | `artifact_identity.sha256` | **yes** |
| `lib/.libs/libcurl.so.4.8.0` (curl) | `7dfe9b54…ea844d59` | `artifact_identity.sha256` | **yes** |
| `split-pair/libcrypto.so.3` (unstripped, both) | `47267035…5c6e7f33` | `split-pair/SHA256SUMS` + `IDENTITY.json` | **yes** |
| `split-pair/libssl.so.3` (unstripped, both) | `49cd113a…b72852af` | `split-pair/SHA256SUMS` + `IDENTITY.json` | **yes** |

The closure subject is the **stripped same-link** pair; DWARF lives in the
external `libcrypto.so.3.debug` sidecar. `split-pair/*.so.3` are the **unstripped
pre-strip inputs** and are **not** the candidate digests.

**Identity nuance (retained).** `ledger_record.artifact_matches_this_build` =
**false**, `level` = `L4-linked` for both: the build-link atlas row was produced
against a different candidate install, so its carried-forward artefact digest
(`artifact_sha256_recorded` = `45da459f…b63a` for OpenSSH) does not match this
rebuild. The receipt states the **admitted install digest is the authority used
for freshness**; the L4/L7 level is not re-established by this run (`l4_l7` not
claimed).

## 4. Retention proof (G19) — consumer binaries are present and re-hashed

Both receipts shipped a `RETENTION-<family>-<run>.json` beside the closure, and
the consumer binary is present in the downloaded artifact. This adjudicator
independently re-hashed each binary from the retained bytes.

**OpenSSH** — `consumer-closure-49041028000/closure/RETENTION-openssh-49041028000.json`:

| field | value |
|---|---|
| `retained_in_artifact` | **true** |
| recorded `sha256` | `4ca52553efb155df038bf2915e40479d6f37568f23a2f0f87a3c1d219d8994bd` |
| `size_bytes` | `981704` |
| `artifact_rel_in_checkout` | `court/tmp/openssh-closure/closure-49041028000/install/bin/ssh` |
| present in artifact at | `consumer-closure-49041028000/tmp/openssh-closure/closure-49041028000/install/bin/ssh` |
| **recomputed sha256** | `4ca52553efb155df038bf2915e40479d6f37568f23a2f0f87a3c1d219d8994bd` |
| recomputed size | `981704` |
| equals `artifact_identity.sha256` | **yes** |

**curl** — `consumer-closure-49041030826/closure/RETENTION-curl-49041030826.json`:

| field | value |
|---|---|
| `retained_in_artifact` | **true** |
| recorded `sha256` | `7dfe9b54e8a477d1e60aeb3359ea94e7cedd6d3023f5bad600cd23bcea844d59` |
| `size_bytes` | `781280` |
| `artifact_rel_in_checkout` | `court/tmp/curl-closure/closure-49041030826/curl-8.10.1/lib/.libs/libcurl.so.4.8.0` |
| present in artifact at | `consumer-closure-49041030826/tmp/curl-closure/closure-49041030826/curl-8.10.1/lib/.libs/libcurl.so.4.8.0` |
| **recomputed sha256** | `7dfe9b54e8a477d1e60aeb3359ea94e7cedd6d3023f5bad600cd23bcea844d59` |
| recomputed size | `781280` |
| equals `artifact_identity.sha256` | **yes** |

**G19 is proven by these two runs.** The curl consumer is now retained from the
formerly-dropped **hidden** `lib/.libs/` path — the `include-hidden-files: true`
upload plus the fail-closed retention guard did what they were added to do. The
recorded digest, the `artifact_identity.sha256`, and the independently recomputed
digest agree in both families; the curl binary's digest
(`7dfe9b54…ea844d59`) is now **independently re-verified**, not merely recorded.

## 5. Inlined attribution and the analysis read set

`precision.inlined_ranges.totals` (**identical for both runs**): **398,030 /
398,030 attributed** (0 unattributed), 288,746 ranges over 1,221 files, 83,275
abstract subprograms; every `unattributed_breakdown` arm is `0`. (This is the
frozen source's own figure; it differs from the earlier `47dfc98b1` run's
404,504 because the source changed with the public-only P-256 policy and the
retention fix.)

Read set (`precision.analysis_read_set.read_set`, both runs): `read_set_complete`
= **true**, `candidate_binding.all_match` = **true**, `traced` = **false**
(`trace.status` = `TRACE_NOT_RUN`, independent trace did not run — **not a pass**);
`declaration_covers_observed` = true, `undeclared` = `[]`. Inputs: OpenSSH **6/6**
(root `2fd190ccc6d9d1eb00c8874bf1947e5af853583fef9e26f890054ad60eba8bc0`), curl
**7/7** (root `5311f2df122d78d9e2228ce4ea66e0163b71f63ea871e8b69266779fdb00416d`);
`missing` = `[]`, `extra` = `[]` in both.

## 6. Scope caveats (recorded, not overclaimed)

- **Reachability is analysis-derived, not proven complete.** Both receipts carry
  `population_scope: analysis-derived` and `completeness_proven: false`
  (`completeness_evidence`: `represented-exactly-once` and `digest-and-candidate-bound`
  established; `analysis-derivation-complete`, `whole-binary-call-graph-soundness`
  and `dynamic-indirect-call-trace` **not** established). This is the standing
  `G23` non-claim and it bounds every count above: a resolved-edge equality is not
  a call-graph soundness proof.
- **Opaque operations still have unscoped rows.** OpenSSH: 18 rows / 204 sites,
  **7 unscoped rows / 7 unscoped sites** (`OP-OPENSSH-0012`…`0018`); curl: 18 rows
  / 205 sites, **7 unscoped rows / 8 unscoped sites** (`OP-CURL-0012`…`0018`).
  These are not one of the five `safe_compatible` conditions but are recorded here
  so the verdict is not read as broader than it is.

## 7. Disposition

- **OpenSSH: not graduated.** `verdict.safe_compatible` is `false`;
  `no_failing_exclusions` observed **34** of 2,506. Ledger
  `DS-SAFECOMPAT-OPENSSH` stays **`PARTIAL`**.
- **curl: not graduated.** `verdict.safe_compatible` is `false`;
  `no_failing_exclusions` observed **33** of 2,505. Consumer binary now retained
  and digest-verified (§4), but graduation is a separate question and it fails.
- **Neither consumer is `SAFE_COMPATIBLE`.** The `safe_compatible` flag is
  literally `false` for both; no graduation claim is made and no ledger row moves.
  The population-wide invariant (`pass + fail + scoped == population`) holds for
  both, and both are `ACCEPTED` (no refusal) — acceptance is not graduation.
- The frozen source for these verdicts is **`b424983b8`**. Clearing the claim
  requires eliminating or correctly bounding the remaining 34 (OpenSSH) / 33
  (curl) `RESID:libcrypto.so.3:*` unresolved-indirect-site failures; the counts do
  not graduate a family on their own, and `G23` reachability soundness remains a
  named non-claim.

---

Adjudicated by the evidence adjudicator from the two retained artifacts; every
digest above was recomputed from the downloaded bytes with `sha256sum`, not taken
from a receipt field. No Rust ran for this adjudication.
