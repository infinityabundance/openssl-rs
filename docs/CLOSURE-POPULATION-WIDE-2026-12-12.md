# Population-wide closure — runs 49026130670 (OpenSSH) / 49026133446 (curl), source `47dfc98b1`

Status: **adjudication record only. NOT a `SAFE_COMPATIBLE` graduation.** Both
receipts carry `verdict.state` = **`ACCEPTED`** but `verdict.safe_compatible` =
**`false`**: the single failing condition is `no_failing_exclusions`
(`observed: 27`). The exclusion bar is computed over the **streamed population**
(the G11 sampling caveat is closed at this source), and it finds **27 failing
rows** out of **2,514**. This record reports the counts and does **not** graduate
either family.

- Date recorded: 2026-12-12.
- Adjudicating tree: `staging`, HEAD `97faa8acf` (clean).
- Both workflow runs: `split-build`, event `workflow_dispatch`, head
  **`47dfc98b134b3781b3a86de3079d58b2bd414a1e`**, conclusion **success**.
  - OpenSSH: run **49026130670**, ref `ci/closure`.
  - curl: run **49026133446**, ref `ci/curl`.
- Download: `gh run download <id> -D /var/tmp/pw-{ssh,curl}`.
- Digest verification: done by this adjudicator with `sha256sum` over the
  retained bytes (`§3`).

## 1. Population-wide counts and the invariant

The `closure_discipline` block is **identical** for both runs:

| field | value |
|---|---|
| `exclusion_population` | `streamed-population` |
| `population_covered` | **2,514** |
| `population_wide` | **true** |
| `exclusion_invariant_holds` | **true** |
| `exclusions_passing_total` | **2,447** |
| `exclusions_failing` | **27** |
| `exclusions_failing_total` | **27** |
| `exclusions_scoped_total` | **40** |
| `exclusions_failing` ids | `failing_ids_truncated: true` — first 20 of 27 shown; all `RESID:libcrypto.so.3:*`, role `method-store-callsite-caller` |

**Invariant:** `2,447 (pass) + 27 (fail) + 40 (scoped) = 2,514`
(`population_covered`), and `exclusion_invariant_holds: true` asserts it. The
`unresolved-indirect-sites` category is `rows 2,514 / passing 2,447 / failing 27 /
non_claim 40`. There is **no `failing_ids_total` field** in this receipt schema;
the authoritative total is `exclusions_failing_total` = **27**.

There is a **narrower, still-present bound** that must not be confused with the
exclusion bar: `precision.residual_sites_bound` is `TRUNCATED_BOUNDED`
(`sample_size 200`, `population_size 2,514`, `omitted_members 2,314`) — the
`residual_sites` array embedded in the receipt is a 200-row prefix. The
**exclusion** classification is nevertheless over the whole streamed population
(`population_wide: true`, invariant holds); the 200-row list is a display
truncation, not the bar's domain. `precision.residual_site_index.total_records` =
**2,514** (3 shards of 1,000, root `1d7d7fe9…`).

## 2. Verdicts and the five safe-compatible conditions

Identical for both runs: `verdict.state` = **`ACCEPTED`**;
`verdict.safe_compatible` = **`false`**; `verdict.reason` = `no refusal condition
fired; safe-compatible conditions failing: no_failing_exclusions; declared
non-claims: LIMIT-0003`; `verdict.safe_compatible_failing_conditions` =
`["no_failing_exclusions"]`; `verdict.material_non_claims` = `[]`.

| condition | `value` | `observed` |
|---|---|---|
| `no_refusals` | **true** | `0` |
| `no_blocked_or_unknown_obligations` | **true** | `{"BLOCKED": 0, "UNKNOWN": 0}` |
| `no_failing_exclusions` | **false** | **`27`** |
| `disposition_conflicts_not_enforced` | **true** | `false` |
| `build_relevant_tree_clean` | **true** | `false` (build-relevant tree not dirty) |

Production obligations: **5/5 `DISCHARGED`**, `BLOCKED` 0, `UNKNOWN` 0, all
`C_ABI_CONTRACT` (`counts.reachable_files` = 651). `declared_non_claims` = one,
`LIMIT-0003` (residual bound is a may-bound, `material_limit: false`);
`refused_non_claims` = `[]`. `verdict.state` is `ACCEPTED` because no *refusal*
fired — acceptance is not graduation.

Inlined-call attribution (`precision.inlined_ranges.totals`, both runs):
**404,504 / 404,504 attributed** (0 unattributed), 293,958 ranges over 1,224 files,
83,073 abstract subprograms; every `unattributed_breakdown` arm is 0.

Read set (`precision.analysis_read_set`, both runs): `read_set_complete` =
**true**, `candidate_binding.all_match` = **true**, `traced` = **false**
(`read-set-trace.json` = `TRACE_NOT_RUN`, reason `strace absent`);
`declaration_covers_observed` = true, `undeclared` = `[]`, inputs 6/6 (0 missing,
0 extra).

## 3. Identity (independently recomputed)

`source_identity.repository_head` = `47dfc98b134b3781b3a86de3079d58b2bd414a1e`
(OpenSSH branch `ci/closure`, curl branch `ci/curl`);
`tracked_tree_dirty_build_relevant` = **false** (`build_relevant_dirty_path_count`
= 0). The 12 tracked-dirty paths are `artifacts/phase2/*` build outputs and
`forensics/atlas/*` registers — not `src/`, `Cargo.*`, `build.rs`, or
`build_evidence.py`.

Candidate `sha256` (from `candidate_identity`, both runs):

| field | digest |
|---|---|
| `libcrypto_so_3_sha256` | `3b8c497c6dd03dfa064f91cd9a7abc36c28e9690e53c57f7866eb2fdeb69f864` |
| `libssl_so_3_sha256` | `a97e1475f6c19728d895b0560674dc3e428cce143f9a2240a2bf2dd648fc2cf7` |
| `debug_file.sha256` (`libcrypto.so.3.debug`) | `d11b374b99646153bbe6a9f876dbd291bbf1d3a8112492965b534f1c7b0daf3d` |

Consumer artifact digests (from `artifact_identity`):

| family | path | `sha256` |
|---|---|---|
| OpenSSH | `…/install/bin/ssh` | `c3e525f47d683d325749a8872cb4d51edf82a7d423e9766ffa5b8330b7c99e79` |
| curl | `…/lib/.libs/libcurl.so.4.8.0` | `7dfe9b54e8a477d1e60aeb3359ea94e7cedd6d3023f5bad600cd23bcea844d59` |

`sha256sum` of the retained bytes (this adjudicator):

| file | recomputed sha256 | receipt field | match |
|---|---|---|---|
| `split/libcrypto.so.3.stripped` (both) | `3b8c497c…69f864` | `candidate_identity.libcrypto_so_3_sha256` | **yes** |
| `split/libssl.so.3.stripped` (both) | `a97e1475…fc2cf7` | `candidate_identity.libssl_so_3_sha256` | **yes** |
| `split/libcrypto.so.3.debug` (both) | `d11b374b…0daf3d` | `candidate_identity.debug_file.sha256` | **yes** |
| `split/libssl.so.3.debug` (both) | `624126af…1dcd5aff` | `libssl.split-report.whole_file.debug.sha256` | **yes** |
| `install/bin/ssh` (OpenSSH) | `c3e525f4…b7c99e79` | `artifact_identity.sha256` | **yes** |
| `split-pair/libcrypto.so.3` (unstripped, both) | `deb43274…8c8d4797` | `split-pair/SHA256SUMS` + `IDENTITY.json` | **yes** |
| `split-pair/libssl.so.3` (unstripped, both) | `49cd113a…1c6b72852af` | `split-pair/SHA256SUMS` + `IDENTITY.json` | **yes** |

The closure subject is the **stripped same-link** pair
(`candidate_is_stripped_same_link: true`), DWARF in the external
`libcrypto.so.3.debug` sidecar; GNU build-id
`79f290d06a821887b6e29a3f3ef56b463c3bcecf` matches shipped DSO and sidecar.
`split-pair/*.so.3` are the **unstripped pre-strip inputs** and are **not** the
candidate digests.

**curl consumer binary is NOT retained.** `libcurl.so.4.8.0` (`7dfe9b54…4d59`) is
absent from the downloaded artifact — retention landed *after* this run. Only
`tmp/curl-closure/closure-49026133446/build-record.json` is present; its receipt
`artifact_identity.build_provenance.checks.artifact_sha256_matches` = true is an
**in-run** check (the binary was hashed during the run), not something this
adjudicator can re-hash from the download. Consequently the curl consumer digest
is **recorded, not independently re-verified**.

**Identity nuance (retained).** `ledger_record.artifact_matches_this_build` =
**false**, `level` = `L4-linked`, `l4_l7` = `null` for both runs: the L4 rows were
carried forward, not re-established, so `l4_l7` is not claimed.

## 4. Relationship to the earlier `1,898 / 2,515` figure

A7/G12 previously recorded the frozen-build population-wide figure as **1,898
failing of 2,515** (run 48994945569, source `6838a666f`: `578 pass / 1,898 fail /
39 scoped = 2,515`). **Those numbers did not reproduce at `47dfc98b1`**: the
population is **2,514** and failing fell to **27** (`2,447 pass / 27 fail / 40
scoped`). The difference is a source advance — `47dfc98b1` computes the bar over
the streamed population and carries resolver improvements — so the `1,898/2,515`
figure is a *prior* measurement, superseded here. It is recorded, not adopted as
this run's result.

## 5. Source lineage and the next run

`47dfc98b1` **predates the public-only P-256 policy** `753430324` ("restrict the
uninstrumented fused arm to public operands; secret paths use the CT-evidenced
generic arm"); the ancestry is `47dfc98b1 → 753430324 → 97faa8acf` (verified with
`git merge-base --is-ancestor`). A **final run at the frozen source `97faa8acf`
is in progress** — runs **49033307252** (OpenSSH) and **49033310136** (curl),
both `status: in_progress`, head `97faa8acf`. The verdicts in this record are for
`47dfc98b1` only; they are not the frozen-source verdict.

## 6. Disposition

- OpenSSH: **not graduated** — `safe_compatible` false, 27 failing exclusions.
  Ledger `DS-SAFECOMPAT-OPENSSH` stays **`PARTIAL`**.
- curl: **not graduated** — same 27 failing exclusions (identical residual set),
  consumer binary not retained for independent hashing.
- Both runs are `ACCEPTED` (no refusal) but **not `SAFE_COMPATIBLE`**. The
  population-wide invariant (`pass + fail + scoped == population`) holds. Await
  the frozen-source runs 49033307252 / 49033310136 for the final adjudication.
