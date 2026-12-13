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

---

# Follow-up — curl closure run `49053685252` (source `5819ad05b`, ref `ci/final-curl`)

Status: **adjudication record only. NOT a `SAFE_COMPATIBLE` graduation.** This is a
**separate, later run** from the `b424983b8` record above: different source head
(`5819ad05b`), different candidate digests, and the first run that executes both
the receiver-side **audit-hook read-set trace** and the **receipt-derived
retention guard**. `verdict.state` = **`ACCEPTED`** but `verdict.safe_compatible`
= **`false`** (`no_failing_exclusions` observed **16**). curl is **not
graduated**.

- Date recorded: 2026-12-13.
- Adjudicating tree: `staging`, HEAD `1cb2eccf5` (clean at start).
- Run: `49053685252`, workflow `split-build`, event `workflow_dispatch`, head
  **`5819ad05bb8bb7336b751307ae9ff79833cd9377`**, ref `ci/final-curl`,
  conclusion **success**.
- Receipt: `consumer-closure-49053685252/closure/curl-split-debug-closure.json`
  (`generated_utc` `2026-12-13T03:09:17Z`, schema
  `openssl-rs/campaign/safe-c33/consumer-closure/v2`).
- Downloaded with `gh run download 49053685252 -D /var/tmp/fc-curl`; digests
  recomputed by this adjudicator from the retained bytes with `sha256sum`.

## F1. Identity

`source_identity.repository_head` = `5819ad05bb8bb7336b751307ae9ff79833cd9377`,
branch `ci/final-curl`. `tracked_tree_dirty_build_relevant` = **false**
(`build_relevant_dirty_path_count` = 0); the 12 tracked-dirty paths are
`artifacts/phase2/*` outputs and `forensics/atlas/*` registers, not `src/`,
`Cargo.*`, `build.rs` or `build_evidence.py`.

Candidate `sha256` (from `candidate_identity`):

| field | digest |
|---|---|
| `libcrypto_so_3_sha256` (stripped) | `1a9ced35a3fb4de28df2554ace8e3352056935d8a972146d528d3970960b3fd8` |
| `libssl_so_3_sha256` (stripped) | `a97e1475f6c19728d895b0560674dc3e428cce143f9a2240a2bf2dd648fc2cf7` |
| `debug_file.sha256` (`libcrypto.so.3.debug`) | `20f7a98343a169f912a0a460fa5dcbe1dbf1910a5e85f771af561c6f970129de` |

`debug_file.gnu_build_id` = `c67933900360ecb3a923e2a411637dfd280a8cab`, equal to
`shipped_dso_gnu_build_id`; `candidate_is_stripped_same_link: true`,
`candidate_is_self_contained: false` (DWARF is the external sidecar).

Consumer binary (`artifact_identity`): path
`court/tmp/curl-closure/closure-49053685252/curl-8.10.1/lib/.libs/libcurl.so.4.8.0`,
`sha256` = `7dfe9b54e8a477d1e60aeb3359ea94e7cedd6d3023f5bad600cd23bcea844d59`,
SONAME `libcurl.so.4`, `DT_NEEDED` `libssl.so.3`, `libcrypto.so.3`, `libz.so.1`,
`libc.so.6`, `RUNPATH` `/work/artifacts/phase2/install/lib`.

**Identity nuance (recorded).** `ledger_record.artifact_matches_this_build` =
**false**, `level` = `L4-linked`: the build-link atlas row was produced against a
different candidate install (`artifact_sha256_recorded` =
`e13a4fbd…a02767`), so this run does not re-establish L4/L7. The admitted install
digest is the freshness authority.

**Relationship to the CT record (corrected — this is not a binding gap).** The CT
certification (`docs/CT-CERTIFICATION-2026-12-13.md`, run `49055469973`, tree
`5819ad05b`) measured DSO
`ecc96ff17fbe767dbc80ef8e9be6329e89eb35e3dd46412d1e00e0f9f5faa8e8`, a
**release-profile** build. This closure subject's `libcrypto.so.3` is
`1a9ced35…`, the product of a **debug-split** build (a stripped runtime DSO plus
the external DWARF sidecar `20f7a983…`, shared build-id `c6793390…`). Both
artefacts are built from the same source tree `5819ad05b`, so the different
digests are **expected by construction** — a release build and a debug-split
build are different binaries. The CT PASS-WITH-SKIP certifies the **release
profile binary it measured**; it is not, and is not expected to be, a digest of
the closure's debug-split build. The earlier "CT binding gap" framing is
withdrawn: this is an expected profile difference, not an unbound claim, and no
CT result is asserted here for the debug-split `1a9ced35…` build itself.

## F2. Population-wide counts and the invariant

`closure_discipline` (curl, run `49053685252`):

| field | value |
|---|---|
| `exclusion_population` | `streamed-population` |
| `population_covered` | **2,510** |
| `population_wide` | **true** |
| `exclusion_invariant_holds` | **true** |
| `exclusions_passing_total` | **2,453** |
| `exclusions_failing_total` | **16** |
| `exclusions_failing` | **16** |
| `exclusions_scoped_total` | **41** |
| `exclusion_rows` | **246** |
| `failing_ids_truncated` | **false** (full list of 16 present) |

**Invariant holds:** `2,453 (pass) + 16 (fail) + 41 (scoped) = 2,510` =
`population_covered`, and `exclusion_invariant_holds: true`.

Streamed categories: `unresolved-indirect-sites` rows **2,510** / passing
**2,453** / failing **16** / non_claim **41**; `production-operation-exclusions`
5/5/0; `documented-enrolment-exclusions` 37/37/0; `indirect-target-drops` 0/0/0;
`analysis-limit-omissions` 3 rows / 2 passing / 0 failing / non_claim 1
(`EX-CURL-LIMIT-0003`, `LIMIT-0003` declared non-claim).

First five failing ids (all `RESID:libcrypto.so.3:*`; full 16 in the receipt):

```
RESID:libcrypto.so.3:0x190aa0:0x191099
RESID:libcrypto.so.3:0x19fa20:0x19fccb
RESID:libcrypto.so.3:0x220250:0x220969
RESID:libcrypto.so.3:0x220250:0x220a44
RESID:libcrypto.so.3:0x274dd0:0x275328
```

## F3. Verdict and the five safe-compatible conditions

`verdict.state` = **`ACCEPTED`**; `refusals` = `[]`;
`verdict.safe_compatible` = **`false`**; `verdict.reason` = `no refusal condition
fired; safe-compatible conditions failing: no_failing_exclusions; declared
non-claims: LIMIT-0003`; `verdict.safe_compatible_failing_conditions` =
`["no_failing_exclusions"]`; `verdict.material_non_claims` = `[]`.

| condition | `value` / `observed` |
|---|---|
| `no_refusals` | **true** / `0` |
| `no_blocked_or_unknown_obligations` | **true** / `{"BLOCKED":0,"UNKNOWN":0}` |
| `no_failing_exclusions` | **false** / **`16`** |
| `disposition_conflicts_not_enforced` | **true** / `false` |
| `build_relevant_tree_clean` | **true** / `false` (build-relevant tree not dirty) |

Production obligations: **5/5 `DISCHARGED`**, `BLOCKED` 0, `UNKNOWN` 0, all
`C_ABI_CONTRACT`; `reachable_files` **663**. `verdict.state` is `ACCEPTED`
because no *refusal* fired — **acceptance is not graduation**.

`precision.inlined_ranges.totals`: **402,776 / 402,776** inlined instances
attributed (0 unattributed), **293,159** ranges over **1,220** files, **82,962**
abstract subprograms; every `unattributed_breakdown` arm is `0`.

## F4. Read-set trace (the audit-hook capture — `read-set-trace.json`)

The closure receipt's own `analysis_read_set` field is `null`; the independent
trace is the sibling `closure/read-set-trace.json`:

| field | observed |
|---|---|
| `status` | **`TRACE_UNDECLARED_ROOT`** (not `TRACE_MATCHES`) |
| `trace_kind` | `python-audit-hook` (CPython 3.11.2) |
| `traced` | **true** |
| `declared_read_set_complete` | **true** |
| `matched` | **7 / 7** declared inputs |
| `missing_input` | `0` |
| `not_opened` | `0` |
| `out_of_scope` | `1,081` (interpreter/system) |
| `undeclared_root` | **142** |
| `write_only_skipped` | `1` |

The trace `note` is `the trace and the recorded read set disagree; see the
per-class lists`. It did **not** report `TRACE_MATCHES`: every one of the 7
declared analysis inputs was opened (`matched 7/7`, `not_opened 0`, `missing 0`),
but **142 undeclared opens** were also observed, all OpenSSL headers under the
declared install prefix — exactly `include/openssl/*.h`. The `roots` block
declares only the five analysis roots (install prefix, consumer `.libs` dir,
debug sidecar, inventory, edge-record sidecar); the 7-file `declared_inputs` list
is narrower than the install prefix the tool walks, so the header reads surface
as `undeclared_root`. This is a **declaration gap, not a safety finding** — but
the honest status is `TRACE_UNDECLARED_ROOT`, so the read-set trace is **not** a
clean match at this run.

The 142 undeclared-root paths (all under `/work/artifacts/phase2/install/`):

```
include/openssl/{aes, asn1, asn1err, asn1t, async, asyncerr, bio, bioerr,
blowfish, bn, bnerr, buffer, buffererr, byteorder, camellia, cast, cmac, cmp,
cmperr, cmp_util, cms, cmserr, comp, comperr, conf, conf_api, conferr,
configuration, conftypes, core, core_dispatch, core_names, core_object, crmf,
crmferr, crypto, cryptoerr, cryptoerr_legacy, ct, cterr, decoder, decodererr,
des, dh, dherr, dsa, dsaerr, dtls1, e_os2, e_ostime, ebcdic, ec, ecdh, ecdsa,
ecerr, encoder, encodererr, engine, engineerr, err, ess, esserr, evp, evperr,
fips_names, fipskey, hmac, hpke, http, httperr, idea, indicator, kdf, kdferr,
lhash, macros, md2, md4, md5, mdc2, ml_kem, modes, obj_mac, objects, objectserr,
ocsp, ocsperr, opensslconf, opensslv, ossl_typ, param_build, params, pem, pem2,
pemerr, pkcs7, pkcs7err, pkcs12, pkcs12err, proverr, prov_ssl, provider, quic,
rand, randerr, rc2, rc4, rc5, ripemd, rsa, rsaerr, safestack, seed, self_test,
sha, srp, srtp, ssl, ssl2, ssl3, sslerr, sslerr_legacy, stack, store, storeerr,
symhacks, thread, tls1, trace, ts, tserr, txt_db, types, ui, uierr, whrlpool,
x509, x509_acert, x509_vfy, x509err, x509v3, x509v3err}.h
```

## F5. Retention proof (receipt-derived guard, first exercised)

`consumer-closure-49053685252/closure/RETENTION-curl-49053685252.json` exists
(schema `openssl-rs/closure-retention/v1`, `run_id` `49053685252`):

| field | value |
|---|---|
| `retained_in_artifact` | **true** |
| `receipt_path` | `court/closure/curl-split-debug-closure.json` |
| `receipt_sha256` | `7dfe9b54e8a477d1e60aeb3359ea94e7cedd6d3023f5bad600cd23bcea844d59` |
| `recomputed_sha256` | `7dfe9b54e8a477d1e60aeb3359ea94e7cedd6d3023f5bad600cd23bcea844d59` |
| `receipt_sha256 == recomputed_sha256` | **yes** |
| artifact `sha256` / `size_bytes` | `7dfe9b54…ea844d59` / **781,280** |
| `artifact_rel_in_checkout` | `court/tmp/curl-closure/closure-49053685252/curl-8.10.1/lib/.libs/libcurl.so.4.8.0` |
| present in artifact at | `consumer-closure-49053685252/tmp/curl-closure/closure-49053685252/curl-8.10.1/lib/.libs/libcurl.so.4.8.0` |
| **independent `sha256sum`** | `7dfe9b54e8a477d1e60aeb3359ea94e7cedd6d3023f5bad600cd23bcea844d59` |
| independent size | **781,280** |
| equals `artifact_identity.sha256` | **yes** |

**Guard exercised.** This is the first run to exercise the receipt-derived
retention guard end-to-end: `receipt_sha256 == recomputed_sha256`, the consumer
binary is present at the hidden `lib/.libs/` path, and the independently
recomputed digest equals both the recorded digest and
`artifact_identity.sha256` (`7dfe9b54…ea844d59`).

**Naming precision (recorded, not a defect).** In this retention schema,
`receipt_sha256`/`recomputed_sha256` carry the **artifact digest named by the
receipt** (they equal `artifact_identity.sha256`), not the SHA-256 of the closure
JSON file itself. The closure receipt file
`closure/curl-split-debug-closure.json` has its own digest
`e5cf66987eaf95085ef2a6b3ab0b6eeba759e5393e24e1fd191206968c992bcf` at
**27,857,443** bytes. Both facts hold; the required equality
(`receipt_sha256 == recomputed_sha256`) and the independent re-hash agreement are
unaffected.

## F6. Disposition (curl, run `49053685252`)

- **curl: not graduated.** `verdict.safe_compatible` is **`false`**;
  `no_failing_exclusions` observed **16** of **2,510**. The population-wide
  invariant holds and the verdict is `ACCEPTED` (no refusal), but acceptance is
  not graduation.
- **Read-set trace is not a clean match.** Status is `TRACE_UNDECLARED_ROOT`
  (142 header opens under the install prefix that the 7-file read set does not
  declare); the 7 declared inputs did all match, `not_opened`/`missing` are 0.
  This is recorded as `TRACE_UNDECLARED_ROOT`, not upgraded to a pass.
- **Retention guard is proven** at run `49053685252` (§F5).
- Clearing the claim requires eliminating or correctly bounding the 16 remaining
  `RESID:libcrypto.so.3:*` unresolved-indirect-site failures; **`G23`
  reachability-completeness remains a named non-claim** (`completeness_proven:
  false`; `analysis-derivation-complete`, `whole-binary-call-graph-soundness`
  and `dynamic-indirect-call-trace` not established).

# Follow-up — OpenSSH closure run `49053682790` (source `5819ad05b`, ref `ci/final-ssh`)

Status: **adjudication record only. NOT a `SAFE_COMPATIBLE` graduation.** This is
the OpenSSH counterpart of the curl run `49053685252` above, at the same source
head (`5819ad05b`), and the second run to exercise the audit-hook read-set trace
and the receipt-derived retention guard. `verdict.state` = **`ACCEPTED`** but
`verdict.safe_compatible` = **`false`** (`no_failing_exclusions` observed
**16**). OpenSSH is **not** graduated.

- Date recorded: 2026-12-13.
- Adjudicating tree: `staging`, HEAD `fd0267b00` (clean at start).
- Run: `49053682790`, workflow `split-build`, head
  **`5819ad05bb8bb7336b751307ae9ff79833cd9377`**, ref `ci/final-ssh`,
  conclusion **success**.
- Receipt: `consumer-closure-49053682790/closure/openssh-split-debug-closure.json`
  (schema `openssl-rs/campaign/safe-c33/consumer-closure/v2`).
- Downloaded with `gh run download 49053682790 -D /var/tmp/fc-ssh`; digests
  recomputed by this adjudicator from the retained bytes with `sha256sum`.

## S1. Identity

`source_identity.repository_head` =
`5819ad05bb8bb7336b751307ae9ff79833cd9377`, branch `ci/final-ssh`.
`tracked_tree_dirty_build_relevant` = **false**
(`build_relevant_dirty_path_count` = 0); the 12 tracked-dirty paths are
`artifacts/phase2/*` outputs and `forensics/atlas/*` registers, not `src/`,
`Cargo.*`, `build.rs` or `build_evidence.py`.

Candidate `sha256` (from `candidate_identity`):

| field | digest |
|---|---|
| `libcrypto_so_3_sha256` (stripped) | `1a9ced35a3fb4de28df2554ace8e3352056935d8a972146d528d3970960b3fd8` |
| `libssl_so_3_sha256` (stripped) | `a97e1475f6c19728d895b0560674dc3e428cce143f9a2240a2bf2dd648fc2cf7` |
| `debug_file.sha256` (`libcrypto.so.3.debug`) | `20f7a98343a169f912a0a460fa5dcbe1dbf1910a5e85f771af561c6f970129de` |

`debug_file.gnu_build_id` = `c67933900360ecb3a923e2a411637dfd280a8cab`, equal
to `shipped_dso_gnu_build_id`; `candidate_is_stripped_same_link: true`,
`candidate_is_self_contained: false` (DWARF is the external sidecar).

Consumer binary (`artifact_identity`): path
`court/tmp/openssh-closure/closure-49053682790/install/bin/ssh`, `sha256` =
`97717cbf0f9b640612394fff986d22185491384e0ae9d701449c0c9b5a7bb166`, `DT_NEEDED`
`libcrypto.so.3`, `libz.so.1`, `libc.so.6`, `RUNPATH`
`/work/artifacts/phase2/install/lib`.

**Relationship to the CT record (corrected).** The CT certification (run
`49055469973`, tree `5819ad05b`) measured the release-profile DSO `ecc96ff1…`;
this closure subject is the **debug-split** artefact `1a9ced35…` (stripped
runtime DSO + external DWARF `20f7a983…`). Both are built from the same tree
`5819ad05b`; the different digests follow from the different build profiles, so
they are **expected**, not a binding gap. CT certifies the release-profile
binary; it is not a claim about this debug-split closure build. See §F1.

**Identity nuance (recorded).** `ledger_record.artifact_matches_this_build` =
**false**, `level` = `L4-linked`; `artifact_sha256_recorded` =
`45da459f72fafb25fb49d6d50406354d4baa54f2f18510ae9a560314a499b63a` refers to a
different candidate install, so this run does not re-establish L4/L7. The
admitted install digest is the freshness authority.

## S2. Population-wide counts and the invariant

`closure_discipline` (OpenSSH, run `49053682790`):

| field | value |
|---|---|
| `exclusion_population` | `streamed-population` |
| `population_covered` | **2,510** |
| `population_wide` | **true** |
| `exclusion_invariant_holds` | **true** |
| `exclusions_passing_total` | **2,453** |
| `exclusions_failing_total` | **16** |
| `exclusions_scoped_total` | **41** |
| `exclusion_rows` | **246** |
| `failing_ids_truncated` | **false** (full list of 16 present) |

**Invariant holds:** `2,453 (pass) + 16 (fail) + 41 (scoped) = 2,510` =
`population_covered`, and `exclusion_invariant_holds: true`.

Streamed categories: `unresolved-indirect-sites` rows **2,510** / passing
**2,453** / failing **16** / non_claim **41**;
`production-operation-exclusions` 5/5/0; `documented-enrolment-exclusions`
37/37/0; `indirect-target-drops` 0/0/0; `analysis-limit-omissions` 3 rows /
2 passing / 0 failing / non_claim 1 (`EX-OPENSSH-LIMIT-0003`, `LIMIT-0003`
declared non-claim).

First five failing ids (all `RESID:libcrypto.so.3:*`; full 16 in the receipt):

```
RESID:libcrypto.so.3:0x190aa0:0x191099
RESID:libcrypto.so.3:0x19fa20:0x19fccb
RESID:libcrypto.so.3:0x220250:0x220969
RESID:libcrypto.so.3:0x220250:0x220a44
RESID:libcrypto.so.3:0x274dd0:0x275328
```

## S3. Verdict and the five safe-compatible conditions

`verdict.state` = **`ACCEPTED`**; `verdict.safe_compatible` = **`false`**;
`verdict.reason` = `no refusal condition fired; safe-compatible conditions
failing: no_failing_exclusions; declared non-claims: LIMIT-0003`;
`verdict.safe_compatible_failing_conditions` = `["no_failing_exclusions"]`;
`verdict.material_non_claims` = `[]`.

| condition | `value` / `observed` |
|---|---|
| `no_refusals` | **true** / `0` |
| `no_blocked_or_unknown_obligations` | **true** / `{"BLOCKED":0,"UNKNOWN":0}` |
| `no_failing_exclusions` | **false** / **`16`** |
| `disposition_conflicts_not_enforced` | **true** / `false` |
| `build_relevant_tree_clean` | **true** / `false` (build-relevant tree not dirty) |

Production obligations: **5/5 `DISCHARGED`**, `BLOCKED` 0, `UNKNOWN` 0, all
`C_ABI_CONTRACT`; `reachable_files` **650**. `verdict.state` is `ACCEPTED`
because no *refusal* fired — **acceptance is not graduation**.

`precision.inlined_ranges.totals`: **402,776 / 402,776** inlined instances
attributed (0 unattributed), **293,159** ranges over **1,220** files, **82,962**
abstract subprograms; every `unattributed_breakdown` arm is `0`.

## S4. Read-set trace (audit hook — `read-set-trace.json`)

The closure receipt carries the trace inline at `precision.analysis_read_set`;
the sibling `closure/read-set-trace.json` is the detailed per-class capture:

| field | observed |
|---|---|
| `status` | **`TRACE_UNDECLARED_ROOT`** (not `TRACE_MATCHES`) |
| `trace_kind` | `python-audit-hook` (CPython 3.11.2) |
| `traced` | **true** |
| `declared_read_set_complete` | **true** |
| `matched` | **6 / 6** declared inputs |
| `missing_input` | `0` |
| `not_opened` | `0` |
| `out_of_scope` | **1,080** (interpreter/system) |
| `undeclared_root` | **143** |
| `write_only_skipped` | `1` |

The trace did **not** report `TRACE_MATCHES`: all 6 declared inputs were opened
(`matched 6/6`, `not_opened 0`, `missing 0`), but **143 undeclared opens** were
observed under the candidate install prefix (`/work/artifacts/phase2/install`),
which the 6-file `declared_inputs` list does not cover. The 143 split as:

- **142** OpenSSL headers, `include/openssl/*.h`, and
- **1** installed DSO, `lib/libssl.so.3` (opened during analysis but not in the
  declared read set).

This is a **declaration gap, not a safety finding** — the honest status is
`TRACE_UNDECLARED_ROOT`, so the read-set trace is **not** a clean match at this
run. (The curl run `49053685252` saw 142 header opens but not the
`libssl.so.3` open; this run's extra gap is that DSO.)

## S5. Retention proof (receipt-derived guard)

`consumer-closure-49053682790/closure/RETENTION-openssh-49053682790.json` exists
(schema `openssl-rs/closure-retention/v1`, `run_id` `49053682790`):

| field | value |
|---|---|
| `retained_in_artifact` | **true** |
| `receipt_path` | `court/closure/openssh-split-debug-closure.json` |
| `receipt_sha256` | `97717cbf0f9b640612394fff986d22185491384e0ae9d701449c0c9b5a7bb166` |
| `recomputed_sha256` | `97717cbf0f9b640612394fff986d22185491384e0ae9d701449c0c9b5a7bb166` |
| `receipt_sha256 == recomputed_sha256` | **yes** |
| artifact `sha256` / `size_bytes` | `97717cbf…5a7bb166` / **981,704** |
| `artifact_rel_in_checkout` | `court/tmp/openssh-closure/closure-49053682790/install/bin/ssh` |
| present in artifact at | `consumer-closure-49053682790/tmp/openssh-closure/closure-49053682790/install/bin/ssh` |
| **independent `sha256sum`** | `97717cbf0f9b640612394fff986d22185491384e0ae9d701449c0c9b5a7bb166` |
| independent size | **981,704** |
| equals `artifact_identity.sha256` | **yes** |

The consumer `ssh` binary is retained and independently re-hashes to `97717cbf…`,
equal to both the receipt-named digest and `artifact_identity.sha256`. As with
the curl receipt, `receipt_sha256`/`recomputed_sha256` carry the **artifact
digest named by the receipt** (they equal `artifact_identity.sha256`), not the
SHA-256 of the closure JSON file itself (that file is
`d5d4352039cd8db031dfb31464909373f78ca9673a93d5976e1fceaa95a7a780`, 27,628,875
bytes). The required equality and the independent re-hash agreement hold.

## S6. Disposition (OpenSSH, run `49053682790`)

- **OpenSSH: not graduated.** `verdict.safe_compatible` is **`false`**;
  `no_failing_exclusions` observed **16** of **2,510**. The population-wide
  invariant holds and the verdict is `ACCEPTED` (no refusal), but acceptance is
  not graduation. Ledger `DS-SAFECOMPAT-OPENSSH` stays **`PARTIAL`**.
- **Read-set trace is not a clean match.** Status is `TRACE_UNDECLARED_ROOT`
  (142 header opens plus the `libssl.so.3` DSO open, all under the declared
  install prefix, that the 6-file read set does not cover); the 6 declared
  inputs did all match, `not_opened`/`missing` are 0. Recorded honestly, not
  upgraded.
- **Retention guard is proven** at run `49053682790` (§S5).
- Clearing the claim requires eliminating or correctly bounding the 16 remaining
  `RESID:libcrypto.so.3:*` unresolved-indirect-site failures; **`G23`
  reachability-completeness remains a named non-claim** (`completeness_proven:
  false`).
- **CT profile note.** The CT PASS-WITH-SKIP is a release-profile result; the
  debug-split closure subject is a distinct artefact by construction (§S1, §F1).

---

Adjudicated by the evidence adjudicator from the retained `49053685252` (curl)
and `49053682790` (OpenSSH) artifacts; every digest in §F1/§F5 and §S1/§S5 was
recomputed from the downloaded bytes with `sha256sum`, not taken from a receipt
field. No Rust ran for this adjudication.
