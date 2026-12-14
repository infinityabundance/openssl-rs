# OpenSSH — claim impact of the declared non-claims

Status: **analysis record only.** It advances no `SAFE_COMPATIBLE` claim,
discharges no obligation by being written, and does not convert a declared
non-claim into a pass. The remaining failing exclusions stand.

- Date: 2026-12-12.
- Branch / HEAD at recording: `staging`, `82031234c`.
- Tool: `forensics/tools/closure_discipline.py` and
  `forensics/tools/consumer_closure.py`.

## 1. Derivation: a limitation appears once, as a named non-claim

`audit_receipt_dict` derives three disjoint accounts from the same rows:

| account | meaning |
|---|---|
| `exclusions_failing` / `failing_ids` | rows that fail the bar and are **not** explained by a declared non-claim |
| `exclusions_explained_by_declaration` `{count, ids}` | rows that fail the bar and **are** covered by a declared non-claim |
| `declared_non_claims` | the emitted declarations (id, statement, `claim_impact`, `falsifier`, `material_limit`, selector, bound row) |

The two failing accounts partition the failing rows. `_partition_failing`
refuses with `ClosureDisciplineError` if a failing row is in both accounts, in
neither, or if a row id is duplicated; the document builder repeats the partition
check across consumers. A row covered by a declared non-claim is therefore never
counted again as a failing exclusion. Both counts are reported: every closure
receipt written by `closure_discipline_section` carries `exclusions_failing` and
`exclusions_explained_by_declaration` (`count` + `ids`), including a zero count.
The frozen historical documents omit an empty explained account, exactly as they
already omit an empty `declared_non_claims`.

Matching is on **observed evidence**, never on a row ordinal: an analysis limit
by its `limit_kind` (`residual-may-bound`), and a residual field by the offset
observed in the candidate DSO (`0x50`). A receipt that already recorded a
declaration is explained on re-audit by resolving its id back to the registry's
selector; the recorded `row_id` is not trusted, and `emit_declarations=False`
does not rewrite the receipt. A recorded declaration that stops matching the
observed evidence explains nothing and its row is counted failing.

## 2. `LIMIT-0003` — the residual may-bound

- **Observed evidence:** category `analysis-limit-omissions`, `limit_kind`
  `residual-may-bound`. Selector `{"kind": "analysis", "limit_kind":
  "residual-may-bound"}`.
- **Exact claim it limits:** that the residual reachable-target enumeration is a
  completeness proof. The bound is a may-bound.
- **`claim_impact` (what a consumer may NOT conclude):** an over-approximation
  admits more targets and cannot remove a reachable one, so it cannot hide
  reachable code; a consumer may not conclude that the enumeration is complete.
- **`falsifier`:** a reachable function found with no materialised-address
  source admitted by the bound.
- **`material_limit`:** `false`. The over-approximation can only add targets, so
  it does not narrow the safety claim (no reachable target is admitted away); it
  narrows only a completeness claim, which is not the `SAFE_COMPATIBLE` safety
  claim.

## 3. `RESID-0114` — the application-supplied `closefn`

- **Observed evidence:** category `unresolved-indirect-sites`, site class
  `materialised` (`reg-top`), field offset **`0x50`** observed in the candidate
  DSO (`OsslStoreLoader::closefn`). Selector `{"kind": "residual", "field":
  "closefn"}`; it fires only when the offset is observed as `0x50`, never for
  `0xb8` or any other offset.
- **Exact claim it limits:** that every indirect call target in the candidate
  image is resolved or bounded. The callback target set is supplied by the
  application, not by the image.
- **`claim_impact` (what a consumer may NOT conclude):** the callback is an
  external trust boundary supplied by the application through the public
  `OSS_STORE_LOADER_set_close`; the claim asserts the boundary is identified and
  documented, not that its target set is closed.
- **`falsifier`:** an in-image writer of offset `0x50` that the analysis missed.
- **`material_limit`:** `false`, for this claim as stated. A consumer that needs
  closure of the application-supplied callback target set is asking for a
  different claim; that is outside this declaration, and must not be inferred
  from a `SAFE_COMPATIBLE` verdict.

## 4. Admission is not weakened

`safe_compatible` is still the conjunction of the five recorded conditions.
`no_failing_exclusions` now requires **both** `exclusions_failing == 0` **and**
no emitted non-claim whose `material_limit` is true. A material declaration
therefore keeps the condition false even when no row is counted failing: naming
a limitation does not discharge it. A declared non-claim is a **named
limitation, not a pass**; it is written to `verdict.declared_non_claims`, named
in `verdict.reason`, and must appear in any graduation report. Both registry
entries are `material_limit=false` for the reasons above; a future declaration
that narrows the claim must set the flag and will block graduation.

## 5. The honest graduation sentence

The graduation sentence must carry the declarations:

> **SAFE_COMPATIBLE for OpenSSH at `<source commit / libcrypto / libssl / analysed
> ssh identity>`, with these named non-claims: `LIMIT-0003` (the residual bound is
> a may-bound, not a completeness proof) and `RESID-0114` (`OsslStoreLoader::closefn`
> at observed offset `0x50` is an application-supplied external boundary whose
> target set is not claimed closed).**

Graduation **with** these named non-claims is honest: the limitation is stated,
scoped and falsifiable. Graduation that drops them, or that reports the failing
accounts without them, is not honest. This document claims no such graduation
at any identity.

## 6. Tests changed, and why

- `test_a_valid_non_claim_is_emitted_once_and_not_counted` — now also asserts
  `exclusions_explained_by_declaration == {"count": 1, "ids": [...]}`. The old
  assertion only checked that the row was not failing; the new derivation must
  show where it went.
- `test_the_closefn_field_is_declared_and_not_counted` — now asserts the
  explained id as well as `exclusions_failing == 0`.
- New `test_a_recorded_declaration_explains_its_row_on_a_later_audit` — a
  historical audit of a receipt that recorded `LIMIT-0003` reports it once as
  explained, not as failing, and does not rewrite `verdict`.
- New `test_a_recorded_declaration_does_not_explain_a_different_observation` —
  the same receipt, re-audited with offset `0xb8` observed, counts the row
  failing despite its recorded `row_id`.
- New `FailingRowPartitionControls` — the partition splits correctly, a
  duplicate failing id is refused, and a `non_claim` without the `NON_CLAIM`
  disposition is refused.
- New `test_a_material_non_claim_keeps_no_failing_exclusions_false` and
  `test_a_non_material_non_claim_does_not_block_graduation`.
- The historical ETP-T10 documents omit an **empty** explained account (as they
  already omit an empty `declared_non_claims`), so frozen evidence stays
  byte-identical; the closure receipt always carries
  `exclusions_explained_by_declaration`, including a zero count. The
  determinism control (`test_committed_evidence_matches_a_fresh_build`) passes
  without regenerating `evidence/etp-t10/EXCLUSIONS.json`.

## 7. Validation actually run

- `free -g`: `available` **34 GiB** before each command.
- Every Python invocation: `systemd-run --user --scope -p MemoryMax=6G
  -p MemorySwapMax=0 --`, `TMPDIR=/var/tmp`.
- `python3 -m unittest forensics.tools.tests.test_closure_discipline`:
  **130 tests, OK**, plus the in-module self-test: `7 control groups passed`.
- `python3 -m unittest forensics.tools.tests.test_etp_claims
  forensics.tools.tests.test_frc_consumer`: **99 tests, OK**.
- Retained receipt
  `/var/tmp/prev-closure/consumer-closure-48941130828/closure/openssh-split-debug-closure.json`:
  stored `exclusions_failing` was **2** with `LIMIT-0003` recorded as a declared
  non-claim and stored failing ids `[EX-OPENSSH-LIMIT-0001,
  EX-OPENSSH-LIMIT-0004]`. Re-auditing under the new derivation reports
  `exclusions_explained_by_declaration = {"count": 1, "ids":
  ["EX-OPENSSH-LIMIT-0003"]}` and `exclusions_failing = 7` with failing ids
  `[EX-OPENSSH-PROD-0001..0005, EX-OPENSSH-LIMIT-0001, EX-OPENSSH-LIMIT-0004]`.
  The declaration derivation is confirmed; the absolute count is **not**
  comparable to the stored 2 because this host has no candidate install for the
  receipt (`candidate_install: None`, install prefix `artifacts/phase2/install`),
  so five production rows fail re-audit for lack of their checkable inputs. That
  difference is an environment/identity difference, not the declared-non-claim
  derivation.

## 8. What this does not establish

- No `SAFE_COMPATIBLE` graduation, at any identity.
- No re-run of the closure engine; the retained receipt is re-audited, not
  rebuilt, and its five production rows are unresolved at re-audit.
- The two declarations are scoped to one limit kind and one observed offset in
  one candidate DSO; neither covers another limit, another offset, or another
  binary.
- No safety, cryptographic or constant-time result.
