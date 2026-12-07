# Claims without an observation at HEAD

**Source identity:** `staging` at `afdf9a227` (`tools: stream the currency check, 4.08 GB to 256 MiB`), working tree clean.
**Instrument:** `python3 forensics/tools/evidence_graph.py --claims-at-head` (Python only; no build, no court).
**Question answered:** not "which records are red", but **which asserted claims have no observation at HEAD**.

A record is counted as having **no observation at HEAD** when it embeds at
least one `{path, sha256}` pair and **none** of those pairs matches the working
tree. This is narrower than "embeds no digests": a record can carry a perfectly
good observation of an older identity and still have no observation at HEAD.
`evidence/a9/STATEMENTS/a1-sarif.json`, for example, embeds the digest of the
SARIF it attests; that digest is simply not the SARIF at HEAD.

## 1. Summary

| Classification | Records |
|---|---:|
| Fully current (every embedded digest matches HEAD) | 76 |
| Partly stale (some match, some do not) | 192 |
| No observation at HEAD (none match) | 169 |
| Name at least one unresolvable path | 284 |
| Embed no `{path, sha256}` pairs at all | 854 |
| **Embedded digests, total** | **437** |

The rows are not a partition. The 284 records that name an unresolvable path
overlap the current/stale/no-observation sets; they are counted by the presence
of an unresolvable reference, not by observation state. 437 + 854 = 1,291
records, the full corpus.

## 2. No observation at HEAD, grouped by evidence family

`H` = historical by design, `N` = needs a new observation, `U` = undecided.
The class is a statement about the **claim the record carries**, not about the
record's age: a snapshot of batch `b59` is historical even though the closure it
describes may still be relied on today.

| Family | Count | Representative paths | Class |
|---|---:|---|---|
| `closure` | 50 | `evidence/closure-curl-049.json`; `evidence/closure-ssh-0046.json`; `evidence/closure-ssh-0046h.json` | H |
| `inventory` | 42 | `evidence/inventory-sshd-b50-baseline.json`; `evidence/inventory-sshd-b50.json`; `evidence/inventory-sshd-b51-applied.json` | H |
| `frc3` | 23 | `evidence/frc3/ADJUDICATION-1d3aac93.json`; `evidence/frc3/classification-declass.json`; `evidence/frc3/classification-designB1.json` | H |
| `frc4` | 15 | `evidence/frc4/CANDIDATE-1d3aac93.json`; `evidence/frc4/CANDIDATE-2d546e10.json`; `evidence/frc4/CANDIDATE-44ed26db.json` | H |
| `b79` | 4 | `evidence/b79-l7-replay.json`; `evidence/b79-review-x509-batch1.json`; `evidence/b79-review-x509-batch2.json` | H |
| `frc` | 4 | `evidence/frc/FRC10-EXTENTS.json`; `evidence/frc/closure-reeval/ABI-DIFF.json`; `evidence/frc/closure-reeval/CALL-SITES-642d3e74.json` | H |
| `b4` | 3 | `evidence/b4/BUNDLE/MANIFEST.json`; `evidence/b4/CLASSIFICATION.json`; `evidence/b4/PUBLICATION.json` | N |
| `b85` | 3 | `evidence/b85-adjudication.json`; `evidence/b85-l7-replay.json`; `evidence/b85-review-rebind.json` | H |
| `a9` | 2 | `evidence/a9/STATEMENTS/a1-sarif.json`; `evidence/a9/STATEMENTS/a5-admission.json` | N |
| `b6` | 2 | `evidence/b6/ARCHIVE.json`; `evidence/b6/ARCHIVE/MANIFEST.json` | H |
| `b78` | 2 | `evidence/b78-instrument-reconciliation.json`; `evidence/b78-l7-replay.json` | H |
| `b84` | 2 | `evidence/b84-adjudication.json`; `evidence/b84-l7-replay.json` | H |
| `frc6` | 2 | `evidence/frc6/WITNESSES-836b3675.json`; `evidence/frc6/WITNESSES.json` | H |
| `SAFE-COMPATIBLE` | 1 | `evidence/SAFE-COMPATIBLE-openssh-b85c.json` | H |
| `a4` | 1 | `evidence/a4/INSTANCES.json` | H |
| `a8` | 1 | `evidence/a8/PLAN.json` | N |
| `b80` | 1 | `evidence/b80-l7-replay.json` | H |
| `b81` | 1 | `evidence/b81-l7-replay.json` | H |
| `b82` | 1 | `evidence/b82-l7-replay.json` | H |
| `b83` | 1 | `evidence/b83-l7-replay.json` | H |
| `element7` | 1 | `evidence/element7-curl-049-triage.json` | H |
| `etp-t11` | 1 | `evidence/etp-t11/CACHE.json` | H |
| `etp0` | 1 | `evidence/etp0/CLAIMS.json` | H |
| `etp4` | 1 | `evidence/etp4/results.json` | H |
| `etp5` | 1 | `evidence/etp5/REFUSALS.json` | H |
| `frc5` | 1 | `evidence/frc5/CALL-SITES.json` | H |
| `l7` | 1 | `evidence/l7-replay-049.json` | H |
| `performance-frontier` | 1 | `evidence/performance-frontier/campaigns/PFP-54/raw/correspondence.json` | H |

**Subtotal:** 163 H, 6 N (`b4` 3, `a9` 2, `a8` 1), 0 U.

## 3. Partly stale, grouped by evidence family

"Moved" is the upstream artifact whose digest no longer matches, read from the
stale `{path, sha256}` pairs. Categories are `SARIF`, `A5 admission`,
`SAFETY-SITES`, `tool`, `upstream evidence`, `source`, `built binary`,
`docs/config`, `closure/ledger`, and `other`.

| Family | Count | Moved artifact (top) | Representative paths | Class |
|---|---:|---|---|---|
| `closure` | 61 | tool `forensics/tools/consumer_closure.py` (61) | `evidence/closure-ssh-b59.json`; `evidence/closure-ssh-b60.json`; `evidence/closure-ssh-b61-tool6006c893.json` | H |
| `performance-frontier` | 22 | tool `courts/performance-frontier/baseline/analyse_bench_api.py` (16); 5 `other`; 2 upstream | `evidence/performance-frontier/admission/ARMS.json`; `.../PFP-0-refreeze-2e9c4c5cf/build-identity.json`; `.../results.json` | H (21) / N (1: `admission/ARMS.json`) |
| `etp5` | 12 | `forensics/authorities/AUTHORITIES.json` (12) | `evidence/etp5/probes/p1-openssh-graduation-promotion.json`; `p2-openssh-two-records.json`; `p3-counter-single-source.json` | H |
| `sshd` | 10 | tool `forensics/tools/consumer_closure.py` (10) | `evidence/sshd-artifact-ledger-b76-rebind.json`; `b78-rebind.json`; `b79-rebind.json` | H |
| `ssh` | 9 | tool `forensics/tools/consumer_closure.py` (9) | `evidence/ssh-artifact-ledger-b78-rebind.json`; `b79-rebind.json`; `b80-rebind.json` | H |
| `frc4` | 6 | tool `forensics/tools/phase2_shell.py` (5); source `Cargo.lock` | `evidence/frc4/BUILD-INPUTS-2d546e10.json`; `BUILD-INPUTS-eea6f810.json`; `CANDIDATE-2ec587d7.json` | H |
| `a15` | 5 | upstream `evidence/etp/claims.json` (5) | `evidence/a15/APPROVALS.json`; `CONTROLS.json`; `DOMAINS.json` | N |
| `b6` | 4 | upstream `evidence/a11/RECEIPT.md` (4); `a16/RECEIPT.md`; `etp/claims.json` | `evidence/b6/ARCHIVE/members/state/current-state-21.json`; `...-22.json`; `CONTROLS.json` | H |
| `frc3` | 4 | source `src/ec/ecdsa_ossl.rs` (4); `bn/rand.rs`; built binary | `evidence/frc3/dso/MANIFEST.json`; `.../build-inputs-release.generated.json`; `.../impl-surface.generated.json` | H |
| `a16` | 3 | upstream `evidence/a16/CONTROLS.json` (13); `INVENTORY.json`; `PROFILE.json` | `evidence/a16/CONTROLS.json`; `INVENTORY.json`; `PROFILE.json` | N |
| `a27` | 3 | tool `forensics/tools/vertical_slice.py` (3); SARIF | `evidence/a27/CONTROLS.json`; `SLICE.json`; `STOPS.json` | N |
| `a7` | 3 | SARIF `evidence/a1/SARIF.json` (3); A5 admission; SAFETY-SITES | `evidence/a7/BASELINES.json`; `CONTROLS.json`; `DELTA.json` | N |
| `b84` | 3 | tool `forensics/tools/consumer_closure.py` (2) | `evidence/b84-l4-binding.json`; `b84-review-rebind.json`; `b84-safety-argument.json` | H |
| `build-window-2026-12-02` | 3 | tool `forensics/tools/phase2_shell.py` (1) | `evidence/build-window-2026-12-02/CANDIDATE-aa4f64f9.json`; `gate-out/callback-gate-report.json`; `callback-registration-manifest.json` | H |
| `a19` | 2 | upstream `evidence/a11/RECEIPT.md` (2); `a11/SCAN.json`; `a16/INVENTORY.json` | `evidence/a19/EVENTS.json`; `STATUS.json` | N |
| `a2` | 2 | SARIF `evidence/a1/SARIF.json` (2); built binary; tool | `evidence/a2/PRESERVATION.json`; `RECONCILIATION.json` | N |
| `a21` | 2 | upstream `evidence/a15/EVALUATION.json` (2); `a17/STATUS.json`; A5 admission | `evidence/a21/RECONSTRUCTION.json`; `SUMMARY.json` | N |
| `b75` | 2 | tool `forensics/tools/consumer_closure.py` (2) | `evidence/b75-ocsp-readjudication.json`; `b75-sshd-readjudication.json` | H |
| `b83` | 2 | tool `forensics/tools/consumer_closure.py` (1) | `evidence/b83-review-rebind.json`; `b83-safety-argument.json` | H |
| `candidate` | 2 | tool `forensics/tools/phase2_shell.py` (2) | `evidence/candidate/7f8821ce/CANDIDATE-7f8821ce.json`; `8f61f271/CANDIDATE-8f61f271.json` | H |
| `etp-t13` | 2 | tool `forensics/tools/etp6_verify.py` (1); upstream | `evidence/etp-t13/ARCHIVAL.json`; `FORMATS.json` | H |
| `etp-t15` | 2 | docs `docs/ETP-TODO.md` (3); built binary; tool | `evidence/etp-t15/history/TRACEABILITY.before-reconciliation.json`; `claims.before-reconciliation.json` | H |
| `frc` | 2 | tool `evidence/frc/build_evidence.py` (1) | `evidence/frc/PACKAGE.json`; `closure-reeval/CONSUMER-CLOSURE-NOTRUN.json` | H (1) / N (1: `PACKAGE.json`) |
| `FREEZE` | 1 | built binary `artifacts/phase2/install/bin/openssl`; `libcrypto.a`; `libcrypto.so.3` | `evidence/FREEZE-b85c.json` | H |
| `a1` | 1 | SAFETY-SITES `evidence/etp-t4/SAFETY-SITES.json` (1) | `evidence/a1/SARIF.json` | N |
| `a11` | 1 | upstream `evidence/a16/CONTROLS.json` (1); A5 admission; SAFETY-SITES | `evidence/a11/SCAN.json` | N |
| `a12` | 1 | none stale; unresolved paths only | `evidence/a12/VERIFICATION.json` | N |
| `a13` | 1 | source `Cargo.lock` (1); built binary; SARIF | `evidence/a13/ARTEFACT.json` | N |
| `a24` | 1 | docs `README.md` (1) | `evidence/a24/PACKAGE/PACKAGE-MANIFEST.json` | H |
| `a3` | 1 | SARIF `evidence/a1/SARIF.json` (1) | `evidence/a3/MIGRATION.json` | N |
| `a8` | 1 | SARIF `evidence/a1/SARIF.json` (1) | `evidence/a8/MANIFEST.json` | H |
| `a9` | 1 | upstream; SARIF; A5 admission | `evidence/a9/STATEMENTS.json` | N |
| `b1` | 1 | none stale; unresolved paths only | `evidence/b1/FIXTURE.json` | H |
| `b78` | 1 | closure/ledger `evidence/ssh-artifact-ledger-b78-rebind.json`; tool | `evidence/b78-assurance-adjudication.json` | H |
| `b79` | 1 | none stale; unresolved paths only | `evidence/b79-safety-argument.json` | H |
| `b80` | 1 | none stale; unresolved paths only | `evidence/b80-safety-argument.json` | H |
| `b81` | 1 | tool `forensics/tools/consumer_closure.py` (1) | `evidence/b81-safety-argument.json` | H |
| `b82` | 1 | tool `forensics/tools/consumer_closure.py` (1) | `evidence/b82-safety-argument.json` | H |
| `b85` | 1 | tool `forensics/tools/consumer_closure.py` (1) | `evidence/b85-safety-argument.json` | H |
| `b85c` | 1 | tool `forensics/tools/consumer_closure.py` (1) | `evidence/b85c-safety-argument.json` | H |
| `baseline` | 1 | built binary `artifacts/phase2/install/lib/libcrypto.so.3`; `libssl.so.3` | `evidence/baseline-20261120.json` | H |
| `etp` | 1 | upstream; built binary; tool | `evidence/etp/claims.json` | N |
| `etp-controls` | 1 | docs `docs/ETP-TODO.md` (2); source; tool | `evidence/etp-controls/history/TRACEABILITY-superseded-t4-07b776d68.json` | H |
| `etp-t1` | 1 | docs `docs/ETP-TODO.md` (2); campaign status; tool | `evidence/etp-t1/TRACEABILITY.json` | N |
| `etp-t10` | 1 | upstream `evidence/SAFE-COMPATIBLE-openssh-b85c.json`; `closure-curl-049.json`; claims | `evidence/etp-t10/AGGREGATES.json` | N |
| `etp-t12` | 1 | tool (7); upstream (5); source `Cargo.lock` | `evidence/etp-t12/RUN.json` | H |
| `etp-t9` | 1 | built binary `artifacts/phase17/COURTS.json`; tool; upstream | `evidence/etp-t9/DEPENDENCIES.json` | N |
| `etp6` | 1 | source `AGENTS.md`; `Cargo.lock`; `Cargo.toml` | `evidence/etp6/MANIFEST.json` | H |
| `timing` | 1 | built binary `artifacts/phase2/install/lib/libcrypto.so.3` | `evidence/timing-bn-findings.json` | H |

**Subtotal:** 160 H, 32 N, 0 U.

## 4. Unresolvable paths

284 records name at least one path that does not exist at HEAD. By **occurrence**,
the top five prefixes are all ephemeral experiment roots:

| Prefix | References | Records | Kind |
|---|---:|---:|---|
| `subject/` | 1,087 | 1 | ephemeral experiment root |
| `current/` | 626 | 1 | ephemeral experiment root |
| `court/` | 594 | 246 | ephemeral experiment root |
| `bridge/` | 526 | 1 | ephemeral experiment root |
| `paired-main/` | 201 | 1 | ephemeral experiment root |

`court/` is the only one that is broad: it accounts for 246 of the 284 records.
The other four are concentrated in a single large benchmark/timing record each.
The same category continues below the top five (`current-v2/` 140,
`paired-cpu12/` 81, `bridge-v2-cpu12/` 80, `current-v2-cpu12/` 80,
`callgrind/` 76, `registry/` 62).

A small residue is **genuinely missing**, not an ephemeral root:

- `target/` (14 records) — build outputs, never tracked.
- `members/` (5 records) — member paths relative to an archive root, not repo paths.
- `verify.sh` (5 records) and `verify.py` (4) — scripts not present at those paths.
- `src/runtime/bio/owned.rs`, `owned_ctx_model.rs`, `sys.rs` (4 records) — removed or renamed; `git log` shows `owned.rs` last touched at `dd492ad3e`.
- a handful of symbol-like or environment-like strings (`.text`, `<env:OPENSSL_RS_*>`).

Ephemeral paths cannot be reconstructed from git. An observation whose only
subject is `court/...` is therefore **unverifiable at HEAD by construction**, not
merely stale; it should be recorded as such, never as a pass.

## 5. Three-class split

| Class | No observation | Partly stale | Total |
|---|---:|---:|---:|
| **Historical by design** | 163 | 160 | **323** |
| **Needs a new observation** | 6 | 32 | **38** |
| **Undecided** | 0 | 0 | **0** |
| **Total** | **169** | **192** | **361** |

**Historical by design — 323.** Candidate, batch, campaign and closure
snapshots that declare the identity they observed (`source_head`, `baseCommit`,
`repository_head`, `candidate.commit`, or a candidate hash in the filename).
They are retained; regenerating one would assert a measurement at an identity
where it was not taken. This includes all 50 `closure` and 42 `inventory`
no-observations, the `frc*` candidate families, `b75`–`b85`, `candidate/`,
`build-window-*`, the performance-frontier campaign records, `b6` archive,
`baseline`, `timing`, `FREEZE`, `SAFE-COMPATIBLE`, `a4/INSTANCES.json`, and the
`etp-t15`/`etp-controls` history records.

**Needs a new observation — 38.** Derived or attestation records whose claim is
meant to describe the current tree, and which therefore need a record emitted at
HEAD (or an explicit "unmeasured" qualification). The largest are A15 (5), A16
(3), A27 (3), A7 (3), A19 (2), A2 (2), A21 (2), and the A1/A9/A11/A12/A13/A3
singletons; plus `evidence/etp/claims.json`, ETP-T1 traceability, ETP-T9
dependencies and ETP-T10 aggregates, and the three `b4` bundle records. Two live
views join them: `evidence/performance-frontier/admission/ARMS.json` and
`evidence/frc/PACKAGE.json`. Several are the identity-stale producers already
named in `EVIDENCE-REBASE-DECISION`
(A12 `BASE_COMMIT=1d571da35`, A21 `ad49d33f2`, B4 `dc5855733`) whose base must be
settled before re-emission is honest.

**Undecided — 0.** All three were settled on 2026-12-06 at HEAD `e161b45b3` by
reading each record with its producer (Python and git only; nothing compiled).

- `evidence/a4/INSTANCES.json` is a **frozen batch observation**. Its producer
  `evidence/a4/build_instances.py` hashes the working tree at generation
  (`SHA = {relpath: _sha256(relpath) ...}`), and all five recorded source
  digests match commit `5f868b04f` exactly; the artefact digest is
  `fd25cc9e…`, and the A4 receipt records that regeneration at `5f868b04f`
  reproduces the current SHA-256 `4887d605…`. `nonClaims` states the
  observations are "bound to the named artefact digest and ... re-checked only
  where that artefact exists". It needs `generated_at = 5f868b04f`; the same
  commit is its `observed_at`.
- `evidence/performance-frontier/admission/ARMS.json` is a **live register**.
  `performance_admission.py` reads it as `DEFAULT_REGISTER` and refuses a
  measurement reused at a different identity; each arm carries its own
  `candidate.source_commit`, so no single `observed_at` describes the file. It
  needs a file-level `generated_at` (the clean tree it was assembled at); each
  arm's `source_commit` is already that arm's `observed_at`.
- `evidence/frc/PACKAGE.json` is a **live content index**. `frc_package.py`
  `--write` overwrites it from `_collect(root)`, and `--check` recomputes the
  same collection and raises `PKG_DRIFT` on any added, removed or changed file.
  It needs `generated_at` = the clean tree from which its 1,873 files were
  collected. Whether it is intended as a certificate or a cache is a human
  policy question, but the producer's drift check settles its current mechanism
  as a cache.

The classes are a judgment about **claim intent**, which the digest mismatch
cannot supply. The digest only proves that an upstream artifact moved. In
particular, a historical record can carry a claim that is still asserted at HEAD;
that claim then needs a **new** observation in addition, but the old record is
not rewritten.

## 6. What a migration to immutable records would do

- **Historical by design (323).** Nothing is rewritten. Each record keeps its
  existing observation, is labelled `observed_at` (or `generated_at` where that
  is the true meaning), and is indexed as historical. If its claim is still
  asserted at the selected identity, a **new** record is added; the old one is
  not invalidated and its evidence is not reused for the new identity.
- **Needs a new observation (38).** Migration cannot fill the gap: these need a
  measurement, or an explicit decline/qualification in the manifest. The
  terminating unit is the ordered re-emission chain already recorded in
  `EVIDENCE-REBASE-DECISION` (SAFETY-SITES → A5 → A1 SARIF → A9 statements →
  A12/A13/A2/A8/A11 → A20 → A21 → A27 → B4), not 38 independent repairs. The
  producers with hardcoded or absent identities (A12, A20, A21, B4) must settle
  `observed_at` vs `generated_at` first.
- **Undecided (0).** No record remains in this class; the three were settled
  above. `ARMS.json` and `PACKAGE.json` are live views and re-emit at HEAD;
  `a4/INSTANCES.json` is retained at `5f868b04f`.

What remains genuinely unresolved after migration:

1. **Whether a historical claim is still asserted.** The record does not say.
   Migration preserves history but does not identify which historical claims the
   project currently stands behind.
2. **Ephemeral subjects.** `court/`, `subject/`, `current/`, `bridge/` and
   `paired-main/` observations cannot be verified from git at any identity.
   They are permanently unverifiable, not temporarily stale.
3. **Cycles.** The ETP and b85c content cycles mean no unconditional topological
   re-emission order exists while they stand.
4. **Gate semantics.** Whether currency is a merge gate or an informational
   report is still a human decision (`EVIDENCE-MODEL.md` §7).

## 7. Reproduce

```
python3 forensics/tools/evidence_graph.py --claims-at-head
```

No record was modified to produce this inventory; nothing was compiled.
