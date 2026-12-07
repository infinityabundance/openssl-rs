# Evidence-migration pre-flight — analysis only

**Status:** analysis-only report. It records a pre-flight, four identity
verdicts and two cycle-break proposals. **No evidence record was created,
edited, re-emitted or deleted. No commit, branch, stash, rebase, push, cargo,
rustc, docker or court command was run.** All measurements below are read-only
Python and `git` over the tracked tree.

- Repository: `/home/user/openssl-rs`, branch `staging`, HEAD `d9025dfeb`.
- Admission: `free -g` → `available` = **31 GiB** (≥ 8; no driver run needed a
  build, and none was attempted).
- Working tree at the end of the pass: `git status --porcelain` → 0 lines.

---

## 1. Dry-run / pre-flight result

**Safe dry-run exists and was run** (bounded at `timeout 180`):

```
python3 forensics/tools/freeze_all.py --dry-run --commit HEAD   # exit 0
```

`--dry-run` returns at `freeze_all.py:544-553`, **before** the identity refusal
(`:557-558`), the dirty-tree check (`:560-570`) and every write. It ran the plan
printer and the pin comparison only. Output is in `/tmp/freeze_dryrun.txt`
(outside the repo); `git status --porcelain` remained empty afterwards.

### What the pre-flight reports

The dry-run prints the 17-step plan (`A15, A17, A5, B2, A19, A22, A26, B8,
FRC, A9, CBOM, UNSAFE, TRACE, A16, A11, A13, RENDER`) and the pinned-identity
table. At `--commit HEAD` (`d9025dfeb`):

| generator | pinned base | status |
|---|---|---|
| A15 | `b099cd599…` | **MISMATCH** |
| A17 | `731b066e2…` | **MISMATCH** |
| B2 | `ebc539869…` | **MISMATCH** |
| A19 | `f45cacbd2…` | **MISMATCH** |
| B8 | `2ed2cd79f…` | **MISMATCH** |
| A16 | `e946294ff…` | **MISMATCH** |
| A11 | `ceef3c6f3…` | **MISMATCH** |
| A13 | `6b33f1caa…` | **MISMATCH** |
| A5, A22, A26, CBOM, UNSAFE, TRACE, RENDER | — | NO-PIN |
| FRC, A9 | — | SKIP-DECISION (D-1, D-6) |

The dry-run itself does **not** refuse; it exits 0 and writes nothing. A **write
pass** at this commit without `--allow-rebase` would refuse, per
`_identity_refusal` (`freeze_all.py:409-428`), with:

```
freeze_all: REFUSED: --commit disagrees with the base commit a generator pins; no record was written.
  <generator>: requested d9025dfeb… != pinned <pinned> (<origin>)
freeze_all: a base-commit rebase changes the identity the record describes; it is a decision, not a convenience. Pass --allow-rebase to record it explicitly for review.
```

**Records implicated by the refusal:** A15, A17, B2, A19, B8, A16, A11, A13.
`--allow-rebase` was **not** run: although the dry-run branch is write-free, the
flag's documented behaviour is to authorise a write pass that records the rebase
and then rewrites records. We did not need it to obtain the pre-flight result.

### Two order/coverage findings from the plan output

1. **The four identity-stale producers are not in the driver at all.**
   `GENERATORS` (`freeze_all.py:107-…`) contains no `A12`, `A20`, `A21` or `B4`
   step, although `evidence/{a12,a20,a21,b4}/build_evidence.py` all exist. The
   plan can therefore not re-emit the canonical chain by itself.
2. **The driver order diverges from the canonical chain.** The canonical
   terminating unit is `SAFETY-SITES → A5 → A1/SARIF → A9 → A12/A13/A2/A8/A11 →
   A20 → A21 → A27 → B4` (`docs/RE-FREEZE-PLAN.md:845-848`). The driver emits
   **A5 at step 3** but regenerates the upstream `SAFETY-SITES` only at step 12
   (`UNSAFE`) and `TRACEABILITY` at step 13. Six in-tree producers in the chain
   (`A8`, `A12`, `A20`, `A21`, `A27`, `B4`) have no driver step; `A1` and `A2`
   have no `build_evidence.py` under `evidence/`.

---

## 2. Four identity verdicts

Decision rule used, per the brief: a declared base is an **observation identity**
iff the record's measured values match the tracked tree at that commit; otherwise
it is a **pre-work marker**, and the fix is **NO_OBSERVATION** (do not stamp it
`observed_at`). Evidence below is `git cat-file -e <base>:<path>`,
`git show <base>:<path> | sha256sum`, and an exhaustive search over the commits
that touch the measured paths for a tree satisfying *all* declared digests.

### A12 — `evidence/a12/VERIFICATION.json`; producer `evidence/a12/build_evidence.py` (`BASE_COMMIT="1d571da35"`)

- Recorded `sourceIdentity.baseCommit = 1d571da35`.
- At `1d571da35`: the 12 subject digests (A10 envelopes, A9 statements,
  A1/A5/A7/A8 artefacts) **all match**; but
  `git cat-file -e 1d571da35:forensics/tools/independent_verify.py` → **absent**
  and `1d571da35:evidence/a12/TRUST-ROOTS.json` → **absent** (both match HEAD).
- `evidence/a1/SARIF.json` and `evidence/a5/ADMISSION.json` match
  `1d571da35` (`5c0cfee625…`, `d4871ec97a…`) but **not** HEAD
  (`9373750f69…`, `333141b261…`).
- The **only** commit satisfying *all 14* declared digests (tool, inventory and
  12 subjects) is `eeb8b96d82…` — the A12 commit itself. At that commit the 12
  subjects are the same bytes as at `1d571da35`.
- `1d571da35` is **not an ancestor** of `eeb8b96d` (merge-base `6eb619dfb6`);
  its subject bytes merely coincide.

**Verdict: pre-work marker.** The record's own tool and inventory did not exist
at `1d571da35`; the declared byte set was produced at `eeb8b96d`. **Fix:
NO_OBSERVATION at `1d571da35`; add `generated_at = eeb8b96d`.** A new
observation is still required if the A12 claim is asserted at HEAD.

### A20 — `evidence/a20/DECISION.json` / `POLICY-PIN.json`; producer `evidence/a20/build_evidence.py` (`BASE_COMMIT="a1c3fa61b4c2…"`)

- Recorded `candidate.commit = a1c3fa61b4c2…`.
- All **8/8** obligation `recordSha256` values match the tree at
  `a1c3fa61b4c2…`; **5/8** match HEAD (`a5`, `a15`, `a17` have moved).
- `a1c3fa61b4c2…` is the unique commit satisfying all 8.
- The producer's `resolve_candidate` reads content through
  `filesystem_reader(REPO)` (working tree), but every recorded digest pins the
  observation to `a1c3fa61b4c2…`.

**Verdict: observation identity.** **Fix: preserve `observed_at =
a1c3fa61b4c2…`, add `generated_at`** (the clean tree the record bytes were
emitted from).

### A21 — `evidence/a21/SUMMARY.json` / `RECONSTRUCTION.json`; producer `evidence/a21/build_evidence.py` (`BASE_COMMIT="ad49d33f2"`)

- **No identity field exists in any A21 record.** `BASE_COMMIT` is used only in
  the producer's stdout (`build_evidence.py:98`); it is neither written nor used
  to read content.
- The 8 `sourceDigest` values match `ad49d33f2` on **7/8**. The exception is
  `evidence/a19/PROPAGATION.json`: declared `bc476f73e4…` = **HEAD**; at
  `ad49d33f2` it is `982054f9fb…`. So the observation was **not** taken at
  `ad49d33f2`.
- The unique commit satisfying all 8 is **`a1c3fa61b4c2…`** (the same tree as
  A20; 5/8 at HEAD).

**Verdict: pre-work marker.** `ad49d33f2` is a stale label, not an observation
identity. (This disagrees with the earlier `observed-at` row in
`docs/RE-FREEZE-PLAN.md:871`; the git evidence is that the declared constant
fails one source.) **Fix: NO_OBSERVATION at `ad49d33f2`; add
`observed_at = a1c3fa61b4c2…` (evidenced) and `generated_at`, and correct the
producer constant.**

### B4 — `evidence/b4/PUBLICATION.json` / `CLASSIFICATION.json` / `VERIFICATION.json`; producer `evidence/b4/build_evidence.py` (`BASE_COMMIT="dc5855733d6c…"`)

- Recorded `declaredInputSet.commit = dc5855733d6c…`.
- The producer enumerates the population with `git ls-tree dc5855733… -- evidence`
  (`build_evidence.py:96-121`); the declared input set is explicitly "the
  tracked evidence tree at the pinned base commit, plus the bundle under test"
  (`:255-266`).
- The 5 source-path members (A10 envelope, A17 freeze-forward, A5 admission,
  A9 statement, B1 publication) match `dc5855733` **5/5**; **4/5** at HEAD
  (`a5/ADMISSION.json` moved). The 3 bundles' local members (`README.md`,
  `verify.py`, `verify.sh`) are the artefact under test and match only at
  HEAD/generation (0/8 at the base) — expected for the separate bundle object.

**Verdict: observation identity** for the declared input set. **Fix: preserve
`observed_at = dc5855733d6c…`, add `generated_at`** (the clean tree the bundle
and manifest were emitted from).

### Summary

| record | declared base | matches at base | unique full-set commit | verdict | fix |
|---|---|---|---|---|---|
| A12 | `1d571da35` | 12/14 (tool, inventory absent) | `eeb8b96d82` | pre-work marker | NO_OBSERVATION; `generated_at=eeb8b96d` |
| A20 | `a1c3fa61b4c2` | 8/8 | `a1c3fa61b4c2` | observation | preserve `observed_at`, add `generated_at` |
| A21 | `ad49d33f2` (producer only) | 7/8 | `a1c3fa61b4c2` | pre-work marker | NO_OBSERVATION; `observed_at=a1c3fa61b`, `generated_at` |
| B4 | `dc5855733d6c` | 5/5 source members | `dc5855733d6c` | observation | preserve `observed_at`, add `generated_at` |

---

## 3. The two cycles

Measured from `forensics/evidence-graph-baseline.json` and a regenerated
`evidence_graph.py` snapshot (`--check-baseline … --emit-graph`, exit 0;
6 accepted-known cycles / 0 new / 0 stale). Edge classes use
`evidence_graph.classify_edge`.

### `EVIDENCE-CIRCULAR-DEPENDENCY-ETP` (9 nodes, 20 internal edges, 22 simple cycles)

Genuine content edges:

- **Self-settling claim:** `etp/claims.json → etp-t15/RECONCILIATION.json`
  (`claims.reconciliation.superseding_record.sha256`, *derivation*) →
  `RECONCILIATION → etp-t1/TRACEABILITY.json` (`records.traceability.path`,
  unclassified) → `TRACEABILITY → claims.json` (`nodes.source.path`,
  *derivation*).
- **Register cycle:** `TRACEABILITY → etp-t2/HAZARDS.json`
  (`hazard_register.path` + `hazard_register.sha256`, unclassified) and
  `HAZARDS → TRACEABILITY` (`identity.graph`, unclassified).
- **Projection/enumeration loops:** `TRACEABILITY → etp-t3/REFINEMENT.json`
  (`nodes.path`) ↔ `REFINEMENT → TRACEABILITY` (`t1_projection.graph`);
  `TRACEABILITY → REFINEMENT → SPECIFICATIONS → TRACEABILITY`
  (`anti_implementation_shaped.register`; `population.requirement_source_graph`
  is *coverage*); plus cycles through `etp2/reproducibility.json`,
  `etp5/REFUSALS.json`, `claims.json` and the
  `etp-t15/history/TRACEABILITY.before-reconciliation.json` historical copy.

**Minimal break (measured):** the full-graph minimum feedback edge set is **4**
edges — `TRACEABILITY→RECONCILIATION`, `TRACEABILITY→HAZARDS`,
`TRACEABILITY→REFINEMENT`, `claims→RECONCILIATION`. The plan's smallest correct
edits are the two *reverse digest* edges:

1. drop `claims.reconciliation.superseding_record.sha256` (keep the path;
   settlement is recorded authoritatively only in `RECONCILIATION`);
2. drop `TRACEABILITY.hazard_register.sha256` (keep the path as a forward
   reference).

**Claim impact:** neither break changes a claim value. Both remove a reciprocal
digest pin / derivation reference; the settlement state and hazard-register
membership remain, now recorded in one direction. Breaking the forward
`RECONCILIATION→TRACEABILITY` edge instead would remove the authoritative
settlement and *would* change a claim — so it is not the minimal break.

### `EVIDENCE-LATENT-CYCLE-B85C` (5 nodes, 10 internal edges, 6 simple cycles)

Edges:

- `FREEZE-b85c.json → {ssh,sshd}-artifact-ledger-b85c{,-rebind}.json` via
  `ledger_binding.ledgers.*`, `…per_artefact_rebind.*.{receipt,sha256}`
  (*derivation*).
- `{ssh,sshd}-artifact-ledger-b85c.json → FREEZE-b85c.json` via `freeze`
  (identity path; companion `freeze_sha256 = 63169cd1…` is **stale**).
- `{ssh,sshd}-artifact-ledger-b85c-rebind.json → FREEZE-b85c.json` via
  `rebind.freeze` (path only).
- `*-rebind.json → *-artifact-ledger-b85c.json` via
  `ledger_record.ledger_source` / `rebind.ledger_source` (*derivation*).

**Minimal break (measured):** the full-graph minimum feedback edge set is **4**
edges — either all four `FREEZE→X` edges, or all four back-edges to `FREEZE`.
The plan's smallest correct producer fix is to **drop `freeze_sha256` from the
two ledgers**, keeping `freeze` as an identity reference, then classify `freeze`
as coverage. The stale digest is already triaged in
`evidence/etp-t9/IDENTITY-TRIAGE.json`.

**Claim impact:** this removes only the stale reverse derivation reference;
the binding claim (FREEZE is the sole parent of the ledgers) is preserved.
Removing `FREEZE→ledger` instead would strip the authoritative binding and
change a claim, so it is not the minimal break.

---

## 4. Ordered 38-record plan, with the blocker per step

The 38 is the **"needs a new observation"** class in
`forensics/CLAIMS-WITHOUT-OBSERVATION.md:181-191`: `A15(5)`, `A16(3)`, `A27(3)`,
`A7(3)`, `A19(2)`, `A2(2)`, `A21(2)`, the `A1/A9/A11/A12/A13/A3` singletons,
`etp/claims.json`, ETP-T1 traceability, ETP-T9 dependencies, ETP-T10
aggregates, the three `b4` bundle records, `performance-frontier/admission/ARMS.json`
and `frc/PACKAGE.json`. The exact per-record enumeration is the judgment in that
document; it is not independently re-derived here.

Order follows the canonical chain, with the four settled identities applied:

| # | record(s) | count | blocker / prerequisite |
|---|---|---:|---|
| 1 | `etp-t4/SAFETY-SITES.json` (generated-at) | 1 | **Driver has no early step**; `UNSAFE` writes it at step 12, after A5. Regenerate first. |
| 2 | `a5/ADMISSION.json` | 3 | Must follow SAFETY-SITES; driver emits A5 at step 3 → **order divergence**. |
| 3 | `a1/SARIF.json` (76 quotations) | 1 | **No producer under `evidence/a1`** (only `SARIF.json` + `RECEIPT.md`); adapter location unresolved. |
| 4 | `a9/STATEMENTS/*` | 1 | Driver step 10 is **SKIP-DECISION D-6** (which attested commit). |
| 5 | `a12/VERIFICATION.json` | 1 | Identity settled: **pre-work marker**; NO_OBSERVATION + `generated_at=eeb8b96d`. **Not in driver.** |
| 6 | `a13/*` | 1 | NEEDS_BUILD (rebuild `libcrypto.so.3` twice); driver step 16. |
| 7 | `a2/PRESERVATION.json`, `RECONCILIATION.json` | 2 | **No `build_evidence.py` under `evidence/a2`**; writer unresolved. |
| 8 | `a8/SHARD-000.sarif`, `MANIFEST.json` | 1 | Producer exists but **absent from `GENERATORS`**. |
| 9 | `a11/SCAN.json` | 1 | Driver step 15 **after** A16; A16 currently refuses. |
| 10 | `a20/DECISION.json`, `POLICY-PIN.json` | 1 | Identity settled: **observation** `a1c3fa61b`. **Not in driver.** |
| 11 | `a21/SUMMARY.json`, `RECONSTRUCTION.json` | 2 | Identity settled: **pre-work marker** `ad49d33f2`; NO_OBSERVATION, `observed_at=a1c3fa61b`. **Not in driver.** |
| 12 | `a27/SLICE.json`, `STOPS.json` | 3 | Producer exists but **absent from `GENERATORS`**. |
| 13 | `b4` bundle records | 3 | Identity settled: **observation** `dc5855733`. **Not in driver.** |
| 14 | `a15/*` | 5 | Driver step 1; pinned `b099cd5` **MISMATCH** (pre-work marker class, same fix as A12). |
| 15 | `a16/*` | 3 | Driver step 14; **refuses before writing** `PH_REFUSED_POPULATION_DRIFT` (multi-suffix certificate glob bug). |
| 16 | `a19/*` | 2 | Driver step 5; pinned `f45cacb` **MISMATCH**. |
| 17 | `a7/*` (DELTA) | 3 | Producer exists but **absent from `GENERATORS`**. |
| 18 | `a3/*` | 1 | Producer exists but **absent from `GENERATORS`**. |
| 19 | `etp/claims.json` | 1 | **ETP cycle**: drop `reconciliation.superseding_record.sha256` first. |
| 20 | `etp-t1/TRACEABILITY.json` | 1 | Driver step 13 (`TRACE`); **ETP cycle**: drop `hazard_register.sha256`. |
| 21 | `etp-t9/DEPENDENCIES.json` (+ HISTORY-RUNS) | 2 | Full-graph cycle; **coverage-only** (`excluded/path`), no regeneration dependency. |
| 22 | `etp-t10` aggregates | (—) | **No writer in driver**; covered by `evidence_graph --claims-at-head` inventory. |
| 23 | `performance-frontier/admission/ARMS.json` | 1 | Live register: needs a file-level `generated_at`. |
| 24 | `frc/PACKAGE.json` | 1 | Live cache: `--write`/`--check`; needs `generated_at`. |

**Blocking counts:** 8 driver steps already **MISMATCH** (A15, A17, B2, A19, B8,
A16, A11, A13); **6 producers are outside the driver** (A8, A12, A20, A21, A27,
B4); **2 A-family records have no producer** (A1, A2); 2 cycles must be edited
before a topological order exists. Until the driver order is reconciled with the
canonical chain (SAFETY-SITES before A5; the missing producers added), a
`freeze_all.py` write pass cannot execute this plan.

---

## 5. What this pass did and did not do

- **Did:** run the documented write-free dry-run (`--dry-run --commit HEAD`,
  exit 0); read `RE-FREEZE-PLAN.md`, `freeze_all.py`, the four producers/records,
  the graph baseline and `evidence_graph.py` classify/edge output; measured the
  four identities with `git cat-file`/`git show` and an exhaustive
  full-digest-set commit search; computed the two cycles' internal edges and
  minimum feedback edge sets.
- **Did not:** run any write pass (not even `--allow-rebase`), commit, push,
  branch, stash, rebase, cargo, rustc, docker, court or test discovery; create,
  edit, re-emit or delete any evidence record.
- **Artifacts:** this report only. Scratch output (`/tmp/freeze_dryrun.txt`,
  `/tmp/graph_check.txt`, `/tmp/graph.json`) is outside the repository.
- **Limits:** the 38-record composition is read from
  `CLAIMS-WITHOUT-OBSERVATION.md`, not independently re-derived; the A1/A2
  writers and the A27 driver omission are observed absences, not proven
  non-existence; no claim is graduated by this report — deferred is not pass.
