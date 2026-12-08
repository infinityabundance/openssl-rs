# A16 / A11 / A21 identity conversion and hardening — receipt

**Status:** bounded, source-only. **No commit, no push, no branch change. No
evidence record was written or modified.** No pre-work marker and no withheld
generator was touched. No Rust build was run. `docker/` was not edited.

## Source identity

| | |
|---|---|
| repository | `/home/user/DEV/openssl-rs` (branch `staging`) |
| HEAD | `4a68692b7272ca74bed7749112d583ad3de4a11d` (`4a68692b7`) |
| work tree | **dirty by design**: 4 modified producers/driver + 3 new test modules + this receipt; no `evidence/**/*.json` modified |
| toolchain | Python/git only; no `cargo`, `rustc`, docker, court or Rust build |
| Python | `command -v python3` → `/usr/bin/python3`. The memguard wrapper at `~/.cargo/bin/python3` is **not installed**; recorded, not assumed. No build ran, so the §6.1/§24.4 cap was immaterial |
| memory | `free -g` → `available 48` GiB before the work |
| scratch | `tempfile.TemporaryDirectory()` only; the tests never write under `evidence/` |

---

## A. Changes (explicit identity, no silent fallback)

### `evidence/a16/build_evidence.py`

| before | after |
|---|---|
| `BASE_COMMIT = "e946294ff…"` / `BASE_COMMIT_SHORT`; absent `--source-commit` silently used `BASE_COMMIT` | Constants **removed**. `--source-commit` validated as 7–40 hex and resolved with `git rev-parse --verify <id>^{commit}`. Absent flag reads `evidence/a16/INVENTORY.json → sourceIdentity.baseCommit`; missing/unreadable/invalid record is `SystemExit`. |
| identity not checked against the executed tool | `_require_executed_tools(source_commit)` refuses when the working-tree `sigstore_bundle.py`, `harden.py` or `dsse.py` differs from the blob at the declared identity. |
| `--freeze-population` did not validate the candidate | `--freeze-population` must be 7–40 hex; it must still equal `--source-commit` (unchanged rule). |

`source_identity()` and every member digest were already read from the declared
commit's blobs; the producer never substitutes the working tree for evidence.
That is the soundness argument for accepting a historical identity without a
`HEAD` equality check: the record is bound to the tree it read.

### `evidence/a11/build_evidence.py`

| before | after |
|---|---|
| `BASE_COMMIT = "ceef3c6f…"`; `--source-commit` defaulted to it silently | Constant **removed**. `--source-commit` validated and resolved; absent flag reads `evidence/a11/SCAN.json → sourceIdentity.baseCommit`; missing/invalid is `SystemExit`. |
| `tool_identity()` read the working-tree `harden.py` | `tool_identity(source_commit)` reads the tool **from the declared commit's blob**; all three record builders pass the identity. |
| scan hashes the working tree with no identity check | `_require_working_tree(source_commit)` refuses unless `git rev-parse HEAD` equals the declared commit and the executed `harden.py` equals the declared blob. |
| `--freeze-population` did not validate the candidate | 7–40 hex; its resolved commit must equal the resolved `--source-commit` (new refusal, exit 2). |

### `evidence/a21/build_evidence.py`

| before | after |
|---|---|
| `BASE_COMMIT = "ad49d33f2"`, used only in the report line | Constant **removed**. `--source-commit` validated and resolved. Absent flag reads `evidence/a20/DECISION.json → candidate.commit`. |
| no corroboration of the identity | `_require_identity(source_commit, decision)` refuses unless the declared identity resolves to the decision's `candidate.commit`. |
| no record-level identity | **Unchanged by design** — the summary schema forbids unknown fields (see §B). |

### `forensics/tools/freeze_all.py`

- A16 and A11 gained `declared_pin` equal to their unchanged `observed_at`
  (`e946294ff…`, `ceef3c6f…`). This is the same pattern B8/A19/A20 use: the
  converted producer no longer hardcodes the identity, so the driver must state
  it rather than infer it. Without this, `_discover_pin` would return `None` and
  the pre-flight would report both as `WITHHELD`.

No other semantic change; the producers still write only to `--out`, and no
record was regenerated.

---

## B. A21 verdict — a real producer exists; the records have no identity field

**Verdict: A21 is not a producerless pre-work marker. It has a real,
deterministic producer; its records cannot carry an identity field without
changing the signed schema. The sanctioned handling is re-emission after A20,
not a stamped identity.**

Evidence:

1. **A real producer exists.** `evidence/a21/build_evidence.py` is 190 lines
   (107 before this change). It reads `evidence/a20/DECISION.json`, re-reads and
   re-hashes every source the decision cites, recounts the obligations, signs a
   DSSE envelope, and reconstructs it before writing four records.
2. **It runs.** `test_verification_summary.Determinism.test_the_producer_reproduces_the_committed_bytes`
   invokes `python3 evidence/a21/build_evidence.py --out <tmp>` twice and gets
   exit 0 both times. The produced `SUMMARY.json` differs from the committed one
   **only** in `decisionDigest`: it writes the live
   `45d4ebbc6e1f448e…` where the committed record still says
   `af85267933550ffd…` (= `sha256(evidence/a20/DECISION.json)`). That is the
   recorded A21 staleness, now demonstrated by the producer itself.
3. **The record schema forbids an identity field.** `verification_summary.SUMMARY_FIELDS`
   is exactly `{schema, topLevel, replacesEvidence, decision, decisionDigest,
   obligations, counts, unmet, reconstructedFrom}`. `_check_summary_shape` refuses
   any unknown field with `AS_REFUSED_OVERCLAIM`. Adding `sourceIdentity` would
   change the signed statement and the reconstruction contract, and would be an
   overclaim by the summary's own rule.
4. **The identity is already bound indirectly and cryptographically.** The
   summary's `decisionDigest` is `sha256(policy_engine.decision_bytes(decision))`;
   A20's decision carries `candidate.commit`. The producer now corroborates the
   supplied identity against that record, so the summary cannot be made to claim
   an unrelated commit.
5. **The A12/A21 convention still applies at record level.**
   `forensics/PRE-WORK-MARKERS.md` cites A21's `ad49d33f2` verdict as
   `NO_OBSERVATION` because "its records carry no identity field". This change
   does **not** invent one; A21's records stay `NO_OBSERVATION` in
   `evidence_currency`. What changed is that the producer no longer assumes
   `ad49d33f2`: it refuses a missing/invalid decision identity and a mismatched
   flag.

**Sanctioned handling:** re-emit A21 immediately after A20 at the same identity
(step 3 in §F). That updates `decisionDigest` to the re-emitted decision; the
record-level `NO_OBSERVATION` classification remains correct because the record
carries no identity field.

---

## C. A16 `PH_REFUSED_POPULATION_DRIFT` — exact diagnosis

### What the check is

`PH_REFUSED_POPULATION_DRIFT` is a **record-verification** code in
`forensics/tools/harden.py`, not one of the strict reader's input refusals. For
A16 it is raised in two places:

1. `sigstore_bundle.inventory()` → `verify_population(members, blobs=blobs)`:
   every frozen member's digest is recomputed from `source_commit`'s blobs
   (`git cat-file blob S:path`) and compared with the frozen `sha256`. A
   missing member, a path that is not a regular file inside the root, or a
   changed digest is refused. The A16 producer passes
   `blobs=_blob_reader(source_commit)` and `_declared_population(None, S)` reads
   the member list from the committed `INVENTORY.json`, so this is the check that
   fires on the reported path.
2. `population_growth()` (via `growth_report`) refuses a frozen member that has
   left the live tracked set, or a repeated path.

### What the committed A16 record freezes

| field | value |
|---|---|
| `sourceIdentity.baseCommit` | `983d1ef20b0452bae177c12a5f0e26525990a988` |
| `population.frozenAtCandidate` | `983d1ef20b0452bae177c12a5f0e26525990a988` |
| `population.files` / members | `1282` |

### Do the two named paths exist at `S = 4a68692b7`?

| path | at `e946294ff` (old driver pin) | at `983d1ef20` | at `S` |
|---|---|---|---|
| `evidence/a23/DIFFERENTIAL.json` | `517752af…` | `517752af…` | **`c9a60b0e…`** |
| `evidence/abi-surface/fingerprint.json` | **absent** (added in `b83762398`) | `09b948fb…` | `09b948fb…` |

`abi-surface/fingerprint.json` is **not** a current blocker: it exists at `S`
and its digest equals the A16 frozen member digest `09b948fb…`. The earlier
"absent at the old pin" is historical, resolved by the `983d1ef20` freeze.

`evidence/a23/DIFFERENTIAL.json` **is** the reported drift: frozen `517752af…`,
current at `S` `c9a60b0e…`. The change landed in
`ecccd5a6d` ("evidence: derive producer identity from the measured tree; refuse
otherwise"), which changed only `tool.sha256`
(`verifier_formalisation.py` `6dff4ddb…` → `19ad2c99…`). It is an ancestor of
`S` and a descendant of `983d1ef20`.

### How many members drift at `S`?

Re-hashing all 1282 frozen members from `S`'s blobs: **16 drift, 0 missing.**
The named a23 entry is one; the others are:

```
a19/CONTROLS, a19/EVENTS, a19/PROPAGATION, a19/STATUS
a20/DECISION, a20/POLICY-PIN
a23/DIFFERENTIAL
a5/ADMISSION, a5/POPULATIONS
b0/SERVICE-CONFIGURATION
b8/ENFORCEMENT, b8/PENDING, b8/SCHEMA
etp-t4/SAFETY-SITES, etp/claims
performance-frontier/campaigns/M-A1/timing/raw/timing-summary
```

The A19/A20/B8 entries are the records re-emitted at `157ffc0cd`; the rest
changed after `983d1ef20`.

### Would re-emission at `S` pass?

- **No-flag reproduce at the record's identity (`983d1ef20`): refuses.** Two
  independent reasons: (i) the working `sigstore_bundle.py` is `a1a3c624…` at
  `S`, not `0c68bca4…` at `983d1ef20`, so the new tool guard refuses; (ii) the
  16 member drifts above would be refused by `verify_population`.
- **Explicit re-freeze at `S` (`--source-commit S --freeze-population S`):
  passes in a read-only simulation.** `candidate_population(S)` gives **1285
  evidence JSON + 42 certificate files**; the three A11 records and A16's own
  three records are excluded by decision/identity. `sb.freeze_population(...,
  blobs=_blob_reader(S))` + `sb.inventory(...)` completed with
  `populationFiles=1285`, `certificates=0`, `bundles=0`, `transparencyLogs=0`,
  and `growth_report` returned 6 entries (exactly the six excluded A11/A16
  records reported as `NEW_SINCE_RECORD`). **The actual write pass is
  `NOT_RUN`.**
- **Preconditions for that pass:** the A11 cut
  (`evidence/a11/{CONTROLS,DIFFERENTIAL,SCAN}.json`) exists at `S` (verified);
  the working tool equals `S`'s tool (true at `S`); the tree is clean at `S`;
  and the pin (`observed_at`/`declared_pin`, manifest) is advanced to `S` first.
  A16 reads upstream records from `S`'s **blobs**, so the upstream re-emissions
  (A19 → A20) must already be **committed** in the candidate A16 is run at.

---

## D. Identity hardening — what is producer-side and what is driver-side

The requirement is that a valid-looking `--source-commit` is not accepted on the
caller's word. Each producer establishes the identity from a source it controls:

| producer | producer-side check | why it is sound | residual |
|---|---|---|---|
| **A16** | id must resolve to a commit; the executed `sigstore_bundle.py`, `harden.py`, `dsse.py` must equal the declared commit's blobs | every evidence input is read from the declared commit's blobs; the module that runs is checked to be that commit's tool | the member **list** is read from the committed record (the artifact regenerated), but every member digest is verified against the declared tree |
| **A11** | id must resolve; `HEAD` must equal it; executed `harden.py` must equal the declared blob; `--freeze-population` must resolve to the same commit | the scan hashes the **working tree**, so a different checkout would stamp another tree's bytes under the declared identity | the freeze path hashes the working tree by design; the **driver** must guarantee that the tracked tree differs from the declared commit only in the records being re-emitted |
| **A21** | id must resolve; it must equal the decision's `candidate.commit` | the summary is about exactly one decision record, which is read and bound by `decisionDigest` | no record-level identity field (schema forbids it) |

**Driver-side obligation (precisely specified, not merely documented).** The
remaining gap is the one the review named: a producer run against a dirty working
tree can bind uncommitted bytes while the record declares a commit. The producer
cannot distinguish "the re-emitted records I am supposed to capture" from
"unrelated uncommitted edits". Full enforcement therefore belongs in
`freeze_all.py` (or a dedicated snapshot driver), and the minimal sound rule is:

> Before a write pass at identity `S`, require a clean tracked tree at `S`
> **except** the write argv's declared output paths and the paths of earlier
> generators in the same pass; run each generator in a detached worktree at `S`
> (or commit each phase and advance the identity) so the only difference from
> `S` is the declared output set.

This is not implemented here because it changes the driver's execution model and
needs its own tests; it is recorded as the next infrastructure step. The
producer-side checks above already refuse the concrete failure the review
named (a different checkout, a non-commit id, a different executed tool, or a
decision that does not corroborate the identity).

---

## E. Tests (actual counts; named modules only — no discovery)

| module | result | note |
|---|---|---|
| `test_a16_identity` (new) | **10 ran, 10 passed** | flag honoured; absent reads the record; missing/invalid refuses; non-commit refuses; injected record is followed; no `BASE_COMMIT`; executed-tool mismatch refuses |
| `test_a11_identity` (new) | **14 ran, 14 passed** | flag honoured; absent reads the record; missing/invalid refuses; non-commit refuses; injected record is followed; no `BASE_COMMIT`; HEAD mismatch refuses; tool mismatch refuses; freeze candidate must match |
| `test_a21_identity` (new) | **12 ran, 12 passed** | identity read from A20's decision; missing/invalid refuses; no `BASE_COMMIT`; schema admits no identity field; matching identity accepted; different/non-commit refused before writing |
| `test_b8_identity` | 5 ran, 5 passed | unchanged guard |
| `test_a19_identity` | 9 ran, 9 passed | |
| `test_a20_identity` | 8 ran, 8 passed | |
| `test_freeze_observed_at` | 14 ran, 14 passed | pre-flight match set preserved (A16/A11 still `match`) |
| `test_freeze_all` | 10 ran, 10 passed | |
| `test_freeze_order` | 11 ran, 11 passed | |
| `test_freeze_snapshot` | 18 ran, 18 passed | |
| `test_pin_resolvability` | 17 ran, 17 passed | |
| `test_evidence_currency` | 5 ran, 5 passed | |
| `test_record_identity` | 17 ran, 17 passed | |
| `test_sigstore_bundle` | 60 ran, **6 failed, 2 errors** | **identical to the pre-change baseline** (measured before editing): the same 8 tests, all pre-existing A16 staleness |
| `test_harden` | 69 ran, **5 failed, 1 error** | **identical to the pre-change baseline**; the producer test now refuses with the new identity guard instead of emitting a mis-stamped record |
| `test_verification_summary` | 42 ran, **9 failed, 5 errors** | **all 14 name only the stale A21 `decisionDigest`** (`af852679…` vs live `45d4ebbc…`); none names a producer identity. The producer itself exits 0 and writes the live digest |
| `test_policy_engine` | 40 ran, 40 passed | |
| `test_corrections` | 58 ran, 58 passed | |

No test was ignored, removed or skipped. The two modules above with failures are
the known stale-record modules; their failure counts are unchanged by this
change.

### Guards

```
python3 forensics/tools/pin_resolvability.py --strict
  resolved=10 missing=0 drift=0 manifest_problems=0   (exit 0)

python3 forensics/tools/freeze_all.py --commit 4a68692b7 --dry-run
  match=5            A19, A20, B8, A16, A11
  PRE_WORK_MARKER=5  A15, A17, B2, B4, A13
  WITHHELD=7         UNSAFE, TRACE, A5, A22, A26, CBOM, RENDER
  SKIP-DECISION=2    A9, FRC
  (exit 0)
```

---

## F. Exact next re-emission

The candidate `S*` must be the commit that contains this change (the producer and
driver edits are build-relevant under §22). Do not run at `4a68692b7` before that
commit exists: `4a68692b7` does not contain the converted producers.

```sh
# 0. One identity, no dirty input tree. Let S be the commit carrying this change.
S=$(git rev-parse HEAD)

# 1. A19 then A20 (both already flag-aware).
python3 evidence/a19/build_evidence.py --out evidence/a19 --source-commit "$S"
python3 evidence/a20/build_evidence.py --out evidence/a20 --source-commit "$S"

# 2. A21 immediately after A20; its identity IS A20's decision candidate.
python3 evidence/a21/build_evidence.py --out evidence/a21 --source-commit "$S"

# 3. Commit the upstream re-emissions as S1, then run the terminal generators
#    at S1. A16 reads upstream records from the declared commit's blobs, so a
#    working-tree-only re-emission is not visible to it.
#    (Commit is the orchestrator's step, not this subagent's.)
python3 evidence/a16/build_evidence.py --out evidence/a16 \
    --source-commit "$S1" --freeze-population "$S1"
python3 evidence/a11/build_evidence.py --out evidence/a11 \
    --source-commit "$S1" --freeze-population "$S1"
```

Before step 3 the driver pins must be advanced:
`freeze_all.GENERATORS[A16/A11].observed_at` and `.declared_pin` and
`pin_manifest.json` `declared`/`full` all set to the same identity; otherwise the
pre-flight is comparing an old pin with the run commit and the new A11 `HEAD`
guard refuses. (This receipt deliberately did **not** advance the pins: that is
the re-emission task's identity decision, not a source conversion.)

---

## Residuals and retained obligations

1. **Pins are still historical.** A16's committed record declares `983d1ef20`
   while the driver pin/manifest say `e946294ff…`; A11's record declares
   `249a97c7…` while the driver pin says `ceef3c6f…`. `pin_resolvability
   --strict` is green because it compares the manifest to the registry, not the
   record. The next re-emission must advance both to `S*`.
2. **A16/A11 test modules remain red on stale records** (8 and 6 failures
   respectively), with the same counts as before this change. They close when
   the records are re-emitted, not by editing the producers.
3. **A11's freeze path hashes the working tree by design.** The driver-level
   clean-tree/detached-worktree rule in §D is the remaining enforcement; it is
   not implemented here.
4. **A16's member list comes from the committed record** (the artifact under
   regeneration), while every digest is verified against the declared tree. A
   record whose member list omits an existing candidate file is reported as
   growth (`NEW_SINCE_RECORD`), not silently absorbed; that is the existing
   declared behaviour.
5. **No record-level identity for A21** — the schema forbids it; the binding is
   `decisionDigest` to A20's decision, which declares `candidate.commit`.
6. **`docs/RE-FREEZE-PLAN.md` still shows the no-flag A16/A11 commands.** With
   the new semantics those read the committed record's (stale) identity and
   refuse — correctly, because the record cannot reproduce with a newer tool or
   a newer working tree. The canonical commands are the `--source-commit S
   --freeze-population S` forms in §F; the document should be updated in the
   re-emission task, not here (the diff is bounded to producers/tests/receipt).

## Files changed

```
 M evidence/a11/build_evidence.py
 M evidence/a16/build_evidence.py
 M evidence/a21/build_evidence.py
 M forensics/tools/freeze_all.py
?? forensics/tools/tests/test_a11_identity.py
?? forensics/tools/tests/test_a16_identity.py
?? forensics/tools/tests/test_a21_identity.py
?? forensics/A16-A11-A21-IDENTITY-RECEIPT.md   (this file)
```

`git status` shows no `evidence/**/*.json` modification and no `docker/` path.

## Exact commands run (selection)

```sh
free -g
git --no-pager log -1 --format='%H %s'
git cat-file -e 4a68692b7:evidence/a23/DIFFERENTIAL.json
git cat-file -e 4a68692b7:evidence/abi-surface/fingerprint.json
git rev-parse e946294ff:evidence/abi-surface/fingerprint.json
git --no-pager log --diff-filter=A -- evidence/abi-surface/fingerprint.json
git --no-pager show ecccd5a6d -- evidence/a23/DIFFERENTIAL.json
python3 -m unittest forensics.tools.tests.test_a16_identity
python3 -m unittest forensics.tools.tests.test_a11_identity
python3 -m unittest forensics.tools.tests.test_a21_identity
python3 -m unittest forensics.tools.tests.test_b8_identity
python3 -m unittest forensics.tools.tests.test_a19_identity
python3 -m unittest forensics.tools.tests.test_a20_identity
python3 -m unittest forensics.tools.tests.test_freeze_observed_at
python3 -m unittest forensics.tools.tests.test_freeze_all
python3 -m unittest forensics.tools.tests.test_freeze_order
python3 -m unittest forensics.tools.tests.test_freeze_snapshot
python3 -m unittest forensics.tools.tests.test_pin_resolvability
python3 -m unittest forensics.tools.tests.test_evidence_currency
python3 -m unittest forensics.tools.tests.test_record_identity
python3 -m unittest forensics.tools.tests.test_sigstore_bundle
python3 -m unittest forensics.tools.tests.test_harden
python3 -m unittest forensics.tools.tests.test_verification_summary
python3 -m unittest forensics.tools.tests.test_policy_engine
python3 -m unittest forensics.tools.tests.test_corrections
python3 forensics/tools/pin_resolvability.py --strict
python3 forensics/tools/freeze_all.py --commit 4a68692b7 --dry-run
# read-only re-freeze simulation (no writes):
#   A16 candidate_population(S) -> freeze_population(blobs=S) -> inventory
#   A11 _candidate_members(S) -> harden.scan_frozen_population
```

## NOT_RUN

- Full unittest discovery (AGENTS.md §24.3); only the named modules above ran.
- Any producer **write** against `evidence/`; the re-emission in §F was not run.
- The read-only re-freeze simulation is a simulation of the population/inventory
  functions, not the producer's write path.
- Rust library gate (`cargo fmt`/`clippy`/`cargo test`) — no Rust source changed
  and no Rust toolchain was permitted.
- `evidence_currency.py --freshness` and full forensic regeneration.
- The driver-level clean-tree/detached-worktree enforcement in §D.
- BOUNDARY/SEAL, adversarial review by a second agent.

## Acceptance mapping

| requirement | observed |
|---|---|
| no silent hardcoded fallback | `BASE_COMMIT` absent from A16/A11/A21; tests assert absence and prove the record-derived path |
| flag honoured | A16 10/10, A11 14/14, A21 12/12 |
| absent flag uses record identity | covered in all three modules (dummy records are followed) |
| missing/invalid refuses | covered in all three modules |
| A21 verdict evidence-based | producer runs (exit 0, live `45d4ebbc…`), schema field set, `NO_OBSERVATION` retained; no identity invented |
| identity hardening implemented or specified | A16 tool-equality + resolvable commit; A11 HEAD/tool/freeze-candidate checks; A21 decision corroboration; driver rule specified |
| no evidence records written | `git status` shows only producers/tests/receipt |
| diff bounded | 4 source files + 3 tests + this receipt |
| strict pin and freeze pre-flight | reported above, both exit 0 |
