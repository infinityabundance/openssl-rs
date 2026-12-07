# ETP0-CLM-032 pin correction — advance the A19 successor expectation

**Status:** bounded, source-only correction. **No commit, no push, no branch
change, no evidence record written.** One producer pin advanced; one focused
test added; one test docstring corrected. The live claim object
(`evidence/etp/claims.json`) is **not** modified. No hardcoded fallback was
introduced. Python/git only; no Rust build, no Docker, no full unittest
discovery (AGENTS.md §24.3, named modules only).

This is step 1 (source correction) of the two-step unblock. A separate later
task re-emits A19 → A20 → A21 → A16 → A11 (see §F). It is **not** done here.

## Source identity

| | |
|---|---|
| repository | `/home/user/DEV/openssl-rs` |
| branch | `staging` |
| HEAD | `6ae2de58b24ed57a16fcda8d80c5872bb0f7eae3` (`6ae2de58b`) |
| work tree | dirty by design: 2 modified files + 1 new test; no `evidence/**` change |
| Python | `/usr/bin/python3` (3.14.10); memguard wrapper absent, recorded not assumed |
| memory | `free -g` → **48 GiB available**; Python/git workload only, no build cap required |
| scratch | `/tmp/a19pin2/` (outside the repository); nothing under `evidence/` was written |

---

## A. Witness and the correction convention followed

### The pin and the live object

The pinned expectation is the `CLAIM_SPECS` entry for `ETP0-CLM-032` in the A19
producer (`evidence/a19/build_evidence.py`, before this change at line 389):

```
"new_sha": "bac28d0afabc4ed35bb1c10eacc145df6331f799b593146f19609d82c5042b89"
```

The live object is `evidence/etp/claims.json` → `claims[31]` (`id =
"ETP0-CLM-032"`). Its canonical digest, recomputed with the unchanged function
`corrections.value_digest` (`forensics/tools/corrections.py:250-252`), is:

```
SHA-256(json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))
= f03d038a1605718a0615409aa8117f3a96091cd3c2ebb9bc2e782ebb0a9a4cf7
```

Canonical bytes: **9,259**; the digest is over the **claim object**, not the
file that carries it. The history copy
(`evidence/etp-t15/history/claims.before-reconciliation.json`) still digests to
the pinned `old_sha` (`3344bd92…`), so `old_sha` is untouched.

### Introducing commit and the exact field diff

- **Introducing commit:** `a53d4bb1ee391c254f0624825f6a9428a3e6da85`
  (`a53d4bb1e`), 2026-12-06, subject
  `evidence: advance a stale evidence pin after confirming the substance did not move`.
- **Exact one-leaf diff** (`git show a53d4bb1e -- evidence/etp/claims.json`):
  `evidence[1].sha256` (`EV-04`, `CAMPAIGN-STATUS.json`)
  `8affeac4d2280289cda17b1716e39bc63535cd893d71642b8cda21735e314e38`
  → `879f91aa63b641b15f0462a2c2fed758a9cdf0bb949b7ed9f57090f47225a079`.
- A recursive field walk reports exactly this one changed leaf, no structural
  change, and the digest function is unchanged (the same function reproduces
  `bac28d0a…` from the object at `2bbf23a71` and `3344bd92…` from the history
  copy). Recomputing over the live object therefore yields `f03d038a…`.
- The commit's own message confirms the substance did not move
  (`consumers.safe_compatible` still 0, `risk_accepted` still 1, verdict still
  `RISK_ACCEPTED`), so this is a **pointer advance**, not a new claim.

### The convention that was followed

A repo-wide search for a prior **`new_sha`** advance returns none:
`git log --all -G '"new_sha"'` and `-S 'new_sha'` bound the field's history to
its introduction at `12b1571e3`; later commits (`f34e429f1`, `a1c3fa61b`,
`4c5bc67fa`) changed the producer's identity and regenerated records but
preserved every `new_sha`. That is recorded rather than invented.

The repository's actual pointer-advance convention is evidenced by
`a53d4bb1e` and by A19's own correction shape:

1. **`a53d4bb1e` — advance the stale pointer only.** Witness the introducing
   change, show the one-leaf diff, confirm the substance did not move, advance
   only the stale digest, and preserve the prose and historical artefacts
   ("the identity rule that a correction preserves what was believed").
2. **A19 `CLAIM_SPECS` — old_sha is history, new_sha is the live successor,
   `reason` records the correction.** The producer's guard
   (`build_evidence.py:707-716`) refuses a pin that does not name the live
   object, so the correction is the pin advance, not a rewrite of the claim.
3. **`docs/CORRECTIONS.md` §7 ("What a correction is not"):** "Not a rewrite —
   an edit or deletion of an event is refused"; the original bytes remain.

This correction follows that shape: it advances only `new_sha`, records the
witness next to the value, and does not rewrite claim content.

### The change

`evidence/a19/build_evidence.py`:

```diff
+    # The expected successor digest was advanced from bac28d0a... to f03d038a...
+    # under the pointer-advance convention of a53d4bb1e (witness recorded in
+    # forensics/ETP0-CLM-032-PIN-CORRECTION.md). ...
     {
         "id": "ETP0-CLM-032",
         "old_sha": "3344bd92...",           # unchanged (history)
-        "new_sha": "bac28d0a...",
+        "new_sha": "f03d038a1605718a0615409aa8117f3a96091cd3c2ebb9bc2e782ebb0a9a4cf7",
```

The `reason` (the original correction narrative) is untouched; it is not the
pin's rationale and rewriting it would be a content change.

---

## B. Prose decision: the live `verdict.basis` is left untouched

The live object still says, in `verdict.basis`, "the live record (EV-04, sha256
`8affeac4…`)" while `evidence[1].sha256` is `879f91aa…`. The same old digest
also remains in `obligations[OBL-GAP-005].settled_by` and in
`invalidation.depends_on[1].sha256`. **Decision: leave all of them untouched.**

### What was checked (no requirement to agree)

| consumer | finding |
|---|---|
| `etp_claims.py validate` | **35 claims, 0 refusals** with the inconsistency present. `verdict.basis` is free text and is never compared to `evidence[].sha256`. |
| `evidence/etp/claim.schema.json` | `verdict` is `{state, basis}`; `basis` is a string with no digest relation. |
| `release_gate.py` | uses `basis` only as a message tail when reporting a `CONTRADICTED` verdict (`:380-384`); no digest check. |
| `freshness.py` | builds `invalidation.depends_on` edges from `id`/`kind`, not from `sha256` (`:904`, `:1132-1139`); the stale digest is inert there. |
| `test_etp_claims.py` | no assertion relates `basis` or `invalidation.depends_on[].sha256` to `evidence[].sha256`. |
| `test_corrections` / `test_a19_identity` | neither inspects `verdict.basis`. |

No checker or invariant requires the prose and the field to agree.

### Why leaving it is the convention-consistent choice

- `a53d4bb1e` (the introducing commit) explicitly preserved prose: "The
  settled_by prose is untouched … under the identity rule that a correction
  preserves what was believed."
- `docs/CORRECTIONS.md` §7 forbids a correction from being a rewrite; the
  original bytes remain.
- The task's own constraint is "Do not silently rewrite claim content." Editing
  `verdict.basis`, `settled_by`, or `invalidation.depends_on` would change the
  claim object's content and require a new claim digest and its own review. It
  is not a pin advance.
- The F15 repair (`2bbf23a71`) aligned the prose when it **introduced** `EV-04`;
  the later pointer advance (`a53d4bb1e`) intentionally left that prose as the
  record of what was believed. The residual is a known, documented property of
  the live bytes, which A19 will bind faithfully.

**Consequence (explicit):** the re-emitted `A19-E22` will embed the live object
with its `verdict.basis` still naming `8affeac4…`; `A19-E22` embeds what the
live record is. Whether to align that prose is a **separate content change** with
its own correction record, not this source-only step. The live object is left
byte-for-byte unchanged, so the pin must name `f03d038a…` (the digest of the
object actually left in place).

---

## C. Pin value and dry-run evidence

### Pin value

```
new_sha = f03d038a1605718a0615409aa8117f3a96091cd3c2ebb9bc2e782ebb0a9a4cf7
```

This is the digest of the **final live claim object** (unchanged by this task;
`git status` lists no `evidence/etp/claims.json`).

### Dry run (scratch only; `--source-commit 6ae2de58b`)

```sh
python3 evidence/a19/build_evidence.py --out /tmp/a19pin2/r1 --source-commit 6ae2de58b   # rc=0
python3 evidence/a19/build_evidence.py --out /tmp/a19pin2/r2 --source-commit 6ae2de58b   # rc=0
diff -r /tmp/a19pin2/r1 /tmp/a19pin2/r2                                                  # IDENTICAL
```

Both runs printed:

```
a19: subjects=11 events=22 corrected=6 retracted=5 ... dependents=15 invalidated=15
     stale=0 spurious=0 controls=16 codes=16 commit=6ae2de58b
```

- **The ETP0-CLM-032 guard is satisfied** (`rc=0`; the guard at
  `build_evidence.py:707-716` no longer raises).
- **Determinism:** the two runs are byte-identical (all four records).
- Nothing was written under `evidence/`.

### Generated vs committed (all four files differ)

| file | generated | committed | delta |
|---|---:|---:|---|
| `EVENTS.json` | 807,811 B | 807,886 B | E22 + identity (14 leaves) |
| `PROPAGATION.json` | 43,631 B | 41,948 B | identity + one pre-existing dependent |
| `STATUS.json` | 14,238 B | 14,269 B | `candidate.baseCommit*` only |
| `CONTROLS.json` | 6,377 B | 6,408 B | `candidate.baseCommit*` only |

`EVENTS.json` changed leaves (14): `events[21]` (`A19-E22`)
`newValue/digest` and `newValue/citation` `bac28d0a… → f03d038a…`;
`newValue/value/evidence[1]/sha256` `8affeac4… → 879f91aa…`; the derived
`events[21]/signature`, `history[21]/digest`, `logDigest`, and
`logEnvelope` (payload + signature); and the generation identity
`sourceIdentity/baseCommit(+Short)` plus `inputs[3]` (`a11/RECEIPT.md`),
`inputs[4]` (`a16/RECEIPT.md`) and `inputs[8]` (`etp/claims.json`), which moved
between the committed records' `f45cacbd2` and HEAD. This is the expected E22
delta plus the normal re-stamping at a new `--source-commit`.

`PROPAGATION.json` differs by exactly: `candidate.baseCommit*`, the `codes`
list (`1` entry vs `0`), and **one added dependent**,
`evidence/build-window-2026-12-02/mldsa-rng-cleanup.md` (14 → 15). Every common
dependent is byte-identical. The added dependent is the **pre-existing root
cause B** in `forensics/ETP0-CLM-032-PIN-DIAGNOSIS.md` §D: the literal `0xA5`
in that file is read as a citation of A19-E01's superseded value, the file has
no supersession marker, so `propagate` records
`CR_REFUSED_INVALIDATION_NOT_PROPAGATED`. It predates `a53d4bb1e` and is **not**
caused by this correction. (A first draft of the new test hardcoded the
superseded history digest and wrongly became a second `VALID` dependent; the
literal was removed and the count returned to the pre-existing 15 — the test now
reads the predecessor pin from the producer instead of restating it.)

`STATUS.json` and `CONTROLS.json` differ **only** in `candidate.baseCommit` /
`baseCommitShort` (`f45cacbd2… → 6ae2de58b`); their bodies are otherwise equal.

---

## D. Tests (actual counts; named modules only — no discovery)

| module | result | note |
|---|---|---|
| `forensics.tools.tests.test_a19_pin` (new) | **5 ran, OK** | pin == whole-object digest; pin != file digest; predecessor pin == history-object digest; `real_specs()` accepts; a mismatched pin still raises `SystemExit` |
| `forensics.tools.tests.test_a19_identity` | **9 ran, OK** | docstring corrected; identity controls unchanged |
| `forensics.tools.tests.test_etp_claims` | **95 ran, OK** | committed claim document still validates |
| `forensics.tools.tests.test_corrections` | **51 ran, 2 failed** | **transitional, expected** (see below) |
| `etp_claims.py validate` | **35 claims, 0 refusals, exit 0** | live document unchanged |

The new test exercises both sides of the guard: `real_specs()` succeeds against
the corrected pin, and a substituted wrong `new_sha` still raises
`SystemExit: ETP0-CLM-032: the live claim object digest changed`.

### Transitional failures — stated honestly, not claimed green

`test_corrections` is **not** green (51/2), exactly as expected before the
re-emission task:

1. `Determinism.test_two_runs_are_byte_identical_and_match_committed` — the
   generated `EVENTS.json` now carries `f03d038a…` where the committed file
   carries `bac28d0a…`. This is the **intended transitional state**: the
   committed A19 records are only rewritten by the re-emission task.
2. `CommandLine.test_propagate_exits_zero_and_prints_the_code` — still
   `CR_REFUSED_INVALIDATION_NOT_PROPAGATED` at
   `evidence/build-window-2026-12-02/mldsa-rng-cleanup.md` (root cause B,
   independent and pre-existing). Note the pin guard no longer blocks this
   test; the failure now surfaces the underlying `0xA5` false positive.

No green result is claimed for `test_corrections`.

---

## E. Files changed

```
 M evidence/a19/build_evidence.py             (pin) + witness comment
 M forensics/tools/tests/test_a19_identity.py (docstring: real_specs no longer blocked)
?? forensics/tools/tests/test_a19_pin.py      (new focused pin controls)
?? forensics/ETP0-CLM-032-PIN-CORRECTION.md   (this record)
```

No `evidence/**` record was written; no claim content was rewritten. The
producer's comment and `evidence/a19` are outside `derive_dependents`'
population, so the source edit adds no propagation dependent.

---

## F. Residuals and the exact next-task command

### Residual for the re-emission task

`PROPAGATION.json` generated at HEAD carries
`codes: ["CR_REFUSED_INVALIDATION_NOT_PROPAGATED"]` because of the pre-existing
`0xA5` dependent (`evidence/build-window-2026-12-02/mldsa-rng-cleanup.md`).
Committing that record would encode a known refusal. The re-emission task must
either (a) repair/adjudicate that false positive (root cause B) before
committing, or (b) explicitly record the refusal in its receipt. It must not be
silently dropped.

### Exact re-emission command (step 2, separate task)

With the corrected pin in place, the ordered chain from
`forensics/IDENTITY-CONVERSION-RECEIPT.md` §D is **A19 → A20 → A21 → A16 → A11**.
The first command is:

```sh
python3 evidence/a19/build_evidence.py --out evidence/a19 --source-commit <S>
```

(then `evidence/a20/build_evidence.py --out evidence/a20 --source-commit <S>`,
then A21, A16, A11 in that order). `<S>` is the frozen candidate commit for that
task. The producer is deterministic (two scratch runs byte-identical), so the
committed records will be exactly the scratch bytes once the propagation
residual is adjudicated.

---

## Commands run (selection)

```sh
free -g
git --no-optional-locks status --porcelain=v1
git --no-pager log --all --oneline -G '"new_sha"'      # no prior advance
git --no-pager log --all --oneline -S 'new_sha'
git --no-pager show a53d4bb1e -- evidence/etp/claims.json
python3 (digest recompute: live f03d038a, history 3344bd92)
python3 evidence/a19/build_evidence.py --out /tmp/a19pin2/r1 --source-commit 6ae2de58b
python3 evidence/a19/build_evidence.py --out /tmp/a19pin2/r2 --source-commit 6ae2de58b
diff -r /tmp/a19pin2/r1 /tmp/a19pin2/r2
python3 (recursive generated-vs-committed field walk)
python3 -m unittest forensics.tools.tests.test_a19_pin
python3 -m unittest forensics.tools.tests.test_a19_identity
python3 -m unittest forensics.tools.tests.test_etp_claims
python3 -m unittest forensics.tools.tests.test_corrections
python3 forensics/tools/etp_claims.py validate
```

## NOT_RUN

- Full unittest discovery (AGENTS.md §24.3); only the named modules above ran.
- A19/A20/A21/A16/A11 re-emission (deferred; §F).
- Any write under `evidence/` (no record, no claim edit).
- Rust build/`fmt`/`clippy`/`cargo test` — no Rust source changed.
- Root-cause-B repair (the `0xA5` false positive) — diagnosed, not repaired.
- `docker/` — out of scope.
