# Evidence model — a content-addressed proposal

> **STATUS: PROPOSAL; OPTION D/B ADOPTED FOR TOOLING ONLY (2026-12-07).** This
> document describes a possible replacement for the current frozen-record model.
> The *tooling* half of Option D/B (records are immutable observations; keep
> `observed_at`, add `generated_at`, verify currency by querying `observed_at`)
> is implemented in `forensics/tools/record_identity.py` and
> `forensics/tools/evidence_currency.py --freshness`; see §8. **No record, no
> producer output and no gate has changed.** Nothing in this document is
> evidence, and no claim may cite it as though it were. Any record migration,
> and any claim about the backlog, still requires the human decisions in §7; the
> 38 re-emissions are **NOT_RUN**.

Date: 2026-12-06. Basis: the measurements in `docs/RE-FREEZE-PLAN.md` and
`forensics/tools/evidence_graph.py` at HEAD `b8740c1ae`/`a3688ec5a`. No code
was compiled to write it.

---

## 1. The problem it solves

The corpus stores each record as a mutable JSON document whose digest is
embedded in its consumers, so correcting one record cascades: the measured
fan-out is 76 quotations for `evidence/a1/SARIF.json`, 59 for
`evidence/etp-t4/SAFETY-SITES.json` and 51 for `evidence/a5/ADMISSION.json`,
and regenerating any one of them creates new stale consumers rather than
closing the pass. Two genuine cycles then make an unconditional topological
order impossible: the ETP corpus settles a claim through a record derived from
that claim while `TRACEABILITY` and `HAZARDS` pin each other, and the b85c
freeze/ledger binding would become a true two-way content cycle the moment its
stale `freeze_sha256` were refreshed.

The reference material for both statements is `docs/RE-FREEZE-PLAN.md`:
"Why independent bounded passes do not converge — 2026-12-06" and "Five
non-coverage cycles classified — 2026-12-06". The two cycles are tracked as
`EVIDENCE-CIRCULAR-DEPENDENCY-ETP` and `EVIDENCE-LATENT-CYCLE-B85C` in
`docs/TODO-LEDGER.json`.

The model below is an attempt to remove the *shape* that produces the cascade,
not to repair its current instances. It is deliberately orthogonal to the
question of which identity a record should declare.

---

## 2. The object types

| object | key | mutability | authoritative? |
|---|---|---|---|
| frozen subject identity | subject id | immutable | yes, for *what was measured* |
| observation | observation id | immutable | yes, for *what was seen* |
| derived claim | claim id + input digests | immutable | yes, for *what is asserted* |
| qualification manifest | manifest id | immutable | yes, for *which observations count* |
| report / view | none (derived on demand) | regenerable | **no** |

### 2.1 Frozen subject identity

A subject names everything needed to reproduce the thing observed:

- source: commit and tree digest;
- artifacts: each binary/archive digest (libcrypto, libssl, consumer binary);
- toolchain: compiler, version, flags, profile, linker;
- environment: OS/kernel, libc, CPU features, court image.

A subject is immutable. A new build is a new subject, even if its source
commit is unchanged. This is the object that lets a consumer binary hash be a
first-class identity rather than a note inside a runtime row.

### 2.2 Immutable observations

An observation is one measurement event against one subject: raw measurement
bytes, the controls that were run, and the execution receipt that says what
executed. It never changes. A re-run is a new observation, not an edit of the
old one.

### 2.3 Content-addressed derived claims

A claim records its derivation and the digests of the observation objects it
consumes, not the digests of arbitrary upstream JSON files. A claim's content
address therefore changes when its *meaning* changes; it does not change
merely because a sibling record was re-emitted. The derivation tool's own
identity is part of the claim, so the same inputs plus a changed tool produce a
different claim.

### 2.4 Qualification manifest

A manifest selects one coherent collection: for each asserted claim, exactly
one observation at a named subject identity, plus the set of claims the
collection declines to assert. The manifest is immutable and versioned. It is
the only object that says "this is the current qualified set", and it does so
by listing IDs rather than by rewriting member records.

### 2.5 Reports as views

Every human-readable report (atlases, digests, summary tables, this corpus's
`docs/` figures) is generated from a manifest. A report is a view; it is never
a second authoritative copy. Regenerating a view cannot create a stale
producer because nothing consumes a view's bytes as identity.

---

## 3. Identity fields

The identity fields identified in review are listed below. Each answers a
different question, and **none may substitute for another**.

| field | one-line meaning |
|---|---|
| `source` | the commit and tree whose text produced the subject |
| `artifacts` | the exact bytes of each produced binary/archive |
| `toolchain` | how those bytes were produced (compiler, version, flags, profile, linker) |
| `environment` | where and on what the bytes executed (OS, libc, CPU features, court image) |
| `observation_time` | when the observation was taken |
| `claim_inputs` | the content addresses the claim's derivation actually consumed |

Rules:

- A source commit is not an artifact identity: the same source can build to
  different bytes.
- An artifact digest is not a toolchain identity: bytes do not record how they
  were produced.
- A toolchain is not an environment identity: the same compiler on a different
  libc or CPU can behave differently.
- `observation_time` is not source currency: it says when the measurement was
  taken, not what it describes.
- **A historical measurement cannot become contemporary by regenerating its
  JSON.** Regeneration is a new object under a new content address; it is not
  a new observation. Only executing the measurement again at the selected
  subject identity makes a claim current.

---

## 4. The two structural rules

### 4.1 Records are immutable and keyed by identity

A new observation is a new object. The old observation is retained. There is
no "refresh" operation on a record and therefore no edit that can propagate.
Retention is the point: the history of what was believed is part of the
evidence, and a correction must preserve what it corrected.

### 4.2 Records refer to each other by ID, never by embedded digest

A reference is an ID, and currency is a **query at check time**: *is there an
observation of this claim at the current subject identity?* The answer is
computed from the manifest and the object store. It is not a digest stored in
76 places. Removing embedded digests removes the edge that carries a change
from one record into its consumers, and with it the cascade and the content
cycles described in §1.

This rule does not forbid a digest where the digest *is* the subject (for
example, an artifact's own hash inside its subject object). It forbids using a
digest as a proxy for a reference.

---

## 5. Migration sketch

### 5.1 What `evidence_currency.py` becomes

It stops classifying records as `current-at-base` / `drifted-at-head` /
`inconsistent-at-base` and becomes a report over the object store and the
current manifest:

- **observed at the selected identity** — an observation exists for every
  asserted claim;
- **no observation at the selected identity** — the claim is asserted but not
  observed there, whether or not an older observation exists;
- **historical only** — an observation exists, but at a different subject;
- **declined** — the manifest explicitly does not assert the claim.

No record is rewritten by this report. The tool's `--check` mode becomes a
gate over the manifest, not a digest-repair loop.

### 5.2 The 192 partly-stale and 169 no-observation records

The current measurement reports 192 partly-stale and 169 no-observation
records. Under this model:

- the 192 keep their existing observations as **historical**. They are not
  rewritten. If their claim is still asserted, a **new** observation at the
  selected identity is added; if no such observation is produced, the claim is
  reported as unobserved at the selected identity and the manifest declines it
  or qualifies it.
- the 169 have no observation to preserve. Migration cannot make them
  observed: each needs a measurement (new work under the relevant court) or an
  explicit "unmeasured" qualification. The model makes that gap visible; it
  does not fill it.

Migration is therefore **not** a way to clear the backlog. It removes the
cascade and makes the backlog queryable; the backlog itself still needs
measurement or qualification.

### 5.3 Why historical records are retained rather than rewritten

Rewriting an old record to a new identity would assert that a measurement was
taken somewhere it was not. That is the `observed-at` hazard already recorded
for B8, and it violates the standing rule that a claim may never exceed its
evidence. Retention also preserves the audit trail of what the project
believed and when, which a rewrite destroys.

### 5.4 Sequence

1. Freeze one pilot subject identity.
2. Add the object schema alongside the existing JSON; do not replace anything.
3. Backfill IDs with read-only adapters that map old records to observations.
4. Dual-write new observations.
5. Make one manifest authoritative for the pilot.
6. Flip `evidence_currency.py` to query mode for the pilot.
7. Retire embedded-digest fields only after the pilot's consumers read IDs.

Each step is reversible, and none requires a big-bang rewrite.

---

## 6. What this does not fix

- It does **not** validate any cryptographic property. Vectors, timing
  evidence and the relevant courts are still required, and this model is not
  one of them.
- It does **not** replace compiled ABI verification. An L4 build/link result
  remains distinct from an L7 functional result.
- It does **not** make an unmeasured claim measured. The 169 no-observation
  records stay unobserved until someone runs the measurement.
- It does **not** establish completeness, soundness, or `SAFE_COMPATIBLE`
  status for any consumer family.
- It does **not** by itself repair the two live cycles; it removes the
  embedded-digest shape that lets them exist, which is a different claim.
- It does **not** decide which identity is correct; that remains a human
  decision (§7).

---

## 7. Decisions a human must make

At minimum:

1. **Whether to migrate at all**, versus keeping the current record model and
   relying on the ordered whole-chain re-emission in
   `docs/RE-FREEZE-PLAN.md`.
2. **Which identity the first qualification manifest selects**: current HEAD,
   a frozen candidate `S`, a per-claim observed identity, or a new
   `generated_at`-style identity.
3. Whether the 192 partly-stale and 169 no-observation records are re-measured
   under budget or explicitly declared unmeasured.
4. Whether currency is a merge gate or an informational report.
5. Who owns the identity-field definitions and who signs the manifest.
6. Whether historical observations of withdrawn claims are retained
   (recommended) or archived outside the active store.

Until those decisions are recorded, this document is a proposal for any change
that would touch a record, a producer or a gate.

---

## 8. Adoption for tooling (2026-12-07)

Option D — the "two fields" option, also called B in the re-emission plan — is
adopted **for tooling only**. It changes no record, no producer output and no
gate. It makes the distinction between an observation time and a generation
time machine-checkable and queryable.

### 8.1 Field semantics

`forensics/tools/record_identity.py` defines seven identity fields:

| field | meaning |
|---|---|
| `subject_source` | commit whose measured bytes were observed |
| `subject_artifact` | optional sha256 of the measured binary/archive |
| `observed_at` | commit of the measurement |
| `generated_at` | commit/date at which the record file was written |
| `producer_digest` | sha256 of the producing tool |
| `input_digests` | measured input path → sha256 |
| `supersedes` | a **backward** reference to a prior record's content address |

`identity_key(record)` is the content address over the immutable observation
fields; `generated_at` is deliberately excluded, so rewriting metadata does not
change the identity of the observation. `validate` rejects a `generated_at`
substituted for `observed_at`, a self- or forward-referencing `supersedes`, and
a `subject_source` that equals `generated_at` while the measured inputs differ
from that commit. The backward-compatible reader maps legacy `baseCommit` /
`identity.baseCommit` onto `observed_at`, and marks a record with no commit
declaration `NO_OBSERVATION`; it never invents an observation time.

### 8.2 The rule

**Regenerating an upstream record creates a new observation object; it never
invalidates a historical claim.** A consumer that needs a current observation
queries for one at the selected identity; it does not re-stamp the old record.
The read-only freshness query (`evidence_currency.py --freshness`) classifies
records as `CURRENT`, `DRIFTED`, `NO_OBSERVATION` or `INCONSISTENT` and writes
nothing.

### 8.3 What is not claimed

The 38 re-emissions recorded in `docs/TODO-LEDGER.md` remain **NOT_RUN**. No
record has been re-based, re-pinned or migrated, and no item in the ledger is
closed by this adoption. The freshness query is a report; it is not evidence
that the backlog is cleared.
