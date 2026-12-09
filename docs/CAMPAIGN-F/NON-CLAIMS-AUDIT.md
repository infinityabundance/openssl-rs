# Campaign F — §50 non-claims audit

Adjudication of the plan's §50 "never-claim" statements against the repository
documentation. Written by a bounded adjudication subagent; no build, no `src/`
change, no commit, no edit of any audited document.

**Verdict: 13 of 13 `NOT_VIOLATED`.** One item (NC-1) is **borderline** and is
escalated as a proposed hardening rather than a violation. No document was
edited; where a correction is proposed it is named and left to the orchestrator.

---

## 0. Scope, identity, and what this audit is not

### 0.1 Which 13 statements

The plan document's §50 text is **not in this repository**. The only in-tree
enumeration of exactly thirteen never-claim statements is
`docs/CAMPAIGN-A/01-RESEARCH-ADMISSION.md` §8 ("NON-CLAIMS (every claim this
record does **not** establish)"), which is quoted verbatim below. This audit
therefore adjudicates those thirteen. If the plan's §50 list differs, this
document is evidence about the in-tree list and must be re-issued against the
plan text — it is not evidence about a list it did not read.

### 0.2 What was searched

Targeted phrase scans over `**/docs/**/*.md` plus the campaign JSON and the
campaign tools, for the claim forms each non-claim forbids:

| probe | patterns |
|---|---|
| practical break | `breaks? (ML-KEM\|ML-DSA)`, `ML-KEM is (broken\|compromised)`, `practically break` |
| formal verification as fact | `lean (kernel\|proof\|4)`, `mechanically verified`, `proof assistant`, `formally verified` |
| truth adjudication | `immune`, `not affected`, `unaffected by`, `no known quantum/practical attack` |
| reconstruction | `reconstructed from memory`, `from memory`, `recall` |
| standards as verified | `18033-2`, `CSWP 39` |
| numeric security | `bit.security`, `security level`, `nist category`, `NN-bit` |
| hybrid interop claims | `X25519MLKEM768` across all docs |

Files with matching prose were read in full around the match; files with no
match were not read. **This is a targeted scan, not a proof of absence**
(`docs/EARNED-TRUST.md` Article 4): a document could restate a forbidden claim in
words none of these patterns matches.

### 0.3 Limits of the corpus

- `docs/CAMPAIGN-A/raw/` holds **verbatim source excerpts** with hashes in
  `sources.json`. A number or claim inside a quoted excerpt is the source's
  assertion, labelled as such; it is not this repository asserting it.
- `docs/DECISIONS.md` is an append-only historical record. Historical statements
  about what was believed at a commit are not current claims (Article 10), and
  the audit did not treat them as current.
- `docs/NON_CLAIMS.md` is the project's standing constitution and is consistent
  with every item below.

---

## 1. The thirteen statements

### NC-1 — Mathematical correctness not verified · **NOT_VIOLATED (borderline)**

> "I did not verify the paper's mathematical correctness. No proof was read (the
> PDF was not extractable), and no Lean proof was executed."

**Evidence.** `docs/CAMPAIGN-A/01-RESEARCH-ADMISSION.md` §3(a) records the printed
theorem as `UNVERIFIED` ("Existence ≠ content"), §6 closes with "it is **not** an
independent evaluation", and §8.1 states the non-claim. No document states that
the theorem was checked. `docs/CAMPAIGN-A/00-STATE-SNAPSHOT.md` and the three
handoffs repeat `BLOCKED:no-extractable-text`.

**Borderline (reported, not violated).** `docs/CAMPAIGN-B/assumptions.json`
records `MODULE_LWE` and `MODULE_SIS` as `health_state: ASYMPTOTIC_WEAKENING`.
`docs/CAMPAIGN-B/ASSUMPTION-GRAPH.md` §3 defines that state as "a **published**
asymptotic result erodes the believed hardness in the limit, with no concrete
attack" and says the result "is **not** recorded as a break". That is a report of
the published claim, not a verification of its mathematics, so it does not
contradict NC-1 — but a reader can take a `health_state` as an assessment. A
skillful reviewer would want the basis tagged. **Proposed hardening (do not apply
here):** add a `health_state_basis: "REPORTED_UNVERIFIED"` field (and a
`validate.py` check) or a sentence in `ASSUMPTION-GRAPH.md` §3 stating that
`ASYMPTOTIC_WEAKENING` on both lattice nodes is recorded from the admitted
research, not derived by this project.

### NC-2 — Lean/nanoda verification not run · **NOT_VIOLATED**

> "I did not run the Lean/nanoda verification. The README *claims* it; I did not
> reproduce it. Category (c) is `REPORTED`, not `ESTABLISHED_BY_ME`."

**Evidence.** §3(c) is `REPORTED, NOT RUN BY ME` with "A README claim of mechanical
verification is not a mechanical verification"; §8.2; §9 blocker "Lean/nanoda
replay not run"; `docs/HANDOFF-2026-12-01-CAMPAIGN-AB.md` and
`...-ABE.md`/`...-ABCDE.md` all record `NOT_RUN`. A repo-wide scan for
`lean (kernel|proof|4)`, `mechanically verified` finds no document asserting
execution. `docs/FRC-TODO.md` describes this project's own (Kani/`ring_identity`)
verification, which is unrelated and makes no claim about the paper.

### NC-3 — Lean statements vs printed paper not established · **NOT_VIOLATED**

> "I did not establish that the Lean statements match the printed paper."

**Evidence.** §3(e) records the formalization as "**not** identical to the paper"
(log-factor differences, substituted subroutines, two unformalized remarks) and
notes `docs/departures.md` was not retrieved; §8.3 states the non-claim; §9 lists
`docs/departures.md` as an open blocker. No document asserts an alignment between
the Lean development and the printed paper.

### NC-4 — Peer review not established · **NOT_VIOLATED**

> "I did not establish peer review. Category (b) is `NOT_RUN`."

**Evidence.** §3(b) is `NOT_RUN` with "CIRG (#5) and Peikert (#6) are commentary,
not review"; §8.4; §9 "No independent review"; handoffs record the same. No
document describes the result as peer-reviewed or refereed.

### NC-5 — Resource estimate not verified · **NOT_VIOLATED**

> "I did not verify any resource estimate. '>2^1000 quantum ops' is reported, not
> reproduced; no cost model was audited."

**Evidence.** The figure appears **only** attributed: §2.3 quotes CIRG and Peikert
verbatim, §3(g) is `REPORTED, NOT REPRODUCED`, §6 repeats it as what the sources
claim, §8.5 states the non-claim. A repo-wide scan for `2^1000` finds no other
document. No cost model is presented as audited.

### NC-6 — No practical compromise established · **NOT_VIOLATED**

> "I did not establish any practical compromise of ML-KEM/ML-DSA — the retrieved
> sources explicitly say the opposite at these parameters."

**Evidence.** §3(i) records practical compromise as `CONTRADICTED by all
retrieved sources` (attributed), §6 answers "Does the retrieved result *establish*
a break?" with "**No.**" for all six parameter sets, and both hedges travel with
the table. `docs/CAMPAIGN-B/ASSUMPTION-GRAPH.md` §3 says the result is "**not**
recorded as a break". A repo-wide scan for `breaks? (ML-KEM|ML-DSA)` and
`ML-KEM is broken/compromised` returns **no matches**.

### NC-7 — Converse safety claim not established · **NOT_VIOLATED**

> "I did not establish the converse safety claim ('ML-KEM/ML-DSA are therefore safe')."

**Evidence.** §8.7 states it; §6's second hedge says larger parameters are not
automatically safe and quotes the sources recommending hybridisation as risk
management, not proof. `docs/CAMPAIGN-B/ASSUMPTION-GRAPH.md` §4 rule 3 says
"Larger parameter sets are not automatically safe". `docs/NON_CLAIMS.md` §3
forbids a cryptographic-security claim from parity. A scan for `is/are safe`,
`therefore safe` finds no qualifying assertion.

### NC-8 — SLH-DSA exposure not studied · **NOT_VIOLATED (noted)**

> "I did not study SLH-DSA's exposure to this result."

**Evidence.** §5.6 records only that SLH-DSA is hash-based and that "no retrieved
source asserted any effect on SLH-DSA"; §8.8 states the non-claim;
`docs/CAMPAIGN-B/ASSUMPTION-GRAPH.md` §3 says the result "is not applied to
SLH-DSA". **Note:** `docs/CAMPAIGN-E/RECEIPT.md` §4 calls SLH-DSA "a genuinely
diverse family" and uses its twelve mechanisms as the migration alternative for a
Module-LWE event. That is a statement of structural diversity (hash-based vs
lattice), not a study of SLH-DSA's exposure to the asymptotic result, and it is
consistent with NC-8. No document claims SLH-DSA is unaffected by the research.

### NC-9 — `docs/departures.md` / papers / `proof/` not read · **NOT_VIOLATED**

> "I did not read `docs/departures.md`, the four papers, or `proof/`. Only the
> README and file listing were retrievable."

**Evidence.** §1 records `BLOCKED:no-extractable-text` for the paper object, §2
states only README/file-listing content was retrieved, §3(e) says `departures.md`
"was not itself retrieved", §8.9 states the non-claim, §9 lists it as a blocker.
`sources.json` records the retrieval status and a hash per excerpt; no document
summarises a departure it did not read.

### NC-10 — CSWP 39-upd1 and ISO/IEC 18033-2 Amd 2 not verified · **NOT_VIOLATED**

> "I did not verify the `-upd1` CSWP 39 revision, nor ISO/IEC 18033-2 Amd 2."

**Evidence.** §7 records CSWP 39 as `PARTIAL` (the `-upd1` revision `UNVERIFIED`;
four URLs returned 404) and ISO/IEC 18033-2 Amd 2 as `UNVERIFIED` (HTTP 403,
"Existence and amendment status are **not** asserted here"); §8.10; §9 blockers.
`docs/CAMPAIGN-D/FRODOKEM-ADMISSION.md` §1 calls ISO standardisation a **project
self-description**, records the catalogue entry `BLOCKED:http-403`, and sets
`spec_status: UNVERIFIED`. The handoffs repeat `BLOCKED`. A scan for `18033-2` and
`CSWP 39` finds no document asserting either as verified.

### NC-11 — No reconstruction from memory · **NOT_VIOLATED**

> "I did not reconstruct any unretrieved content from memory, the brief, or
> summaries."

**Evidence.** §1 and §10 state that no content was reconstructed and that any
non-source text is marked `TRANSCRIPTION NOTE` or `INTERPRETATION CAVEAT`;
unavailable facts are `UNVERIFIED`/`BLOCKED`. `docs/CAMPAIGN-B/CRYPTO-RECEIPT-TEMPLATE.md`
§2 carries the same rule forward ("Do not reconstruct a specification from memory
or from a summary"). A scan for `reconstructed from memory` finds only documents
**asserting they did not** (and `docs/DECISIONS.md` defect retrospectives about
recalled constants, which are corrections, not reconstructions presented as
source).

### NC-12 — Blog/statement/thread truthfulness not adjudicated · **NOT_VIOLATED**

> "I did not adjudicate whether the blog/statement/thread are truthful. They are
> recorded as claims with provenance, not as facts about the world."

**Evidence.** `sources.json` records `status` (`FETCHED`/`VERIFIED`/`PARTIAL`/
`BLOCKED`) and `category` per source — retrieval statuses, not truth verdicts —
and the blog entry's `notes` say "comments are attributed, not endorsed". §8.12
states the non-claim; §3 labels commentary as commentary. No document describes a
blog or thread statement as established fact.

### NC-13 — No bit-security number asserted · **NOT_VIOLATED**

> "No bit-security number for any parameter set is asserted by this document."

**Evidence.** §8.13 states it; every parameter-set row in §6 gives a *does-it-break*
answer, not a security level. `docs/CAMPAIGN-B/assumptions.json` stores no
numeric security field, and `validate.py` refuses `probability`, `bits`,
`confidence`, `security_level` and `bit_security` at any depth (negative control
`validate-negative.log` fires on `bits`). `forensics/tools/cbom_check.py` refuses
a forbidden numeric security field and `cbom.cdx.json` carries no
`nistQuantumSecurityLevel`/`classicalSecurityLevel` (`docs/CAMPAIGN-B/CBOM.md` §5).
The only number near this class is the attributed attack-cost floor
">2^1000 quantum ops", which is a quoted cost estimate, not a bit-security level.
A scan for `bit.security`, `security level`, `nist category`, `NN-bit` finds no
assertion.

---

## 2. Adjacent findings (not §50 violations)

These are identity/honesty defects found while auditing. None violates a §50
statement; each is reported so it is not read as a pass.

| id | finding | proposed correction |
|---|---|---|
| F-1 | `docs/CAMPAIGN-B/CBOM.md` §4 and `cbom-export.log` record graph `9103f0a3…` and BOM `3bbaeefb…`; the committed graph/BOM are `5d31c56a…` and `1449e602…`. The committed BOM is current and `cbom_check` passes, but the recorded reproduction log no longer reproduces it (Article 2). | re-run `forensics/tools/cbom_export.py`; update the three lines in `CBOM.md` §4. |
| F-2 | `forensics/campaign-verify.py` is not in `HEAD` (`git cat-file -e` exits 128) while its logs are committed. | add the tool to the commit. |
| F-3 | `docs/CAMPAIGN-E/RECEIPT.md` binds to graph `9103f0a3…`; HEAD's graph is `5d31c56a…`. The rehearsal was observed to re-run byte-identically at HEAD, so the evidence survives; the receipt's digest is historical. | add a supersede line naming `5d31c56a…` and the identical re-run. |

---

## 3. Verdict

| status | count |
|---|---|
| `NOT_VIOLATED` | 13 |
| `VIOLATED` | 0 |

No document in the audited corpus overclaims any of the thirteen statements.
The one item that sits closest to the line (NC-1's `ASYMPTOTIC_WEAKENING`
encoding) is a reporting-clarity matter, not a contradiction, and its correction
is proposed above without editing the artefact.
