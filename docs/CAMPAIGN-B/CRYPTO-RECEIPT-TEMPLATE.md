# Cryptographic Assurance Receipt — template (assumption-aware, §35)

Status: **template only.** This file makes no claim about any algorithm. It
defines the fields a cryptographic assurance receipt must carry so that a claim
can be bound to an exact identity *and* to the assumptions it silently depends
on. Copy it, fill every field, and delete nothing: an unfilled field is recorded
as `UNVERIFIED` or `NOT_RUN`, never omitted (AGENTS.md §8, §11, §14, §17, §22;
`docs/EARNED-TRUST.md` Articles 1–4 and 10).

The purpose is the failure this campaign has already paid for: a receipt that is
internally consistent but silently detached from the mathematical assumption, the
specification, or the artefact that was actually executed. **A green functional
result is not a cryptographic result** (§8), and **an evidence set is not
applicable to an assumption it never named** (§22).

---

## 0. Receipt identity

| Field | Value |
|-------|-------|
| Receipt id | `<stable id>` |
| Written (UTC) | `<ISO-8601>` |
| Author / independent reviewer | `<who>` / `<who, different trust domain>` |
| Source candidate `S` | `<commit hash>` — every build-relevant input (`src/`, `Cargo.toml`, `Cargo.lock`, `build.rs`, build scripts, verification tools, test definitions) |
| Evidence commit `E` | `<commit hash or "uncommitted">` — receipts/atlases only; moving `HEAD` by `E` must not change `S` |
| Evidence axis claimed | `Compatibility` / `Safety` / `Cryptography` (name only what is proven; never let one stand in for another) |

If `S` and the measured artefact differ, the receipt is invalid: stop and
re-freeze (§22). If any field below is filled from a *different* candidate than
`S`, the receipt is **NOT_APPLICABLE**, not "approximately right".

---

## 1. Algorithm and parameter set

- Algorithm: `<e.g. ML-KEM>`
- Parameter set / variant: `<e.g. ML-KEM-768; key sizes; symmetric primitive variant>`
- Mechanism id in the Campaign-B graph: `<e.g. MLKEM_768>`
- Family: `<e.g. ML-KEM>`
- Distinguishing variants are listed separately; a receipt for one parameter set
  never transfers to another (naive parameter transfer is exactly the error this
  section exists to prevent).

## 2. Applicable specification (or `UNVERIFIED`)

| Item | Value | State |
|------|-------|-------|
| Normative document | `<identifier + version>` or `UNVERIFIED` | `RETRIEVED` / `UNVERIFIED` / `BLOCKED:<reason>` |
| Document hash | `<sha256 or —>` | — |
| Parameter sets checked against the normative text | `<list or NOT_RUN>` | — |
| Test vectors bound to that document | `<source + hash or NOT_RETRIEVED>` | — |

Rules:

- A project-site claim of standardisation is a **self-description**, not a
  normative source (see `docs/CAMPAIGN-D/FRODOKEM-ADMISSION.md` §1).
- If the normative text was not retrieved, write `UNVERIFIED` and preserve the
  blocker. Do not reconstruct a specification from memory or from a summary.
- HQC: no NIST-standard compliance may be claimed before the **final** FIPS is
  pinned (identifier + version + hash). A selection announcement is not a
  standard.

## 3. Mathematical assumptions

List each assumption node the claim depends on. Cite ids from
`docs/CAMPAIGN-B/assumptions.json`; do not invent ids and do not reuse a
structured assumption for an unstructured scheme.

| Assumption id | kind | health_state | role in this claim |
|---------------|------|--------------|--------------------|
| `<e.g. MODULE_LWE>` | `<kind>` | `<state>` | `<uses hardness of …>` |
| … | … | … | … |

- If the scheme is a **candidate** whose assumption node is candidate-only (no
  dependents — e.g. `LWE`, `RING_LWE`, `CODE_DECODING`), say so: the node exists
  for diversification bookkeeping and implies **nothing** about any implemented
  mechanism.
- **No numeric security estimate is written here** — no probability, bit-security
  figure, or NIST category number. If a numeric claim is unavoidable it belongs
  to a separate, explicitly labelled estimate with its own evidence, never to
  this receipt's assumption table.

## 4. Security model

- Model: `<e.g. IND-CCA2 in the (Q)ROM; EUF-CMA; PRP; AEAD integrity>`
- Adversary capabilities assumed: `<oracles, query bounds, state model>`
- Reduction relied on: `<source id / obligation id / repo path / UNVERIFIED>`
- Whether the reduction was re-derived or retrieved: `<yes/no; if no, UNVERIFIED>`
- Constant-time / secret-dependent-flow requirement: `<target arch, compiler,
  feature dispatch and build profile — or NOT_RUN>`

A model stated but not checked is `UNVERIFIED`. Source-level intent is not
constant-time behaviour (§5, §12; Article 8).

## 5. Implementation source identity

| Field | Value |
|-------|-------|
| Source commit | `<hash == S>` |
| Source tree digest | `<hash>` |
| Files/mechanisms in scope | `<paths or mechanism ids>` |
| Unsafe boundary ids touched | `<ids or none>` |
| Obligations discharged by this change | `<ids or none>` |

## 6. Artifact identity

| Field | Value |
|-------|-------|
| Artifact sha256 | `<hash>` |
| Build id / short id | `<id>` |
| SONAME / ABI target | `<soname>` |
| Toolchain | `<rustc, cargo, cc, ld versions>` |
| Build profile + court cap + observed peak | `<profile; cap; peak>` |
| Rebuilt in this unit | `yes` / `no` |

The artefact the consumer executed must be the artefact hashed here. A locally
rebuilt binary that does not match this row makes the receipt `NOT_APPLICABLE`.

## 7. Verification toolchain

| Instrument | Version | Scope actually run | Result |
|------------|---------|--------------------|--------|
| e.g. Wycheproof / ACVP vectors | `<version, corpus commit>` | `<operations>` | `<pass/fail/coverage>` |
| Miri (Stacked / Tree Borrows) | `<version>` | `<tests>` | `<result>` |
| Kani / CBMC | `<version>` | `<harness>` | `<result>` |
| dudect / ctgrind | `<version>` | `<op, build profile>` | `<result>` |
| Differential court vs authority | `<authority build id>` | `<courts>` | `<result>` |

Absence of detected leakage is not a proof of constant time; ACVP vectors are
not a validation certificate (§11). Name what was and was not covered.

## 8. Consumer execution scope

- Consumer / workload: `<e.g. curl TLS 1.3 GET; OpenSSH ECDSA sign>`
- Consumer binary hash: `<hash>` — bound, not "a recent build"
- Reachability: `LINKED` / `NO_PATH` / `EXECUTED` (state each)
- Negotiated mechanism observed at runtime: `<group/sig id or NONE>`
- What execution does **not** establish: `<e.g. a 200 OK is not PQ execution>`

A consumer's successful run is compatibility evidence only; it does not confer
safety or cryptographic assurance (§7, §8).

## 9. Supporting evidence

- Receipts / atlases / probes: `<repo-relative paths>`
- Each entry carries: `<hash>` and `<which candidate it binds to>`
- Known gaps in the evidence set: `<or none>`

## 10. Outstanding obligations

| Obligation id | State | What would discharge it |
|---------------|-------|-------------------------|
| `<id>` | `OPEN` / `UNVERIFIED` / `ESTABLISHED` | `<gate>` |

- Every obligation not discharged here is listed, **not summarised away**.
- `NOT_RUN` is recorded with the gate that will run it. Deferred is never pass
  (Article 3).
- Hidden obligations must be `0`; if one is found, report it and **block
  graduation** (§0, §7).

## 11. Known cryptanalytic developments

- Relevant published developments: `<citation + date + applicability>`
- Effect on the named assumptions: `<none demonstrated / asymptotic / concrete /
  UNKNOWN>`
- If a development weakens an assumption but no concrete attack on an
  implemented parameter set is established, say **exactly that**; do not upgrade
  an asymptotic result into a concrete break, and do not dismiss a real
  development as irrelevant.
- If no survey was performed, write `NOT_RUN` — never "none known" by default.

## 12. EXPLICIT NON-CLAIMS

State every claim this receipt does **not** make. At minimum, as applicable:

- No conformance to `<specification>` unless §2 is `RETRIEVED` and checked.
- No numeric security level, bit-security figure, or NIST category.
- No constant-time / side-channel property unless §4 and §7 measured it.
- No memory-safety property beyond what §7's instruments covered.
- No claim that a candidate algorithm is implemented or admitted (for
  `NOT_IMPLEMENTED` / `NOT_ADMITTED` candidates: there is no code to assess).
- No inherited safety from a shared mechanism: discharging one mechanism does
  not graduate a consumer that depends on many (§7).

## 13. Invalidatable-by

The receipt ceases to hold if any of the following changes; re-freeze `S` and
re-run the affected gates:

- any build-relevant input (`src/`, `Cargo.toml`, `Cargo.lock`, `build.rs`,
  build scripts, verification tools, test definitions);
- the normative specification or its pinned identity (§2);
- the parameter set or variant (§1);
- the verification toolchain version, when the result depends on it;
- a cryptanalytic development that materially changes §11;
- the consumer binary hash (§8);
- correcting a defect in any instrument that produced §7's results.

---

## 14. Evidence-applicability rule

Two distinct failure modes must be told apart; they do not share a remedy.

| Failure | Meaning | Remedy |
|---------|---------|--------|
| **Wrong evidence** | The evidence was produced against a *different* candidate, parameter set, specification, toolchain or consumer binary than the one this receipt names. The evidence is **not about this claim at all.** | Re-bind: rebuild from `S` and regenerate the evidence against the exact artefacts (§22). The old evidence remains valid for *its* candidate; it is simply not applicable here. |
| **Assumptions became inadequate** | The evidence is correctly bound and was sound **when produced**, but a named mathematical assumption has since weakened, been superseded, or a known cryptanalytic development now bears on it. The measurement is still true; the *inference from it* no longer holds. | Do **not** rerun the measurement and call it fixed. Re-adjudicate the assumption (§3), update §11, and withdraw the claim until the assumption is re-established. Record the change; do not erase what was believed (Article 10). |

Rules that follow:

1. **Applicability is bound to identity.** Evidence is tied to its exact source
   identity and declared contract scope (§22). An unrelated edit preserves it; an
   edit to the shared owner, contract, or a relied-on precondition invalidates it
   and its dependent closure.
2. **Failure to prove non-impact is impact.** If the dependency graph cannot
   prove an edit did not affect the mechanism, treat the evidence as invalid
   (§22).
3. **Reusing evidence across candidates is a wrong-evidence error**, even when
   the numbers still match.
4. **A weakening assumption does not invalidate the measurement**, but it
   invalidates the security claim built on it. Both are recorded; neither is
   silently dropped.
5. **A correction preserves what was believed** (Article 10): the superseded
   receipt is referenced, not deleted.

---

## 15. Sign-off

| Check | State |
|-------|-------|
| Every field filled or explicitly `UNVERIFIED` / `NOT_RUN` | `<yes>` |
| Assumption ids resolve in `docs/CAMPAIGN-B/assumptions.json` | `<yes>` |
| Artefact hash matches the executed consumer binary | `<yes>` |
| Hidden obligations = 0 | `<yes/no>` |
| Non-claims complete | `<yes>` |
| Independent reviewer ≠ author | `<yes>` |

`VERDICT: <SAFETY_DISCHARGED | SAFE_COMPATIBLE | NOT_RUN | BLOCKED | NOT_APPLICABLE>`

A verdict never exceeds the evidence above it (Article 1). This template itself
asserts no verdict.
