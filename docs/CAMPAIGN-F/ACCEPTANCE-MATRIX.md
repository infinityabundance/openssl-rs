# Campaign F — honest acceptance adjudication

Standing standard: `AGENTS.md` §§7, 8, 17, 22, 23, 24, 25, and `docs/EARNED-TRUST.md`.
This document adjudicates the acceptance criteria of the plan against the
**committed** Campaign A–E artefacts. It is evidence commit `E` about source
candidate `S`; it changes no code and claims no result the artefacts do not carry.

**Nature of this unit: documentary adjudication.** No build, `cargo`, `rustc`,
test, benchmark, vector replay or consumer run was performed. Only deterministic,
code-free Python checks were executed. `src/` is untouched.

---

## 1. Identity

| field | value |
|---|---|
| Source candidate `S` | `abe2078d84d44e4f6d713a2446b0e3994ec01d8c` (`git rev-parse HEAD`, 2026-12-01 19:20 −05:00) |
| Evidence commit `E` | this `docs/CAMPAIGN-F/` set, uncommitted at adjudication |
| Graph consulted | `docs/CAMPAIGN-B/assumptions.json`, sha256 `5d31c56a1cbf740a5b65610375fa49d3f5e898701e786d44d5616fd44a369a21` |
| Rehearsal inputs | `docs/CAMPAIGN-E/incidents.json`, sha256 `d7d1de65e527d2e0afce5a9cfc5227190b86e2a594b284508a283a28281ff7c2` |
| Reproduction entry point | `forensics/campaign-verify.py`, sha256 `ee38ed909c392c9f4fdd731d01dffbd83521bc5cea9d02083fdfe0a337ce0569` — **not in `HEAD`** (finding F-2) |
| Host memory at start | `free -g`: total 45, used 38, free 5, buff/cache 2, **available 6**; swap 45/45/0 |

### 1.1 Status vocabulary

| status | meaning |
|---|---|
| `DEMONSTRATED` | a committed artefact establishes the criterion **for the scope stated in its justification**, with a control where one applies |
| `PARTIAL` | the mechanism exists and is inspectable, but a named sub-part is absent, unverified or explicitly hedged |
| `NOT_DEMONSTRATED` | an artefact addresses the criterion but does not establish it |
| `NOT_RUN` | no admissible attempt was made (normally the §24.4 build gate); **never PASS**, never counted toward acceptance |

**`NOT_RUN` is not `PASS`.** No criterion below is promoted above the evidence it
has, and no green structural check is read as a safety, cryptographic or
compatibility result (§8).

---

## 2. §51 minimum — 10 criteria

| id | criterion | status |
|---|---|---|
| 51-1 | versioned, independently inspectable assumption inventory | **DEMONSTRATED** |
| 51-2 | defensible assessment of the triggering research | **PARTIAL** |
| 51-3 | exact assumption → algorithm/parameter-set mapping | **PARTIAL** |
| 51-4 | strengthened ML-KEM/ML-DSA/SLH-DSA implementation evidence | **NOT_RUN** |
| 51-5 | explicit FrodoKEM/HQC admission path | **DEMONSTRATED** |
| 51-6 | standardized hybrid interoperability vs independent authorities | **NOT_RUN** |
| 51-7 | policy enforcement without unauthorized downgrade | **NOT_RUN** |
| 51-8 | candidate-bound PQ execution through real consumers | **NOT_RUN** |
| 51-9 | reproducible mathematical + implementation entry point | **PARTIAL** |
| 51-10 | demonstrated simulated cryptanalytic incident response | **DEMONSTRATED** |
| 51-tail | preservation/invalidation of evidence + continued downstream mission | **PARTIAL** |

**Counts over the ten numbered criteria:** `DEMONSTRATED` 3 (51-1, 51-5, 51-10);
`PARTIAL` 3 (51-2, 51-3, 51-9); `NOT_RUN` 4 (51-4, 51-6, 51-7, 51-8);
`NOT_DEMONSTRATED` 0.

### 51-1 — inventory · DEMONSTRATED
`docs/CAMPAIGN-B/assumptions.json` (22 assumptions / 19 edges / 29 mechanisms /
39 properties / 13 obligations / 5 consumers / 14 sources, `schema_version`,
graph SHA-256) is validated by `validate.py` (exit 0, `VIOLATIONS: 0`, reproduced
at HEAD by this adjudication; negative control `validate-negative.log` fires),
projected to CycloneDX 1.6 (`cbom.cdx.json`, 29 components), bound to source
witnesses (29/29, `source-bind.log`), and was re-adjudicated by a non-author
(`docs/CAMPAIGN-E/RECEIPT.md` §2).
*Limit:* it inventories the declared 29-mechanism surface, not every OpenSSL
algorithm; `CBOM.md` §4 carries stale digests (F-1).

### 51-2 — research assessment · PARTIAL
`docs/CAMPAIGN-A/01-RESEARCH-ADMISSION.md` is a provenance-labelled assessment of
the **reported** result: verbatim excerpts (§2), epistemic categories a–i (§3),
limitations (§4), a per-set table at LOW–MEDIUM confidence (§6), 13 non-claims
(§8) and named blockers (§9). It is defensible as a scoped secondary-source
assessment and is **not** an independent evaluation: primary PDF text is
`BLOCKED:no-extractable-text`, (c) Lean/nanoda is `REPORTED, NOT RUN BY ME`, and
(b) peer review is `NOT_RUN`.

### 51-3 — exact mapping · PARTIAL
A family-level mapping exists (Campaign A §5.6, Campaign B §4.1) and a hedged
per-set table (six sets) exists in Campaign A §6. It is not **exact**: the graph
has one `MODULE_LWE` node for every parameter set, so `SYN-2026-001/002/003`
route to the same ten mechanisms (`docs/CAMPAIGN-E/RECEIPT.md` §4 finding 1), and
the per-set rows come from unretrieved secondary sources.

### 51-4 — implementation evidence · NOT_RUN
Every property `status` is `UNVERIFIED` and every obligation is `OPEN` or
`UNVERIFIED`; no obligation state moved (`docs/CAMPAIGN-E/RECEIPT.md` §5). No
build, vector replay, timing or constant-time result exists. Source bindings
prove code exists; they prove nothing about its behaviour.

### 51-5 — admission path · DEMONSTRATED
`docs/CAMPAIGN-D/ADMISSION-REGISTER.json` gives each candidate a specification
identity, an explicit `required_evidence` list, exact blockers and non-claims;
both are `NOT_ADMITTED` / `NOT_IMPLEMENTED`, and the register refuses to reuse
`MODULE_LWE` for FrodoKEM or to assert an unjustified edge. The criterion asks
for the **path**, which is explicit; it does not ask for admission.

### 51-6 — hybrid interoperability · NOT_RUN
There is no hybrid TLS path to interoperate: provider-level concatenation exists,
but `DEFAULT_GROUPS` omits every hybrid id, key-share paths are X25519-only, and
`X448MLKEM1024` has no TLS group metadata (`docs/CAMPAIGN-C/HYBRID-TLS-INVENTORY.md`
§1.1/§4; `SOURCE-BINDING.md` §6 `absence_notes`; `GAP-REGISTER.json` H-04, H-10,
H-13, H-19). RFC 9954/10024 were checked by title only, and no handshake ran.

### 51-7 — policy enforcement · NOT_RUN
No Campaign A–E artefact addresses crypto policy or downgrade at all (a search
for `policy`/`downgrade` across the campaign directories returns 0 matches).
There is no attempt and no evidence in either direction, so the criterion is
unaddressed rather than failed.

### 51-8 — candidate-bound PQ in consumers · NOT_RUN
curl and OpenSSH build and run, but no committed receipt names a negotiated
group, signature scheme, or PQ execution on the candidate path
(`docs/CAMPAIGN-C/DOWNSTREAM-EVIDENCE.md` §§2–4; D-02…D-12). The only recorded
`X25519MLKEM768` negotiations are four **authority** rows in the atlas. The
atlas-vs-phase17 specimen identity disagreement (`docs/SEAL-CENSUS.md:835`)
forbids transferring a row between them. `docs/PHASE-17-DOWNSTREAM-SEAL.md:325-333`
records the candidate sending a 38-byte X25519 share only.

### 51-9 — reproducible entry point · PARTIAL
`forensics/campaign-verify.py` (exit 0; 6 RUN PASS, 3 `NOT_RUN`; `--inject-failure`
exits 1) reproduces the deterministic, code-free evidence and names the stages
that did not run — the honest behaviour `COMPACT-VERIFY.md` claims. But it
reproduces the **structural** axis only: the mathematical stage (Lean/nanoda) and
the implementation stage (build, vectors, consumers) are `NOT_RUN`. The tool is
also untracked at `HEAD` (F-2), so the entry point is not part of `S`.

### 51-10 — simulated incident response · DEMONSTRATED
`docs/CAMPAIGN-E/` provides 12 events (8 real-category, 3 hybrid, 1 canary) over
the graph, with affected/unaffected/migration/required-evidence/preserved-evidence
sections, an authored-vs-derived `EVIDENCE_CROSSCHECK: MATCH`, a canary
(`AFFECTED: 0` with the full unaffected set), a survivorship mutation control
(`--invert-combiner`), and determinism. Observed by this adjudication:
`rehearse.py --all` exits 0 and is **byte-identical** to the committed
`rehearsal.log` at HEAD. It is explicitly `SYNTHETIC`: it closes no obligation and
says nothing about the binary.

### 51-tail — preservation + downstream mission · PARTIAL
The preservation/invalidation **rule** is modelled and reproducible (unaffected
sets enumerated; source binding invalidates on edit; re-run identical at HEAD).
The downstream mission is not executed (no consumer run, no PQ execution), and
the E receipt's graph digest is historical (F-3).

---

## 3. §52 frontier — 6 criteria

| id | criterion | status |
|---|---|---|
| 52-a | assumption change → mechanically checkable **scoped** claim-impact | **PARTIAL** |
| 52-b | consumer migration preserves unaffected evidence | **NOT_DEMONSTRATED** |
| 52-c | diverse configuration's **exact** surviving guarantees under stated compromise | **PARTIAL** |
| 52-d | complete vertical chain spec → machine code → consumer | **NOT_RUN** |
| 52-e | reproducible cryptanalytic shock benchmark | **NOT_DEMONSTRATED** |
| 52-f | DSFB/FRF materially improve detection/adjudication/cost | **NOT_DEMONSTRATED** |

**Counts:** `DEMONSTRATED` 0; `PARTIAL` 2 (52-a, 52-c); `NOT_DEMONSTRATED` 3
(52-b, 52-e, 52-f); `NOT_RUN` 1 (52-d). **No frontier criterion is fully
demonstrated.**

### 52-a — scoped claim impact · PARTIAL
`impact.py` computes a deterministic closure over assumptions → properties →
obligations → consumers with explicit unaffected sets (`impact-*.log`), and every
edge is validated and source-bound. It is not **claim**-scoped in the earned-trust
sense (no link to claim ids), and it is conservative rather than exact (one
`MODULE_LWE` node for three threat scopes).

### 52-b — migration preserves evidence · NOT_DEMONSTRATED
`PRESERVED EVIDENCE` is a model-level enumeration of unaffected nodes. No
consumer was migrated, and the hybrid TLS path needed for a PQ migration is
absent, so no conservation of unaffected evidence was observed.

### 52-c — exact surviving guarantees · PARTIAL (mechanism level)
`hybrid-surviving.log` shows all four hybrids `SURVIVES` for `SYN-2026-010/011`
and `FAILS` for `SYN-2026-012`, and `hybrid-inverted.log` shows the outcome
follows the `AT_LEAST_ONE` model, not a constant. But "exact" is not established:
the survivorship is a **stated** combiner property whose SP 800-227/RFC 9954
binding is `UNVERIFIED` (`docs/CAMPAIGN-E/RECEIPT.md` §10.5), the graph
over-approximates with one `EC_DH_CDH` and one `MLKEM_INDCCA_REDUCTION`, and the
hybrid is provider-only, so the guarantee is not about a negotiated key.

### 52-d — vertical chain · NOT_RUN
`docs/EARNED-TRUST.md` Article 7 states directly that **no source-to-binary
correspondence is established**; there is no built artefact and no consumer
transcript bound to one. The chain is blocked at its first link.

### 52-e — shock benchmark · NOT_DEMONSTRATED
The rehearsal is deterministic but is not a benchmark: no metric, held-out
corpus, cost statistic or cryptanalytic input. Its own non-claim says
"demonstrates mechanism, not cryptanalysis".

### 52-f — DSFB/FRF · NOT_DEMONSTRATED
No DSFB/FRF experiment was run in this campaign. `AGENTS.md` §20 makes the
comparative ablation (vs AFL++, libFuzzer, LibAFL on held-out conversion defects)
the experiment that would earn the claim; nothing of the sort exists here.

---

## 4. Verdict

- **§51:** 3 DEMONSTRATED (of 10), 3 PARTIAL, 4 NOT_RUN, 0 NOT_DEMONSTRATED.
  The inventory, the admission path and the simulated incident response are real
  and reproducible; the research assessment, the mapping and the entry point are
  honest mechanisms with a named missing part.
- **§52:** 0 DEMONSTRATED, 2 PARTIAL at mechanism level (52-a, 52-c),
  3 NOT_DEMONSTRATED (52-b, 52-e, 52-f), 1 NOT_RUN (52-d).
- **Non-claims:** all 13 §50 statements audited in
  `docs/CAMPAIGN-F/NON-CLAIMS-AUDIT.md`; **none is VIOLATED**.
- Acceptance is **not** met. Four of the ten minimum criteria and every frontier
  criterion beyond mechanism level require a build and a runtime.

### 4.1 The single hard blocker

`AGENTS.md` §24.4. `free -g` at adjudication reported `available` 6 GiB with swap
free 0, so `cap = min(4g, 6 − 8g)` is below the 2 GiB floor: **no court, no
build, no test, no vector replay, no timing run, no consumer execution is
admissible.** Everything build-gated is `NOT_RUN` or `PARTIAL`, never `PASS`.
This is the same blocker recorded in `docs/CAMPAIGN-INDEX.md`, and it is the
single item that, when lifted, unblocks 51-4, 51-6, 51-7, 51-8, 52-d and the
strengthening of 51-2, 51-9, 51-tail.

---

## 5. Findings recorded, not repaired

These are identity/honesty defects found during the adjudication. This document
does **not** edit the other artefacts; the correction is proposed for the
orchestrator.

| id | finding | proposed correction |
|---|---|---|
| F-1 | `docs/CAMPAIGN-B/CBOM.md` §4 records `9103f0a3…` / `urn:uuid:9103f0a3-…` / `3bbaeefb…`; the committed files hash to `5d31c56a…` and `1449e602…`. `cbom-export.log` is the same pre-`source_refs` export. The BOM itself is current (`serialNumber` and `graph_sha256` = `5d31c56a…`) and `cbom_check` passes, but the recorded log no longer reproduces the committed BOM. | re-run `forensics/tools/cbom_export.py` into `cbom-export.log`; update `CBOM.md` §4's three lines. |
| F-2 | `forensics/campaign-verify.py` exists on disk but is **not in `HEAD`** (`git cat-file -e HEAD:forensics/campaign-verify.py` exits 128), while its logs are committed. The entry point is not part of `S`. | add the tool to the commit that carries its logs. |
| F-3 | `docs/CAMPAIGN-E/RECEIPT.md` binds to graph `9103f0a3…`; the committed graph is `5d31c56a…`. The logs were observed to re-run byte-identically at HEAD, so the routing evidence survives. | add a supersede line naming `5d31c56a…` and the identical re-run; preserve the earlier record (Article 10). |
| F-4 | `docs/CHECKPOINT.json` `source_commit` is `28170f76d` while `HEAD` is `abe2078d8`. | recorded here; the Campaign F checkpoint update is additive and does not rewrite the existing key. |

---

## 6. Method and reproduction

Bounded documentary reads of the campaign directories; five light, code-free
commands:

```
free -g
python3 forensics/campaign-verify.py --json          # exit 0, 6 RUN / 3 NOT_RUN
python3 forensics/tools/docs_consistency.py          # exit 0
python3 docs/CAMPAIGN-B/validate.py docs/CAMPAIGN-B/assumptions.json   # exit 0, VIOLATIONS: 0
python3 docs/CAMPAIGN-E/rehearse.py --all            # exit 0, byte-identical to rehearsal.log
```

The two verification commands are captured in
`docs/CAMPAIGN-F/campaign-verify.log` and `docs/CAMPAIGN-F/docs-consistency.log`.
No `src/` file was modified, no build or test was run, and nothing was committed
or pushed by this unit.
