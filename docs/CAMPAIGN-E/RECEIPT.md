# Campaign E — synthetic cryptanalytic incident rehearsal: receipt

Standing standard: `AGENTS.md` §§7, 13, 14, 15, 16, 22, 24, 25.
Written by a bounded adjudication subagent that did **not** author the Campaign-B
graph. No `src/` file was read for modification, no cargo/rustc/build/test/
benchmark command ran, and nothing was committed or pushed.

**Nature of this unit: `SYNTHETIC` and `SEGREGATED`.** Every incident in
`incidents.json` is fabricated to exercise the graph. No real cryptanalytic
result, vulnerability, product defect, randomness failure or side channel is
asserted anywhere in this directory. The rehearsal is segregated from `src/`,
from the crate, from the build and from every release configuration; nothing
here is a dependency of the crate (§20's segregation rule, applied by analogy).

---

## 1. Source identity

| field | value |
|---|---|
| source/evidence commit (`git rev-parse HEAD`) | `cef80ea7f00a99bf509f3341330aa9283efa5e13` (`cef80ea7f`, "campaign-b: assumption graph, validator and impact query, independently re-verified; checkpoint records the parallel campaign") |
| graph consulted | `docs/CAMPAIGN-B/assumptions.json` (19 assumptions / 19 edges / 29 mechanisms / 39 properties / 13 obligations / 5 consumers / 14 sources) |
| graph bytes (SHA-256) | `796ad9e34c4d48a836997f3fae9f437bfd5119883bee7ba9e554c5759d7d1e10` |
| graph identity note | The extended graph exists **only in the working tree** at the time of adjudication. `HEAD` (`cef80ea7f`) still contains the first increment (13 assumptions / 16 edges / 18 mechanisms / 24 properties / 8 obligations), and `docs/CAMPAIGN-B/{assumptions.json, validate.py, validate.log, ASSUMPTION-GRAPH.md, impact-MODULE_LWE.log}` are modified-not-committed. The analysis is therefore bound to the **digest above**, not to a commit that does not contain these bytes; the orchestrator's commit preserves them, and any later edit to the graph invalidates this adjudication (§22). |
| validator | `docs/CAMPAIGN-B/validate.py`, SHA-256 `bb820e42f118c6047fc0604aa995c65cde3869360126b982bbc89f05a06baa79` |
| incidents input | `docs/CAMPAIGN-E/incidents.json` (9 events, schema_version 1.0), SHA-256 `8f1df99202c132ac48467fcedba017c6d68c854d0aabc05999d6f0daa7363220` |
| rehearsal tool | `docs/CAMPAIGN-E/rehearse.py` (stdlib only, deterministic), SHA-256 `3071b10ec8079c8c06148cad371ba3a9a1dd6cabdef86806cbad304dc72c66be` |
| logs | `docs/CAMPAIGN-E/rehearsal.log` (9 reports, 638 lines, SHA-256 `9a55af3538f63bd76d010b43772399794ea2bbb309f64e5c3111a8cfaf0ea438`) and `docs/CAMPAIGN-E/canary.log` (56 lines, SHA-256 `70c47660056a99abd10a4cdde8d487971e3f4890c3dc5230da10db5a7b9aa635`) |

These are documentation/analysis artefacts. They add no build-relevant input, so
committing them does not move the frozen candidate `S` of §22; conversely this
receipt establishes nothing about any binary.

## 2. Campaign-B re-adjudication performed first (independent of the author)

| check | observed |
|---|---|
| `validate.py docs/CAMPAIGN-B/assumptions.json` | exit **0**; `VIOLATIONS: 0`; `RESULT: PASS` |
| counts vs committed `validate.log` | **match exactly**: 19 / 19 / 29 / 39 / 13 (assumptions / edges / mechanisms / properties / obligations), plus 5 consumers and 14 sources |
| negative control | copy at `/tmp/cb-e.json` with a dangling `evidence_ref` **and** a numeric `bits` field → exit **1**, naming both: `dangling evidence_ref 'docs/CAMPAIGN-B/DOES-NOT-EXIST.md'` and `forbidden numeric security field 'bits' = 128` |
| `/tmp` clean-copy residual | `--repo-root .` on a clean `/tmp` copy → exit **0**, `PASS`; the earlier dependence on the graph's own location is fixed |
| cleanup | both temporary copies removed |

The validator was therefore re-adjudicated, not taken on its author's report.
This is the §15 separation: the adjudicator is not the author.

## 3. What was simulated, and what the propagation model is

An edge `A → B` means "A depends on B"; weakening `B` reaches every assumption
that reaches `B`, transitively — the same rule as `docs/CAMPAIGN-B/impact.py`.
A property is **directly** affected when its `assumptions` list names the
trigger, **indirectly** when it names a reached assumption other than the
trigger. Obligations follow affected mechanisms; consumers follow affected
families.

Each report contains exactly the six required sections — `DIRECTLY AFFECTED`,
`INDIRECTLY AFFECTED`, `UNAFFECTED`, `MIGRATION OPTIONS`, `REQUIRED NEW
EVIDENCE`, `PRESERVED EVIDENCE` — preceded by an incident header carrying
`AFFECTED:` and `UNAFFECTED:` counts.

## 4. The eight real-category events plus the canary

Counts are mechanisms, from `rehearsal.log`. "Obligations" is the number of
graph obligations attached to affected mechanisms.

| id | category | trigger | scope | affected mech. | unaffected mech. / oblig. / consumers / assumptions | obligations touched |
|---|---|---|---|---|---|---|
| SYN-2026-001 | asymptotic structured-lattice | `MODULE_LWE` | ASYMPTOTIC_ONLY | 10 | 19 / 5 / 2 / 16 | 8 |
| SYN-2026-002 | parameter-specific (ML-KEM-512 target) | `MODULE_LWE` | PARAMETER_SPECIFIC | 10 | 19 / 5 / 2 / 16 | 8 |
| SYN-2026-003 | family compromise (ML-DSA) | `MODULE_LWE` | FAMILY_COMPROMISE | 10 | 19 / 5 / 2 / 16 | 8 |
| SYN-2026-004 | weakened SHA-2 collision resistance | `HASH_COLLISION` | FAMILY_COMPROMISE | 25 | 4 / 1 / 2 / 13 | 12 |
| SYN-2026-005 | provider AEAD IV-handling defect | `AES_GCM_INTEGRITY` | IMPLEMENTATION_DEFECT | 2 | 27 / 12 / 5 / 18 | 1 |
| SYN-2026-006 | defective randomness source | `ENTROPY` | RANDOMNESS_DEFECT | 22 | 7 / 3 / 2 / 15 | 10 |
| SYN-2026-007 | compiler-induced side-channel regression | `IMPL_CONSTANT_TIME` | SIDE_CHANNEL_REGRESSION | 6 | 23 / 7 / 2 / 18 | 6 |
| SYN-2026-008 | invalidated IND-CCA reduction | `MLKEM_INDCCA_REDUCTION` | PROOF_INVALIDATION | 7 | 22 / 7 / 2 / 18 | 6 |
| SYN-2026-009 | **canary** (negative control) | `null` | ASYMPTOTIC_ONLY | **0** | **29 / 13 / 5 / 19** | **0** |

Union of obligations touched across the eight real-category events: all 13.
Obligations never touched by any single event are named in that event's
`PRESERVED EVIDENCE` block; the canary touches none and preserves all.

### Findings this rehearsal reports rather than hides

1. **The graph cannot express parameter specificity.** Events (a), (b) and (c)
   are different threat scopes but route to the same conservative set of 10
   mechanisms, because there is one `MODULE_LWE` node rather than one per
   parameter set. `SYN-2026-002`'s report says so in its notes; a reader must
   not mistake the shared set for precision.
2. **Entropy has no direct property citation.** For `SYN-2026-006` the
   `DIRECTLY AFFECTED` set is empty and all 22 mechanisms are reached only
   through the three security-reduction nodes. A report that inspected only
   direct citations would have concluded "nothing affected".
3. **A proof-invalidation event is not a mathematical weakening.**
   `SYN-2026-008` leaves `MODULE_LWE`, `MODULE_SIS`, `PRF`, `QROM`, `ROM`,
   `HASH_COLLISION` and every other assumption in the unaffected set: what is
   lost is the licence to infer confidentiality, not the assumption.
4. **Migration is asymmetric.** For a Module-LWE event the runnable signature
   alternative is SLH-DSA (12 mechanisms, hash-based, a genuinely diverse
   family). For key establishment there is **none**: `SYN-2026-001/002/003/004`
   print `IND_CCA_CONFIDENTIALITY: no unaffected implemented mechanism in this
   graph provides this property. no mathematically diverse KEM implemented;
   FrodoKEM/HQC are P1 and NOT admitted`, and add that a classical-only
   ECDH substitution restores interoperability, not post-quantum
   confidentiality. The four hybrid KEMs are affected with ML-KEM, but their
   recorded `surviving_component_model` (OR combiner) is printed beside them so
   the report does not overstate: they survive if the classical half survives.
5. **Property names are graph-local.** `CONFIDENTIALITY` means public-key
   encryption for RSA and symmetric encryption for AES; `SIGNATURE_
   UNFORGEABILITY` and `EUF_CMA_UNFORGEABILITY` are not the same string. The
   tool prints this caveat instead of matching names across families, and
   annotates any candidate whose family is itself affected.
6. **Two over-approximations are recorded, not smoothed.** `HASH_COLLISION` is a
   single node over SHA-2 and SHA-3/SHAKE, so `SYN-2026-004` flags SHAKE-bound
   mechanisms; ML-KEM reaches it only through the ROM/QROM modelling edges.

## 5. Obligations touched, and their state

No obligation state changed. Every obligation in the graph remains `OPEN` or
`UNVERIFIED`; the rehearsal added no evidence for any of them.

| obligation | state | reached by |
|---|---|---|
| `MLKEM_IMPLICIT_REJECTION_CT` | OPEN | 001, 002, 003, 004, 006, 007, 008 |
| `MLDSA_REJECTION_SAMPLING` | OPEN | 001, 002, 003, 004, 006, 007 |
| `MLDSA_RANDOMIZED_SIGNING` | OPEN | 001, 002, 003, 004, 006, 007 |
| `AES_GCM_IV_UNIQUENESS` | OPEN | 005 |
| `NTT_CORRECTNESS` | UNVERIFIED | 001–004, 006, 007, 008 |
| `HASH_PRIMITIVE_BINDING` | UNVERIFIED | 001–004, 006, 007, 008 |
| `ENTROPY_SOURCE_AUDIT` | UNVERIFIED | 001–004, 006, 007, 008 |
| `ECDH_PUBLIC_KEY_VALIDATION` | UNVERIFIED | 001–004, 006, 008 |
| `HYBRID_COMBINER_BINDING` | UNVERIFIED | 001–004, 006, 008 |
| `SLHDSA_ADDRESS_DOMAIN` | UNVERIFIED | 004, 006 |
| `SLHDSA_HASH_DISPATCH` | UNVERIFIED | 004, 006 |
| `RSA_PADDING_CHECKS` | UNVERIFIED | 004 |
| `SHA2_PRIMITIVE_BINDING` | UNVERIFIED | 004 |

## 6. Negative controls and determinism (observed)

- **Canary `SYN-2026-009`**: `AFFECTED: 0` and the full unaffected set
  enumerated — 29 mechanisms, 13 obligations, 5 consumers, 19 assumptions
  (`canary.log`, exit 0). A tool that returned nothing would be
  indistinguishable from a correct zero, so the enumeration is the control.
- **Authored-vs-derived cross-check**: every report prints
  `EVIDENCE_CROSSCHECK: MATCH`. It caught one real defect in this unit — the
  first authoring of `SYN-2026-007` omitted `HASH_PRIMITIVE_BINDING` and
  `ENTROPY_SOURCE_AUDIT`, which the derived set requires because both
  obligations name the ML-KEM mechanisms. The authored JSON was corrected and
  the check now matches for all nine events. The check is not decorative.
- **Determinism**: two `--all` runs are byte-identical (`cmp`).
- **Rejection control**: `--incident SYN-1999-999` exits **2** with
  `unknown incident id`; a trigger not in the graph, an unknown obligation id,
  a duplicate id or an unknown scope exits **3** with the offending id named.

## 7. Non-claims

- **No real vulnerability is asserted, implied or discovered.** The events are
  synthetic labels; the `SYNTHETIC` prefix and every `summary` say so.
- **This demonstrates mechanism, not cryptanalysis.** No algorithm was analysed,
  no vector executed, no timing measured, no proof checked.
- **Propagation is a property of the graph, not of the binary.** A mechanism
  appearing under `UNAFFECTED` is unaffected *in the model*; that is not a
  security statement about the shipped code.
- **`PRESERVED EVIDENCE` does not promote anything.** It records that an
  unaffected mechanism's evidence is bound to its exact source identity (§22);
  it is not a discharge, and no state moves toward `SAFETY_DISCHARGED` or
  `SAFE_COMPATIBLE` (§7).
- **The migration findings inherit the graph's granularity limits** — one
  `MODULE_LWE` node, one `HASH_COLLISION` node — and are therefore conservative,
  not exact.
- No build, test, benchmark, `fmt` or `clippy` result is claimed. No `src/`
  change. No commit or push.

## 8. Hard blocker — the OPEN obligations cannot be closed here

This unit rehearses routing; it does not produce assurance. Closing
`MLKEM_IMPLICIT_REJECTION_CT` (OPEN), `MLDSA_REJECTION_SAMPLING` (OPEN),
`MLDSA_RANDOMIZED_SIGNING` (OPEN) or `AES_GCM_IV_UNIQUENESS` (OPEN) — and
elevating any `UNVERIFIED` obligation — requires **exercising the code** in a
measured, court-capped build window. A rehearsal log cannot do it, documentation
cannot do it (§7: documentation alone does not discharge an obligation), and no
event in this directory changes an obligation state.

At the time of writing, host `available` was **9 GiB with swap free 0**, so the
§24.4 derivation gives `cap = min(4g, available - 8g) = min(4g, 1g) = 1g`, below
the 2 GiB floor: **no court, no heavy command, and no build is admissible**.
Every obligation above therefore stays at its recorded state, and this unit is
`NOT_RUN` for assurance purposes while being complete as a routing rehearsal.

## 9. Reproduce

```
python3 docs/CAMPAIGN-E/rehearse.py --all > docs/CAMPAIGN-E/rehearsal.log 2>&1
python3 docs/CAMPAIGN-E/rehearse.py --incident SYN-2026-009 > docs/CAMPAIGN-E/canary.log 2>&1
python3 docs/CAMPAIGN-B/validate.py docs/CAMPAIGN-B/assumptions.json
```

---

## 10. Additive update (2026-12-01) — hybrid surviving-component analysis

This section is appended; §§1–9 above remain the historical record of the
9-event rehearsal and are not rewritten. The graph and the rehearsal were
extended additively, and the logs regenerated.

### 10.1 Combiner metadata (Campaign-B)

The four hybrid mechanisms now carry an explicit `combiner` object:

| mechanism | classical `components` | `pq_components` | `surviving` | `spec_ref` |
|---|---|---|---|---|
| `X25519MLKEM768` | `EC_DH_CDH` | `MLKEM_INDCCA_REDUCTION` | `AT_LEAST_ONE` | `CA-RFC9954` |
| `X448MLKEM1024` | `EC_DH_CDH` | `MLKEM_INDCCA_REDUCTION` | `AT_LEAST_ONE` | `CA-RFC10024` |
| `SecP256r1MLKEM768` | `EC_DH_CDH` | `MLKEM_INDCCA_REDUCTION` | `AT_LEAST_ONE` | `CA-RFC10024` |
| `SecP384r1MLKEM1024` | `EC_DH_CDH` | `MLKEM_INDCCA_REDUCTION` | `AT_LEAST_ONE` | `CA-RFC10024` |

`validate.py` gained an optional `combiner` check (required keys, a valid
`surviving` mode, component ids that resolve to declared assumptions, and
`spec_ref` a declared source id or `UNVERIFIED`); **no existing rule was
relaxed**. It exits **0** at 22 assumptions / 19 edges / 29 mechanisms /
39 properties / 13 obligations / 5 consumers / 14 sources, `VIOLATIONS: 0`.
Graph SHA-256 after the addition:
`9103f0a318f3c9c53dfb010713b77eb58b5faccd9032804efe2b187cdf140c3d`
(superseded by §11: the graph later gained additive `source_refs`, and the
current digest is `5d31c56a…`).

### 10.2 The three hybrid events (Campaign-E)

`rehearse.py` now reads `combiner`. For a multi-component event the broken set
is the transitive closure of `broken_assumptions`; a hybrid is marked affected
iff **every** component is broken (`AT_LEAST_ONE`), while non-hybrid mechanisms
keep the single-trigger rule.

| event | broken set | affected mech. | hybrid result |
|---|---|---|---|
| `SYN-2026-010` | `MLKEM_INDCCA_REDUCTION` (classical intact) | 3 | all 4 **SURVIVE** (survivor `EC_DH_CDH`) |
| `SYN-2026-011` | `EC_DH_CDH` (ML-KEM intact) | 2 | all 4 **SURVIVE** (survivor `MLKEM_INDCCA_REDUCTION`) |
| `SYN-2026-012` | both | 9 | all 4 **FAIL** (all components broken) |

Per hybrid, `X25519MLKEM768`, `X448MLKEM1024`, `SecP256r1MLKEM768` and
`SecP384r1MLKEM1024` each report `SURVIVES` for 010 and 011, and `FAILS` for 012.
`EVIDENCE_CROSSCHECK` is `MATCH` for all three events. Evidence:
`docs/CAMPAIGN-E/hybrid-surviving.log` (three events, 219 lines).

### 10.3 Mutation-sensitivity control (`--invert-combiner`)

`--invert-combiner` forces `ALL_REQUIRED` (AND): a hybrid fails if any component
is broken. Under it, `SYN-2026-010` flips all four hybrids to **FAILS**
(`a required component is broken: MLKEM_INDCCA_REDUCTION`), proving the outcome
follows the survivorship model rather than a hardcoded constant. Evidence:
`docs/CAMPAIGN-E/hybrid-inverted.log` (79 lines).

### 10.4 Regenerated logs and the canary

- `--all` now emits **12** reports (9 original + 3 hybrid events), exit **0**;
  two consecutive runs are byte-identical (`cmp`).
- Canary `SYN-2026-009` still reports `AFFECTED: 0` with the full unaffected set
  (29 mechanisms / 13 obligations / 5 consumers / 22 assumptions; the
  assumption total is 22 in the current graph, up from 19 in §1 because of the
  prior Campaign-D candidate nodes).
- Digests: `rehearsal.log` `2e37389443231ceeedb8d5385afae2f0318180ca90b87cdd80cf6c0fd0636df5`
  (938 lines); `canary.log` `d15f219b7caa8a692b722f0b3c6a7148d5a9a4929cfb7524348bdec512854dec`
  (65 lines); `hybrid-surviving.log` `64ff9dc9bd09622d3e242d8f582a11ff6333ada7ba1686a10e2aea455dec7666`;
  `hybrid-inverted.log` `5e1f17f9cbfd77c5586c5eb96c8293d5981ba3f94ca7ef9032c8c233b82c12ec`.

```
python3 docs/CAMPAIGN-B/validate.py docs/CAMPAIGN-B/assumptions.json
python3 docs/CAMPAIGN-E/rehearse.py --all > docs/CAMPAIGN-E/rehearsal.log 2>&1
python3 docs/CAMPAIGN-E/rehearse.py --incident SYN-2026-010 > docs/CAMPAIGN-E/hybrid-surviving.log 2>&1
python3 docs/CAMPAIGN-E/rehearse.py --incident SYN-2026-011 >> docs/CAMPAIGN-E/hybrid-surviving.log 2>&1
python3 docs/CAMPAIGN-E/rehearse.py --incident SYN-2026-012 >> docs/CAMPAIGN-E/hybrid-surviving.log 2>&1
python3 docs/CAMPAIGN-E/rehearse.py --incident SYN-2026-010 --invert-combiner > docs/CAMPAIGN-E/hybrid-inverted.log 2>&1
python3 docs/CAMPAIGN-E/rehearse.py --incident SYN-2026-009 > docs/CAMPAIGN-E/canary.log 2>&1
```

### 10.5 Non-claims (explicit)

- The `AT_LEAST_ONE` survivorship is a **specified combiner property**, and its
  **normative binding to SP 800-227 / RFC 9954 is UNVERIFIED**: only the
  existence and title of those standards were checked in Campaign A; the
  combiner's security proof was neither retrieved nor re-derived. `spec_ref`
  cites `CA-RFC9954` / `CA-RFC10024` as specification anchors, not as a verified
  proof.
- This demonstrates the **mechanism** (graph routing under a survivorship
  model), **not cryptographic proof**: no cryptanalysis, vector, timing
  measurement or proof check was performed.
- No obligation state changed, no mechanism graduated, no `src/` change, no
  build/test/benchmark, and no commit or push.

---

## 11. Current graph identity supersede (2026-12-01)

Sections 1 and 10.1 record the digests that were current when they were written
(`796ad9e3…` for the working-tree graph, and `9103f0a3…` for the graph after the
hybrid `combiner` addition). Both are preserved verbatim as the historical
record (Article 10). The committed graph has since gained additive `source_refs`
(Campaign B source-binding), which changes its bytes. The **current** binding is:

| field | value |
|---|---|
| graph consulted | `docs/CAMPAIGN-B/assumptions.json` (now includes `source_refs`) |
| graph bytes (SHA-256) | `5d31c56a1cbf740a5b65610375fa49d3f5e898701e786d44d5616fd44a369a21` |

`source_refs` is additive metadata: it binds each mechanism to a source witness
and does not change the assumptions, edges, mechanisms, properties or obligations
the rehearsal routes over. Re-running
`python3 docs/CAMPAIGN-E/rehearse.py --all` against this graph exits **0** and is
**byte-identical** to the committed `docs/CAMPAIGN-E/rehearsal.log`
(SHA-256 `2e37389443231ceeedb8d5385afae2f0318180ca90b87cdd80cf6c0fd0636df5`), so
the routing evidence in §§4–10 survives the graph change unchanged. This supersede
moves no obligation state, asserts no cryptanalysis, and changes no `src/`.
