# ACC-52 acceptance mapping — 2026-12-08

**Purpose.** Compile the §51 minimum-criteria checklist and map the §52 frontier
criteria to records already in the tree, so the `ACC-51` → `ACC-52` sequence has
one inspectable table instead of a status summary. This document **compiles** and
**maps**; it does not re-adjudicate. The authoritative acceptance adjudication
remains `docs/CAMPAIGN-F/ACCEPTANCE-MATRIX.{md,json}` at source candidate
`abe2078d8`. Later receipts are recorded in a separate column but are **not
promoted** here.

**Nature of this unit: documentation only.** No build, `cargo`, `rustc`, test,
benchmark, vector replay, court or consumer run was performed. `src/` is
untouched. `docs/REMAINING-TODOS-2026-12-08.md` P1 authorises exactly this
bounded unit.

## 1. Identity and status vocabulary

| field | value |
|---|---|
| Branch / HEAD | `staging` @ `8a6d81e7f` (docs inventory commit) |
| Frozen build-relevant candidate `S` | `6ec302378` (`docs/STATUS-2026-12-08.md`; unchanged by later docs commits) |
| Matrix adjudication identity | `abe2078d84d44e4f6d713a2446b0e3994ec01d8c`, `docs/CAMPAIGN-F/ACCEPTANCE-MATRIX.md` |
| Matrix source commit | `abe2078d8`; its `single_hard_blocker` is `AGENTS.md` §24.4 (no admissible build court) |
| Status marks used here | `satisfied` = matrix `DEMONSTRATED`; `partial` = `PARTIAL`; `not-run` = `NOT_RUN`; `not-demonstrated` = `NOT_DEMONSTRATED` |

`NOT_RUN`/`not-demonstrated` is never `PASS` and never counts toward acceptance
(`AGENTS.md` §§7, 23; matrix §1.1).

## 2. ACC-51 checklist — §51 minimum criteria

The matrix counts the ten numbered criteria (51-1…51-10) and records the tail
(51-tail) separately. The marks below are the matrix marks; the “later receipt”
column is informational only.

| id | criterion (short) | establishing record | mark | closing step if not satisfied | later receipt (not promoted) |
|---|---|---|---|---|---|
| 51-1 | versioned, independently inspectable assumption inventory | `docs/CAMPAIGN-B/assumptions.json`; `validate.py` + `validate.log` (`VIOLATIONS: 0`); `validate-negative.log`; `source-bind.log` (29/29); `cbom.cdx.json`; non-author re-adjudication in `docs/CAMPAIGN-E/RECEIPT.md` §2 | **satisfied** | — | — |
| 51-2 | defensible assessment of the triggering research | `docs/CAMPAIGN-A/01-RESEARCH-ADMISSION.md` §§2–4, 6, 8–9; `docs/CAMPAIGN-A/sources.json` (retrieval statuses, not truth verdicts) | **partial** | `e`: retrieve the primary paper text, peer review or executed Lean/nanoda replay; no build required | — |
| 51-3 | exact assumption → algorithm/parameter-set mapping | `docs/CAMPAIGN-A/01-RESEARCH-ADMISSION.md` §5.6 and §6; `docs/CAMPAIGN-B/assumptions.json` (one `MODULE_LWE` node per family, not per set); `docs/CAMPAIGN-E/RECEIPT.md` §4 finding 1, §7 | **partial** | `a` + `e`: parameter-set-specific graph nodes and retrieved per-set sources; no build required | — |
| 51-4 | strengthened ML-KEM/ML-DSA/SLH-DSA implementation evidence | `docs/CAMPAIGN-B/assumptions.json` (properties `UNVERIFIED`, obligations `OPEN`/`UNVERIFIED`); `docs/CAMPAIGN-B/COMPACT-VERIFY.md` stages 7–9 `NOT_RUN`; `docs/CAMPAIGN-C/RECEIPT.md` §6 | **not-run** | `b`: freeze `S`, build once, run ACVP/Wycheproof vectors, timing/constant-time controls and the affected unsafe-boundary checks; record the binary digest | — |
| 51-5 | explicit FrodoKEM/HQC admission path | `docs/CAMPAIGN-D/ADMISSION-REGISTER.json`; `FRODOKEM-ADMISSION.md`; `HQC-ADMISSION.md`; `docs/CAMPAIGN-D/RECEIPT.md` | **satisfied** | — | — |
| 51-6 | standardized hybrid interoperability vs independent authorities | `docs/CAMPAIGN-C/HYBRID-TLS-INVENTORY.md` §§1.1, 4; `docs/CAMPAIGN-B/SOURCE-BINDING.md` §6 `absence_notes`; `docs/CAMPAIGN-C/GAP-REGISTER.json` H-04/H-10/H-13/H-19; `docs/CAMPAIGN-A/01-RESEARCH-ADMISSION.md` §7 (title-only RFC check) | **not-run** (matrix) | `b` + `d`: rebuild at the frozen candidate and rerun the interop court for all RFC 10024 groups; or have the owner re-adjudicate the later receipt if its candidate identity is acceptable | `forensics/tls-hybrid/INTEROP.md` (2026-12-03): 7/7 for X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024 both directions vs OpenSSL 4.1.1, but candidate is `b44f9154` + R1 repair, x448/secp521r1 is `NOT_RUN`, and it is not the frozen candidate |
| 51-7 | policy enforcement without unauthorized downgrade | Matrix: no Campaign A–E artefact addressed policy/downgrade at `abe2078d8`; `COMPACT-VERIFY.md` stages 7–9 `NOT_RUN` | **not-run** | `b` + `e`: implement the policy engine/hook and run downgrade tests, after the owner chooses the policy profile; build venue required | `docs/CAMPAIGN-C/POLICY-DESIGN.md` is **design only** (no engine, schema or `src/` implementation); `forensics/tls-hybrid/INTEROP.md` §5 explicitly does not establish downgrade resistance |
| 51-8 | candidate-bound PQ execution through real consumers | `docs/CAMPAIGN-C/DOWNSTREAM-EVIDENCE.md` §§1.1–4 (D-02…D-12); `docs/SEAL-CENSUS.md:835` (specimen mismatch); `docs/PHASE-17-DOWNSTREAM-SEAL.md:325-333` (38-byte X25519 share); `forensics/downstream/runtime-functional-atlas.json` hybrid rows are **authority** rows | **not-run** | `b` + `d`: run curl/OpenSSH/nginx with the hybrid group forced and bind the transcript to the exact candidate binary digest | `REFINEMENT-CHAIN.md` §4 still records `CONSUMER 0/29` at its identity; the interop harness is not a real consumer |
| 51-9 | reproducible mathematical + implementation entry point | `forensics/campaign-verify.py` (now in `HEAD`; F-2 repaired by `4f96b4a6e`); `docs/CAMPAIGN-B/COMPACT-VERIFY.md`; `campaign-verify*.log`; `validate.py`; `docs/CAMPAIGN-E/rehearse.py` | **partial** | `b`: run the mathematical (Lean/nanoda) and implementation (build, vectors, consumers) stages; the structural/compatibility stages already run | F-2 (tool untracked) is repaired at `4f96b4a6e`; the entry point remains structural-axis only |
| 51-10 | demonstrated simulated cryptanalytic incident response | `docs/CAMPAIGN-E/incidents.json`; `rehearse.py`; `rehearsal.log`; `canary.log`; `hybrid-surviving.log`; `hybrid-inverted.log` | **satisfied** | — | — |
| 51-tail | preservation/invalidation + continued downstream mission | `docs/CAMPAIGN-E/RECEIPT.md` §3, §10.5; `docs/CAMPAIGN-B/SOURCE-BINDING.md` §8; `docs/CAMPAIGN-C/RECEIPT.md` §6; `COMPACT-VERIFY.md` stage 9 | **partial** | `b` + `d`: execute the downstream mission (consumer run) and bind preserved-evidence claims to the same candidate | `REFINEMENT-CHAIN.md` §4 records `ARTIFACT 0/29` / `CONSUMER 0/29` at its identity |

**Counts over the ten numbered criteria (matrix, unchanged):** satisfied 3
(51-1, 51-5, 51-10); partial 3 (51-2, 51-3, 51-9); not-run 4 (51-4, 51-6, 51-7,
51-8); not-demonstrated 0. The tail is partial. **This checklist does not close
ACC-51; closure is build-gated.**

## 3. The one missing link

The vertical chain is **specification → model → source → artifact → consumer**
(`docs/CAMPAIGN-B/REFINEMENT-CHAIN.md` §0, §4). At the frozen candidate:

- specification and source links exist; 29/29 mechanisms have source bindings;
- 23/29 mechanisms have a passing reference model;
- **artifact 0/29** and **consumer 0/29** at the current identity;
- `docs/STATUS-2026-12-08.md` §6 records that no Rust library test, Rust build or
  split-pair build ran for `S = 6ec302378`.

The single missing link is therefore **candidate-bound consumer execution**: a
transcript from a real consumer, bound to the digest of the built candidate, that
exercises the hybrid/PQ path. A build alone is necessary but not sufficient: the
2026-12-03 interop built a candidate and exercised a harness, which is
specification→binary evidence for that older identity and three groups, but it is
not a real-consumer transcript and does not transfer to `S`. This is the link
that blocks 51-8, 52-b and 52-d, and it is why closing ACC-52 is `b` + `d`
(build venue + court), not a documentation step.

## 4. ACC-52 mapping — §52 frontier criteria

| id | criterion (short) | supporting ACC-51 rows | establishing record | mark | gap and closing step |
|---|---|---|---|---|---|
| 52-a | assumption change → mechanically checkable, **scoped claim** impact | 51-1, 51-3, 51-tail | `docs/CAMPAIGN-B/impact.py`; `impact-*.log`; `ASSUMPTION-GRAPH.md` §5 (deterministic propagation, explicit `UNAFFECTED` sets); `CAMPAIGN-E/RECEIPT.md` §4 finding 1 | **partial** | Not scoped to earned-trust claim ids; conservative (`MODULE_LWE` collapses three threat scopes). `a` + `e`: add claim-id linkage and parameter-specific nodes; no build |
| 52-b | consumer migration preserves unaffected evidence | 51-8, 51-tail, 52-a | `docs/CAMPAIGN-E/RECEIPT.md` §3 `PRESERVED EVIDENCE` (model-level only); `docs/CAMPAIGN-C/DOWNSTREAM-EVIDENCE.md` §3 (no migration run) | **not-demonstrated** | No consumer was migrated. `b` + `d` + `e`: migrate a consumer and observe preserved/unaffected evidence against the same candidate |
| 52-c | diverse configuration's **exact** surviving guarantees under stated compromise | 51-3, 51-10 | `hybrid-surviving.log`; `hybrid-inverted.log`; `docs/CAMPAIGN-B/assumptions.json` combiner blocks; `CAMPAIGN-E/RECEIPT.md` §10.5 | **partial** | At mechanism level only: `AT_LEAST_ONE` is a **stated** combiner; SP 800-227/RFC 9954 binding `UNVERIFIED`; graph over-approximates; not about a negotiated key. `e` + `b`: retrieve/establish the binding and test a negotiated key |
| 52-d | complete vertical chain spec → machine code → consumer | 51-4, 51-6, 51-8, 51-9 | `docs/EARNED-TRUST.md` Article 7 (no source-to-binary correspondence); `COMPACT-VERIFY.md` stage 7 `NOT_RUN`; `docs/CAMPAIGN-C/RECEIPT.md` §6; `REFINEMENT-CHAIN.md` §4 (`ARTIFACT 0/29`, `CONSUMER 0/29`) | **not-run** | The consumer link is absent (see §3). `b` + `d`: freeze `S`, build once with a recorded digest, then run a real consumer and bind its transcript to that digest |
| 52-e | reproducible cryptanalytic shock benchmark | 51-10 | `docs/CAMPAIGN-E/RECEIPT.md` §7 (“demonstrates mechanism, not cryptanalysis”); `incidents.json` (synthetic labels, no metric); `rehearsal.log`/`canary.log` (no score, corpus or cost statistic) | **not-demonstrated** | Deterministic routing is not a benchmark. `b` + `e`: define a metric, held-out corpus and repeated-run cost statistic; run in a build/venue window |
| 52-f | DSFB/FRF materially improve detection/adjudication/cost | none directly; §20 instrument | `AGENTS.md` §20 (external FRF-Fuzz instrument; the ablation vs AFL++/libFuzzer/LibAFL is the earning experiment); `forensics/frf/` (courts/harnesses only); `COMPACT-VERIFY.md` is not an FRF experiment | **not-demonstrated** | No DSFB/FRF experiment was run. `b` + `d` + `e`: external FRF venue, equal-resource ablation, held-out conversion defects, independent replay |

**Counts (matrix, unchanged):** satisfied 0; partial 2 (52-a, 52-c);
not-demonstrated 3 (52-b, 52-e, 52-f); not-run 1 (52-d). **No frontier criterion
is satisfied, and ACC-52 is not complete.** The mapping does not promote any
`PARTIAL` or `NOT_DEMONSTRATED` row.

## 5. What is build-gated (ordered, not a claim)

1. Freeze `S` and build once in the court; record the binary digest and `src`
   fingerprint.
2. Run a real consumer (curl, OpenSSH or nginx) with the hybrid group forced and
   bind the transcript to that digest: this is the one missing link and the
   shortest path to 51-8, 52-b and 52-d.
3. Run ACVP/Wycheproof and timing/constant-time controls for 51-4.
4. Re-run hybrid interop at the frozen candidate for 51-6, including
   x448/secp521r1.
5. Implement and test the policy/downgrade path for 51-7/52-a and design the
   shock benchmark for 52-e.
6. Recover the external FRF venue for the 52-f ablation.

Steps 1–5 require `b` (build) and most require `d` (court); 52-f additionally
requires `e` (external venue). None is attempted here.

## 6. Validation and non-claims

- `docs/TODO-LEDGER.json` parses; `ledger_findings` reports no failure (see the
  accompanying receipt `forensics/ACC-52-MAPPING-2026-12-08.md`).
- `src/` is untouched; no build, test, court or consumer run was performed.
- This document is **not** an ACC-52 completion claim, not a re-adjudication of
  `docs/CAMPAIGN-F/ACCEPTANCE-MATRIX.{md,json}`, and not a safety,
  cryptographic or compatibility result.
