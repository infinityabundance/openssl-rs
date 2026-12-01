# Campaign B — Cryptographic Assumption Dependency Graph

Status: first honest increment. Tooling and documentation only. No source under
`src/` was modified, and no build, test, or benchmark was run.

This document describes `docs/CAMPAIGN-B/assumptions.json`, the validator
`validate.py`, and the impact propagator `impact.py`. It deliberately records
**no numeric security estimate** — no probabilities, no bit-security, no NIST
category numbers.

---

## 1. Scope and inventory

The graph covers the three native post-quantum families and their provider
integration:

| Family | Source module | Provider integration |
|--------|---------------|----------------------|
| ML-KEM (512/768/1024) | `src/ml_kem` | `src/provider/ml_kem_kem.rs`, `ml_kem_kmgmt.rs`, `ml_kem_codecs.rs` |
| ML-DSA (44/65/87) | `src/ml_dsa` | `src/provider/ml_dsa_sig.rs`, `ml_dsa_kmgmt.rs`, `ml_dsa_codecs.rs` |
| SLH-DSA (12 sets) | `src/slh_dsa` | `src/provider/slh_dsa_sig.rs`, `slh_dsa_kmgmt.rs`, `der_slh_dsa_key.rs` |

Inventory was performed with `grep` only (no full-file reads), matching the
Campaign A method. Confirmed anchors:

- **Parameter sets.** `ML_KEM_{512,768,1024}` appear in `src/ml_kem/mod.rs`,
  `key.rs`, `arith.rs`, `tests.rs`; `ML_DSA_{44,65,87}` in `src/ml_dsa/mod.rs`,
  `key.rs`, `tests.rs`; SLH-DSA has twelve `params.rs` entries,
  `SLH-DSA-{SHA2,SHAKE}-{128,192,256}{s,f}` with NIDs
  `NID_SLH_DSA_{SHA2,SHAKE}_{128,192,256}{s,f}`.
- **Hash/PRF primitives.** ML-KEM references SHAKE128, SHAKE256, SHA3-256,
  SHA3-512; ML-DSA references SHAKE128/SHAKE256 and SHA-3; SLH-DSA dispatches
  `slh_{hmsg,prf,prf_msg,f,h,t}_{sha2,shake}` and `ossl_slh_get_hash_fn`.
  Implementations live under `src/digest` (`sha3.rs`, `sha2.rs`).
- **Implicit rejection.** Present in ML-KEM: the `z` block saved in
  `src/ml_kem/key.rs` is used on decapsulation failure, exercised by
  `src/ml_kem/tests.rs`.
- **Randomised signing.** ML-DSA takes a 32-byte `rnd` in
  `ossl_ml_dsa_sign` (`src/ml_dsa/sign.rs`) and folds it into
  `rho_prime = H(K || rnd || mu)`; SLH-DSA has randomised key generation only.
- **Lattice arithmetic.** ML-KEM uses `q = 3329` (`src/ml_kem/tables.rs`) and
  `arith.rs`; ML-DSA uses `q = 8380417` (`src/ml_dsa/mod.rs`) and `ntt.rs`.
  SLH-DSA has no NTT or modulus.

---

## 2. Schema

`assumptions.json` is a single object with these sections:

- `schema_version`, `generated_utc`, `description`, `edge_semantics` — metadata.
- `sources[]` — Campaign A source ids (`id`, `campaign_index`, `url`,
  `campaign_status`). `campaign_index` is the 0-based index into
  `docs/CAMPAIGN-A/sources.json` `sources[]`.
- `assumptions[]` — nodes:
  - `id` (stable UPPER_SNAKE),
  - `kind` (one of the enumerated assumption kinds),
  - `statement` (one sentence, no numeric security),
  - `scope`,
  - `health_state` (see §3),
  - `evidence_refs` (Campaign A source id, repo path, assumption/obligation id),
  - `non_claims` (what the node does **not** assert).
- `edges[]` — `{"from": A, "to": B, "relation": R}` meaning **A depends on B**.
  Relations used: `REDUCES_TO`, `ASSUMED_IN_MODEL`, `REQUIRES`.
- `mechanisms[]` — one entry per parameter set:
  - `id`, `family`, `parameter_set`, `standard_ref` (source id), `evidence_refs`,
  - `properties[]`, each with `name`, `assumptions[]`, `reduction_ref`, `status`.
- `obligations[]` — `id`, `mechanisms[]`, `state`, `evidence_refs`.
- `consumers[]` — `id`, `families_exposed[]`, `evidence_refs`, `non_claims`.

### Enum: `property.status` and `obligation.state`

- property `status`: `ESTABLISHED`, `UNVERIFIED`, `ACTIVE_DEVELOPMENT`,
  `INVALIDATED`.
- obligation `state`: `OPEN` (work not started), `ESTABLISHED` (evidence
  recorded), `UNVERIFIED` (existence noted, property not established).

---

## 3. `health_state` enum

`health_state` describes the **cryptanalytic health of the assumption**, not the
completeness of this campaign's evidence.

| State | One-line meaning |
|-------|------------------|
| `ESTABLISHED` | Treated as holding; no known effective attack; cited standard or analysis. |
| `ACTIVE_DEVELOPMENT` | Currently an active subject of cryptanalytic research. |
| `ASYMPTOTIC_WEAKENING` | A published asymptotic result erodes the believed hardness in the limit, with no concrete attack. |
| `CONCRETE_MARGIN_REDUCTION` | A concrete attack-cost reduction is known (none used here). |
| `PARAMETER_CONCERN` | A specific parameter set is flagged as relatively more exposed. |
| `PRACTICAL_BREAK` | A concretely feasible attack is known. |
| `INVALIDATED` | The assumption is known false. |
| `UNKNOWN` | Health could not be assessed from the admitted evidence. |

The structured-lattice result admitted in Campaign A is recorded as
`ASYMPTOTIC_WEAKENING` on `MODULE_LWE` and `MODULE_SIS`, scoped to growing degree
at fixed rank. It is **not** recorded as a break, and it is not applied to
SLH-DSA.

---

## 4. Rules

1. **No numeric security.** No probability, bit-security, confidence, NIST
   category, or attack-cost number is stored. `validate.py` rejects a numeric
   field named `probability`, `bits`, `confidence`, `security_level`, or
   `bit_security` at any depth.
2. **NIST categories are estimates.** Where a mechanism is mapped to FIPS 203 /
   204 / 205, that mapping records a *standard reference*, not a validated
   security level. The standards themselves label their category mappings as
   estimates.
3. **Larger parameter sets are not automatically safe.** The graph gives every
   parameter set of a family the same base assumptions; it does not encode a
   ranking. A larger rank is not evidence of safety, and the asymptotic result
   is scoped opposite to a naive "higher rank is safer" reading.
4. **Edges must be defensible.** Every edge is bound to a Campaign A source id,
   a repository path, or an obligation id. Where a claim could not be bound, it
   is omitted rather than asserted.
5. **No edge inherits a proof.** A `SECURITY_REDUCTION` node records the standard
   reduction as an assumption; the per-mechanism `reduction_ref` is `UNVERIFIED`.

---

## 5. Impact propagation

`impact.py --assumption ID` computes impact in four deterministic steps:

1. **Closure.** Follow `edges` backwards — if A depends on B and B is affected,
   A is affected. The closure is `{ID}` plus every assumption that can reach it.
2. **Properties.** A property is *directly* affected if its `assumptions[]`
   cites `ID`; it is *transitively* affected if it cites another assumption in
   the closure.
3. **Obligations.** An obligation is affected if any of its `mechanisms[]` has an
   affected property.
4. **Consumers.** A consumer is affected if its `families_exposed[]` intersects
   the families of affected mechanisms.

The report prints sorted, stable sections and an explicit `UNAFFECTED_*` list for
assumptions, mechanisms, obligations and consumers, plus a `SUMMARY:` line and
`QUERY_STATUS: FOUND`. It is machine-checkable plaintext.

Example (`MODULE_LWE`): closure reaches `MLKEM_INDCCA_REDUCTION` and
`MLDSA_EUFCMA_REDUCTION`; six properties across ML-KEM and ML-DSA are
transitively affected; SLH-DSA's twelve mechanisms and two SLH-DSA obligations
are unaffected; consumers `HAPROXY`, `NGINX`, `REDIS` are affected through
observed hybrid ML-KEM exposure, while `CURL` and `OPENSSH` are unaffected
because no PQC negotiation was observed for them.

---

## 6. What is UNVERIFIED, and why

- **Every property `reduction_ref` is `UNVERIFIED`.** The FIPS reductions were
  not retrieved or re-checked in this campaign. `validate.py` accepts
  `UNVERIFIED` only in `reduction_ref`, never in `evidence_refs`.
- **All `obligations` are `OPEN` or `UNVERIFIED`.** `NTT_CORRECTNESS`,
  `SLHDSA_ADDRESS_DOMAIN`, `SLHDSA_HASH_DISPATCH`, `HASH_PRIMITIVE_BINDING` and
  `ENTROPY_SOURCE_AUDIT` have identified code paths but no established evidence.
  `MLKEM_IMPLICIT_REJECTION_CT`, `MLDSA_REJECTION_SAMPLING` and
  `MLDSA_RANDOMIZED_SIGNING` are `OPEN`: the code paths exist, the side-channel
  and distribution properties are not established.
- **`ENTROPY` and `IMPL_CONSTANT_TIME` are `UNKNOWN`.** No RNG audit and no
  timing/generated-code review were performed. SLH-DSA showed no constant-time
  helper usage in the grep inventory.
- **Consumer exposure is partial.** `forensics/downstream/runtime-functional-atlas.json`
  records a negotiated `X25519MLKEM768` group for nginx, haproxy and redis
  workloads. That is hybrid ML-KEM exposure. No ML-DSA or SLH-DSA downstream
  negotiation was observed, so those families carry no consumer edge. `CURL`
  and `OPENSSH` are named downstream families in `docs/PHASE-17-DOWNSTREAM-SEAL.md`
  but no PQC negotiation was observed for them in the inspected atlas rows.
- **Hash/signature assumptions** (`HASH_COLLISION`, `HASH_PREIMAGE`,
  `HASH_SECOND_PREIMAGE`, `PRF`, `ROM`, `QROM`) are `ESTABLISHED` as standard
  modelling assumptions, not as properties proven about the concrete code.

This increment does **not** graduate any mechanism to `SAFETY_DISCHARGED` or
`SAFE_COMPATIBLE`. AGENTS.md §7's dependency-closure rule still applies in full.

---

## 7. Integration point with FRC / earned-trust (recommended, not performed)

This campaign adds a machine record; it does not modify any existing checker.
The recommended, **not-yet-implemented** wiring is:

- Treat `docs/CAMPAIGN-B/assumptions.json` as a machine record alongside
  `evidence/etp-t14/ARTICLES.json`, and have
  `forensics/tools/earned_trust.py` assert that every assumption node carries
  evidence and a non-claim (Articles 1–4 of `docs/EARNED-TRUST.md`).
- Invoke `docs/CAMPAIGN-B/validate.py` from
  `forensics/tools/docs_consistency.py` (the release-gate item-6 checker), so a
  dangling edge or numeric security field fails the gate.
- Map the graph to release gates in `docs/RELEASE_GATES.md` §10, which is named
  by AGENTS.md §23 as the article-to-gate mapping.
- Carry the open obligations into `docs/CHECKPOINT.json`
  (`active_obligation`, `next_task`) and record per-batch results using
  `forensics/memory-safety/campaign/safe-c33/RECEIPT.template.md`.

None of those files were edited in this increment.

---

## 8. How to run

```sh
python3 docs/CAMPAIGN-B/validate.py docs/CAMPAIGN-B/assumptions.json
python3 docs/CAMPAIGN-B/impact.py --assumption MODULE_LWE
python3 docs/CAMPAIGN-B/impact.py --all
```

Captured artefacts: `validate.log`, `impact-MODULE_LWE.log`, and
`validate-negative.log` (negative control with an injected dangling ref and a
numeric `security_level`; the validator exits nonzero and both violations are
reported).
