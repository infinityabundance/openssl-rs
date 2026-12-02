# Campaign B — Cryptographic Assumption Dependency Graph

Status: first honest increment. Tooling and documentation only. No source under
`src/` was modified, and no build, test, or benchmark was run.

This document describes `docs/CAMPAIGN-B/assumptions.json`, the validator
`validate.py`, and the impact propagator `impact.py`. It deliberately records
**no numeric security estimate** — no probabilities, no bit-security, no NIST
category numbers.

---

## 1. Scope and inventory

The graph covers the three native post-quantum families, their provider
integration, and (additively, from 2026-12-01) the classical primitives and TLS
hybrid groups the repository implements:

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
  `rho_prime = H(K || rnd || mu)`. SLH-DSA has randomised key generation and
  provider-level `opt_rand` signing modes (`src/provider/slh_dsa_sig.rs`):
  deterministic (`opt_rand = NULL`, i.e. `PK_SEED`), caller test-entropy, or
  freshly drawn private bytes. Deterministic and randomised coverage are **not**
  separately established; see `SLHDSA_RANDOMIZED_SIGNING` (`OPEN`).
- **Lattice arithmetic.** ML-KEM uses `q = 3329` (`src/ml_kem/tables.rs`) and
  `arith.rs`; ML-DSA uses `q = 8380417` (`src/ml_dsa/mod.rs`) and `ntt.rs`.
  SLH-DSA has no NTT or modulus.

### 1.1 Classical and hybrid surface (added 2026-12-01)

Inventory used `git ls-files` + `grep -c` only, matching the Campaign A method.

| Surface | Evidence paths |
|---------|----------------|
| AES / AES-GCM | `src/aes.rs`, `src/aes/reference.rs`, `src/aes/portable.rs`, `src/modes/gcm.rs`, `src/provider/cipher_gcm.rs`, `src/evp/e_aes.rs` |
| X25519 / ECDHE | `src/ec/curve25519.rs`, `src/ec/ecdh_ossl.rs`, `src/provider/ecx_exch.rs`, `src/provider/ecdh_exch.rs`, `src/ssl/t1_lib.rs` |
| ECDSA (P-256) | `src/ec/p256.rs`, `src/ec/ecdsa.rs`, `src/ec/ecdsa_ossl.rs`, `src/provider/ecdsa_sig.rs` |
| RSA | `src/rsa/sign.rs`, `src/rsa/pss.rs`, `src/rsa/ossl.rs`, `src/rsa/gen.rs`, `src/rsa/schemes.rs`, `src/provider/rsa_sig.rs`, `src/provider/rsa_enc.rs`, `src/bn/rsa_fips186_4.rs` |
| SHA-2 | `src/digest/sha2.rs` (reuses the existing `HASH_COLLISION` node) |
| Hybrid groups | `src/provider/mlx_kem.rs`, `src/provider/kem.rs`, `src/provider/keymgmt.rs`, `src/provider/capabilities.rs`, `src/ssl/t1_lib.rs`, `src/ec/p256.rs`, `src/ec/p384.rs`, `src/ec/curve448.rs` |

---

## 2. Schema

`assumptions.json` is a single object with these sections:

- `schema_version`, `generated_utc`, `description`, `edge_semantics` — metadata.
- `sources[]` — Campaign A source ids (`id`, `campaign_index`, `url`,
  `campaign_status`). `campaign_index` is the 0-based index into
  `campaign_index` is the 0-based index into
  `docs/CAMPAIGN-A/sources.json` `sources[]`. The classical/hybrid increment also
  declares local standard anchors (`STD-FIPS197`, `STD-SP800-38D`,
  `STD-FIPS186-5`, `STD-RFC7748`, `STD-RFC8017`) with `campaign_status:
  "UNVERIFIED"` and no `campaign_index`; they are `standard_ref` anchors, not
  Campaign A retreivals. `CA-RFC9954` and `CA-RFC10024` are Campaign A indices 11
  and 12. `COMMIT-b587a5704` is a local commit anchor, not a Campaign A
  retrieval: it pins the allocator-routing fix verified with
  `git log -1 b587a5704` ("runtime: allocator routing is all-or-nothing, once,
  and never revised").
- `assumptions[]` — nodes:
  - `id` (stable UPPER_SNAKE),
  - `kind` (one of the enumerated assumption kinds; the classical/hybrid
    increment adds `EC_DH` and `AEAD_INTEGRITY` to the enum in `validate.py`),
  - `statement` (one sentence, no numeric security),
  - `scope`,
  - `health_state` (see §3),
  - `evidence_refs` (Campaign A source id, repo path, assumption/obligation id),
  - `non_claims` (what the node does **not** assert),
  - optionally `parameterization` for a node that is a family of assumptions
    (`construction[]`, `property`, `adversary_model[]`) plus a note.
- `edges[]` — `{"from": A, "to": B, "relation": R, "note": ...}` meaning
  **A depends on B**, where `relation` is **required** and is exactly one of
  `COMPUTATIONAL_REDUCTION`, `SECURITY_DEPENDENCE`, `ATTACK_IMPLICATION`,
  `OPERATIONAL_DEPENDENCY`, `IMPLEMENTATION_DEPENDENCY`, `COMMON_MODE_FAILURE`.
  The old ambiguous `REDUCES_TO` label is removed.
- `mechanisms[]` — one entry per parameter set:
  - `id`, `family`, `parameter_set`, `standard_ref` (source id), `evidence_refs`,
  - `implementation_dependency_provenance` (`DECLARED`, `INFERRED` or
    `WITNESSED_SOURCE`) for the `IMPLEMENTATION_SOUNDNESS` binding,
  - `properties[]`, each with `name`, `assumptions[]`, `reduction_ref`, `status`.
    `reduction_ref` may be a source id, an obligation id, a repo-relative path
    that resolves under the repository root, or the literal `UNVERIFIED`.
    Hybrid properties may also carry a string `surviving_component_model` note.
- `obligations[]` — `id`, `mechanisms[]`, `state`, `evidence_refs`.
- `consumers[]` — `id`, `families_exposed[]`, `evidence_refs`, `non_claims`.

### Enum: `property.status` and `obligation.state`

- property `status`: `ESTABLISHED`, `UNVERIFIED`, `ACTIVE_DEVELOPMENT`,
  `INVALIDATED`, and (additively) `OPEN` for an implementation-soundness
  property whose reduction/audit has not been attempted. `OPEN` does not relax
  any existing rule; it only widens the enum, and no prior property used it.
- obligation `state`: `OPEN` (work not started), `ESTABLISHED` (evidence
  recorded), `UNVERIFIED` (existence noted, property not established).

### Semantics — relations, and why hardness is ASSUMED

**No assumption in this graph is established.** Hardness is *assumed*; the
strongest health value is therefore `ASSUMED_HARD`, not a proof or a validated
security level. The relation on an edge is not decorative: it determines what
kind of impact a weakening propagates.

| `relation` | meaning | what a weakening affects |
|---|---|---|
| `SECURITY_DEPENDENCE` | A's security claim depends on B's hardness/assumption. | Claim. |
| `COMPUTATIONAL_REDUCTION` | A's security reduces to B; the direction is A security <= B hardness. | Claim. |
| `ATTACK_IMPLICATION` | B enables an attack on A (or is the assumed basis); equivalence is not asserted. | Attack capability / implication, **not** automatic claim invalidation. |
| `OPERATIONAL_DEPENDENCY` | A needs B to operate (for example, OS entropy at key generation). | Operations, not a mathematical claim. |
| `IMPLEMENTATION_DEPENDENCY` | A's implementation relies on B. | Implementation soundness. |
| `COMMON_MODE_FAILURE` | A and its alternatives share B, so diversity does not mitigate a B failure. | Implementation soundness, not a mathematical claim. |

`COMPUTATIONAL_REDUCTION` is directional and **not** an equivalence. In
particular, `EC_DH_CDH → EC_DLOG` is `SECURITY_DEPENDENCE` (CDH security <=
DLOG hardness; the converse is not asserted), and `RSA_INVERSION →
RSA_FACTORING` is `ATTACK_IMPLICATION` (factoring enables inversion; equivalence
of the problems is not established). `impact.py` reports an attack implication
separately and says explicitly that it is not a claim invalidation.

---

## 3. `health_state` enum

`health_state` describes the **cryptanalytic health of the assumption**, not the
completeness of this campaign's evidence.

| State | One-line meaning |
|-------|------------------|
| `ASSUMED_HARD` | Hardness is **assumed** from a cited standard or analysis; no known effective attack. This is not a claim that the assumption has been established. |
| `ACTIVE_DEVELOPMENT` | Currently an active subject of cryptanalytic research. |
| `ASYMPTOTIC_WEAKENING` | A published asymptotic result erodes the believed hardness in the limit, with no concrete attack. |
| `CONCRETE_MARGIN_REDUCTION` | A concrete attack-cost reduction is known (none used here). |
| `PARAMETER_CONCERN` | A specific parameter set is flagged as relatively more exposed. |
| `PRACTICAL_BREAK` | A concretely feasible attack is known. |
| `INVALIDATED` | The assumption is known false. |
| `UNKNOWN` | Health could not be assessed from the admitted evidence. |

The former name of the strongest value was `ESTABLISHED`; it was renamed
`ASSUMED_HARD` because it overstated the result. The rename is confined to the
assumption `health_state` enum; property `status` and obligation `state` keep
`ESTABLISHED`, which is a different enum.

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

## 4.1 Classical and hybrid extension (added 2026-12-01)

The graph was extended **additively** to the classical primitives the repository
implements and to the TLS hybrid groups it exposes. No existing node, edge or
consumer entry was removed.

### New assumptions

| id | kind | health_state | grounding |
|----|------|--------------|-----------|
| `EC_DLOG` | `EC_DLOG` | `ASSUMED_HARD` | `src/ec/curve25519.rs`, `curve448.rs`, `p256.rs`, `p384.rs`, `ecdh_ossl.rs`, `ecdsa_ossl.rs` |
| `EC_DH_CDH` | `EC_DH` | `ASSUMED_HARD` | ECDHE/exchange paths; security depends on `EC_DLOG` |
| `AES_PRP` | `PRP` | `ASSUMED_HARD` | `src/aes*`, `src/modes/gcm.rs`; standard anchor `STD-FIPS197` |
| `AES_GCM_INTEGRITY` | `AEAD_INTEGRITY` | `ASSUMED_HARD` | `src/modes/gcm.rs`, `src/provider/cipher_gcm.rs`; security depends on `AES_PRP` |
| `RSA_INVERSION` | `RSA_INVERSION` | `ASSUMED_HARD` | `src/rsa/*`, `src/bn/rsa_fips186_4.rs` |
| `RSA_FACTORING` | `FACTORING` | `ASSUMED_HARD` | `src/rsa/gen.rs`, `src/rsa/check.rs` |

`HASH_COLLISION` was **reused**, not duplicated: its scope now also names the
SHA-2 digests used by ECDSA/RSA, and `src/digest/sha2.rs` was added to its
evidence. No new hash node was created.

### New edges

- `EC_DH_CDH → EC_DLOG` (`SECURITY_DEPENDENCE`): CDH security depends on DLOG
  hardness, in the direction CDH security <= DLOG hardness. The converse is not
  asserted; this is **not** an equivalence and is not a reduction to a problem
  the graph claims to be equivalent.
- `RSA_INVERSION → RSA_FACTORING` (`ATTACK_IMPLICATION`): factoring enables RSA
  inversion, so factoring hardness is the assumed basis. Equivalence of the two
  problems is **not** established, and a factoring break is reported as attack
  capability, not automatic claim invalidation.
- `AES_GCM_INTEGRITY → AES_PRP` (`SECURITY_DEPENDENCE`).

### New mechanisms

- `AES_128_GCM`, `AES_256_GCM` (family `AES-GCM`; properties
  `CONFIDENTIALITY` and `AUTHENTICATED_ENCRYPTION`).
- `X25519`, `P256_ECDH` (family `ECDH`; property `KEY_AGREEMENT`).
- `P256_ECDSA` (family `ECDSA`; property `SIGNATURE_UNFORGEABILITY`).
- `RSA_2048`, `RSA_3072` (family `RSA`; `SIGNATURE_UNFORGEABILITY` and
  `CONFIDENTIALITY`).
- `X25519MLKEM768`, `X448MLKEM1024`, `SecP256r1MLKEM768`,
  `SecP384r1MLKEM1024` (family `HYBRID-KEM`; property `HYBRID_KEX_SECURITY`).

Every new property has `status: UNVERIFIED` and `reduction_ref: UNVERIFIED`
(the hybrids cite `CA-RFC10024`), because no reduction was re-derived in this
increment.

### Hybrid surviving-component model

Each hybrid `HYBRID_KEX_SECURITY` property cites **both** `EC_DH_CDH` and
`MLKEM_INDCCA_REDUCTION`. Per RFC 9954 / RFC 10024, the TLS 1.3 hybrid shared
secret concatenates the classical and ML-KEM shared secrets before the key
schedule, so the construction **survives if at least one component survives**
(the OR / surviving-component model), subject to the combiner and transcript
binding being sound. This OR model is recorded in each property's
`surviving_component_model` note but is **UNVERIFIED**: the security proof was
not retrieved or re-checked. Impact propagation is deliberately *conservative*
and flags a hybrid when **either** component is weakened, which is stricter than
the OR security claim.

### New obligations

`AES_GCM_IV_UNIQUENESS` (`OPEN`), and `ECDH_PUBLIC_KEY_VALIDATION`,
`RSA_PADDING_CHECKS`, `SHA2_PRIMITIVE_BINDING`, `HYBRID_COMBINER_BINDING` (all
`UNVERIFIED`).

### Consumer exposure

`NGINX`, `HAPROXY` and `REDIS` now list `HYBRID-KEM` alongside `ML-KEM`, because
the atlas records a negotiated `X25519MLKEM768` group. No classical-only
per-connection negotiation was recorded, so no consumer lists `AES-GCM`,
`ECDH`, `ECDSA` or `RSA`.

---

## 4.2 Candidate diversification base nodes (added 2026-12-01)

Round 3 found that the two diversification candidates recorded in
`docs/CAMPAIGN-D/` bind to **no** assumption id in this graph. Three base nodes
were added **additively**: no existing node, edge, mechanism, obligation or
consumer entry was changed, and no mechanism was added.

| id | kind | health_state | binds |
|----|------|--------------|-------|
| `LWE` | `LWE` | `UNKNOWN` | candidate FrodoKEM (unstructured / plain LWE) |
| `RING_LWE` | `RING_LWE` | `UNKNOWN` | diversification-taxonomy node; no bound mechanism |
| `CODE_DECODING` | `CODE_DECODING` | `UNKNOWN` | candidate HQC (quasi-cyclic syndrome decoding) |

All three are `UNKNOWN` because no normative specification, parameter set or
test vector has been retrieved (see §6 and `docs/CAMPAIGN-D/`). Their
`evidence_refs` point at the admission records that establish that absence:
`docs/CAMPAIGN-D/{FRODOKEM-ADMISSION.md,HQC-ADMISSION.md,ADMISSION-REGISTER.json}`.

No schema change was needed: `ASSUMPTION_KINDS` in `validate.py` already listed
`LWE`, `RING_LWE` and `CODE_DECODING`.

### No edges were added

Deliberately none. `LWE`, `RING_LWE` and `MODULE_LWE` are **different**
assumptions: `MODULE_LWE` is the structured module-lattice assumption the
implemented ML-KEM relies on, FrodoKEM is unstructured (plain) LWE, and
`RING_LWE` is a polynomial-ring assumption. No defensible reduction connects
them in the direction the graph would need, so no `COMPUTATIONAL_REDUCTION` /
`SECURITY_DEPENDENCE` edge is asserted. `CODE_DECODING` is not a lattice assumption at all and has no
edge to `MODULE_SIS` / `MODULE_LWE`. An edge that cannot be justified is worse
than an absent one (AGENTS.md §22: a classification is not evidence).

### Candidate-only, no dependents

Because no `property.assumptions[]` cites them and no edge points at them, the
three nodes are **candidate-only with no dependents**:

- `impact.py --assumption CODE_DECODING` and `--assumption LWE` report
  `AFFECTED_MECHANISMS (0)`, `AFFECTED_OBLIGATIONS (0)`,
  `AFFECTED_CONSUMERS (0)` and enumerate the full unaffected set
  (29 mechanisms / 14 obligations / 5 consumers / 23 assumptions). Captures:
  `impact-CODE_DECODING.log`, `impact-LWE.log`.
- A weakening of any of them therefore implies **nothing** about the implemented
  schemes today. It is a statement about a candidate that does not exist in
  `src/`; the empty impact set is the intended, honest result, not a
  propagation failure.
- When a candidate is admitted and implemented, its mechanism property must
  cite the relevant node; only then does the node acquire dependents and an
  impact path.

Updated graph counts (including §4.3 and the `SLHDSA_RANDOMIZED_SIGNING`
obligation): **24 assumptions / 19 edges / 29 mechanisms / 68 properties / 14
obligations / 5 consumers / 15 sources**; `validate.py` exits 0 with 0
violations.

---

## 4.3 Implementation assumptions and common-mode binding (added 2026-12-01)

Mathematical diversity bounds a *family-specific* failure; it does not bound a
failure in the shared runtime that every family uses. Two implementation
assumptions are added as nodes, and the existing `ENTROPY` node is reused as the
RNG-entropy component (it is not duplicated):

| id | kind | health_state | meaning |
|----|------|--------------|---------|
| `ALLOC_ROUTING` | `IMPLEMENTATION` | `ASSUMED_HARD` | `CRYPTO_malloc/realloc/free` resolve to one consistent allocator across DSOs, all-or-nothing. Evidence: `src/runtime/dso_shared.rs`, commit `b587a5704` (the monotone `AllocatorRouting` unit), `evidence/safe-compatible/BRIDGE-SOUNDNESS.md`. |
| `DSO_STATE_OWNERSHIP` | `IMPLEMENTATION` | `ACTIVE_DEVELOPMENT` | No duplicated mutable runtime/provider state across artifacts (single-owner runtime). Evidence: the `LIBSSL-EMBEDDED-COPY` STOP finding, `STATE-CENSUS.md`, and the split-increment task in `docs/CHECKPOINT.json`. |
| `ENTROPY` (existing) | `ENTROPY` | `UNKNOWN` | The shared OS entropy source; `RNG_ENTROPY_SOURCE` is bound to this node rather than duplicated. |

Every mechanism carries a third property:

```json
{"name": "IMPLEMENTATION_SOUNDNESS",
 "assumptions": ["ALLOC_ROUTING", "DSO_STATE_OWNERSHIP", "ENTROPY"],
 "reduction_ref": "UNVERIFIED",
 "status": "OPEN"}
```

Each mechanism also carries
`implementation_dependency_provenance`, currently `DECLARED` for all 29. A
`DECLARED` binding is **not** evidence of a real execution-path dependency, and
`INFERRED` is weaker than `WITNESSED_SOURCE`. Nothing in
`SOURCE-AUDIT-PQ-BOUNDARIES.json` witnesses the cross-DSO allocator routing, the
single-owner runtime state, or OS entropy sufficiency as an executed dependency,
so no mechanism is `WITNESSED_SOURCE` here. Consequently, the common-mode
experiment demonstrates propagation over *declarations*, not measured
reachability.

`status: OPEN` means the implementation-level reduction/audit has not been
attempted; `validate.py` accepts `OPEN` additively for this purpose. The binding
is a *propagation model*, not a defect claim: it says that if a shared runtime
assumption fails, every mechanism that runs on that runtime is affected. That is
the common-mode premise; `docs/CAMPAIGN-B/COMMON-MODE.md` records the executable
demonstration (29/29 versus a strict subset, plus the mutation control).

No edge is added. The property citation is the dependency: `ALLOC_ROUTING` has
no mathematical edge into any family, because there is no such reduction. Its
reach is common-mode by construction, not by a family-to-family edge.

---

## 5. Impact propagation

`impact.py --assumption ID` computes impact in four deterministic steps, and it
is **relation-aware**:

1. **Closure.** Follow `edges` backwards — if A depends on B and B is affected,
   A is reached. The closure is `{ID}` plus every assumption that can reach it;
   each reached node keeps the set of relations that reached it.
2. **Effects.** `SECURITY_DEPENDENCE` and `COMPUTATIONAL_REDUCTION` affect
   **claims**; `OPERATIONAL_DEPENDENCY` affects **operations**;
   `IMPLEMENTATION_DEPENDENCY` and `COMMON_MODE_FAILURE` affect **implementation
   soundness**; `ATTACK_IMPLICATION` is reported as **attack capability / an
   attack path**, never as automatic claim invalidation. The query node's own
   effect is taken from its kind (an `IMPLEMENTATION` node affects implementation
   soundness; `ENTROPY` affects operations and implementation soundness; other
   kinds affect claims).
3. **Properties.** A property is *directly* affected if its `assumptions[]`
   cites `ID`; it is *transitively* affected if it cites another reached
   assumption. Every reported row names the reaching assumption(s) and the
   relation(s), so the propagation path is visible.
4. **Obligations and consumers.** An obligation is affected if any of its
   `mechanisms[]` has an affected property; attack-implicated mechanisms produce
   a separate `ATTACK_IMPLICATION_OBLIGATIONS` list. A consumer is affected if
   its `families_exposed[]` intersects the families of claim/operational/
   implementation-affected mechanisms. If an event affects **every** implemented
   mechanism, every named consumer is affected instead: a shared runtime defect
   is not family-specific, and a consumer with empty `families_exposed` (no
   observed PQC negotiation) is not exempt. The complete-coverage result remains
   derived from the affected mechanism set, so dropping one mechanism reverts to
   family exposure.

The report prints sorted, stable sections and an explicit `UNAFFECTED_*` list for
assumptions, mechanisms, obligations and consumers, plus a `SUMMARY:` line and
`QUERY_STATUS: FOUND`. It is machine-checkable plaintext.

Example (`MODULE_LWE`): closure reaches `MLKEM_INDCCA_REDUCTION` and
`MLDSA_EUFCMA_REDUCTION` via `COMPUTATIONAL_REDUCTION`; ten properties across
ML-KEM, ML-DSA and the four hybrids are transitively affected; SLH-DSA's twelve
mechanisms and its obligations are unaffected; consumers `HAPROXY`, `NGINX`,
`REDIS` are affected through observed hybrid ML-KEM exposure, while `CURL` and
`OPENSSH` are unaffected because no PQC negotiation was observed for them. In
contrast, `ALLOC_ROUTING` reaches all 29 mechanisms and all five consumers,
because every mechanism's `IMPLEMENTATION_SOUNDNESS` cites it (common-mode).
`EC_DLOG` reaches `EC_DH_CDH` through `SECURITY_DEPENDENCE`; `RSA_FACTORING`
reaches `RSA_INVERSION` only through `ATTACK_IMPLICATION`, so `AFFECTED_MECHANISMS`
is empty and the four RSA properties appear under
`ATTACK_IMPLICATION_PROPERTIES`, with the summary stating that this is not a
claim invalidation.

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
  helper usage in the grep inventory. `ENTROPY` is now cited by every mechanism's
  `IMPLEMENTATION_SOUNDNESS` (the common-mode binding), so an entropy event is a
  conservative full-cohort event rather than a family-local one.
- **Consumer exposure is partial.** `forensics/downstream/runtime-functional-atlas.json`
  records a negotiated `X25519MLKEM768` group for nginx, haproxy and redis
  workloads. That is hybrid ML-KEM exposure. No ML-DSA or SLH-DSA downstream
  negotiation was observed, so those families carry no consumer edge. `CURL`
  and `OPENSSH` are named downstream families in `docs/PHASE-17-DOWNSTREAM-SEAL.md`
  but no PQC negotiation was observed for them in the inspected atlas rows.
- **Hash/signature assumptions** (`HASH_COLLISION`, `HASH_PREIMAGE`,
  `HASH_SECOND_PREIMAGE`, `PRF`, `ROM`, `QROM`) are `ASSUMED_HARD` as standard
  modelling assumptions, not as properties proven about the concrete code.
- **`HASH_COLLISION` is parameterized, not undifferentiated.** It records
  `{construction: [SHA2, SHA3, SHAKE], property: collision, adversary_model:
  [classical, quantum]}`. A weakening must name the construction and adversary
  model it applies to. Refining the mechanism bindings to per-construction ids
  (`HASH_COLLISION_SHA2`, …) is a recorded follow-up for `P256_ECDSA`,
  `RSA_2048` and `RSA_3072`.
- **SLH-DSA signing modes are not separately covered.** `SLHDSA_RANDOMIZED_SIGNING`
  (`OPEN`) records that deterministic (`opt_rand = NULL`/`PK_SEED`) and
  randomized/hedged (`opt_rand` fresh private bytes) signing both exist but
  neither mode's coverage is established; `EUF_CMA_UNFORGEABILITY` does not
  distinguish them.
- **Classical standard anchors are `UNVERIFIED`.** `STD-FIPS197`,
  `STD-SP800-38D`, `STD-FIPS186-5`, `STD-RFC7748` and `STD-RFC8017` are declared
  locally as `standard_ref` anchors; they were **not** retrieved in Campaign A
  (only `CA-RFC9954` and `CA-RFC10024` were). Their existence/status is not
  verified here.
- **Every classical and hybrid property `reduction_ref` is `UNVERIFIED`** (the
  hybrids cite `CA-RFC10024` as a specification, not as a verified proof). No
  reduction was re-derived in this increment.
- **Hybrid surviving-component (OR) model is stated, not verified.**
  `HYBRID_COMBINER_BINDING` is `UNVERIFIED`; no security proof for the
  concatenation combiner was retrieved or checked.
- **Classical implementations were not audited here.** AES, EC, RSA and SHA-2
  correctness and side-channel behaviour were not reviewed; that corresponds to
  `AES_GCM_IV_UNIQUENESS` (`OPEN`), `ECDH_PUBLIC_KEY_VALIDATION`,
  `RSA_PADDING_CHECKS` and `SHA2_PRIMITIVE_BINDING` (`UNVERIFIED`).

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
python3 docs/CAMPAIGN-B/validate.py --repo-root . /path/to/copy.json
python3 docs/CAMPAIGN-B/impact.py --assumption MODULE_LWE
python3 docs/CAMPAIGN-B/impact.py --assumption ALLOC_ROUTING
python3 docs/CAMPAIGN-B/impact.py --assumption ALLOC_ROUTING --drop-common-mode MLKEM_512
python3 docs/CAMPAIGN-B/impact.py --assumption EC_DLOG
python3 docs/CAMPAIGN-B/impact.py --all
```

`validate.py` computes its repository root from the **script's own location**
(`docs/CAMPAIGN-B/validate.py` -> two directories up) by default; `--repo-root`
overrides it. Validating a copy of the graph elsewhere therefore no longer
spuriously flags repo-relative references.

Captured artefacts: `validate.log`, `impact-MODULE_LWE.log`,
`impact-ALLOC_ROUTING.log`, `impact-common-mode-control.log`,
`impact-EC_DLOG.log`, `impact-all.log`, `impact-CODE_DECODING.log` and
`impact-LWE.log` (the two candidate-only nodes), and `validate-negative.log`
(negative control with an injected dangling ref and a numeric `security_level`;
the validator exits nonzero and both violations are reported).
