# Campaign B — leakage, fault and randomness register (Part XI, §36–§38)

Status: **documentation-only, hand-constructed register.** The machine-readable
companion is `docs/CAMPAIGN-B/LEAKAGE-FAULT-REGISTER.json`. No build, test,
benchmark, timing measurement, `src/` change or commit was performed. The JSON
was written by hand and is **not machine-validated**: it has no `validate.py`
schema, it is not wired into `docs/CAMPAIGN-B/validate.py` or any release gate,
and no parser was run over it in this unit. Counts below are from the
hand-written structure, not from a tool.

Mechanism ids are taken from `mechanisms[]` in
`docs/CAMPAIGN-B/assumptions.json`: 3 ML-KEM, 3 ML-DSA, 12 SLH-DSA, 2 AES-GCM,
2 ECDH, 1 ECDSA, 2 RSA and 4 hybrid-KEM = **29**. No id is invented and none is
omitted.

---

## 1. Classification vocabulary

The five tags are the `AGENTS.md` §12 vocabulary, used exactly as
`docs/SIDE-CHANNEL-AND-ERASURE.md` §1 defines them:

| tag | meaning in this register |
|---|---|
| `PUBLIC_DATA` | Not secret; may be observed without a leakage consequence. |
| `SECRET_DATA` | Secret contents whose exposure is a confidentiality failure. |
| `SECRET_DEPENDENT_CONTROL` | A branch, loop bound, allocation size, table index or memory address that depends on secret data. |
| `CLEANSING_REQUIRED` | Storage that must be wiped before release, over the stated extent, on every exit path. |
| `DECLASSIFICATION_BOUNDARY` | The point where a secret becomes legitimately observable, with the justification recorded. |

`CLEANSING_REQUIRED` is a **requirement on the mechanism**, not evidence that
the mechanism meets it. The register therefore distinguishes the tag from the
committed evidence: ML-KEM and ML-DSA carry the PQ source audit's zeroization
observations; ECDH, ECDSA and RSA carry the `evidence/etp-t7/SECRETS.json`
cleanse contracts; SLH-DSA, AES-GCM and the hybrid combiners have **no
committed cleanse-extent audit** in the inputs consulted, and their notes say so.

Two special cases:

- IV/nonce is `PUBLIC_DATA` but **uniqueness-critical**. `AES_GCM_IV_UNIQUENESS`
  is `OPEN`; the tag does not downgrade the obligation.
- A `PUBLIC_DATA` value can still be a fault target. ADRS is public domain
  separation, yet a fault in its type field crosses domains; this is recorded in
  `fault_considerations`, not as `SECRET_DEPENDENT_CONTROL`.

---

## 2. Software-versus-physical channels

The register separates two axes that must never be merged:

1. **Software-observable channels** — `branch`, `effective_address`, `timing`,
   `allocation`, `error_queue`, `output_length`, `cleanup`.
2. **Physical channels** — `power`, `em`, `fault_injection`.

The status vocabulary for a required observation is `MODELLED`,
`SOURCE_AUDIT_ONLY` or `NOT_RUN`. `MODELLED` is reserved: none of the Python
reference models (`REFERENCE-MODEL-MLKEM*`, `REFERENCE-MODEL-MLDSA`,
`KECCAK-SHAKE-MODEL`, `CURVE-CONSTANT-PROVENANCE`) models a leakage or fault
channel. They model **functional behaviour and constant identity**; using them
as leakage evidence would be an axis error under `AGENTS.md` §8 and §11.

`SOURCE_AUDIT_ONLY` is used only where a committed file makes a source-level
observation:

- `docs/CAMPAIGN-B/SOURCE-AUDIT-PQ-BOUNDARIES.json` for ML-KEM decapsulation,
  ML-DSA signing/verify and SLH-DSA ADRS;
- `evidence/etp-t7/SECRETS.json` for the ECDSA nonce/retry loops, the RSA CRT
  operation and their cleansing contracts.

It means "a source read classified this channel"; it does **not** mean a
current-candidate dynamic observation, and it is not a result about generated
code. Every physical channel is `NOT_RUN`, with the external obligation named.

**Native timing non-detection does not establish power, EM or fault
resistance.** A dudect run can at most report absence of a statistically
detectable timing class at a stated geometry on one venue; it says nothing about
power traces, electromagnetic emanation or a fault injected into the same
instruction stream. The physical channels have no instrument in this repository
and remain `NOT_RUN` regardless of any software-channel result.

---

## 3. Counts

### 3.1 Mechanisms

| family | mechanisms | any `SOURCE_AUDIT_ONLY` | all `NOT_RUN` |
|---|---:|---:|---:|
| ML-KEM | 3 | 3 | 0 |
| ML-DSA | 3 | 3 | 0 |
| SLH-DSA | 12 | 12 | 0 |
| AES-GCM | 2 | 0 | 2 |
| ECDH | 2 | 2 | 0 |
| ECDSA | 1 | 1 | 0 |
| RSA | 2 | 2 | 0 |
| HYBRID-KEM | 4 | 0 | 4 |
| **total** | **29** | **23** | **6** |

### 3.2 Required observations

Each mechanism carries 7 software channels, so the register holds
**29 × 7 = 203** required observations:

| status | count | share |
|---|---:|---:|
| `MODELLED` | **0** | 0% |
| `SOURCE_AUDIT_ONLY` | **41** | 20.2% |
| `NOT_RUN` | **162** | 79.8% |

**Mechanisms with any `MODELLED` observation: 0 of 29.** No software channel is
modelled either; the functional reference models do not count.

The 6 mechanisms with no committed source-level coverage at all are
`AES_128_GCM`, `AES_256_GCM`, `X25519MLKEM768`, `X448MLKEM1024`,
`SecP256r1MLKEM768` and `SecP384r1MLKEM1024`. `REFINEMENT-CHAIN.md` §2 records
that the classical families have no classical boundary audit; for ECDH, ECDSA
and RSA, `evidence/etp-t7/SECRETS.json` supplies only the secret/cleanse
contracts, which is why ECDH appears with `cleanup` alone and ECDSA/RSA add the
secret-dependent-loop classification.

### 3.3 Physical channels

**87 of 87 physical channel entries are `NOT_RUN`** (29 mechanisms × 3
channels): 29 power, 29 EM, 29 fault-injection. None is modelled and none is
observed. Every entry names the external obligation:

- **power / EM** — a laboratory measurement (TVLA-style acquisition with an
  oscilloscope or EM probe) against the exact release artefact, with its build
  identity bound. No such instrument is qualified in this repository.
- **fault injection** — a physical clock/voltage/laser harness with per-mechanism
  fault models, target offsets and acceptance criteria. No such physical
  instrument exists in this repository. A **software** fault model does exist
  for RSA CRT: `evidence/performance-frontier/campaigns/PFP-7/harness/fault.sh`
  and `pfp7_fault.c` corrupt `dmp1`, `dmq1` or `iqmp` and exercise the result
  check with blinding on and off. It emulates a fault in a value; it is not a
  clock/voltage/laser injection, it covers RSA-2048 only, and it does **not**
  fill the physical `fault_injection` channel.

### 3.4 Secret-class coverage

All **29** mechanisms carry `CLEANSING_REQUIRED`, because every mechanism holds
at least one secret that must not survive release. No mechanism is missing a
classification. The strength of that classification differs and is stated in
the per-entry note:

- PQ decapsulation/signing (ML-KEM, ML-DSA) — source-audit zeroization
  observations, with the ML-DSA RNG-failure gap called out;
- ECDH/ECDSA/RSA — `evidence/etp-t7/SECRETS.json` source contracts, with open
  ETP-T7 findings (`ERA-06`);
- SLH-DSA/AES-GCM/hybrids — requirement recorded, implementation cleanse-extent
  **not audited** in the inputs consulted.

`SECRET_DEPENDENT_CONTROL` applies to 17 of 29: the three ML-KEM, the three
ML-DSA, both AES-GCM, both ECDH, ECDSA, both RSA and the four hybrids. The 12
SLH-DSA entries deliberately omit it: the ADRS tree/type/chain indices and the
signature's `R` are public, so the source-audit surface is domain separation,
not a secret-dependent control. This is a classification judgment, not a proof;
no SLH-DSA branch audit exists.

### 3.5 Open obligations

The register cites **13 graph obligations**, which are exactly the unresolved
`obligations[]` of `assumptions.json` (all `OPEN` or `UNVERIFIED`, none
discharged):

`NTT_CORRECTNESS`, `MLKEM_IMPLICIT_REJECTION_CT`,
`MLDSA_REJECTION_SAMPLING`, `MLDSA_RANDOMIZED_SIGNING`,
`SLHDSA_ADDRESS_DOMAIN`, `SLHDSA_HASH_DISPATCH`, `HASH_PRIMITIVE_BINDING`,
`ENTROPY_SOURCE_AUDIT`, `AES_GCM_IV_UNIQUENESS`,
`ECDH_PUBLIC_KEY_VALIDATION`, `RSA_PADDING_CHECKS`, `SHA2_PRIMITIVE_BINDING`,
`HYBRID_COMBINER_BINDING`.

It also cites **6 committed findings** that are not yet graph obligations:

| finding id | committed basis | why it is open |
|---|---|---|
| `FINDING-MLDSA-RNG-FAILURE-CLEANSING` | `SOURCE-AUDIT-PQ-BOUNDARIES.json`, `ML-DSA signing / RNG failure handling` (`FINDING-1`, LOW); recorded from Round 21 | On `RAND_priv_bytes_ex <= 0` both ML-DSA entry points return 0 without cleansing the 32-byte stack `rand_tmp`; a failing DRBG or custom `RAND_METHOD.bytes` may have partially written it. The ML-KEM port cleanses on the same failure. Not build-confirmed. |
| `FINDING-ETP-T7-AES-SBOX` | `evidence/etp-t7/SECRETS.json` `AES-SBOX`, evidence `NONE` | The byte-oriented AES round indexes a 256-entry S-box with a secret state byte; no timing or taint evidence. |
| `FINDING-ETP-T7-ECDSA-CTGRIND` | `SECRETS.json` `ECDSA-NONCE` / `ECDSA-NONCE-LOOP` / `ECDSA-RETRY-LOOP`, `LEAKAGE_REPORTED` | The recorded ctgrind run reports 812,959 errors over 128 contexts; the finding is open. |
| `FINDING-ETP-T7-RSA-CTGRIND` | `SECRETS.json` `RSA-CRT`, `LEAKAGE_REPORTED` | The recorded run reports 97,626 errors over 111 contexts (repeat 96,155 / 105); the finding is open. |
| `FINDING-ETP-T7-ERA-06` | `SECRETS.json` / `docs/SIDE-CHANNEL-AND-ERASURE.md` `ERA-06` (MEDIUM) | RSA blinding factors are released with `BN_free` rather than a clear-free. |
| `FINDING-ETP-T7-ERA-01` | `docs/SIDE-CHANNEL-AND-ERASURE.md` `ERA-01` (HIGH) | TLS 1.3 early/handshake/master/traffic secrets, `psk_secret`, record keys and the TLS 1.2 key block are inline in the connection block and are not wiped before release; this is the downstream storage of every hybrid shared secret. |

**Unique open ids: 13 + 6 = 19.** No new obligation state is asserted; the six
findings are named as register-local references pending promotion into
`assumptions.json` (a graph edit outside this documentation unit).

The four hybrid entries cite only obligations whose graph `mechanisms[]` names
the hybrid (`ECDH_PUBLIC_KEY_VALIDATION`, `HYBRID_COMBINER_BINDING`).
Component-level obligations such as `MLKEM_IMPLICIT_REJECTION_CT` and
`HASH_PRIMITIVE_BINDING` apply to the ML-KEM and ECDH components; they are not
re-listed for the hybrid, because the graph does not draw that edge and this
register does not invent one.

---

## 4. Per-mechanism shape

Every entry in `LEAKAGE-FAULT-REGISTER.json` has exactly:

```json
{
  "mechanism": "<id from assumptions.json mechanisms[]>",
  "secret_classes": [{"class": "...", "note": "..."}],
  "observations_required": [{"channel": "...", "status": "..."}],
  "physical_channels": {
    "power": {"status": "NOT_RUN", "external_obligation": "..."},
    "em": {"status": "NOT_RUN", "external_obligation": "..."},
    "fault_injection": {"status": "NOT_RUN", "external_obligation": "..."}
  },
  "fault_considerations": ["..."],
  "open_obligations": ["..."]
}
```

The fault list is mechanism-specific rather than generic: ML-KEM records
comparison/select/error-path faults; ML-DSA records `rnd`, rejection predicates
and the RNG-failure cleanup; SLH-DSA records ADRS type/clear and hash-dispatch
faults; AES-GCM records IV reuse, tag-check and counter faults; ECDH records
low-order points and ladder faults; ECDSA records nonce reuse/bias and retry
loops; RSA records CRT recombination (Bellcore) and padding oracles; hybrids
record component-drop faults, inherited ML-KEM implicit rejection, classical
point validation and downstream TLS storage (`ERA-01`).

---

## 5. Build-window instruments and where each plugs in

This register is a **work queue for a build window**, not a result. The
instruments already qualified or described in the repository are:

| channel / axis | instrument | where it plugs in | what it does **not** establish |
|---|---|---|---|
| `branch`, `effective_address` | `valgrind-3.25.1` memcheck + ctgrind client requests (`courts/phase18/timing`) | Run against a **debug test binary** with tainted inputs; per `docs/INSTRUMENT-QUALIFICATION.md` §4 this is source-level dynamic observation. | Not release-binary timing; not a constant-time result. |
| `timing` | dudect harness (`courts/phase18/timing`, pinned `third_party/dudect/dudect.h`) | `-O2` harness loading the **release DSO**; requires a pre-registered geometry under `docs/SIDE-CHANNEL-AND-ERASURE.md` and `forensics/tools/side_channel_erasure.py`. | `state 1` is absence of evidence at the geometry, not proof; venue has no PMU and no frequency/SMT control. |
| `branch` at binary level | `courts/phase18/timing/binary_branch_audit.py` | Disassemble the exact release DSO symbol and report emitted instruction shape. | Instruction shape only; not a dynamic trace and not timing. |
| memory safety (not leakage) | ASan, Miri (Stacked/Tree Borrows where supported) | The affected unsafe boundaries; `AGENTS.md` §8/§11 keep this on the safety axis. | Not a leakage or timing instrument; a clean run does not fill any row here. |
| `power`, `em` | **none** | External laboratory obligation: TVLA-capable acquisition against the exact release artefact, with build digest bound. | Nothing in this repository substitutes for it. |
| `fault_injection` | **physical: none**; software model: PFP-7 RSA-CRT matrix | PFP-7 corrupts `dmp1` / `dmq1` / `iqmp` and checks the result/rejection path (RSA-2048). | A software value-corruption model is not a clock/voltage/laser injection and does not cover the other 27 mechanisms. |

Before any of these can move a register row, `AGENTS.md` §22 and
`docs/EARNED-TRUST.md` require the exact source candidate `S`, the artefact
digest, the instrument identity and a pre-registered geometry. A run that does
not name those is `NOT_RUN` for this register. `docs/NON_CLAIMS.md` §3 also
binds the wording: timing tests support "no statistically detectable timing
class was observed under the specified test conditions", never a constant-time
claim.

A schema note: the three-value status vocabulary has no
"dynamic-observation" value. A positive ctgrind or dudect run on the current
candidate must therefore be recorded in a cryptographic receipt bound to the
binary digest, and the register schema extended deliberately; it must **not** be
relabelled `MODELLED` or silently promoted to `SOURCE_AUDIT_ONLY`.

---

## 6. Evidence identity and applicability

- `SOURCE-AUDIT-PQ-BOUNDARIES.json` is a bare array with **no commit or candidate
  metadata**. Its observations are therefore source-tree readings whose
  applicability to a given candidate must be re-established at the build window;
  they are not bound to a digest here.
- `evidence/etp-t7/SECRETS.json` is bound to candidate
  `0eddfe839f552a6e22a8cf375ec308c8bf7c478b` (`staging`). Its findings
  (`AES-SBOX`, `ECDSA-NONCE*`, `RSA-CRT`, `ERA-01`, `ERA-06`) are historically
  valid for that candidate. They are **not** re-measured on the current
  candidate and must not be reported as current measurements; they remain open
  because no committed repair/closure record exists in the inputs consulted.
- `REFINEMENT-CHAIN.md` §1.1 records that the SOURCE-AUDIT build targets
  (disassembly, dudect/ctgrind, cleanse instrumentation, tampered-ciphertext
  equivalence) are `NOT_RUN`, and that `MLDSA_REJECTION_SAMPLING`,
  `MLDSA_RANDOMIZED_SIGNING` and `MLKEM_IMPLICIT_REJECTION_CT` are `OPEN`. This
  register agrees with that record and adds no result.

---

## 7. Explicit non-claims

- **No constant-time claim.** No mechanism in this register is claimed
  constant-time. Source-level constant-time helper use is intent, not behaviour
  after optimisation (`AGENTS.md` §5.2, §11).
- **No side-channel resistance claim.** No power, EM, cache, timing or
  microarchitectural resistance is claimed for any mechanism.
- **No fault-resistance claim.** No mechanism is claimed to detect, resist or
  recover from a fault. `fault_considerations` lists attack surfaces, not
  mitigations.
- **No randomness claim.** `ENTROPY_SOURCE_AUDIT` is `UNVERIFIED`; this register
  records where randomness is consumed (ML-DSA `rnd`, ECDSA nonce, hybrid
  components, IV/nonce uniqueness), not that the source is sound.
- **No cleansing claim.** `CLEANSING_REQUIRED` is a requirement. Only the
  mechanisms with named source evidence are partially observed, and the
  findings above record where cleansing is known to be absent or unproven.
- **Physical channels are `NOT_RUN`.** All 87 power/EM/fault entries are
  unmeasured. Native timing non-detection is not evidence about them.
- **No model claim.** `MODELLED = 0`. The functional reference models do not
  model leakage or faults.
- **No compatibility claim.** This register says nothing about ABI or
  functional parity with the OpenSSL authority.
- **Not machine-validated.** The JSON was hand-written; no validator, parser or
  test was run in this unit. `docs/CHECKPOINT.json` and `src/` were not
  modified, and no commit was made.

---

## 8. Relation to the assumption graph

The register is additive documentation. It does not change
`assumptions.json`, its 29 mechanisms, 14 obligations or their states. The
integration point is the `mechanism` id: a consumer can join the register to the
graph and to `impact.py` output on that field alone. The `open_obligations` list
preserves the graph's ids verbatim and keeps register-local findings visibly
separate by their `FINDING-` prefix, so no finding can be mistaken for a
discharged obligation or a graph node.
