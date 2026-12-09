# HQC — Algorithm Admission Record

Status: **NOT ADMITTED TO PRODUCTION.** This record makes the omission an
explicit, auditable state. It is a specification-admission document only; it
proposes no implementation and asserts no security result.

Companion documents: `docs/CAMPAIGN-D/FRODOKEM-ADMISSION.md`,
`docs/CAMPAIGN-D/ADMISSION-REGISTER.json`, `docs/CAMPAIGN-D/RECEIPT.md`.
Raw excerpts: `docs/CAMPAIGN-D/raw/`.

---

## 1. Specification status — as actually verified

| Item | State | Evidence |
|------|-------|----------|
| NIST selection announcement | **FETCHED / VERIFIED** | `raw/nist-hqc-selection-2025.txt`: NIST selected HQC on 2025-03-11 as the fifth (backup) algorithm. |
| HQC project site | **FETCHED** | `raw/pqc-hqc-org.txt` (2026-12-01) |
| Draft standard | **ANNOUNCED, not retrievable** | NIST: "will release a draft standard built around HQC for public comment in about a year"; 90-day comment period; final "in 2027". |
| Exact draft identifier/version | **NOT AVAILABLE** | No FIPS number, draft identifier, or version is announced or retrievable as of this record. |
| Normative specification text | **NOT RETRIEVED / UNVERIFIED** | No draft or final standard text was obtained. |

**Conclusion:** HQC's **selection** by NIST is verified by the official
announcement. The **normative/draft standard is not retrievable** and has no
exact identifier/version in hand, so the specification is **UNVERIFIED**.

**spec_status (register):** `UNVERIFIED`.
**spec_identity:** No draft standard identifier/version retrievable; NIST
announced selection on 2025-03-11 and plans a draft (~2026) with a final standard
expected in 2027.

> **Hard rule:** NIST-standard compliance MUST NOT be claimed for any HQC
> implementation before the **final** normative specification is pinned (identifier
> + version + hash). A selection announcement is not a standard.

---

## 2. Mathematical family and assumption binding

- **Family:** Code-based KEM (Hamming Quasi-Cyclic). Security is described as
  resting on the hardness of the **Quasi-Cyclic Syndrome Decoding (QCSD)**
  problem — a code-decoding / syndrome-decoding assumption.
- **What it would bind to:** a code-decoding hardness assumption (syndrome
  decoding, quasi-cyclic variant).
- **Existing assumption-graph ids (`docs/CAMPAIGN-B/assumptions.json`):**
  - `CODE_DECODING` — **absent** from the graph.
  - `LWE`, `RING_LWE` — **absent**.
  - `MODULE_LWE` — **present**, but it is a *structured lattice* assumption and is
    **irrelevant** to a code-based KEM.
- Therefore HQC currently binds to **no existing assumption-graph id**. A new
  assumption node (e.g. a `CODE_DECODING` / QCSD node) would have to be added
  before the assumption graph could express HQC's dependency.

---

## 3. Parameter sets — as claimed by the project (UNVERIFIED)

The project site lists parameter-set identifiers `HQC-1`, `HQC-3`, `HQC-5`
(the page also lists byte sizes and CPU-cycle timings, which are **not**
reproduced here as security claims). These identifiers are **UNVERIFIED** against
any normative standard text (not retrieved). No numeric security level is
asserted in this record.

---

## 4. Reference implementation identity

| Field | Value | State |
|-------|-------|-------|
| Repository URL | — | **UNVERIFIED / NOT RETRIEVED** |
| Reference implementation exists | accompanies the NIST submission / project site | REPORTED |
| Pinned commit hash | — | NOT PINNED |
| Licence | — | NOT RETRIEVED |

The HQC project site (`pqc-hqc.org`) was fetched and confirms the algorithm and
its NIST selection, but **no authoritative repository URL** was obtained. The
guessed `https://api.github.com/repos/hqc-org/hqc` returned **HTTP 404**, and no
further guesses were made. The reference-implementation repository identity is
therefore **UNVERIFIED**. No source code was retrieved or copied.

---

## 5. Required test-vector source

- No test vectors were retrieved.
- Obligation: obtain official test vectors **from the pinned final normative
  source** (ACVP/CAVP vectors if/when published, or reference known-answer tests
  bound to a commit hash), hash them, and record provenance. Third-party or
  summary vectors do not satisfy this.

---

## 6. Protocol integration status

- **None.** No HQC code, provider row, KEM, keymgmt, TLS group, OID, or PKI
  encoding exists in `src/` (verified: `grep` for `hqc` in `src/**/*.rs` returns
  no matches).
- No hybrid or standalone HQC mechanism is advertised or reachable.

---

## 7. Implementation obligation checklist

Each item is a required obligation. None is discharged; no code exists.

1. **Quasi-cyclic polynomial/vector arithmetic** — multiplication, addition,
   reduction without overflow or secret-dependent timing (checked arithmetic, §3).
2. **Error sampling** — correct, constant-time sampling of the sparse error
   vectors and support sets.
3. **Reed–Muller / Reed–Solomon codec** — encoder matching the spec; **decoder**
   (see side-channel item 6).
4. **KEM** — `keygen`/`encaps`/`decaps` with correct encodings and shared-secret
   derivation.
5. **Ciphertext validation** — length/encoding checks before any use.
6. **Decoder side-channel obligation** — the decoding path is the sensitive part
   of a code-based KEM; it must avoid secret-dependent branches and memory access,
   and constant-time behaviour must be measured on the target build profile
   (source-level intent alone is not evidence; §5, §12).
7. **Re-encryption / consistency check** — the FO-style re-encryption check that
   links decapsulation to the ciphertext must be reproduced and tested.
8. **Implicit rejection** — malformed/invalid ciphertexts yield a pseudorandom
   shared secret, never an error oracle.
9. **Zeroization** — every secret-bearing buffer cleansed on success *and* failure
   paths (preserve every `OPENSSL_clear_free` arm; §5).
10. **Allocation-failure behaviour** — allocation failure and integer overflow map
    to OpenSSL error semantics; no UB, no panic across the C ABI (§3, §4).
11. **Resource bounds** — memory/time behaviour measured under the §6.1 court cap;
    no unbounded or attacker-controlled allocation.

---

## 8. Admission state

**admission_state: `NOT_ADMITTED`** (candidate only).

`implementation_status: NOT_IMPLEMENTED`. `admitted_to_production: false`.

This is a *deliberate* admission decision, not an omission.

---

## 9. Blockers that must be settled before implementation

1. **Final normative spec not issued/retrievable** — no draft identifier/version
   in hand; wait for and pin the final NIST FIPS (identifier + version + hash).
2. **Exact draft/standard identifier unknown** — record it when available.
3. **Parameter sets unverified** — reconcile `HQC-1/3/5` (and any final set)
   against the pinned normative text.
4. **Reference implementation unpinned / URL unknown** — establish an
   authoritative repository URL and pin a commit hash; review licence.
5. **Test vectors unretrieved** — obtain official vectors bound to the spec.
6. **Assumption node absent** — add a `CODE_DECODING` (QCSD) assumption before the
   assumption graph can express HQC's dependency.

---

## 10. Non-claims

This record does **not** claim:

- **NIST-standard compliance of any kind** — no final HQC FIPS is pinned; a
  selection announcement (2025-03-11) is not a standard.
- ISO or any other conformance.
- That any HQC implementation exists in this repository.
- **Immunity to future cryptanalysis.** HQC is described only as a code-based
  candidate; no claim is made that it resists any future attack or that
  syndrome decoding remains hard indefinitely.
- Any numeric security level, bit-security figure, or timing/constant-time result.
- Any memory-safety or side-channel property (no code exists to assess).

---

## 11. Integration note (CHECKPOINT reference — not edited here)

This register should be referenced from `docs/CHECKPOINT.json` under
`parallel_campaigns` as a new entry (suggested key:
`campaign_d_algorithm_admission`), listing:

- `docs/CAMPAIGN-D/FRODOKEM-ADMISSION.md`
- `docs/CAMPAIGN-D/HQC-ADMISSION.md`
- `docs/CAMPAIGN-D/ADMISSION-REGISTER.json`
- `docs/CAMPAIGN-D/RECEIPT.md`

with a `state` such as: "two diversification candidates recorded; both
NOT_ADMITTED (spec UNVERIFIED, NOT_IMPLEMENTED); FrodoKEM ISO text
BLOCKED:http-403; HQC final FIPS not yet issued; no numeric security data".

`docs/CHECKPOINT.json` is **not** modified in this task; a later step adds the
entry.
