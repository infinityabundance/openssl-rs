# FrodoKEM — Algorithm Admission Record

Status: **NOT ADMITTED TO PRODUCTION.** This record makes the omission an
explicit, auditable state. It is a specification-admission document only; it
proposes no implementation and asserts no security result.

Companion documents: `docs/CAMPAIGN-D/HQC-ADMISSION.md`,
`docs/CAMPAIGN-D/ADMISSION-REGISTER.json`, `docs/CAMPAIGN-D/RECEIPT.md`.
Raw excerpts: `docs/CAMPAIGN-D/raw/`.

---

## 1. Specification status — as actually verified

| Item | State | Evidence |
|------|-------|----------|
| FrodoKEM project site | **FETCHED** | `raw/frodokem-org.txt` (2026-12-01) |
| ISO standardization *assertion* | **REPORTED (project self-description)** | frodokem.org states: "FrodoKEM is standardized by ISO as part of ISO/IEC 18033-2:2006/Amd 2:2026". |
| ISO catalogue entry itself | **BLOCKED:http-403** | A prior attempt at the ISO catalogue returned HTTP 403 (Cloudflare challenge); see `docs/CAMPAIGN-A/sources.json` (`BLOCKED:cloudflare-403`). |
| Normative specification text | **NOT RETRIEVED / UNVERIFIED** | No ISO text was obtained in this task; nothing was reconstructed. |
| CFRG Internet-Draft | **REFERENCED, not retrieved** | frodokem.org lists a FrodoKEM Internet-Draft; exact revision/identifier not captured here → UNVERIFIED. |

**Conclusion:** The project *claims* ISO standardization as
`ISO/IEC 18033-2:2006/Amd 2:2026`. That claim is a self-description. The
normative ISO text and the ISO catalogue entry were **not** obtained, so the
normative specification is **UNVERIFIED**. Per the campaign rule, a project
summary is not treated as normative and the blocker is preserved.

**spec_status (register):** `UNVERIFIED`.
**spec_identity:** `ISO/IEC 18033-2:2006/Amd 2:2026` as *claimed by the project*;
normative text unretrieved; CFRG Internet-Draft revision unretrieved.

---

## 2. Mathematical family and assumption binding

- **Family:** Learning With Errors (LWE) over **unstructured / generic lattices**
  ("Take off the ring" — the construction deliberately avoids ring/module
  structure). The project describes security as deriving from "cautious
  parameterizations of the well-studied learning with errors problem".
- **What it would bind to:** an *unstructured-LWE* hardness assumption
  (often called plain/standard LWE).
- **Existing assumption-graph ids (`docs/CAMPAIGN-B/assumptions.json`):**
  - `LWE` — **absent** from the graph.
  - `RING_LWE` — **absent**.
  - `CODE_DECODING` — **absent**.
  - `MODULE_LWE` — **present**, but it is a *structured module-lattice* assumption
    and is **NOT** FrodoKEM's assumption. It must not be reused for FrodoKEM.
- Therefore FrodoKEM currently binds to **no existing assumption-graph id**. A new
  assumption node (e.g. an `LWE` / unstructured-LWE node) would have to be added
  before the assumption graph could express FrodoKEM's dependency.

> Distinction that matters: adding FrodoKEM to the graph is *not* free by pointing
> at `MODULE_LWE`. Unstructured LWE and Module-LWE are different assumptions.

---

## 3. Parameter sets — as claimed by the project (UNVERIFIED)

The following is the project's self-description and is **UNVERIFIED** against any
normative text (which was not retrieved):

- `FrodoKEM-640`, `FrodoKEM-976`, `FrodoKEM-1344` — standard variant.
- `eFrodoKEM-640`, `eFrodoKEM-976`, `eFrodoKEM-1344` — ephemeral variant.
- Each in an **AES** and a **SHAKE** symmetric-primitive variant ("twelve
  schemes" total).

No numeric security level is asserted in this record. The project's NIST-level
mapping and any bit-security figures are **not** reproduced or endorsed here.

---

## 4. Reference implementation identity

| Field | Value | State |
|-------|-------|-------|
| Repository | `microsoft/PQCrypto-LWEKE` (homepage `https://frodokem.org/`) | **VERIFIED (identity only)** |
| Language | C | VERIFIED (API metadata) |
| Licence | MIT | VERIFIED (API metadata) |
| Default branch | `master` | VERIFIED (API metadata) |
| Pinned commit hash | — | **NOT PINNED** |
| HQC analogue | n/a here | see HQC doc |

Identity verified via `raw/frodokem-repo-identity.txt`. The previously assumed URL
`https://github.com/microsoft/FrodoKEM` is **HTTP 404** and is not the repository.
No source code was retrieved or copied; only identity metadata.

---

## 5. Required test-vector source

- No test vectors were retrieved.
- A prior admission obligation: obtain official test vectors **from the pinned
  normative source** (ACVP/CAVP vectors if published for the ISO mechanism, or the
  reference implementation's known-answer tests bound to a commit hash), hash them,
  and record provenance. Summaries or third-party vectors do not satisfy this.

---

## 6. Protocol integration status

- **None.** No FrodoKEM code, provider row, KEM, keymgmt, TLS group, OID, or
  PKI encoding exists in `src/` (verified: `grep` for `frodo` in `src/**/*.rs`
  returns no matches).
- No hybrid or standalone FrodoKEM mechanism is advertised or reachable.

---

## 7. Implementation obligation checklist

Before any implementation could be considered for admission, each item below is a
required obligation. None is discharged; no code exists.

1. **Matrix generation** — pseudorandom public matrix `A` (AES- or SHAKE-seeded),
   with constant-time/uniform properties matching the spec and no
   secret-dependent branches or memory access.
2. **Error sampling** — error/secret sampling distributions with correct support,
   rejection behaviour, and constant-time properties.
3. **Modular arithmetic** — reduction and multiplication without overflow or
   secret-dependent timing; checked arithmetic on all size computations (§3).
4. **KEM** — `keygen`/`encaps`/`decaps` with correct shared-secret derivation and
   exact byte encodings.
5. **Encode/decode** — message and key encode/decode matching the pinned spec.
6. **Ciphertext validation** — all length/encoding checks before use.
7. **Implicit rejection** — FO-style re-derivation; malformed/invalid ciphertexts
   yield a pseudorandom shared secret, never an error oracle.
8. **Zeroization** — every secret-bearing buffer cleansed on success *and* failure
   paths (preserve every `OPENSSL_clear_free` arm; §5).
9. **Allocation-failure behaviour** — allocation failure and integer overflow map
   to OpenSSL error semantics; no UB, no panic across the C ABI (§3, §4).
10. **Resource bounds** — memory/time behaviour measured under the §6.1 court cap;
    no unbounded or attacker-controlled allocation.

---

## 8. Admission state

**admission_state: `NOT_ADMITTED`** (candidate only).

`implementation_status: NOT_IMPLEMENTED`. `admitted_to_production: false`.

This is a *deliberate* admission decision, not an omission: the algorithm is
recorded so that "not implemented / not admitted" is auditable.

---

## 9. Blockers that must be settled before implementation

1. **Normative spec unretrieved** — obtain the ISO/IEC 18033-2:2006/Amd 2:2026
   text (or the definitive CFRG Internet-Draft) via a non-challenged path and
   hash it; the ISO catalogue entry is currently `BLOCKED:http-403`.
2. **Parameter sets unverified** — reconcile the 640/976/1344 × AES/SHAKE /
   eFrodoKEM list against the pinned normative text.
3. **Test vectors unretrieved** — obtain official vectors bound to the spec.
4. **Reference commit unpinned** — pin `microsoft/PQCrypto-LWEKE` to a commit hash.
5. **Assumption node absent** — add an unstructured-LWE assumption before the
   assumption graph can express FrodoKEM's dependency (do not reuse `MODULE_LWE`).

---

## 10. Non-claims

This record does **not** claim:

- NIST compliance of any kind (FrodoKEM was **not** selected for NIST
  standardization — it was a Round 3 alternate candidate).
- ISO *conformance* or that the claimed ISO amendment was independently verified
  (only the project's assertion was seen; the normative text was not retrieved).
- That any FrodoKEM implementation exists in this repository.
- **Immunity to future cryptanalysis.** FrodoKEM is described here only as a
  candidate built on unstructured LWE; no claim is made that it resists any future
  attack or that unstructured LWE is unaffected by any lattice cryptanalysis.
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
