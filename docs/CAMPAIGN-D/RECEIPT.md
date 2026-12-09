# CAMPAIGN-D — Algorithm Admission Register (receipt)

Template basis: `AGENTS.md` §14 (receipt shape) and §22 (candidate/evidence
identity), adapted because this batch is **documentation-only, best-effort fetch**.

## 1. Source identity

- **Source candidate `S`**: `2342fc3a2e968ff81bca7679f469d173277e2b16`
  (`git rev-parse HEAD`, 2026-12-01).
- **Evidence commit `E`**: this `docs/CAMPAIGN-D/` set. It contains no
  build-relevant input; committing it does not move `S`.
- **Evidence axis**: none of Compatibility / Safety / Cryptography is produced.
  This record is an *admission/status* artifact; it asserts no implementation and
  no security result.

## 2. Method and resource discipline

- Static context reads plus best-effort `fetch`; **no build, no cargo, no rustc,
  no test, no benchmark.** No file under `src/` was modified. No commit or push.
- Each remote source was fetched **once** (one extra cheap GitHub-API identity
  check per candidate repo). Guessed-but-wrong URLs are recorded as negative
  results to avoid re-guessing.
- Host memory observed once before starting: `free -g` reported
  `Mem: total 45, used 37, free 5, available 8; Swap: total 45, used 45, free 0`.
  No heavy command was run, so no court cap was required. JSON validation
  (`python3 -m json.tool`) is a trivial, non-compiling step.
- Protocol-guard note: one earlier GitHub HTML 404 page was large; subsequent
  repository checks used the small JSON API instead (§25 context discipline).

## 3. What was verified vs blocked

| Source | Status | Outcome |
|--------|--------|---------|
| `frodokem.org` | **FETCHED** | Project claims ISO standardization as ISO/IEC 18033-2:2006/Amd 2:2026; parameter-set and variant names captured as *project claims*. |
| ISO/IEC 18033-2 Amd 2 catalogue entry | **BLOCKED:http-403** | Prior attempt returned Cloudflare 403 (per `docs/CAMPAIGN-A/sources.json`). Existence/amendment status NOT verified; no normative text reconstructed. |
| `pqc-hqc.org` | **FETCHED** | Confirms code-based KEM over QCSD; NIST-selected; parameter ids HQC-1/3/5 as *project claims*. |
| NIST HQC selection news (2025-03-11) | **FETCHED / VERIFIED** | Selection verified; draft standard planned (~2026), final expected 2027; no FIPS identifier/version retrievable. |
| FrodoKEM reference repo `microsoft/PQCrypto-LWEKE` | **VERIFIED (identity only)** | C, MIT, default branch `master`, homepage frodokem.org. No code retrieved. |
| `github.com/microsoft/FrodoKEM` | **HTTP 404** | Not the repository (negative result). |
| HQC reference repo (guessed `hqc-org/hqc`) | **HTTP 404 / UNVERIFIED** | No authoritative HQC repo URL obtained. |

**Not verified (must not be stated as verified):**
- Any normative specification *text* (FrodoKEM or HQC) — none retrieved.
- Exact HQC draft/standard identifier or version — none in hand.
- FrodoKEM ISO amendment status beyond the project's own assertion.
- Parameter sets, test vectors, reference commit hashes, any security result.

## 4. Admission decision

**`NOT ADMITTED`** for both candidates. They are recorded as **candidates only**:

| Algorithm | spec_status | implementation_status | admitted_to_production |
|-----------|-------------|-----------------------|------------------------|
| FrodoKEM | `UNVERIFIED` | `NOT_IMPLEMENTED` | `false` |
| HQC | `UNVERIFIED` | `NOT_IMPLEMENTED` | `false` |

Assumption-graph alignment: neither has a matching node. `MODULE_LWE` exists but
is a *structured* assumption and does not apply to either candidate; `LWE`,
`RING_LWE`, and `CODE_DECODING` are **absent** from
`docs/CAMPAIGN-B/assumptions.json`.

## 5. Exact blockers

**FrodoKEM**
1. Normative ISO/IEC 18033-2:2006/Amd 2:2026 text unretrieved (ISO catalogue
   BLOCKED:http-403).
2. Parameter sets unverified against normative text.
3. Official test vectors not retrieved.
4. Reference repo not pinned to a commit hash.
5. No unstructured-LWE assumption node in the graph.

**HQC**
1. Final normative standard not issued/retrievable; no draft identifier/version.
   **NIST-standard compliance MUST NOT be claimed before the final spec is pinned.**
2. Parameter sets unverified against normative text.
3. Reference implementation repository URL unknown / commit unpinned.
4. Official test vectors not retrieved.
5. No code-decoding (QCSD) assumption node in the graph.

## 6. NON-CLAIMS

This record does **not** claim:

- **NIST compliance** of any kind for either algorithm (FrodoKEM was a Round 3
  alternate candidate; HQC has only a *selection* announcement, no final FIPS).
- **Immunity to future cryptanalysis** for FrodoKEM or HQC. Both are described only
  as candidates over their respective hardness assumptions; no future-attack
  resistance is asserted.
- That any FrodoKEM or HQC **implementation exists** in this repository (none does;
  `grep` for `frodo`/`hqc` in `src/**/*.rs` returns no matches).
- ISO conformance, RFC conformance, or interoperability.
- Any numeric security level, bit-security figure, timing or constant-time result.
- Any memory-safety or side-channel property.
- That any summary (blog, project site, news) is normative.

## 7. Evidence files produced

- `docs/CAMPAIGN-D/FRODOKEM-ADMISSION.md`
- `docs/CAMPAIGN-D/HQC-ADMISSION.md`
- `docs/CAMPAIGN-D/ADMISSION-REGISTER.json` (valid JSON; `python3 -m json.tool` exit 0)
- `docs/CAMPAIGN-D/RECEIPT.md`
- `docs/CAMPAIGN-D/raw/frodokem-org.txt`
- `docs/CAMPAIGN-D/raw/pqc-hqc-org.txt`
- `docs/CAMPAIGN-D/raw/nist-hqc-selection-2025.txt`
- `docs/CAMPAIGN-D/raw/frodokem-repo-identity.txt`

## 8. Follow-up (not done here)

- Add a `campaign_d_algorithm_admission` entry to `docs/CHECKPOINT.json`
  `parallel_campaigns` (a later step; **not** edited in this task).
- If either candidate is later pursued, open an assumption-graph node and re-run
  this admission with the pinned normative spec and vectors.
