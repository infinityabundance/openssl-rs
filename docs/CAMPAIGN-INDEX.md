# Campaign index

One entry per parallel campaign, its machine record, its current state, and the
**single hard blocker** that governs all of them. Nothing here is a claim; each
line points at the artefact that carries the evidence.

**The one hard blocker (all campaigns):** every build, test, benchmark and court
run is gated by the AGENTS.md **§24.4** memory floor. While
`available - 8g < 2g`, no heavy command may run, so any result that needs a
compiler or a court is `NOT_RUN`, never `PASS`. As measured at this handoff,
host `available` was 8 GiB, so the cap is not met and builds remain blocked.

| Campaign | Path | Machine record | State (one line) |
|----------|------|----------------|------------------|
| **A — research admission** | `docs/CAMPAIGN-A/` | `sources.json`, `00-STATE-SNAPSHOT.md` | Admission recorded; standards mostly `VERIFIED`; primary paper PDF text `BLOCKED` (no extractable text), Lean/nanoda replay `NOT_RUN`, independent review `NOT_RUN`; no numeric security data. |
| **B — assumption graph** | `docs/CAMPAIGN-B/` | `assumptions.json`, `validate.log`, `impact-*.log` | 22 assumptions / 19 edges / 29 mechanisms / 39 properties / 13 obligations / 5 consumers; `validate.py` exits 0 with 0 violations; every obligation `OPEN`/`UNVERIFIED`; no mechanism graduated. Candidate-only base nodes `LWE`, `RING_LWE`, `CODE_DECODING` added with **no** dependents. |
| **C — hybrid gap** | `docs/CAMPAIGN-C/` | `GAP-REGISTER.json` (45 items), `RECEIPT.md` | Source-level audit only: hybrid KEM concatenation exists at the provider layer but **no TLS handshake constructs/parses/consumes it**; `X448MLKEM1024` lacks TLS group metadata; all of this is compatibility/safety-structural, no cryptography axis. |
| **D — algorithm admission** | `docs/CAMPAIGN-D/` | `ADMISSION-REGISTER.json`, `RECEIPT.md` | Two diversification candidates recorded, both `NOT_ADMITTED` / `NOT_IMPLEMENTED` / spec `UNVERIFIED`: FrodoKEM ISO text `BLOCKED:http-403`, HQC final FIPS not yet issued; no numeric security data; no code exists. |
| **E — incident rehearsal** | `docs/CAMPAIGN-E/` | `incidents.json`, `rehearse.py`, `rehearsal.log`, `canary.log` | Build-free, synthetic, segregated rehearsal over the Campaign-B graph: 8 real-category events + 1 canary; canary `AFFECTED: 0` with the full unaffected set; deterministic. Demonstrates routing only — closes no obligation, and needs a build window for assurance. |

## Cross-cutting records

| Record | Path | Note |
|--------|------|------|
| Checkpoint (machine state) | `docs/CHECKPOINT.json` | `source_commit`, `parallel_campaigns`, `completed_claims`, `next_task` + `blocked_by`. |
| Earned-trust constitution | `docs/EARNED-TRUST.md` | Normative, cumulative with AGENTS.md §23; machine record `evidence/etp-t14/ARTICLES.json`. |
| Conversion standard | `AGENTS.md` | §6/§6.1/§24 memory rule; §7 graduation states; §14 receipts; §22 identity; §25 context. |
| Cryptographic receipt template | `docs/CAMPAIGN-B/CRYPTO-RECEIPT-TEMPLATE.md` | Assumption-aware §35 fields; no claim about any algorithm. |
| Resume point for a fresh agent | `docs/HANDOFF-2026-12-01-CAMPAIGN-ABCDE.md` | Closed/open items and the verbatim next build-window brief. |

## Reading order

1. `AGENTS.md` §6, §7, §14, §22, §24, §25 (the enforced contract).
2. `docs/CHECKPOINT.json` (`blocked_by` first — it states why work is paused).
3. The campaign whose mechanism you are about to touch.
4. `docs/CAMPAIGN-B/CRYPTO-RECEIPT-TEMPLATE.md` before writing any crypto claim.
