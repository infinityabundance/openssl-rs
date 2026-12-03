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
| **C — hybrid gap** | `docs/CAMPAIGN-C/` | `GAP-REGISTER.json` (45 items), `RECEIPT.md` | Source-level audit at `b480c49b` (2026-12-01) found the hybrid KEM concatenated only at the provider layer; **superseded 2026-12-03** — TLS 1.3 now negotiates and consumes `X25519MLKEM768`, `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` (RFC 10024; `forensics/tls-hybrid/INTEROP.md`), while `X448MLKEM1024` still has no TLS group metadata. No cryptography-axis claim. |
| **D — algorithm admission** | `docs/CAMPAIGN-D/` | `ADMISSION-REGISTER.json`, `RECEIPT.md` | Two diversification candidates recorded, both `NOT_ADMITTED` / `NOT_IMPLEMENTED` / spec `UNVERIFIED`: FrodoKEM ISO text `BLOCKED:http-403`, HQC final FIPS not yet issued; no numeric security data; no code exists. |
| **E — incident rehearsal** | `docs/CAMPAIGN-E/` | `incidents.json`, `rehearse.py`, `rehearsal.log`, `canary.log` | Build-free, synthetic, segregated rehearsal over the Campaign-B graph: 8 real-category events + 1 canary; canary `AFFECTED: 0` with the full unaffected set; deterministic. Demonstrates routing only — closes no obligation, and needs a build window for assurance. |
| **F — acceptance adjudication** | `docs/CAMPAIGN-F/` | `ACCEPTANCE-MATRIX.json`, `RECEIPT.md` | Honest adjudication of the plan's §51/§52 criteria against A–E: §51 3 `DEMONSTRATED` / 3 `PARTIAL` / 4 `NOT_RUN` / 0 `NOT_DEMONSTRATED`; §52 0 / 2 / 1 / 3; all 13 never-claim statements `NOT_VIOLATED`. Acceptance **not** met; no build was admissible. |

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

---

## Campaign F — acceptance adjudication (2026-12-01)

`docs/CAMPAIGN-F/` adjudicates the plan's acceptance criteria against the
Campaign A–E artefacts. It produces no new evidence and changes no code; it
records what the committed artefacts establish.

- **Human / machine:** `docs/CAMPAIGN-F/ACCEPTANCE-MATRIX.md` and
  `ACCEPTANCE-MATRIX.json` (per item: id, criterion, status, evidence,
  what would move it to `DEMONSTRATED`).
- **Non-claims:** `docs/CAMPAIGN-F/NON-CLAIMS-AUDIT.md` — the 13 in-tree
  never-claim statements, each `NOT_VIOLATED`; one (NC-1) is borderline and
  carries a proposed hardening.
- **Receipt:** `docs/CAMPAIGN-F/RECEIPT.md`.
- **§51 (10):** 3 `DEMONSTRATED` (51-1 inventory, 51-5 admission path, 51-10
  simulated incident response), 3 `PARTIAL` (51-2, 51-3, 51-9), 4 `NOT_RUN`
  (51-4, 51-6, 51-7, 51-8); the §51 tail is `PARTIAL`.
- **§52 (6):** 0 `DEMONSTRATED`; `PARTIAL` 2 at mechanism level (52-a, 52-c);
  `NOT_RUN` 1 (52-d); `NOT_DEMONSTRATED` 3 (52-b, 52-e, 52-f).
- **Acceptance is not met.** `NOT_RUN` is never `PASS`. The single hard blocker
  is unchanged: AGENTS.md §24.4; `free -g` at adjudication reported
  `available` 6 GiB with swap free 0, so no build, test, vector or consumer run
  was admissible.
- **Findings recorded, not repaired:** F-1 stale CBOM digests in `CBOM.md` §4 /
  `cbom-export.log`; F-2 `forensics/campaign-verify.py` absent from `HEAD`;
  F-3 Campaign-E receipt bound to the pre-`source_refs` graph digest;
  F-4 checkpoint `source_commit` behind `HEAD`. Proposed corrections are in the
  matrix and receipt.

Observed at HEAD: `campaign-verify.py` exit 0 (10 RUN / 3 `NOT_RUN` / 1
`BLOCKED`; the reference-mlkem/mldsa/slhdsa stages run the independent FIPS
203/204/205 suites, and `build-window-precondition` records the live §24.4
verdict as `BLOCKED` — never `PASS`), `docs_consistency.py` exit 0,
`validate.py` exit 0 with 0 violations, and `rehearse.py --all` byte-identical to
the committed `rehearsal.log`.

---

## Campaign C — hybrid TLS design package (2026-12-01)

Design-only, build-gated. Two designs and one executable task list:

- `docs/CAMPAIGN-C/HYBRID-TLS-DESIGN.md` — how the handshake would consume
  `X25519MLKEM768` / `SecP256r1MLKEM768` / `SecP384r1MLKEM1024`: current
  `file:line` change sites, provider calls, provider-internal concatenation
  order, transcript binding, key-schedule entry, failure paths, and a 13-row
  acceptance matrix that requires a negotiated-group **and** execution witness
  (HTTP 200 is not proof). Ordering/encoding `UNVERIFIED` (RFC 10024/9954 text
  not read).
- `docs/CAMPAIGN-C/POLICY-DESIGN.md` — provider-level policy separating
  algorithm availability from admission, with eight migration operation classes
  and fail-safe rules (no silent fallback, versioned/auditable/rollback-resistant
  policy, decision separated from primitive execution, no network in core);
  OpenSSL-compatible default unless an opt-in profile is selected.
- `docs/CAMPAIGN-C/DESIGN-TASKS.json` — 21 build-window tasks, each with
  `path:line` anchors, an `acceptance_test`, and `blocked_by: "build-window"`.

No implementation, no build, no interoperability, no security proof. All work is
`NOT_RUN`; every task is build-gated.
