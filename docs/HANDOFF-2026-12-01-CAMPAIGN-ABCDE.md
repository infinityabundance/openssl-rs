# Handoff — 2026-12-01, consolidated Campaign A/B/C/D/E checkpoint

Written by a bounded consolidation subagent (docs/JSON/Python only; no build, no
`src/` change, no commit or push). It records what is **closed and must not be
reopened**, what is **open with its exact blocker**, the §24.4 memory
derivation that keeps builds inadmissible, the verbatim next build-window
brief, and the commit process note.

Machine-readable state is `docs/CHECKPOINT.json` (`python3 -m json.tool` exits
0; `parallel_campaigns` now carries A, B (first increment), B (extension),
B (candidate diversification nodes), C, D and E). This file is the prose half,
per AGENTS.md §25.5. The campaign index is `docs/CAMPAIGN-INDEX.md`.

Nothing here claims a build, test, benchmark, `fmt` or `clippy` run. All
qualitative statements are grounded in committed documents and the
`docs/CAMPAIGN-B/` validator output.

---

## Closed — do not reopen

### Campaign A — research admission

- `docs/CAMPAIGN-A/{01-RESEARCH-ADMISSION.md, sources.json, 00-STATE-SNAPSHOT.md}`
  are the settled admission record. Do not re-fetch or reconstruct.
- Standards: FIPS 203/204/205, SP 800-227, RFC 9954/10024/10073/9909 `VERIFIED`;
  ISO/IEC 18033-2 Amd 2 `BLOCKED` (Cloudflare 403).
- No numeric security data is admitted anywhere in Campaign A.

### Campaign B — assumption graph

- `docs/CAMPAIGN-B/{assumptions.json, ASSUMPTION-GRAPH.md, validate.py,
  impact.py, validate.log}` is the validated graph: **22 assumptions / 19 edges
  / 29 mechanisms / 39 properties / 13 obligations / 5 consumers / 14 sources, 0
  violations, `RESULT: PASS`, exit 0**.
- New in this checkpoint: **candidate-only base nodes** `LWE` (unstructured,
  FrodoKEM), `RING_LWE` (taxonomy only) and `CODE_DECODING` (QCSD, HQC), all
  `health_state: UNKNOWN`, evidence in `docs/CAMPAIGN-D/`.
- **No edges were added.** No defensible reduction connects unstructured LWE,
  ring-LWE or code decoding to the structured `MODULE_LWE` / `MODULE_SIS`
  assumptions of the implemented schemes; an unjustified edge is worse than an
  absent one (§22). `RING_LWE` likewise has no LWE/MODULE_LWE edge.
- **No validator change was needed.** `validate.py`'s `ASSUMPTION_KINDS` already
  allowed `LWE`, `RING_LWE`, `CODE_DECODING`; its SHA-256 is unchanged
  (`bb820e42…baa79`).
- Impact is the intended zero: `impact.py --assumption CODE_DECODING` and
  `--assumption LWE` each report `affected_mechanisms=0`, `affected_obligations=0`,
  `affected_consumers=0` and the full unaffected set (29 mechanisms / 13
  obligations / 5 consumers / 21 assumptions). Captures:
  `impact-CODE_DECODING.log`, `impact-LWE.log`. `impact.py` already handles an
  assumption with no dependents, so it was not modified.
- Assumption-aware receipt template added:
  `docs/CAMPAIGN-B/CRYPTO-RECEIPT-TEMPLATE.md` (§35 fields, including the
  wrong-evidence versus assumptions-became-inadequate rule).
- **Identity caveat (§22).** The graph is **uncommitted in the working tree**;
  counts are bound to `graph_sha256`
  `9ac6aeea8e70fa7e46c7d8e249c4c37ead363e878f7214a3d8f9774954387a4a`, not to a
  commit. The orchestrator's commit preserves the bytes; any later edit
  invalidates this adjudication and requires a re-run.
- Every obligation remains `OPEN` or `UNVERIFIED`. No mechanism graduated.

### Campaign C — hybrid gap

- `docs/CAMPAIGN-C/{HYBRID-TLS-INVENTORY.md, PKI-ENCODER-INVENTORY.md,
  DOWNSTREAM-EVIDENCE.md, GAP-REGISTER.json, RECEIPT.md}`, pinned to source
  `b480c49b9127cca29dd9c545ad85efafe7c2c8d0`.
- `GAP-REGISTER.json` is valid JSON with **45** items: 14 `IMPLEMENTED`, 7
  `PARTIAL`, 7 `ABSENT`, 7 `UNVERIFIED`, 10 `NOT_RUN`.
- The dominant structural gap is singular: the hybrid KEM exists and is
  concatenated at the provider layer, but **no TLS handshake path constructs,
  parses or consumes it**; `X448MLKEM1024` additionally lacks TLS group metadata.
- Analysis only: no build, no TLS run, no cryptography-axis evidence.

### Campaign D — algorithm admission

- `docs/CAMPAIGN-D/{FRODOKEM-ADMISSION.md, HQC-ADMISSION.md,
  ADMISSION-REGISTER.json, RECEIPT.md}` record two diversification candidates.
- Both are **`NOT_ADMITTED` / `NOT_IMPLEMENTED` / `spec_status: UNVERIFIED`**:
  FrodoKEM's claimed `ISO/IEC 18033-2:2006/Amd 2:2026` text was not retrieved
  (`BLOCKED:http-403`); HQC's final NIST FIPS is not yet issued (no draft
  identifier/version retrievable).
- The register explicitly **declines to reuse `MODULE_LWE`** for FrodoKEM and
  binds HQC to no existing id. `grep` finds no `frodo`/`hqc` under `src/**/*.rs`.
- No numeric security level is asserted; no code exists to assess.

### Campaign E — incident rehearsal

- `docs/CAMPAIGN-E/{incidents.json, rehearse.py, rehearsal.log, canary.log,
  RECEIPT.md}`: 8 synthetic real-category events + 1 canary over the Campaign-B
  graph; canary `AFFECTED: 0` with the full unaffected set enumerated;
  authored-vs-derived `EVIDENCE_CROSSCHECK: MATCH`; deterministic.
- It demonstrates routing only. It closes no obligation and is `NOT_RUN` for
  assurance. Its finding stands: for a Module-LWE event the diverse *signature*
  path is SLH-DSA, but **no mathematically diverse KEM is implemented**.
- Identity caveat: rehearsed against a working-tree graph digest; if the graph
  changes, `rehearse.py --all` must be re-run and both logs regenerated.

---

## Open — with the exact blocker

| item | blocker |
|---|---|
| Campaign A: paper PDF text | **BLOCKED** (`no-extractable-text`). Theorem/abstract/limitations not retrieved; must not be reconstructed from memory or secondary summaries. |
| Campaign A: Lean / nanoda replay | **NOT_RUN.** Needs a measured, court-capped toolchain run. The README claim of kernel/nanoda checking is a claim, not an observed result. |
| Campaign A: independent review | **NOT_RUN.** Record is self-adjudicated only. |
| Campaign B: all 13 PQ/classical assurance obligations | `OPEN` or `UNVERIFIED`. Discharging any requires executing code in a measured build window; documentation cannot discharge an obligation (§7). |
| Campaign C: TLS hybrid handshake consumption | **ABSENT.** Hybrid concatenation exists at the provider layer only; the TLS stack cannot negotiate any hybrid group. Closing this needs code and a build, neither admissible now. |
| Campaign D: FrodoKEM / HQC | **NOT ADMITTED.** FrodoKEM ISO normative text `BLOCKED:http-403`; HQC final normative text not issued. No implementation exists or may be claimed. |
| Campaign E: assurance | **NOT_RUN for assurance.** Synthetic inputs; a routing result is never security evidence about the binary. |
| `next_task`: split Increment 0/1 | **BLOCKED BY MEMORY** (§24.4; derivation below). Status `NOT_RUN`, not `PASS`. |

`next_task` + `blocked_by` and the `then` queue are preserved unchanged; the
new `parallel_campaigns` entries are additive.

> **Superseded 2026-12-03 (Campaign C row).** The "Campaign C: TLS hybrid
> handshake consumption — ABSENT" row records this handoff's source identity
> (2026-12-01) and is preserved as history. TLS 1.3 now negotiates and consumes
> `X25519MLKEM768`, `SecP256r1MLKEM768` and `SecP384r1MLKEM1024`
> (`forensics/tls-hybrid/INTEROP.md`); `X448MLKEM1024` still has no TLS group id.

---

## The §24.4 cap derivation — why no build is admissible now

Measured immediately before writing this handoff with `free -g`:

- `available` = **8 GiB**, swap free **0**.

§24.4: `cap = min(4g, available − 8g)`, floor `2g`.

```
available − 8g = 8 − 8 = 0g
cap = min(4g, 0g) = 0g
0g < 2g   →   the floor is not met
```

**Therefore: no new court, no heavy command, no build, no test discovery, no
benchmark.** §24.4 says a cap that cannot be established means the command does
not run; §6.1 says a court started without the cap variables set is a violation
even if it happens to fit.

Measured peaks that will govern the next admissible window (§6.1): the debug
test profile peaks at **4.0 GiB at a 4 GiB cap**; a release build with
`debug = 2` peaked at **3.56 GiB** and at **2.69 GiB** on a later rebuild (the
latter taking the 12 GiB measured-profile headroom). With a 4 GiB cap plus 12 GiB
headroom the floor is `available ≥ 16 GiB`; at 8 GiB available nothing builds.

Report four distinct quantities when a window opens: observed peak RSS, cgroup
`memory.peak`, the cgroup cap, and host reserve; record `RLIMIT_DATA` outcomes
separately from cgroup OOM.

---

## Next brief — verbatim, for the next admissible build window

> **Obligation `CAMPAIGN-B-PQ-ASSURANCE-BUILD-WINDOW`.** Close the post-quantum
> assurances that require executing code. At minimum `MLKEM_IMPLICIT_REJECTION_CT`
> (OPEN), `MLDSA_REJECTION_SAMPLING` (OPEN), `MLDSA_RANDOMIZED_SIGNING` (OPEN)
> and `AES_GCM_IV_UNIQUENESS` (OPEN), then attempt `SLHDSA_ADDRESS_DOMAIN`,
> `NTT_CORRECTNESS`, `HASH_PRIMITIVE_BINDING` and `ENTROPY_SOURCE_AUDIT`
> (UNVERIFIED), as recorded in `docs/CAMPAIGN-B/assumptions.json`. Where a
> window cannot reach an obligation, record it `NOT_RUN` with the reason; do not
> relax the obligation to fit the window.
>
> **Acceptance criteria**
> 1. Every claimed result is an independent test (or an explicitly labelled
>    `NOT_RUN` with its reason) bound to the exact source candidate commit and
>    to the digest of the binary that actually ran (§22).
> 2. `MLKEM_IMPLICIT_REJECTION_CT`: check the constant-time discipline of the
>    implicit-rejection path with a leakage/δ test (ctgrind or dudect) or a
>    documented equivalent; a source-only claim is not acceptable (§5.2, §11).
>    State the target arch, compiler version, feature dispatch and build profile
>    measured; never claim constant time from source inspection.
> 3. `MLDSA_REJECTION_SAMPLING`: exercise the rejection-sampling distribution and
>    loop bound against malformed inputs, with a negative control that fails if
>    the property is assumed rather than checked.
> 4. `MLDSA_RANDOMIZED_SIGNING`: exercise the randomised-signing path with a
>    controlled source and distinguish it from deterministic signing.
> 5. `AES_GCM_IV_UNIQUENESS`: test fixed-IV/nonce-reuse behaviour at the provider
>    boundary, including the failure path, and state what was not covered.
> 6. `SLHDSA_ADDRESS_DOMAIN`: exercise address-type domain separation among WOTS,
>    FORS, XMSS and the hypertree across all twelve SLH-DSA parameter sets,
>    describing coverage and non-coverage.
> 7. Update `docs/CAMPAIGN-B/assumptions.json` obligation `state` **only** where
>    evidence establishes it; otherwise leave the state and record the result.
>    Add no numeric security data. Do not graduate any mechanism to
>    `SAFETY_DISCHARGED` or `SAFE_COMPATIBLE` on unit tests alone (§7).
> 8. Cross-check each closed obligation against the events in
>    `docs/CAMPAIGN-E/incidents.json` that name it, and record which rehearsal
>    events would have to be re-run if the obligation's evidence later changes.
>    A rehearsal result is routing, not evidence; do not cite it as support.
> 9. Re-run `python3 docs/CAMPAIGN-B/validate.py docs/CAMPAIGN-B/assumptions.json`
>    (must stay PASS), `python3 docs/CAMPAIGN-E/rehearse.py --all` (must exit 0
>    with `EVIDENCE_CROSSCHECK: MATCH` throughout) and
>    `python3 -m json.tool docs/CHECKPOINT.json` (must parse). Record `fmt`,
>    `clippy --all-targets -- -D warnings` and the library tests with their
>    actual output; mark every unrun gate `NOT_RUN`.
> 10. Record observed peak RSS, cgroup `memory.peak`, the cgroup cap and host
>     reserve as four distinct quantities, with `RLIMIT_DATA` outcomes separate.
>
> **Memory cap (§24.4), to be measured immediately before the run**
> - `cap = min(4g, available − 8g)`, floor `2g`.
> - If `available − 8g < 2g`, **no court and no heavy command**; the task stays
>   `NOT_RUN`.
> - Run one heavy command at a time inside `docker/openssl-rs-court.sh` with
>   `CARGO_BUILD_JOBS=4`; test with `--test-threads=4` or an exact test name.
> - Check `free -g` and `docker ps` first; never build into a RAM-backed tmpfs.
> - At the time this brief was written, `available` was **8 GiB with swap free
>   0**, so `available − 8g = 0g < 2g` and no build was admissible; the brief is
>   queued, not run.

---

## Process note — commits

Commit messages containing backticks are evaluated by the shell when passed via
`git commit -m`, which has already cost re-made commits in this campaign. Write
the message to a file and commit with `git commit -F COMMIT_MSG.txt`; never
inline backticks in `-m`.

Only the orchestrator commits and pushes. This subagent returns a report; the
orchestrator owns the transport step, the ledger update and the merge.

---

## Where to resume

1. Read `AGENTS.md` (§§6, 6.1, 7, 14, 22, 24, 25) first.
2. Read `docs/CAMPAIGN-INDEX.md` for the one-line state of each campaign.
3. Read `docs/CHECKPOINT.json` for machine state: `parallel_campaigns`,
   `completed_claims`, `next_task` / `next_task.blocked_by`, `then`.
4. If `free -g` reports `available − 8g ≥ 2g`, the build window is open and the
   verbatim brief above is the work. If it does not, nothing compiles, and the
   correct action is documentation, analysis or rehearsal only — never a court
   started without its cap.

---

## Addendum (2026-12-01) — compact reproduction entry point

A single deterministic, code-free entry point now reproduces the campaign
evidence and states honestly what did not run:

```
python3 forensics/campaign-verify.py            # human stage table
python3 forensics/campaign-verify.py --json     # {result, stages:[{id,status,reason}]}
python3 forensics/campaign-verify.py --claim docs-consistency
python3 forensics/campaign-verify.py --inject-failure   # negative control
```

It reports **6 RUN stages PASS** (`research-source-identity`,
`assumption-dependency-validation`, `assumption-graph-source-binding`,
`cbom-export-check`, `incident-rehearsal`, `docs-consistency`) and **3 NOT_RUN**
(`candidate-build-identity`, `standard-test-vectors`, `downstream-execution`;
AGENTS.md §24.4 memory floor). `NOT_RUN` is never reported as `PASS` and does not
cause a nonzero exit; `--inject-failure` exits 1 with `result: FAIL`.

New additive artefacts: `docs/CAMPAIGN-B/SOURCE-BINDING.md`,
`docs/CAMPAIGN-B/COMPACT-VERIFY.md`, `forensics/tools/graph_source_bind.py`,
`forensics/campaign-verify.py`, `forensics/tools/tests/test_source_bind.py`, and
the captures `docs/CAMPAIGN-B/{source-bind.log, source-bind-negative.log,
campaign-verify.log, campaign-verify-human.log, campaign-verify-negative.log}`.
The assumption graph gained `source_refs` (29/29 bound, 0 UNBOUND) and
`absence_notes` on the 4 hybrid KEMs; `docs_consistency.py` now wires
`campaign-b-source-bind` after `campaign-b-cbom`, fail-closed, and the CBOM was
re-exported so its `serialNumber`/`graph_sha256` match the new graph digest
(`5d31c56a…369a21`). Still no build, no `src/` change; the build-window brief
above is unchanged.
