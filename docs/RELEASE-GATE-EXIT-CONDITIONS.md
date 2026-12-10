# Release-gate exit conditions

**Scope.** This document records every standing refusal reported by
`forensics/tools/release_gate.py` at release-admission mode, and the concrete
exit condition that would clear each one. It makes **no claim that any refusal
is discharged, that any evidence is certifiable, or that the candidate is
releasable**: it is a status record of the gate's current refusals and the
verifiable action that would retire them. Counts are the live
`--require-freeze-time` output measured once this session; they are not the
older 36/37-item histograms quoted in earlier receipts, which were taken at
different candidate identities.

Measured identity this session: candidate
`59f552b56f61e7a5676ec3fc7e288d2076d96164`, tree
`0601d529840da2f78a3d2f944f918bd3794d7982`, clean worktree (ignored paths
excluded). Command:
`python3 forensics/tools/release_gate.py --require-freeze-time` → **exit 1,
`REFUSED (42 item(s))`**.

| category | count | current state | exit condition | where tracked |
|---|---|---|---|---|
| `RG_CLAIM_UNCERTIFIABLE_EVIDENCE` | 19 | Claims (`ESTABLISHED`/`PARTIAL`) cite artefacts with no certifiable identity. Message pattern: `claim ETP0-CLM-006 (ESTABLISHED) requires artifacts/phase18/COURTS.json, which has no certifiable identity: U1 multi-commit-no-declaration …` | Rebind each cited `(claim, artefact)` pair to one identity that resolves to a single commit/digest, or reclassify the claim as historical/superseded so its triage entry is `DERIVED`/`DECLARED` and identity-bound. Re-check until `IDENTITY-TRIAGE.json` reports no `UNCERTIFIABLE` dependency for a live claim. | `evidence/etp-t9/IDENTITY-TRIAGE.json`; `release_gate.py::scan_claims` |
| `RG_CLAIM_HISTORICAL_EVIDENCE` | 11 | Claims cite records frozen at a commit that is not the current candidate (e.g. `… requires courts/phase18/timing/RECEIPT-…json, which is a record of introduced-at … and may not be cited as current evidence`) | Re-emit each cited record at the current candidate (or bind a regenerated record to `59f552b56…`), or downgrade the claim. Only a record whose recorded source matches the candidate clears the refusal. | `evidence/etp-t9/IDENTITY-TRIAGE.json`; `release_gate.py::scan_claims` |
| `RG_FREEZE_TIME_NOT_CURRENT` | 6 | The A16/A11 records are `FREEZE_TIME` (verified, but the candidate moved), not `CURRENT`: `evidence/a11/CONTROLS.json: freeze-time/1: FREEZE_TIME; a freeze-time record must be CURRENT at release admission` (also A11 `DIFFERENTIAL`/`SCAN`, A16 `CONTROLS`/`INVENTORY`/`PROFILE`). Freeze-time line: `6 declared, 0 CURRENT`. | Regenerate **A16 first, then A11, once** at the frozen release candidate (the `REL-08` procedure), then re-run the gate until the freeze-time line reads `6 declared, 6 CURRENT`. Do not refresh per evidence edit. | `REL-08` in `docs/TODO-LEDGER.json`; `forensics/tools/pin_manifest.json`; `forensics/FREEZE-TIME-SCOPE-2026-12-09.md` |
| `RG_THRESHOLD_UNMET` | 1 | `a15/release: outcome=UNREACHABLE codes=TH_REFUSED_THRESHOLD_UNREACHABLE distinctDomains=0 availableDomains=0` — the release threshold has zero distinct established trust domains. | The threshold becomes reachable as distinct trust domains are established under A15; it clears only when `thresholds.py` returns `MET` with the required number of distinct domains. | `forensics/tools/thresholds.py` (A15); `release_gate.py::check_thresholds` |
| `RG_POLICY_DENIED` | 1 | `a20/release: decision=DENY unmet=A06.suppression-member-identities,A12.independent-attestation,A14.release-authorised,A15.release-threshold-met,A17.forward-freeze-closed codes=NONE` — a conjunction, denied by default. | Satisfy **all** unmet conjuncts: A06, A12, A14 (authorisation), A15 (threshold met) and A17 (forward freeze closed). Clearing a subset leaves the decision `DENY`. | `forensics/tools/policy_engine.py` (A20); `release_gate.py::check_policy` |
| `RG_PACKAGE_MISSING` | 1 | `-: no --package was supplied; the ETP-6 external-package verifier is a required release item, so an absent package is a refusal` | Supply a valid ETP-6 external-reproduction package produced by `etp6_package.py`, bound to the candidate, via `--package`. Absence is a refusal, not "not applicable". | `forensics/tools/etp6_package.py` (ETP-6); `release_gate.py::check_package` |
| `RG_INSTRUMENT` | 1 | `evidence/etp3/instruments.json: REFUSED: IQ_VERSION_MISMATCH: instruments[5] (tsc-smi-fallbacks): recorded version 'cc (Debian 12.2.0-14+deb12u1) 12.2.0' … observed: 'cc (GCC) 16.2.1 20261122'` — host-dependent toolchain mismatch. | Re-emit `instruments.json` with the actually observed `cc` version (or run on the recorded toolchain), bound to the candidate, so the recorded and observed producer agree. | `evidence/etp3/instruments.json`; `release_gate.py` instrument check |
| `RG_AUTHORISATION_REFUSED` | 1 | `a14/release: outcome=REFUSED codes=RA_REFUSED_SIGNATURE_UNVERIFIED,RA_REFUSED_INSUFFICIENT_SIGNERS; face-value codes=RA_REFUSED_SEPARATION,RA_REFUSED_INSUFFICIENT_SIGNERS` — the release action is not authorised. | Obtain verified signatures from a sufficient, separated signer set for the release action and record a passing A14 decision; the authorisation must be a recorded decision, not merely a signed artefact. | A14 `forensics/tools/authorisation.py`; `release_gate.py::check_authorisation` |
| `RG_AUDIT_IDENTITY_MISMATCH` | 1 | The branch-audit record was measured at source `f536fd63…` / DSO `a5354547…` (naming tree `4fef3b02…`), while the candidate is `59f552b56…` / tree `0601d529…`: `a result measured at another DSO cannot evidence this candidate`. | Re-run the branch audit at the exact candidate `59f552b56…` / tree `0601d529…` and record it, so the measured DSO identity matches the candidate. | branch-audit record (CT audit); `release_gate.py::check_branch_audit` |

**How to re-check.** Run the admission gate:

```
python3 forensics/tools/release_gate.py --require-freeze-time
```

The release-admission mode also runs under `--require-docs-inputs`; a default
run (no flags) reports the same claim/package/authorisation/threshold/policy
refusals but does not enforce freeze-time. Exit `0` means nothing was refused;
exit `1` means at least one refusal above stands. Documentation validation:
`python3 forensics/tools/render_docs.py --check` and
`python3 forensics/tools/docs_consistency.py`.
