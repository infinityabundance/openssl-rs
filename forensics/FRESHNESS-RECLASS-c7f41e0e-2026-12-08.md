# Freshness re-classification — HEAD `c7f41e0e7` (read-only)

Date 2026-12-08. Branch `staging`, HEAD `c7f41e0e7`, candidate `ffb7ec426`.
Scope: classify DRIFTED/INCONSISTENT at the candidate; no re-emission, baseline/ledger
edit, or evidence JSON read; only this receipt is added.

## Command, cap, peak
- Ran `--freshness --list` ONCE via an in-process harness (`freshness_report` +
  `_print_freshness(listing=True)`) that also wrote the per-record `reasons` sidecar
  (the CLI prints reasons only for the first 10 INCONSISTENT). One scan; nothing re-pinned.
- `systemd-run --user --scope -p MemoryMax=24G -p MemorySwapMax=0`; rc=0; available 39 GiB, cap 25,769,803,776 B (24 GiB), swap 0, reserve 15 GiB.
- cgroup `memory.peak` 15,119,753,216 B (14.08 GiB); maxrss 14,742,040 KiB (14.06 GiB); no OOM; one heavy command.
- Counts: CURRENT=11, DRIFTED=14, OBSERVED_ON_OTHER_LINEAGE=25, NO_OBSERVATION=1176,
  INCONSISTENT=29; scanned 1255. (Matches `A11-HARDEN-CANDIDATE-INVARIANT.md` at `d61f3b959`.)

## DRIFTED (14) — all reason `identity-older-than-candidate`
All are ancestors of HEAD whose candidate ≠ `ffb7ec426`; `changed_inputs=0` and
`differing_inputs=0` for every one. 13/14 record 0 inputs;
`frc3/ALLOC-FAILURE-2ec587d7` records 3, all unverifiable (absolute court paths).
No digest mismatch and no unresolved identity in this class.

| record | declared identity (field=value) | candidate@identity | claim |
|---|---|---|---|
| evidence/abi-surface/fingerprint.json | source_commit=b7f29a8e5 | c9eac5264 | §2.4 split ABI surface (catalogued) |
| evidence/b3/RECONCILIATION.json | baseCommit=5b2b7a73e | 5b2b7a73e | not catalogued (B3) |
| evidence/frc/FRONTIER-GAPS.json | base_commit=829483c81 | 829483c81 | not catalogued (FRC) |
| evidence/frc/SPECIFICATION-HIERARCHY.json | base_commit=829483c81 | 829483c81 | not catalogued (FRC) |
| evidence/frc3/ALLOC-FAILURE-2ec587d7.json | source_commit=d6b0c395c | 490e2918f | not catalogued (FRC3) |
| evidence/frc3/ALLOC-FAILURE-642d3e74.json | source_commit=df5952ee5 | 449904105 | not catalogued (FRC3) |
| evidence/frc4/MEASUREMENTS-2ec587d7.json | source_commit=d6b0c395c | 490e2918f | not catalogued (FRC4) |
| evidence/frc4/MEASUREMENTS-6054e5a7.json | source_commit=6c091db58 | 0570541e4 | not catalogued (FRC4) |
| evidence/frc4/MEASUREMENTS-6179ff38.json | source_commit=204688596 | 204688596 | not catalogued (FRC4) |
| evidence/frc4/RESOURCES-2ec587d7.json | source_commit=d6b0c395c | 490e2918f | not catalogued (FRC4) |
| evidence/frc8/DO178C-MATRIX.json | base_commit=7bcf7befa | 7bcf7befa | not catalogued (FRC8) |
| evidence/frc9/LAB-RESULTS.json | base_commit=762254977 | 44d558007 | not catalogued (FRC9) |
| evidence/safe-compatible/SPLIT-SURFACE.json | source_commit=9df025985 | 9df025985 | not catalogued (safe-compatible) |
| evidence/safe-compatible/state-census.json | source_commit=9ec3e0415 | 9ec3e0415 | not catalogued (safe-compatible) |

Only `abi-surface/fingerprint.json` is catalogued (`CLAIM-MIGRATION-INVENTORY` §2.4); the rest are outside its five groups, so no claim is fabricated.

## INCONSISTENT (29) — grouped (`evidence_inconsistency.classify`, facts measured)
- **producer-pinned-base: 18 — genuine.** 12 absent-at-observed (a12, a14×3,
  a18×3, a23, a24/PACKAGE copy, a24/RUN, b3/CAMPAIGNS, frc4/branch-audit); 2
  mixed absent+mismatch (PFP-34, PFP-54); 3 descendant-digest (a22×3, recorded at
  `efb456776`, a descendant of `97bde6560`); 1 HEAD-equal (etp-t6).
- **digest-uncommitted: 2 — genuine** (a24/PACKAGE-MANIFEST, etp-t12/RUN);
  relation not history-searched, so digest-stale is not excluded (prior triage: 0).
- **nested-history-flattening: 2 — INHERENT, not a defect.** a16/INVENTORY
  (`INVENTORY.superseded`) and a19/EVENTS (`oldValue`/`newValue`): the validator
  walks historical `{path,sha256}` descriptors as simultaneous inputs. Tooling
  fix only; no new observation (`EVIDENCE-INCONSISTENCY.md` §1, §4).
- **malformed / observed_at unresolvable: 7 — genuine unresolved identity.**
  b5/{CONTROLS,MONITOR,WITNESSES}@24ac742f5, b6/{ARCHIVE,DEMONSTRATION,FIXTURE-2}
  @19b710192, b7/ENUMERATION@554acc9d0. Likely the reflog-only abandoned-lineage
  objects the 2026-12-07 triage could still resolve (inference). Tool signature:
  unresolved 7 + absent-only 12 + mismatch-only 6 + mismatch+conflict 2 +
  absent+mismatch 2 = 29.

## Minimal ordered work to bring the DRIFTED set current
A16/A11 are `clean` freezers bound to committed blobs; each must follow a
**commit**, and same-pass dependency selection is refused (`freeze_all.py`).
0. **Build venue:** re-measure frc3 ALLOC-FAILURE×2 (`build.sh`/`sweep`) and frc4
   MEASUREMENTS×3 + RESOURCES (no in-tree writer; two canonical builds). Cost high
   (inventory §2.5: peak 2.69–3.56 GiB at a 4 GiB cap).
1. **Python-only:** re-emit abi-surface (≈0.1 s), b3, frc8, frc9 (synthetic,
   in-process), safe-compatible×2 — low cost. frc FRONTIER-GAPS/SPECIFICATION-HIERARCHY
   are Python-only too, but the FRC generator is DECISION-gated (D-1).
2. Commit step 0+1 records (orchestrator; evidence-only, candidate S unchanged).
3. `freeze_all.py --reemit --only A16 --identity <commit>`; commit (~1,285
   members; Python, minutes).
4. `freeze_all.py --reemit --only A11 --identity <next commit>`; commit (1,288
   members; Python, ≈2 min per inventory).
Selecting A16/A11 alone is valid and does not drag in A13 (NEEDS_BUILD) or the
DECISION generators; steps 3–4 are the remedy for the §6 negative result (a
working-tree-only fingerprint re-emit triggered `PH_REFUSED_POPULATION_DRIFT`).

## NOT_RUN
- No re-emission, re-pin, baseline/ledger edit; no evidence JSON opened.
- No second freshness scan; no Rust build/fmt/clippy/test; no court.
- `evidence_inconsistency` unit suite and full forensics discovery not run.
