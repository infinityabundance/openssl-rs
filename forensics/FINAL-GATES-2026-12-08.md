# Final docs/evidence gates — 2026-12-08

`staging` @ `52cba1ea5`; candidate `6ec302378` (unchanged). No commit/push.
Python/git only, no build. Host `available` 32 GiB; runs in a user scope `MemoryMax=4G MemorySwapMax=0`; peak RSS via `getrusage(RUSAGE_CHILDREN)`.

## A. `docs_consistency.py` — exit 1 (not green)

`python3 forensics/tools/docs_consistency.py` → **exit 1**; one failing class
`instrument-controls-baseline`, **6 NEW findings** (no baseline/ignore change):
`link_permissive` 5 accepted / 0 new; `consumer_cascade` 92 accepted / 1 new;
`receipt_overshoot` 1875 accepted / 5 new. 40 cascade + 532 overshoot `STALE-BASELINE` notes do not fail. Peak RSS 257,240 KiB (251.2 MiB).

| class | finding | declared → actual |
|---|---|---|
| cascade + overshoot | `evidence/a13/ARTEFACT.json -> evidence/etp-t12/RUN.json` | `e199607d…` → `2827b76d…` |
| overshoot | `evidence/etp6/MANIFEST.json :: forensics/tools/freeze_all.py` | `454c0038…` → `5ab83661…` |
| overshoot | `evidence/etp6/MANIFEST.json :: forensics/tools/pin_manifest.json` | `43478eb0…` → `83f2336b…` |
| overshoot | `evidence/etp6/MANIFEST.json :: forensics/tools/tests/test_harden.py` | `d3e7d605…` → `5cc21eda…` |
| overshoot | `evidence/etp6/MANIFEST.json :: forensics/tools/tests/test_sigstore_bundle.py` | `c734be9c…` → `b3dcd3b1…` |

A13 is generated; it needs the recorded DSO `artifacts/phase2/install/lib/libcrypto.so.3`
= `fd25cc9e…` (on-disk `0ba5490f…`) rebuilt, then `python3 evidence/a13/build_evidence.py --out evidence/a13` (`freeze_all.py:459`).
The four manifest overshoots pin the `6661f5b37` tool bytes (`git show` confirms);
`9dae64d4a`/`52cba1ea5` edited those tools without refreezing. Repair is a manifest refreeze → changes `etp6/MANIFEST.json` → re-dirties `etp-t9`/`etp-t12`/A16/A11/A13; not Python-only. No new `a19/EVENTS` edge.

## B. `evidence_currency.py --freshness --list` — exit 0

Candidate `6ec302378`; 1255 scanned; observation/pre-work 79/16; peak RSS 401,492 KiB (392.1 MiB).
`CURRENT=15, DRIFTED=13, OBSERVED_ON_OTHER_LINEAGE=28, NO_OBSERVATION=1176, INCONSISTENT=23`.
Versus last known `14/13/30/1176/22`: `+1/−2/+1`.
`etp6/MANIFEST` `OBSERVED`→`CURRENT` (refreeze bound ancestor `candidate.commit=43d15c9b7`).
`etp-t9/DEPENDENCIES` `OBSERVED`→`INCONSISTENT` (re-pin `8e4daa883` declares manifest `46073ce9…`; `recorded_at_commit=26c127262` holds `d41a740f…`) — a **new genuine finding**, not A13.

## C. Ledgers

`docs/TODO-LEDGER.json` parses; 161 items (DONE 107 / OPEN 35 / PARTIAL 4 / CLOSED 4 / NOT_RUN 3 / BLOCKED 8).
`docs_consistency.ledger_findings` → `failures=[]`, 1 note (2 curated aliases `PQ-MLDSA-RNG`, `TLS-HYBRID-DESIGN`).
`docs/CHECKPOINT.json` parses. Updated: STATUS/CANDIDATE, TODO-LEDGER.json/.md, CHECKPOINT (`source_commit=52cba1ea5`, counts, A13 step, docs-gate residual).

## D. Remaining blockers / NOT_RUN

Blocked: A13 re-emission (recorded DSO rebuild); four `etp6/MANIFEST`→tool overshoots (refreeze re-dirties A16/A11); `etp-t9` inconsistency; 23 INCONSISTENT (fresh clone shows 28); FRC-6 venue; PROMO-01/02/03/04.
NOT_RUN: Rust build/fmt/clippy/test; courts/CT/performance; A13; full unittest discovery. The gate is **not** green and this receipt claims no promotion.
