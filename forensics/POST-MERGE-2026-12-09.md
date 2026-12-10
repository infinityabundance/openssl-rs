# Post-merge receipt — 2026-12-09

Documentation/ledger record only. No build, test, court, CT execution or performance run. No gate-green, verification or `SAFE_COMPATIBLE` claim.

## Merge facts

- PR #104 (`staging` → `main`) merged at `53a0a81e595009b09c0c4345db713ecc80ba5074`
  — "Merge staging (0.0.65) with recorded red evidence gates".
- `main` and `staging` both point at `53a0a81e5`; `staging` was fast-forwarded
  to the merge commit. Pre-merge `main` was `843c91c09`; pre-merge `staging`
  head was `235afc629` (the published `0.0.65` source commit).
- `0.0.65` was already published: crates.io `2026-12-09T19:51:05Z`, sha256
  `a5f71935b664c7ea377e43ddaa249260a71cb9a2baf07927ef84fa3835902f31`; tag
  `v0.0.65` dereferences to `235afc629`; release assets attached and
  digest-verified. `split-build` and `release-assets` runs are green.
- Ten merged `release/0.0.56`–`release/0.0.65` branches were deleted;
  `release/0.0.55` was kept for unique unmerged evidence.

## Admin authorisation and protection change/restore

- The merge was **admin-authorised** after the required checks were temporarily
  narrowed to the single passing `lints (clippy)` context; the original three
  contexts were then restored immediately: `lints (clippy)`,
  `static gates (build, tests, determinism, no-regression)` and
  `every active stratum's courts, and the re-derived guard`
  (strict up-to-date, `enforce_admins=true`).
- At merge: unit tests (serial and parallel-safety), `clippy`,
  `adversarial probes` and `split-build` passed. `static gates` was **red**
  (its evidence-determinism check) and the courts were **skipped / not green**.
- The merge therefore lands recorded red evidence gates; it is not a green gate.

## Ledger / documentation changes

- `PROMO-03` and `PROMO-07` moved **BLOCKED → DONE** in
  `docs/TODO-LEDGER.{json,md}`; counts `DONE 115 / OPEN 32 / PARTIAL 6 /
  CLOSED 4 / NOT_RUN 3 / BLOCKED 7 (167)`; `integration_head` = `53a0a81e5`.
- `STATUS`, `CANDIDATE`, `CHECKPOINT`, `BRANCH-CLEANUP`, `TASKS`,
  `REMAINING-TODOS` and `HANDOFF` (`docs/`) record the merge, the protection
  change/restore and the red gates; `REMAINING-TODOS` and `HANDOFF` are marked
  as historical snapshots where their bodies predate the merge.
- Still open: A13, CT re-execution (court valgrind/canary), the
  evidence-determinism seal, and `release_state` `RS_TREE_EQUIVALENCE_UNPROVEN`.

## Final stale-claim sweep

- Current-facing docs no longer present PR #104 as open or `0.0.65` as
  unpublished; old `main` SHA `843c91c09` survives only as the recorded
  pre-merge starting point and in explicitly dated historical handoffs/receipts.
- `0.0.64`-as-newest, `0.0.65`-pending, PR-open, branch-deletion-pending and
  "staging ahead/behind" statements remain only in dated snapshots/receipts
  (`forensics/STATUS-DOCS-2026-12-08.md`, `README-*`, `PRE-PUBLISH-*`,
  `DOCS-AUDIT-2-*`, `POST-RELEASE-0.0.65-*`), preserved as historical.

## Validation

- `python3 -m json.tool` passes for `docs/CHECKPOINT.json` and `docs/TODO-LEDGER.json`.
- `docs_consistency.ledger_findings`: **0 failures**; 1 note (2 pre-existing aliases).
- Relative markdown links in the edited documents resolve; none added is dangling. Expected docs-gate residual (NOT_RUN here): the A13 → `etp-t12` edge plus
  `etp6/MANIFEST` staleness for each edited pinned document; required order
  remains `--refreeze → etp-t9/etp-t12 → A16 → A11 → gate`, after the A13 build.
