# Receipt — candidate status docs and recovered identities — 2026-12-08

**Source identity:** `staging` @ `6bdcc96f3`; build-relevant candidate `6ec302378`
(`6ec302378594cbe44c01c9986ca9df528a5a93b7`). No commit, push or build.
Docs/manifest/ledger only.

## Created
- `docs/STATUS-2026-12-08.md` — candidate-bound status: identity, version,
  `CURRENT=14 / DRIFTED=13 / OBSERVED_ON_OTHER_LINEAGE=30 / NO_OBSERVATION=1176 /
  INCONSISTENT=22`, measured memory, 409 named tests, explicit `NOT_RUN` list.
  Links `docs/CANDIDATE-2026-12-08.md` and the chain/closure receipts.

## Updated
- `README.md` — one status paragraph only: staging declares `0.0.65`; not
  published; registry newest is `0.0.64`; points to the status document. No
  measured row edited, generated markers untouched.
- `docs/MEMORY-PROTECTION.md` — installer mandatory in every environment where
  sessions execute; absence on this host recorded; fail-closed verified through
  the repository wrapper; installation **not** claimed.
- `docs/CI.md` — host-session installer requirement and the 2026-12-08 absence.
- `docs/TODO-LEDGER.json` / `.md` — `REL-06` DONE, `REL-07` DONE, `CONS-02`
  PARTIAL (22-record breakdown and blockers), `ENV-01` DONE (documentation
  scope; installation not performed). Summary DONE 98 / OPEN 35 / PARTIAL 13 /
  CLOSED 4 / NOT_RUN 3 / BLOCKED 8 (161). `integration_head` and the
  `memory_release_candidate` counts advanced to `6bdcc96f3` / 14 / 13.

## Manifest
`forensics/tools/pin_manifest.json` gained a separate
`recoveredHistoricalIdentities` list (three full SHAs, short forms, records,
provenance, `durability: "fetch-by-sha; tag push refused (token lacks workflow
scope)"`). Existing `identities` pins unchanged (10 entries load).
## Validation
- `python3 -m json.tool forensics/tools/pin_manifest.json` → OK;
  `pin_resolvability.load_manifest()` → 10 existing entries.
- `python3 -m json.tool docs/TODO-LEDGER.json` → OK; recount matches summary.
- `docs_consistency.ledger_findings(...)` → `failures []`; one note naming
  two pre-existing curated alias rows (`PQ-MLDSA-RNG`, `TLS-HYBRID-DESIGN`).

## Blocker and correction
- The tag push for the three recovered commits was **refused**: the OAuth token
  lacks `workflow` scope and the commits introduce older
  `.github/workflows/ci.yml` versions. Local tags were deleted. Durability stays
  fetch-by-SHA; a fresh clone without the objects shows 27 `INCONSISTENT`, not 22.
- **Premise correction:** the brief said `0.0.54` was the last publication.
  crates.io (read 2026-12-08) serves **`0.0.64`** as newest (2026-12-06, sha256
  `2f1ac771…`), and `evidence/release-0.0.65/PUBLICATION.md` agrees. `0.0.54` is
  a published release and the README row's measurement identity, not the newest.

## NOT_RUN
Rust build/fmt/clippy/test; courts; CT execution; performance; split build/link; full unittest discovery; real production re-emission; `src_fingerprint` recomputation.
