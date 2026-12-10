# A13 convergence — 2026-12-09 (S = `e1ead8b1f`, branch `staging`)

Python/git only; no build; host `available` 21 GiB; no commit/push. Regenerate A13
against the new t12 and the v0.0.49 DSO, deterministically, then restore the artefact.

## A. DSO identity and restore
- v0.0.49 DSO = `fd25cc9e6424ea79aaaff05df22b3f6e1d46aa22d5666cfe7589dce95ffd88a9` (16,863,992 B).
- Pre-overlay on-disk = `0ba5490f8e1a2d7b070714efd614b21fb7682a67f6e3a792091a3f37c2d7f3a9`
  (17,352,848 B); backed up, overlaid, then restored byte-identically.

## B. Determinism
Two builder runs were byte-identical (`cmp`) on all four records:
`SIGNATURE a1e39364…`, `ARTEFACT abd6506e…`, `CLASSIFICATION 1598006d…`,
`CONTROLS 4b24c433…`. Run 1 installed; SIGNATURE/CONTROLS unchanged from HEAD.

## C. Record pins
ARTEFACT pins new t12 `fe3931d94e…` (source input and rebuild record); that t12
record pins `evidence/etp6/MANIFEST.json` `2b05df62…`; DSO `fd25cc9e…`
(16,863,992 B); rebuild `NOT_RUN`; no absolute paths in any A13 record.

## D. Diff bound and restore
Only `evidence/a13/ARTEFACT.json` (2 t12 leaves, `7a81af09…`→`fe3931d9…`) and
`evidence/a13/CLASSIFICATION.json` (ARTEFACT self-digest `b26df0f2…`→`abd6506e…`)
changed, plus this receipt. DSO restored (`0ba5490f…`); no A16/A11/docs/baseline edit.

## E. Gate — `docs_consistency.py` run once, exit 1
- instrument-controls-baseline: **20 new findings** = 10 unique edges in two
  forms: `a11/SCAN` and `a16/INVENTORY` → `{a13/ARTEFACT, a13/CLASSIFICATION,
  etp-t12/RUN, etp-t9/DEPENDENCIES, etp6/MANIFEST}`. The former
  `a13/ARTEFACT → etp-t12/RUN` edge is absent (resolved by this refresh).
- release-state: 1 pre-existing FAIL, unrelated: 0.0.65 `RS_TREE_EQUIVALENCE_UNPROVEN`.
- No doc pin flagged; 584 `STALE-BASELINE` notes; `generated-obj-table` UNAVAILABLE
  (absent build inputs; default run reports, not fails).

## F. Next
Re-emit A16 then A11 against this S so the 10 cascaded edges leave the new-findings
set, then re-run `docs_consistency.py` and re-pin t9/t12.
