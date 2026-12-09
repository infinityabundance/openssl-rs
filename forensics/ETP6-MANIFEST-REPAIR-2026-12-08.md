# ETP-6 manifest repair — 2026-12-08

`staging` @ `43d15c9b7`; no commit/push. Diff: `evidence/etp6/MANIFEST.json` + this receipt;
scratch under gitignored `court/tmp/etp6-repair-2026-12-08/`. Every run in a user scope
`MemoryMax=4G MemorySwapMax=0`, one at a time, disk-backed `TMPDIR` (never `/tmp` tmpfs);
host `available` 32 GiB.

## A. Mechanism — generated

Produced by `python3 forensics/tools/etp6_package.py --refreeze` (`MANIFEST_PATH`). It stages
`SELECTION` by `git archive <commit>` and records each file as `{path, role, bytes, sha256}`;
the checked digest field is **`sha256`**. `generated_utc` = HEAD commit date;
`candidate.commit` = packaged commit. The superseded manifest was generated at `98c7b5d2`
and committed in `c6012bec7` (2026-11-22).

## B. Witness and deterministic regeneration

The old recording was truthful for its commit: `98c7b5d2:…/evidence_determinism.py` =
`bbcadea1…` (101,517 B) = the manifest value. The tool then changed in `3b2c47753`,
`1f25c8497`, `e1c2c7228` (convergence mode); HEAD's blob is `98c86225…` (112,094 B).
Two `--refreeze` runs from a clean tracked tree (manifest restored between runs) gave
byte-identical output: manifest `46073ce9…` and archive `5c4055b8…` (77,379,770 B) both
times, so it was installed. Before → after: manifest `d41a740f…` → `46073ce9…`; tool
`bbcadea1…`/101,517 B → `98c86225…`/112,094 B; `input_count` 1633 → 2156;
`candidate.commit` `98c7b5d2` → `43d15c9b7`; stale declared digests vs the tree 514 → 0
(26 package-internal paths exist only inside a package). The package's own verifier:
`./verify.sh --only digests` → **PASS**, 2,156 inputs and 79 cited digests re-derived.

## C. Gate result (observed)

`docs_consistency.py` → **exit 1**. The target finding (`… :: evidence_determinism.py`) is
gone (573 stale-baseline notes for superseded etp6 entries), replaced by **8 new findings**,
named and **not** baselined: four records pin the old digest `d41a740f…`, each yielding a
receipt-overshoot and a consumer-cascade finding — `a11/SCAN.json`, `a16/INVENTORY.json`,
`etp-t9/DEPENDENCIES.json`, `etp-t12/RUN.json`. Correct downstream-staleness signals; a
commit is needed to clear them. `UNAVAILABLE` / `generated-sources: NOT_RUN` unchanged
(authority inputs absent; not a pass).

## D. Population membership

**Yes**, in both: `a16/INVENTORY.json` (one `{bytes:317346, sha256:d41a740f…}` entry) and
`a11/SCAN.json` (two entries: population + result). Also pinned by `etp-t9/DEPENDENCIES.json`
and `etp-t12/RUN.json` (authored, no producer). The ordered **A16 → A11 refresh is therefore
required** after commit, plus etp-t9/t12 re-observation. Not done here (no commit).

## E. Tests (named, run)

- `test_instrument_controls` — **23** OK; `test_docs_consistency_unavailable` — **15** OK.
- No `test_etp6*` module exists; `verify.sh --only digests` covers the generator.

## F. Scope and NOT_RUN

Changed: the generated manifest (re-bound to `43d15c9b7`) and this receipt; no generator or
test defect found. **NOT_RUN:** full package verification (claims/interop/instruments) and
clean-room replay; ordered A16→A11 re-emission; etp-t9/t12 re-observation; Rust build/test
(untouched).
