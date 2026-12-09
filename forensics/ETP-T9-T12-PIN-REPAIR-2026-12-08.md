# ETP T9/T12 manifest-digest re-pin — 2026-12-08

`staging` @ `6661f5b37`; no commit/push. Changed: the two records + this receipt only; scratch
in gitignored `court/tmp/etp9-t12-repair-2026-12-08/`. Python/git only; host `available` 32 GiB.

## A. Field changed

New manifest digest = `sha256(evidence/etp6/MANIFEST.json)` = `46073ce9…669f8f`. Witness:
refreeze commit **`6661f5b37`**; receipt `forensics/ETP6-MANIFEST-REPAIR-2026-12-08.md`
(`d41a740f…` -> `46073ce9…`; `candidate.commit` now `43d15c9b7`).

- `etp-t9/DEPENDENCIES.json` `artefacts/275/sha256`: `d41a740f…76306d` -> `46073ce9…669f8f`
- `etp-t12/RUN.json` `steps/0/evidence_identity/0/sha256`: same change.

One occurrence per file, exact-byte replacement (no reformat). `etp-t9`'s `identity.commit` /
`identity.all[0].value` (`98c7b5d2…`) is **retained** (not a digest field; now stale vs
`43d15c9b7` — reported, not changed).

## B. Structural diff (observed)

Valid JSON both; identical leaf-key sets (27,575 / 863 leaves); **1** changed leaf each.
`git diff --numstat` 1/1 lines each; new sha256 `9250525a…` (etp-t9, 1,392,327 B),
`5c527a77…` (etp-t12, 50,642 B).

## C. Gate — NOT the expected 4

Before: exit 1, **8** new findings (4 edges x {consumer-cascade, receipt-overshoot}):
a11->manifest, a16->manifest, t9->manifest, t12->manifest. After: exit 1, **16** new findings
(**8** edges x 2) — the two authored records are themselves pinned, so 2 edges cleared and 6
created. Cleared: `t9 -> MANIFEST`, `t12 -> MANIFEST`. New: `a11 -> t12`, `a11 -> t9`,
`a13 -> t12`, `a16 -> t12`, `a16 -> t9`, `t12 -> t9`. Still new: `a11 -> MANIFEST`,
`a16 -> MANIFEST`. Cause verified: a11/a16/a13/t12 quote the pre-edit digests `f48202bf…`
(t9) and `e199607d…` (t12). No other class appeared; nothing baselined; `UNAVAILABLE` /
generated-sources unchanged.

## D. Tests (named, run)

`test_etp_claims` **95** OK; `test_instrument_controls` **23** OK;
`test_docs_consistency_unavailable` **15** OK.

## E. Remaining refresh order (corrected)

Within-scope `etp-t12 -> etp-t9` (new t9 sha `9250525a…`); then **A16/INVENTORY** (t9, t12,
manifest) -> **A13/ARTEFACT** (t12, not previously named) -> **A11/SCAN** (t9, t12, manifest)
-> `a19/EVENTS`. A13's other stale pins (`Cargo.lock`, `a1/SARIF`, `a5/ADMISSION`) are
pre-existing / out of scope.

## F. NOT_RUN

A16/A13/A11 refresh; etp-t9/t12 re-observation; Rust build/test (untouched).
