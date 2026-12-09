# Manifest cycle resolution — 2026-12-08

`staging` @ `02fc8403c`; no commit/push. Changed: `evidence/etp6/MANIFEST.json` (refrozen),
`evidence/etp-t9/DEPENDENCIES.json`, `evidence/etp-t12/RUN.json`, this receipt. Python/git
only, no build; one command at a time in `MemoryMax=4G MemorySwapMax=0`, disk-backed
`TMPDIR`; host `available` 31 GiB; peak not measured.

## A. SELECTION and the digest graph (measured)

`SELECTION` = 33 literals + 23 `forensics/phase*-obligations.json` (56 paths); `forensics/tools`
is wholesale, so the generator, checker and four drifted tools are inputs. It contains **no**
`evidence/etp6`, `etp-t9`, `etp-t12`, `a11`, `a13`, `a16` (0 of 2,156 inputs). Declared-sha
edges:

    MANIFEST ─> 2,156 package inputs (src, docs, forensics/tools, evidence/etp*, courts, …)
    etp-t9/DEPENDENCIES -> MANIFEST
    etp-t12/RUN         -> MANIFEST, etp-t9
    a16/INVENTORY       -> MANIFEST, etp-t9, etp-t12, a13 (population member)
    a13/ARTEFACT        -> etp-t12
    a11/SCAN            -> MANIFEST, etp-t9, etp-t12, a16, a13
    a19/EVENTS          -> a16, a11

No input points at the manifest or a consumer: the baseline holds 0 selected→consumer edges,
`claims.json` names none (its two `a13` grep hits are hex substrings), and no such finding
appeared when t12 changed (`62fd2d5e4`) or A11 changed (`52cba1ea5`). **The hypothesised
manifest → consumer → manifest cycle does not exist**; the propagation is a finite cascade.

## B. Resolution: refreeze, no SELECTION/checker change (scope unchanged)

The defect is a stale freeze: the manifest was generated from `43d15c9b7`, and four tools plus
five `docs/` inputs changed later. Excluding consumers is unnecessary (never inputs), and a
declared feedback edge would be false. The package still pins every selected input at
`candidate.commit`, and the refreeze reaches a fixed point because the manifest and its
consumers lie outside SELECTION.

## C. Deterministic refreeze (measured)

Two `--refreeze` runs (manifest restored between; tracked tree clean, dirty=0) gave identical
manifest `e9c38833…` and archive `8e5a3955…`; run 1 installed. `candidate.commit`
`43d15c9b7`→`02fc8403c`; tree `60d54822…`→`39d2213f…`; `generated_utc` `22:46:39`→`23:15:11`;
`input_count` 2,156; **9** input digests refreshed (5 docs + `freeze_all.py`,
`pin_manifest.json`, `test_harden.py`, `test_sigstore_bundle.py`); repo-file mismatches 9→0.
Verify mode (no `--refreeze`) exits 0 with the same archive sha. `--only digests` inside an
unpacked archive: NOT_RUN; the builder's `compare_frozen` is the equivalent and passed.

## D. Consumer re-pins

`etp-t9`: manifest sha `46073ce9…`→`e9c38833…` (1 leaf, sha-only, as `8e4daa883`).
`etp-t12`: manifest sha (1 leaf) + t9 sha `9250525a…`→`c00a8ec5…` (1 leaf).
Retained, not fixed: t9's `identity.commit`/`all[0].value` still name `98c7b5d2` (pre-existing
from `8e4daa883`; the observation at `recorded_at_commit=26c127262` cannot hold the new
manifest). A currency re-observation after the commit is required; named, not baselined.

## E. Gate (`docs_consistency.py`, once) — exit 1

The four `MANIFEST :: <tool>` overshoots are gone; **14 new findings / 7 edges, none
baselined** — correct downstream staleness: `a16 -> t9|t12|MANIFEST`,
`a11 -> t9|t12|MANIFEST`, `a13 -> t12`. `UNAVAILABLE`/generated-sources unchanged (not a pass).

## F. Remaining A13 build step and order

Rebuild the recorded DSO `artifacts/phase2/install/lib/libcrypto.so.3` = `fd25cc9e…` (on disk
`0ba5490f…`), then `python3 evidence/a13/build_evidence.py --out evidence/a13`
(`freeze_all.py:459`). A16 pins A13 and A11 pins both, so the order is
**A13 → A16 → A11 → A19**; the earlier "A16 before A13" order would leave A16 stale on A13.

## G. Residual operational edge (documentation)

`docs/**` is a package input, so editing `docs/STATUS-2026-12-08.md`, `docs/CHECKPOINT.json`
or `docs/TODO-LEDGER.*` after this refreeze re-dirties the manifest. No digest path runs back
to the manifest, but the order is binding: selected files must be final before the refreeze,
or `--refreeze` must be re-run last. This receipt and the evidence JSON are outside SELECTION,
so committing them does not invalidate the freeze.

## H. Tests (named, run)

`test_instrument_controls` 23 OK; `test_docs_consistency_unavailable` 15 OK;
`test_etp_claims` 95 OK. NOT_RUN: Rust build/fmt/clippy/test; full package verification;
A16/A13/A11/A19 re-emission; freshness scan.
