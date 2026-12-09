# README lifecycle correction — 2026-12-09 (S = `b25eab9f1`, `staging`)

Docs-only; no build, no crate source touched. The uncommitted S8 refreeze
(`evidence/etp6/MANIFEST.json`, `evidence/etp-t9/DEPENDENCIES.json`,
`evidence/etp-t12/RUN.json`) and its untracked receipt were discarded so the
refreeze is regenerated at the post-fix source identity.

## Contradiction (`RS_DOC_CONTRADICTS_LIFECYCLE`)
README "Current recorded figures…" / Safety-and-release bullet read: "…The
generated Release row names `0.0.54`; the newest published version is `0.0.64`
and `0.0.65` is unpublished…". That sentence names `0.0.54` (a PUBLISHED
receipt) and asserts `unpublished` (meant for `0.0.65`); `release_state.py`
attributes the lifecycle word to every version in the sentence, so it refused
`0.0.54`.

## Fix
Reworded to: `0.0.54` was published, `0.0.64` is the newest published, `0.0.65`
is pending publication (credentials present 2026-12-09). History retained;
cites `docs/STATUS-2026-12-08.md` §2 and `evidence/release-0.0.65/PUBLICATION.md`.
`release_state.py` scans all README prose outside generated blocks; no other
lifecycle contradiction exists.

## Checks (once each, this tree)
- `release_state.py` → **exit 0**: "ok: every publish receipt agrees …"
  (was 1 refusal).
- `docs_consistency.py` → **exit 1**. Release-state FAIL is **gone**; no
  A11/A16/t9 refreeze cascades. Sole FAIL is `instrument-controls-baseline`,
  16 NEW: 2 = standing A13 `a13/ARTEFACT → etp-t12/RUN` edge (cascade +
  overshoot); 14 = `etp6/MANIFEST.json :: docs/…`/`:: forensics/tools/…` stale
  pins that the refreeze re-pins. `MANIFEST.json :: README.md` stays
  accepted-known, so this edit adds no finding. `generated-obj-table` is
  `NOT_RUN` (build inputs absent).

## Scope
`git status`: only `M README.md` plus this receipt; no refreeze evidence left.

## Remaining
**A13** — the `a13/ARTEFACT → etp-t12/RUN` build edge (needs the recorded DSO
rebuilt); the 14 manifest pins clear at the refreeze. Order: refreeze →
etp-t9/etp-t12 → A16 → A11 → gate.
