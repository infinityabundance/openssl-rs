# README audit 1 — 2026-12-09

Scope: read-only audit of `README.md` at `staging` `db0e28143`, then a docs-only
correction. No build, test, registry query or `render_docs.py --check` ran; the
diff is bounded to `README.md` and this receipt.

## Stale or misleading items (pre-edit line refs)

| # | line | finding |
|---|---|---|
| 1 | 26–32 | Version/publication correct but undated and not linked to the status docs. |
| 2 | 42 | Generated source identity names crate `0.0.54` while `Cargo.toml` is `0.0.65`; identity-scoped, not current version. |
| 3 | 47, 66, 79–104 | Generated L7 `142/143` is the `runtime-functional-atlas` measurement at `4d93c937`; ledger `DS-COUNT-200` records `184/1000` (authority `185`) at P1000 candidate `d72c60d9`. |
| 4 | 48 | Generated test `2,610` is the `4d93c937` run; ledger floor `2,823`; later recorded full-library runs `2,831` (0.0.65 gate) and `2,833` (CT-T8/split). |
| 5 | 56 | Generated Release row names `0.0.54`; newest published is `0.0.64`. |
| 6 | 61 | "Current release" pointed at the `0.0.54` receipt as the publication statement. |
| 7 | 346–355 | Present-tense "892 prerequisite findings" is 0.0.43-era; 2026-12-08 records 844 plus docs-consistency/Phase-24/Docker blockers. |
| 8 | 417 | Generated `184` there is "L5 or above", not L7; conflatable with item 3. |
| 9 | 462–467 | "around 10× slower on P-256" contradicts the measured historical `34.71×`; no current-candidate measurement exists. |
| 10 | 511–517 | `2,610` stale; claimed `0.0.51`/`9bc9c387` provenance contradicts `test-baseline.json` (`4d93c937`, `source_tree_unchanged=false`). |
| 11 | 530–535 | "Unchanged across the candidates this page names" is false for `0.0.65` (seven declared internal symbols). |
| 12 | 572–578 | `62,824 / 11,013 / 878 / 894,609 / 89.5%` contradicts generated `forensics/STATUS.md` (`63,339 / 11,148 / 76 modules / >900 files / 947,054 lines / 89.4%`). |

## Corrections applied

- Dated version/publication block: staging `0.0.65`, newest published `0.0.64` (registry read 2026-12-08), `0.0.65` `BLOCKED` on a token.
- Added an explicit identity-scoping note ("measurements are identity-scoped; not a release certification") and a post-block correction naming the ledger `2,823` floor, the 0.0.65 gate `2,831`, the highest recorded `2,833`, and L7 `184/185` with identities.
- Rewrote Release-position, test, performance, export-set and unsafe-footprint prose to the recorded values; qualified the 892 CI figure as historical and cited the current 844/blockers.
- Noted that `atlas-refresh/…` labels are renderer-relative under `forensics/memory-safety/campaign/safe-c33/`.
- Every generated block is byte-identical; corrections are outside the markers.

## Verification

- All relative links added/touched exist: `docs/STATUS-2026-12-08.md`, `docs/CANDIDATE-2026-12-08.md`, `docs/RELEASE-0.0.65-CANDIDATE.md`, `docs/PERFORMANCE-FRONTIER.md`, `forensics/rt-split/TYPED-RESTORATION.md`, `forensics/rt-split/SPLIT-MILESTONE.md`, `forensics/downstream/p1000-run.json`, `evidence/release-0.0.65/PUBLICATION.md`.
- `git diff --stat`: README plus this receipt only; no source/config/generated artifact changed.
- Not run: fmt/clippy/test, `render_docs.py --check`, docs-consistency gate, network links.

## Remaining uncertainty

- crates.io `0.0.64` is a 2026-12-08 observation, not re-queried on 2026-12-09.
- Ledger `2,823`, 0.0.65 gate `2,831` and CT-T8/split `2,833` are different measurement identities; the ledger appears not updated after them.
- P1000 `184/185` identity is `d72c60d9` from `p1000-run.json`; the ledger names the frozen plane but no commit.
- The generated block was not regenerated; `render_docs.py --check` is `NOT_RUN` and may flag the `0.0.54` block against a `0.0.65` `Cargo.toml`.
- Absolute `github.com/.../main/...` links were not exercised (no network); `main` exists on `origin` but is not the `staging` branch.
- Historical performance points were not re-measured at the current candidate.
