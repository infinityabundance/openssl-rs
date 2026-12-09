# Publish receipt — openssl-rs 0.0.65 — 2026-12-09

Status: **docs/evidence-record only; no build, test, clippy, fmt, court or CT ran.**

## Published identity (verified)
| quantity | value |
|---|---|
| version / registry | `0.0.65` / `crates-io` |
| published | `2026-12-09T19:51:05.036523Z` |
| crate sha256 | `a5f71935b664c7ea377e43ddaa249260a71cb9a2baf07927ef84fa3835902f31` |
| published `.crate` | 10,332,878 B / 1,375 files (downloaded and re-hashed) |
| source commit | `235afc6296203b7508b90e1b49622754dd2abc67` (`.cargo_vcs_info.json`) |
| tag | annotated `v0.0.65` (object `6548bc89…`) → `235afc629` |
| command | `cargo publish` (as `systemd-run --user --scope -p MemoryMax=8G -p MemorySwapMax=0 -- env CARGO_BUILD_JOBS=4 cargo publish`) |

## Files
- **Created** `forensics/memory-safety/campaign/safe-c33/atlas-refresh/publish-0.0.65.json` — schema copied from `publish-0.0.54.json`; only observed fields (no `candidate_digest`/`preparation_commit`, which are not on record).
- **Changed** `evidence/release-0.0.65/PUBLICATION.md` — status `NOT PUBLISHED` → `PUBLISHED`; the prior text is preserved verbatim under "Correction record".
- **Created** this receipt.

## release_state result (exact)
`python3 forensics/tools/release_state.py` → **exit 1**:
```
[RS_TREE_EQUIVALENCE_UNPROVEN] 0.0.65: build-0.0.65.source_identity.measured_source_commit: build measured 'b36977a6990a7115d0ca6382b23b2ab64104fbfe' but test-baseline.json names '4d93c937d5f153a1560e9a7d2a3fec9215143508'
release-state: 1 refusal(s) across 1 version(s)
```
This is the *only* refusal; the receipt otherwise agrees with itself, its lifecycle and the README. It is the coupling already recorded in `docs/CHECKPOINT.json` (`release_state.py makes test-baseline.json witness-dependent, so re-measure at S or get RS_TREE_EQUIVALENCE_UNPROVEN`). A pass needs a full-library run at `b36977a69`, which the no-build constraint forbids; the baseline was **not** edited to manufacture a pass.

## Residual
- `test-baseline.json` names `4d93c937`; no full-library run exists at `b36977a69`.
- `build-0.0.65.json` measures `b36977a69`, but the published source is `235afc629`: 93 build-input files differ (`git diff --stat b36977a69 235afc629 -- src Cargo.toml Cargo.lock build.rs`). The receipt binds packaging identity only.
- README lines 68 and 124 still say `publish-0.0.65.json` does not exist (now false); left untouched per scope. `forensics/POST-RELEASE-0.0.65-2026-12-09.md` §E has the same now-stale sentence.
- Publication is not a verification, gate, CT or `SAFE_COMPATIBLE` result.
