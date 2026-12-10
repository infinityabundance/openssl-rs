# A13 regeneration — 2026-12-09

Read-only verification subagent. Branch `staging`, HEAD `91ce5e2d5`. No build, no
commit, no push. Executed the T1 plan `forensics/A13-CI-REBUILD-PLAN-2026-12-09.md`
§D post-run step for A13 only.

## DSO source (exact recorded artefact)
- Tracked at annotated tag `v0.0.49` -> commit `1e7c221f0229ea7ae7d3a55ff2ce8aa9db242134`,
  path `artifacts/phase2/install/lib/libcrypto.so.3`.
- `git show v0.0.49:...libcrypto.so.3 | sha256sum` =
  `fd25cc9e6424ea79aaaff05df22b3f6e1d46aa22d5666cfe7589dce95ffd88a9`, size `16863992`;
  matches `evidence/a4/INSTANCES.json` (`4887d605…`, candidate digest `fd25cc9e…`).
- Current on-disk DSO before overlay was `0ba5490f8e1a2d7b…` (size `17352848`),
  backed up to scratch and restored byte-for-byte after the run.

## Determinism
- Producer `python3 evidence/a13/build_evidence.py --out <dir>` (pure read-only
  Python; no build), default `--source-commit 6b33f1caa`.
- Ran twice; `diff -r run1 run2` empty. Four emitted records, byte-identical:
  - `ARTEFACT.json` `b26df0f26911cb77f97a5791f37c59c3296e7664f01346969e563743dd4b1bbc`;
    `CLASSIFICATION.json` `a7edffa4ab4d2923ec8d2c506b7819a7231d571f1b54d0f36add38638afb4d03`
  - `CONTROLS.json` `4b24c433db35da440d93b48caa42e759c4798856f514884d38faee5be757108b`;
    `SIGNATURE.json` `a1e393647140e197cc9cf9e832e7f445b61c553cb25e4253d3533d8098b2b629`

## Records installed
- Installed all four producer outputs into `evidence/a13/` (no hand edits).
  `ARTEFACT.json` and `CLASSIFICATION.json` changed; `CONTROLS.json` and
  `SIGNATURE.json` were already byte-identical. Diff bounded to `evidence/a13/`.
- `ARTEFACT.json` refresh is exactly the expected input-pin delta: `a1/SARIF.json`
  `5c0cfee6…`->`9373750f…` (13651450->13645420 B), `a5/ADMISSION.json`
  `d4871ec9…`->`333141b2…`, `etp-t12/RUN.json` `e199607d…`->`7a81af09…` (current).
- DSO pin inside `ARTEFACT.json`: `fd25cc9e…`, size `16863992`;
  `recordedSha256` = `sha256` = `fd25cc9e…`.
- Rebuild status remains `outcome=NOT_RUN` (memory-floor reason); state
  `ARTEFACT_NOT_REBUILT`, code `SR_REFUSED_REBUILD_NOT_RUN`,
  `reproducibilityClaimed=false`. Not a reproducibility claim. No absolute
  paths in any emitted record (`/home`, `/tmp`, `/work` absent).

## Restore
- On-disk DSO restored to `0ba5490f8e1a2d7b…`; `git status` shows only
  `evidence/a13/{ARTEFACT,CLASSIFICATION}.json` modified (plus this receipt).

## Gate: `forensics/tools/docs_consistency.py` (exit 1)

- `FAIL: 1 release-state problem(s)` — `[RS_TREE_EQUIVALENCE_UNPROVEN] 0.0.65`
  (build source commit vs test-baseline). Pre-existing, unrelated to A13.
- `FAIL: 1 instrument-controls-baseline problem(s)`:
  - Expected cascade (ours): `NEW evidence/a16/INVENTORY.json :: evidence/a13/ARTEFACT.json`
    and `:: evidence/a13/CLASSIFICATION.json` (A16 re-emission refreshes these).
  - Pre-existing staging dirt: 9 `evidence/etp6/MANIFEST.json :: docs/*` findings
    (2026-12-08/09 docs); checker totals 17 new, enumerates these 11 (2 ours + 9 docs).
  - The `a13/ARTEFACT.json -> etp-t12/RUN.json` edge no longer appears: gone;
    no `a11/* :: a13/*` edge appeared in this run.
- No A16/A11 records or docs were edited.

## Next step

Re-emit A16 (refresh pins to the new `a13/ARTEFACT.json` and
`a13/CLASSIFICATION.json`), then A11, then re-run `docs_consistency.py`;
`--refreeze` last only if the manifest shows re-dirtying.
