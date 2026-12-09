# A16 re-emission — S = `950513ae2`

- S (full): `950513ae2d5e98ebe30ea8b026bc9444314a664a`
- Branch/HEAD: `staging` / `950513ae2` (tree clean before the run)
- Toolchain: `/usr/bin/python3` + git only; no Rust build; `available` 43 GiB
- Snapshot base outside the repo, removed after; no worktree remains.
- Recorded by the orchestrator from the subagent's verified report.

## A. Driver

```sh
python3 forensics/tools/freeze_all.py --reemit \
  --identity 950513ae2d5e98ebe30ea8b026bc9444314a664a \
  --only A16 --snapshot-base /home/user/a16-snapshot-base
```

rc = 0; `A16 INSTALLED runs=[0, 0] deterministic=True`.
Installed: `evidence/a16/{CONTROLS,INVENTORY,PROFILE}.json`.

Diff (`evidence/a16`): 3 files, +40/−20. Bounded to `baseCommit`/
`baseCommitShort`, both `frozenAtCandidate` fields, **12 member digests**
(A19 ×4, A20 ×2, A21 ×3, B8 ×3 — records changed between the old pin
`ffb7ec426` and S), and one `superseded` block preserving the prior freeze.

## B. Substance (independent re-hash, S blobs + installed tree)

| check | result |
|---|---|
| members / unique / duplicates | 1285 / 1285 / 0 |
| digest = S committed blob | 1285 / 1285 |
| digest = installed tree file | 1285 / 1285 |
| `bytes` field = actual size | 1285 / 1285 |
| missing members | 0 |
| `frozenAtCandidate` | `950513ae2…` (= S) |
| absolute-path hits | 0 in all three records |

## C. Pin advanced to S

- `forensics/tools/freeze_all.py`: A16 `observed_at`/`declared_pin`
- `forensics/tools/pin_manifest.json`: A16 `declared`/`full`, provenance,
  reproduction
- `forensics/tools/tests/test_sigstore_bundle.py`: `FULL_COMMIT`/`SHORT_COMMIT`

Pre-flight: A16 `pinned=950513ae2 effective=950513ae2 match`; no MISMATCH.

## D. Tests (named modules, one process each)

| module | ran | result |
|---|---:|---|
| `test_sigstore_bundle` | 61 | OK |
| `test_a16_identity` | 10 | OK |
| `test_freeze_reemit` | 16 | OK |
| `test_freeze_order` | 12 | OK |
| `test_freeze_all` | 10 | OK |
| `test_pin_resolvability` | 17 | OK |

126 OK, 0 failed/skipped.

## E. Next

Commit the A16 re-emission and pin advance, then A11 alone at the new commit.
