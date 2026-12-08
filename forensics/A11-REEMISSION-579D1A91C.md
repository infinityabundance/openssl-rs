# A11 re-emission at S = 579d1a91c

SPDX-License-Identifier: Apache-2.0

Source identity **S** = `579d1a91c9de8cbb5abbb35e865b475b7be1655a`
(branch `staging`, HEAD = S; no commit made here — the orchestrator commits and pushes).
Command: `python3 forensics/tools/freeze_all.py --reemit --identity <S> --only A11 --snapshot-base /tmp/a11-snap-579d1a91c`
No Rust build; Python/git only, one heavy command at a time (host `available` = 43 GiB).

## Result — snapshot re-emission (deterministic)

- Driver `rc=0`; matrix `A11 identity=579d1a91c INSTALLED runs=[0, 0] deterministic=True`.
- Producer ran twice from one read-only snapshot of S; run1 == run2 byte-for-byte.
- Installed into the working tree (identity fields moved only):
  `SCAN.json` (610099 B), `DIFFERENTIAL.json` (25900 B), `CONTROLS.json` (16506 B).
- `git diff --stat evidence/a11`: 3 files, 36 insertions, 36 deletions.

## Population and verification

- SCAN `sourceIdentity.baseCommit` = S; `population.frozenAtCandidate` = S;
  `tool.sha256` = `f05d7fe9…` (harden.py at S).
- Population: `files=1288 members=1288 examined=1109 skippedSize=179 refused=0 strictOk=1109`.
- Member digests, recomputed independently: working tree **1288/1288** (0 bad, 0 missing);
  S's committed blobs (`git cat-file`) **1288/1288**.
- `harden.py scan --frozen evidence/a11/SCAN.json` → `code=PH_OK population=FROZEN
  files=1288 examined=1109 strictOk=1109 skippedSize=179 refused=0 newSinceRecord=0` (`rc=0`).
- No absolute repository paths in any emitted record (0 matches for `/home`, `/tmp`,
  `/work`, `/root`, `file://` in SCAN/DIFFERENTIAL/CONTROLS).

## Pin advanced to S

- `forensics/tools/freeze_all.py` — A11 `observed_at` and `declared_pin` = S.
- `forensics/tools/pin_manifest.json` — A11 `declared`/`full` = S; provenance/reproduction updated.
- `forensics/tools/tests/test_harden.py` — `BASE_COMMIT` = S (required: `_require_working_tree` demands HEAD == S).
- No residual reference to the prior pin `cdc20ef25…` in the three files.

## Named tests (all OK, one module at a time)

| module | tests | module | tests |
|---|---|---|---|
| test_harden | 69 | test_a11_identity | 14 |
| test_sigstore_bundle | 61 | test_freeze_reemit | 16 |
| test_corrections | 58 | test_freeze_order | 12 |
| test_policy_engine | 40 | test_freeze_all | 10 |
| test_verification_summary | 42 | test_pin_resolvability | 17 |

**Total 339 tests, 0 failures.** Change set bounded: 6 tracked files, 51/51 lines, no untracked files.

## Next step

Final freshness scan against the sealed candidate: `python3 forensics/tools/evidence_currency.py --freshness`
— a measured Python profile (~9.83 GiB peak per `AGENTS.md` §6.1 amendment), run alone at a cap
derived from live `available`, ideally 12 GiB (re-run OK above the peak).
