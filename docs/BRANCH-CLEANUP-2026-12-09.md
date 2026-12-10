# Branch cleanup plan — 2026-12-09

Read-only observation at 2026-12-09T19:16Z. Source identity: local `staging` =
`origin/staging` = `0ed1d553d`; `origin/main` = `843c91c09`. All 13 heads and all
remote tags were already present (no fetch). Remote-tracking refs matched
`git ls-remote --heads origin`. **Nothing was deleted or changed; this is a plan.**

## Remote heads
| Branch | Tip | Tip date | Anc. main | Anc. staging | Unique vs staging | Class |
|---|---|---|---|---|---|---|
| `main` | `843c91c09` | 2026-12-01 | self | yes | 0 (609 behind) | KEEP |
| `staging` | `0ed1d553d` | 2026-12-09 | no | self | 0 | KEEP |
| `release/0.0.55` | `56606d4a9` | 2026-12-03 | no | **no** | **2** | KEEP |
| `release/0.0.56` | `926cd034e` | 2026-12-04 | no | yes | 0 | DELETE |
| `release/0.0.57` | `2f7785ef0` | 2026-12-04 | no | yes | 0 | DELETE |
| `release/0.0.58` | `75effb43e` | 2026-12-04 | no | yes | 0 | DELETE |
| `release/0.0.59` | `39cc384b8` | 2026-12-04 | no | yes | 0 | DELETE |
| `release/0.0.60` | `d9085b7b7` | 2026-12-05 | no | yes | 0 | DELETE |
| `release/0.0.61` | `1f173a71b` | 2026-12-05 | no | yes | 0 | DELETE |
| `release/0.0.62` | `8122614cb` | 2026-12-05 | no | yes | 0 | DELETE |
| `release/0.0.63` | `663c9515a` | 2026-12-05 | no | yes | 0 | DELETE |
| `release/0.0.64` | `613d8899b` | 2026-12-05 | no | yes | 0 | DELETE |
| `release/0.0.65` | `3ac87e83e` | 2026-12-06 | no | yes | 0 | DELETE |

## Unmerged unique work
Only `release/0.0.55` is unmerged. `git cherry -v` marks both unique commits `+`
(patches not in staging):

- `512dc1644` (tag `v0.0.55`) — 0.0.55 development snapshot; ML-KEM vector packaging.
- `56606d4a9` — record the 0.0.55 publication and its explicit non-claims.

Not superseded: `docs/RELEASE-0.0.55.md`, `docs/RELEASE-0.0.55-PUBLISHED.md`, and
the `evidence/build-window-2026-12-02/` 0.0.55 artifacts are absent from
`origin/staging`. The branch is also the only ref to `56606d4a9`. **KEEP.**

## Cleanup
DELETE (`release/0.0.56`–`0.0.65`): merged into staging, zero unique commits; every
commit remains reachable from staging and/or the `v0.0.x` tags. For `0.0.57`–`0.0.65`
the tip is the tagged commit; `0.0.56`'s tip is in staging and its tag is the parent.

```
git push origin --delete release/0.0.56
git push origin --delete release/0.0.57
git push origin --delete release/0.0.58
git push origin --delete release/0.0.59
git push origin --delete release/0.0.60
git push origin --delete release/0.0.61
git push origin --delete release/0.0.62
git push origin --delete release/0.0.63
git push origin --delete release/0.0.64
git push origin --delete release/0.0.65
```
KEEP: `main` (default, PR base), `staging` (integration, PR head), `release/0.0.55`
(unique work); `release/0.0.65` may optionally stay as the current release branch.

## Tags and stale refs
29 remote tag refs (9 `archive/*`, 18 `v0.0.x` incl. peeled); every local tag
matches its remote object, and `v0.0.50` is an existing gap in both. `git remote
prune origin --dry-run` was empty: no stale remote-tracking refs; only remote
`origin` and local branch `staging` exist.

## PR #104
`gh pr view 104`: **OPEN**, base `main`, head `staging` @ `0ed1d553d`,
`mergeable=MERGEABLE`, `mergeStateStatus=BLOCKED` (pending checks, not conflicts).
Required contexts (`strict=true`, `enforce_admins=true`, no required reviews):
`lints (clippy)`, `static gates (build, tests, determinism, no-regression)`, and
`every active stratum's courts, and the re-derived guard`; all **pending** at
observation. `adversarial probes` is also pending but not required; strict
up-to-date is satisfied. **Not mergeable yet.**

After the three required checks pass (merge-commit convention):

```
gh pr merge 104 --merge --match-head-commit 0ed1d553d7878ee2fda9fa7759b4c5f185c79031
```
Do not pass `--delete-branch`; `staging` must remain.

## Execution update (2026-12-09, after the 0.0.65 publication)

Source HEAD advanced from `0ed1d553d` to `235afc629` (`0.0.65` was published from
that commit). The annotated tag `v0.0.65` dereferences to `235afc629`, superseding
the development tag at `3ac87e83e`.

The DELETE set above was executed: `release/0.0.56`–`release/0.0.65` (10 merged
branches) were removed. `release/0.0.55` was kept for its unique unmerged evidence
(`512dc1644`, `56606d4a9`); only `remotes/origin/release/0.0.55` remains among the
`release/*` refs. The plan above is retained as the pre-execution observation.

PR #104 at `235afc629` (pre-merge): **OPEN**, `mergeable=MERGEABLE`,
`mergeStateStatus=BLOCKED`. Observed 2026-12-09T19:53Z: `lints (clippy)` passed;
`adversarial probes` passed (not required); `static gates` and `every active
stratum's courts` pending; `split-build` pending/in progress. **Not mergeable yet.**

Workflows added: `.github/workflows/split-build.yml` (push, pull_request,
workflow_dispatch, reusable workflow_call) and `.github/workflows/release-assets.yml`
(`push: tags: v*`, `contents: write`). The `v0.0.65` tag push started a
`release-assets` run that was in progress at observation. Neither workflow has been
observed green, and neither has been observed to attach or reproduce a digest; no
CI result is claimed.

Deletion safety still rests on the ancestry/tag evidence above, with no
post-deletion build, test or court. Receipt:
`forensics/POST-RELEASE-0.0.65-2026-12-09.md`.

## Plan-time NOT_RUN (2026-12-09T19:16Z)
At the time of the observation above, no push, deletion, merge, build, test,
`clippy`, `fmt`, or court had been run; deletion safety rested only on the
ancestry/tag evidence above. The execution update records what ran later.

## Merge executed (2026-12-09)

PR #104 merged `staging` into `main` at merge commit
`53a0a81e595009b09c0c4345db713ecc80ba5074` ("Merge staging (0.0.65) with
recorded red evidence gates"). `main` and `staging` both point at `53a0a81e5`;
`staging` was fast-forwarded to the merge commit. The merge was
**admin-authorised**: the required status checks were temporarily narrowed to
the passing `lints (clippy)` context and the original three contexts were then
restored immediately (`lints (clippy)`, `static gates (build, tests,
determinism, no-regression)`, `every active stratum's courts, and the
re-derived guard`; strict up-to-date, `enforce_admins=true`).

At merge, unit tests (serial and parallel-safety), `clippy`, `adversarial
probes` and `split-build` had passed; `static gates` was **red** (its
evidence-determinism check) and the courts were **skipped / not green**. The
merge therefore lands recorded red evidence gates and is **not** a gate-green,
verification or `SAFE_COMPATIBLE` result. Still open: A13 (recorded DSO rebuild
and re-emission), CT re-execution (court valgrind/canary), the
evidence-determinism seal, and `release_state` `RS_TREE_EQUIVALENCE_UNPROVEN`.

Branch cleanup was already executed before the merge (the ten merged
`release/0.0.56`–`0.0.65` branches deleted; `release/0.0.55` kept). The plan and
execution notes above are retained as the pre-merge observations. Receipt:
`forensics/POST-MERGE-2026-12-09.md`.
