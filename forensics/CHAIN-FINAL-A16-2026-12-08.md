# Chain-final A16 re-emission at S = `f77f1b08d` (2026-12-08)
**Status:** working tree only; branch `staging`, HEAD/S `f77f1b08d23b43c41af7cbb37de2dd8fef8ba20b`; no commit, no push; Python/git only, no Rust build. Host `available` 34 GiB before every command; one heavy command at a time.

## A. Driver (transactional install)

- Clean tracked tree before. Disk-backed snapshot base `/var/tmp/openssl-rs-a16-snap-f77f1b08d` (never `/tmp`, which is tmpfs).
- `freeze_all.py --reemit --identity <S> --only A16 --snapshot-base …` in a user scope (`MemoryMax=4G`, `MemorySwapMax=0`): **rc 0**, `A16 identity=f77f1b08d INSTALLED runs=[0, 0] deterministic=True`; closure `generators=1 dependencies=16 entries=131 committed=16 overlay=0`; overlay identity `2d9f26f6…`; snapshots removed, `git worktree list` clean.
- Installed (changed): `CONTROLS.json`, `INVENTORY.json`, `PROFILE.json`. `git diff --stat evidence/a16`: **3 files, 41 insertions(+), 21 deletions(-)** (2/2, 37/17, 2/2).
- cgroup `memory.peak` reported by systemd-run at teardown: **4 G** (= cap; checkout page cache); result `success`, no OOM.

## B. Verification (S blobs and installed tree)

- **1285/1285** JSON member digests equal S's committed blobs; **1285/1285** equal the installed tree. **42/42** certificate members likewise, on both axes.
- Member set unchanged: **0 added, 0 removed**; **13 digest-changed** members are exactly the A-chain records re-emitted since `6ec302378` (`a19/{CONTROLS,EVENTS,PROPAGATION,STATUS}`, `a20/{DECISION,POLICY-PIN}`, `a21/{RECONSTRUCTION,SUMMARY.envelope,SUMMARY}`, `abi-surface/fingerprint`, `b8/{ENFORCEMENT,PENDING,SCHEMA}`).
- Changed fields only: `sourceIdentity.baseCommit`/`baseCommitShort` in all three records; `population.frozenAtCandidate`; `certificatePopulation.frozenAtCandidate`; one appended `population.superseded` entry (18→19). No other value differs.
- No record contains `/home/`, `/var/tmp`, or the repository path. Verification scope peak 246,734,848 B at a 2 GiB cap, `oom 0`.

## C. Pin at S

- `forensics/tools/freeze_all.py` A16 `observed_at`/`declared_pin` → S (pass recorded in the comment).
- `forensics/tools/pin_manifest.json` A16 `declared`/`full` → S with measured provenance/reproduction.
- `forensics/tools/tests/test_sigstore_bundle.py` `FULL_COMMIT`/`SHORT_COMMIT` → S / `f77f1b08d`.
- `pin_resolvability.py --strict`: `resolved=10 missing=0 drift=0 manifest_problems=0` (rc 0).

## D. Tests (2 GiB user scope, `MemorySwapMax=0`, sequential)

| module | result |
|---|---|
| `test_sigstore_bundle` | **61 OK**, 29.6 s, cgroup `memory.peak` **355,348,480 B** |
| `test_a16_identity` | 10 OK |
| `test_a16_fact_cache` | 10 OK |
| `test_freeze_reemit` | 34 OK |
| `test_freeze_order` | 12 OK |
| `test_freeze_all` | 10 OK |
| `test_pin_resolvability` | 17 OK |

Named-matrix cgroup peak **126,750,720 B**; `memory.events` `max`/`high`/`oom`/`oom_kill` all 0 in every run.

## E. Diff bound and next command

Bounded to: three A16 records, `freeze_all.py`, `pin_manifest.json`, `test_sigstore_bundle.py`, this receipt. No evidence file hand-edited; only driver output was installed.

Commit this change as S1, then re-emit A11 at S1 (snapshot base on disk, 4 GiB scope):

```
python3 forensics/tools/freeze_all.py --reemit --identity <S1> --only A11 \
  --snapshot-base /var/tmp/openssl-rs-a11-snap-<S1>
```

Verify 1288/1288 member digests against S1's blobs and the installed tree, then `python3 forensics/tools/harden.py scan --frozen evidence/a11/SCAN.json`.
