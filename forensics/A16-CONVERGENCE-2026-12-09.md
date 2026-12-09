# A16 convergence — re-emission at S = `d5fa3bbe5` (2026-12-09)

S = `d5fa3bbe5dece7bf6c4985fc3469c122a9070093`, branch `staging`, HEAD at start, tree clean. Python/git only; no build; no commit/push.

## A. Re-emission (A16 alone, disk-backed `/var/tmp`)
- `freeze_all.py --reemit --identity S --only A16 --snapshot-base /var/tmp/openssl-rs-a16-snap-d5fa3bbe5`, `TMPDIR=/var/tmp`, `MemoryMax=4G`/`MemorySwapMax=0`: **rc 0**, `runs=[0, 0] deterministic=True inputs=5cba4e73944c`; OS-enforced read-only bind mount.
- Closure `generators=1 dependencies=16 entries=131 committed=16 overlay=0`; overlay `e49fa1b1…`; snapshots removed. Installed `CONTROLS/INVENTORY/PROFILE.json`; `git diff --stat evidence/a16` = **3 files, +33/−13** (2/2, 29/9, 2/2); no evidence file hand-edited.
- Court: cgroup `memory.peak` 4,294,967,296 B (= 4 GiB cap, page cache), 25.6 s; host `available` 21 GiB before.

## B. Verification (S blobs and installed tree)
- Population **1285/1285** equal S's committed blobs and **1285/1285** the installed tree (0 missing/mismatch); certificates **42/42** blob and tree.
- Member set unchanged (0 added, 0 removed); **5 digest-changed**: `a13/ARTEFACT`, `a13/CLASSIFICATION`, `etp6/MANIFEST`, `etp-t9/DEPENDENCIES`, `etp-t12/RUN`; certificate set unchanged.
- `sourceIdentity.baseCommit`/`frozenAtCandidate` = S on all three records; 0 absolute-path tokens (`/home/`, `/var/tmp`, `/tmp/`, `/root/`, `/usr/local`).

## C. Pin
- `pin_resolvability.py --advance A16=S`: manifest-only; prior `5f2bd83c5` appended to `superseded` (4→5); A11 untouched.
- Tools/tests byte-unchanged: 487 files under `forensics/tools` (excl. pin data) aggregate `c527f766e704…` at HEAD and after; only `pin_manifest.json` differs.
- `--strict`: `resolved=10 missing=0 drift=0 manifest_problems=0`, rc 0; A16 RESOLVED at S.

## D. Tests (2 GiB cap, `MemorySwapMax=0`, one at a time)
`test_sigstore_bundle` 62 | `test_a16_identity` 10 | `test_a16_fact_cache` 10 | `test_freeze_reemit` 34 | `test_freeze_order` 12 | `test_freeze_all` 10 | `test_pin_resolvability` 25 — all **OK**.
**163 tests, 0 failures/errors/skips**, all rc 0; cgroup peaks (B): sigstore 332,959,744 · identity 27,262,976 · fact_cache 131,358,720 · reemit 37,830,656 · order 124,416,000 · all 30,625,792 · pin 35,532,800.

## E. Diff bound and next
- Bounded to the 3 A16 records, `pin_manifest.json`, this receipt. Next: **A11** — commit S1, then `freeze_all.py --reemit --identity <S1> --only A11 --snapshot-base /var/tmp/openssl-rs-a11-snap-<S1>`, verify 1288/1288, tighten its pin.
