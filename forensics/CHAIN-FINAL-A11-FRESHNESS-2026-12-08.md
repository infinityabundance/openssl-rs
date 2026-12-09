# Chain-final A11 re-emission and freshness at S = `1550dedf5` — 2026-12-08

**S (full):** `1550dedf589cf846d367443eb534c504f769ffaf`; branch `staging`, HEAD = S, tree clean at start.
**Toolchain:** `/usr/bin/python3` + git only; no Rust build; one heavy command at a time.

## A. Re-emission (disk-backed snapshot)
`python3 forensics/tools/freeze_all.py --reemit --identity <S> --only A11 --snapshot-base /var/tmp/openssl-rs-a11-snap-1550dedf5`,
in a 4 GiB user scope (`MemoryMax=4G MemorySwapMax=0`; `available` 34 GiB before). `/var/tmp` is btrfs, never tmpfs.

- **rc 0**, `A11 identity=1550dedf5 INSTALLED runs=[0, 0] deterministic=True`.
- Installed (changed) only `CONTROLS.json` (16506 B), `DIFFERENTIAL.json` (25900 B), `SCAN.json` (610099 B).
- Closure: dependencies=17 entries=136 committed=17 overlay=0.
- cgroup `memory.peak` 4,294,967,296 B (at cap; `max 12049`, `oom 0`, `oom_kill 0`) — page cache, not RSS.
- Snapshots removed; base removed. `git diff --stat evidence/a11`: 3 files, 38+/38-.

## B. Population verification (S blobs + installed tree)
- Members 1288 / unique 1288; member set equals S's `evidence/*.json` tree minus `evidence/a11/`.
- Digest = S blob **1288/1288**; digest and bytes = installed tree **1288/1288**; `results` 1288 consistent.
- `sourceIdentity.baseCommit` = `population.frozenAtCandidate` = S.
- `harden.py scan --frozen evidence/a11/SCAN.json`: `code=PH_OK population=FROZEN files=1288 examined=1109
  strictOk=1109 skippedSize=179 refused=0 newSinceRecord=0`.
- Absolute paths (`/home/`, `/var/tmp`, `/tmp/`, `/work`, `/root/`, `file://`): **0** in all three records.
- Changes vs previous pin (`15d176173`): **0 added, 0 removed, 16 digest-changed**
  (A16×3, A19×4, A20×2, A21×3, B8×3, abi-surface×1) — identity fields plus those digests only.

## C. Pin advanced to S
- `freeze_all.py` A11 `observed_at`/`declared_pin` = S; `pin_manifest.json` `declared`/`full` = S;
  `tests/test_harden.py` `BASE_COMMIT` = S. All comments/provenance updated.
- `pin_resolvability.py --strict`: `resolved=10 missing=0 drift=0 manifest_problems=0`; A11 `RESOLVED present present yes`.

## D. Named tests (8 GiB scope, sequential, one process each)
`test_harden` 71 · `test_sigstore_bundle` 61 · `test_corrections` 58 · `test_verification_summary` 42 ·
`test_policy_engine` 40 · `test_freeze_reemit` 34 · `test_evidence_currency` 27 · `test_record_identity` 17 ·
`test_pin_resolvability` 17 · `test_freeze_order` 12 · `test_a16_identity` 10 · `test_a16_fact_cache` 10 · `test_freeze_all` 10.
**409 tests, 0 failures, 0 errors, 0 skipped.**

## E. Freshness (`--freshness --list`, one run, 4 GiB cap)
- `FRESHNESS HEAD 1550dedf5 tree=dirty`; candidate **6ec302378** (newest build-relevant commit ≤ S).
- records scanned 1255; with an observation 79; pre-work markers 16.
- `classifications: CURRENT=12, DRIFTED=13, OBSERVED_ON_OTHER_LINEAGE=25, NO_OBSERVATION=1176, INCONSISTENT=29`.
- CURRENT (12, exactly the expected set): `a11/{CONTROLS,DIFFERENTIAL,SCAN}`×3,
  `a16/{CONTROLS,PROFILE}`×2, `a20/{DECISION,POLICY-PIN}`×2, `b8/{ENFORCEMENT,PENDING,SCHEMA}`×3,
  `a19/PROPAGATION`×1, `abi-surface/fingerprint`×1.
- DRIFTED (13) contains **no chain record**; `changed inputs: 0/13`. Groups: b3×1, frc×2, frc3×2,
  frc4×4, frc8×1, frc9×1, safe-compatible×2.
- Peak `memory.peak` **380,096,512 B (362.5 MiB)**, cap 4 GiB, `oom 0 oom_kill 0`, exit 0.

## F. Surprises and remaining groups
- Candidate is `6ec302378`, not S: S is evidence-only, so the newest build-relevant commit predates it.
- `tree=dirty` is expected: the re-emitted records and the three pin edits are uncommitted at S.
- `INCONSISTENT=29` is pre-existing and **not** caused by this pass (A11's own three are CURRENT):
  `a16/INVENTORY` and `a19/EVENTS` are `input-digest-conflict`; A21's records are `NO_OBSERVATION`
  (they declare no observation commit), so they are neither CURRENT nor DRIFTED. Groups:
  a12×1, a14×3, a16×1, a18×3, a19×1, a22×3, a23×1, a24×3, b3×1, b5×3, b6×3, b7×1,
  etp-t12×1, etp-t6×1, frc4×1, performance-frontier×2.
- No evidence file hand-edited; only driver output installed.

## G. Diff bound
`evidence/a11/{SCAN,DIFFERENTIAL,CONTROLS}.json`, `freeze_all.py`, `pin_manifest.json`,
`test_harden.py`, this receipt. No snapshot or worktree left behind.
