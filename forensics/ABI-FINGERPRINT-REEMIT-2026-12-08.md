# ABI-surface fingerprint re-emission — 2026-12-08

Branch `staging`, HEAD `850a200bc` (full `850a200bcbdc4f0ab9e7c3819a0e1a834b1d190a`);
candidate (newest build-relevant commit at/before HEAD) `6ec302378`. Scope: the
fingerprint record + this receipt only. No Rust build, no A16/A11 re-emission.

## A. Producer inputs (build-free)
`forensics/tools/abi_surface_fingerprint.py` reads the 38 `SURFACE_FILES` from the
**working tree** (CRLF/CR -> LF) and `git rev-parse HEAD` for identity under
`--record`. It reads no git blobs and no built DSO; it can run without a Rust build.
It does not prove the working tree equals HEAD, so the tree was clean for both runs.

## B. Determinism and install
- before: sha256 `09b948fb93773c790fba9e995c0efc3410167cbdedef654c4c5a061dec50ff7a`,
  source `b7f29a8e5`, fingerprint `7169786f…`.
- `--record /tmp/abi-fp-run1.json` rc0 and `run2` rc0: both sha256
  `32bd82701de3fccf790e8607e702abfbe063523bf0140d50f7b2da271c916c92`; `cmp`
  byte-identical.
- installed by the producer itself: `--record evidence/abi-surface/fingerprint.json`
  rc0; after sha256 `32bd8270…`; equals run1.
- diff is exactly 2 lines: `source_commit`/`source_commit_full` ->
  `850a200bc`/`850a200bcbdc…`; `fingerprint` and all 38 `file_digests` unchanged.
- `--check` rc0 PASS; `--negative-control` fired `7169786f… -> 13e4775a…`.

## Drift status
`evidence_currency.py --freshness` at `850a200bc` (two runs, identical counts):
`CURRENT=6, DRIFTED=19, OBSERVED_ON_OTHER_LINEAGE=25, NO_OBSERVATION=1176,
INCONSISTENT=29`, scanned 1255. The record is
`CURRENT [observed_at=850a200bc via source_commit candidate=6ec302378]`, so the
established identity-only DRIFTED condition (`source_commit b7f29a8e5`) is resolved.
It remains **vacuous** (`CURRENT without checkable inputs: 1`): the record carries
`file_digests`, which `record_identity` does not parse as `{path,sha256}` inputs.
Memory: 16 GiB cap, available 35 GiB, maxrss 107,252 KiB, cgroup `memory.peak`
369,672,192 B (352 MiB), reserve ~19 GiB, no OOM (RLIMIT_DATA not hit).

## C. Named tests (actual)
| check | result |
|---|---|
| `test_split_artifact_check` | 9 tests, OK, rc0 |
| `test_abi_signature_manifest` | 20 tests, OK, rc0 |
| `abi_signature_manifest.py --check` | agree=372 disagree=0 unresolved=0, rc0 |
| `test_abi_surface*` | **absent** — no such module in `forensics/tools/tests/` |

## D. Consequence (deliberately not re-emitted)
`evidence/a16/INVENTORY.json` and `evidence/a11/SCAN.json` both record this member
at the old digest `09b948fb…`, so both frozen populations are now stale. Per
inventory §6 this is expected to make `test_sigstore_bundle` refuse with
`PH_REFUSED_POPULATION_DRIFT`; that module was **NOT_RUN** here (not in the task
list). A16/A11 were not re-emitted.

## E. Ordered chain that must follow
After committing this change as `C1` (evidence-only; candidate S still `6ec302378`):
```sh
python3 forensics/tools/freeze_all.py --reemit --identity <C1-full> --only A16 \
  --snapshot-base /tmp/reemit-snaps-<C1-short>        # commit outputs -> C2
python3 forensics/tools/freeze_all.py --reemit --identity <C2-full> --only A11 \
  --snapshot-base /tmp/reemit-snaps-<C2-short>        # commit outputs -> C3
```
Driver-managed ownership of the fingerprint (an `ABI-SURFACE` generator before A16, plus `--source-commit`/`input_digests`) remains inventory §6 follow-up; it is not required to close A16/A11 for this installed record.
