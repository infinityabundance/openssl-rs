# Tool/evidence cycle — 2026-12-08

`staging` @ `36fb9ff58`; no commit/push, Python/git only, no build, one command at a
time; no re-emission, no refreeze. Changed (3 files, +58/−9): the two tests,
`forensics/tools/etp6_package.py`, this receipt.

## Cycle edges (measured)

`SELECTION` includes `forensics/tools` wholesale, so both directions were real:

    A16/A11 re-emission -> records; hardcoded test constants (BASE_COMMIT/FULL_COMMIT);
      forensics/tools/pin_manifest.json (driver pin update)
      -> evidence/etp6/MANIFEST.json input digests (tools are selected)
    MANIFEST refreeze -> etp6/MANIFEST.json bytes; it is a population member
      -> A16/A11 records stale -> re-emission

## Decoupling

- `test_sigstore_bundle.FULL_COMMIT` reads `INVENTORY.json["sourceIdentity"]
  ["baseCommit"]` at import (`SHORT_COMMIT[:9]`); `test_harden.BASE_COMMIT` reads
  `SCAN.json["sourceIdentity"]["baseCommit"]`. A moved record is followed.
- Checks kept or strengthened: every A16 record's identity/short/tool digest must
  match the derived pin and the tool blob at that commit; the population's
  `frozenAtCandidate` must equal the source identity (explicit cross-field check
  added) and its digests come from that commit's tree; a new test requires the
  producer's reader to return it and `_require_executed_tools` to accept the
  executed tool. A11 keeps `_require_same_candidate`, three-record agreement with
  `BASE_COMMIT`, the recorded tool equal to executed `harden.py`, and a new test
  that the producer's reader returns `BASE_COMMIT`.
- Negative controls already exist and ran OK (not relaxed): A16's
  `test_a_tool_that_differs_from_the_declared_identity_is_refused`; A11's
  `test_a_different_checked_out_identity_is_refused` and the same tool control.

## SELECTION decision: exclude `pin_manifest.json` by exact path

`SELECTION_EXCLUDED = ("forensics/tools/pin_manifest.json",)`, applied as a git
archive exclude pathspec and recorded as `selection.excluded`. It is mutable
verification **pin data** written by the re-emission driver, not package code; the
offline verifier (`etp6_verify.py`) does not read it (only the maintenance tool
`pin_resolvability.py` does). Packaging it makes every re-emission dirty the
manifest it consumes. The directory is not narrowed (336 `.py` files remain; a
`stage_tree` probe shows it absent), but the input set changes, so refreeze next.

## Tests (named, run)

Baseline/after differ only by the two new tests; the same known stale-evidence
drift fails, not introduced here.

| module | baseline | after |
|---|---|---|
| `test_harden` | 71 ran, 1 F + 2 E | 72 ran, 1 F + 2 E |
| `test_sigstore_bundle` | 61 ran, 3 F + 1 E | 62 ran, 3 F + 1 E |
| `test_a16_identity` | 10 OK | 10 OK |
| `test_a11_identity` | 14 OK | 14 OK |

Remaining F/E: stale A11 vs `evidence/etp-t12/RUN.json`, and the A16 population
frozen at `62fd2d5e4` vs this tree — the deferred re-emission. New/modified
identity assertions pass at the current identities. NOT_RUN: full suite, etp6
package verification, A16/A11/A13/A19 re-emission, freshness scan, any Rust run.
## Final order

1. commit the tools (these files) — final source state for the freeze;
2. refreeze `evidence/etp6/MANIFEST.json` (new input set and digests);
3. re-pin `etp-t9`/`etp-t12` to the refrozen manifest;
4. re-emit A16;
5. re-emit A11;
6. gate (`docs_consistency.py`).

A13 stays build-blocked (its `libcrypto.so.3` rebuild and `build_evidence.py` are
pending); unchanged here, so it does not reorder these steps. A19 follows.
