# Promotion proposal — `evidence/frc3/dso/lib/libcrypto.so.3`

**Status: PROPOSED, NOT PERFORMED.** No file under `evidence/frc3/dso/lib/`, no
script named below, and no shipped install DSO was changed by this batch.

## What is proposed

| | current committed subject | proposed subject |
|---|---|---|
| path | `evidence/frc3/dso/lib/libcrypto.so.3` | same path |
| sha256 | `606b63c33611811accaf030775808f65ef06b928bcedb3b5386c72348d82d348` | `6054e5a7aad4bfbd2fa265758e6ebbb699ac927017396357032b7bd9368d385f` |
| size | 12,435,696 B | 12,435,152 B |
| GNU build-id | `a01fb20392f806b7bfbf99931d03db9b919bb428` | `bc83b305351b8542dd86d7d2f7b7bdb879d97e8b` |
| source | older candidate (pre-`df5952ee` lineage) | `6c091db580e28a7cc748a561c4b4f78dedf30697` |

The proposed replacement is the stripped form emitted by the canonical build of
`6c091db5` (`evidence/frc4/CANDIDATE-6054e5a7.json`), reproduced byte-for-byte by
a second build (`evidence/frc4/REPRODUCTION-6054e5a7.json`,
`IDENTICAL`, 10 checks, 0 mismatches).

This is **not** a promotion of the shipped install DSO
`artifacts/phase2/install/lib/libcrypto.so.3`
(`6188dbdcdcb6d6883a258d53347a9615ca37954d15e808f00cdc5a11269dad52`). Replacing
that is a separate, larger decision and would update a different tool set; it is
called out below so the two are not conflated.

## Why promote at all

The committed measurement subject predates the source repairs now in
`6c091db5`: the `BnCtx` layout/poison clamp (`cfcc7b35`, `0651ffa6`, `5ec57e74`),
the ECDSA encoder `i2d` failure-path fix (`0570541e`), the leakage-model revision
(`e9a79301`) and the unattributed-context resolution (`6c091db5`). Every
measurement still bound to `606b63c3` is therefore about a different binary than
the current source produces. Promoting the subject is a prerequisite for
re-earning those measurements; it does not itself discharge any of them.

## Scripts that would need updating (frc3/dso/lib subject)

| script | current pin | required change |
|---|---|---|
| `evidence/frc3/dso/scripts/build.sh` | `DSO=…/libcrypto.so.3-606b63c3…`; `cp` into `dso/lib/` | new retained-file basename; copy the `6054e5a7` stripped DSO |
| `evidence/frc3/dso/scripts/make_manifest.py` | stripped-dso digest `606b63c3…`; symlink/`runtime_maps_target` strings | new digest and basename; regenerate `MANIFEST.json` and `SUBJECTS.sha256` |
| `evidence/frc3/dso/scripts/attribute.py` | `DSO_BASE = "libcrypto.so.3-606b63c3"` | new short id; comment that names the subject |
| `evidence/frc3/dso/keyclass/scripts/build_keyclass.sh` | `EXPECTED=606b63c3…`, `BUILD_ID=a01fb203…` | both to `6054e5a7…` / `bc83b305…` |
| `evidence/frc3/dso/keyclass/scripts/run_keyclass.sh` | `EXPECTED=606b63c3…` | new digest (and build-id if checked) |
| `evidence/frc3/dso/keyclass/scripts/confirm_keyclass.sh` | `EXPECTED=606b63c3…` | new digest (and build-id if checked) |
| `evidence/frc3/dso/keyclass/scripts/rand_extend.sh` | `EXPECTED=606b63c3…` | new digest |
| `evidence/frc3/dso/machine-relational/scripts/build.sh` | `EXPECTED_LIB=642d3e74…`, `EXPECTED_BID=d4d2ffc5…`, `LIB=…/canddf59/lib` | new digest/build-id and a retained subject path |
| `evidence/frc3/dso/machine-relational/scripts/run_callgrind.sh` | `EXPECTED_LIB=642d3e74…` | new digest |
| `evidence/frc3/dso/MANIFEST.json`, `SUBJECTS.sha256` | generated over the copied subject | regenerate after replacement |
| `evidence/frc/PACKAGE.json` | content-addressed over the evidence roots | regenerate with `frc_package.py --write` |

**Do not update:** `evidence/frc3/alloc-failure/scripts/sweep.py` line 40 names
`606b63c3` as the *historical pre-refinement baseline*. It is a label for a past
population, not a subject pointer. If a new baseline is wanted, add a row; do not
rewrite the old one.

**Do not rewrite:** `evidence/frc3/dso/REPORT.md`, `KEYCLASS.md`,
`MACHINE-RELATIONAL-TIMING.md` and the `logs/`/`raw/` trees are measurements
bound to their recorded subjects. They stay as history; new measurements are new
records under the new subject.

## Separate, not covered here: shipped install DSO

These pin `artifacts/phase2/install/lib/libcrypto.so.3` (`6188dbdc…`) or the
`642d3e74` candidate directly and would be updated only by a deliberate shipped-
DSO promotion, not by this proposal:

- `forensics/tools/frc_callsites.py` (`EXPECTED_SHA256 = 6188dbdc…`)
- `forensics/tools/frc_consumer.py` (`EXPECTED_DSO = 6188dbdc…`)
- `evidence/frc/closure-reeval/run_callsites.py` and `run_consumer.py`
  (`CAND = court/frc4/canddf59/...`, digest overridden at run time)
- `evidence/frc3/tools/frc3_classify.py` (scope label naming the shipped DSO)
- README / PFP / closure documents that quote the shipped digest

## Sequencing

1. Decide the promotion in its own change; this proposal performs nothing.
2. Replace the retained subject and update the subject-pinning scripts above.
3. Re-run the measurement populations listed as `NOT_RUN` in
   `evidence/frc4/MEASUREMENTS-6054e5a7.json` against the new subject.
4. Regenerate `MANIFEST.json`, `SUBJECTS.sha256` and `evidence/frc/PACKAGE.json`.
