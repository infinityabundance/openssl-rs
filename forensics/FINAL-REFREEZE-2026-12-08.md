# FINAL REFREEZE — 2026-12-08 (S = `865ddaf42`, branch `staging`)

Bounded verification: deterministic ETP-6 refreeze, t9/t12 re-pin including the
stale t9 identity correction, one `docs_consistency.py` run, three named test
modules. Python/git only; no build, no baseline edit, no commit/push.
## A. Determinism (clean tracked tree)
- `etp6_package.py --refreeze --commit 865ddaf4… --out /tmp/etp6-rf-{a,b}` twice,
  `git restore` of the manifest between runs; both reported `tracked-dirty files 0`.
- Manifest byte-identical (`cmp`) `0a97384b…`; archive identical `49731f72…`;
  91 objects / 9,244,201 B, pack `c7692ad5…`; 5 soft, 0 hard; installed after `cmp`.

| manifest field | before (HEAD) | after |
|---|---|---|
| sha256 | `7abadce4…` | `0a97384b18c2fe38104bcc9ff6889346407a5a4a03d44adee595e664f73970d1` |
| candidate.commit | `a28e7048…` | `865ddaf421a19c2b210edfe6a50dac1724c65461` |
| input_count | 2155 | 2160 |
| generated_utc | `2026-12-09T00:24:41-05:00` | `2026-12-09T13:30:30-05:00` |

- `input_count` +5 = five new docs (ACCEPTANCE-52, CURL-CLOSURE, FORMAL-ARITH,
  OWNERSHIP-INHERENT, REMAINING-TODOS); 0 removals, 9 changed docs/test — S advance.

## B. t9 identity correction + re-pin (exactly 3 leaves)
- `artefacts[275]`: `sha256` `7abadce4…`→`0a97384b…`; `identity.commit` and
  `identity.all[0].value` `98c7b5d2…`→`865ddaf4…`.
- Witness: `identity.all[0].field == "candidate.commit"` (same field); new value equals `MANIFEST.candidate.commit`; identity no longer stale.
- Recursive JSON differ: **3** changes; text 3 lines. Record `f03584bf…`→
  `b087f0bc5d306d0d95be65929af24bf364b19af72d335678a604f52f2b20725d`.

## C. t12 re-pin (exactly 2 leaves; tool leaf untouched)
- `steps[0]` manifest `7abadce4…`→`0a97384b…`; `steps[8]` t9 `f03584bf…`→`b087f0bc…`.
- Tool leaves unchanged: `etp6_package.py` `e07d12b0…`; `freshness.py` `f6e00e…`
  (pre-existing stale ref at `6c174518`, already in the known-findings baseline).
- Recursive JSON differ: **2** changes; text 2 lines. Record `cfbab0b8…`→
  `821dcfa40354842ed9ae57e1c4ca5af4c7befcf2ef9478e7475c21a357b28cb1`.

## D. `docs_consistency.py` (one run; exit 1; NOT baselined)
- 34 new = 17 cascade + 17 overshoot. 14 (7 edges ×2) are this re-pin: `a11/SCAN`
  →{t12,t9,MANIFEST}, `a13/ARTEFACT`→t12, `a16/INVENTORY`→{t12,t9,MANIFEST}.
- 20 (10 edges ×2) pre-exist at HEAD, files untouched here: `a11/SCAN`/`a16/INVENTORY`→{ARMS.json, PFP-0-refreeze…, PFP-0/1/2}.
- `UNAVAILABLE: generated-obj-table` (missing authority inputs) = NOT_RUN;
  stale-baseline notes surfaced (cascade 39, overshoot 536); baseline not edited.

## E. Named tests (0 failed; 133 total)
23 OK `test_instrument_controls`; 15 OK `test_docs_consistency_unavailable`;
95 OK `test_etp_claims`.

## F. Diff bound and next step
Tracked diff: `MANIFEST.json`, `etp-t9/DEPENDENCIES.json`, `etp-t12/RUN.json`, this
receipt; nothing else, no baseline manipulation. **Next:** re-emit **A16→A11**
against S=`865ddaf4` / manifest `0a97384b…`, then A13.
