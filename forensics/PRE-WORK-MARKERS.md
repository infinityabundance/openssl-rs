# Pre-work-marker treatment — A15, A17, B2, B4, A13

**Status:** decision record. The five declared pins are **pre-work markers**, not
observation identities. They are recorded here and in the machine registry
`forensics/PRE-WORK-MARKERS.json`; the records themselves are **not rewritten**
and no `generated_at` is invented. The treatment is the one recorded for A12/A21
in `forensics/EVIDENCE-MIGRATION-PREFLIGHT.md` §2 ("Four identity verdicts").

## Convention followed (A12/A21)

The preflight's decision rule: a declared base is an **observation identity**
only if the record's measured values existed at that commit; otherwise it is a
**pre-work marker**, and the fix is **`NO_OBSERVATION`** — do not stamp the base
as `observed_at` — with `generated_at` added only where an exhaustive search has
established the unique commit satisfying *all* declared digests. The record is
not rewritten; re-observation at the current candidate is a separate owner
decision. The same verdict is what `evidence_currency.py` already reports in its
base mode as **`base-predates-record`** (the record did not exist at the base it
declares), which is excluded from `--check`.

The A12/A21 precedent is cited, not re-applied: A12's `1d571da35` verdict is
`NO_OBSERVATION` + `generated_at=eeb8b96d82`, and A21's `ad49d33f2` verdict is
`NO_OBSERVATION` (its records carry no identity field). Applying those fixes to
A12/A21 remains the separate owner decision the preflight named.

## Verdict table

`firstAdded` is the commit that first added the record (observed with
`git log --diff-filter=A`). `producer`/`record` are `git cat-file -e
<declared>:<path>` at the declared base.

| generator | records marked | declared base | identity field | first added | producer at declared | record at declared | ancestor of HEAD | verdict | fix |
|---|---|---|---|---|---|---|---|---|---|
| A15 | 5 | `b099cd599b6728a7b7686a76b515ff0b67a7acc1` | `sourceIdentity.baseCommit` | `02fce14a413ec2f695257e75f661949cdfdba950` | no | no | no | pre-work marker | NO_OBSERVATION; no re-stamp; `generated_at` NOT_RUN |
| A17 | 1 (`STATUS.json`; the other five carry no identity) | `731b066e261ebc64cf8acb909df18d23b9b11883` | `sourceIdentity.baseCommit` | `8d617b203d7b6125a0670a9cf3407a21c709409d` | no | no | no | pre-work marker | NO_OBSERVATION; no re-stamp; `generated_at` NOT_RUN |
| B2 | 4 | `ebc539869f887ae5df9a93572ecc54fe79943830` | `baseCommit` | `5b2b7a73e7dc9c265d704f844756d3bec542eb38` | no | no | no | pre-work marker | NO_OBSERVATION; no re-stamp; `generated_at` NOT_RUN |
| B4 | 2 (`BUNDLE/` members excluded as payload copies) | `dc5855733d6c98095425b4f1a36655afaec866ce` | `baseCommit` | `9a0e7772261f9f6964b63fc2a9d68336069c12e5` | no | no | no | pre-work marker | NO_OBSERVATION; no re-stamp; `generated_at` NOT_RUN |
| A13 | 4 | `6b33f1caaf9fb01c0b1f15e62ce91c901bf7cc47` | `sourceIdentity.baseCommit` | `244cbb512926c53fde21945601fa6deedeb5c167` | no | no | no | pre-work marker | NO_OBSERVATION; no re-stamp; `generated_at` NOT_RUN (also NEEDS_BUILD) |

`generatedAt` is `null` for all five with status `NOT_RUN: the unique
full-digest-set commit search was not performed; no identity invented`. This is
the preflight's explicit next step, not a licence to guess.

## Effect

- `evidence_currency.py --freshness` treats the listed records as
  `NO_OBSERVATION` with reason `pre-work-marker`, preserving the declared field
  as `observed_source_field`. They stop counting as observations.
- `freeze_all.py --dry-run` reports the five generators as `PRE_WORK_MARKER`;
  a write pass does not render or run them at the pre-work base.
- `pin_manifest.json` carries the same verdict per generator, so the pin guard's
  manifest remains the durable record of the decision.

## What is not claimed

This record does not establish that any record reproduces at its declared base,
does not create `generated_at`, and does not re-observe the five at the current
candidate. No substitution or HEAD fallback is used.
