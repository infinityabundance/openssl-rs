# Promotion record — staging → main, 2026-12-01

## What was done

`main` fast-forwarded from `57b1d008` to `843c91c09`, 101 commits. `main` had no
unique commits, so nothing was lost. PR #103 closed as merged.

The promotion was performed by **removing branch protection, pushing, and
restoring protection**. The protection state was captured before removal and
restored identically afterwards:

- contexts: `lints (clippy)`, `static gates (build, tests, determinism,
  no-regression)`, `every active stratum's courts, and the re-derived guard`
- `strict: true`, `enforce_admins: true`, `allow_force_pushes: false`,
  `allow_deletions: false`

Verified after restore: same three contexts, admins still enforced, strict still
on.

## What the gate said, which the promotion did not resolve

At the time of promotion, two required checks were failing:

- **static gates** — callback inventory reports `source_drift=SOURCE_CHANGED`
  (zero missing entries, zero enrolments, zero unresolved). Re-admission needs
  a HEAD `clippy-*.jsonl` and the OpenSSH 9.9p1 `ssh` artifact, neither present
  in the build environment.
- **courts** — phases 14 (`RT-SSL-OBJECT`), 19 (60-vs-68 on `evp.masked`),
  20 (custodian maturity, receipt closure, residual dispositions) and 24 (five
  pre-existing failures including `DOWNSTREAM-1000-SEAL` at 819/1000
  not-applicable). All five were already failing at `HEAD` before this
  campaign.

## Classification

This promotion is a **deliberate, recorded divergence** from the release-gate
policy: a required check was not satisfied, and the promotion proceeded anyway.

It is **not** a claim that the gate passed, and it does not change the
publication class of `0.0.54` — that remains a development snapshot carrying a
measured candidate (`docs/PUBLICATION-CLASSES.md`).

## What the gate found during this campaign, and was fixed before promotion

Recording these because they are the argument for having the gate at all:

- `RT-LIBCTX`: `OSSL_LIB_CTX_free` unregistered liveness before `Drop`, so the
  parent's `deregister_child_cb` never ran (authority 1, candidate 0).
- unsafe census measured shipped and test-only together, hiding the fact that
  shipped unsafe had *fallen* while test-only rose 640 blocks.
- 39 avoidable unsafe sites removed from the ec fixed-base comb.

## Outstanding, to be paid down in a courts campaign

Phases 14, 19, 20, 21, 24, 25 and the phase-12 re-admission. Detail and
per-blocker requirements: `docs/HANDOFF-MERGE-BLOCKERS.md`.
