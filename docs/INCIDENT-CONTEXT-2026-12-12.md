# Context incident — 2026-12-12 (ledger-update subagent)

## What happened

A subagent dispatched to update `docs/TODO-LEDGER.json` with the day's verified
items failed with:

> This model's maximum context length is 1048576 tokens. However, you requested
> 20193354 tokens (19809354 in the messages, 384000 in the completion).

The subagent's own history exceeded the model limit by ~19×. It had begun
reading ledger items and commit statistics without a bound, and the ledger plus
its generated `.md` are large enough that a "read what you need" instruction was
not sufficient.

## Classification (AGENTS §25.1)

A `spawn_agent` call that fails with a context-length error, on a new session.
That is a context incident. It is **not** a memory incident: no OOM, no
allocation failure; `free -g` was healthy throughout.

## What was lost

Nothing in the repository. The subagent made no commit and no edit is known to
have been written. No claim from that session is used. The ledger update is
**NOT_RUN**.

## Reduced unit that replaces it

The ledger update must be split and bounded:

1. query the ledger with `jq` for one item id at a time (never load the whole
   file into an agent's context);
2. edit with `jq` or a small script, not by reading the file;
3. update at most one status group per dispatch;
4. do not read `docs/TODO-LEDGER.md` at all if it is generated — regenerate it.

## Process rule reinforced

A brief that says "read the ledger schema first" is itself a defect when the
schema lives beside the whole ledger. Bounded briefs must name the exact `jq`
filter, not the file. This is the §25.3 "paths, not contents" rule applied to
data files as well as prose.

## Claim discipline

The ledger currently does **not** reflect the day's verified work. That is
recorded here rather than papered over. No item is `DONE` on the strength of a
run that was interrupted.

## Second incident (same day) — reachability-scope subagent

A subagent dispatched to emit the reachability-completeness scope marker failed
with a context-length error (`24,586,146` requested against a `1,048,576`
limit) after it had already written its edits. It made no commit.

Partial output showed `162 tests` passing, but that is **not** treated as the
validation result: the run was interrupted, so per §24.7/§25.6 the test result
is `NOT_RUN` until a fresh, bounded validation runs it. The working-tree
changes were inspected with `git status`/`--stat` and are retained for that
validation; none is reported as passing.

Reduced replacement: one bounded validation dispatch that (a) runs the named
test module only and (b) greps the emitted field names — no source reading.

## Third incident (same day) — stale-claims subagent

A subagent asked to find and correct every stale `SAFE_COMPATIBLE` claim
failed with a context-length error (`22,361,557` requested). It had begun
reading the handoff, checkpoint, session TODO, release notes and closure
records in one thread. No edits were made.

Reduced replacement, applied immediately: the small factual corrections
(handoff, checkpoint, release notes) are made directly by the orchestrator as
documentation edits, one file at a time, and the claim-consistency checker is
dispatched separately with a rule that forbids reading whole documents — it
may only `grep` for the claim token and write a new tool file.

The general lesson is unchanged and now recorded three times: a brief that
names several documents to "read" is defective; it must name a `grep` and a
single target.

## Fourth incident — closure-module read (2026-12-13)

A subagent dispatched to add five caller-callback witnesses failed with a
context-length error (7.4M requested) after reading large parts of
`closure_discipline.py` and its tests. No edits were written. Nothing is
reported as passing.

Reduced replacement: the module is ~2k lines and must not be read. Subsequent
dispatches must (a) `grep -n` for the one registry/symbol they need, (b) read
only that `sed -n` window, and (c) keep each change under ~60 lines. If a task
cannot be done that way, split it further rather than reading the file.
