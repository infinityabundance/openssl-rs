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
