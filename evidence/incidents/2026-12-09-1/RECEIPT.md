# Context incident 2026-12-09-1

## What happened

A subagent dispatch for the release-evidence CI task failed to start with a
context-length error:

```
This model's maximum context length is 1048576 tokens. However, you requested
2292936 tokens (1908936 in the messages, 384000 in the completion).
```

The thread was abandoned. `git status --porcelain` was empty immediately after:
no repository change was made.

## Why it counts as an incident (§25.1)

A `spawn_agent` call failed with a context-length error. The brief was short,
but the task allowed reading large forensic/workflow files; the model limit was
reached while assembling the request.

## Discipline applied (§25.2)

- No retry at the same size.
- The work is split into a grep-only schema-extraction unit (bounded output,
  specific files, no whole-file reads of large files) and a separate
  workflow-writing unit that receives only the compact schema summary.

## What was lost

Nothing in the repository. The release-evidence workflow batch is `NOT_RUN` and
is re-issued as a strict subset.

## Memory

No heavy command ran: no process was started, no cap consumed, and no OOM
occurred.
