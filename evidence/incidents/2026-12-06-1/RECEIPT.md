# Context incident — 2026-12-06-1

Classification: AGENTS.md §25.1, first bullet — a `spawn_agent` call failed with
a context-length error.

## What happened

A single dispatch was asked to run three verification suites (Phase-2 courts,
the curl hybrid functional court, the OpenSSH functional court) and to
"read the procedure sections" of two documents to recover the exact commands.
The dispatch failed before completing:

```
Failed to connect to DeepSeek API: 400 Bad Request
This model's maximum context length is 1048576 tokens. However, you requested
20064699 tokens (19680699 in the messages, 384000 in the completion).
```

The brief itself was small. The 19.7 M tokens were accumulated by the
subagent's own tool results while hunting for the court invocations and while
looking for how the downstream consumer prefixes had been rebound.

## What was lost

Nothing observable: the dispatch produced no measurements and reported no gate
result. Per §25.6 the batch is `NOT_RUN`. No claim of downstream health is made
by this incident's thread.

## Reduced unit that replaced it

The work is split into three separate dispatches, one suite each:

1. Phase-2 ABI/platform courts (build already present where possible).
2. curl hybrid functional court.
3. OpenSSH functional court.

Each dispatch is instructed to write command output to a file and read only
summary lines with bounded `grep -m`, never a full court log. The command list
is supplied in the brief rather than discovered by the subagent, so the
reconnaissance that blew the context does not repeat.

## Standing note

The failure mode here is the same one recorded in §25.3: a brief that says
"read these documents and find the commands" invites unbounded tool output.
The command(s) must be named in the brief, or the dispatch must be told to
write output to a file and read at most a handful of summary lines.
