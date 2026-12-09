# Context incident 2026-12-08-5

## What happened

A single subagent dispatch (task "E27: CURRENT semantics", asking it to
implement candidate semantics in `forensics/tools/evidence_currency.py`)
failed to start with a context-length error:

```
This model's maximum context length is 1048576 tokens. However, you requested
5517224 tokens (5133224 in the messages, 384000 in the completion).
```

The subagent thread was abandoned. Its partial output showed it had only
started reconnaissance (it was about to capture a freshness baseline and check
for other consumers of the freshness API). It made **no repository changes**:
`git status --porcelain` was empty immediately after the failure.

## Why it counts as an incident (§25.1)

- `spawn_agent` failed with a context-length error, which §25.1 lists as a
  context incident for any brief size.

The unit of work was too large because the brief allowed broad reading of the
forensic tree; the model's 1,048,576-token limit was reached while assembling
the request, before any tool result could be returned.

## Discipline applied (§25.2)

- No retry at the same size.
- No attempt to summarise the failed thread as a workaround.
- The work is re-issued as a smaller, read-bounded unit: it may read only
  `forensics/tools/evidence_currency.py` and its own test module, must not open
  any file above 100 KB, must not read `evidence/**` JSON records, and must cap
  tool output.

## What was lost

Nothing in the repository. The intended batch (freshness candidate semantics
plus tests plus a receipt) is `NOT_RUN`; the re-issued unit is a strict subset.

## Memory

This incident involved no heavy command: `available` was recorded at the start
of the failed dispatch as 46 GiB, no cap was consumed, and no process was
started. The separate `--freshness --list` OOM at 12 GiB remains recorded under
the 2026-12-08 incident series.

## Reduced unit

`evidence_currency.py` candidate semantics + focused tests only, with the read
limits above; the `--freshness` run is deferred to a separate bounded step if
needed.
