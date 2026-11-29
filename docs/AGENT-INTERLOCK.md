# Agent interlock — orchestrator execution rule

**Normative. This file outranks convenience and outranks any session summary.**

The orchestrator (the top-level agent) must not execute project commands. It may
run exactly these, and nothing else:

| permitted directly | why |
|---|---|
| `git *` (status, log, diff, add, commit, push, tag, rev-parse, checkout, branch) | recording and publishing what a subagent produced |
| `cargo publish *` | the release upload, which has no other home |
| `gh api *` (branch protection, workflow queries) | release plumbing |
| nothing else | — |

Every other command — reading files for analysis, `grep`, `find`, `python3`,
`cargo build`, `cargo test`, `cargo fmt`, `clippy`, `docker`, the court, Kani,
Miri, Valgrind, benchmarks, forensics generation — MUST run inside a subagent.
There is no size exemption, no "quick check" exemption, and no read-only
exemption. One subagent at a time; the subagent returns a short report; the
orchestrator commits and pushes.

Subagents never commit or push.

## Enforcement

`tools/agent-interlock/guard.py` decides whether a command may run. It allows
the three classes above unconditionally and refuses everything else unless the
environment carries `OPENSSL_RS_SUBAGENT=1`, which a subagent sets for itself.

Heavy entry points call the guard before doing work:

* `forensics/tools/build_phase2.sh` refuses to build without the marker.
* Any new heavy script must do the same.

The guard is a speed bump, not a sandbox: a process that does not go through it
is not stopped by it. The rule above is the binding one, and a session that
ignores it is in breach even when no guard fires.

## What "commands that have to be run directly" means

Nothing in this project currently qualifies. If a future action genuinely
cannot be delegated — for example, an interactive authentication prompt — it is
recorded here by name with the reason, before it is run, not afterwards.
