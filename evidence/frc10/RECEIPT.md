# FRC-10 — the flagship chain, link by link

The campaign is one chain, not nine passes. This records what each link has and
what it lacks; `UNKNOWN` or `BLOCKED` keeps the chain incomplete.

| # | step | state |
|---|---|---|
| 1 | formalise P-256 field and scalar arithmetic | `UNKNOWN` — no independent specification committed |
| 2 | prove the optimised Rust arithmetic | `PARTIAL` — only `mont_n0`, by decomposition |
| 3 | memory and secret-lifetime invariants | `PARTIAL` — 38 Miri tests, no per-boundary controls |
| 4 | prove signing-path composition | `BLOCKED` — 0 call sites discharged |
| 5 | binary-level leakage | `PARTIAL` — wall-clock model, machine code unanalysed |
| 6 | equivalent OpenSSL-visible behaviour | `PARTIAL` — not at the shipped digest |
| 7 | execute through the OpenSSH-loaded DSO | `UNKNOWN` — 0 `EXECUTED` witnesses |
| 8 | qualified frontier measurement | `PARTIAL` — `SCOPED_OBSERVATION` |
| 9 | independently checkable evidence | `PARTIAL` — content-addressed, not reconstructed |

**The chain does not compose.** The missing links are the specification (1) and
the executed consumer (7); everything downstream of them inherits their absence.
No step is claimed complete.
