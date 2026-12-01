# Handoff — PR #103 merge blockers (from `e591c561d`)

`staging` is ~97 commits ahead of `main`. PR #103 is open (`staging` → `main`),
`mergeable: true`, blocked on required checks. Protection was **not** bypassed.

**Start here:** the remaining blockers are pre-existing court failures that
predate this campaign. None is caused by the FRC work.

## Cleared

| item | outcome |
|---|---|
| `ci` env forwarding | `GITHUB_ACTIONS` now reaches the court exec; `build_phase2.sh` no longer exits 99 inside it |
| `RT-LIBCTX` | real teardown defect fixed — liveness was unregistered before `Drop`, so `deregister_child_cb` never ran (authority 1, candidate 0) |
| unsafe census | `22 violations / 634 excess` → **`2 / 88`**; shipped unsafe actually fell 19 while test-only rose 640 |
| ec fixed-base comb | 39 of 47 avoidable unsafe sites removed; 8 named FFI edges remain |
| phase 17 | rebuilt at 0.0.54 by re-running the driver, 6/6 |
| phase 23 | clears, 17/17 — `RT-DOWNSTREAM-MULTITRACK` was cascading from the stale corpus |
| phase 18 ceilings | re-derived on a stated basis, total unchanged, `--check` and `--audit` reproduce |
| `BIGNUM` callbacks | phase 12 drift is `SOURCE_CHANGED` with zero missing entries — re-admission, not a new registration |

## Still open

| blocker | what it needs |
|---|---|
| phase 14 `RT-SSL-OBJECT` | run it, get the assertion, decide defect vs stale expectation. Cascades into phase 21. |
| phase 19 `PERFORMANCE-BOUNDARY-REGISTER` | 60-vs-68 on `evp.masked`; decide whether the drift is from this campaign's digest/EVP work and whether the bound or the measurement is wrong |
| phase 20 | custodian maturity, receipt closure, residual dispositions; its witness still points ABI targets at `phase2/install` |
| phase 21 | cascades from 14 |
| phase 24 | five pre-existing failures incl. `DOWNSTREAM-1000-SEAL` (819/1000 not applicable) |
| phase 25 | source census, non-Rust TCB, Miri hashes — needs multi-program rebuilds and Miri |
| phase 12 re-admission | needs a HEAD `clippy-*.jsonl` and the OpenSSH 9.9p1 `ssh` artifact |

## Rules that still apply

- Authored registers (19, 20, 24) need a **decision**, not a refresh. Rebaselining
  one turns a finding into a fact.
- Do not use `--allow-source-drift`, `--no-verify` on a gate, or any threshold
  relaxation.
- Do not delete branch protection to merge. The gate caught a real teardown
  defect and a real unsafe-surface increase; removing it to land the branch
  discards exactly that value.

## State of the delivery

`0.0.54` is published and registry-verified (sha256 `a59b692c`, 1156 files).
Evidence subject promoted to `2ec587d7`; libssl `adc238f3` frozen as a pair.
Reproduction entry point closes one claim end to end. OpenSSH 31/0 and curl
TLS 1.3 green against the frozen prefix. 25 corpus families recovered
environmentally, 67/67 load failures shared, none attributable to openssl-rs.
