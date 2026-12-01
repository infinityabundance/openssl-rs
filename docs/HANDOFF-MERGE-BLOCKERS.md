# Handoff — PR #103 merge blockers (from `bf41336d6`)

`staging` is ~95 commits ahead of `main`. PR #103 is open (`staging` → `main`),
`mergeable: true`, blocked only on two required checks that currently fail.
Protection was **not** bypassed; the merge is queued properly.

## What is already fixed

- `ci`: `GITHUB_ACTIONS` now forwarded into the court exec. `build_phase2.sh`
  exits 99 without it, and `docker exec` did not forward it, so Phase 2 built
  nothing and every later probe failed on `#include <openssl/...>` — which
  looks like a crypto break and is an unforwarded variable.
- `RT-LIBCTX`: a genuine defect. `OSSL_LIB_CTX_free` unregistered liveness
  before `Drop`, so `ossl_provider_deinit_child`'s liveness-gated
  `lib_ctx_get_data` returned NULL and the parent's `deregister_child_cb`
  never ran (authority 1, candidate 0). Unregistration moved into
  `destroy_body`. Test + mutation; library 2675/0/56.
- Phase 23 re-admitted by regenerating `security_lineage.py` and
  `compat_matrix.py` — tooling, no hand edits, no allow-drift.

## What still blocks the merge

| blocker | nature | what it needs |
|---|---|---|
| static step 12, callback inventory | `source_drift=SOURCE_CHANGED`, `missing_entry_count=0` | re-admission: `v1_census.py` at HEAD then `consumer_closure.py`; needs a HEAD `clippy-*.jsonl` and the OpenSSH 9.9p1 `ssh` artifact |
| phases 14, 18 | unsafe footprint grew in core modules plus a CT-plane change | analysis: attribute each new block to a commit, split new surface from relocation, decide avoidable vs inherent |
| phase 17 | corpus pinned 0.0.46 vs 0.0.54 | rebuild corpus, or re-admit with the version bound |
| phases 19, 20, 21, 24 | authored registers (measured work counts, custodian maturity, residual dispositions, seal non-claims) | deliberate rebaselining **decision**, not a refresh — refreshing an authored register turns a finding into a fact |
| phase 25 | source census, non-Rust TCB, Miri hashes | multi-program rebuild + Miri; exceeded the 15-minute bound |

## The distinction to keep

Phase 23 was stale identity and was regenerated. Phases 14/18/19/20 are
**findings**, and the review's own rule applies: do not turn a finding into a
fact by rewriting the register. Each needs a decision, which is why the merge
waits rather than the checker being relaxed.

## Next task

Unsafe-footprint analysis (phases 14/18), then the authored-register
decisions, then the callback re-admission, then merge. Each is a bounded unit;
none is research.
