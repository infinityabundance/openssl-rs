# A20 re-emission at S = `5d7be7a6e` (receipt)

**Status:** A20 re-emitted deterministically from a clean tree at `S`; DECISION sources
verified live; A20's pin advanced to `S`. Python/git only; no Rust build. Not committed.

## Identity
- repo/branch: `/home/user/DEV/openssl-rs` / `staging`; HEAD = **S** = `5d7be7a6e32df92956a2eea9b281cc80d30ccde4`
- tree before: clean (`git status --porcelain` empty)
- snapshot base: `/tmp/a20-reemit-S-5d7be7a6e` (outside the repo; removed)

## A. Driver run
```sh
python3 forensics/tools/freeze_all.py --reemit \
    --identity 5d7be7a6e32df92956a2eea9b281cc80d30ccde4 \
    --only A20 --snapshot-base /tmp/a20-reemit-S-5d7be7a6e
```
`rc=0`, `runs=[0,0]`, `deterministic=True`; `DECISION.json` + `POLICY-PIN.json` changed,
`POLICY.json` + `CONTROLS.json` unchanged. `git diff --stat evidence/a20`: 2 files,
4 insertions(+), 4 deletions(-). Only identity fields moved: `candidate.commit` (both),
`DECISION.pinDigest`, and A19 `recordSha256` `582eb518…` → `9f3b99e1…` (live bytes at S).

## B. DECISION sources
8 obligations, 9 distinct sources; every `recordSha256` = `sha256`(live file): **9/9 MATCH**.
`verify-pin` `rc=0` (`PE_OK`, `pinDigest=917f3260…`, candidate S); `verify-decision`
`rc=0` (`PE_OK`, order 8).

## C. Pin at S
- `freeze_all.py`: A20 `observed_at` / `declared_pin` → S.
- `pin_manifest.json`: A20 `declared` / `full` / provenance / reproduction → S.
- `tests/test_policy_engine.py`: `BASE_COMMIT` → S (third A20-pin witness the named
  tests exposed; not another generator's pin).

No other pin touched; no `918575ed1` remains under `forensics/tools/`.
Strict guard `pin_resolvability.py --strict`: `rc=0`; `resolved=10 missing=0 drift=0
manifest_problems=0`; A20 present/present/ancestor=yes.

## D. Named tests (six modules; no discovery)
`Ran 100` → **99 pass, 1 fail**. Baseline at unmodified S (detached worktree): `Ran 100`
→ 3 fails, all A20 staleness (`test_two_processes_are_byte_identical`,
`test_the_producer_reproduces_the_committed_bytes`,
`test_the_committed_decision_matches_a_live_evaluation`) — all three now pass.
Remaining failure: `test_freeze_order.RealRegistry.test_exemptions_are_live`, stale
`a21/{RECONSTRUCTION,SUMMARY}.json → a20/DECISION.json` — S's DECISION was `8357c448…`
(= A21's `decisionDigest`); the re-emit changed it, so the edge returns only when A21
is re-emitted. Expected; not a defect, and not fixed by editing the exemption.

## E. Next command — A21 alone is blocked
Intended: `--reemit --identity <commit containing this change> --only A21`.
A21 requires `--source-commit == DECISION.candidate.commit` (= S), but the snapshot at S
and at the post-commit identity both carry the previous DECISION: probe at S →
`a21: --source-commit 5d7be7a6e… is not the decision candidate 918575ed1…` (`rc=1`).
Same-pass `--only A20,A21` is refused (`A21 depends on A20`, `rc=2`). A21 from the
working tree is deterministic (two identical runs) and binds `decisionDigest=f55cab10…`,
but bypasses the snapshot driver. The A20→A21 overlay in one pass is the sound
mechanics; the driver's blanket same-pass refusal must be resolved before A21 lands.
