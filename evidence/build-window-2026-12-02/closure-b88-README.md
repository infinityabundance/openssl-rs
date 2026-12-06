# OpenSSH 9.9p1 closure re-derivation — b88 (2026-12-03)

Branch `staging`, source HEAD `9e5b7df634b8bc76facfaa19e0a3ceffc93ad7b4`.
No commit or push was made. No `src/` file was modified (`git diff 9e5b7df63 -- src`
is empty). No drift-allowance flag was used.

The PR callback gate failed with `SOURCE_CHANGED` because the ML-DSA observer
commit changed `src/` after the b87 closure was bound to `71d7ee730`. The closure
is re-derived here at the current head so the gate can pass honestly.

## 1. Artifact

| | value |
|---|---|
| path | `court/tmp/openssh-closure/client-b86/openssh-9.9p1/ssh` |
| sha256 | `c7fe11e19137dc1f17670c72867c54477fa36ac538e44524840305d94f165032` |

Present on disk and matches the recorded b86/b87 identity; **no rebuild was
performed** (network not used).

## 2. Census at HEAD

Command (the b87/v1n/v1r recipe, with `-W unsafe_code`; without it the census is
empty):

```
cargo clippy --lib --tests --message-format=json -- \
  --cap-lints warn -W unsafe_code \
  -W clippy::undocumented_unsafe_blocks -W clippy::missing_safety_doc
```

Run in the canonical 4 GiB court (`CARGO_BUILD_JOBS=4`), exit 0.

- clippy JSONL: `court/freeze-b88/clippy-b88.jsonl` — 141,707 lines,
  281,681,240 B, sha256 `8c96d4890b57ef917bb7144cb7eb0e1eb0bf2e9777a3bb8391380110cd02ca9b`
  (**not committed**: >100 MB, inside git-ignored `court/`)
- census: `court/freeze-b88/census-b88.json` — sha256
  `b9d9188013dc3e8f27a70cb3a1d9e081148b6b69c0dceb2fc21d73b969a75efd`
- source head `9e5b7df63`; files 900; compiler sites 62,250 (b87: 62,251);
  lexical ops 73,962 (b87: 73,963); production blockers 6; total blockers 255;
  `classification_change_count: 0`

Census log: `closure-b88-census.txt`.

## 3. Consumer closure

```
consumer_closure.py --family openssh \
  --artifact court/tmp/openssh-closure/client-b86/openssh-9.9p1/ssh \
  --install artifacts/phase2/install \
  --inventory court/freeze-b88/census-b88.json \
  --workdir court/tmp/closure-b88-ssh \
  --carry-forward-closure evidence/closure-ssh-b85c.json \
  --output evidence/closure-ssh-b88.json --summary
```

Carry-forward was **required**: the b87 receipt records
`carry_forward.receipt = evidence/closure-ssh-b85c.json` and
`selection = explicit --carry-forward-closure`. An unqualified run would silently
drop the queue.

Result `evidence/closure-ssh-b88.json` — sha256
`e0f3e21433336604b133b79aac9485eacf5d27c80752cbf4d50bbe554fc87486`

- `source_identity.repository_head` / `inventory_source_head` = `9e5b7df63`
- `source_identity.tracked_tree_dirty` = false
- artifact `c7fe11e1…5032`; 645 reachable files; 288 production obligations
- 247 DISCHARGED / 41 BLOCKED / 0 UNKNOWN (identical to b87)
- carry-forward from b85c: 290 previous, 281 carried, 2 removed (documented
  stable-identity loss), 0 stale-discharge rejections
- verdict `REFUSED` on `BLOCKED_OBLIGATIONS` (b87 was also `REFUSED`)

Summary log: `closure-b88-consumer.txt` (**reconstructed** from the receipt —
the original `--summary` stdout was lost when the foreground client timed out
and closed the pipe; the analysis completed and wrote the receipt).

## 4. Callback gate

```
callback_enumeration_gate.py --root /work \
  --closure evidence/closure-ssh-b88.json --out-dir court/freeze-b88/callback-gate
```

- `pass: true`, `exit_code: 0`
- `source_drift`: `SOURCE_UNCHANGED`, base `9e5b7df63`, git exit 0
- `missing_entry_count: 0`, `enrolment_count: 0`, `unresolved_count: 0`
- classifications: `REACHABLE_BOUND=109`, `PROVEN_EXCLUDED=0`, `UNRESOLVED=0`
- manifest sha256 `cbda0cbb1d6ece3e15df301a4687ebebd27479598fc61b06c6e6be416badc540`
- report sha256 `7be4132ce3be17f92c453b0ed0972632a1ce997bc90e2af86f87eeb322b24bce`

Gate log: `closure-b88-gate.txt`. `CAMPAIGN-STATUS.json`
`current_applied_state.closure_receipts[0]` now names
`evidence/closure-ssh-b88.json`; `closure_receipts_note` corrected to describe
the b88 ssh + b86 sshd mix.

## 5. Memory (AGENTS §6.1 / §24) — recorded deviation

The b87 run historically failed at the canonical 4 GiB court with a Python
`MemoryError` at `consumer_closure.py:1183` (allocation refusal, `oom=0`).

This run repeated that shape at 8 GiB and then required 12 GiB:

| attempt | cgroup cap | RLIMIT_DATA | outcome | cgroup memory.peak | oom/oom_kill |
|---|---|---|---|---|---|
| b87 historical | 4 GiB | 4 GiB | `MemoryError:1183` | 4,294,967,296 B (cap) | 0 / 0 |
| b88 8 GiB | 8 GiB | 8 GiB | `MemoryError:1183` | 4,539,817,984 B (4.23 GiB) | 0 / 0 |
| b88 12 GiB | 12 GiB | 12 GiB | **completed** | 6,706,483,200 B (6.25 GiB) | 0 / 0 |

The 8 GiB failure was a **virtual** `RLIMIT_DATA` refusal (the resident cgroup
peak was only 4.23 GiB); it is not an OOM and not a §24 incident. Per your
instruction and §6.1's "escalate only after an observed bounded failure", the
cap was raised to 12 GiB (`MEMSWAP=12g`, `DATA=12582912` KiB), matching the
`phase24-freeze-REPAIR` recipe.

Four quantities for the completing 12 GiB run:

- observed process RSS: 5,031,748 kB (~4.80 GiB, last pre-completion poll)
- cgroup `memory.peak`: 6,706,483,200 B (~6.25 GiB)
- cgroup cap: 12,884,901,888 B (12 GiB)
- host reserve: 29 GiB available before, 31 GiB after

The 8 GiB failure is preserved at `closure-b88-consumer-8g-failure.txt`.
Dedicated court `openssl-rs-closure-b88` still running at report time and should
be removed (`OPENSSL_RS_COURT_NAME=openssl-rs-closure-b88 docker/openssl-rs-court.sh down`).

## 6. Residuals (not resolved here)

- `closure_receipts[1]` (sshd) remains the b86 receipt; only `ssh` was
  regenerated.
- `court/freeze-b88/census-b88.json` and the clippy JSONL are inside the
  git-ignored `court/` tree; the census must be force-added if the closure's
  inventory is to be committed. The 281 MB clippy JSONL must **not** be
  committed.
- The closure verdict is `REFUSED` (41 BLOCKED); the gate's `pass` is a callback
  criterion, not a `SAFE_COMPATIBLE` claim.
