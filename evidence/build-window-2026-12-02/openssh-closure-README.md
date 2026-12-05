# OpenSSH 9.9p1 closure re-derivation — 2026-12-02

Branch `integrate/pq-repairs`. No commit or push was made. No `src/` file was
modified. No drift-allowance flag was used.

## 1. Artifact reproduction

Recipe: `forensics/tools/build_openssh_closure.sh <role-tag>`

| input | value |
|---|---|
| source | `https://cdn.openbsd.org/pub/OpenBSD/OpenSSH/portable/openssh-9.9p1.tar.gz` |
| tarball sha256 | `b343fbcdbff87f15b1986e6e15d6d4fc9a7d36066be6b7fb507087ba8f966c02` (verified by the script) |
| version | OpenSSH 9.9p1 |
| candidate install | `/work/artifacts/phase2/install` (`libcrypto.so.3` `836b3675…`, OpenSSL 3.6.4) |
| build root | `/work/court/tmp/openssh-closure/client-b86` (tag `client-b86`, matching the recorded path) |
| output | `court/tmp/openssh-closure/client-b86/openssh-9.9p1/ssh` |

The tarball was **fetched from inside the court** (network reachable); it was not
present locally beforehand.

| | sha256 |
|---|---|
| recorded (b86 closure) | `c7fe11e19137dc1f17670c72867c54477fa36ac538e44524840305d94f165032` |
| reproduced | `c7fe11e19137dc1f17670c72867c54477fa36ac538e44524840305d94f165032` |

**Match: yes.** Toolchain in the court: gcc 12.2.0, GNU ld 2.40, make 4.3.
The recorded `sshd` hash is *not* reproduced by the `client-b86` tree (the b86
sshd receipt is a separate server-tree artefact); only `ssh` was in scope here.

## 2. Census regeneration

The `commands` field in `court/freeze-b86/census-b86.json` omits `-W unsafe_code`,
but `v1_census.py` parses `unsafe_code` diagnostics and `v1n-candidate-freeze.json`
records that the flag is required (without it the parser sees zero diagnostics).
The command actually used is the one recorded by v1n/v1r:

```
cargo clippy --lib --tests --message-format=json -- \
  --cap-lints warn -W unsafe_code \
  -W clippy::undocumented_unsafe_blocks -W clippy::missing_safety_doc
```

- clippy JSONL: `court/freeze-b87/clippy-b87.jsonl` (141,709 lines; exit 0)
- census: `court/freeze-b87/census-b87.json` (sha256 `b14d77ab…`)
- source head: `71d7ee7305582717fd692c177fc9f6d36d74fadb`
- files 900 (b86: 878), compiler sites 62,251 (b86: 61,693)
- production blockers 6 (b86: 6); total blockers 255 (b86: 222; growth is test-only)

## 3. Consumer closure

```
consumer_closure.py --family openssh \
  --artifact court/tmp/openssh-closure/client-b86/openssh-9.9p1/ssh \
  --install artifacts/phase2/install \
  --inventory court/freeze-b87/census-b87.json \
  --workdir court/tmp/closure-b87-ssh \
  --carry-forward-closure evidence/closure-ssh-b85c.json \
  --output evidence/closure-ssh-b87.json --summary
```

`--carry-forward-closure evidence/closure-ssh-b85c.json` is **required**: the b86
closure records `carry_forward.receipt = evidence/closure-ssh-b85c.json` and
`selection = "explicit --carry-forward-closure"`. The default
`--carry-forward-dir court/inventory` is absent, so an unqualified run silently
drops the queue (7 obligations instead of 288). That no-carry result was
rejected as classification-weakening and is preserved only at
`court/freeze-b87/closure-ssh-b87-nocarry.json`.

Result: `evidence/closure-ssh-b87.json` (sha256 `addcb094…`)
- artifact `c7fe11e1…5032`; inventory source head `71d7ee730…`; tracked tree clean
- 288 reachable production obligations; 247 DISCHARGED / 41 BLOCKED / 0 UNKNOWN
- carry-forward from b85c: 290 previous, 7 already present, 281 carried, 2 removed
  (documented stable-identity loss), 0 stale-discharge rejections
- the 41 BLOCKED (b86: 2) are content-addressed scoped discharges refused because
  their recorded span hashes no longer match the 0.0.54 spans. This is a stricter
  re-adjudication, not a weakened queue.
- verdict `REFUSED` on `BLOCKED_OBLIGATIONS` (b86 was also `REFUSED`).

## 4. Callback gate

```
callback_enumeration_gate.py --root /work \
  --closure evidence/closure-ssh-b87.json --out-dir court/freeze-b87/callback-gate
```

- `pass: true`, `exit_code: 0`
- `source_drift`: `SOURCE_UNCHANGED`, base `71d7ee730…`, git exit 0
- `missing_entry_count: 0`, `enrolment_count: 0`, `unresolved_count: 0`
- reachable classifications: `REACHABLE_BOUND=109`, `UNRESOLVED=0`
- manifest sha256 `f67cde74…`, report sha256 `901cd176…`

`CAMPAIGN-STATUS.json` `current_applied_state.closure_receipts[0]` now names
`evidence/closure-ssh-b87.json` (`[1]` remains `evidence/closure-sshd-b86.json`).

## 5. Memory (AGENTS §6.1 / §24)

The first closure run at the canonical 4 GiB court died with a Python
`MemoryError` at `consumer_closure.py:1183` (`self.summary[f][k] |= …`). The
canonical court read `memory.peak = 4,294,967,296 B`, `oom=0`, `oom_kill=0`:
the failure was an allocation refusal at the cap, not a cgroup OOM. It is not a
§24 incident (no kill, host `available` stayed well above 4 GiB).

Re-run in a dedicated court (`OPENSSL_RS_COURT_NAME=openssl-rs-closure-b87`) after
that observed bounded failure:
- cgroup cap 8 GiB, `RLIMIT_DATA` 8 GiB
- observed peak RSS 5,020,044 kB (~4.79 GiB)
- cgroup `memory.peak` 7,496,060,928 B (~6.98 GiB)
- host `available` ≥ 26 GiB before the run; 29 GiB after
- `oom=0`, `oom_kill=0`; `RLIMIT_DATA` not hit

The dedicated court was removed after the run.

## 6. Residuals (not resolved here)

- `closure_receipts[1]` (sshd) remains the b86 receipt; only the `ssh` closure was
  regenerated.
- `closure_receipts_note` still says "the b86 pair"; it is now mixed (b87 ssh +
  b86 sshd) and should be corrected when the orchestrator commits.
- `court/freeze-b87/census-b87.json` is inside the git-ignored `court/` tree; like
  `court/freeze-b86/census-b86.json`, it must be force-added if the closure's
  inventory is to be committed with the receipt.
- The closure verdict is `REFUSED` (41 BLOCKED); the gate's pass is a callback
  criterion, not a `SAFE_COMPATIBLE` claim.
