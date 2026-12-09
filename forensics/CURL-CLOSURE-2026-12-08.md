# CURL closure court receipt — 2026-12-08 (P4)

- Source: branch `staging`, HEAD `ef0e59e01972c52c3a1a9db3799b59df21eb66c8`;
  build-relevant candidate `6ec302378` (HEAD docs/evidence-only); no build run.
- Tool: `consumer_closure.py` sha256 `6631fb11…4a9ae09`.
- Inventory: V1 freeze `v1-candidate-freeze.json` sha256 `9609380f…0ad5c2a`;
  admitted install prefix `artifacts/phase2/install`; expects libssl
  `e0c9ba33…` / libcrypto `b56ac6bf…`.

## Pair identity (on disk)

| file | sha256 | bytes |
|---|---|---|
| `artifacts/phase2/install/lib/libssl.so.3` | `2db69850…e51ff43` | 17,065,872 |
| `artifacts/phase2/install/lib/libcrypto.so.3` | `0ba5490f…c2d7f3a9` | 17,352,848 |
| `artifacts/split/libssl.so.3` (tracked split) | `3dbc6e45…b2b74211a` | 6,999,760 |

The committed install pair is NOT the tracked split artifact: install libssl
`2db69850` embeds crypto (0 libcrypto imports), split libssl `3dbc6e45` links it
(334 imports). Libcrypto `0ba5490f` is shared (install copy = split gate
partner). Neither libssl is the V1-freeze `e0c9ba33`.

## Result

- Documented curl CLI (historical `libcurl.so.4.8.0`): `artifact not found`, exit 1.
- Install pair probe (`--artifact …/libssl.so.3`, resolves libcrypto `0ba5490f`):
  `STALE_HASH` (0ba5490f vs inventory b56ac6bf) + `DANGLING_EDGE` (embedded
  crypto); verdict `REFUSED`, `safe_compatible=false`, exit 1.
- Split pair probe (`--artifact artifacts/split/libssl.so.3`): `STALE_HASH`
  (0ba5490f vs b56ac6bf); verdict `REFUSED`, `safe_compatible=false`, exit 1.

The pair is not the inventory's expected candidate; the closure refuses, no substitution.

## Tests

- `test_absent_tool_not_run.ConsumerClosureAbsentTool`: 3/3 OK.
- `test_closure_discipline`: 34/34 OK.
- `consumer_closure.py --self-test`: FAILED (exit 1); `StopIteration` in `_e7abi_self_test` (pre-existing at HEAD, not caused here).

## Non-claims

Not `SAFE_COMPATIBLE`; no consumer closure; no obligation discharged; no safety,
constant-time or curl-execution claim; closure instrument self-test not green.

## Ledger

`DS-SAFECOMPAT-CURL` evidence/next updated; status stays OPEN (not DONE).

Evidence: `docs/CURL-CLOSURE-2026-12-08.md`.
