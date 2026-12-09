# CURL closure court — 2026-12-08 (P4)

**Task:** `DS-SAFECOMPAT-CURL` single step. Run `consumer_closure.py` at the
on-disk libssl/libcrypto pair and record a court at that identity. This is **not**
a `SAFE_COMPATIBLE` graduation and **not** a curl execution.

**Identity of this run**

- Branch `staging`, HEAD `ef0e59e01972c52c3a1a9db3799b59df21eb66c8` (`ef0e59e01`).
  The build-relevant candidate is `6ec302378`; HEAD is docs/evidence-only
  relative to it (no `src/`, `Cargo.toml`, `Cargo.lock` or `build.rs` change).
- Tool: `forensics/tools/consumer_closure.py`, sha256
  `6631fb1149f1d8c1c96592380d0ea9a55a1c8c050a944fd2b1267f7d14a9ae09`.
- Inventory: `forensics/memory-safety/campaign/safe-c33/atlas-refresh/v1-candidate-freeze.json`
  (V1 freeze, sha256 `9609380f…0ad5c2a`), whose admitted install prefix is
  `artifacts/phase2/install`.

## A. Requirement and what a closure result can and cannot establish

A closure result, when `ACCEPTED`, establishes **at the exact identity of the
artefact and its resolved DSOs**: (1) the loader's observed resolution of every
`DT_NEEDED` OpenSSL soname, by SHA-256; (2) a static reachable-call graph that is
an upper bound at linked-function granularity; (3) that every reachable
production unsafe operation is adjudicated `DISCHARGED` / `BLOCKED` / `UNKNOWN`
with named evidence; and (4) that it refuses on a stale hash, a dangling edge, a
missing boundary receipt or an `UNKNOWN` applicable dependency.

It does **not** establish: memory safety; constant-time behaviour; cryptographic
correctness; that a receipt was re-audited (`DISCHARGED` only means an existing
receipt covers the exact site); that unobserved paths are unreachable (inlining
is not represented); or any `SAFE_COMPATIBLE` status on its own. A `REFUSED`
result establishes only that the named refusal fired — nothing about the graph.

## B. The on-disk pair and its identity (do not assume)

`artifacts/phase2/install/lib` holds the **committed install pair**:

| file | sha256 | bytes |
|---|---|---|
| `libssl.so.3` | `2db69850673ce0e36324db04ab3a323024147f28b654a68fab17ea892e51ff43` | 17,065,872 |
| `libcrypto.so.3` | `0ba5490f8e1a2d7b070714efd614b21fb7682a67f6e3a792091a3f37c2d7f3a9` | 17,352,848 |

This is **not** the tracked split artifact. The tracked split `libssl` is
`artifacts/split/libssl.so.3` = `3dbc6e457d6ec10fde8e097f871583522a89543e91d864ef27191d1b2b74211a`
(6,999,760 B), whose *gate partner* is the same install `libcrypto.so.3`
(`0ba5490f`). Two facts separate them:

- The install `libssl` (`2db69850`) imports **0** symbols defined by the
  libcrypto DSO — it embeds crypto (the "libssl embedded copy" whole-archive gap
  already recorded in the ledger).
- The split `libssl` (`3dbc6e45`) imports **334** symbols defined by the
  libcrypto DSO — it genuinely links the DSO.

Neither libssl matches the V1-freeze inventory, which records `libssl` =
`e0c9ba33…` and `libcrypto` = `b56ac6bf…` for this install prefix. So the
on-disk pair corresponds to **neither** the V1-freeze candidate **nor** the
tracked split artifact: it is a later committed install pair, and the split
libssl is a distinct 7 MB build.

## C. Runs, exit codes and results

All runs use `--install artifacts/phase2/install` and `--skip-graph-on-refusal`
(the tool's documented negative-control / recording path, which stops after
identity/import refusals and records the refusal as the control result).

1. Documented family-curl CLI against the historical curl artifact
   (`court/tmp/curl-049/…/libcurl.so.4.8.0`): **refused `artifact not found`,
   exit 1**. No curl 8.22.0 consumer artifact exists in this venue.

2. Pair probe, install pair — artefact `artifacts/phase2/install/lib/libssl.so.3`
   (`2db69850`), resolves `libcrypto.so.3` → `0ba5490f`:
   - `STALE_HASH`: resolved `0ba5490f…` but the inventory records `b56ac6bf…`.
   - `DANGLING_EDGE`: the artefact imports no symbol defined by a resolved
     candidate OpenSSL DSO (embedded-crypto consequence).
   - `verdict = REFUSED`, `safe_compatible = false`, **exit 1**.

3. Pair probe, tracked split pair — artefact `artifacts/split/libssl.so.3`
   (`3dbc6e45`), resolves `libcrypto.so.3` → `0ba5490f`:
   - `STALE_HASH`: resolved `0ba5490f…` but the inventory records `b56ac6bf…`.
   - `verdict = REFUSED`, `safe_compatible = false`, **exit 1**.

The refusal is the court result. The pair is not the inventory's expected
candidate, so the closure refuses; no substitution of the pair was made.

## D. Non-claims

This document does **not** claim `SAFE_COMPATIBLE`, a consumer closure, any
discharged obligation, a safety or constant-time result, or curl execution. The
pair probes are identity/loader controls, not consumer closures; the exact curl
artefact is absent. The tool's own `--self-test` is **not green at HEAD** (see
the receipt): the closure instrument is not fully validated here.

## E. Named tests

- `forensics.tools.tests.test_absent_tool_not_run.ConsumerClosureAbsentTool`:
  **3/3 OK** (exit 0).
- `forensics.tools.tests.test_closure_discipline`: **34/34 OK** (exit 0).
- `consumer_closure.py --self-test`: **FAILED**, exit 1 — `StopIteration` in
  `_e7abi_self_test` (pre-existing instrument fixture/pin condition at HEAD,
  consistent with the earlier recorded self-test non-green; not caused here).

## F. Ledger

`docs/TODO-LEDGER.json` `DS-SAFECOMPAT-CURL`: `evidence` and `next` updated to
record this court. `status` remains **`OPEN`** (not `DONE`).
