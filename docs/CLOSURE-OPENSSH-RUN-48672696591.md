# OpenSSH consumer-closure run `48672696591` — REFUSED

Status: **REFUSED — a valid outcome, not a pass.** This document records what the
run measured and, deliberately, what it does not establish. It adds no
`SAFE_COMPATIBLE` claim and discharges no obligation by being written.

- Date recorded: 2026-12-10.
- Repository branch at recording: `staging`, HEAD `3a14163a8`.
- Run: `48672696591` (split-build, `closure=true`), `headSha` `72daca73d`,
  wall time ~76 min (23:34Z–00:59Z).
- Job result: **green**; the closure step exited **1 with a receipt**. A green
  job here means the step ran to completion and its refusal was recorded, not
  that the consumer is safe.

## 1. Identity

| field | value |
|---|---|
| source candidate `S` | `72daca73d` |
| libcrypto | `3a8033368e13f9663ef382436fb083ecd2552b3f3338225e1143f496a3b3927b` |
| libssl | `null` at this run — **fixed afterwards** |
| analysed consumer | OpenSSH `ssh`, sha256 `f947630add26c5acbf4281cbd524c02412434bba42611eaceb2dc58ae7eaa191` |
| run artifact | `consumer-closure-48672696591` |
| contract-supplying commit | `3a14163a8` (current `staging` HEAD) |

The missing libssl digest is an identity defect in this run's receipt. The
producer at `3a14163a8` now records both libraries' digests; the confirmation run
below is the first run expected to carry both.

## 2. Verdict

| field | value |
|---|---|
| verdict | `REFUSED` |
| `safe_compatible` | `false` |
| refusal code | `BLOCKED_OBLIGATIONS` |
| reachable production obligations | **9 total** |
| `DISCHARGED` | **7** |
| `BLOCKED` | **2** |
| `UNKNOWN` | **0** |

Census: **59** v1 production operations, **320** v1 uncontracted operations,
**0** stale-discharge rejections.

### 2.1 The 9 reachable obligations

The 7 `DISCHARGED` row identifiers are recorded in the uploaded
`openssh-closure.json`; they are **not itemised in this receipt** and are not
reproduced here rather than risk transcribing them wrongly.

| obligation | state | reason |
|---|---|---|
| `src/bn/mont.rs::bn_mod_exp_mont_impl_store` | `BLOCKED` | block-level `SAFETY:` present but no `# Safety` fn contract |
| `src/rsa/ossl.rs::rsa_setup_blinding_with_mont` | `BLOCKED` | block-level `SAFETY:` present but no `# Safety` fn contract |
| 7 others (see `openssh-closure.json`) | `DISCHARGED` | — |

Both blocked rows are the same defect class: the unsafe work has a block-level
`SAFETY:` comment, but the enclosing function carries no `# Safety` contract, so
the caller obligation is not stated where a caller can see it.

**Remedy supplied at `3a14163a8`:** both functions now carry `# Safety`
contracts. The census's own `contract_check` reports `contracted=True` for both.
That commit also made the producer record both library digests (libcrypto and
libssl), which is why `libssl` is no longer expected to be `null` in the next
receipt. Supplying the contracts is a source fix; it is **not** a re-run result.

## 3. Memory result

The `_section_bytes` `MemoryError` that killed run `48648016617` **did not
recur** after the bounded-memory fix.

| quantity | value |
|---|---|
| `MemoryError` in log | none |
| cgroup `memory.max` | 10 GiB |
| `RLIMIT_DATA` | 4 GiB |
| cgroup `oom` | 0 |
| cgroup `oom_kill` | 0 |

A clean memory result at this cap is evidence that the workload fits this
configuration. It is not evidence about an uncapped or differently shaped run.

## 4. Artifact retention

| artifact | size | note |
|---|---|---|
| `consumer-closure-48672696591` | workflow artifact | retained; not committed evidence |
| `openssh-closure.json` | 6.1 MB | closure receipt (obligations, refusals, census references) |
| `v1-candidate-freeze.json` | 13.7 MB | compiler-backed v1 census |
| `ssh` | 981 KB; sha256 `f947630add26c5acbf4281cbd524c02412434bba42611eaceb2dc58ae7eaa191` | the analysed consumer binary |
| `edge-records.f947630add26c5ac.jsonl` | 1.43 GB; 50,330 records | edge provenance |

The artifact is retained by the workflow, not by this repository. Anything this
document says about its contents should be re-read from the artifact before it is
cited as current.

## 5. Schema clarification: `consumer-closure/v2` and FRC-5/FRC-6

`consumer-closure/v2` **carries no FRC-5 or FRC-6 fields.** Those counts belong
to the formal-refinement certification, not to a consumer-closure output. A
consumer-closure receipt records reachable production obligations, the refusal
codes, the census it read, and its edge provenance; it does not report
`FRC-5`/`FRC-6` dispositions.

Earlier text that placed `FRC-5 0/99 …` / `FRC-6 187 NO_PATH …` beside a
`closure-ssh-*` receipt in one breath was blending two evidence axes. Where such
a listing is read, it should be split:

- **consumer-closure** — obligations (here 9: 7 `DISCHARGED`, 2 `BLOCKED`, 0
  `UNKNOWN`) and the `BLOCKED_OBLIGATIONS` refusal; and
- **formal-refinement certification** — `FRC-5` call-site and `FRC-6` reachability
  counts, which are produced by different instruments at their own identities.

`docs/FRC-TODO.md` is the FRC queue and was checked: it does not claim the
consumer closure emits `FRC-5`/`FRC-6` counts. The blended listings were in the
ledger rows, which now carry this split explicitly.

## 6. Honest residual

| residual | value |
|---|---|
| `E7-bs` witnesses present | 6 |
| `E7-sf` witnesses present | 5 |
| indirect sites | 50,330 |
| — of which `UNRESOLVED` disposition | 3,137 |

The unresolved indirect sites are a real residual of this run. They are not
counted as discharged and they do not disappear because the obstruction was
recorded.

## 7. What this does not establish

- **Not `SAFE_COMPATIBLE`.** The verdict is `REFUSED`; 2 obligations remain
  `BLOCKED` at the analysed identity.
- **One consumer.** This is OpenSSH only. curl and the other consumer families
  are untouched by this run.
- **Census at that identity.** The 59/320/0 census and the 9-obligation result
  are bound to source `72daca73d` and the recorded DSOs. They are not a census at
  `3a14163a8` or at any other candidate.
- **Confirmation run pending.** Run `48688359679` at `3a14163a8` is in flight;
  its result is **not yet known**. Until it completes, the two contracts supplied
  at `3a14163a8` are source corrections with `contract_check` evidence only, not
  a closure result.
- **Artifact retention is not committed evidence.** The receipt and edge records
  live in the workflow artifact, not in this repository.
- **No independent review.** This is a run record, not an independent
  adjudication, and no independence is claimed.
