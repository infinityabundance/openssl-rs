# CT gate re-execution — PASS (2026-12-10)

A single observed re-execution of the constant-time artefact gate at the `staging`
candidate, recorded from the CI run rather than inferred. Scope: **libcrypto only**,
the 13 listed entry points. This is **not** a whole-library constant-time proof
(`AGENTS.md` §5, §8, §11).

## A. Run and retained artifact

| field | value |
|---|---|
| workflow | `.github/workflows/ct-gate.yml` |
| run id | **48443652472** |
| ref / commit | `staging` / **`819256257`** |
| conclusion | **success** |
| gate line | `ct release gate: PASS (exit 0)` |
| retained artifact | **16354012014** — subject + canary DSOs + `report.json` |

## B. Subject identity

The gate measured libcrypto

```
147b7b72276c308523ae693d1ddedd58c3fbf427889db03f65a3500c76e497b4
```

built by `forensics/tools/build_phase2.sh`. This digest is the exact v0.0.65
published `libcrypto` digest, and the artifact is **byte-identical to the published
release asset** (equal SHA-256, not merely the same version). The re-execution
therefore binds the CT result to the published bytes, closing the earlier
`NOT_RECONSTRUCTIBLE_AT_HEAD` gap on the executable side.

## C. Matrix result and controls

All **13/13** required entries PASS:

| # | required entry | result |
|---|---|---|
| 1 | `bn-modexp` | PASS |
| 2 | `rsa-crt` | PASS |
| 3 | `rsa-crt-exp` | PASS |
| 4 | `rsa-crt-primes` | PASS |
| 5 | `rsa-crt-dec` | PASS |
| 6 | `rsa-crt-blind` | PASS |
| 7 | `rsa-crt-dec-blind` | PASS |
| 8 | `rsa-noncrt` | PASS |
| 9 | `rsa-noncrt-blind` | PASS |
| 10 | `ecdsa-sign` | PASS |
| 11 | `mlkem-decap-512` | PASS |
| 12 | `mlkem-decap-768` | PASS |
| 13 | `mlkem-decap-1024` | PASS |

Controls behaved as their expected outcome (the leaky controls fire; the
non-leaking / no-false-positive controls stay quiet):

| control | observed | expected role |
|---|---|---|
| `cmpcmp` | PASS | constant-time comparison stays unflagged |
| `cmpnaive` | FIRED | naive comparison is detected |
| `length-taint` | PASS | no length-taint leak |
| `recomb` | SILENT | recombination control stays silent |
| `control-canary-B` | FIRED | known-leaking canary is detected |

## D. Witness table

- The canary witness table was extended by **3** entries (key `4314c3ae…`) using
  `forensics/tools/ct_witness_record.py`. These are control/canary bindings, not a
  claim that the subject leaks.
- The subject's **39** witnesses reproduced exactly — no removal and no movement
  against the prior binding.

## E. Venue and workflow change

- The gate ran **inside the court**. `valgrind` was installed into the *running base
  court* at run time; there is no pinned tools image on this path.
- Workflow change recorded: `valgrind` is installed in the base court, and the
  pinned `linux-perf` / timing-tools image is **no longer on the CT path**. The CT
  matrix needs only the court, `valgrind` plus its headers, `cc` and `ldd` — not
  perf, dudect or BINSEC (`.github/workflows/ct-gate.yml` header and the
  "Install valgrind into the running base court" step).

## F. Non-claims

- This is a **scoped libcrypto constant-time result**: 13 entry points, one Linux
  x86-64 runner, one release build profile, valgrind-based measurement. It is **not**
  a whole-library proof of constant time, not a memory-safety result, and not a
  `SAFE_COMPATIBLE` claim.
- A green gate is not a proof of constant-time behaviour under optimisation
  (`AGENTS.md` §5, §11); it records observed behaviour at this exact candidate.
- It does not re-execute the earlier retained record `2029c25a…`; it is a new
  observation at `819256257`.

## NOT_RUN (relative to this receipt)

- No local Rust build, `fmt`/`clippy`/test, court or gate execution was performed by
  this documentation subagent; the receipt records the external CI run above.
- No whole-library CT scan, no split-libssl CT run, and no safety or compatibility
  adjudication.
