# CAMPAIGN-B — compact verification entry point

Status: **deterministic, code-free reproduction only**. `forensics/campaign-verify.py`
runs the checks the A/B/C/D/E campaigns already provide and reports a stage table.
It runs no Rust build, no test compile and no `src/` change (it does execute the
stdlib-only Python reference-model suites as subprocesses). Build-dependent stages
are reported `NOT_RUN` with a reason — never as `PASS` (AGENTS.md §3, §24.4).

## 1. Command

```
python3 forensics/campaign-verify.py            # human-readable stage table
python3 forensics/campaign-verify.py --json     # machine-readable {result, stages:[...]}
python3 forensics/campaign-verify.py --claim docs-consistency
python3 forensics/campaign-verify.py --inject-failure   # negative control
```

The repository root is computed from the script's own location
(`forensics/campaign-verify.py` → two levels up), so it does not depend on the
invoking cwd.

## 2. Stages

| # | id | status | what it does |
|---|---|---|---|
| 1 | `research-source-identity` | RUN | reads `docs/CAMPAIGN-A/sources.json`; reports fetched / blocked / verified / partial counts |
| 2 | `assumption-dependency-validation` | RUN | runs `docs/CAMPAIGN-B/validate.py` |
| 3 | `assumption-graph-source-binding` | RUN | runs `forensics/tools/graph_source_bind.py` |
| 4 | `cbom-export-check` | RUN | runs `forensics/tools/cbom_check.py` on the committed BOM |
| 5 | `incident-rehearsal` | RUN | runs `docs/CAMPAIGN-E/rehearse.py --all`; asserts the canary is `AFFECTED: 0` with `EVIDENCE_CROSSCHECK: MATCH` |
| 6 | `docs-consistency` | RUN | runs `forensics/tools/docs_consistency.py` (which now also runs the source-bind check) |
| 7 | `reference-mlkem` | RUN | runs `python3 -m unittest forensics.reference.test_mlkem_ref`; independent FIPS 203 ML-KEM core-arithmetic spec model + zeta/NTT/Compress constant identity (mutation-sensitive) |
| 8 | `reference-mldsa` | RUN | runs `python3 -m unittest forensics.reference.test_mldsa_ref`; independent FIPS 204 ML-DSA core-arithmetic spec model + Montgomery zeta constant identity (mutation-sensitive) |
| 9 | `reference-slhdsa` | RUN | runs `python3 -m unittest forensics.reference.test_slhdsa_ref`; independent FIPS 205 SLH-DSA ADRS layout + parameter geometry identity (mutation-sensitive) |
| 10 | `candidate-build-identity` | NOT_RUN | §24.4 memory floor: `available` cannot meet `cap + 12 GiB`; no build admissible |
| 11 | `standard-test-vectors` | NOT_RUN | requires a built candidate for Wycheproof/ACVP replay |
| 12 | `downstream-execution` | NOT_RUN | requires a built candidate + runtime (openssh/curl) |
| 13 | `final-adjudication` | summary | N RUN passed, M NOT_RUN (named); `PASS` only if every RUN stage passed |

Rules enforced by the tool:

- **NOT_RUN is never PASS.** Each `NOT_RUN` stage carries its reason; the final
  summary counts it separately.
- **Exit 0 iff every RUN stage passed.** A `NOT_RUN` does *not* cause a nonzero
  exit; a `FAIL` among the run stages does.
- `--claim <id>` runs a single stage id (default: all). Unknown ids exit 2.
- `--inject-failure` forces stage 2 to `FAIL`, proving the entry point can report
  failure rather than a green banner over a broken stage.

### 2.1 Reference-model stages (7–9)

These stages invoke the three independent, stdlib-only reference suites as
subprocesses (each PASS iff the suite exits 0). Each suite is **mutation-sensitive**:
it derives the expected constants/geometry from first principles and asserts the
committed Rust value/table equals the independent generation, with an in-memory
mutation control that must fire when the value is corrupted.

- `reference-mlkem` — FIPS 203 ML-KEM: `q=3329`, `n=256`, `zeta=17` (exact order
  256), the forward/inverse/mod-root zeta tables, NTT↔invNTT round-trip, and the
  Compress/Decompress constants. Establishes **spec-model + constant identity**
  (the Rust zeta tables equal the independent generation).
- `reference-mldsa` — FIPS 204 ML-DSA: `q=8380417`, `zeta=1753` (exact order 512),
  Montgomery reduction (`QINV`, `Q_NEG_INV`), and power2round/decompose/hint
  wiring. Establishes **spec-model + Montgomery-zeta constant identity** for the
  Rust `src/ml_dsa/tables.rs` entry.
- `reference-slhdsa` — FIPS 205 SLH-DSA: the 32-byte ADRS layout and type-clearing
  semantics (domain isolation), plus the `len1`/`len2`/FORS/hypertree geometry
  across all 12 parameter sets and the declared `pk_len`/`sig_len`. Establishes
  **spec-model + geometry identity**.

**Non-claim.** These stages establish properties of the reference *model* and its
identity with committed constants/geometry. They do **not** validate Rust
behaviour: they do not prove the Rust arithmetic correct, do not prove
constant-time execution, and do not run a Rust↔model behavioural differential
(that remains build-gated, `NOT_RUN` under §24.4).

## 3. JSON schema

```json
{
  "result": "PASS",
  "stages": [
    {"id": "research-source-identity", "status": "PASS", "reason": "total=16 fetched=5 blocked=2 verified=8 partial=1"},
    {"id": "docs-consistency", "status": "PASS", "reason": "docs_consistency exit 0: ..."},
    {"id": "reference-mlkem", "status": "PASS", "reason": "forensics.reference.test_mlkem_ref exit 0: Ran 13 tests ... OK"},
    {"id": "reference-mldsa", "status": "PASS", "reason": "forensics.reference.test_mldsa_ref exit 0: Ran 11 tests ... OK"},
    {"id": "reference-slhdsa", "status": "PASS", "reason": "forensics.reference.test_slhdsa_ref exit 0: Ran 12 tests ... OK"},
    {"id": "candidate-build-identity", "status": "NOT_RUN", "reason": "AGENTS.md 24.4 memory floor: ..."},
    {"id": "final-adjudication", "status": "PASS", "reason": "9 RUN passed, 3 NOT_RUN (...)"}
  ]
}
```

## 4. Observed runs

| capture | command | exit | result |
|---|---|---|---|
| `docs/CAMPAIGN-B/campaign-verify.log` | `--json` | 0 | `result: PASS`; 9 RUN PASS, 3 NOT_RUN |
| `docs/CAMPAIGN-B/campaign-verify-human.log` | (default) | 0 | `RESULT: PASS (9 run, 3 not-run)` |
| `docs/CAMPAIGN-B/campaign-verify-negative.log` | `--inject-failure` | 1 | `RESULT: FAIL`; `assumption-dependency-validation` FAIL; final-adjudication FAIL |

The three `NOT_RUN` stages and their reason, verbatim:

- `candidate-build-identity` — *AGENTS.md 24.4 memory floor: available cannot meet cap + 12 GiB headroom, so no build is admissible and no candidate build identity can be established.*
- `standard-test-vectors` — *requires a built candidate for Wycheproof/ACVP replay; AGENTS.md 24.4 memory floor: …*
- `downstream-execution` — *requires a built candidate + runtime (openssh/curl); AGENTS.md 24.4 memory floor: …*

The negative control confirms the banner is not unconditional: with one stage
forced to fail, `result` is `FAIL` and the failing stage is named.

## 5. What this does and does not establish

- **Does:** a single command reproduces the deterministic, code-free evidence and
  states honestly which stages did not run and why. The three reference stages
  additionally confirm that the independent FIPS 203/204/205 models agree with the
  committed constants and geometry (mutation-sensitive), establishing spec-model
  identity for the model.
- **Does not:** establish any build, Rust-behaviour, test-vector, timing, downstream
  or cryptographic result. The reference stages do not validate the Rust
  implementation, constant-time behaviour, or a Rust↔model differential. Stages
  10–12 remain `NOT_RUN` until a measured build window exists (§6.1, §24.4). A
  green human run is *not* a safety or compatibility certificate (§7, §8).
- The nine RUN stages split into compatibility/structural checks over campaign
  artefacts (stages 1–6) and model-identity checks over the reference suites
  (stages 7–9); both are distinct from the safety and cryptography axes and do
  not substitute for them.
