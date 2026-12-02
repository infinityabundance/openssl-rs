# CAMPAIGN-B — compact verification entry point

Status: **deterministic, code-free reproduction only**. `forensics/campaign-verify.py`
runs the checks the A/B/C/D/E campaigns already provide and reports a stage table.
It runs no build, no test compile and no `src/` change. Build-dependent stages are
reported `NOT_RUN` with a reason — never as `PASS` (AGENTS.md §3, §24.4).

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
| 7 | `candidate-build-identity` | NOT_RUN | §24.4 memory floor: `available` cannot meet `cap + 12 GiB`; no build admissible |
| 8 | `standard-test-vectors` | NOT_RUN | requires a built candidate for Wycheproof/ACVP replay |
| 9 | `downstream-execution` | NOT_RUN | requires a built candidate + runtime (openssh/curl) |
| 10 | `final-adjudication` | summary | N RUN passed, M NOT_RUN (named); `PASS` only if every RUN stage passed |

Rules enforced by the tool:

- **NOT_RUN is never PASS.** Each `NOT_RUN` stage carries its reason; the final
  summary counts it separately.
- **Exit 0 iff every RUN stage passed.** A `NOT_RUN` does *not* cause a nonzero
  exit; a `FAIL` among the run stages does.
- `--claim <id>` runs a single stage id (default: all). Unknown ids exit 2.
- `--inject-failure` forces stage 2 to `FAIL`, proving the entry point can report
  failure rather than a green banner over a broken stage.

## 3. JSON schema

```json
{
  "result": "PASS",
  "stages": [
    {"id": "research-source-identity", "status": "PASS", "reason": "total=16 fetched=5 blocked=2 verified=8 partial=1"},
    {"id": "candidate-build-identity", "status": "NOT_RUN", "reason": "AGENTS.md 24.4 memory floor: ..."},
    {"id": "final-adjudication", "status": "PASS", "reason": "6 RUN passed, 3 NOT_RUN (...)"}
  ]
}
```

## 4. Observed runs

| capture | command | exit | result |
|---|---|---|---|
| `docs/CAMPAIGN-B/campaign-verify.log` | `--json` | 0 | `result: PASS`; 6 RUN PASS, 3 NOT_RUN |
| `docs/CAMPAIGN-B/campaign-verify-human.log` | (default) | 0 | `RESULT: PASS (6 run, 3 not-run)` |
| `docs/CAMPAIGN-B/campaign-verify-negative.log` | `--inject-failure` | 1 | `RESULT: FAIL`; `assumption-dependency-validation` FAIL; final-adjudication FAIL |

The three `NOT_RUN` stages and their reason, verbatim:

- `candidate-build-identity` — *AGENTS.md 24.4 memory floor: available cannot meet cap + 12 GiB headroom, so no build is admissible and no candidate build identity can be established.*
- `standard-test-vectors` — *requires a built candidate for Wycheproof/ACVP replay; AGENTS.md 24.4 memory floor: …*
- `downstream-execution` — *requires a built candidate + runtime (openssh/curl); AGENTS.md 24.4 memory floor: …*

The negative control confirms the banner is not unconditional: with one stage
forced to fail, `result` is `FAIL` and the failing stage is named.

## 5. What this does and does not establish

- **Does:** a single command reproduces the deterministic, code-free evidence and
  states honestly which stages did not run and why.
- **Does not:** establish any build, test, vector, timing, downstream or
  cryptographic result. Stages 7–9 remain `NOT_RUN` until a measured build window
  exists (§6.1, §24.4). A green human run is *not* a safety or compatibility
  certificate (§7, §8).
- The six RUN stages are compatibility/structural checks over campaign artefacts;
  they are distinct from the safety and cryptography axes and do not substitute
  for them.
