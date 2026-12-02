# CAMPAIGN-B — compact verification entry point

Status: **deterministic, code-free reproduction only**. `forensics/campaign-verify.py`
runs the checks the A/B/C/D/E campaigns already provide and reports a stage table.
It runs no Rust build, no test compile and no `src/` change (it does execute the
stdlib-only Python reference-model suites as subprocesses). Build-dependent stages
are reported `NOT_RUN` with a reason — never as `PASS` (AGENTS.md §3, §24.4).

A stage's status is one of `PASS`, `FAIL`, `NOT_RUN`, `BLOCKED`. `BLOCKED` is a
fourth status, distinct from all three: the live build-window precondition cannot
be met, so no heavy command is admissible. A `BLOCKED` stage is **never** counted
as passed and **never** makes the exit code nonzero; it is displayed separately.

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
| 10 | `reference-primitive-constants` | RUN | runs `python3 -m unittest forensics.reference.test_primitive_constants`; independent derivation of the SHA-2/SHA-3/AES primitive constants + table identity (mutation-sensitive) |
| 11 | `reference-ec-constants` | RUN | runs `python3 -m unittest forensics.reference.test_ec_constants`; independent P-256/P-384 domain-parameter and X25519 constant/geometry identity plus the RFC 7748 X25519 functional vectors (mutation-sensitive) |
| 12 | `build-window-precondition` | RUN (`BLOCKED` when floor unmet) | reads live `/proc/meminfo`; computes `available_gib = MemAvailable/1048576`, `cap_gib = min(4, available_gib - 8)`, and admits a build only when `(available_gib - 8) >= 2` (the §24.4 floor) **and** `SwapFree > 0`; prints the real numbers and `PASS` only when admissible, else `BLOCKED` (never `PASS`) |
| 13 | `pending-build-tasks` | RUN | enumerates the build-gated backlog: the 3 Campaign-B `build_window_obligation` obligations + the 21 Campaign-C design tasks in `docs/CAMPAIGN-C/DESIGN-TASKS.json`, each as `id`: one-line `blocked_by=…`; `PASS` iff the enumeration succeeded (count in the reason) |
| 14 | `candidate-build-identity` | NOT_RUN | §24.4 memory floor: `available` cannot meet `cap + 12 GiB`; no build admissible |
| 15 | `standard-test-vectors` | NOT_RUN | requires a built candidate for Wycheproof/ACVP replay |
| 16 | `downstream-execution` | NOT_RUN | requires a built candidate + runtime (openssh/curl) |
| 17 | `final-adjudication` | summary | counts PASS / FAIL / NOT_RUN / BLOCKED **separately**; `PASS` only if no RUN stage failed |

Rules enforced by the tool:

- **NOT_RUN is never PASS.** Each `NOT_RUN` stage carries its reason; the final
  summary counts it separately.
- **BLOCKED is a fourth status, never PASS.** `build-window-precondition` reports
  `BLOCKED` when the live memory floor is not met. It is counted separately,
  excluded from the passed count, and does not make the exit nonzero.
- **Exit 0 iff no RUN stage failed.** A `NOT_RUN` or a `BLOCKED` does *not* cause
  a nonzero exit; a `FAIL` among the run stages does.
- `--claim <id>` runs a single stage id (default: all). Unknown ids exit 2.
- `--inject-failure` forces stage 2 to `FAIL`, proving the entry point can report
  failure rather than a green banner over a broken stage.

### 2.1 `build-window-precondition` — exact §24.4 derivation

Read live from `/proc/meminfo` (values are kB):

```
available_gib = MemAvailable / 1048576
cap_gib       = min(4, available_gib - 8)        # may be negative when < 8 GiB
floor_met     = (available_gib - 8) >= 2          # §24.4 cap floor of 2 GiB
swap_ok       = SwapFree > 0
admissible    = floor_met AND swap_ok
```

`admissible=True` → `PASS`; `admissible=False` → `BLOCKED`. The reason prints the
live `available` GiB, the derived `cap` GiB, the `available-8` headroom, and the
`SwapFree` (both kB and GiB) so the verdict is auditable from the log alone. This
is the same floor that makes stages 14–16 `NOT_RUN`: a build that cannot establish
its memory cap does not run (AGENTS.md §6.1, §24.4). `BLOCKED` is not a build
result and must not be cited as one.

### 2.2 `pending-build-tasks` — the build-gated backlog

Reads `docs/CHECKPOINT.json` `active_obligation.build_window_obligation` (3
obligations: `MLKEM_IMPLICIT_REJECTION_CT`, `MLDSA_REJECTION_SAMPLING`,
`SLHDSA_ADDRESS_DOMAIN`) and `docs/CAMPAIGN-C/DESIGN-TASKS.json` (21 tasks). It
lists each pending `id`, a one-line description, and its `blocked_by`, and reports
`PASS` with the total count in the reason. It observes the queue; it executes
nothing and closes no obligation.

### 2.3 Reference-model stages (7–11)

These stages invoke the five independent, stdlib-only reference suites as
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
- `reference-primitive-constants` — SHA-2/SHA-3/AES: `H0`/round constants from
  exact integer roots, the Keccak RC LFSR and rho offsets, and the AES S-box from
  the GF(2^8) inverse plus affine transform, compared elementwise with the Rust
  tables. Establishes **spec-model + primitive-constant identity**.
- `reference-ec-constants` — P-256/P-384 domain parameters (FIPS 186-4 / SEC 2)
  and X25519 (RFC 7748): the crate's byte arrays and little-endian limbs equal
  the standards values, each generator satisfies `y^2 = x^3 + a*x + b` and has
  order `n`, and the independent RFC 7748 ladder reproduces the §5.2 and §6.1
  vectors and the scalar-1 identity / commutativity properties. Establishes
  **spec-model + EC/X25519 constant and functional identity**; it does not touch
  the Rust ladder or point arithmetic.

**Non-claim.** These stages establish properties of the reference *model* and its
identity with committed constants/geometry. They do **not** validate Rust
behaviour: they do not prove the Rust arithmetic correct, do not prove
constant-time execution, and do not run a Rust↔model behavioural differential
(that remains build-gated, `NOT_RUN` under §24.4).

## 3. JSON schema

Each stage is `{id, status, reason}` where `status ∈ {PASS, FAIL, NOT_RUN, BLOCKED}`.

```json
{
  "result": "PASS",
  "stages": [
    {"id": "research-source-identity", "status": "PASS", "reason": "total=16 fetched=5 blocked=2 verified=8 partial=1"},
    {"id": "docs-consistency", "status": "PASS", "reason": "docs_consistency exit 0: ..."},
    {"id": "reference-mlkem", "status": "PASS", "reason": "forensics.reference.test_mlkem_ref exit 0: Ran 13 tests ... OK"},
    {"id": "reference-mldsa", "status": "PASS", "reason": "forensics.reference.test_mldsa_ref exit 0: Ran 11 tests ... OK"},
    {"id": "reference-slhdsa", "status": "PASS", "reason": "forensics.reference.test_slhdsa_ref exit 0: Ran 12 tests ... OK"},
    {"id": "reference-primitive-constants", "status": "PASS", "reason": "forensics.reference.test_primitive_constants exit 0: Ran 11 tests ... OK"},
    {"id": "reference-ec-constants", "status": "PASS", "reason": "forensics.reference.test_ec_constants exit 0: Ran 11 tests ... OK"},
    {"id": "build-window-precondition", "status": "BLOCKED", "reason": "AGENTS.md 24.4: available=3.92 GiB, cap=min(4,3.92-8)=-4.08 GiB, floor(...)=NOT met, swap free=1392 kB (0.00 GiB), swap_free>0=True; no heavy command admissible (BLOCKED, not PASS)"},
    {"id": "pending-build-tasks", "status": "PASS", "reason": "24 pending build tasks (3 Campaign-B build-window obligations + 21 Campaign-C design tasks); ..."},
    {"id": "candidate-build-identity", "status": "NOT_RUN", "reason": "AGENTS.md 24.4 memory floor: ..."},
    {"id": "final-adjudication", "status": "PASS", "reason": "12 PASS, 0 FAIL, 3 NOT_RUN (...), 1 BLOCKED (build-window-precondition)"}
  ]
}
```

## 4. Observed runs

| capture | command | exit | result |
|---|---|---|---|
| `docs/CAMPAIGN-B/campaign-verify.log` | `--json` | 0 | `result: PASS`; 12 RUN PASS, 3 NOT_RUN, 1 BLOCKED |
| `docs/CAMPAIGN-B/campaign-verify-human.log` | (default) | 0 | `RESULT: PASS (12 run passed, 0 run failed, 3 not-run, 1 blocked)` |
| `docs/CAMPAIGN-B/campaign-verify-negative.log` | `--inject-failure` | 1 | `RESULT: FAIL`; `assumption-dependency-validation` FAIL; 1 BLOCKED still displayed; final-adjudication FAIL |

At the time of writing the precondition stage reported `BLOCKED` with the live
`/proc/meminfo` values `available = 3.94 GiB`, `cap = min(4, 3.94 - 8) = -4.06 GiB`
(floor not met), `SwapFree = 2000 kB` — so no build window is admissible. The
pending-build-tasks stage enumerated 24 tasks (3 Campaign-B obligations + 21
Campaign-C design tasks); the first three ids in the log are
`MLKEM_IMPLICIT_REJECTION_CT`, `MLDSA_REJECTION_SAMPLING`, `SLHDSA_ADDRESS_DOMAIN`.

The three `NOT_RUN` stages and their reason, verbatim:

- `candidate-build-identity` — *AGENTS.md 24.4 memory floor: available cannot meet cap + 12 GiB headroom, so no build is admissible and no candidate build identity can be established.*
- `standard-test-vectors` — *requires a built candidate for Wycheproof/ACVP replay; AGENTS.md 24.4 memory floor: …*
- `downstream-execution` — *requires a built candidate + runtime (openssh/curl); AGENTS.md 24.4 memory floor: …*

The negative control confirms the banner is not unconditional: with one stage
forced to fail, `result` is `FAIL` and the failing stage is named.

## 5. What this does and does not establish

- **Does:** a single command reproduces the deterministic, code-free evidence and
  states honestly which stages did not run and why, and whether a build window is
  currently admissible (stage 10, `PASS`/`BLOCKED`) and what build-gated work is
  queued (stage 13). The reference stages additionally confirm that the
  independent FIPS 203/204/205, primitive-constant and EC/X25519 models agree
  with the committed constants and geometry (mutation-sensitive), establishing
  spec-model identity for the model.
- **Does not:** establish any build, Rust-behaviour, test-vector, timing, downstream
  or cryptographic result. The reference stages do not validate the Rust
  implementation, constant-time behaviour, or a Rust↔model differential. Stages
  14–16 remain `NOT_RUN` until a measured build window exists (§6.1, §24.4);
  `build-window-precondition` records *why* they are `NOT_RUN`, and `BLOCKED` there
  is a precondition result, not a build result. A green human run is *not* a safety
  or compatibility certificate (§7, §8).
- The stages split into compatibility/structural checks over campaign artefacts
  (1–6), model-identity checks over the reference suites (7–11), and build-window
  observation (12: the live §24.4 `PASS`/`BLOCKED` verdict; 13: the enumerated
  backlog). At the recorded run, 12 stages PASS (1–11 plus 13) and stage 12 is
  `BLOCKED`. All are distinct from the safety and cryptography axes and do not
  substitute for them.
