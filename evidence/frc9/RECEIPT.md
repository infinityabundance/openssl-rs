# FRC-9 receipt — the Adversarial Soundness Laboratory

## 1. Identity and venue

| field | value |
|---|---|
| item | FRC-9 of `docs/FRC-TODO.md` |
| programme | `docs/FORMAL-REFINEMENT-CERTIFICATION.md` section 7 (the twelve experiment classes) |
| HEAD at production (base commit) | `7622549773b5ad5bbcd1500d54a7b0a58ee5d856` (`76225497`) |
| venue | the development host, Python 3 only; **no build, no court, no cargo/docker, no Rust, no measurement** |
| heavy commands | none. Every command was a Python producer, validator or test module; nothing compiled, linked or measured. |

The item is a records-and-tooling task. Its executable part is the laboratory
tool, its tests, and the deterministic result producer.

## 2. What was delivered

| path | role |
|---|---|
| `forensics/tools/adversarial_lab.py` | the laboratory: `list`, `run [--class N]`, `--self-test`; 12 classes, isolated deterministic experiments |
| `evidence/frc9/LAB-RESULTS.json` | the machine record: class, instrument path + digest, subject, injected defect, expected/observed verdict, pass/fail |
| `forensics/tools/tests/test_adversarial_lab.py` | 6 controls: seeded defect detected and unmutated subject passes for three classes, absent-class accounting, determinism, non-firing-detector refusal |
| `docs/FRC-TODO.md` | the FRC-9 row gains the `**PARTIAL (2026-11-28):**` note; status stays `TODO` |
| `evidence/frc9/RECEIPT.md` | this file |

Record digests (SHA-256, full, after the final edits above):

| file | sha256 |
|---|---|
| `forensics/tools/adversarial_lab.py` | `fa0498fc0fa809f449c3ac9c7febe68b6262c72fbc847ce6f6517a0cf1ec4b6b` |
| `forensics/tools/tests/test_adversarial_lab.py` | `5ce6ede6f9106823895bec6a97e379d773b0c5b99f1fdc702fcdbc0a5422f67a` |
| `evidence/frc9/LAB-RESULTS.json` | `779875260b16f7153df1bc2c98b0035bb89c95e7f4a35d7687991e0d32c4aa82` |
| `docs/FRC-TODO.md` | `0bb58d602a6e0115c9aab62bf24755d7fb51161565acf885a600e9f89a06a8c8` |

## 3. The twelve experiment classes and observed verdicts

The classes are the programme's section 7, not an invented set. "Expected" is
what the detector should do; "observed" is what it did on this machine.

| # | class | instrument under test | expected | observed | outcome |
|---|---|---|---|---|---|
| 1 | specification attacks | `frc_registers.validate_hierarchy` | DETECTED / CLEAN | DETECTED / CLEAN | PASS |
| 2 | vacuous proofs | — (prover required) | INSTRUMENT_ABSENT | INSTRUMENT_ABSENT | INSTRUMENT_ABSENT |
| 3 | preconditions | `precondition_domain_check` | DETECTED / CLEAN | DETECTED / CLEAN | PASS |
| 4 | proof substitution | `omission.freeze`+`close` | DETECTED / CLEAN | DETECTED / CLEAN | PASS |
| 5 | compiler transformations | — (machine-level CT required) | INSTRUMENT_ABSENT | INSTRUMENT_ABSENT | INSTRUMENT_ABSENT |
| 6 | dynamic linking | `symbol_dso_binding` | DETECTED / CLEAN | DETECTED / CLEAN | PASS |
| 7 | instrument false negatives | `negative_control_canary` | DETECTED / CLEAN | DETECTED / CLEAN | PASS |
| 8 | evidence omission | `omission.freeze`+`close` | DETECTED / CLEAN | DETECTED / CLEAN | PASS |
| 9 | model mismatch | — (machine-code prover required) | INSTRUMENT_ABSENT | INSTRUMENT_ABSENT | INSTRUMENT_ABSENT |
| 10 | security-property interaction | `cleansing_obligation_check` | DETECTED / CLEAN | DETECTED / CLEAN | PASS |
| 11 | concurrency | — (sanitizer required) | INSTRUMENT_ABSENT | INSTRUMENT_ABSENT | INSTRUMENT_ABSENT |
| 12 | compatibility | `population_completeness` | DETECTED / CLEAN | DETECTED / CLEAN | PASS |

**8 classes fired as specified; 4 recorded `INSTRUMENT_ABSENT`; 0 findings.**

### The four absent instruments

| class | exact missing tool | why it is absent here |
|---|---|---|
| 2 vacuous proofs | `kani` / `cbmc` precondition-satisfiability check | the venue records Kani/CBMC `ABSENT_INSTRUMENT` (FRC-11); no satisfiability check for unreachable preconditions |
| 5 compiler transformations | `ctgrind` / `dudect` machine-code constant-time instrument | FRC-3 records ctgrind NOT FOUND and dudect absent; source-level intent is not an emitted-code trace |
| 9 model mismatch | machine-code prover (`hax`/`Lean`/`F*` or `SAW`) instruction-semantics diff | the venue has a source-level reference evaluator but no machine-code instruction-semantics prover |
| 11 concurrency | `ThreadSanitizer` on the compiled Rust target | running TSan requires a `cargo` build (`-Zbuild-std`), which is out of scope for a Python-only venue |

These four are recorded, not passed. No detection was fabricated for them.

## 4. Exact commands

All run from the repository root, Python 3 only. The four final commands:

```text
python3 forensics/tools/adversarial_lab.py run
python3 -m unittest forensics.tools.tests.test_adversarial_lab
python3 forensics/tools/frc_registers.py check
python3 forensics/tools/docs_consistency.py
```

Producing the committed result document:

```text
python3 forensics/tools/adversarial_lab.py run
```

Self-test and listing:

```text
python3 forensics/tools/adversarial_lab.py list
python3 forensics/tools/adversarial_lab.py --self-test
```

## 5. Isolation, determinism, and the "finding, not skip" rule

- Every experiment mutates a subject **in memory** or writes a **copy under
  `tempfile`**; the tracked tree is never mutated by the laboratory.
- The result document carries no wall-clock timestamp; two `run` invocations
  serialise to identical bytes (asserted by the self-test and by
  `test_result_document_is_deterministic_and_shaped`).
- Classes 1, 4 and 8 exercise the project's own machinery in-process:
  `frc_registers.validate_hierarchy` and `omission.freeze`/`omission.close` are
  imported and driven with synthetic manifests. The remaining detector classes
  re-encode a named project rule (`mirrors` field cites it) as a small,
  deterministic function, because a Python-only venue cannot run a compiled
  sanitizer or a machine-code prover.
- A detector that does not fire on its defective control is recorded as a
  `FINDING`, never skipped. `test_a_non_firing_detector_is_reported_not_skipped`
  proves the verdict logic refuses a deliberately non-firing detector.

## 6. What this establishes, and what it does not

It establishes that **these eight detectors refused these eight injected defects
and accepted the corresponding unmutated subjects**, and that four further
classes cannot be executed here because their instruments are absent. It does
**not** establish that any detector is sound or complete on any other input, that
any real prover/sanitizer ran, or that the crate is memory-safe or constant-time.

## 7. Why the queue row is `TODO`, not `DONE`

Acceptance is "every class executed, findings recorded whether or not they are
favourable." All 12 classes are executed, but **4 of 12 are `INSTRUMENT_ABSENT`**
— they did not run a real instrument, so "every detector behaves as specified"
is not met. The row therefore stays `TODO` with a `**PARTIAL (2026-11-28):**`
note naming the 8 fired, the 4 absent, and the remaining instruments.
