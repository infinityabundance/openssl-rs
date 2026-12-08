# Receipt — release admission: strict documentation inputs

**Status:** admission mode refuses an absent required input; the portable default and self-test are unchanged; Python/git only, no Rust build.

## Gap

`docs/RELEASE_GATES.md` item 6 requires release qualification to run
`docs_consistency.py --require-inputs`, but `release_gate.py` item 6 called
`check_docs(ROOT)` with no strict mode (previously `release_gate.py:797`). The
self-test's real-checker positive control therefore passed while a required input
was `UNAVAILABLE`, so the document and the tool disagreed. There is **no release
workflow** (`.github/workflows/` holds `ci.yml`, `container.yml`, `ct-gate.yml`,
`qualification.yml`; none runs release admission) and no release script, exactly
as `docs/RELEASE_GATES.md` "Known gap" already records.

## Parameter (A)

`check_docs(root, timeout=600, command=None, require_inputs=False)` appends
`--require-inputs` only when `require_inputs` is true. The default `False` keeps
the previous behaviour and the self-test unchanged. In admission mode a non-zero
exit is reported with the diagnostic lines that name `UNAVAILABLE` /
`--require-inputs`, not the checker's leading informational notes (which the
bounded view would otherwise print).

## Admission entry point and wiring (B, C)

- `release_gate.py` gains `--require-docs-inputs`; `evaluate()` passes
  `getattr(args, "require_docs_inputs", False)` to `check_docs`. No other gate
  item changes; the refusal rule is the existing `RG_DOCS`, so the
  release-qualification mapping is unchanged.
- No release workflow exists, so the wiring is the documented operator command:
  Step 0 and the gate invocation in `docs/RELEASE_GATES.md` now carry
  `--require-docs-inputs`, and the "Known gap" section states it belongs there
  and must be passed by the future tag-triggered workflow.
- `qualification.yml` is untouched: its `static` job stands the authority tree
  down, so `generated-obj-table` is `UNAVAILABLE` there by design.

## Tests (D) and observed results (E)

New in `forensics/tools/tests/test_release_gate.py` (5 tests):
`DocsAdmissionMode` — default tolerates `UNAVAILABLE`; admission threads the
flag; admission refuses an `UNAVAILABLE` input under `RG_DOCS` with the cause
named; admission passes on correct input. `DocsAdmissionFlag` — the CLI flag
reaches `evaluate` for both values.

| command | result |
|---|---|
| `python3 -m unittest forensics.tools.tests.test_release_gate forensics.tools.tests.test_docs_consistency_unavailable` | **exit 0**, `Ran 54 tests ... OK` (39 in `test_release_gate`: 34 existing + 5 new; 15 in `test_docs_consistency_unavailable`) |
| `python3 forensics/tools/release_gate.py --self-test` | **exit 0**, `release-gate self-test: ok (42 cases)`, including the real default-mode documentation positive control |
| real `check_docs(ROOT)` (default) at HEAD `e225a46d5` | **0 refusals**; recorded `1 input(s) UNAVAILABLE — reported, not a pass` |
| real `check_docs(ROOT, require_inputs=True)` | **8 `RG_DOCS` refusals**, naming the 5 declared kernel subjects, the `UNAVAILABLE:` line and the `--require-inputs` FAIL |

The last two resolve the contradiction on this tree: the same input state is
tolerated by default and refused in admission.

## Files changed

| file | change |
|---|---|
| `forensics/tools/release_gate.py` | `require_inputs` parameter, CLI flag, `evaluate` threading, admission diagnostic |
| `forensics/tools/tests/test_release_gate.py` | 5 controls (`DocsAdmissionMode`, `DocsAdmissionFlag`) |
| `docs/RELEASE_GATES.md` | Step 0, gate invocation and Known gap name the strict flag |
| `forensics/DOCS-ADMISSION-STRICT-MODE-2026-12-08.md` | this receipt |

## Residual and NOT_RUN

- **No release workflow vs wired:** strict mode is wired into the documented
  operator command, not into automation. Until a tag-triggered workflow exists
  (and passes `--require-docs-inputs`), a maintainer can still run the gate
  without it: the flag is opt-in on the CLI. That is the pre-existing "no
  automatic enforcement" gap, now with the strict command as the one the release
  procedure names.
- `qualification.yml` strict mode: **NOT_RUN by design** (authority stood down).
- Full `release_gate.py` evaluation in the court venue: **NOT_RUN** (venue-bound
  instruments, unavailable here). Rust `cargo fmt`/`clippy`/`cargo test`:
  **NOT_RUN** (no Rust input changed).
- The admission refusal uses `RG_DOCS` rather than a new rule, so the rule alone
  does not distinguish an absent input from a wrong document; the detail names
  `UNAVAILABLE`. A distinct rule would change the qualification mapping and is
  deliberately not introduced here.
