# Campaign B — assumption-graph integration into the forensics consistency gate

Status: **wired, additively** (2026-12-01).

## What this does

The Campaign-B assumption graph (`docs/CAMPAIGN-B/assumptions.json`) had a
validator, `docs/CAMPAIGN-B/validate.py`, but nothing invoked it on every
consistency run. This change wires that validator into the existing
forensics consistency tool, so an invalid graph fails the existing gate instead
of being noticed only when someone remembers to run the validator by hand.

This is integration, not a second framework:

- no new gate script, no new release-gate item, no new registry;
- the validator remains the **single authority** for the graph's invariants;
- the existing `forensics/tools/docs_consistency.py` checks are unchanged and
  still run in the same order.

Because `docs_consistency.py` is the implementation behind release-gate item 6
(`docs/RELEASE_GATES.md` §10, `gate-6` — documentation consistency), the graph
is now enforced by the *existing* gate. There is no competing claim algebra:
the graph is checked, and its validity is bound to the same gate that already
refuses stale hand-written claims and the earned-trust constitution.

## The integration point

- **File:** `forensics/tools/docs_consistency.py`
- **Function:** `campaign_b_assumption_graph()`
- **Check id:** `campaign-b-assumption-graph`
- **Invocation:** from `main()`, alongside the existing `earned_trust`,
  `release_state` and `kernel_verification` checks; its findings join the same
  failure verdict and exit status.
- **Command run** (as a subprocess, from the repository root):

  ```
  python3 docs/CAMPAIGN-B/validate.py docs/CAMPAIGN-B/assumptions.json
  ```

  The tool uses `sys.executable`, so it runs under the same interpreter as the
  consistency gate; the graph path is the committed one, resolved from
  `REPO_ROOT`.

The function does not reimplement any validator rule. It does not parse the
graph, dereference evidence refs, or know which fields are forbidden; it runs
the validator and reports the validator's verdict. Two definitions of validity
cannot drift apart because there is only one.

## How it fails closed

`campaign_b_assumption_graph()` returns a non-empty list of problems, and the
run exits nonzero, for any of:

1. **The validator is missing** — `docs/CAMPAIGN-B/validate.py` absent.
2. **The graph is missing** — `docs/CAMPAIGN-B/assumptions.json` absent.
3. **The subprocess cannot start** — an `OSError` from `subprocess.run`.
4. **The validator exits nonzero** — any violation (duplicate ids, dangling
   evidence refs, dangling assumption/mechanism/obligation/edge refs, invalid
   enums, a forbidden numeric security field such as `bits` or
   `security_level`, or an unparseable graph).

In cases 1–3 the check refuses rather than passing vacuously; in case 4 the
message names the validator's exit code and includes the tail of its output
(the `VIOLATIONS:` lines), so the failure is actionable. `main()` treats any
non-empty list as fatal: the check cannot be disabled by deleting or neutering
an input, only by removing code from the gate itself, which is a visible edit.

## Test file and negative control

- **Test module:** `forensics/tools/tests/test_assumption_graph.py` (stdlib
  `unittest`; no package `__init__.py` is required — the tests run under the
  repository's existing namespace-package discovery).
- **Current result:** 6 tests, exit 0 (`docs/CAMPAIGN-B/integration-test.log`).

Tests:

| test | what it proves |
|---|---|
| `test_tool_inputs_exist` | the validator, graph, impact and rehearsal inputs are present |
| `test_graph_validates` | the committed graph passes its validator (`RESULT: PASS`, exit 0) |
| `test_validator_rejects_dangling_and_numeric` | **mutation-sensitivity negative control**: a copied graph with an injected dangling `evidence_ref` **and** a numeric `bits` field is refused (nonzero), and *both* faults are named in the output; the temp copy is deleted |
| `test_gate_reports_invalid_graph` | the wired gate itself returns problems (fails closed) when pointed at that corrupted graph — the control exercises the integration point, not only the validator in isolation |
| `test_impact_reaches_module_lwe` | `impact.py --assumption MODULE_LWE` exits 0, names both **ML-KEM** and **ML-DSA**, and its UNAFFECTED mechanism set is non-empty |
| `test_canary_zero_affected` | the canary incident from `docs/CAMPAIGN-E/incidents.json` (`kind == "CANARY"`, id `SYN-2026-009`) exits 0 with `AFFECTED: 0` and a non-empty unaffected set |

The negative control is deliberately two-sided: a validator that accepted the
corrupted graph would fail `test_validator_rejects_dangling_and_numeric`, and a
gate that swallowed the validator's refusal would fail
`test_gate_reports_invalid_graph`. The canary and impact tests keep the control
from being satisfiable by a validator that simply refuses everything: a
correctly built graph must still pass, and correct propagation must still be
reported.

## Verification recorded

| command | exit | evidence |
|---|---|---|
| `python3 -m unittest forensics.tools.tests.test_assumption_graph -v` | **0** (6 tests, OK) | `docs/CAMPAIGN-B/integration-test.log` |
| `python3 forensics/tools/docs_consistency.py` | **0** | `docs/CAMPAIGN-B/docs-consistency.log` |

The consistency run reports `... and the campaign-b-assumption-graph check are
wired`, and `--list` now names:

```
docs/CAMPAIGN-B/assumptions.json: campaign-b-assumption-graph
    expect from docs/CAMPAIGN-B/validate.py (run as a subprocess)
```

No pre-existing failure was observed in this run, so the question of an
unrelated failure did not arise.

## Scope and non-claims

- `src/` is untouched; no crate was built, linked or tested for this change
  (Python and documentation only).
- This makes the graph *checked by the existing gate*; it does not make the
  graph's cryptographic content correct. Validity is structural (reference and
  schema integrity, no numeric security estimates), not a proof about any
  mechanism, parameter set or shipped binary. The graph's own non-claims remain
  in force.
- Per `AGENTS.md` §22, this is an evidence-generating change, not a candidate
  freeze: the logs above are bound to this source state and must be regenerated
  if `docs_consistency.py`, the validator or the graph changes.
