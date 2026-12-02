#!/usr/bin/env python3
"""Single compact reproduction entry point for the A/B/C/D/E campaign evidence.

Standard library only. It runs the deterministic, code-free checks the campaigns
already provide and reports a stage table. Every stage prints PASS / FAIL /
NOT_RUN **with a reason**, and NOT_RUN is never reported as PASS (AGENTS.md 3:
deferred is never pass).

Stages
------
 1. research-source-identity        -- docs/CAMPAIGN-A/sources.json fetched/blocked counts.
 2. assumption-dependency-validation -- docs/CAMPAIGN-B/validate.py.
 3. assumption-graph-source-binding -- forensics/tools/graph_source_bind.py.
 4. cbom-export-check               -- forensics/tools/cbom_check.py on the committed BOM.
 5. incident-rehearsal              -- docs/CAMPAIGN-E/rehearse.py --all; canary must be
                                       AFFECTED: 0 with EVIDENCE_CROSSCHECK: MATCH.
 6. docs-consistency                -- forensics/tools/docs_consistency.py.
 7. reference-mlkem                 -- unittest forensics.reference.test_mlkem_ref.
 8. reference-mldsa                 -- unittest forensics.reference.test_mldsa_ref.
 9. reference-slhdsa                -- unittest forensics.reference.test_slhdsa_ref.
10. candidate-build-identity        -- NOT_RUN (no admissible build under AGENTS.md 24.4).
11. standard-test-vectors           -- NOT_RUN (requires a built candidate).
12. downstream-execution            -- NOT_RUN (requires a built candidate + runtime).
13. final-adjudication              -- summary; exit 0 only if every RUN stage passed.

The three reference stages invoke the independent, stdlib-only FIPS 203/204/205
reference-model suites as subprocesses (via sys.executable, cwd = repo root) and
report PASS iff they exit 0. They are not reimplemented here. They establish
spec-model and constant/geometry identity (mutation-sensitive) for the model
itself; they do NOT validate Rust behaviour, constant-time operation, or a
Rust<->model differential (that remains build-gated).

A NOT_RUN stage does not make the exit nonzero. Only a FAIL among the stages that
actually ran does. `--inject-failure` forces stage 2 to FAIL, which is the
negative control that proves the entry point can report failure rather than a
green banner over a broken stage.

Usage
-----
    python3 forensics/campaign-verify.py
    python3 forensics/campaign-verify.py --json
    python3 forensics/campaign-verify.py --claim docs-consistency
    python3 forensics/campaign-verify.py --inject-failure

SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

# forensics/campaign-verify.py -> repository root.
REPO_ROOT = Path(__file__).resolve().parents[1]
PY = sys.executable

PASS = "PASS"
FAIL = "FAIL"
NOT_RUN = "NOT_RUN"

VALIDATE = "docs/CAMPAIGN-B/validate.py"
GRAPH = "docs/CAMPAIGN-B/assumptions.json"
CBOM = "docs/CAMPAIGN-B/cbom.cdx.json"
SOURCES_A = "docs/CAMPAIGN-A/sources.json"
REHEARSE = "docs/CAMPAIGN-E/rehearse.py"
INCIDENTS = "docs/CAMPAIGN-E/incidents.json"
SOURCE_BIND = "forensics/tools/graph_source_bind.py"
CBOM_CHECK = "forensics/tools/cbom_check.py"
DOCS_CONSISTENCY = "forensics/tools/docs_consistency.py"

# Independent reference-model unittest modules (spec-model identity only).
REFERENCE_TESTS = {
    "reference-mlkem": "forensics.reference.test_mlkem_ref",
    "reference-mldsa": "forensics.reference.test_mldsa_ref",
    "reference-slhdsa": "forensics.reference.test_slhdsa_ref",
}

BUILD_REASON = ("AGENTS.md 24.4 memory floor: available cannot meet "
                "cap + 12 GiB headroom, so no build is admissible and no "
                "candidate build identity can be established.")


def _run(args: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(
        [PY, *args],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )


def _tail(result: subprocess.CompletedProcess, lines: int = 8) -> str:
    text = (result.stdout + result.stderr).strip()
    kept = [line for line in text.splitlines() if line.strip()]
    return "; ".join(kept[-lines:]) if kept else "(no output)"


# ---------------------------------------------------------------------------
# Stage implementations. Each returns (status, reason).
# ---------------------------------------------------------------------------

def stage_research_source_identity() -> tuple[str, str]:
    path = REPO_ROOT / SOURCES_A
    if not path.is_file():
        return FAIL, f"{SOURCES_A} is missing, so source identity cannot be read"
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return FAIL, f"{SOURCES_A} is not readable JSON: {exc}"
    sources = document.get("sources")
    if not isinstance(sources, list) or not sources:
        return FAIL, f"{SOURCES_A} has no 'sources' array"
    fetched = sum(1 for s in sources if isinstance(s, dict) and s.get("status") == "FETCHED")
    blocked = sum(1 for s in sources
                  if isinstance(s, dict)
                  and isinstance(s.get("status"), str)
                  and s["status"].startswith("BLOCKED"))
    verified = sum(1 for s in sources if isinstance(s, dict) and s.get("status") == "VERIFIED")
    partial = sum(1 for s in sources if isinstance(s, dict) and s.get("status") == "PARTIAL")
    return PASS, (f"total={len(sources)} fetched={fetched} blocked={blocked} "
                  f"verified={verified} partial={partial}")


def stage_assumption_validation(inject_failure: bool) -> tuple[str, str]:
    result = _run([VALIDATE, GRAPH])
    ok = result.returncode == 0
    status = PASS if ok else FAIL
    reason = f"validate.py exit {result.returncode}: {_tail(result)}"
    if inject_failure:
        status = FAIL
        reason = ("negative control: forced FAIL "
                  f"(validate.py actually exited {result.returncode})")
    return status, reason


def stage_source_binding() -> tuple[str, str]:
    result = _run([SOURCE_BIND, "--root", str(REPO_ROOT)])
    summary = ""
    for line in (result.stdout + result.stderr).splitlines():
        if line.startswith("SUMMARY "):
            summary = line.strip()
            break
    status = PASS if result.returncode == 0 else FAIL
    return status, f"graph_source_bind exit {result.returncode}; {summary or _tail(result)}"


def stage_cbom() -> tuple[str, str]:
    result = _run([CBOM_CHECK, CBOM, "--graph", GRAPH])
    status = PASS if result.returncode == 0 else FAIL
    return status, f"cbom_check exit {result.returncode}: {_tail(result, 4)}"


def _parse_rehearsal(output: str) -> dict[str, dict]:
    blocks: dict[str, dict] = {}
    current: str | None = None
    for line in output.splitlines():
        match = re.match(r"INCIDENT:\s*(\S+)", line)
        if match:
            current = match.group(1)
            blocks[current] = {}
            continue
        if current is None:
            continue
        affected = re.match(r"AFFECTED:\s*(\d+)", line)
        if affected:
            blocks[current]["affected"] = int(affected.group(1))
        crosscheck = re.match(r"EVIDENCE_CROSSCHECK:\s*(\S+)", line)
        if crosscheck:
            blocks[current]["crosscheck"] = crosscheck.group(1)
    return blocks


def stage_rehearsal() -> tuple[str, str]:
    result = _run([REHEARSE, "--all", "--graph", GRAPH, "--incidents", INCIDENTS])
    if result.returncode != 0:
        return FAIL, f"rehearse.py --all exited {result.returncode}: {_tail(result)}"
    try:
        document = json.loads((REPO_ROOT / INCIDENTS).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return FAIL, f"{INCIDENTS} unreadable: {exc}"
    incidents = document.get("incidents", document)
    canaries = [i for i in incidents if isinstance(i, dict) and i.get("kind") == "CANARY"]
    if not canaries:
        return FAIL, "no CANARY incident is defined; the zero-affected control is absent"
    canary_id = canaries[0].get("id")
    blocks = _parse_rehearsal(result.stdout + result.stderr)
    block = blocks.get(canary_id)
    if block is None:
        return FAIL, f"canary {canary_id!r} produced no rehearsal block"
    if block.get("affected") != 0:
        return FAIL, (f"canary {canary_id!r} AFFECTED={block.get('affected')!r}, "
                      "expected 0 (propagation is inventing reachability)")
    if block.get("crosscheck") != "MATCH":
        return FAIL, (f"canary {canary_id!r} EVIDENCE_CROSSCHECK="
                      f"{block.get('crosscheck')!r}, expected MATCH")
    return PASS, (f"{len(blocks)} incident(s) rehearsed; canary {canary_id} "
                  f"AFFECTED=0 EVIDENCE_CROSSCHECK=MATCH")


def stage_docs_consistency() -> tuple[str, str]:
    result = _run([DOCS_CONSISTENCY])
    status = PASS if result.returncode == 0 else FAIL
    return status, f"docs_consistency exit {result.returncode}: {_tail(result, 6)}"


def stage_reference_test(module: str) -> tuple[str, str]:
    result = _run(["-m", "unittest", module])
    status = PASS if result.returncode == 0 else FAIL
    summary = " ".join(
        line.strip()
        for line in (result.stdout + result.stderr).splitlines()
        if line.strip().startswith(("Ran ", "OK", "FAILED"))
    )
    return status, f"{module} exit {result.returncode}: {summary or _tail(result, 3)}"


def not_run_build(stage: str) -> tuple[str, str]:
    if stage == "candidate-build-identity":
        return NOT_RUN, BUILD_REASON
    if stage == "standard-test-vectors":
        return NOT_RUN, ("requires a built candidate for Wycheproof/ACVP replay; "
                         + BUILD_REASON)
    return NOT_RUN, ("requires a built candidate + runtime (openssh/curl); "
                     + BUILD_REASON)


# Ordered stage table. Stage 2 is special-cased for --inject-failure.
STAGES = [
    ("research-source-identity", "research-source-identity"),
    ("assumption-dependency-validation", "assumption-dependency-validation"),
    ("assumption-graph-source-binding", "assumption-graph-source-binding"),
    ("cbom-export-check", "cbom-export-check"),
    ("incident-rehearsal", "incident-rehearsal"),
    ("docs-consistency", "docs-consistency"),
    ("reference-mlkem", "reference-mlkem"),
    ("reference-mldsa", "reference-mldsa"),
    ("reference-slhdsa", "reference-slhdsa"),
    ("candidate-build-identity", "candidate-build-identity"),
    ("standard-test-vectors", "standard-test-vectors"),
    ("downstream-execution", "downstream-execution"),
]
STAGE_IDS = [ident for ident, _ in STAGES]


def run_stage(stage: str, inject_failure: bool) -> tuple[str, str]:
    if stage == "research-source-identity":
        return stage_research_source_identity()
    if stage == "assumption-dependency-validation":
        return stage_assumption_validation(inject_failure)
    if stage == "assumption-graph-source-binding":
        return stage_source_binding()
    if stage == "cbom-export-check":
        return stage_cbom()
    if stage == "incident-rehearsal":
        return stage_rehearsal()
    if stage == "docs-consistency":
        return stage_docs_consistency()
    if stage in REFERENCE_TESTS:
        return stage_reference_test(REFERENCE_TESTS[stage])
    return not_run_build(stage)


def adjudicate(records: list[dict]) -> dict:
    """Return the final-adjudication record over the already-run stages."""
    run = [r for r in records if r["status"] in (PASS, FAIL)]
    failed = [r for r in run if r["status"] == FAIL]
    not_run = [r for r in records if r["status"] == NOT_RUN]
    status = FAIL if failed else PASS
    nrun_pass = len([r for r in run if r["status"] == PASS])
    not_run_ids = ", ".join(r["id"] for r in not_run) or "none"
    if failed:
        reason = (f"{nrun_pass} RUN passed, {len(failed)} RUN failed, "
                  f"{len(not_run)} NOT_RUN ({not_run_ids}); failing: "
                  + ", ".join(r["id"] for r in failed))
    else:
        reason = (f"{nrun_pass} RUN passed, {len(not_run)} NOT_RUN ({not_run_ids})")
    return {"id": "final-adjudication", "status": status, "reason": reason}


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        description="Compact reproduction entry point for the A-E campaign evidence.")
    parser.add_argument("--json", action="store_true",
                        help="emit machine-readable {stages:[{id,status,reason}]}")
    parser.add_argument("--claim", default=None,
                        help="run a single stage id (default: all)")
    parser.add_argument("--inject-failure", action="store_true",
                        help="negative control: force stage 2 "
                             "(assumption-dependency-validation) to FAIL")
    args = parser.parse_args(argv)

    if args.claim is not None and args.claim not in STAGE_IDS \
            and args.claim != "final-adjudication":
        print(f"campaign-verify: unknown claim {args.claim!r}; "
              f"known ids: {', '.join(STAGE_IDS)}, final-adjudication",
              file=sys.stderr)
        return 2

    if args.claim is not None and args.claim != "final-adjudication":
        selected = [s for s in STAGE_IDS if s == args.claim]
    else:
        selected = list(STAGE_IDS)

    records: list[dict] = []
    for stage in selected:
        status, reason = run_stage(stage, args.inject_failure)
        records.append({"id": stage, "status": status, "reason": reason})

    if args.claim is None or args.claim == "final-adjudication":
        records.append(adjudicate(records))

    failed = [r for r in records if r["status"] == FAIL]
    result = FAIL if failed else PASS

    if args.json:
        payload = {
            "result": result,
            "stages": records,
        }
        print(json.dumps(payload, indent=2))
    else:
        for record in records:
            print(f"[campaign-verify] {record['id']}: {record['status']} - "
                  f"{record['reason']}")
        run = [r for r in records if r["status"] in (PASS, FAIL) and
               r["id"] != "final-adjudication"]
        not_run = [r for r in records if r["status"] == NOT_RUN]
        print(f"[campaign-verify] RESULT: {result} "
              f"({len(run)} run, {len(not_run)} not-run)")

    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
