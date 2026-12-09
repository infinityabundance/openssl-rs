#!/usr/bin/env python3
"""openssl-rs — run every active stratum's courts, derived from the phase registry.

Why this exists
---------------
The CI venue's job is described as re-running "every court from scratch", and the
workflow used to say which ones by name:

    Phase 2 shell and 11 ABI courts   -> build_phase2.sh
    Phase 3 runtime courts            -> phase3_courts.py
    Phase 4 BIO court                 -> phase4_courts.py

`forensics/tools/phase5_courts.py` existed on disk and was never called. Nine
courts — `RT-BN`, `RT-ASN1`, `RT-ASN1-TEMPLATE`, `RT-ASN1-TIME`, `RT-ASN1-STR`,
`RT-ASN1-PRINT`, `RT-BIO-ASN1`, `RT-ASN1-MIME`, `RT-PEM` — were therefore never
reproduced by CI, and their committed `artifacts/phase5/COURTS.json` was read as
evidence by the regression guard instead. A green authority job said nothing at all
about the stratum that was actually being implemented. See `docs/DECISIONS.md` D94.

The enumeration was the defect, not the omission. A list of runners in the workflow
is a second registry that has to be *remembered*, which is the failure mode D49,
D51 and D92 each recorded in a different guise. This tool derives the list instead:

  * the phases come from `forensics/phase-state.json`, the same derived registry
    `forensics/STATUS.md` is rendered from;
  * each phase's runner is found by convention, so a phase that starts is picked up
    without anyone editing the workflow;
  * a phase that is not `not-started` and has no runner must be **exempted with a
    reason** in `COURTLESS`, so adding a stratum cannot silently add a phase whose
    courts never run;
  * a `phase<N>_courts.py` on disk whose phase is `not-started` is a defect too, and
    is reported rather than ignored.

What it does, per active phase, in numeric order
------------------------------------------------
  1. reads the committed `artifacts/phase<N>/COURTS.json` and holds it aside;
  2. **removes it**, so a file that is present but not reproduced cannot be read as
     evidence by whatever runs next;
  3. runs the phase's runner;
  4. asserts the file exists again, that no court is missing from it, and that every
     court in it passed;
  5. compares it with the copy from step 1 and fails if the committed file's verdicts
     are not the verdicts this run produces, in *either* direction. A committed file
     that claims a pass this run does not reproduce is the trust problem; one that
     claims a failure this run does not reproduce is a record that was not regenerated
     when it should have been. An *increase* in a court's observation count is not a
     failure: recording more observations is what a commit is for, and shrinkage is the
     regression guard's business.

Ordering matters and is why the phases run in numeric order: every runtime court
links against the Phase 2 distribution shell, so the shell must exist before them.
That ordering used to be a property of the workflow's step list; here it is a
property of the loop.

    python3 forensics/tools/run_courts.py                 # every active phase
    python3 forensics/tools/run_courts.py --phase 5       # one of them
    python3 forensics/tools/run_courts.py --list          # what it would run

SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
TOOLS = REPO_ROOT / "forensics" / "tools"
PHASE_STATE = REPO_ROOT / "forensics" / "phase-state.json"

sys.path.insert(0, str(TOOLS))

from atlas_common import court_observations, has_transcript  # noqa: E402
import quarantine  # noqa: E402

# A stratum with no runtime court of its own, and why. Empty is the goal; every entry
# is a decision that has to be justified rather than an oversight that has to be
# found. Both entries here are the same kind of stratum: they produce *documents*,
# and the evidence for them is the atlas rather than a differential court.
COURTLESS: dict[int, str] = {
    0: "constitution: normative documents, whose evidence is the release-gate mapping in docs/RELEASE_GATES.md",
    1: "archaeology: the atlas, whose evidence is forensics/atlas/ and the symbol-reconciliation residuals it records",
}


# A stratum that is `in-progress` and has no runner *yet*. This is a different condition from
# `COURTLESS`, which is a permanent statement that a stratum's evidence is not a court: a
# stratum lands its ledger in its first subphase and its first probe in its second, and the
# two cannot be one commit without writing the probe before the thing it probes. Phase 6 did
# exactly this -- its modules landed before `RT-PARAM` did, which its own phase-state note
# records.
#
# The exemption is deliberately **conditional and checked in both directions**: it applies
# only while `artifacts/phase<N>/COURTS.json` is absent. The moment a stratum commits a courts
# file it must have a runner, because a committed file that no run reproduces is the trust
# problem this whole tool exists for. And the invariant that a stratum cannot *complete*
# without its courts is not weakened here at all: `phase_state.py` makes an absent courts file
# a blocking reason, so a stratum with no runner cannot reach `complete`.
# A stratum is added here only while it is between its ledger and its first probe, and the entry is
# conditional on `artifacts/phase<N>/COURTS.json` being absent, so it retires itself the moment the
# first court commits. Phase 7's row was the only one it had ever held, and it went rather than
# emptied once `RT-FETCH` landed. Phase 22's row is here for the same reason and with the same
# condition: an atlas stratum lands its plan and its dependency edge in 22.0 and its first extractor
# and sensitivity court in 22.1, so the runner cannot exist in 22.0 without inventing the court
# first.
NO_RUNNER_YET: dict[int, str] = {
    22: "an atlas stratum: 22.0 lands the plan and the dependency edge, and 22.1 lands the first "
        "extractor with the FRF sensitivity court that challenges it, so the runner lands in 22.1",
}


def phase_states() -> dict[int, str]:
    """The derived phase registry, as `phase_state.py` writes it."""
    if not PHASE_STATE.is_file():
        raise SystemExit(
            f"run-courts: {PHASE_STATE.relative_to(REPO_ROOT)} is absent, so which "
            "strata are active cannot be derived; run forensics/tools/phase_state.py"
        )
    doc = json.loads(PHASE_STATE.read_text(encoding="utf-8"))
    body = doc.get("body", doc)
    out: dict[int, str] = {}
    for row in body["phases"]:
        out[int(row["phase"])] = str(row["state"])
    if not out:
        raise SystemExit("run-courts: the phase registry lists no phases")
    return out


def runner_for(phase: int) -> tuple[str, list[str]] | None:
    """The command that regenerates a phase's court evidence.

    By convention: the shell builder if the phase has one, because it also produces
    the artefact the later strata's courts link against, and that builder runs the
    phase's own court script itself; otherwise the court script.
    """
    shell = TOOLS / f"build_phase{phase}.sh"
    if shell.is_file():
        return (f"bash {shell.relative_to(REPO_ROOT)}", ["bash", str(shell)])
    script = TOOLS / f"phase{phase}_courts.py"
    if script.is_file():
        return (
            f"python3 {script.relative_to(REPO_ROOT)}",
            [sys.executable, str(script)],
        )
    return None


def courts_path(phase: int) -> Path:
    return REPO_ROOT / "artifacts" / f"phase{phase}" / "COURTS.json"


def load(path: Path) -> dict | None:
    if not path.is_file():
        return None
    doc = json.loads(path.read_text(encoding="utf-8"))
    return doc.get("body", doc)


def verdicts(body: dict | None) -> dict[str, str]:
    if not body:
        return {}
    return {str(r["court"]): str(r["verdict"]) for r in body.get("courts", [])}


def observations(body: dict | None) -> dict[str, int]:
    """Per-court observation counts, through the one accessor for the field."""
    if not body:
        return {}
    return {str(r["court"]): court_observations(r) for r in body.get("courts", [])}


# Fields that are *proven* environment-dependent, and so are removed before the
# committed and fresh records are compared. Each entry needs its own evidence: a field
# in this list is a field the comparison stops seeing, and the whole point of the change
# above is that the list is short and each line is argued.
#
# It is currently **empty**, which makes the comparison byte-for-byte modulo key order.
# The one candidate is the `staged_binaries` map, whose values are repository-relative
# paths under `artifacts/phase<N>/probes/` and are therefore identical on any runner that
# checks out the same commit; it stays out of the list until a runner is observed to
# disagree. `input digests` are *not* here either: `inputs[].sha256` is the hash of a
# committed file, which is a fact about the commit.
CANONICAL_PATHS: tuple[str, ...] = ()

# Inputs whose digest is **provenance, not candidate identity**. AGENTS.md section 22 separates
# the frozen source candidate `S` from the evidence commit `E`: adding `E` moves `HEAD` without
# changing the candidate. A `source_commit` input therefore changes across the very commit that
# lands the artefact, and a byte-for-byte comparison would fail every time. The precedent is
# `downstream_candidate_freeze.py`, which excludes `source_commit` from its identity hash for the
# same reason. The exclusion is deliberately narrow: the source-tree digest and the DSO hashes in
# the same `inputs` list are still compared, so a candidate change cannot hide behind it.
PROVENANCE_INPUT_NAMES: frozenset[str] = frozenset({"candidate-source-commit"})


def _normalise_provenance(doc: dict) -> dict:
    """Blank the digest of provenance-only inputs, leaving every candidate binding compared."""
    out = json.loads(json.dumps(doc))
    for entry in out.get("inputs") or []:
        if isinstance(entry, dict) and entry.get("name") in PROVENANCE_INPUT_NAMES:
            entry["sha256"] = "<provenance:excluded-from-comparison>"
    return out


def compare_records(committed: dict, fresh: dict) -> list[str]:
    """Every difference between the committed court record and the fresh one.

    Structural rather than textual, so a difference names the path it is at: a report
    that says "the JSON differs" sends a reader to `git diff` on a 400-line file, while
    one that says `courts[3].residual_count: 0 -> 2` is the finding.
    """
    return _walk(_normalise_provenance(committed), _normalise_provenance(fresh), "")[0]


def _walk(a: object, b: object, path: str) -> tuple[list[str], bool]:
    """Compare two JSON values, answering the differences and whether they matched."""
    if any(path == p or path.startswith(p + ".") or path.startswith(p + "[")
           for p in CANONICAL_PATHS):
        return [], True
    if isinstance(a, dict) and isinstance(b, dict):
        out: list[str] = []
        for key in sorted(set(a) | set(b)):
            if key not in a:
                out.append(f"{path}.{key}: only in this run ({b[key]!r})")
            elif key not in b:
                out.append(f"{path}.{key}: only in the committed file ({a[key]!r})")
            else:
                sub, _ = _walk(a[key], b[key], f"{path}.{key}")
                out += sub
        return out, not out
    if isinstance(a, list) and isinstance(b, list):
        out = []
        if len(a) != len(b):
            out.append(f"{path}: {len(a)} element(s) committed, {len(b)} in this run")
        for i, (x, y) in enumerate(zip(a, b)):
            sub, _ = _walk(x, y, f"{path}[{i}]")
            out += sub
        return out, not out
    if a != b:
        return [f"{path}: committed {a!r}, this run {b!r}"], False
    return [], True


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--phase", type=int, action="append", default=None,
                    help="run only this phase; repeatable")
    ap.add_argument("--list", action="store_true",
                    help="print what would be run and exit")
    args = ap.parse_args(argv)

    states = phase_states()
    active = sorted(p for p, s in states.items() if s != "not-started")
    if args.phase:
        unknown = [p for p in args.phase if p not in states]
        if unknown:
            raise SystemExit(f"run-courts: no such phase: {unknown}")
        active = sorted(args.phase)

    # The registry and the tools have to agree in both directions, and the checks run
    # before anything expensive so a drift is reported rather than paid for.
    problems: list[str] = []
    plan: list[tuple[int, str, list[str]]] = []
    # Reported rather than silently skipped, so a stratum's first subphase says out loud that
    # it has no court rather than reading as a stratum whose courts all passed.
    no_runner_yet: list[str] = []
    for phase in active:
        found = runner_for(phase)
        if found is None:
            if phase in COURTLESS:
                continue
            if phase in NO_RUNNER_YET and not courts_path(phase).exists():
                no_runner_yet.append(f"phase {phase} ({states[phase]}): {NO_RUNNER_YET[phase]}")
                continue
            problems.append(
                f"phase {phase} ({states[phase]}) is not `not-started` and has no "
                f"runner: add forensics/tools/phase{phase}_courts.py, or exempt it in "
                "COURTLESS with the reason it needs none"
            )
            continue
        plan.append((phase, found[0], found[1]))
    for phase, state in sorted(states.items()):
        if state != "not-started" or phase in active:
            continue
        if runner_for(phase) is not None and phase not in COURTLESS:
            problems.append(
                f"phase {phase} is `not-started` but has a runner on disk, so either "
                "the registry is stale or the runner belongs to another stratum"
            )
    if not plan and not problems:
        problems.append("no active phase needs a court runner, which cannot be right")
    if problems:
        print("run-courts: FAIL")
        for p in problems:
            print(f"  {p}")
        return 1

    for line in no_runner_yet:
        print(f"run-courts: no runner yet -- {line}")

    if args.list:
        for phase, command, _argv in plan:
            print(f"phase {phase:>2} ({states[phase]}): {command}")
        return 0

    # Failures are structured so the quarantine classifier can match both the
    # *item* and the *exact signature*; `detail` is the human text. A failure
    # with no matching manifest entry still blocks, exactly as it did before.
    failures: list[quarantine.Failure] = []
    exercised: set[str] = set()

    def record(item: str, digest: str, text: str, message: str) -> None:
        failures.append(quarantine.Failure(item, digest, text, message))

    for phase, command, cmd_argv in plan:
        path = courts_path(phase)
        committed = load(path)
        print(f"=== phase {phase} ({states[phase]}): {command}")
        exercised.add(f"run_courts/phase{phase}/runner")

        # Step 2: the committed file must not be readable as evidence while the
        # authority-derived one is being produced. This is the whole point: a file
        # that is present but not reproduced used to survive a green job.
        if path.exists():
            path.unlink()

        res = subprocess.run(cmd_argv, cwd=REPO_ROOT)
        fresh = load(path)
        if fresh is None:
            msg = (
                f"phase {phase}: `{command}` exited {res.returncode} and did not write "
                f"{path.relative_to(REPO_ROOT)}, so the removal above would have left "
                "the stratum with no court evidence at all"
            )
            record(f"run_courts/phase{phase}/records", quarantine.digest_text(msg), msg, msg)
            continue
        for row in fresh.get("courts", []):
            exercised.add(f"run_courts/phase{phase}/{row.get('court')}")
        # The court runners return non-zero precisely because a court failed, so the
        # exit code must not short-circuit the record: the per-court failures below
        # are the thing the quarantine classifier can match. Only a runner that exits
        # non-zero while *claiming* all_pass is an inconsistency worth its own failure.
        if not fresh.get("all_pass"):
            failed_rows = [
                r for r in fresh.get("courts", []) if str(r.get("verdict")) != "pass"
            ]
            names = sorted(str(r.get("court")) for r in failed_rows) or ["<none named>"]
            print("    all_pass false; failing courts: " + ", ".join(names))
            for row in failed_rows:
                court = str(row.get("court"))
                text = quarantine.signature_text(row)
                record(
                    f"run_courts/phase{phase}/{court}",
                    quarantine.signature_digest(row),
                    text,
                    f"phase {phase}/{court}: {text}",
                )
        elif res.returncode != 0:
            msg = (
                f"phase {phase}: `{command}` exited {res.returncode} but wrote an "
                "all_pass record; the runner's exit code and its evidence disagree"
            )
            record(f"run_courts/phase{phase}/runner", quarantine.digest_text(msg), msg, msg)
        if committed is None:
            print(f"    no committed evidence to compare against; this run is the first")
            continue

        # **The committed file must be *the file this run writes*, not merely a file
        # whose verdicts agree.** This used to compare `verdicts(committed) ==
        # verdicts(fresh)`, which left every other field of the record unguarded: a
        # committed `COURTS.json` could have its probe path, exit code, crashed flag,
        # `residual_count`, `residuals`, staged-binary paths or input digests altered
        # while its court names and verdicts stayed put, and this check would still
        # print "committed evidence reproduced". `evidence_determinism.py` cannot catch
        # it either -- court results are excluded from that tool on purpose, because
        # they are the authority venue's output rather than a generator's.
        #
        # So the comparison is `canonical(committed) == canonical(fresh)`, where
        # `canonical` removes only the fields that are *proven* environment-dependent
        # and nothing else. See `CANONICAL_PATHS` below for the list and the evidence
        # for each entry; an empty list would mean byte-for-byte, and that is the state
        # this is trying to stay near.
        diffs = compare_records(committed, fresh)
        if diffs:
            text = "\n".join(diffs)
            msg = (
                f"phase {phase}: the committed evidence is not what this run "
                f"reproduces\n" + "\n".join(f"      {d}" for d in diffs) + "\n"
                "      This run is the authority-derived one, so the committed file "
                "has to be the file this run writes -- in every field, not only in the "
                "verdicts. Regenerate and commit it."
            )
            record(
                f"run_courts/phase{phase}/reproduction",
                quarantine.digest_text(text),
                text,
                msg,
            )
            continue

        now_n = observations(fresh)
        structural = sum(1 for r in fresh.get("courts", []) if not has_transcript(r))
        print(f"    all_pass, {len(now_n)} court(s), {sum(now_n.values())} observation(s) "
              f"over {len(now_n) - structural} transcript court(s): the committed record "
              f"is exactly what this run wrote, in every field")

    try:
        manifest = quarantine.Manifest.load()
    except quarantine.ManifestError as exc:
        print("run-courts: FAIL")
        print(f"  quarantine manifest: {exc}")
        return 1

    # A complete run must exercise every entry; a `--phase` subset only proves
    # something about the phases it ran, so unexercised entries are reported as
    # skipped rather than stale. CI runs the complete form.
    result = quarantine.classify(
        manifest.entries, failures, exercised, complete=args.phase is None
    )

    for failure, entry in result.allowed:
        print(f"run-courts: QUARANTINED {entry.id} ({entry.gate_item}): {entry.summary}")
    for entry in result.stale:
        print(
            f"run-courts: RESOLVED {entry.id} ({entry.gate_item}): the quarantined "
            "failure no longer reproduces; remove the entry and regenerate the record"
        )
    for entry in result.not_exercised:
        print(
            f"run-courts: NOT-EXERCISED {entry.id} ({entry.gate_item}): a complete "
            "run must evaluate this item, so the entry proves nothing"
        )
    for entry in result.skipped:
        print(f"run-courts: SKIPPED {entry.id} ({entry.gate_item}): not evaluated by this subset run")
    for failure in result.blocking:
        print(f"run-courts: BLOCKING {failure.gate_item}")
        print(f"  {failure.detail}")

    if not result.ok:
        print("run-courts: FAIL")
        if result.allowed:
            print(
                "  tolerated by quarantine: "
                + ", ".join(sorted(entry.id for _, entry in result.allowed))
            )
        return 1

    print()
    if result.allowed:
        print(
            "run-courts: ok with quarantine: "
            + ", ".join(sorted(entry.id for _, entry in result.allowed))
            + f" ({len(result.allowed)} pre-existing failure(s) tolerated)"
        )
    print(f"run-courts: ok: {len(plan)} phase(s) re-derived from the authority")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
