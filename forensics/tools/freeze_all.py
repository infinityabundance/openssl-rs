#!/usr/bin/env python3
"""freeze_all.py -- run the record generators in one declared dependency order.

Why this exists
---------------
Hand-sequencing a freeze does not converge: every derived record pins the digests
of records above it, so a scoped re-pin leaves one population bound to one
identity and the verification bound to another.  This driver fixes the *order*
in one place, runs the write pass, then runs each record's own verification mode.
It does not make a judgment call: the plan's ``DECISION`` items are printed and
skipped, never resolved.  Restoring consistency is not validating the
observations and is not resolving a decision.

Derivation of the order (read from the builders' inputs)
--------------------------------------------------------
* ``evidence/a17/build_evidence.py`` re-runs and reads A15 (``rerun_a15``,
  ``A15_MEMBERS``) -> A17 after A15.
* ``forensics/tools/etp_t1_seed.py`` reads ``evidence/etp-t4/SAFETY-SITES.json``
  and ``AXIOMS.json`` from the working tree (``T4_SITES``/``T4_AXIOMS``), and
  ``forensics/tools/unsafe_obligations.py inventory`` writes ``SAFETY-SITES.json``
  -> unsafe_obligations before traceability.  This is the reverse of the plan's
  prose order and the code is the authority.
* ``evidence/a11/build_evidence.py`` freezes ``h.SCAN_GLOB`` (``evidence/*.json``)
  less ``evidence/a11/`` -> A11 pins every evidence-JSON writer above it.
* ``evidence/a16/build_evidence.py`` freezes ``evidence/*.json`` less the
  declared A11 cut and its own records -> A16 pins every evidence-JSON writer
  above it; A11 additionally pins A16's records -> A16 before A11.
* ``forensics/tools/cbom_export.py`` writes ``docs/CAMPAIGN-B/cbom.cdx.json``,
  not evidence JSON -> no population edge.
* ``evidence/a13`` reads a prebuilt artefact and ``render_docs`` reads
  ``atlas-refresh/`` -> ``NEEDS_BUILD``.
* A9 (intoto) and FRC write evidence JSON but the plan classifies them
  ``DECISION`` (D-6, D-1); they are placed before the population freezers so an
  un-skip remains correctly ordered, and are skipped here.

Exit status
-----------
``0`` every write succeeded and every available verification passed;
``1`` a write or verification failed (the failing record is named);
``2`` the driver cannot run (no commit, the commit does not resolve, a dirty
work tree when a population is re-pinned, or a producer is absent).

SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import argparse
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]

MECHANICAL = "MECHANICAL"
NEEDS_BUILD = "NEEDS_BUILD"
DECISION = "DECISION"


@dataclass(frozen=True)
class Generator:
    id: str
    record: str
    requires: tuple[str, ...]
    classification: str
    write: tuple[str, ...] | None = None
    verify: tuple[str, ...] | None = None
    decision: str | None = None
    note: str = ""


def _g(
    gen_id: str,
    record: str,
    write: tuple[str, ...] | None,
    verify: tuple[str, ...] | None,
    *,
    requires: tuple[str, ...] = (),
    classification: str = MECHANICAL,
    decision: str | None = None,
    note: str = "",
) -> Generator:
    return Generator(gen_id, record, requires, classification, write, verify, decision, note)


# The declared order.  ``requires`` is checked by ``_check_order`` so the
# declaration cannot silently drift from the derivation above.
GENERATORS: tuple[Generator, ...] = (
    _g(
        "A15",
        "evidence/a15",
        ("{python}", "evidence/a15/build_evidence.py", "--out", "evidence/a15",
         "--source-commit", "{commit}"),
        ("{python}", "evidence/a15/build_evidence.py", "--out", "evidence/a15",
         "--source-commit", "{commit}", "--check"),
        note="thresholds; omission re-runs it",
    ),
    _g(
        "A17",
        "evidence/a17",
        ("{python}", "evidence/a17/build_evidence.py", "--out", "evidence/a17"),
        None,
        requires=("A15",),
        note="omission; reads and re-runs A15",
    ),
    _g(
        "A5",
        "evidence/a5",
        ("{python}", "evidence/a5/build_evidence.py", "--out", "evidence/a5"),
        None,
        note="completeness; no --check mode",
    ),
    _g(
        "B2",
        "evidence/b2",
        ("{python}", "evidence/b2/build_evidence.py"),
        ("{python}", "evidence/b2/build_evidence.py", "--check"),
        note="timestamp",
    ),
    _g(
        "A19",
        "evidence/a19",
        ("{python}", "evidence/a19/build_evidence.py", "--out", "evidence/a19"),
        None,
        note="corrections; no --check mode",
    ),
    _g(
        "A22",
        "evidence/a22",
        ("{python}", "evidence/a22/build_evidence.py", "--out", "evidence/a22"),
        None,
        note="adversarial qualification; no --check mode",
    ),
    _g(
        "A26",
        "evidence/a26",
        ("{python}", "evidence/a26/build_evidence.py", "--out", "evidence/a26"),
        None,
        note="verification economics; no --check mode",
    ),
    _g(
        "B8",
        "evidence/b8",
        ("{python}", "evidence/b8/build_evidence.py", "--out", "evidence/b8"),
        ("{python}", "evidence/b8/build_evidence.py", "--out", "evidence/b8", "--check"),
        note="continuous enforcement",
    ),
    _g(
        "FRC",
        "evidence/frc",
        ("{python}", "evidence/frc/build_evidence.py", "--out", "evidence/frc"),
        ("{python}", "evidence/frc/build_evidence.py", "--out", "evidence/frc", "--check"),
        classification=DECISION,
        decision="D-1",
        note="inventory 15->25 and the admitted Kani must be reviewed first",
    ),
    _g(
        "A9",
        "evidence/a9",
        ("{python}", "evidence/a9/build_evidence.py", "--out", "evidence/a9"),
        None,
        classification=DECISION,
        decision="D-6",
        note="choosing the attested commit changes the attested identity",
    ),
    _g(
        "CBOM",
        "docs/CAMPAIGN-B/cbom.cdx.json",
        ("{python}", "forensics/tools/cbom_export.py",
         "--graph", "docs/CAMPAIGN-B/assumptions.json",
         "--output", "docs/CAMPAIGN-B/cbom.cdx.json"),
        None,
        note="writes documentation, not evidence JSON",
    ),
    _g(
        "UNSAFE",
        "forensics/tools/unsafe_obligations.py",
        ("{python}", "forensics/tools/unsafe_obligations.py", "inventory"),
        ("{python}", "forensics/tools/unsafe_obligations.py", "validate"),
        note="writes evidence/etp-t4/SAFETY-SITES.json (AXIOMS is not regenerated by 'inventory')",
    ),
    _g(
        "TRACE",
        "evidence/etp-t1/TRACEABILITY.json",
        ("{python}", "forensics/tools/etp_t1_seed.py",
         "--output", "evidence/etp-t1/TRACEABILITY.json"),
        None,
        requires=("UNSAFE",),
        note="reads the ETP-T4 records from the working tree; no --check mode",
    ),
    _g(
        "A16",
        "evidence/a16",
        ("{python}", "evidence/a16/build_evidence.py", "--out", "evidence/a16",
         "--source-commit", "{commit}", "--freeze-population", "{commit}"),
        None,
        requires=("A15", "A17", "A5", "B2", "A19", "A22", "A26", "B8", "FRC", "A9",
                  "UNSAFE", "TRACE"),
        note="freezes every evidence-JSON member except the A11 cut and its own",
    ),
    _g(
        "A11",
        "evidence/a11",
        ("{python}", "evidence/a11/build_evidence.py", "--out", "evidence/a11",
         "--source-commit", "{commit}", "--freeze-population", "{commit}"),
        ("{python}", "forensics/tools/harden.py", "scan", "--frozen", "evidence/a11/SCAN.json"),
        requires=("A16", "A15", "A17", "A5", "B2", "A19", "A22", "A26", "B8", "FRC", "A9",
                  "UNSAFE", "TRACE"),
        note="freezes every evidence-JSON member except evidence/a11/",
    ),
    _g(
        "A13",
        "evidence/a13",
        ("{python}", "evidence/a13/build_evidence.py", "--out", "evidence/a13",
         "--source-commit", "{commit}"),
        None,
        classification=NEEDS_BUILD,
        note="requires artifacts/phase2/install/lib/libcrypto.so.3 rebuilt twice",
    ),
    _g(
        "RENDER",
        "docs",
        ("{python}", "forensics/tools/render_docs.py", "--write"),
        ("{python}", "forensics/tools/render_docs.py", "--check"),
        classification=NEEDS_BUILD,
        note="requires atlas-refresh/build-<version>.json from a real build",
    ),
)

# Plan decisions with no in-tree writer; printed so they are never silently
# resolved.  D-1 and D-6 have generator entries above; these do not.
DECISION_REVIEW: tuple[tuple[str, str, str], ...] = (
    ("D-2", "spec_guard", "remove wide_mul_x86 from docs/PERFORMANCE-FRONTIER.md or narrow the guard"),
    ("D-3", "instrument_qualify", "install binsec, or introduce NOT_RUN/IQ_INSTRUMENT_ABSENT"),
    ("D-4", "sarif_adapter / evidence_preservation", "explain 51->49 before changing any total"),
    ("D-5", "protocol_audit", "which external auditors are in scope, and what 'established' means without them"),
    ("D-7", "etp_claims / quarantine / binary_assurance", "re-sealing, re-pinning or host-toolchain binding changes a claim"),
    ("D-8", "location_fidelity / performance_admission / performance_classification", "re-projected line numbers, reference digests and admitted registers have no in-tree writer"),
)


def _render(argv: tuple[str, ...], commit: str) -> list[str]:
    return [
        sys.executable if part == "{python}" else commit if part == "{commit}" else part
        for part in argv
    ]


def _check_order() -> None:
    """Refuse a declared order that violates a ``requires`` edge."""
    seen: set[str] = set()
    for generator in GENERATORS:
        missing = [dependency for dependency in generator.requires if dependency not in seen]
        if missing:
            raise SystemExit(
                f"freeze_all: declared order violates a dependency: "
                f"{generator.id} requires {', '.join(missing)}"
            )
        seen.add(generator.id)


def _git(*arguments: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-c", "safe.directory=*", "-C", str(REPO_ROOT), *arguments],
        capture_output=True,
        text=True,
    )


def _print_plan(commit: str) -> None:
    print(f"freeze_all: commit {commit or '<commit>'} repo {REPO_ROOT}")
    for index, generator in enumerate(GENERATORS, start=1):
        print(f"{index:2d}. {generator.id:<7} [{generator.classification}] {generator.record}")
        if generator.requires:
            print(f"    requires: {', '.join(generator.requires)}")
        if generator.note:
            print(f"    note: {generator.note}")
        if generator.classification == DECISION:
            print(f"    SKIP (DECISION {generator.decision}): not run")
        if generator.write is not None:
            print(f"    write:  {' '.join(_render(generator.write, commit))}")
        if generator.verify is not None:
            print(f"    verify: {' '.join(_render(generator.verify, commit))}")
        elif generator.write is not None:
            print("    verify: NONE (no producer verification mode)")
    if DECISION_REVIEW:
        print("freeze_all: plan DECISION items skipped (no in-tree writer):")
        for decision, items, question in DECISION_REVIEW:
            print(f"  - {decision} {items}: {question}")


def _run(label: str, argv: tuple[str, ...], commit: str) -> int:
    command = _render(argv, commit)
    print(f"freeze_all: run {label}: {' '.join(command)}", flush=True)
    result = subprocess.run(command, cwd=str(REPO_ROOT), capture_output=True, text=True)
    if result.returncode != 0:
        output = (result.stderr or "").strip() or (result.stdout or "").strip()
        tail = "\n".join(output.splitlines()[-20:])
        print(
            f"freeze_all: FAILED {label} (exit {result.returncode})\n{tail}",
            file=sys.stderr,
        )
    return result.returncode


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--commit", default=None, help="the identity every record is bound to")
    parser.add_argument("--dry-run", action="store_true",
                        help="list the order and commands without running them")
    arguments = parser.parse_args(argv)

    _check_order()

    if arguments.commit is None:
        if not arguments.dry_run:
            print("freeze_all: --commit is required for a write pass", file=sys.stderr)
            return 2
        _print_plan("<commit>")
        return 0

    resolved = _git("rev-parse", "--verify", "--quiet", f"{arguments.commit}^{{commit}}")
    if resolved.returncode != 0 or not resolved.stdout.strip():
        print(f"freeze_all: cannot resolve commit {arguments.commit}", file=sys.stderr)
        return 2
    commit = resolved.stdout.strip()

    if not arguments.dry_run:
        status = _git("status", "--porcelain")
        if status.returncode != 0:
            print(f"freeze_all: git status failed: {status.stderr.strip()}", file=sys.stderr)
            return 2
        if status.stdout.strip():
            print(
                "freeze_all: working tree is dirty; --freeze-population binds the "
                "commit's blobs while the producers read the working tree",
                file=sys.stderr,
            )
            return 2

    _print_plan(commit)
    if arguments.dry_run:
        return 0

    for generator in GENERATORS:
        if generator.classification == DECISION:
            print(
                f"freeze_all: SKIP {generator.id}: DECISION {generator.decision} "
                f"({generator.note})"
            )
            continue
        if generator.write is None:
            continue
        code = _run(generator.id, generator.write, commit)
        if code != 0:
            print(f"freeze_all: stopped at {generator.id}; no later record was written",
                  file=sys.stderr)
            return 1

    no_verify: list[str] = []
    for generator in GENERATORS:
        if generator.classification == DECISION or generator.write is None:
            continue
        if generator.verify is None:
            no_verify.append(generator.id)
            continue
        code = _run(f"{generator.id} verify", generator.verify, commit)
        if code != 0:
            print(f"freeze_all: verification failed: {generator.id}", file=sys.stderr)
            return 1

    print("freeze_all: write pass complete")
    if no_verify:
        print("freeze_all: no producer verification mode: " + ", ".join(no_verify))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
