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
* ``evidence/a5/POPULATIONS.json`` and ``evidence/frc`` consume
  ``evidence/etp-t4/SAFETY-SITES.json`` -> UNSAFE first.  ``evidence_graph``
  classifies those edges ``coverage`` (the enclosing population wins), so the
  dependency is declared explicitly in ``requires``.
* ``evidence/a20`` consumes the A5/A15/A17/A19 records; ``evidence/b4`` consumes
  A5/A9/A17.  Their bundle members are byte-identical payload copies, not
  independent records, so B4's only produced records are its four top-level
  files.
* ``evidence/a11/SCAN.json`` and ``evidence/a16/INVENTORY.json`` enumerate the
  A13 records as population members, so A13 precedes both freezers.
* A9 (intoto) and FRC write evidence JSON but the plan classifies them
  ``DECISION`` (D-6, D-1); they are placed before the population freezers so an
  un-skip remains correctly ordered, and are skipped here.

Exit status
-----------
``0`` every write succeeded and every available verification passed;
``1`` a write or verification failed (the failing record is named), or the
pre-flight identity check refused because ``--commit`` disagrees with the base
commit a generator pins (no record is written);
``2`` the driver cannot run (no commit, the commit does not resolve, a dirty
work tree when a population is re-pinned, or a producer is absent).

Pre-flight identity check
-------------------------
Each generator pins a ``BASE_COMMIT`` (a module constant, a ``--source-commit``
default, or a field in the record it writes).  The records these producers write
describe that identity.  Overriding it with a different ``--commit`` silently
changes what the evidence describes -- and, because derived records pin the
digests of records above them, it corrupts the population.  The driver therefore
discovers each generator's pinned identity and refuses *before the first write*
unless ``--allow-rebase`` is passed, which records the identity change for review
first.  Rebasing a record onto another base is a decision about which identity
the evidence should describe, never an engineering convenience.

The check is **per generator**.  Each generator is rendered and checked at its
own historical identity: its explicitly declared ``observed_at``, or the
identity its producer pins (a module constant, a ``--source-commit`` default,
or a record field).  The run-wide ``--commit`` is never substituted for a
missing identity; a generator that declares no identity is withheld with a
recorded decision.  An explicit ``observed_at`` does not authorise a rebase: if
it disagrees with the identity the producer pins, the run refuses, naming the
generator and the effective identity.

SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import argparse
import ast
import json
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
    pin_source: str | None = None
    #: Repository-relative prefixes under ``record`` whose files are byte-identical
    #: payload copies of *another* generator's records.  They are the artefact under
    #: test, not output this generator derives, so ownership checks must not
    #: attribute them to it: doing so invents a digest edge from an upstream record
    #: to its own copy.
    copy_aliases: tuple[str, ...] = ()
    #: The identity at which this generator's observation was taken.  When set it
    #: replaces the run-wide ``--commit`` for ``{commit}`` rendering and for the
    #: pinned-identity pre-flight; generators without one keep the run-wide
    #: identity.  It is a statement about the record, not a rebase authority.
    observed_at: str | None = None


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
    pin_source: str | None = None,
    copy_aliases: tuple[str, ...] = (),
    observed_at: str | None = None,
) -> Generator:
    return Generator(gen_id, record, requires, classification, write, verify,
                     decision, note, pin_source, copy_aliases, observed_at)


# The declared order.  ``requires`` is checked by ``_check_order`` so the
# declaration cannot silently drift from the derivation above.  The order is
# also asserted against the derivation edges ``evidence_graph`` finds between
# the records these generators write (``tests/test_freeze_order.py``): a record
# that consumes another generator's record must be written after it.
#
# ``observed_at`` states, per generator, the historical identity the record
# describes.  It mirrors the ``BASE_COMMIT`` the producer pins and is checked
# against that pin by the pre-flight: the driver does not infer an identity
# from the run commit.  A generator with no pinned identity (UNSAFE, TRACE, A5,
# A22, A26, CBOM, RENDER) declares none and is withheld from a write pass.
GENERATORS: tuple[Generator, ...] = (
    # SAFETY-SITES is upstream of A5, FRC and TRACE, so it is first.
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
        "A15",
        "evidence/a15",
        ("{python}", "evidence/a15/build_evidence.py", "--out", "evidence/a15",
         "--source-commit", "{commit}"),
        ("{python}", "evidence/a15/build_evidence.py", "--out", "evidence/a15",
         "--source-commit", "{commit}", "--check"),
        note="thresholds; omission re-runs it",
        observed_at="b099cd599b6728a7b7686a76b515ff0b67a7acc1",
    ),
    _g(
        "A17",
        "evidence/a17",
        ("{python}", "evidence/a17/build_evidence.py", "--out", "evidence/a17"),
        None,
        requires=("A15",),
        note="omission; reads and re-runs A15",
        observed_at="731b066e261ebc64cf8acb909df18d23b9b11883",
    ),
    _g(
        "A5",
        "evidence/a5",
        ("{python}", "evidence/a5/build_evidence.py", "--out", "evidence/a5"),
        None,
        requires=("UNSAFE",),
        note="completeness; POPULATIONS consumes SAFETY-SITES; no --check mode",
    ),
    _g(
        "A9",
        "evidence/a9",
        ("{python}", "evidence/a9/build_evidence.py", "--out", "evidence/a9"),
        None,
        requires=("A5",),
        classification=DECISION,
        decision="D-6",
        note="choosing the attested commit changes the attested identity",
    ),
    _g(
        "B2",
        "evidence/b2",
        ("{python}", "evidence/b2/build_evidence.py"),
        ("{python}", "evidence/b2/build_evidence.py", "--check"),
        requires=("A9",),
        note="timestamp; TOKENS/TIMES/VERIFICATION consume the A9 statements",
        observed_at="ebc539869",
    ),
    _g(
        "A19",
        "evidence/a19",
        ("{python}", "evidence/a19/build_evidence.py", "--out", "evidence/a19"),
        None,
        requires=("TRACE",),
        note="corrections; PROPAGATION consumes TRACEABILITY; no --check mode",
        observed_at="f45cacbd2ccd3b7804e16cdbc804c2cb9b373060",
    ),
    _g(
        "A20",
        "evidence/a20",
        ("{python}", "evidence/a20/build_evidence.py", "--out", "evidence/a20"),
        None,
        requires=("A5", "A15", "A17", "A19"),
        note="policy decision over the A5/A15/A17/A19 records; no --check mode",
        observed_at="a1c3fa61b4c225ea002e321e0ab50937253101e0",
    ),
    _g(
        "B4",
        "evidence/b4",
        ("{python}", "evidence/b4/build_evidence.py", "--out", "evidence/b4"),
        ("{python}", "evidence/b4/build_evidence.py", "--check"),
        requires=("A5", "A9", "A17"),
        note=("publication bundle over A5/A9/A17; bundle members are payload "
              "copies, not independent records"),
        copy_aliases=("evidence/b4/BUNDLE/",),
        observed_at="dc5855733d6c98095425b4f1a36655afaec866ce",
    ),
    _g(
        "A22",
        "evidence/a22",
        ("{python}", "evidence/a22/build_evidence.py", "--out", "evidence/a22"),
        None,
        note="adversarial qualification; no --check mode",
        pin_source="forensics/tools/adversarial_qualification.py",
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
        observed_at="2ed2cd79f",
    ),
    _g(
        "FRC",
        "evidence/frc",
        ("{python}", "evidence/frc/build_evidence.py", "--out", "evidence/frc"),
        ("{python}", "evidence/frc/build_evidence.py", "--out", "evidence/frc", "--check"),
        requires=("UNSAFE",),
        classification=DECISION,
        decision="D-1",
        note="inventory 15->25 and the admitted Kani must be reviewed first",
    ),
    # A13 writes records that both population freezers enumerate, so it is
    # upstream of A16 and A11 rather than after them.
    _g(
        "A13",
        "evidence/a13",
        ("{python}", "evidence/a13/build_evidence.py", "--out", "evidence/a13",
         "--source-commit", "{commit}"),
        None,
        requires=("A5", "A9"),
        classification=NEEDS_BUILD,
        note="requires artifacts/phase2/install/lib/libcrypto.so.3 rebuilt twice",
        observed_at="6b33f1caa",
    ),
    _g(
        "A16",
        "evidence/a16",
        ("{python}", "evidence/a16/build_evidence.py", "--out", "evidence/a16",
         "--source-commit", "{commit}", "--freeze-population", "{commit}"),
        None,
        requires=("A15", "A17", "A5", "A9", "B2", "A19", "A20", "B4", "A22", "A26",
                  "B8", "FRC", "A13", "UNSAFE", "TRACE"),
        note="freezes every evidence-JSON member except the A11 cut and its own",
        observed_at="e946294ff0950d704852d06e79abd2d2bf30d60a",
    ),
    _g(
        "A11",
        "evidence/a11",
        ("{python}", "evidence/a11/build_evidence.py", "--out", "evidence/a11",
         "--source-commit", "{commit}", "--freeze-population", "{commit}"),
        ("{python}", "forensics/tools/harden.py", "scan", "--frozen", "evidence/a11/SCAN.json"),
        requires=("A16", "A15", "A17", "A5", "A9", "B2", "A19", "A20", "B4", "A22",
                  "A26", "B8", "FRC", "A13", "UNSAFE", "TRACE"),
        note="freezes every evidence-JSON member except evidence/a11/",
        observed_at="ceef3c6f33e2aee8b0fb8468b1c8599d95ea6fde",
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


def _render(argv: tuple[str, ...], identity: str) -> list[str]:
    """Render ``{python}`` and ``{commit}`` at one resolved identity.

    ``identity`` is a generator's own declared or pinned historical identity; the
    run-wide ``--commit`` is never substituted for it.  A generator without an
    identity is withheld by the caller rather than rendered here.
    """
    return [
        sys.executable if part == "{python}" else identity if part == "{commit}" else part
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


#: Module constants a producer uses to declare the source identity its records
#: describe.  The longest value wins (``BASE_COMMIT_LONG`` over a short hash).
PIN_CONSTANTS = (
    "BASE_COMMIT_LONG",
    "SOURCE_COMMIT_LONG",
    "BASE_COMMIT",
    "SOURCE_COMMIT",
    "DEFAULT_COMMIT",
    "BASE_COMMIT_SHORT",
)

#: Fields a record carries when the pin lives in the record rather than in code.
PIN_RECORD_KEYS = (
    "baseCommitLong",
    "base_commit_long",
    "baseCommit",
    "base_commit",
    "sourceCommit",
    "source_commit",
)


@dataclass(frozen=True)
class PinRow:
    generator: Generator
    pinned: str | None
    origin: str
    status: str
    #: The identity this generator is actually checked and rendered at.
    effective: str | None = None
    #: ``observed_at`` or ``run-commit``; printed so a reader can tell which
    #: identity the comparison used.
    identity: str = "run-commit"


def _pin_script(generator: Generator) -> str | None:
    if generator.pin_source is not None:
        return generator.pin_source
    if generator.write is not None and len(generator.write) >= 2:
        return generator.write[1]
    return None


def _constant_pins(path: Path) -> list[str]:
    """Read declared ``BASE_COMMIT``-style constants without executing code."""
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"))
    except (OSError, SyntaxError, UnicodeDecodeError):
        return []
    found: list[str] = []
    for node in tree.body:
        if isinstance(node, ast.Assign):
            names = [t.id for t in node.targets if isinstance(t, ast.Name)]
            value = node.value
        elif isinstance(node, ast.AnnAssign):
            names = [node.target.id] if isinstance(node.target, ast.Name) else []
            value = node.value
        else:
            continue
        if not isinstance(value, ast.Constant) or not isinstance(value.value, str):
            continue
        if any(name in PIN_CONSTANTS for name in names):
            found.append(value.value)
    return found


def _record_pins(record: str) -> list[str]:
    """Read a pin from a record file; directory records are not scanned."""
    path = REPO_ROOT / record
    if not path.is_file():
        return []
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeDecodeError):
        return []
    if not isinstance(document, dict):
        return []
    return [
        document[key]
        for key in PIN_RECORD_KEYS
        if isinstance(document.get(key), str)
    ]


def _discover_pin(generator: Generator) -> tuple[str | None, str]:
    script = _pin_script(generator)
    if script is not None:
        values = _constant_pins(REPO_ROOT / script)
        if values:
            return max(values, key=len), f"constant in {script}"
    values = _record_pins(generator.record)
    if values:
        return max(values, key=len), f"field in {generator.record}"
    return None, "none declared"


def _matches(requested: str, pinned: str) -> bool:
    wanted = requested.strip().lower()
    pinned = pinned.strip().lower()
    return bool(pinned) and (wanted.startswith(pinned) or pinned.startswith(wanted))


def _effective_identity(
    generator: Generator, pinned: str | None
) -> tuple[str | None, str]:
    """Return ``(identity, source)`` for rendering and the pre-flight.

    The generator's explicitly declared ``observed_at`` wins; otherwise the
    identity its producer pins is used.  ``(None, "withheld")`` means the
    generator declares no identity and must be skipped, never rendered at the
    run-wide ``--commit``.
    """
    if generator.observed_at:
        return generator.observed_at, "observed_at"
    if pinned:
        return pinned, "pinned"
    return None, "withheld"


def _pin_rows() -> list[PinRow]:
    rows: list[PinRow] = []
    for generator in GENERATORS:
        if generator.write is None:
            continue
        pinned, origin = _discover_pin(generator)
        if generator.classification == DECISION:
            effective, identity = _effective_identity(generator, pinned)
            status = "SKIP-DECISION"
        elif pinned is None:
            # No declared identity: the run commit is not a substitute.
            effective, identity = None, "withheld"
            status = "WITHHELD"
        else:
            effective, identity = _effective_identity(generator, pinned)
            status = "match" if _matches(effective, pinned) else "MISMATCH"
        rows.append(PinRow(generator, pinned, origin, status, effective, identity))
    return rows


def _print_pins(commit: str, rows: list[PinRow]) -> None:
    print(
        f"freeze_all: pinned-identity pre-flight (run commit {commit}; "
        f"identities are per generator):"
    )
    for row in rows:
        pinned = row.pinned or "<none>"
        effective = row.effective or "<none>"
        print(
            f"  {row.generator.id:<7} pinned={pinned:<42} "
            f"effective={effective[:9]} ({row.identity}) {row.status}"
        )
        if row.status == "MISMATCH":
            print(f"      origin: {row.origin}")


def _identity_refusal(rows: list[PinRow], commit: str) -> int:
    print(
        "freeze_all: REFUSED: a generator's effective identity disagrees with the "
        "base commit it pins; no record was written.",
        file=sys.stderr,
    )
    for row in rows:
        if row.status == "MISMATCH":
            effective = row.effective or commit
            print(
                f"  {row.generator.id}: effective {effective} ({row.identity}) "
                f"!= pinned {row.pinned} ({row.origin})",
                file=sys.stderr,
            )
    print(
        "freeze_all: a base-commit rebase changes the identity the record describes; "
        "it is a decision, not a convenience. Pass --allow-rebase to record it "
        "explicitly for review.",
        file=sys.stderr,
    )
    return 1


def _print_rebase(rows: list[PinRow], commit: str) -> None:
    print("freeze_all: --allow-rebase: the base identity of these records will move:")
    for row in rows:
        if row.status == "MISMATCH":
            effective = row.effective or commit
            print(f"  {row.generator.id}: {row.pinned} -> {effective} ({row.identity})")


def _record_rebase(rows: list[PinRow], commit: str) -> Path:
    directory = REPO_ROOT / "forensics" / "freeze-rebases"
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"REBASE-{commit[:9]}.json"
    document = {
        "note": (
            "A base-commit rebase changes the identity a record describes. This is "
            "recorded before the same run rewrites the records, so the identity "
            "change is visible for review rather than applied silently."
        ),
        "requestedCommit": commit,
        "requestedCommitShort": commit[:9],
        "rebasedGenerators": [
            {
                "id": row.generator.id,
                "previousPinnedBase": row.pinned,
                "effectiveIdentity": row.effective,
                "identitySource": row.identity,
                "origin": row.origin,
            }
            for row in rows
            if row.status == "MISMATCH"
        ],
    }
    path.write_text(
        json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(f"freeze_all: recorded rebase for review: {path.relative_to(REPO_ROOT)}")
    return path


def _git(*arguments: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-c", "safe.directory=*", "-C", str(REPO_ROOT), *arguments],
        capture_output=True,
        text=True,
    )


def _print_plan(commit: str | None, rows: list[PinRow]) -> None:
    identities = {row.generator.id: row for row in rows}
    print(f"freeze_all: commit {commit or '<commit>'} repo {REPO_ROOT}")
    for index, generator in enumerate(GENERATORS, start=1):
        print(f"{index:2d}. {generator.id:<7} [{generator.classification}] {generator.record}")
        if generator.requires:
            print(f"    requires: {', '.join(generator.requires)}")
        if generator.note:
            print(f"    note: {generator.note}")
        if generator.classification == DECISION:
            print(f"    SKIP (DECISION {generator.decision}): not run")
        row = identities.get(generator.id)
        identity = row.effective if row is not None else None
        if row is not None and row.status == "WITHHELD":
            print(
                "    write:  WITHHELD (no pinned identity; the run commit is "
                "not substituted)"
            )
            if generator.verify is not None:
                print(
                    "    verify: WITHHELD (no pinned identity; the run commit is "
                    "not substituted)"
                )
            continue
        # A DECISION command is shown for review but never run; render it at its
        # own identity when it declares one, otherwise leave the token unresolved.
        shown = identity if identity is not None else (commit or "<commit>")
        if generator.write is not None:
            print(f"    write:  {' '.join(_render(generator.write, shown))}")
        if generator.verify is not None:
            print(f"    verify: {' '.join(_render(generator.verify, shown))}")
        elif generator.write is not None:
            print("    verify: NONE (no producer verification mode)")
    if DECISION_REVIEW:
        print("freeze_all: plan DECISION items skipped (no in-tree writer):")
        for decision, items, question in DECISION_REVIEW:
            print(f"  - {decision} {items}: {question}")


def _run(label: str, argv: tuple[str, ...], identity: str) -> int:
    command = _render(argv, identity)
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
                        help="list the order, pinned identities and commands without running them")
    parser.add_argument(
        "--allow-rebase",
        action="store_true",
        help=(
            "permit a write pass whose base-commit rebase is recorded as a change "
            "of identity for review before any record is rewritten"
        ),
    )
    arguments = parser.parse_args(argv)

    _check_order()

    if arguments.commit is None:
        if not arguments.dry_run:
            print("freeze_all: --commit is required for a write pass", file=sys.stderr)
            return 2
        _print_plan(None, _pin_rows())
        print(
            "freeze_all: dry-run without --commit: each generator is rendered at "
            "its own pinned identity; --commit is only required for a write pass"
        )
        return 0

    resolved = _git("rev-parse", "--verify", "--quiet", f"{arguments.commit}^{{commit}}")
    if resolved.returncode != 0 or not resolved.stdout.strip():
        print(f"freeze_all: cannot resolve commit {arguments.commit}", file=sys.stderr)
        return 2
    commit = resolved.stdout.strip()

    rows = _pin_rows()
    mismatched = any(row.status == "MISMATCH" for row in rows)
    identities = {row.generator.id: row.effective for row in rows}
    withheld = {row.generator.id for row in rows if row.status == "WITHHELD"}

    if arguments.dry_run:
        _print_plan(commit, rows)
        _print_pins(commit, rows)
        if mismatched and arguments.allow_rebase:
            _print_rebase(rows, commit)
            print(
                "freeze_all: dry-run: a write pass with --allow-rebase would record "
                "the rebase before rewriting any record"
            )
        return 0

    # The identity pre-flight runs *before* the dirty-tree check and before the
    # first write: a disagreement must refuse, not damage a record.
    if mismatched and not arguments.allow_rebase:
        return _identity_refusal(rows, commit)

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

    _print_plan(commit, rows)
    _print_pins(commit, rows)
    if mismatched:
        _print_rebase(rows, commit)
        _record_rebase(rows, commit)

    for generator in GENERATORS:
        if generator.classification == DECISION:
            print(
                f"freeze_all: SKIP {generator.id}: DECISION {generator.decision} "
                f"({generator.note})"
            )
            continue
        if generator.write is None:
            continue
        identity = identities.get(generator.id)
        if identity is None:
            print(
                f"freeze_all: WITHHOLD {generator.id}: no pinned identity; the run "
                f"commit is not substituted (recorded decision)"
            )
            continue
        code = _run(generator.id, generator.write, identity)
        if code != 0:
            print(f"freeze_all: stopped at {generator.id}; no later record was written",
                  file=sys.stderr)
            return 1

    no_verify: list[str] = []
    for generator in GENERATORS:
        if generator.classification == DECISION or generator.write is None:
            continue
        identity = identities.get(generator.id)
        if identity is None:
            continue
        if generator.verify is None:
            no_verify.append(generator.id)
            continue
        code = _run(f"{generator.id} verify", generator.verify, identity)
        if code != 0:
            print(f"freeze_all: verification failed: {generator.id}", file=sys.stderr)
            return 1

    print("freeze_all: write pass complete")
    if withheld:
        print(
            "freeze_all: withheld (no pinned identity): "
            + ", ".join(sorted(withheld))
        )
    if no_verify:
        print("freeze_all: no producer verification mode: " + ", ".join(no_verify))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
