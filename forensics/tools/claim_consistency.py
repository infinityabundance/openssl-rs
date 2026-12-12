#!/usr/bin/env python3
"""Fail when a document asserts ``SAFE_COMPATIBLE`` graduation without a receipt.

The campaign has repeatedly produced prose that survives the artifact it
described: a graduation sentence keeps saying ``SAFE_COMPATIBLE`` after the
receipt that backed it was superseded or recorded ``false``.  This check makes
that stale claim detectable on a clean checkout.

Rule
----
Walk the tracked Markdown under ``docs/**/*.md``, ``forensics/memory-safety/**/*.md``
and ``README.md``.  A **positive assertion** is a line that

* contains ``SAFE_COMPATIBLE``, and
* contains a positive token (``true``, ``issued``, ``graduated``/``graduation``,
  ``discharged``) or has a Markdown table cell equal to ``DONE``, and
* contains **no** negation/refutation token (``not``, ``cannot``, ``false``,
  ``refut*``, ``supersed*``, ``retract``, ``risk accept``, ``0/33``,
  ``no SAFE_COMPATIBLE``, ``not issued``, ``pending``, ``PARTIAL``).

Lines that are not assertions are skipped before that test: a Markdown heading,
a table column definition (the token is the first cell), a claim-algebra
identifier (``EG_SAFE_COMPATIBLE_*``/``*_UNBOUND``), or a backtick quotation of
the token without an adjacent positive verb.

Explicit historical exceptions live in ``HISTORICAL_EXEMPTIONS``.  An exception
is substring-scoped (the recorded path *and* the recorded substring), never
file-scoped, and is verified on every run: the substring must still occur in
the file, ``superseded_by`` must name an existing document, and the reason
must be non-empty.  A stale or malformed exception is itself a failure, so an
exception cannot rot into a blanket permit.

Each positive assertion must cite a receipt on the same line or the next three
lines: a path matching ``docs/CLOSURE-[A-Z]+-RUN-\\d+\\.md`` or a JSON path.

* A cited ``docs/CLOSURE-*-RUN-*.md`` receipt must contain a ``safe_compatible``
  value that is literally ``true``.
* A cited JSON receipt is read with ``jq`` at ``.verdict.safe_compatible``; a
  JSON file that does not carry that key is not a graduation receipt and does
  not count as a citation.

A positive assertion with no recognized receipt, or one that cites a receipt
whose value is not ``true``, is a finding printed as ``file:line``.

This module reports; it never edits a document.

Usage
-----
    python3 forensics/tools/claim_consistency.py            # --check (default)
    python3 forensics/tools/claim_consistency.py --list
    python3 forensics/tools/claim_consistency.py --negative-control
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path

SAFE = "SAFE_COMPATIBLE"

#: A line is a positive assertion only if it carries one of these tokens.
POSITIVE_PATTERNS = (
    re.compile(r"\btrue\b", re.IGNORECASE),
    re.compile(r"\bissued\b", re.IGNORECASE),
    re.compile(r"\bgraduat", re.IGNORECASE),  # graduated / graduation
    re.compile(r"\bdischarged\b", re.IGNORECASE),
)

#: Negation/refutation tokens suppress a positive reading of the line.
#: ``not`` and ``pending``/``partial`` are matched on word boundaries so that
#: ``annotation``/``note`` and ``partially`` do not hide a real assertion;
#: ``cannot`` is listed because its ``not`` has no preceding word boundary.
NEGATION_PATTERNS = (
    re.compile(r"\bnot\b", re.IGNORECASE),
    re.compile(r"\bcannot\b", re.IGNORECASE),
    re.compile(r"false", re.IGNORECASE),
    re.compile(r"refut", re.IGNORECASE),
    re.compile(r"supersed", re.IGNORECASE),
    re.compile(r"retract", re.IGNORECASE),
    re.compile(r"risk[ _-]accept", re.IGNORECASE),
    re.compile(r"0\s*/\s*33", re.IGNORECASE),
    re.compile(r"\bpending\b", re.IGNORECASE),
    re.compile(r"\bpartial\b", re.IGNORECASE),
    # ``no SAFE_COMPATIBLE``, tolerating ``no `SAFE_COMPATIBLE``` and a single
    # decorated/intervening token (``no verified-release/SAFE_COMPATIBLE``).
    re.compile(r"\bno\b\s+\S*SAFE_COMPATIBLE", re.IGNORECASE),
    # Release notes: ``no verified-release or `SAFE_COMPATIBLE` claim``.
    re.compile(r"\bno\b[^|]{0,48}SAFE_COMPATIBLE[^|]{0,24}\bclaim\b",
               re.IGNORECASE),
    re.compile(r"\bnot\s+issued\b", re.IGNORECASE),
)

#: A table row whose first cell is the bare/decorated token is a column
#: definition (``| `SAFE_COMPATIBLE` | meaning |``), not a result claim.
TABLE_DEFINITION = re.compile(
    r"^\s*\|?\s*[*`_]*SAFE_COMPATIBLE[*`_]*\s*\|", re.IGNORECASE
)

#: Claim-algebra identifiers name a condition, not a graduated family.
CLAIM_ALGEBRA_ID = re.compile(r"EG_SAFE_COMPATIBLE|_UNBOUND\b")

#: A backtick quotation of the token.  A quoted token is an assertion only when
#: a positive verb applies next to the quotation.
QUOTED_SAFE = re.compile(r"`[^`\n]*SAFE_COMPATIBLE[^`\n]*`")
POSITIVE_VERBS = re.compile(
    r"\b(?:true|issued|graduated|discharged)\b", re.IGNORECASE
)
QUOTE_CONTEXT = 30

#: Explicit historical exceptions: ``(path, substring, reason, superseded_by)``.
#: Each is substring-scoped and verified by :func:`verify_exemptions`.
HISTORICAL_EXEMPTIONS: tuple[tuple[str, str, str, str], ...] = (
    (
        "README.md",
        "`SAFE_COMPATIBLE` issued for `ssh` and `sshd` at candidate b85c",
        "b85c was reconciled as a principal risk acceptance, not a "
        "SAFE_COMPATIBLE graduation (ETP0-CLM-032 SUPERSEDED)",
        "docs/STATUS-2026-12-08.md",
    ),
    (
        "forensics/memory-safety/campaign/safe-c33/STATUS-2026-10-20.md",
        "`SAFE_COMPATIBLE` issued for `ssh`/`sshd` at b85c on 2026-11-17",
        "b85c was reconciled as a principal risk acceptance, not a "
        "SAFE_COMPATIBLE graduation (ETP0-CLM-032 SUPERSEDED)",
        "docs/STATUS-2026-12-08.md",
    ),
    (
        "forensics/memory-safety/campaign/safe-c33/STATUS-2026-10-20.md",
        "`SAFE_COMPATIBLE` issued for `ssh` and `sshd` at candidate b85c",
        "b85c was reconciled as a principal risk acceptance, not a "
        "SAFE_COMPATIBLE graduation (ETP0-CLM-032 SUPERSEDED)",
        "docs/STATUS-2026-12-08.md",
    ),
    (
        "forensics/memory-safety/campaign/safe-c33/STATUS-2026-10-20.md",
        "`SAFE_COMPATIBLE` is 1/33.",
        "b85c was reconciled as a principal risk acceptance, not a "
        "SAFE_COMPATIBLE graduation (ETP0-CLM-032 SUPERSEDED)",
        "docs/STATUS-2026-12-08.md",
    ),
)

#: A Markdown table row whose cell content is exactly ``DONE``.
DONE_CELL = re.compile(r"(?:^|\|)\s*DONE\s*(?:\||$)", re.IGNORECASE)

CLOSURE_RE = re.compile(r"docs/CLOSURE-[A-Z]+-RUN-\d+\.md")
JSON_RE = re.compile(r"[A-Za-z0-9_./\-]+\.json")

REPO_ROOT = Path(__file__).resolve().parents[2]


@dataclass
class Assertion:
    path: str
    line: int
    text: str
    citations: list[str] = field(default_factory=list)
    problem: str | None = None


def in_scope(path: str) -> bool:
    """Whether a tracked path is one of the Markdown files this check reads."""
    if path == "README.md":
        return True
    if path.startswith("docs/") and path.endswith(".md"):
        return True
    if path.startswith("forensics/memory-safety/") and path.endswith(".md"):
        return True
    return False


def _structural_skip(line: str) -> bool:
    """Whether ``line`` is a heading, column definition or claim-algebra id."""
    if line.lstrip().startswith("#"):
        return True
    return bool(CLAIM_ALGEBRA_ID.search(line) or TABLE_DEFINITION.search(line))


def _verb_near_quoted_safe(line: str) -> bool:
    """Whether a positive verb applies adjacent to a quoted token."""
    for match in QUOTED_SAFE.finditer(line):
        start = max(0, match.start() - QUOTE_CONTEXT)
        end = min(len(line), match.end() + QUOTE_CONTEXT)
        context = line[start:match.start()] + " " + line[match.end():end]
        if POSITIVE_VERBS.search(context):
            return True
    return False


def is_positive(line: str) -> bool:
    """Whether ``line`` asserts ``SAFE_COMPATIBLE`` as a positive result."""
    if SAFE not in line:
        return False
    if _structural_skip(line):
        return False
    if any(pattern.search(line) for pattern in NEGATION_PATTERNS):
        return False
    quoted_only = SAFE not in QUOTED_SAFE.sub("", line)
    if quoted_only and not _verb_near_quoted_safe(line):
        return DONE_CELL.search(line) is not None
    if any(pattern.search(line) for pattern in POSITIVE_PATTERNS):
        return True
    return DONE_CELL.search(line) is not None


def is_exempt(
    path: str,
    line: str,
    exemptions: tuple[tuple[str, str, str, str], ...] = HISTORICAL_EXEMPTIONS,
) -> bool:
    """Whether ``line`` matches a recorded historical exception for ``path``."""
    return any(
        exempt_path == path and substring in line
        for exempt_path, substring, _reason, _superseded_by in exemptions
    )


def verify_exemptions(
    root: Path = REPO_ROOT,
    exemptions: tuple[tuple[str, str, str, str], ...] = HISTORICAL_EXEMPTIONS,
) -> list[str]:
    """Return problems that would make a historical exception stale/malformed.

    An exception is only valid while its substring still occurs in its file,
    its ``superseded_by`` document exists, and its reason is non-empty.  This
    keeps an exception from silently widening into a file-wide permit.
    """
    problems: list[str] = []
    for path, substring, reason, superseded_by in exemptions:
        target = root / path
        if not target.is_file():
            problems.append(f"{path}: exemption file does not exist")
            continue
        try:
            text = target.read_text(encoding="utf-8")
        except OSError as exc:
            problems.append(f"{path}: cannot read exemption file: {exc}")
            continue
        if not substring:
            problems.append(f"{path}: exemption substring is empty")
        elif substring not in text:
            problems.append(
                f"{path}: exemption substring is stale: {substring!r}"
            )
        if not reason.strip():
            problems.append(f"{path}: exemption reason is empty")
        if not superseded_by:
            problems.append(f"{path}: exemption superseded_by is empty")
        elif not (root / superseded_by).is_file():
            problems.append(
                f"{path}: superseded_by path is missing: {superseded_by}"
            )
    return problems


def _value_on_line(line: str) -> str | None:
    match = re.search(
        r"safe_compatible[^A-Za-z0-9]*(true|false)\b", line, re.IGNORECASE
    )
    return match.group(1).lower() if match else None


def extract_safe_compatible(text: str) -> str | None:
    """Return the receipt's authoritative ``safe_compatible`` value.

    Receipts also narrate superseded runs (``safe_compatible ... false``) before
    their own verdict row, so a first-match scan would read a historical value
    as the receipt's value.  The ``verdict.safe_compatible`` row is
    authoritative; only when it is absent does a bare ``safe_compatible``
    mention count.  A value split onto the following line (``... is`` then
    ``**`true`**``) is also read.
    """
    lines = text.splitlines()
    for prefer_verdict in (True, False):
        for index, line in enumerate(lines):
            low = line.lower()
            if "safe_compatible" not in low:
                continue
            if "failing_conditions" in low:
                continue
            if prefer_verdict and "verdict.safe_compatible" not in low:
                continue
            value = _value_on_line(line)
            if value is None and index + 1 < len(lines):
                following = lines[index + 1]
                if len(following) <= 40:
                    following_value = re.search(
                        r"\b(true|false)\b", following, re.IGNORECASE
                    )
                    if following_value:
                        value = following_value.group(1).lower()
            if value is not None:
                return value
    return None


class DiskLookup:
    """Resolve cited receipts against the checkout on disk."""

    def __init__(self, root: Path) -> None:
        self.root = Path(root)

    def _resolve(self, citation: str, citing_path: str) -> Path | None:
        candidates = [self.root / citation]
        citing_dir = (self.root / citing_path).parent
        candidates.append(citing_dir / citation)
        for candidate in candidates:
            if candidate.is_file():
                return candidate
        return None

    def _jq(self, path: Path) -> str | None:
        try:
            completed = subprocess.run(
                ["jq", "-r", ".verdict.safe_compatible", str(path)],
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
        except (OSError, subprocess.SubprocessError):
            return None
        if completed.returncode != 0:
            return None
        value = completed.stdout.strip()
        if value in ("true", "false"):
            return value
        return None

    def lookup(self, citation: str, citing_path: str) -> tuple[str, str | None]:
        """Return ``(kind, value)`` where kind is ``md``, ``json`` or ``absent``."""
        resolved = self._resolve(citation, citing_path)
        if resolved is None:
            return ("absent", None)
        if citation.endswith(".json"):
            value = self._jq(resolved)
            return ("json", value) if value is not None else ("absent", None)
        try:
            text = resolved.read_text(encoding="utf-8")
        except OSError:
            return ("absent", None)
        value = extract_safe_compatible(text)
        return ("md", value) if value is not None else ("absent", None)


class MemoryLookup:
    """Resolve receipts from in-memory fixtures (used by the negative control)."""

    def __init__(
        self,
        md: dict[str, str] | None = None,
        js: dict[str, str] | None = None,
    ) -> None:
        self.md = md or {}
        self.js = js or {}

    def lookup(self, citation: str, citing_path: str) -> tuple[str, str | None]:
        if citation.endswith(".json"):
            value = self.js.get(citation)
            return ("json", value) if value is not None else ("absent", None)
        text = self.md.get(citation)
        if text is None:
            return ("absent", None)
        value = extract_safe_compatible(text)
        return ("md", value) if value is not None else ("absent", None)


def scan(
    texts: dict[str, str],
    lookup: DiskLookup | MemoryLookup,
    exemptions: tuple[tuple[str, str, str, str], ...] = HISTORICAL_EXEMPTIONS,
) -> list[Assertion]:
    """Find positive assertions and evaluate their cited receipts."""
    assertions: list[Assertion] = []
    for path in sorted(texts):
        lines = texts[path].splitlines()
        for index, line in enumerate(lines):
            if is_exempt(path, line, exemptions):
                continue
            if not is_positive(line):
                continue
            window = "\n".join(lines[index:index + 4])
            citations = list(dict.fromkeys(
                CLOSURE_RE.findall(window) + JSON_RE.findall(window)
            ))
            assertion = Assertion(path=path, line=index + 1,
                                  text=line.strip(), citations=citations)
            assertion.problem = _evaluate(assertion, lookup)
            assertions.append(assertion)
    return assertions


def _evaluate(assertion: Assertion, lookup: DiskLookup | MemoryLookup) -> str | None:
    recognized: list[tuple[str, str]] = []
    for citation in assertion.citations:
        kind, value = lookup.lookup(citation, assertion.path)
        if kind == "absent":
            # A JSON path with no verdict.safe_compatible is not a receipt.
            continue
        recognized.append((citation, value or "missing"))
    if not recognized:
        return "no graduation receipt cited on this line or the next three"
    for citation, value in recognized:
        if value != "true":
            return f"cited receipt {citation} has safe_compatible={value!r}, not true"
    return None


def positive_assertions() -> list[Assertion]:
    """Read every in-scope tracked Markdown file and scan it."""
    exemption_problems = verify_exemptions(REPO_ROOT)
    if exemption_problems:
        raise SystemExit(
            "claim-consistency: invalid historical exemption(s):\n  "
            + "\n  ".join(exemption_problems)
        )
    try:
        completed = subprocess.run(
            ["git", "ls-files", "-z", "--", "docs", "README.md",
             "forensics/memory-safety"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            check=False,
        )
    except OSError as exc:
        raise SystemExit(f"claim-consistency: cannot run git: {exc}")
    if completed.returncode != 0:
        raise SystemExit("claim-consistency: git ls-files failed; cannot enumerate "
                         "tracked documents")
    paths = [p for p in completed.stdout.decode("utf-8").split("\0") if p]
    texts: dict[str, str] = {}
    for path in paths:
        if not in_scope(path):
            continue
        try:
            texts[path] = (REPO_ROOT / path).read_text(encoding="utf-8")
        except OSError:
            continue
    return scan(texts, DiskLookup(REPO_ROOT))


def run_check() -> int:
    assertions = positive_assertions()
    problems = [a for a in assertions if a.problem]
    if problems:
        print(f"claim-consistency: FAIL: {len(problems)} positive SAFE_COMPATIBLE "
              f"assertion(s) lack a true receipt")
        for assertion in problems:
            print(f"  {assertion.path}:{assertion.line}: {assertion.problem}")
            print(f"    {assertion.text}")
        return 1
    print(f"claim-consistency: ok: {len(assertions)} positive SAFE_COMPATIBLE "
          f"assertion(s), each bound to a true receipt")
    return 0


def run_list() -> int:
    assertions = positive_assertions()
    print(f"claim-consistency: {len(assertions)} positive SAFE_COMPATIBLE "
          f"assertion(s) found")
    for assertion in assertions:
        if assertion.problem:
            status = f"UNBOUND: {assertion.problem}"
        else:
            status = "receipt=true: " + ", ".join(assertion.citations)
        print(f"{assertion.path}:{assertion.line}: {assertion.text}")
        print(f"    [{status}]")
    return 0


def run_negative_control() -> int:
    """Prove the check fires: a graduation assertion with no receipt must fail."""
    fixture = {
        "docs/FIXTURE.md": (
            "The consumer family was graduated SAFE_COMPATIBLE.\n"
        )
    }
    assertions = scan(fixture, MemoryLookup())
    detected = (
        len(assertions) == 1
        and assertions[0].problem is not None
        and "no graduation receipt" in assertions[0].problem
    )
    if not detected:
        print("claim-consistency: negative-control: FAIL: an in-memory "
              "graduation claim with no receipt was not detected")
        return 1
    print("claim-consistency: negative-control: ok (a graduation claim with no "
          "receipt is detected)")
    return 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true",
                        help="report positive assertions without a true receipt "
                             "(default)")
    parser.add_argument("--list", action="store_true",
                        help="list the positive assertions found")
    parser.add_argument("--negative-control", action="store_true",
                        help="prove the check detects an uncited graduation claim")
    args = parser.parse_args(argv)
    if args.negative_control:
        return run_negative_control()
    if args.list:
        return run_list()
    return run_check()


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
