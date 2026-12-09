#!/usr/bin/env python3
"""pin_resolvability.py -- report whether every declared generator pin resolves.

Each record generator in ``freeze_all.py`` that declares an ``observed_at``
identity claims to describe that identity.  An identity that is no longer an
object in the clone is **not** a green result and is **not** a licence to
substitute the run commit: the affected evidence is applicability-bound to the
candidate it measured (see ``forensics/EVIDENCE-INCONSISTENCY.md``, bucket
``history-divergence``).  This module makes that state mechanical and loud.

Two modes
---------
``development`` (default)
    Print a definitive per-pin status list and exit ``0`` even when a historical
    pin is absent.  The ordinary development suite must not fail merely because
    a historical object was pruned or was never fetched into a fresh clone.
    Reporting is the point; development mode does not refuse.

``--strict``
    Exit ``1`` when a required pin is missing, when a manifest entry is absent or
    malformed, or when an entry disagrees with the object it names (silent
    identity drift).  This is the release-gating mode.

Recovery is explicit
--------------------
``--fetch-missing`` fetches **only** the declared pins, by the full 40-hex SHA
recorded in ``pin_manifest.json``, from the configured remote, one at a time and
bounded by ``--timeout``.  It is never implied by development or strict mode,
and it never writes the working tree.

Read queries set ``GIT_NO_LAZY_FETCH=1`` so that a *promisor* / partial clone
reports a pin as missing instead of silently fetching it on access.  Without
that, ``git rev-parse <sha>`` over a promisor remote can fetch the object and
turn a real identity-loss report into a false ``RESOLVED``.  The explicit
fetch path is the only place a fetch is permitted.

The declared pins are read from the manifest first, then from
``freeze_all.GENERATORS[*].observed_at`` only when the manifest has no entry.
The manifest is therefore the *authority* for an identity, which is what makes
a pin advance a data edit; the code constant is the fallback for a generator the
manifest does not name (and for a driver run without a manifest, where this
guard instead refuses).

Pin advance
-----------
``--advance GEN=<40-hex>`` rewrites only ``pin_manifest.json``: it sets the
generator's ``declared``/``full`` identity and appends the previous identity to
that entry's ``superseded`` list, so a correction preserves what was believed.
It edits no tool, reads no repository and runs no generator.  Every other mode
is read-only (``--fetch-missing`` writes only the object database).

SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Sequence

TOOLS = Path(__file__).resolve().parent
REPO_ROOT = TOOLS.parents[1]
MANIFEST = TOOLS / "pin_manifest.json"

_HEX40 = re.compile(r"^[0-9a-f]{40}$")

RESOLVED = "RESOLVED"
MISSING = "MISSING"


class ManifestError(ValueError):
    """The pin manifest is absent, unparseable or structurally invalid."""


@dataclass(frozen=True)
class PinFacts:
    """One declared pin and the facts measured for it in this repository."""

    generator: str
    declared: str
    producer: str | None
    record: str
    manifest_declared: str | None
    manifest_full: str | None
    full: str | None
    producer_present: bool | None
    record_present: bool | None
    ancestor_of_head: bool | None
    drift: tuple[str, ...] = ()

    @property
    def resolvable(self) -> bool:
        return self.full is not None

    @property
    def status(self) -> str:
        return RESOLVED if self.resolvable else MISSING

    def document(self) -> dict[str, object]:
        return {
            "generator": self.generator,
            "declared": self.declared,
            "status": self.status,
            "full": self.full,
            "manifestDeclared": self.manifest_declared,
            "manifestFull": self.manifest_full,
            "producer": self.producer,
            "producerPresent": self.producer_present,
            "record": self.record,
            "recordPresent": self.record_present,
            "ancestorOfHead": self.ancestor_of_head,
            "drift": list(self.drift),
        }


def _git(
    repo: Path,
    *arguments: str,
    timeout: int | None = None,
    allow_lazy_fetch: bool = False,
) -> subprocess.CompletedProcess[str]:
    """Run one git query in ``repo``; a timeout is a result, not a crash.

    Read queries disable lazy fetching so a promisor clone cannot turn a missing
    pin into a silent network fetch.  Only the explicit ``git fetch`` path opts
    out of that guard.
    """
    environment = dict(os.environ)
    if allow_lazy_fetch:
        environment.pop("GIT_NO_LAZY_FETCH", None)
    else:
        environment["GIT_NO_LAZY_FETCH"] = "1"
    try:
        return subprocess.run(
            ["git", "-c", "safe.directory=*", "-C", str(repo), *arguments],
            capture_output=True,
            text=True,
            timeout=timeout,
            env=environment,
        )
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(arguments, 124, "", "timed out")
    except OSError as error:  # git absent or the repo unreadable
        return subprocess.CompletedProcess(arguments, 126, "", str(error))


def _resolve(repo: Path, revision: str) -> str | None:
    """Resolve ``revision`` to a full commit, or ``None`` if it is not an object."""
    result = _git(repo, "rev-parse", "--verify", "--quiet", f"{revision}^{{commit}}")
    if result.returncode != 0 or not result.stdout.strip():
        return None
    return result.stdout.strip()


def _present(repo: Path, commit: str, relative: str) -> bool:
    return _git(repo, "cat-file", "-e", f"{commit}:{relative}").returncode == 0


def _is_ancestor(repo: Path, commit: str, head: str) -> bool | None:
    if _resolve(repo, head) is None:
        return None
    return _git(repo, "merge-base", "--is-ancestor", commit, head).returncode == 0


def _producer(generator: object) -> str | None:
    """The repository-relative ``.py`` producer a generator's write argv names."""
    write = getattr(generator, "write", None)
    if write and len(write) >= 2 and str(write[1]).endswith(".py"):
        return str(write[1])
    return None


def registry_pins(registry: Iterable[object] | None = None) -> list[tuple[str, str, str | None, str]]:
    """Read ``(generator, declared, producer, record)`` for every declared pin."""
    if registry is None:
        import freeze_all  # local import: the registry is the single source of truth

        registry = freeze_all.GENERATORS
    pins: list[tuple[str, str, str | None, str]] = []
    for generator in registry:
        declared = getattr(generator, "observed_at", None)
        if not declared:
            continue
        pins.append(
            (str(generator.id), str(declared), _producer(generator), str(generator.record))
        )
    return pins


def load_manifest(path: Path | str = MANIFEST) -> dict[str, dict[str, object]]:
    """Load the pin manifest, keyed by generator id, or raise :class:`ManifestError`.

    The schema check is shared with the driver so the two cannot disagree about
    what a valid manifest is.  Unlike the driver, this guard refuses a **missing**
    manifest: it has nothing to fall back to, and reporting a release-gating
    identity loss as "no manifest" would hide the loss.
    """
    import freeze_all

    path = Path(path)
    if not path.exists():
        raise ManifestError(f"cannot read manifest {path}: file is absent")
    try:
        return freeze_all.load_pin_manifest(path)
    except freeze_all.PinManifestError as error:
        raise ManifestError(str(error)) from error


def _write_manifest(path: Path, document: dict[str, object]) -> None:
    """Replace ``path`` atomically with ``document`` rendered in the file's style."""
    text = json.dumps(document, indent=2, ensure_ascii=False) + "\n"
    handle = tempfile.NamedTemporaryFile(
        "w", encoding="utf-8", dir=str(path.parent), prefix=path.name + ".", delete=False
    )
    try:
        with handle:
            handle.write(text)
        os.replace(handle.name, path)
    except BaseException:
        Path(handle.name).unlink(missing_ok=True)
        raise


def advance_pin(
    generator: str, identity: str, path: Path | str = MANIFEST
) -> dict[str, object]:
    """Advance one pin in the manifest and nothing else.

    The manifest is the authority for pins, so this is the whole advance
    mechanism: no tool, no driver and no record is edited.  ``identity`` must be
    the full 40-hex commit.  The previous identity is appended to the entry's
    ``superseded`` list, so an advance preserves what was believed instead of
    overwriting it.  A missing or malformed manifest, or an absent entry, is
    refused before any write.
    """
    cleaned = identity.strip().lower()
    if not _HEX40.match(cleaned):
        raise ManifestError(f"pin identity {identity!r} is not a full 40-hex commit")
    path = Path(path)
    load_manifest(path)  # refuse a missing or malformed authority before writing
    document = json.loads(path.read_text(encoding="utf-8"))
    identities = document["identities"]
    for entry in identities:
        if isinstance(entry, dict) and entry.get("generator") == generator:
            previous = {"declared": entry.get("declared"), "full": entry.get("full")}
            superseded = entry.get("superseded")
            entry["superseded"] = list(superseded) if isinstance(superseded, list) else []
            if previous["declared"] != cleaned or previous["full"] != cleaned:
                entry["superseded"].append(previous)
            entry["declared"] = cleaned
            entry["full"] = cleaned
            break
    else:
        raise ManifestError(f"pin manifest {path} has no entry for {generator}")
    _write_manifest(path, document)
    return {
        "generator": generator,
        "declared": cleaned,
        "full": cleaned,
        "previous": previous,
    }


def _matches(declared: str, full: str) -> bool:
    wanted = declared.strip().lower()
    resolved = full.strip().lower()
    return bool(wanted) and (resolved.startswith(wanted) or wanted.startswith(resolved))


def _entry_drift(
    generator: str,
    entry: dict[str, object] | None,
    full: str | None,
) -> list[str]:
    """Identity disagreements *within* the authoritative manifest entry.

    The manifest is the authority, so a disagreement between it and the code
    constant is not drift: the constant is the documented fallback and a pin
    advance deliberately supersedes it.  What is drift is the manifest
    disagreeing with itself (``declared`` not extending ``full``) or with the
    object it names.
    """
    drift: list[str] = []
    if entry is None:
        return [f"{generator}: no manifest entry"]
    manifest_declared = entry.get("declared")
    manifest_full = entry.get("full")
    if not isinstance(manifest_declared, str) or not manifest_declared.strip():
        manifest_declared = None
    if not isinstance(manifest_full, str) or not _HEX40.match(manifest_full):
        drift.append(f"manifest full {manifest_full!r} is not 40-hex")
        return drift
    if manifest_declared is None:
        drift.append(f"manifest declares no declared identity for {generator}")
    elif not _matches(manifest_declared, manifest_full):
        drift.append(
            f"manifest full {manifest_full} does not extend declared {manifest_declared}"
        )
    if full is not None and full != manifest_full:
        drift.append(f"resolved {full} != manifest full {manifest_full}")
    return drift


def _entry_identity(
    entry: dict[str, object], fallback: str
) -> tuple[str, str]:
    """``(declared, revision)`` from a manifest entry, manifest first."""
    declared = entry.get("declared")
    full = entry.get("full")
    declared_text = (
        declared.strip()
        if isinstance(declared, str) and declared.strip()
        else None
    )
    full_text = full.strip() if isinstance(full, str) and full.strip() else None
    return (
        declared_text or full_text or fallback,
        full_text or declared_text or fallback,
    )


def evaluate(
    repo: Path | str = REPO_ROOT,
    manifest_path: Path | str = MANIFEST,
    registry: Iterable[object] | None = None,
    head: str = "HEAD",
) -> tuple[list[PinFacts], list[str]]:
    """Measure every declared pin; return ``(rows, structural_problems)``.

    ``structural_problems`` are manifest/registry mismatches that are not tied to
    one row (an extra or absent manifest entry, a malformed manifest).  Per-row
    identity drift is carried on :attr:`PinFacts.drift`.
    """
    repo = Path(repo)
    by_generator = load_manifest(manifest_path)
    pins = registry_pins(registry)
    declared_ids = {generator for generator, _, _, _ in pins}
    problems: list[str] = []
    for extra in sorted(set(by_generator) - declared_ids):
        problems.append(f"manifest entry {extra} has no declared pin in the registry")

    rows: list[PinFacts] = []
    for generator, registry_declared, producer, record in pins:
        entry = by_generator.get(generator)
        if entry is None:
            # No manifest entry: the registry constant is the documented
            # fallback, and the absence itself is reported as row drift.
            declared, revision = registry_declared, registry_declared
        else:
            declared, revision = _entry_identity(entry, registry_declared)
        full = _resolve(repo, revision)
        drift = tuple(_entry_drift(generator, entry, full))
        rows.append(
            PinFacts(
                generator=generator,
                declared=declared,
                producer=producer,
                record=record,
                manifest_declared=entry.get("declared") if entry else None,
                manifest_full=entry.get("full") if entry else None,
                full=full,
                producer_present=(
                    _present(repo, full, producer)
                    if full is not None and producer
                    else None
                ),
                record_present=(
                    _present(repo, full, record) if full is not None and record else None
                ),
                ancestor_of_head=(
                    _is_ancestor(repo, full, head) if full is not None else None
                ),
                drift=drift,
            )
        )
    return rows, problems


def _fetch_target(row: PinFacts) -> str | None:
    """The full 40-hex SHA to fetch for a missing pin, or ``None``."""
    for candidate in (row.manifest_full, row.declared):
        if isinstance(candidate, str) and _HEX40.match(candidate):
            return candidate
    return None


def _fetch_one(repo: Path, remote: str, sha: str, timeout: int) -> tuple[bool, str]:
    """Fetch exactly one SHA from ``remote``; bounded and reported."""
    result = _git(
        repo, "fetch", "--no-tags", remote, sha, timeout=timeout, allow_lazy_fetch=True
    )
    output = (result.stderr or result.stdout or "").strip().splitlines()
    return result.returncode == 0, output[-1] if output else ""


def fetch_missing(
    rows: Sequence[PinFacts],
    repo: Path | str = REPO_ROOT,
    remote: str = "origin",
    timeout: int = 120,
) -> list[tuple[str, bool, str]]:
    """Fetch each missing declared pin by full SHA.  Returns per-pin outcomes."""
    repo = Path(repo)
    outcomes: list[tuple[str, bool, str]] = []
    for row in rows:
        if row.resolvable:
            continue
        target = _fetch_target(row)
        if target is None:
            outcomes.append((row.generator, False, "no full 40-hex SHA in manifest"))
            continue
        ok, detail = _fetch_one(repo, remote, target, timeout)
        outcomes.append((row.generator, ok, detail))
    return outcomes


def _render(rows: Sequence[PinFacts], problems: Sequence[str]) -> None:
    print(f"pin_resolvability: {len(rows)} declared generator pin(s)")
    print(f"  {'GEN':<7}{'DECLARED':<42}{'STATUS':<10}{'PRODUCER':<10}{'RECORD':<9}ANCESTOR")
    for row in rows:
        producer = {True: "present", False: "absent", None: "-"}[row.producer_present]
        record = {True: "present", False: "absent", None: "-"}[row.record_present]
        ancestor = {True: "yes", False: "no", None: "-"}[row.ancestor_of_head]
        print(
            f"  {row.generator:<7}{row.declared:<42}{row.status:<10}"
            f"{producer:<10}{record:<9}{ancestor}"
        )
        for item in row.drift:
            print(f"      drift: {item}")
    for problem in problems:
        print(f"  problem: {problem}")
    resolved = sum(1 for row in rows if row.resolvable)
    drift = sum(1 for row in rows if row.drift)
    print(
        f"pin_resolvability: resolved={resolved} missing={len(rows) - resolved} "
        f"drift={drift} manifest_problems={len(problems)}"
    )


def _summary(rows: Sequence[PinFacts], problems: Sequence[str]) -> int:
    """The number of refusals a strict run would raise."""
    return (
        sum(1 for row in rows if not row.resolvable)
        + sum(1 for row in rows if row.drift)
        + len(problems)
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--repo", default=str(REPO_ROOT), help="repository to inspect")
    parser.add_argument("--manifest", default=str(MANIFEST), help="pin manifest path")
    parser.add_argument("--strict", action="store_true", help="exit non-zero on any missing or drifted pin")
    parser.add_argument("--json", action="store_true", help="emit the status list as JSON")
    parser.add_argument("--fetch-missing", action="store_true", help="fetch missing pins by full SHA (opt-in)")
    parser.add_argument(
        "--advance",
        metavar="GENERATOR=40HEX",
        help=(
            "advance one pin by editing only the manifest entry (no code, driver "
            "or record edit); other modes are ignored"
        ),
    )
    parser.add_argument("--remote", default="origin", help="remote used by --fetch-missing")
    parser.add_argument("--timeout", type=int, default=120, help="per-fetch wall-clock bound")
    arguments = parser.parse_args(argv)

    if arguments.advance:
        generator, separator, identity = arguments.advance.partition("=")
        if not separator or not generator or not identity:
            print(
                "pin_resolvability: --advance expects GENERATOR=<40-hex commit>",
                file=sys.stderr,
            )
            return 2
        try:
            summary = advance_pin(generator, identity, arguments.manifest)
        except ManifestError as error:
            print(f"pin_resolvability: {error}", file=sys.stderr)
            return 2
        print(
            f"pin_resolvability: advanced {summary['generator']} "
            f"declared={summary['declared']} full={summary['full']} "
            "(manifest only; no code edited)"
        )
        return 0

    repo = Path(arguments.repo)
    try:
        rows, problems = evaluate(repo, arguments.manifest)
    except ManifestError as error:
        print(f"pin_resolvability: {error}", file=sys.stderr)
        return 2

    fetched: list[tuple[str, bool, str]] = []
    if arguments.fetch_missing and any(not row.resolvable for row in rows):
        fetched = fetch_missing(rows, repo, arguments.remote, arguments.timeout)
        for generator, ok, detail in fetched:
            print(
                f"pin_resolvability: fetch {generator}: {'ok' if ok else 'failed'}"
                + (f" ({detail})" if detail else "")
            )
        rows, problems = evaluate(repo, arguments.manifest)

    if arguments.json:
        print(
            json.dumps(
                {
                    "pins": [row.document() for row in rows],
                    "problems": list(problems),
                    "fetched": [
                        {"generator": g, "ok": ok, "detail": detail}
                        for g, ok, detail in fetched
                    ],
                },
                indent=2,
                sort_keys=True,
            )
        )
    else:
        _render(rows, problems)

    refusals = _summary(rows, problems)
    if arguments.strict and refusals:
        print(
            f"pin_resolvability: REFUSED: {refusals} missing or drifted required "
            "pin(s); this is a release-gating failure, not a development one",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
