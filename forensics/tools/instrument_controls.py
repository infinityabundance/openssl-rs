#!/usr/bin/env python3
"""openssl-rs — fail-closed controls for the three unrepresented instrument defects.

The fourteen instrument-defect classes in ``forensics/INSTRUMENT-DEFECTS.md`` end
in a standing control wherever possible.  Three were ``control pending``; this
tool supplies them:

* ``ID-LINK-PERMISSIVE`` — a link/build that tolerates duplicate strong
  definitions via a permissive linker flag, so link order silently picks a
  survivor.  ``check_link_permissive`` scans the known link producers for
  ``--allow-multiple-definition`` / ``-z muldefs`` and their GNU/LLVM spellings
  and fails on every occurrence.  Static: no build, no link.

* ``ID-CONSUMER-CASCADE`` — regenerating one upstream record invalidates every
  consumer that pins its digest, and local repair does not converge.  Using the
  derivation model in ``evidence_graph.py``, ``check_consumer_cascade`` reports
  every record that quotes an upstream record's content digest which no longer
  matches that upstream's current bytes, *grouped by upstream* (a cascade count,
  not N independent defects).  It also asserts the re-emission order declared in
  ``freeze_all.py`` never places a consumer before its producer.

* ``ID-RECEIPT-OVERSHOOT`` — a record asserts more than the raw observation
  supports.  ``check_receipt_overshoot`` byte-compares every declared content
  digest (``sha256`` / ``content_sha256`` / ``digest``) against the file's actual
  bytes and fails on a mismatch, naming the record path and both digests.  It
  also fails when a record declares an explicit claim kind (``claim_kind`` /
  ``claimKind``) with no raw observation field at the same level.  The bare
  ``claim`` key is deliberately *not* treated as a kind: in this corpus it is
  also a verdict, a marker, prose and a fixture identity, and flagging those
  would bury the real overshoots.

The real tree carries known findings (the five libssl link sites, and the stale
consumer pins that remain from the 2026-12-06 regenerations).  Findings are
therefore *allowed*; the gate that matters is regression detection.  A committed
baseline (``forensics/instrument-controls-baseline.json``) records the known
findings, and ``--check-baseline`` fails only on a finding absent from it — a
record of known defects, never a certificate — mirroring the evidence-graph
baseline.  ``--write-baseline`` regenerates that record from the current tree.

Freeze-time records (the generators flagged ``"freezeTime": true`` in
``pin_manifest.json``, currently A16/A11) are emitted per release candidate and
may stay ``FREEZE_TIME`` between releases.  A finding whose consumer/source
record is one of them is therefore a ``FREEZE_TIME`` note on the development
chain, not a finding; ``--release-candidate`` restores it as a finding for
release admission.  The subject side is untouched: an ordinary record asserting
a stale digest *of* a freeze-time upstream is still a finding.

Usage
-----
    python3 forensics/tools/instrument_controls.py                      # report all findings
    python3 forensics/tools/instrument_controls.py --write-baseline PATH
    python3 forensics/tools/instrument_controls.py --check-baseline PATH
    python3 forensics/tools/instrument_controls.py --negative-control
    python3 forensics/tools/instrument_controls.py --release-candidate

Exit codes: 0 no finding (or no new finding under ``--check-baseline``), 1 at
least one finding, 2 cannot run (no evidence directory, unreadable root, or an
unreadable/foreign baseline).

SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import re
import sys
import tokenize
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
EVIDENCE_DIR = "evidence"
HEX64 = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])")

BASELINE_SCHEMA = "instrument-controls-baseline"

# ---------------------------------------------------------------------------
# ID-LINK-PERMISSIVE — a permissive linker flag chooses the answer
# ---------------------------------------------------------------------------

#: Link producers are scanned under these bounded roots.  ``docs`` and ``docker``
#: are included for the scripts they carry that emit link commands; prose (``.md``,
#: ``.json``) is never scanned, because a document that *mentions* the flag is
#: the tracking of a defect, not a permissive link.
LINK_SCAN_ROOTS = ("forensics/tools", "forensics/rt-split", "docs", "docker")
LINK_SCRIPT_SUFFIXES = frozenset({".sh", ".bash", ".py", ".mk", ".cmake"})
LINK_SCRIPT_NAMES = frozenset({
    "Makefile", "makefile", "GNUmakefile", "CMakeLists.txt",
})

#: This check's own module and test carry the flag as a *pattern* and as a
#: *fixture*, not as a link.  Scanning them would make the control fail on
#: itself (and on every negative control), and that self-noise would hide the
#: real producers.  They are excluded by identity, never by a blanket rule over
#: ``tests/``: a genuine link producer is still reported wherever it lives.
LINK_SELF_EXCLUDE = frozenset({
    "forensics/tools/instrument_controls.py",
    "forensics/tools/tests/test_instrument_controls.py",
})

# GNU ld, gold and LLVM lld all accept ``--allow-multiple-definition`` and
# ``-z muldefs``.  ``-Wl,--allow-multiple-definition`` and ``-Wl,-z,muldefs``
# contain the bare forms, so the bare patterns cover every spelling.
_LINK_FLAG_RE = re.compile(
    r"--allow-multiple-definition"
    r"|-z[\s=]+muldefs"     # -z muldefs, -z=muldefs
    r"|-z,muldefs"          # -z,muldefs (also inside -Wl,-z,muldefs)
)


def _is_link_script(name: str, suffix: str) -> bool:
    return suffix in LINK_SCRIPT_SUFFIXES or name in LINK_SCRIPT_NAMES


def _is_control_self(relpath: str, full: Path) -> bool:
    """True for the control's own module and its test file.

    Matched by resolved path as well as by repository-relative name, so a
    checkout at any prefix still excludes exactly the instrument, not a class
    of files that happens to look like it.
    """
    if relpath in LINK_SELF_EXCLUDE:
        return True
    try:
        if full.resolve() == Path(__file__).resolve():
            return True
    except OSError:
        pass
    parts = relpath.split("/")
    return (len(parts) >= 2 and parts[-2] == "tests"
            and parts[-1] == "test_instrument_controls.py")


def _shell_comment_start(line: str) -> int | None:
    """Index of the first ``#`` that begins a shell comment, or None.

    A ``#`` starts a comment at column zero or when preceded by whitespace.
    """
    for i, ch in enumerate(line):
        if ch == "#" and (i == 0 or line[i - 1].isspace()):
            return i
    return None


def _shell_code_lines(text: str) -> list[tuple[int, str]]:
    out: list[tuple[int, str]] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        start = _shell_comment_start(line)
        if start is not None:
            line = line[:start]
        if line.strip():
            out.append((lineno, line))
    return out


def _python_code_lines(text: str) -> list[tuple[int, str]]:
    """String literals (with line numbers) minus comments and docstrings.

    A link flag in a Python link producer lives inside an ordinary string
    (``ldflags="…"``, a ``make`` argv list).  Comments and docstrings are prose
    about the flag, not a link, so they are dropped.  ``tokenize`` is the one
    stdlib parser that handles strings and comments correctly.
    """
    out: list[tuple[int, str]] = []
    try:
        tokens = tokenize.generate_tokens(io.StringIO(text).readline)
    except (tokenize.TokenError, IndentationError):
        # Unparseable source: fall back to raw non-empty lines (best effort).
        return [(i, line) for i, line in enumerate(text.splitlines(), start=1)
                if line.strip()]
    at_line_start = True
    for tok in tokens:
        ttype, tstr, start, _end, _line = tok
        if ttype in (tokenize.COMMENT, tokenize.NL):
            continue
        if ttype in (tokenize.NEWLINE, tokenize.INDENT, tokenize.DEDENT,
                     tokenize.ENCODING, tokenize.ENDMARKER):
            at_line_start = True
            continue
        # A STRING token at the start of a logical line is a docstring.
        if ttype == tokenize.STRING and not at_line_start:
            out.append((start[0], tstr))
        at_line_start = False
    return out


def check_link_permissive(root: Path) -> dict:
    """Return the permissive-linker-flag findings under the four scan roots."""
    root = Path(root)
    findings: list[dict] = []
    for rel_root in LINK_SCAN_ROOTS:
        base = root / rel_root
        if not base.is_dir():
            continue
        for dirpath, dirnames, filenames in os.walk(base):
            dirnames[:] = sorted(
                name for name in dirnames if name not in ("__pycache__", ".git")
            )
            for name in sorted(filenames):
                full = Path(dirpath) / name
                suffix = full.suffix.lower()
                if not _is_link_script(name, suffix):
                    continue
                relpath = full.relative_to(root).as_posix()
                if _is_control_self(relpath, full):
                    continue
                try:
                    text = full.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                lines = _python_code_lines(text) if suffix == ".py" \
                    else _shell_code_lines(text)
                for lineno, code in lines:
                    match = _LINK_FLAG_RE.search(code)
                    if match is None:
                        continue
                    flag = match.group(0)
                    findings.append({
                        "key": f"{relpath}:{lineno}",
                        "path": relpath,
                        "line": lineno,
                        "flag": flag,
                        "message": (f"{relpath}:{lineno}: permissive linker "
                                    f"flag {flag!r}"),
                    })
    return _result("link-permissive", _dedup(findings))


# ---------------------------------------------------------------------------
# ID-CONSUMER-CASCADE — one upstream record invalidates every consumer
# ---------------------------------------------------------------------------

def _ensure_graph(root: Path, graph, graph_path=None):
    """Return the shared graph, reusing a snapshot when one was supplied.

    ``docs_consistency`` already builds this graph for its evidence-graph check;
    the 2.6 GB corpus scan must not be paid twice per gate run.  A snapshot
    (written by ``evidence_graph --emit-graph`` in the same run, from the same
    tree) is loaded here instead of rebuilding.  A damaged or absent snapshot
    falls back to a full build, never to a skipped check.
    """
    import evidence_graph as eg
    if graph is not None:
        return graph, None
    if graph_path is not None:
        try:
            with open(graph_path, "r", encoding="utf-8") as handle:
                data = json.load(handle)
            return eg.graph_from_snapshot(data), None
        except (OSError, ValueError, eg.ToolError):
            # A broken snapshot must not weaken the check: build instead.
            pass
    try:
        # The digest-domain census is not consulted by either graph check, and
        # computing it would add a second classification pass over the whole
        # corpus.  ``claims_pairs`` and the receipt projection are collected in
        # the same single pass this build already makes.
        return eg.build_graph(
            root, collect_claims=True, collect_receipt=True, digest_census=False
        ), None
    except eg.ToolError as exc:
        return None, str(exc)


def _order_findings(root: Path, graph) -> list[dict]:
    """Fail a re-emission order that places a consumer before its producer.

    The declared order is ``freeze_all.GENERATORS`` (the single authority; its
    docstring records that the code, not ``docs/RE-FREEZE-PLAN.md`` prose, is
    authoritative).  The derivation edges come from ``evidence_graph``'s
    classification.  An edge whose two records are owned by *different*
    generators must not order the consumer generator before the producer.
    """
    import evidence_graph as eg
    import freeze_all as fa

    generators = list(fa.GENERATORS)
    position = {generator.id: index for index, generator in enumerate(generators)}

    # Map an evidence record to the generator that owns it.  Only records under
    # ``evidence/`` are owned; ``docs``/``CBOM``/``RENDER``/``UNSAFE`` name
    # non-record outputs and are handled explicitly where one exists.
    owner: dict[str, str] = {}
    for generator in generators:
        record = generator.record
        if not record.startswith(EVIDENCE_DIR + "/"):
            continue
        record_path = root / record
        # A copy-alias subtree under this record holds byte-identical payload
        # copies of other generators' records; it is the artefact under test,
        # not output this generator derives.  Attributing it here would make the
        # copying generator look like a producer of the upstream record.
        copy_aliases = tuple(generator.copy_aliases)
        if record_path.is_dir():
            for sub in record_path.rglob("*.json"):
                if not sub.is_file():
                    continue
                relative = sub.relative_to(root).as_posix()
                if any(relative.startswith(prefix) for prefix in copy_aliases):
                    continue
                owner[relative] = generator.id
        elif record.endswith(".json") and record_path.is_file():
            owner[record] = generator.id
    # ``UNSAFE``'s ``record`` names the producer, not its output.
    if "UNSAFE" in position:
        owner.setdefault("evidence/etp-t4/SAFETY-SITES.json", "UNSAFE")

    findings: list[dict] = []
    derivation = eg.classified_edges(graph)["derivation"]
    for consumer, producer in sorted(derivation):
        consumer_generator = owner.get(consumer)
        producer_generator = owner.get(producer)
        if (consumer_generator is None or producer_generator is None
                or consumer_generator == producer_generator):
            continue
        if position[consumer_generator] < position[producer_generator]:
            findings.append({
                "key": f"order: {consumer} -> {producer}",
                "kind": "order",
                "consumer": consumer,
                "consumer_generator": consumer_generator,
                "producer": producer,
                "producer_generator": producer_generator,
                "message": (f"re-emission order: {consumer_generator} (consumer "
                            f"{consumer}) precedes its producer "
                            f"{producer_generator} ({producer})"),
            })
    return findings


# ---------------------------------------------------------------------------
# Freeze-time classification (development chain)
# ---------------------------------------------------------------------------

def _freeze_time_prefixes(root: Path) -> tuple[str, ...]:
    """Record prefixes of the generators declared freeze-time.

    The declaration is ``"freezeTime": true`` in
    ``forensics/tools/pin_manifest.json``.  ``evidence_currency`` already reads
    it for its ``FREEZE_TIME`` freshness class, so that reader is reused rather
    than restating ``evidence/a16``/``evidence/a11`` here.  A throwaway fixture
    without a manifest declares nothing, which preserves the historical
    behaviour exactly.
    """
    import evidence_currency as ec
    return ec.freeze_time_record_prefixes(str(root))


def _finding_source(key: str) -> str | None:
    """The consumer/source record a finding key names, or ``None``.

    Cascade and order keys are ``"<consumer> -> <upstream>"``; receipt keys are
    ``"<source> :: <target>"``.
    """
    for separator in (" -> ", " :: "):
        if separator in key:
            return key.split(separator, 1)[0]
    return None


def _is_freeze_time_key(key: str, prefixes: tuple[str, ...]) -> bool:
    """True when a finding key's consumer/source is a freeze-time record."""
    import evidence_currency as ec
    source = _finding_source(key)
    return source is not None and ec.is_freeze_time_path(source, prefixes)


def _classify_freeze_time(
    findings: list[dict], prefixes: tuple[str, ...], field: str
) -> tuple[list[dict], list[dict]]:
    """Split findings into ``(kept, freeze-time notes)`` by their source record.

    Only the source side is consulted.  A finding whose consumer/source record
    belongs to a freeze-time generator is emitted per release candidate and may
    be non-current between releases, so it is a ``FREEZE_TIME`` note rather than
    a genuine finding.  An ordinary record asserting a stale digest *of* a
    freeze-time upstream stays a finding: the assertion is on the subject side.
    """
    if not prefixes:
        return findings, []
    import evidence_currency as ec
    kept: list[dict] = []
    notes: list[dict] = []
    for finding in findings:
        source = finding.get(field)
        if isinstance(source, str) and ec.is_freeze_time_path(source, prefixes):
            finding["classification"] = "FREEZE_TIME"
            notes.append(finding)
        else:
            kept.append(finding)
    return kept, notes


def check_consumer_cascade(
    root: Path, graph=None, *, release_candidate: bool = False
) -> dict:
    """Report stale upstream-quote groups and any order violation.

    ``release_candidate`` is False on the development chain: a finding whose
    *consumer* record is a declared freeze-time record is then a ``FREEZE_TIME``
    note (listed under ``freeze_time``), not a finding.  Release admission passes
    ``release_candidate=True`` and treats them as findings again.
    """
    import evidence_graph as eg

    root = Path(root)
    graph, error = _ensure_graph(root, graph)
    if error is not None:
        return _result("consumer-cascade", [], not_run=error)

    record_set = set(graph.nodes)
    grouped: dict[str, list[tuple[str, str, str]]] = {}
    digest_cache: dict[str, str | None] = {}

    def current_digest(reference: str) -> str | None:
        if reference not in digest_cache:
            digest_cache[reference] = eg._sha256_file(root / reference)
        return digest_cache[reference]

    for consumer in sorted(graph.claims_pairs):
        for reference, declared in sorted(graph.claims_pairs[consumer]):
            if reference not in record_set:
                # Only an upstream *record* pins a consumer; a non-record file
                # is the receipt-overshoot concern, not a cascade.
                continue
            if reference == consumer:
                # A record's digest of *itself* can never match the bytes that
                # contain it, and it is not an upstream: it is not fan-out.
                continue
            current = current_digest(reference)
            if current is None or declared == current:
                continue
            grouped.setdefault(reference, []).append((consumer, declared, current))

    findings: list[dict] = []
    for upstream in sorted(grouped):
        consumers = grouped[upstream]
        for consumer, declared, current in sorted(consumers):
            findings.append({
                "key": f"{consumer} -> {upstream}",
                "kind": "cascade",
                "upstream": upstream,
                "consumer": consumer,
                "declared": declared,
                "actual": current,
                "cascade_count": len(consumers),
                "message": (f"{consumer} quotes a stale digest of {upstream} "
                            f"({declared[:12]}… != {current[:12]}…)"),
            })

    findings.extend(_order_findings(root, graph))
    notes: list[dict] = []
    if not release_candidate:
        findings, notes = _classify_freeze_time(
            findings, _freeze_time_prefixes(root), "consumer"
        )
    result = _result("consumer-cascade", _dedup(findings))
    result["freeze_time"] = _dedup(notes)
    # The class's defining symptom is fan-out, so the result carries the
    # per-upstream counts explicitly: one upstream can make many consumers
    # stale, and that is one cascade, not one defect per consumer.  The counts
    # are over the *kept* findings, so a freeze-time consumer is not counted.
    per_upstream: dict[str, int] = {}
    for finding in result["findings"]:
        if finding.get("kind") == "cascade":
            upstream = finding["upstream"]
            per_upstream[upstream] = per_upstream.get(upstream, 0) + 1
    for finding in result["findings"]:
        if finding.get("kind") == "cascade":
            finding["cascade_count"] = per_upstream[finding["upstream"]]
    result["groups"] = dict(sorted(per_upstream.items()))
    return result


# ---------------------------------------------------------------------------
# ID-RECEIPT-OVERSHOOT — a record asserts more than the observation supports
# ---------------------------------------------------------------------------

#: Build-output roots whose declared digests are binary-artefact drift, not a
#: record asserting an observation it does not have.  The cheap default never
#: opens a path under these roots; verifying them is the ``--deep`` scope's job.
#: Classification is by path prefix and extension (never by reading the file),
#: so the default can *prove* it does not open an artefact: the test patches
#: ``open`` and asserts no ``artifacts/`` path is touched.
ARTIFACT_ROOTS = ("artifacts/", "court/")

#: Suffixes that are build outputs or opaque blobs.  A digest over one is
#: binary-artefact drift, deferred to ``--deep``.  An unfamiliar suffix is
#: *checked* (fail-closed): the default may not miss a record/text overshoot
#: merely because its extension is not on this list.
BINARY_SUFFIXES = frozenset({
    ".so", ".a", ".rlib", ".o", ".obj", ".dylib", ".dll", ".exe", ".bin",
    ".der", ".gz", ".xz", ".zst", ".bz2", ".zip", ".tar", ".tgz", ".7z",
    ".png", ".jpg", ".jpeg", ".gif", ".pdf", ".wasm", ".pdb", ".dmp",
    ".data", ".points",
})


def _is_binary_artifact(reference: str) -> bool:
    """True when a declared-digest target is a binary artefact, not a record/text input.

    The default scope checks record/text inputs and defers binary artefacts to
    ``--deep``.  The predicate is deliberately path-based so that the decision
    is made before any ``open``: the default mode must not touch an artefact.
    """
    if reference.startswith(ARTIFACT_ROOTS):
        return True
    return Path(reference).suffix.lower() in BINARY_SUFFIXES


#: The explicit claim-kind keys and observation keys live with the corpus
#: scanner (``evidence_graph``) together with the digest fields, so the one-pass
#: projection and this check cannot drift.  See ``evidence_graph._scan_record``.


def check_receipt_overshoot(
    root: Path,
    graph=None,
    *,
    deep: bool = False,
    release_candidate: bool = False,
) -> dict:
    """Byte-compare declared content digests and refuse a claim with no observation.

    ``release_candidate=False`` (the development chain) classifies a finding
    whose *source record* is a declared freeze-time record as a ``FREEZE_TIME``
    note, not a finding; release admission passes ``True``.  The subject side is
    untouched: an ordinary record that asserts a stale digest *of* a freeze-time
    target is still a finding.

    Two scopes, so the gate can stay cheap without deleting detection:

    * **default** (``deep=False``) verifies declared digests of *record/text*
      inputs and the claim-without-observation control.  Binary artefacts under
      ``ARTIFACT_ROOTS`` or with a ``BINARY_SUFFIXES`` extension are not opened;
      their count is reported in ``deferred_artifacts`` so the deferral is
      visible, never silent.
    * **``deep=True``** additionally verifies those binary-artefact digests.
      Binary-artefact drift is therefore covered only by the deep scope.

    The declarations are read from the graph's one-pass receipt projection when
    present, so no second traversal of the 2.6 GB corpus is performed.  Hashing
    is chunked (``evidence_graph._sha256_file``) and cached by path, so a target
    is hashed at most once, and the default scope never opens an artefact.
    """
    import evidence_graph as eg

    root = Path(root)
    graph, error = _ensure_graph(root, graph)
    if error is not None:
        return _result("receipt-overshoot", [], not_run=error)

    findings: list[dict] = []
    digest_cache: dict[str, str | None] = {}
    deferred: set[str] = set()

    def current_digest(reference: str) -> str | None:
        if reference not in digest_cache:
            digest_cache[reference] = eg._sha256_file(root / reference)
        return digest_cache[reference]

    def note_digest(source: str, reference: str, field: str,
                    declared: str) -> None:
        if not deep and _is_binary_artifact(reference):
            # Default scope: a binary artefact is drift for --deep to verify.
            # Record it (by path, not by hashing) so the deferral is counted,
            # then leave the file unopened.
            deferred.add(reference)
            return
        actual = current_digest(reference)
        if actual is None:
            return
        if declared != actual:
            findings.append({
                "key": f"{source} :: {reference}",
                "kind": "digest",
                "record": source,
                "target": reference,
                "field": field,
                "declared": declared,
                "actual": actual,
                "message": (f"{source}: {field} of {reference} is "
                            f"{declared[:12]}…, but the actual bytes are "
                            f"{actual[:12]}…"),
            })

    def note_claim(source: str, claim_key: str) -> None:
        findings.append({
            "key": f"{source} :: claim:{claim_key}",
            "kind": "claim",
            "record": source,
            "field": claim_key,
            "message": (f"{source}: declares a claim kind under "
                        f"{claim_key!r} with no raw observation field"),
        })

    if graph.receipt_declarations is not None:
        # The graph already scanned every record in one pass; reuse it.
        for source, reference, field, declared in graph.receipt_declarations:
            note_digest(source, reference, field, declared)
        for source, claim_key in graph.receipt_unbacked_claims or ():
            note_claim(source, claim_key)
    else:
        # A graph supplied without the projection (e.g. a hand-built test
        # fixture) still gets the full check; this is the only re-traversal.
        for source in sorted(graph.nodes):
            try:
                with open(root / source, "rb") as handle:
                    record = json.load(handle)
            except (OSError, ValueError):
                continue
            for node in eg._iter_dicts(record):
                path = node.get("path")
                reference = (eg._normalise_path(path, root)
                             if isinstance(path, str) else None)
                if reference is not None:
                    for field in eg.DIGEST_FIELDS:
                        declared = node.get(field)
                        if (isinstance(declared, str)
                                and eg.HEX64.fullmatch(declared.strip())):
                            note_digest(source, reference, field,
                                        declared.strip().lower())
                for claim_key in eg.CLAIM_KIND_KEYS:
                    value = node.get(claim_key)
                    if not (isinstance(value, str) and value.strip()):
                        continue
                    if any(obs in node for obs in eg.OBSERVATION_KEYS):
                        continue
                    note_claim(source, claim_key)

    notes: list[dict] = []
    if not release_candidate:
        findings, notes = _classify_freeze_time(
            findings, _freeze_time_prefixes(root), "record"
        )
    result = _result("receipt-overshoot", _dedup(findings))
    result["deferred_artifacts"] = len(deferred)
    result["deep"] = deep
    result["freeze_time"] = _dedup(notes)
    return result


# ---------------------------------------------------------------------------
# Shared result plumbing and the baseline
# ---------------------------------------------------------------------------

def _result(check_id: str, findings: list[dict], not_run: str | None = None) -> dict:
    findings = sorted(findings, key=lambda f: f["key"])
    return {
        "check": check_id,
        "status": "FAIL" if findings else ("NOT_RUN" if not_run else "PASS"),
        "not_run": not_run,
        "findings": findings,
        "count": len(findings),
    }


def _dedup(findings: list[dict]) -> list[dict]:
    seen: set[str] = set()
    out: list[dict] = []
    for finding in findings:
        if finding["key"] in seen:
            continue
        seen.add(finding["key"])
        out.append(finding)
    return out


def run_checks(root: Path, *, deep: bool = False, graph_path=None,
               graph=None, release_candidate: bool = False) -> list[dict]:
    """Run the three checks, sharing one graph across the two graph checks.

    ``graph_path`` reuses a snapshot built elsewhere in the same gate run;
    ``graph`` reuses an already-loaded graph (so a baseline can be written for
    both scopes without a second traversal).  Without either, the graph is
    built from the tree.  ``release_candidate`` decides whether a freeze-time
    consumer/source record is a ``FREEZE_TIME`` note (development) or a finding
    (release admission).
    """
    root = Path(root)
    link = check_link_permissive(root)
    resolved, _error = _ensure_graph(root, graph, graph_path)
    cascade = check_consumer_cascade(
        root, resolved, release_candidate=release_candidate
    )
    overshoot = check_receipt_overshoot(
        root, resolved, deep=deep, release_candidate=release_candidate
    )
    return [link, cascade, overshoot]


def _check_keys(results: list[dict]) -> dict[str, set[str]]:
    return {result["check"]: {f["key"] for f in result["findings"]}
            for result in results}


def build_baseline(results: list[dict], deep_results: list[dict] | None = None) -> dict:
    keys = _check_keys(results)
    baseline = {
        "schema": BASELINE_SCHEMA,
        "generated_by": (
            "python3 forensics/tools/instrument_controls.py --write-baseline PATH"
        ),
        "note": (
            "Record of known instrument-control findings, not a certificate. A "
            "finding listed here is accepted-known, never a pass; one that no "
            "longer occurs is reported as stale-baseline. ``receipt_overshoot`` "
            "is the cheap default scope (record/text inputs); "
            "``receipt_overshoot_deep`` additionally records binary-artefact "
            "digests, which only --deep verifies."
        ),
        "link_permissive": sorted(keys.get("link-permissive", ())),
        "consumer_cascade": sorted(keys.get("consumer-cascade", ())),
        "receipt_overshoot": sorted(keys.get("receipt-overshoot", ())),
    }
    if deep_results is not None:
        deep_keys = _check_keys(deep_results)
        baseline["receipt_overshoot_deep"] = sorted(
            deep_keys.get("receipt-overshoot", ()))
    return baseline


def load_baseline(path: Path) -> dict[str, set[str] | None]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise BaselineError(f"cannot read {path}: {exc}") from exc
    if not isinstance(data, dict) or data.get("schema") != BASELINE_SCHEMA:
        raise BaselineError(f"{path} is not a {BASELINE_SCHEMA} baseline")
    out: dict[str, set[str] | None] = {}
    for field in ("link_permissive", "consumer_cascade", "receipt_overshoot"):
        value = data.get(field)
        if value is None:
            value = []
        if not isinstance(value, list) or not all(
                isinstance(item, str) for item in value):
            raise BaselineError(f"{path} has a malformed {field} list")
        out[field] = set(value)
    # Optional: the deep receipt scope.  ``None`` (absent) means fall back to
    # the default set, so an older baseline still loads.
    deep = data.get("receipt_overshoot_deep")
    if deep is not None:
        if not isinstance(deep, list) or not all(
                isinstance(item, str) for item in deep):
            raise BaselineError(
                f"{path} has a malformed receipt_overshoot_deep list")
        out["receipt_overshoot_deep"] = set(deep)
    else:
        out["receipt_overshoot_deep"] = None
    return out


class BaselineError(Exception):
    """The baseline is missing, unparseable, or foreign to this schema."""


def check_baseline(root: Path, baseline_path: Path, *, deep: bool = False,
                   graph_path=None, release_candidate: bool = False) -> int:
    results = run_checks(root, deep=deep, graph_path=graph_path,
                         release_candidate=release_candidate)
    for result in results:
        if result["status"] == "NOT_RUN":
            print(f"instrument-controls: cannot run {result['check']}: "
                  f"{result['not_run']}", file=sys.stderr)
            return 2
    try:
        known = load_baseline(baseline_path)
    except BaselineError as exc:
        print(f"instrument-controls: cannot run: {exc}", file=sys.stderr)
        return 2

    current = _check_keys(results)
    # In development mode a freeze-time record is a FREEZE_TIME note, so its
    # baseline entry is neither current nor stale: it is set aside entirely and
    # comes back only when release admission runs with --release-candidate.
    freeze_prefixes = () if release_candidate else _freeze_time_prefixes(root)
    field_for = {"link-permissive": "link_permissive",
                 "consumer-cascade": "consumer_cascade",
                 "receipt-overshoot": "receipt_overshoot"}
    new_total = 0
    print(f"baseline: {baseline_path}")
    for result in results:
        field = field_for[result["check"]]
        if (result["check"] == "receipt-overshoot" and deep
                and known.get("receipt_overshoot_deep") is not None):
            # The deep scope compares against its own recorded set, so known
            # binary-artefact findings are recorded, never reported as new.
            field = "receipt_overshoot_deep"
        current_keys = current[result["check"]]
        known_keys = known[field] or set()
        if freeze_prefixes:
            known_keys = {
                key for key in known_keys
                if not _is_freeze_time_key(key, freeze_prefixes)
            }
        accepted = current_keys & known_keys
        new = current_keys - known_keys
        stale = known_keys - current_keys
        new_total += len(new)
        print(f"  {field}: {len(accepted)} accepted-known, {len(new)} new, "
              f"{len(stale)} stale-baseline")
        for key in sorted(stale):
            print(f"    STALE-BASELINE (no longer occurs): {key}")
        for key in sorted(new):
            print(f"    NEW: {key}")
        for finding in result.get("freeze_time", ()):
            print(f"    FREEZE_TIME (note, not a finding): {finding['key']}")

    if new_total:
        print(f"RESULT: FAIL ({new_total} new finding(s) absent from the baseline)")
        return 1
    print("RESULT: PASS (no finding absent from the baseline)")
    return 0


# ---------------------------------------------------------------------------
# Negative controls (synthetic temp fixtures only)
# ---------------------------------------------------------------------------

def _negative_link_control() -> bool:
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        tools = root / "forensics" / "tools"
        tools.mkdir(parents=True)
        (tools / "clean.sh").write_text("cc -shared -o libx.so a.o\n", encoding="utf-8")
        clean = check_link_permissive(root)
        (tools / "bad.sh").write_text(
            'cc -shared -o libssl.so.3 -Wl,--allow-multiple-definition x.o\n',
            encoding="utf-8")
        bad = check_link_permissive(root)
    fired = clean["count"] == 0 and bad["count"] == 1
    return fired


def _negative_cascade_control() -> bool:
    import tempfile
    import evidence_graph as eg
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        evidence = root / EVIDENCE_DIR
        evidence.mkdir(parents=True)
        upstream_bytes = json.dumps({"v": 1}, sort_keys=True).encode("utf-8")
        stale_digest = hashlib.sha256(json.dumps({"v": 0}, sort_keys=True)
                                      .encode("utf-8")).hexdigest()
        (evidence / "upstream.json").write_bytes(upstream_bytes)
        (evidence / "consumer.json").write_text(
            json.dumps({"inputs": [
                {"path": "evidence/upstream.json", "sha256": stale_digest}]},
                sort_keys=True),
            encoding="utf-8")
        stale = check_consumer_cascade(root)
        (evidence / "consumer.json").write_text(
            json.dumps({"inputs": [
                {"path": "evidence/upstream.json",
                 "sha256": hashlib.sha256(upstream_bytes).hexdigest()}]},
                sort_keys=True),
            encoding="utf-8")
        match = check_consumer_cascade(root)
    upstreams = {f["upstream"] for f in stale["findings"] if f.get("kind") == "cascade"}
    fired = (len(upstreams) == 1
             and stale["count"] >= 1
             and match["count"] == 0)
    return fired


def _negative_overshoot_control() -> bool:
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        evidence = root / EVIDENCE_DIR
        evidence.mkdir(parents=True)
        target_bytes = b"hello\n"
        good_digest = hashlib.sha256(target_bytes).hexdigest()
        (evidence / "target.txt").write_bytes(target_bytes)
        (evidence / "bad.json").write_text(
            json.dumps({"inputs": [
                {"path": "evidence/target.txt", "sha256": "0" * 64}]}),
            encoding="utf-8")
        bad = check_receipt_overshoot(root)
        (evidence / "bad.json").write_text(
            json.dumps({"inputs": [
                {"path": "evidence/target.txt", "sha256": good_digest}]}),
            encoding="utf-8")
        good = check_receipt_overshoot(root)
    fired = bad["count"] == 1 and good["count"] == 0
    return fired


def negative_control() -> int:
    outcomes = {
        "link-permissive": _negative_link_control(),
        "consumer-cascade": _negative_cascade_control(),
        "receipt-overshoot": _negative_overshoot_control(),
    }
    for name, fired in outcomes.items():
        print(f"instrument-controls: negative-control {name}: "
              f"{'fired' if fired else 'FAILED'}")
    return 0 if all(outcomes.values()) else 1


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _print_results(results: list[dict]) -> None:
    for result in results:
        print(f"instrument-controls: {result['check']}: "
              f"{result['count']} finding(s) [{result['status']}]")
        if result["status"] == "NOT_RUN":
            print(f"  NOT_RUN: {result['not_run']}")
            continue
        cascade_upstreams: dict[str, list[dict]] = {}
        for finding in result.get("freeze_time", ()):
            print(f"  FREEZE_TIME (note, not a finding): {finding['message']}")
        for finding in result["findings"]:
            if finding.get("kind") == "cascade":
                cascade_upstreams.setdefault(finding["upstream"], []).append(finding)
                continue
            print(f"  {finding['message']}")
        for upstream in sorted(cascade_upstreams):
            consumers = cascade_upstreams[upstream]
            print(f"  cascade group: {upstream} ({len(consumers)} stale consumer(s))")
            for finding in consumers:
                print(f"    {finding['message']}")


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", default=str(REPO_ROOT),
                        help="repository root (default: this checkout)")
    parser.add_argument("--write-baseline", metavar="PATH",
                        help="write the known-findings baseline from this tree")
    parser.add_argument("--check-baseline", metavar="PATH",
                        help="pass only when no finding is absent from the baseline")
    parser.add_argument("--negative-control", action="store_true",
                        help="prove each check fires on a synthetic fixture")
    parser.add_argument("--deep", action="store_true",
                        help="also verify binary-artefact digests (default: "
                             "record/text inputs only, never opening an "
                             "artefact)")
    parser.add_argument(
        "--release-candidate",
        action="store_true",
        help=(
            "treat a finding whose consumer/source record is a freeze-time "
            "generator as a finding, not a FREEZE_TIME note; release admission "
            "sets this, the development chain leaves it off"
        ),
    )
    parser.add_argument("--graph", metavar="PATH", default=None,
                        help="reuse a compact graph snapshot emitted by "
                             "evidence_graph --emit-graph instead of rebuilding "
                             "the 2.6 GB evidence scan")
    args = parser.parse_args(argv)

    if args.negative_control:
        return negative_control()

    root = Path(args.root)
    if args.check_baseline:
        return check_baseline(root, Path(args.check_baseline),
                              deep=args.deep, graph_path=args.graph,
                              release_candidate=args.release_candidate)

    if args.write_baseline:
        # Record both receipt scopes: the default set is what the gate checks,
        # and the deep set keeps the binary-artefact findings recorded so a
        # deliberate --deep audit does not report known drift as new.  Resolve
        # the graph once and run both scopes against it.  The baseline is a
        # record of *all* known findings, so it is written in release-candidate
        # mode: a freeze-time finding stays recorded and, in development mode,
        # is set aside by ``check_baseline`` rather than reported as stale.
        resolved, _error = _ensure_graph(root, None, args.graph)
        default_results = run_checks(
            root, deep=False, graph=resolved, release_candidate=True
        )
        deep_results = run_checks(
            root, deep=True, graph=resolved, release_candidate=True
        )
        baseline = build_baseline(default_results, deep_results)
        try:
            with open(args.write_baseline, "w", encoding="utf-8") as handle:
                json.dump(baseline, handle, indent=2, sort_keys=True)
                handle.write("\n")
        except OSError as exc:
            print(f"instrument-controls: cannot write {args.write_baseline}: {exc}",
                  file=sys.stderr)
            return 2
        print(f"baseline: wrote {args.write_baseline}")
        results = default_results
    else:
        results = run_checks(root, deep=args.deep, graph_path=args.graph,
                             release_candidate=args.release_candidate)
    _print_results(results)

    not_run = [r for r in results if r["status"] == "NOT_RUN"]
    if not_run:
        for result in not_run:
            print(f"instrument-controls: NOT_RUN {result['check']}: "
                  f"{result['not_run']}", file=sys.stderr)
        return 2
    if any(r["count"] for r in results):
        total = sum(r["count"] for r in results)
        print(f"RESULT: FAIL ({total} finding(s) across {len(results)} check(s))")
        return 1
    print(f"RESULT: PASS (no finding across {len(results)} check(s))")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
