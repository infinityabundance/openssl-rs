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

Usage
-----
    python3 forensics/tools/instrument_controls.py                      # report all findings
    python3 forensics/tools/instrument_controls.py --write-baseline PATH
    python3 forensics/tools/instrument_controls.py --check-baseline PATH
    python3 forensics/tools/instrument_controls.py --negative-control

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

def _ensure_graph(root: Path, graph):
    import evidence_graph as eg
    if graph is not None:
        return graph, None
    try:
        # The digest-domain census is not consulted by either graph check, and
        # computing it would add a second classification pass over the whole
        # corpus.  ``claims_pairs`` is the only model this tool needs.
        return eg.build_graph(
            root, collect_claims=True, digest_census=False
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
        if record_path.is_dir():
            for sub in record_path.rglob("*.json"):
                if sub.is_file():
                    owner[sub.relative_to(root).as_posix()] = generator.id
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


def check_consumer_cascade(root: Path, graph=None) -> dict:
    """Report stale upstream-quote groups and any order violation."""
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
    result = _result("consumer-cascade", _dedup(findings))
    # The class's defining symptom is fan-out, so the result carries the
    # per-upstream counts explicitly: one upstream can make many consumers
    # stale, and that is one cascade, not one defect per consumer.
    result["groups"] = {
        upstream: len({consumer for consumer, _declared, _current in consumers})
        for upstream, consumers in sorted(grouped.items())
    }
    return result


# ---------------------------------------------------------------------------
# ID-RECEIPT-OVERSHOOT — a record asserts more than the observation supports
# ---------------------------------------------------------------------------

DIGEST_FIELDS = ("sha256", "content_sha256", "digest")

#: The explicit claim-kind keys.  Bare ``claim`` is not one: the corpus uses it
#: for verdicts (``"claim": "ADMITTED"``), fixture identities
#: (``"claim": "sha256:…"``) and prose, all of which are backed by fields with
#: other names.  Treating it as a kind reported 186 false positives and no real
#: overshoot, which is exactly the noise such a check must not add.
CLAIM_KIND_KEYS = ("claim_kind", "claimKind")
#: A raw-observation field at the same level as a claim kind.  ``subject``,
#: ``expected`` and ``site`` are included because an audit row's observation is
#: the (site, subject, expected) coordinate, not the word "observed".
OBSERVATION_KEYS = frozenset({
    "observed", "observation", "observations", "measured", "measurement",
    "measure", "raw", "raw_output", "raw_observation", "output", "outputs",
    "evidence", "witness", "witnesses", "sample", "samples", "data",
    "recorded", "result", "results", "subject", "expected", "site",
    "checkable", "violation", "oracle_basis", "instrument", "canaries",
    "audit", "rows", "records", "checks", "calls", "sites", "artefacts",
    "artifacts", "inputs", "values", "readings", "transcript",
})


def check_receipt_overshoot(root: Path, graph=None) -> dict:
    """Byte-compare declared content digests and refuse a claim with no observation."""
    import evidence_graph as eg

    root = Path(root)
    graph, error = _ensure_graph(root, graph)
    if error is not None:
        return _result("receipt-overshoot", [], not_run=error)

    findings: list[dict] = []
    digest_cache: dict[str, str | None] = {}

    def current_digest(reference: str) -> str | None:
        if reference not in digest_cache:
            digest_cache[reference] = eg._sha256_file(root / reference)
        return digest_cache[reference]

    for source in sorted(graph.nodes):
        try:
            with open(root / source, "rb") as handle:
                record = json.load(handle)
        except (OSError, ValueError):
            continue

        for node in eg._iter_dicts(record):
            path = node.get("path")
            reference = eg._normalise_path(path, root) if isinstance(path, str) else None
            for field in DIGEST_FIELDS:
                declared = node.get(field)
                if not (isinstance(declared, str)
                        and HEX64.fullmatch(declared.strip())):
                    continue
                declared = declared.strip().lower()
                if reference is None:
                    continue
                actual = current_digest(reference)
                if actual is None:
                    continue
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

            for claim_key in CLAIM_KIND_KEYS:
                value = node.get(claim_key)
                if not (isinstance(value, str) and value.strip()):
                    continue
                if any(obs in node for obs in OBSERVATION_KEYS):
                    continue
                findings.append({
                    "key": f"{source} :: claim:{claim_key}",
                    "kind": "claim",
                    "record": source,
                    "field": claim_key,
                    "message": (f"{source}: declares a claim kind under "
                                f"{claim_key!r} with no raw observation field"),
                })

    return _result("receipt-overshoot", _dedup(findings))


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


def run_checks(root: Path) -> list[dict]:
    """Run the three checks, sharing one graph build across the two graph checks."""
    root = Path(root)
    link = check_link_permissive(root)
    graph, _error = _ensure_graph(root, None)
    cascade = check_consumer_cascade(root, graph)
    overshoot = check_receipt_overshoot(root, graph)
    return [link, cascade, overshoot]


def _check_keys(results: list[dict]) -> dict[str, set[str]]:
    return {result["check"]: {f["key"] for f in result["findings"]}
            for result in results}


def build_baseline(results: list[dict]) -> dict:
    keys = _check_keys(results)
    return {
        "schema": BASELINE_SCHEMA,
        "generated_by": (
            "python3 forensics/tools/instrument_controls.py --write-baseline PATH"
        ),
        "note": (
            "Record of known instrument-control findings, not a certificate. A "
            "finding listed here is accepted-known, never a pass; one that no "
            "longer occurs is reported as stale-baseline."
        ),
        "link_permissive": sorted(keys.get("link-permissive", ())),
        "consumer_cascade": sorted(keys.get("consumer-cascade", ())),
        "receipt_overshoot": sorted(keys.get("receipt-overshoot", ())),
    }


def load_baseline(path: Path) -> dict[str, set[str]]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise BaselineError(f"cannot read {path}: {exc}") from exc
    if not isinstance(data, dict) or data.get("schema") != BASELINE_SCHEMA:
        raise BaselineError(f"{path} is not a {BASELINE_SCHEMA} baseline")
    out: dict[str, set[str]] = {}
    for field in ("link_permissive", "consumer_cascade", "receipt_overshoot"):
        value = data.get(field)
        if value is None:
            value = []
        if not isinstance(value, list) or not all(
                isinstance(item, str) for item in value):
            raise BaselineError(f"{path} has a malformed {field} list")
        out[field] = set(value)
    return out


class BaselineError(Exception):
    """The baseline is missing, unparseable, or foreign to this schema."""


def check_baseline(root: Path, baseline_path: Path) -> int:
    results = run_checks(root)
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
    field_for = {"link-permissive": "link_permissive",
                 "consumer-cascade": "consumer_cascade",
                 "receipt-overshoot": "receipt_overshoot"}
    new_total = 0
    print(f"baseline: {baseline_path}")
    for result in results:
        field = field_for[result["check"]]
        current_keys = current[result["check"]]
        accepted = current_keys & known[field]
        new = current_keys - known[field]
        stale = known[field] - current_keys
        new_total += len(new)
        print(f"  {field}: {len(accepted)} accepted-known, {len(new)} new, "
              f"{len(stale)} stale-baseline")
        for key in sorted(stale):
            print(f"    STALE-BASELINE (no longer occurs): {key}")
        for key in sorted(new):
            print(f"    NEW: {key}")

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
        (evidence / "target.bin").write_bytes(target_bytes)
        (evidence / "bad.json").write_text(
            json.dumps({"inputs": [
                {"path": "evidence/target.bin", "sha256": "0" * 64}]}),
            encoding="utf-8")
        bad = check_receipt_overshoot(root)
        (evidence / "bad.json").write_text(
            json.dumps({"inputs": [
                {"path": "evidence/target.bin", "sha256": good_digest}]}),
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
    args = parser.parse_args(argv)

    if args.negative_control:
        return negative_control()

    root = Path(args.root)
    if args.check_baseline:
        return check_baseline(root, Path(args.check_baseline))

    results = run_checks(root)
    _print_results(results)

    if args.write_baseline:
        baseline = build_baseline(results)
        try:
            with open(args.write_baseline, "w", encoding="utf-8") as handle:
                json.dump(baseline, handle, indent=2, sort_keys=True)
                handle.write("\n")
        except OSError as exc:
            print(f"instrument-controls: cannot write {args.write_baseline}: {exc}",
                  file=sys.stderr)
            return 2
        print(f"baseline: wrote {args.write_baseline}")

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
