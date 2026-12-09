#!/usr/bin/env python3
"""Produce evidence/a11 deterministically: the scan, the differential, the controls.

Every number and digest is read from bytes or produced by the tool; nothing is
typed.  Re-running with the same inputs reproduces the same files.

Usage
-----
    python3 evidence/a11/build_evidence.py
    python3 evidence/a11/build_evidence.py --out /tmp/a11a --source-commit e94c7fdf127d2f2290f7f7c248924a4d6755add6
    python3 evidence/a11/build_evidence.py --freeze-population CANDIDATE

The default output is ``evidence/a11``.  ``--source-commit`` is the identity the
records describe and is validated as a commit; when it is absent the identity is
read from the committed ``evidence/a11/SCAN.json`` (``sourceIdentity.baseCommit``)
and a missing or invalid record is a refusal, never a hardcoded base.  The
working tree must be at the declared identity because the scan hashes it.
``--freeze-population CANDIDATE`` is the only way the population moves: it takes
the path set from CANDIDATE's tree and binds each member to its digest at this
tree.  Growth is never absorbed implicitly.

SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
import fnmatch
import hashlib
import json
import re
import subprocess
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
TOOLS = REPO_ROOT / "forensics" / "tools"
sys.path.insert(0, str(TOOLS))

import harden as h  # noqa: E402

_COMMIT_RE = re.compile(r"^[0-9a-fA-F]{7,40}$")
EVIDENCE = REPO_ROOT / "evidence" / "a11"
TOOL_RELATIVE = "forensics/tools/harden.py"

SCAN_SCHEMA = "openssl-rs/a11/scan/2"
DIFFERENTIAL_SCHEMA = "openssl-rs/a11/differential/1"
CONTROLS_SCHEMA = "openssl-rs/a11/controls/1"

SCAN_RECORD = EVIDENCE / "SCAN.json"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _git(*arguments: str) -> bytes:
    result = subprocess.run(
        ["git", "-c", "safe.directory=*", "-C", str(REPO_ROOT), *arguments],
        capture_output=True,
        check=False,
    )
    if result.returncode != 0:
        raise SystemExit(
            f"a11: git {' '.join(arguments)} failed: "
            f"{result.stderr.decode('utf-8', 'replace').strip()}"
        )
    return result.stdout


def _blob_at(commit: str, relative: str) -> bytes:
    """Read ``relative`` from ``commit``'s tree, never from the working tree."""
    result = subprocess.run(
        [
            "git",
            "-c",
            "safe.directory=*",
            "-C",
            str(REPO_ROOT),
            "cat-file",
            "blob",
            f"{commit}:{relative}",
        ],
        capture_output=True,
        check=False,
    )
    if result.returncode != 0:
        raise SystemExit(
            f"a11: {relative} is not readable at {commit}: "
            f"{result.stderr.decode('utf-8', 'replace').strip()}"
        )
    return result.stdout


def _resolved_commit(commit: str) -> str:
    """The full object id of ``commit``; a non-commit is a refusal."""
    return _git("rev-parse", "--verify", f"{commit}^{{commit}}").decode().strip()


def _declared_identity(record: Path) -> str:
    """The commit the committed record declares; never a hardcoded base.

    Used only when ``--source-commit`` is absent.  A missing explicit identity
    is taken from the record under observation (``sourceIdentity.baseCommit``);
    a record that is absent, unreadable or declares no valid commit is a
    refusal, not a fallback.
    """
    try:
        document = json.loads(record.read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeDecodeError) as error:
        raise SystemExit(
            f"a11: no --source-commit was given and {record} declares no readable "
            f"identity: {error}"
        )
    identity = (
        document.get("sourceIdentity")
        if isinstance(document, dict)
        else None
    )
    declared = identity.get("baseCommit") if isinstance(identity, dict) else None
    if not isinstance(declared, str) or not _COMMIT_RE.match(declared):
        raise SystemExit(
            f"a11: no --source-commit was given and {record} declares no valid "
            "sourceIdentity.baseCommit; refusing rather than defaulting to a "
            "hardcoded base"
        )
    return declared


def _require_working_tree(commit: str) -> None:
    """Refuse to stamp an identity the working tree does not establish.

    The scan hashes the working tree, so the declared identity is only honest
    when the checkout is the declared commit and the executed tool is the tool
    that commit carries.  A syntactically valid ``--source-commit`` is not
    accepted on the caller's word.
    """
    resolved = _resolved_commit(commit)
    head = _resolved_commit("HEAD")
    if head != resolved:
        raise SystemExit(
            f"a11: --source-commit {commit} resolves to {resolved}, but the "
            f"checked-out working tree is {head}; the scan hashes the working "
            "tree, so run in a detached checkout of the declared identity "
            "rather than stamping a different tree"
        )
    declared_tool = _blob_at(resolved, TOOL_RELATIVE)
    executed_tool = (REPO_ROOT / TOOL_RELATIVE).read_bytes()
    if executed_tool != declared_tool:
        raise SystemExit(
            f"a11: the executed {TOOL_RELATIVE} differs from the tool at "
            f"{commit}; the record would name a tool that did not produce it"
        )


def tool_identity(source_commit: str) -> dict[str, object]:
    """The tool as the declared identity carries it, not the working tree."""
    raw = _blob_at(source_commit, TOOL_RELATIVE)
    return {"path": TOOL_RELATIVE, "sha256": sha256_bytes(raw), "bytes": len(raw)}


def write_json(path: Path, document: dict) -> None:
    path.write_text(
        json.dumps(document, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )


# ---------------------------------------------------------------------------
# The scan
# ---------------------------------------------------------------------------


def _seed_members() -> list[dict]:
    """The frozen population, read from the record and never from a live glob.

    The record is the declared candidate.  Once it carries ``population.members``
    those exact members are reused.  On the correction run that replaced the old
    live-glob record, the population is named only by ``results``; those paths are
    the population declared at the candidate, so they seed the frozen members and
    every digest they already carried is checked against the bytes now.
    """
    if not SCAN_RECORD.is_file():
        raise SystemExit(
            f"{SCAN_RECORD.relative_to(REPO_ROOT)} is the declared population and is "
            "missing; a live glob is not a substitute"
        )
    document = json.loads(SCAN_RECORD.read_text(encoding="utf-8"))
    population = document.get("population", {})
    members = population.get("members")
    if population.get("binding") == h.POPULATION_FROZEN and isinstance(members, list):
        return members
    results = document.get("results")
    if not isinstance(results, list) or not results:
        raise SystemExit(
            f"{SCAN_RECORD.relative_to(REPO_ROOT)} names no population to freeze"
        )
    frozen = h.freeze_population(row["path"] for row in results)
    by_path = {member["path"]: member for member in frozen}
    for row in results:
        recorded = row.get("sha256")
        if recorded is not None and by_path[row["path"]]["sha256"] != recorded:
            raise SystemExit(
                f"population member changed since it was declared: {row['path']}"
            )
    return frozen


def _candidate_members(commit: str) -> list[dict]:
    """The population a re-freeze declares: the candidate's tree, hashed now.

    The path set is read from ``commit``'s tree, not from a live working-tree
    glob, so the declared candidate is the authority for *which* records are in
    the population.  The digests come from :func:`harden.freeze_population`, which
    re-hashes the bytes at this tree; a path in the candidate that is missing or
    changed here is refused rather than dropped.
    """
    result = subprocess.run(
        [
            "git",
            "-c",
            "safe.directory=*",
            "-C",
            str(REPO_ROOT),
            "ls-tree",
            "-r",
            "--name-only",
            commit,
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        raise SystemExit(
            f"cannot read the tree of {commit}: {result.stderr.strip()}"
        )
    excluded = tuple(h.SCAN_EXCLUDED_PREFIXES)
    paths = sorted(
        path
        for path in result.stdout.splitlines()
        if path
        and fnmatch.fnmatchcase(path, h.SCAN_GLOB)
        and not any(path.startswith(prefix) for prefix in excluded)
    )
    if not paths:
        raise SystemExit(f"the candidate {commit} has no evidence JSON to freeze")
    return h.freeze_population(paths)


def build_scan(source_commit: str, members: list[dict] | None = None) -> dict:
    if members is None:
        members = _seed_members()
    result = h.scan_frozen_population(members)
    if result["files"] != len(members):
        raise AssertionError("the scan did not account for every population member")
    for row in result["results"]:
        if row["result"] not in ("STRICT_OK", "SKIPPED_SIZE"):
            raise AssertionError(
                f"a tracked evidence record is refused: {row['path']} {row['result']}"
            )
    if result["refused"] != 0:
        raise AssertionError(f"the scan reports {result['refused']} refusal(s)")
    return {
        "schema": SCAN_SCHEMA,
        "sourceIdentity": {
            "baseCommit": source_commit,
            "tool": tool_identity(source_commit),
        },
        "population": {
            "binding": h.POPULATION_FROZEN,
            "glob": h.SCAN_GLOB,
            "globSemantics": (
                "tracked files matched with fnmatch.fnmatchcase; '*' matches "
                "across '/'"
            ),
            "basis": (
                "the explicit member list below, declared at the candidate; not "
                "a live glob"
            ),
            "excludedPrefixes": list(h.SCAN_EXCLUDED_PREFIXES),
            "excludedReason": (
                "the records this item emits are excluded so the scan cannot "
                "depend on its own bytes"
            ),
            "frozenAtCandidate": source_commit,
            "files": len(members),
            "members": members,
            "growthPolicy": (
                "a later verification re-hashes every member and reports a glob "
                "match that is not a member as NEW_SINCE_RECORD, counted "
                "separately; growth never changes this count, and a removed or "
                "changed member is refused with PH_REFUSED_POPULATION_DRIFT"
            ),
        },
        "parameters": result["parameters"],
        "summary": {
            "files": result["files"],
            "examined": result["examined"],
            "strictOk": result["strictOk"],
            "skippedSize": result["skippedSize"],
            "skippedOther": result["skippedOther"],
            "refused": result["refused"],
        },
        "results": result["results"],
    }


# ---------------------------------------------------------------------------
# The differential
# ---------------------------------------------------------------------------


def _case(description: str, first: bytes, second: bytes, **bounds) -> dict:
    pair = h.differential_pair(first, second, **bounds)
    return {
        "description": description,
        "parameters": {
            "max_bytes": bounds.get("max_bytes", h.DEFAULT_MAX_BYTES),
            "max_depth": bounds.get("max_depth", h.DEFAULT_MAX_DEPTH),
            "integer_bits": bounds.get("integer_bits", h.DEFAULT_INTEGER_BITS),
        },
        "pair": pair,
    }


def _variants(inputs: list[tuple[str, bytes]], **bounds) -> list[dict]:
    rows = []
    for label, raw in inputs:
        record = h.differential(raw, **bounds)
        record["label"] = label
        rows.append(record)
    return rows


def build_differential(source_commit: str) -> dict:
    duplicate = _case(
        "two distinct byte strings: a document that repeats a key, and the "
        "document the permissive reader collapses it to",
        b'{"a":1,"a":2}',
        b'{"a":2}',
    )
    number_form = _case(
        "two distinct byte strings: -0 loses its sign to an integer reader, so "
        "the permissive reader returns the same object as 0",
        b'{"n":-0}',
        b'{"n":0}',
    )
    integer_float = _case(
        "the same numeric quantity written as an integer and as a float parses to "
        "two values equal under == but of different type; the strict reader "
        "preserves the distinction and the differential records the type move",
        b'{"n":1}',
        b'{"n":1.0}',
    )
    non_finite = _case(
        "NaN is accepted by the permissive reader; the strict reader refuses it",
        b'{"n":NaN}',
        b'{"n":0}',
    )
    bom = _case(
        "a UTF-8 BOM is stripped by a permissive utf-8-sig reader and refused by "
        "the strict reader",
        b"\xef\xbb\xbf" + b'{"a":1}',
        b'{"a":1}',
    )
    trailing = _case(
        "a second document after the first is ignored by a permissive reader and "
        "refused by the strict reader",
        b'{"a":1}{"b":2}',
        b'{"a":1}',
    )
    depth = _case(
        "a document at max_depth=64 is accepted and one level deeper is refused",
        b"[" * 64 + b"1" + b"]" * 64,
        b"[" * 65 + b"1" + b"]" * 65,
        max_depth=64,
    )
    lone_surrogate = _case(
        "an unpaired high-surrogate escape is a str in the permissive reader and "
        "refused by the strict reader",
        b'"\\ud800"',
        b'"ok"',
    )
    control_character = _variants(
        [
            ("raw-newline", b'{"a":"x\ny"}'),
            ("raw-nul", b'{"a":"x\x00y"}'),
        ]
    )

    cases = {
        "duplicateKey": duplicate,
        "numberForm": number_form,
        "integerVsFloat": integer_float,
        "nonFinite": non_finite,
        "bom": bom,
        "trailingData": trailing,
        "depth": depth,
        "loneSurrogate": lone_surrogate,
        "controlCharacter": {
            "description": (
                "a raw control character in a string is accepted by a strict=False "
                "reader and refused by this reader"
            ),
            "variants": control_character,
        },
        "nonFiniteVariants": {
            "description": (
                "the other non-finite spellings the permissive reader accepts, and "
                "a finite literal that overflows to infinity in a double"
            ),
            "variants": _variants(
                [
                    ("NaN", b'{"n":NaN}'),
                    ("Infinity", b'{"n":Infinity}'),
                    ("negative-Infinity", b'{"n":-Infinity}'),
                    ("overflow-to-infinity", b'{"n":1e400}'),
                ]
            ),
        },
    }

    decisive = cases["duplicateKey"]["pair"]
    if not decisive["samePermissiveValue"]:
        raise AssertionError("the duplicate-key pair does not collapse")
    if decisive["first"]["strict"]["code"] != h.PH_REFUSED_DUPLICATE_KEY:
        raise AssertionError("the duplicate-key control did not fire")
    if not cases["numberForm"]["pair"]["samePermissiveValue"]:
        raise AssertionError("the -0 pair does not collapse to 0")
    if cases["bom"]["pair"]["first"]["strict"]["code"] != h.PH_REFUSED_BOM:
        raise AssertionError("the BOM control did not fire")
    if cases["trailingData"]["pair"]["first"]["strict"]["code"] != h.PH_REFUSED_TRAILING_DATA:
        raise AssertionError("the trailing-data control did not fire")
    if cases["depth"]["pair"]["second"]["strict"]["code"] != h.PH_REFUSED_DEPTH:
        raise AssertionError("the depth control did not fire")
    if cases["nonFinite"]["pair"]["first"]["strict"]["code"] != h.PH_REFUSED_NONFINITE:
        raise AssertionError("the non-finite control did not fire")

    return {
        "schema": DIFFERENTIAL_SCHEMA,
        "sourceIdentity": {
            "baseCommit": source_commit,
            "tool": tool_identity(source_commit),
        },
        "readers": {
            "strict": "harden.loads",
            "permissive": "harden.loads_permissive",
            "permissiveBehaviour": (
                "utf-8-sig decode; raw_decode ignoring trailing bytes; default "
                "parse_constant accepting NaN/Infinity; no duplicate-key hook; "
                "strict=False; unbounded integers and double floats"
            ),
        },
        "decisiveCase": "duplicateKey",
        "decisiveClaim": (
            "two distinct byte strings have distinct SHA-256 digests and the "
            "permissive reader returns one value for both; the strict reader "
            "refuses the first with PH_REFUSED_DUPLICATE_KEY"
        ),
        "cases": cases,
    }


# ---------------------------------------------------------------------------
# The controls
# ---------------------------------------------------------------------------


CONTROLS: list[dict] = [
    {
        "control": "encoding",
        "code": h.PH_REFUSED_ENCODING,
        "input": b'{"a":"\xff"}',
    },
    {
        "control": "bom",
        "code": h.PH_REFUSED_BOM,
        "input": b"\xef\xbb\xbf" + b'{"a":1}',
    },
    {
        "control": "duplicate-key",
        "code": h.PH_REFUSED_DUPLICATE_KEY,
        "input": b'{"a":1,"a":2}',
    },
    {
        "control": "depth",
        "code": h.PH_REFUSED_DEPTH,
        "input": b"[" * 4 + b"1" + b"]" * 4,
        "parameters": {"max_depth": 3},
    },
    {
        "control": "size",
        "code": h.PH_REFUSED_SIZE,
        "input": b"[1,2,3,4]",
        "parameters": {"max_bytes": 8},
    },
    {
        "control": "nonfinite",
        "code": h.PH_REFUSED_NONFINITE,
        "input": b'{"a":NaN}',
    },
    {
        "control": "trailing-data",
        "code": h.PH_REFUSED_TRAILING_DATA,
        "input": b'{"a":1}{"b":2}',
    },
    {
        "control": "integer-range",
        "code": h.PH_REFUSED_INTEGER_RANGE,
        "input": b"18446744073709551616",
    },
    {
        "control": "number-form",
        "code": h.PH_REFUSED_NUMBER_FORM,
        "input": b"-0",
    },
    {
        "control": "lone-surrogate",
        "code": h.PH_REFUSED_LONE_SURROGATE,
        "input": b'"\\ud800"',
    },
    {
        "control": "control-character",
        "code": h.PH_REFUSED_CONTROL_CHARACTER,
        "input": b'{"a":"x\ny"}',
    },
    {
        "control": "key-not-text",
        "code": h.PH_REFUSED_KEY_NOT_TEXT,
        "input": b"{1:2}",
    },
    {
        "control": "syntax",
        "code": h.PH_REFUSED_SYNTAX,
        "input": b'{"a":}',
    },
]


def build_controls(source_commit: str) -> dict:
    rows = []
    codes_fired = []
    for entry in CONTROLS:
        bounds = dict(entry.get("parameters", {}))
        parameters = {
            "max_bytes": bounds.get("max_bytes", h.DEFAULT_MAX_BYTES),
            "max_depth": bounds.get("max_depth", h.DEFAULT_MAX_DEPTH),
            "integer_bits": bounds.get("integer_bits", h.DEFAULT_INTEGER_BITS),
        }
        record = h.differential(entry["input"], **parameters)
        fired = record["strict"]["code"]
        if fired != entry["code"]:
            raise AssertionError(
                f"control {entry['control']!r} fired {fired}, not {entry['code']}"
            )
        codes_fired.append(fired)
        rows.append(
            {
                "control": entry["control"],
                "code": entry["code"],
                "condition": h.REFUSALS[entry["code"]]["condition"],
                "prevents": h.REFUSALS[entry["code"]]["prevents"],
                "inputHex": entry["input"].hex(),
                "inputBytes": len(entry["input"]),
                "inputSha256": sha256_bytes(entry["input"]),
                "parameters": parameters,
                "strictResult": record["strict"],
                "permissiveResult": record["permissive"],
            }
        )
    if sorted(codes_fired) != sorted(h.REFUSALS):
        missing = sorted(set(h.REFUSALS) - set(codes_fired))
        raise AssertionError(f"refusal codes without a control: {missing}")
    return {
        "schema": CONTROLS_SCHEMA,
        "sourceIdentity": {
            "baseCommit": source_commit,
            "tool": tool_identity(source_commit),
        },
        "codes": {code: h.REFUSALS[code] for code in sorted(h.REFUSALS)},
        "controls": rows,
        "summary": {
            "codes": len(h.REFUSALS),
            "controls": len(rows),
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="produce evidence/a11")
    parser.add_argument("--out", default=str(EVIDENCE))
    parser.add_argument(
        "--source-commit",
        default=None,
        help=(
            "the commit the records describe; default: the sourceIdentity.baseCommit "
            "the committed evidence/a11/SCAN.json already declares"
        ),
    )
    parser.add_argument(
        "--freeze-population",
        metavar="CANDIDATE",
        default=None,
        help=(
            "explicitly replace the frozen population with the tracked evidence "
            "JSON that existed at CANDIDATE; growth is never absorbed implicitly"
        ),
    )
    arguments = parser.parse_args(argv)
    if arguments.source_commit is not None and not _COMMIT_RE.match(
        arguments.source_commit
    ):
        parser.error("--source-commit must be a 7-40 character hex commit")
    if arguments.freeze_population is not None and not _COMMIT_RE.match(
        arguments.freeze_population
    ):
        parser.error("--freeze-population must be a 7-40 character hex commit")

    if arguments.source_commit is not None:
        source_commit = arguments.source_commit
    elif arguments.freeze_population is not None:
        source_commit = arguments.freeze_population
    else:
        source_commit = _declared_identity(SCAN_RECORD)

    if arguments.freeze_population is not None and _resolved_commit(
        source_commit
    ) != _resolved_commit(arguments.freeze_population):
        print(
            "a11: --freeze-population CANDIDATE must be the same candidate as "
            "--source-commit: the member digests and the recorded sourceIdentity "
            "must name the same commit",
            file=sys.stderr,
        )
        return 2

    # The scan hashes the working tree; the declared identity is only honest
    # when that tree and the executed tool are the declared commit's.
    _require_working_tree(source_commit)

    output = Path(arguments.out)
    output.mkdir(parents=True, exist_ok=True)

    members = (
        _candidate_members(arguments.freeze_population)
        if arguments.freeze_population is not None
        else None
    )
    scan = build_scan(source_commit, members)
    differential = build_differential(source_commit)
    controls = build_controls(source_commit)

    write_json(output / "SCAN.json", scan)
    write_json(output / "DIFFERENTIAL.json", differential)
    write_json(output / "CONTROLS.json", controls)

    print(
        f"a11: population={scan['population']['binding']} "
        f"files={scan['population']['files']} "
        f"examined={scan['summary']['examined']} "
        f"strictOk={scan['summary']['strictOk']} "
        f"skippedSize={scan['summary']['skippedSize']} "
        f"refused={scan['summary']['refused']} "
        f"codes={controls['summary']['codes']} "
        f"controls={controls['summary']['controls']} "
        f"commit={source_commit}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
