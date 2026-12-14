#!/usr/bin/env python3
"""Prove (or refuse) build equivalence between two libcrypto DSOs.

A release-profile claim and a debug-profile closure are properties of *two*
different binaries.  Combining them into one claim without an equivalence
argument silently substitutes one artefact for the other.  This tool makes the
substitution visible and, when the code sections agree, emits a falsifiable
witness that the two artefacts execute the same instructions.

What is checked
---------------
* Every section carrying ``SHF_EXECINSTR`` (``.init``, ``.plt``,
  ``.plt.got``, ``.text``, ``.fini``, and any other executable section) is
  compared **byte for byte** between the two DSOs.  A section that is missing
  on either side, is ``SHT_NOBITS``, or differs by even one byte is a refusal
  that names the section and counts the differing bytes.
* Non-executable differences are reported and classified (debug info,
  build-id, toolchain comment, symbol/relocation metadata, other).  These are
  expected between a released DSO and a debug-split DSO and are *not* a
  refusal on their own.

The witness
------------
When every executable section is identical the tool emits an
``equivalence_witness`` containing

* ``build_relevant_digest`` -- the same digest ``claim_consistency.py``
  recomputes over ``src/``, ``Cargo.toml``, ``Cargo.lock``, ``build.rs`` and
  the other build-relevant inputs at the source commit;
* ``inputs`` -- every build-relevant path with its git object id and content
  SHA-256, so the aggregate digest can be re-derived and the witness checked;
* ``artefacts`` -- both DSO digests, the list of compared executable sections,
  and ``executable_sections_identical: true``.

The witness is falsifiable: it is only emitted when the byte comparison
succeeds, and any executable-section difference refuses the run.

Honest scope
------------
Code-section equality at two digests does **not** prove that either build is
reproducible from scratch, that the non-executable bytes (relocations, data,
pending relocations, symbol versioning) are equivalent, or that the two
profiles have the same runtime behaviour.  It rules out exactly one failure:
"the instruction stream differs, so the two measurements are about different
code".

Exit status: ``0`` equivalent (witness emitted); ``1`` refused; ``2`` usage or
I/O error.

SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path

TOOLS = Path(__file__).resolve().parent
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import claim_consistency  # noqa: E402
from debug_sidecar_binding import (  # noqa: E402
    BindingRefusal,
    Elf,
    Section,
    is_debug_section,
    sha256_file,
    stream_equal,
)

TOOL = "forensics/tools/build_equivalence.py"
SCHEMA = "openssl-rs/build-equivalence-witness/v1"

EXIT_EQUIVALENT = 0
EXIT_REFUSED = 1
EXIT_ERROR = 2

CHUNK = 1 << 20


class SectionRefusal(RuntimeError):
    """A structural refusal that is not one of ``debug_sidecar_binding``'s."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


# --------------------------------------------------------------------------- #
# executable-section comparison
# --------------------------------------------------------------------------- #

def _section_sha256(elf: Elf, sec: Section) -> str:
    digest = hashlib.sha256()
    with open(elf.path, "rb") as handle:
        handle.seek(sec.offset)
        remaining = sec.size
        while remaining:
            chunk = handle.read(min(CHUNK, remaining))
            if not chunk:
                break
            digest.update(chunk)
            remaining -= len(chunk)
    return digest.hexdigest()


def _diff_stats(a_path: Path, a_sec: Section, b_path: Path, b_sec: Section,
                chunk: int = CHUNK) -> tuple[int, int | None]:
    """Return (differing byte count, first differing offset or ``None``).

    Bytes past the shorter of the two sections count as differing.  A short
    read is a failure of the comparison, so it is counted as differing; the
    caller has already established that both sections are file-backed.
    """
    overlap = min(a_sec.size, b_sec.size)
    differing = abs(a_sec.size - b_sec.size)
    first: int | None = None
    with open(a_path, "rb") as fa, open(b_path, "rb") as fb:
        fa.seek(a_sec.offset)
        fb.seek(b_sec.offset)
        pos = 0
        while pos < overlap:
            take = min(chunk, overlap - pos)
            ca = fa.read(take)
            cb = fb.read(take)
            if len(ca) != take or len(cb) != take:
                differing += overlap - pos
                if first is None:
                    first = pos
                break
            if ca != cb:
                for i in range(take):
                    if ca[i] != cb[i]:
                        differing += 1
                        if first is None:
                            first = pos + i
            pos += take
    return differing, first


def _exec_by_name(elf: Elf, role: str) -> dict[str, Section]:
    found: dict[str, Section] = {}
    for sec in elf.sections:
        if not sec.is_exec:
            continue
        if sec.name in found:
            raise SectionRefusal(
                "EXEC_SECTION_AMBIGUOUS",
                f"{role} has more than one executable section named {sec.name!r}")
        found[sec.name] = sec
    return found


def compare_executable_sections(release: Elf, debug: Elf) -> dict:
    """Compare every ``SHF_EXECINSTR`` section byte for byte.

    Returns ``{"identical", "compared", "sections", "differing", "missing",
    "unavailable"}``.  ``identical`` is true only when the two executables
    carry the same set of executable section names and every one is
    file-backed and byte-identical.
    """
    left = _exec_by_name(release, "release")
    right = _exec_by_name(debug, "debug")
    order = list(left)
    order += [name for name in right if name not in left]

    rows = []
    differing: list[str] = []
    missing: list[str] = []
    unavailable: list[str] = []
    for name in order:
        a = left.get(name)
        b = right.get(name)
        row: dict = {"name": name}
        if a is None or b is None:
            missing.append(name)
            row.update({
                "identical": False,
                "present_in": "debug" if a is None else "release",
                "release_size": a.size if a else None,
                "debug_size": b.size if b else None,
            })
            rows.append(row)
            continue
        row["release_size"] = a.size
        row["debug_size"] = b.size
        if a.is_nobits or b.is_nobits:
            unavailable.append(name)
            row.update({
                "identical": False,
                "release_nobits": a.is_nobits,
                "debug_nobits": b.is_nobits,
            })
            rows.append(row)
            continue
        row["release_sha256"] = _section_sha256(release, a)
        row["debug_sha256"] = _section_sha256(debug, b)
        if stream_equal(release.path, a, debug.path, b):
            row["identical"] = True
            row["differing_bytes"] = 0
            row["first_difference_offset"] = None
        else:
            count, first = _diff_stats(release.path, a, debug.path, b)
            row.update({
                "identical": False,
                "differing_bytes": count,
                "first_difference_offset": first,
            })
            differing.append(name)
        rows.append(row)

    return {
        "identical": not (differing or missing or unavailable),
        "compared": order,
        "sections": rows,
        "differing": differing,
        "missing": missing,
        "unavailable": unavailable,
    }


# --------------------------------------------------------------------------- #
# non-executable differences (reported, not refused)
# --------------------------------------------------------------------------- #

def classify_section(name: str) -> str:
    """Descriptive category for a section name (not a causal explanation)."""
    if name == ".note.gnu.build-id":
        return "build-id"
    if is_debug_section(name):
        return "debug-info"
    if name == ".comment":
        return "toolchain-comment"
    if name in (".symtab", ".strtab", ".dynsym", ".dynstr", ".gnu_debuglink"):
        return "symbol-table"
    if name.startswith((".rela", ".rel.")):
        return "relocation"
    if name in (".gnu.hash", ".hash", ".gnu.version", ".gnu.version_r",
                ".gnu.version_d"):
        return "hash-version"
    return "other"


def compare_non_executable_sections(release: Elf, debug: Elf) -> dict:
    """List every non-executable section that is absent or not byte-equal."""
    left = {sec.name: sec for sec in release.sections}
    right = {sec.name: sec for sec in debug.sections}
    order = list(left)
    order += [name for name in right if name not in left]

    differences = []
    identical = 0
    for name in order:
        a = left.get(name)
        b = right.get(name)
        if a is not None and b is not None and a.is_exec and b.is_exec:
            continue
        if a is not None and a.is_exec:
            continue
        if b is not None and b.is_exec:
            continue
        row = {
            "name": name,
            "category": classify_section(name),
            "present_in": "both" if a and b else ("release" if a else "debug"),
            "release_size": a.size if a else None,
            "debug_size": b.size if b else None,
        }
        if a is None or b is None:
            row["identical"] = False
            differences.append(row)
            continue
        if a.is_nobits or b.is_nobits:
            equal = a.is_nobits and b.is_nobits and a.size == b.size
            row["identical"] = equal
            if not equal:
                row["reason"] = "NOBITS section size differs"
                differences.append(row)
            else:
                identical += 1
            continue
        if a.size == b.size and stream_equal(release.path, a, debug.path, b):
            row["identical"] = True
            identical += 1
            continue
        row["identical"] = False
        count, first = _diff_stats(release.path, a, debug.path, b)
        row["differing_bytes"] = count
        row["first_difference_offset"] = first
        differences.append(row)

    return {
        "differences": differences,
        "differing": len(differences),
        "identical": identical,
    }


# --------------------------------------------------------------------------- #
# build-relevant source identity
# --------------------------------------------------------------------------- #

class WitnessError(RuntimeError):
    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


def _git_ls_tree(root: Path, commit: str) -> bytes | None:
    try:
        completed = subprocess.run(
            ["git", "ls-tree", "-r", "-z", "--full-tree", commit],
            cwd=str(root), capture_output=True, check=False, timeout=120,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if completed.returncode != 0:
        return None
    return completed.stdout


def build_relevant_records(root: Path, commit: str) -> tuple[str, list[dict]] | None:
    """Recompute the build-relevant digest and its per-input records.

    Mirrors ``claim_consistency.current_build_relevant_digest``: the digest is
    SHA-256 over the sorted ``<mode> <type> <object>\\t<path>`` records of the
    build-relevant paths.  Returning the records makes the witness
    re-derivable instead of merely asserting a digest.
    """
    tree = _git_ls_tree(root, commit)
    if tree is None:
        return None
    records: list[tuple[bytes, dict]] = []
    for raw in tree.split(b"\0"):
        if not raw:
            continue
        meta, _, path = raw.partition(b"\t")
        try:
            text_path = path.decode("utf-8")
        except UnicodeDecodeError:
            continue
        if not claim_consistency._is_build_relevant_path(text_path):
            continue
        fields = meta.decode("ascii", "replace").split()
        if len(fields) < 3:
            continue
        records.append((meta + b"\t" + path, {
            "path": text_path,
            "mode": fields[0],
            "type": fields[1],
            "git_object": fields[2],
        }))
    if not records:
        return None
    records.sort(key=lambda pair: pair[0])
    digest = hashlib.sha256(b"\n".join(raw for raw, _ in records)).hexdigest()
    return digest, [entry for _, entry in records]


def _blob_sha256_batch(root: Path, oids: list[str]) -> dict[str, str]:
    """Content SHA-256 for git blobs, read from the object database."""
    unique = sorted(set(oids))
    if not unique:
        return {}
    try:
        completed = subprocess.run(
            ["git", "cat-file", "--batch"],
            cwd=str(root), input=("\n".join(unique) + "\n").encode(),
            capture_output=True, check=False, timeout=300,
        )
    except (OSError, subprocess.SubprocessError):
        return {}
    if completed.returncode != 0:
        return {}
    out = completed.stdout
    result: dict[str, str] = {}
    pos = 0
    for oid in unique:
        nl = out.find(b"\n", pos)
        if nl < 0:
            break
        header = out[pos:nl].split()
        if len(header) < 3:
            break
        try:
            size = int(header[2])
        except ValueError:
            break
        start = nl + 1
        end = start + size
        if end > len(out):
            break
        result[oid] = hashlib.sha256(out[start:end]).hexdigest()
        pos = end + 1  # skip the trailing newline after the object body
    return result


def source_identity(root: Path, commits: list[str]) -> dict:
    rows = []
    for commit in commits:
        official = claim_consistency.current_build_relevant_digest(root, commit)
        rebuilt = build_relevant_records(root, commit)
        reproduced = rebuilt is not None and rebuilt[0] == official
        rows.append({
            "commit": commit,
            "build_relevant_digest": official,
            "reproduced_locally": reproduced,
        })
    digests = {row["build_relevant_digest"] for row in rows}
    consistent = (
        bool(rows)
        and None not in digests
        and len(digests) == 1
        and all(row["reproduced_locally"] for row in rows)
    )
    return {
        "commits": rows,
        "build_relevant_digest": next(iter(digests)) if consistent else None,
        "consistent": consistent,
    }


def build_witness_inputs(root: Path, commit: str, digest: str) -> list[dict]:
    """Per-input records that re-derive ``digest``; refuses on mismatch."""
    rebuilt = build_relevant_records(root, commit)
    if rebuilt is None:
        raise WitnessError("SOURCE_TREE_UNESTABLISHED",
                           f"cannot read build-relevant inputs at {commit}")
    recomputed, inputs = rebuilt
    if recomputed != digest:
        raise WitnessError(
            "SOURCE_TREE_DIGEST_MISMATCH",
            f"recomputed {recomputed} != recorded {digest} at {commit}")
    content = _blob_sha256_batch(root, [item["git_object"] for item in inputs])
    for item in inputs:
        item["sha256"] = content.get(item["git_object"])
    return inputs


# --------------------------------------------------------------------------- #
# top-level evaluation
# --------------------------------------------------------------------------- #

def _artefact(elf: Elf, path: Path) -> dict:
    return {
        "path": str(path),
        "sha256": sha256_file(path),
        "size": path.stat().st_size,
        "build_id": elf.build_id(),
    }


def evaluate(release_path: Path, debug_path: Path, root: Path,
             commits: list[str], *, compare_name: str = "release-vs-debug") -> dict:
    report: dict = {
        "schema": SCHEMA,
        "tool": TOOL,
        "comparison": compare_name,
        "release": str(release_path),
        "debug": str(debug_path),
        "source": source_identity(root, commits),
        "refusals": [],
    }
    refusals: list[dict] = report["refusals"]

    if not report["source"]["consistent"]:
        refusals.append({
            "code": "SOURCE_TREE_MISMATCH",
            "detail": "the source commits do not share one reproducible "
                      "build-relevant digest",
        })

    try:
        with Elf(release_path, "release") as release, Elf(debug_path, "debug") as debug:
            report["artefacts"] = {
                "release": _artefact(release, release_path),
                "debug": _artefact(debug, debug_path),
            }
            exec_result = compare_executable_sections(release, debug)
            non_exec = compare_non_executable_sections(release, debug)
            report["executable_sections"] = exec_result
            report["non_executable_differences"] = non_exec
            report["artefacts"]["compared_executable_sections"] = exec_result["compared"]
            report["artefacts"]["executable_sections_identical"] = exec_result["identical"]
    except (BindingRefusal, SectionRefusal) as exc:
        refusals.append({"code": exc.code, "detail": exc.detail})
        report["verdict"] = "REFUSED"
        return report

    for name in exec_result["differing"]:
        row = next(r for r in exec_result["sections"] if r["name"] == name)
        refusals.append({
            "code": "EXEC_SECTION_MISMATCH",
            "section": name,
            "release_size": row["release_size"],
            "debug_size": row["debug_size"],
            "differing_bytes": row["differing_bytes"],
            "first_difference_offset": row["first_difference_offset"],
            "detail": f"executable section {name} is not byte-identical",
        })
    for name in exec_result["missing"]:
        refusals.append({
            "code": "EXEC_SECTION_MISSING",
            "section": name,
            "detail": f"executable section {name} is present in only one artefact",
        })
    for name in exec_result["unavailable"]:
        refusals.append({
            "code": "EXEC_SECTION_UNAVAILABLE",
            "section": name,
            "detail": f"executable section {name} has no file bytes in one artefact",
        })

    if refusals:
        report["verdict"] = "REFUSED"
        return report

    # Every executable section is identical and the source tree is consistent.
    try:
        inputs = build_witness_inputs(
            root, commits[0], report["source"]["build_relevant_digest"])
    except WitnessError as exc:
        refusals.append({"code": exc.code, "detail": exc.detail})
        report["verdict"] = "REFUSED"
        return report

    report["verdict"] = "EQUIVALENT"
    report["equivalence_witness"] = {
        "schema": SCHEMA,
        "source_commit": commits[0],
        "source_commits": commits,
        "build_relevant_digest": report["source"]["build_relevant_digest"],
        "inputs": inputs,
        "artefacts": {
            "release": {"sha256": report["artefacts"]["release"]["sha256"],
                        "size": report["artefacts"]["release"]["size"],
                        "build_id": report["artefacts"]["release"]["build_id"]},
            "debug": {"sha256": report["artefacts"]["debug"]["sha256"],
                      "size": report["artefacts"]["debug"]["size"],
                      "build_id": report["artefacts"]["debug"]["build_id"]},
            "compared_executable_sections": exec_result["compared"],
            "executable_sections_identical": True,
        },
        "scope": (
            "code-section equality at these two digests only; not a proof that "
            "either build is reproducible from scratch, that non-executable "
            "sections agree, or that the two profiles behave identically"
        ),
    }
    return report


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #

def _default_root() -> Path | None:
    try:
        completed = subprocess.run(
            ["git", "rev-parse", "--show-toplevel"],
            capture_output=True, check=False, timeout=30,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if completed.returncode != 0:
        return None
    return Path(completed.stdout.decode().strip())


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Compare executable sections of two libcrypto DSOs and "
                    "emit an equivalence witness when they are identical.")
    parser.add_argument("--release", required=True, type=Path,
                        help="release-profile libcrypto DSO")
    parser.add_argument("--debug", required=True, type=Path,
                        help="debug-split (stripped) libcrypto DSO")
    parser.add_argument("--root", type=Path, default=None,
                        help="git work tree (default: discovered from cwd)")
    parser.add_argument("--source-commit", action="append", default=[],
                        help="source commit to bind (repeatable; default HEAD)")
    parser.add_argument("--report", type=Path, default=None,
                        help="write the JSON report here instead of stdout")
    parser.add_argument("--quiet", action="store_true",
                        help="with --report, print only the verdict summary")
    args = parser.parse_args(argv)

    root = args.root or _default_root()
    if root is None:
        print("build_equivalence: cannot discover a git root; pass --root",
              file=sys.stderr)
        return EXIT_ERROR

    commits = args.source_commit or ["HEAD"]
    try:
        report = evaluate(args.release, args.debug, root, commits)
    except OSError as exc:
        print(f"build_equivalence: {exc}", file=sys.stderr)
        return EXIT_ERROR

    text = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.report:
        args.report.write_text(text, encoding="utf-8")
    if not args.quiet:
        if args.report:
            summary = {
                "verdict": report["verdict"],
                "executable_sections_identical":
                    report.get("artefacts", {}).get(
                        "executable_sections_identical"),
                "compared": report.get("artefacts", {}).get(
                    "compared_executable_sections"),
                "differing": report.get("executable_sections", {}).get("differing"),
                "witness": "equivalence_witness" in report,
                "report": str(args.report),
            }
            print(json.dumps(summary, indent=2, sort_keys=True))
        else:
            print(text, end="")

    return EXIT_EQUIVALENT if report["verdict"] == "EQUIVALENT" else EXIT_REFUSED


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
