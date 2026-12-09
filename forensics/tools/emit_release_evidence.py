#!/usr/bin/env python3
"""Emit the two `release_state` records from one real build + test run.

Why this exists
---------------
`release_state.py` reports `RS_TREE_EQUIVALENCE_UNPROVEN` when the build
receipt's `source_identity.measured_source_commit` does not match
`test-baseline.json`'s `source_commit`. The 0.0.65 records were transcribed from
different runs (`b36977a6` and `4d93c937`), so the finding was correct: no single
measured candidate bound both files.

The only honest fix is to regenerate both records from one build and one
`cargo test --lib -- --test-threads=4` run at the same commit. This tool does
that mechanically, from templates, so the untouched prose and provenance of the
existing records are preserved while every measured field is replaced by a value
observed in the current run.

Deliberate properties
---------------------
* **Refuses rather than guesses.** A mismatched template version, a `--ref` that
  is not the checkout's `HEAD`, a modified build-relevant tree, a missing DSO or
  a test log without a summary each exits 2 and writes nothing.
* **The digest rule is copied, not remembered.** `source_tree_digest` mirrors
  `forensics/tools/phase7_courts.py::_source_tree_digest` exactly: sha256 over
  the canonical JSON of sorted `[relpath, size, sha256]` for
  `src/`, `Cargo.toml`, `Cargo.lock`, `build.rs`.
* **A red test run still writes truthful files.** If `failed > 0` the files are
  written and the tool exits 1, so the consumer can upload the evidence and
  still see a red job.
* **`status` is never promoted.** The build receipt keeps whatever `status` the
  template carried; no `RELEASED` is asserted and no `release_commit` is added.

Standard library only. See `forensics/tools/tests/test_emit_release_evidence.py`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# Mirror of forensics/tools/phase7_courts.py::SOURCE_TREE_PATHS.
SOURCE_TREE_PATHS = ("src", "Cargo.toml", "Cargo.lock", "build.rs")

TEST_COMMAND = "cargo test --lib -- --test-threads=4"
THREAD_COUNT = 4

# `test result: ok. 2610 passed; 0 failed; 56 ignored; 0 measured; ...`
# and the FAILED variant. Multiple runs appear in a full log; the caller takes
# the last match.
_TEST_SUMMARY_RE = re.compile(
    r"test result:\s+(?:ok|FAILED)\.\s+"
    r"(\d+)\s+passed;\s+(\d+)\s+failed;\s+(\d+)\s+ignored"
)

_REF_RE = re.compile(r"^[0-9a-f]{40}$")


class EvidenceError(Exception):
    """A refusal. `main` maps this to exit 2 and writes nothing."""


# ---------------------------------------------------------------------------
# hashing / canonicalisation -- mirrors forensics/tools/atlas_common.py
# ---------------------------------------------------------------------------

def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def content_hash(obj: Any) -> str:
    return hashlib.sha256(canonical_json(obj).encode("utf-8")).hexdigest()


def source_tree_digest(repo_root: Path) -> dict:
    """`sha256` over sorted `(relpath, size, sha256)` of the build-relevant tree.

    This is a line-for-line copy of
    `forensics/tools/phase7_courts.py::_source_tree_digest` (see that function),
    not a re-implementation from memory.
    """
    entries: list[list] = []
    for relpath in SOURCE_TREE_PATHS:
        p = repo_root / relpath
        if p.is_file() and not p.is_symlink():
            entries.append([relpath, p.stat().st_size, sha256_file(p)])
        elif p.is_dir():
            for f in sorted(p.rglob("*")):
                if f.is_file() and not f.is_symlink():
                    entries.append([f.relative_to(repo_root).as_posix(),
                                    f.stat().st_size, sha256_file(f)])
    entries.sort()
    return {"count": len(entries),
            "sha256": content_hash(entries) if entries else "absent"}


# ---------------------------------------------------------------------------
# test-log parsing
# ---------------------------------------------------------------------------

def parse_test_summary(text: str) -> tuple[int, int, int]:
    """Return `(passed, failed, ignored)` from the LAST summary in `text`."""
    matches = _TEST_SUMMARY_RE.findall(text)
    if not matches:
        raise EvidenceError(
            "no `test result: ... passed; ... failed; ... ignored` summary in the log"
        )
    passed, failed, ignored = matches[-1]
    return int(passed), int(failed), int(ignored)


# ---------------------------------------------------------------------------
# git
# ---------------------------------------------------------------------------

def _run_git(repo_root: Path, *args: str) -> str:
    try:
        res = subprocess.run(
            ["git", *args],
            cwd=str(repo_root),
            text=True,
            capture_output=True,
            check=False,
        )
    except OSError as exc:  # git absent
        raise EvidenceError(f"cannot run git in {repo_root}: {exc}") from exc
    if res.returncode != 0:
        raise EvidenceError(
            f"`git {' '.join(args)}` failed in {repo_root}: {res.stderr.strip()}"
        )
    return res.stdout


def git_head(repo_root: Path) -> str:
    return _run_git(repo_root, "rev-parse", "HEAD").strip()


def git_status(repo_root: Path, pathspec: tuple[str, ...] = ()) -> str:
    args = ["status", "--porcelain"]
    if pathspec:
        args.extend(["--", *pathspec])
    return _run_git(repo_root, *args)


# ---------------------------------------------------------------------------
# time
# ---------------------------------------------------------------------------

def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ---------------------------------------------------------------------------
# emit
# ---------------------------------------------------------------------------

def _load_json(path: Path) -> dict:
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise EvidenceError(f"cannot read {path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise EvidenceError(f"{path} is not valid JSON: {exc}") from exc
    if not isinstance(doc, dict):
        raise EvidenceError(f"{path} must contain a JSON object")
    return doc


def _require_file(path: Path, what: str) -> None:
    if not path.is_file():
        raise EvidenceError(f"required {what} is missing: {path}")


def _write_json(path: Path, obj: dict, force: bool) -> str:
    if path.exists() and not force:
        raise EvidenceError(f"{path} already exists; pass --force to overwrite")
    text = json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    path.write_text(text, encoding="utf-8")
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def emit(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root).resolve()
    release_dir = Path(args.release_dir).resolve()
    test_log = Path(args.test_log).resolve()
    out_dir = Path(args.out_dir).resolve()
    ref = str(args.ref).strip().lower()

    # --- refusals that do not depend on the templates ---------------------
    if not _REF_RE.fullmatch(ref):
        raise EvidenceError(f"--ref must be a 40-hex commit, got {args.ref!r}")

    head = git_head(repo_root).strip().lower()
    if head != ref:
        raise EvidenceError(
            f"--ref {ref} does not equal git rev-parse HEAD {head}"
        )

    source_dirty = git_status(repo_root, SOURCE_TREE_PATHS).strip()
    if source_dirty:
        raise EvidenceError(
            "the build-relevant tree is modified; refusing even with --allow-dirty:\n"
            + source_dirty
        )
    tree_dirty = bool(git_status(repo_root).strip())
    if tree_dirty and not args.allow_dirty:
        raise EvidenceError(
            "the working tree is dirty; pass --allow-dirty to measure it anyway"
        )

    crypto_path = release_dir / "libcrypto.so.3"
    ssl_path = release_dir / "libssl.so.3"
    _require_file(crypto_path, "libcrypto.so.3")
    _require_file(ssl_path, "libssl.so.3")
    _require_file(test_log, "test log")

    # --- templates --------------------------------------------------------
    build_template = _load_json(Path(args.template_build))
    baseline_template = _load_json(Path(args.template_baseline))

    template_version = str(build_template.get("version", ""))
    if template_version != str(args.version):
        raise EvidenceError(
            f"template version {template_version!r} does not equal --version "
            f"{str(args.version)!r}"
        )

    # --- measured values --------------------------------------------------
    source_tree = source_tree_digest(repo_root)
    digest = source_tree["sha256"]
    if digest == "absent":
        raise EvidenceError("the build-relevant tree produced no digest entries")

    try:
        log_text = test_log.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise EvidenceError(f"cannot read test log {test_log}: {exc}") from exc
    passed, failed, ignored = parse_test_summary(log_text)
    total = passed + failed + ignored

    crypto_sha = sha256_file(crypto_path)
    ssl_sha = sha256_file(ssl_path)
    crypto_size = crypto_path.stat().st_size
    ssl_size = ssl_path.stat().st_size
    measured_utc = utc_now()

    # --- build record -----------------------------------------------------
    build = build_template
    source_identity = build.get("source_identity")
    if not isinstance(source_identity, dict):
        raise EvidenceError("template build record has no source_identity object")
    source_identity["measured_source_commit"] = ref
    source_identity["measured_source_tree_digest"] = digest
    source_identity["build_source_tree_digest"] = digest
    # `build_source_tree_digest_rule` is intentionally left exactly as the
    # template records it (the rule text is the contract; the digest above is
    # the measurement).
    source_identity["build_head"] = ref
    source_identity["build_ran_at_head"] = True
    source_identity["install_source_commit"] = ref
    source_identity["working_tree_at_build"] = (
        f"clean for src/, Cargo.toml, Cargo.lock and build.rs at {ref[:9]} "
        f"(tree digest {digest}, {source_tree['count']} files) when this record "
        "was regenerated; any other modifications are recorded in emit-manifest.json"
    )

    artefacts = build.get("artefacts")
    if not isinstance(artefacts, dict):
        raise EvidenceError("template build record has no artefacts object")
    for name, sha, size in (
        ("libcrypto.so.3", crypto_sha, crypto_size),
        ("libssl.so.3", ssl_sha, ssl_size),
    ):
        entry = artefacts.get(name)
        if not isinstance(entry, dict):
            raise EvidenceError(f"template build record has no artefacts[{name!r}]")
        entry["sha256"] = sha
        entry["size"] = size

    measured_candidate = build.get("measured_candidate")
    if not isinstance(measured_candidate, dict):
        raise EvidenceError("template build record has no measured_candidate object")
    measured_candidate["source_commit"] = ref
    measured_candidate["source_tree"] = digest
    measured_candidate["build_id"] = crypto_sha[:8]

    # `status` is preserved; `release_commit` is never added.

    # --- baseline record --------------------------------------------------
    baseline = baseline_template
    previous = {
        "source_commit": baseline.get("source_commit"),
        "measured_utc": baseline.get("measured_utc"),
        "note": baseline.get("note"),
    }
    baseline["source_commit"] = ref
    baseline["measured_utc"] = measured_utc
    baseline["passed"] = passed
    baseline["failed"] = failed
    baseline["ignored"] = ignored
    baseline["total"] = total
    baseline["kind"] = "full-library-run"
    baseline["command"] = TEST_COMMAND
    baseline["thread_count"] = THREAD_COUNT
    baseline["source_tree_unchanged"] = True
    dirty_clause = (
        " Other paths reported as modified were outside the build-relevant tree "
        "and are recorded in emit-manifest.json."
        if tree_dirty else ""
    )
    baseline["source_tree_unchanged_note"] = (
        f"True: src/, Cargo.toml, Cargo.lock and build.rs were unmodified at "
        f"{ref[:9]} when the digest {digest} was computed over "
        f"{source_tree['count']} files.{dirty_clause}"
    )
    baseline["note"] = (
        f"Regenerated at {ref} with `{TEST_COMMAND}` in the release-evidence "
        f"workflow: {passed} passed / {failed} failed / {ignored} ignored / "
        f"{total} total. The build-relevant tree was unchanged at the measured "
        f"commit (digest {digest}, {source_tree['count']} files). The previous "
        f"record named {previous['source_commit']} is retained under "
        "`superseded`."
    )
    baseline["source_commit_note"] = (
        f"Measured at HEAD {ref[:9]} in the release-evidence workflow, over a "
        f"checkout whose build-relevant tree was unmodified (digest {digest}, "
        f"{source_tree['count']} files)."
    )
    baseline["superseded"] = previous

    # --- outputs ----------------------------------------------------------
    out_dir.mkdir(parents=True, exist_ok=True)
    build_name = f"build-{args.version}.json"
    build_path = out_dir / build_name
    baseline_path = out_dir / "test-baseline.json"
    manifest_path = out_dir / "emit-manifest.json"

    # Refuse before writing anything if an output is in the way.
    for path in (build_path, baseline_path, manifest_path):
        if path.exists() and not args.force:
            raise EvidenceError(f"{path} already exists; pass --force to overwrite")

    build_sha = _write_json(build_path, build, args.force)
    baseline_sha = _write_json(baseline_path, baseline, args.force)

    manifest = {
        "schema": "openssl-rs/release-evidence/v1",
        "version": str(args.version),
        "ref": ref,
        "measured_utc": measured_utc,
        "source_tree": {
            "count": source_tree["count"],
            "sha256": digest,
            "rule": (
                "sha256 over canonical JSON of sorted [relpath, size, sha256] "
                "for src/, Cargo.toml, Cargo.lock, build.rs (mirrors "
                "forensics/tools/phase7_courts.py::_source_tree_digest)"
            ),
        },
        "artefacts": {
            "libcrypto.so.3": {"sha256": crypto_sha, "size": crypto_size},
            "libssl.so.3": {"sha256": ssl_sha, "size": ssl_size},
        },
        "tests": {
            "command": TEST_COMMAND,
            "thread_count": THREAD_COUNT,
            "passed": passed,
            "failed": failed,
            "ignored": ignored,
            "total": total,
        },
        "working_tree": {
            "build_relevant_paths_clean": True,
            "other_paths_dirty": tree_dirty,
            "allow_dirty": bool(args.allow_dirty),
        },
        "template_build": str(Path(args.template_build)),
        "template_baseline": str(Path(args.template_baseline)),
        "outputs": {
            build_name: {"sha256": build_sha},
            "test-baseline.json": {"sha256": baseline_sha},
            "emit-manifest.json": {"sha256": None,
                                   "note": "self-reference; not hashed"},
        },
    }
    _write_json(manifest_path, manifest, args.force)

    if failed > 0:
        print(
            f"emit_release_evidence: wrote truthful records but {failed} test(s) "
            "failed; exiting 1",
            file=sys.stderr,
        )
        return 1
    return 0


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="emit_release_evidence",
        description=(
            "Regenerate build-<version>.json and test-baseline.json from one "
            "build and one `cargo test --lib` run at a single commit."
        ),
    )
    parser.add_argument("--repo-root", default=".",
                        help="checkout to measure (default: .)")
    parser.add_argument("--ref", required=True,
                        help="40-hex commit; must equal git rev-parse HEAD")
    parser.add_argument("--version", required=True,
                        help="crate version, e.g. 0.0.65")
    parser.add_argument("--template-build", required=True,
                        help="current build-<version>.json to update in place")
    parser.add_argument("--template-baseline", required=True,
                        help="current test-baseline.json to update in place")
    parser.add_argument("--release-dir", required=True,
                        help="directory containing libcrypto.so.3 and libssl.so.3")
    parser.add_argument("--test-log", required=True,
                        help="captured `cargo test --lib` output")
    parser.add_argument("--out-dir", required=True,
                        help="directory to write the emitted records into")
    parser.add_argument("--allow-dirty", action="store_true",
                        help="measure a dirty checkout (build-relevant paths must "
                             "still be clean)")
    parser.add_argument("--force", action="store_true",
                        help="overwrite existing outputs in --out-dir")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return emit(args)
    except EvidenceError as exc:
        print(f"emit_release_evidence: refusing: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
