#!/usr/bin/env python3
"""openssl-rs — fingerprint the source that defines the split ABI surface.

Why this gate exists
--------------------
`forensics/tools/pair_contract_check.py` proves that a split `libssl.so.3` and
`libcrypto.so.3` agree on their *dynamic symbol* interface: every versioned
symbol libssl imports is exported by libcrypto. Symbol-version presence is not
enough. Two artifacts can export the same internal names while disagreeing on
the **private structure layouts and ownership semantics** those names share,
because the layouts are defined in source (`crypto_abi.rs` and the shared
`*_leaf` modules), and nothing in a symbol table binds a given libssl to the
layout surface it was compiled against.

This tool records a deterministic fingerprint of exactly those shared source
files. A pair may then be checked for layout-surface agreement in addition to
symbol agreement.

What is covered (and how the list was derived)
----------------------------------------------
The surface is the set of crate-root modules compiled into **both** artifacts.
A module belongs to both when its `mod` declaration in `src/lib.rs` carries
neither `#[cfg(not(ossl_rs_artifact_ssl))]` (crypto-side code the SSL artifact
excludes) nor `#[cfg(not(ossl_rs_artifact_crypto))]` (the SSL tree the crypto
artifact excludes). Parsing the 115 `mod` declarations in `src/lib.rs` at the
time this gate was written yields 35 ungated modules; `owned_leaf` contributes
its `mod.rs` plus three submodules. `test_support` is `#[cfg(test)]`, so it is
present in neither shipped artifact and is excluded. The resulting 38 files are
listed in `SURFACE_FILES` below.

Edge cases, stated honestly:

* `asn1_flags`, `ml_kem_leaf`, `nid_leaf` and `status` are pure constants and
  name little or no shared layout. They are included because they *are*
  compiled into both artifacts and are cheap to cover; a change to any of them
  still invalidates a pair fingerprint. Treat them as marginal-but-covered.
* `err_reasons` is declared with `#[path = "runtime/err_reasons.rs"]`; its real
  path is `src/runtime/err_reasons.rs`.
* `test_support` is excluded: `#[cfg(test)]` means it is not in either shipped
  DSO.

Normalisation policy
--------------------
Only line endings are normalised (`CRLF`/`CR` -> `LF`). Nothing else is. A
whitespace-only edit to a layout file changes the fingerprint, and that is the
conservative direction: a layout file changing *at all* means the pair must be
rebuilt and re-established, not that the change was cosmetic.

What a fingerprint does and does not prove
------------------------------------------
It binds the *source tree* to a fingerprint. It does not prove that a built
pair was compiled from that tree: the build must record the fingerprint into the
artifacts before a mismatched pair can fail before execution. Until that
recording exists (tracked as `SPLIT-ABI-SURFACE-FINGERPRINT` in
`docs/TODO-LEDGER.json`), the fingerprint is a build/bundle check, not a
load-time assertion. See `forensics/rt-split/SPLIT-L7.md`.

Usage
-----
    python3 forensics/tools/abi_surface_fingerprint.py
    python3 forensics/tools/abi_surface_fingerprint.py --print-files
    python3 forensics/tools/abi_surface_fingerprint.py --record PATH
    python3 forensics/tools/abi_surface_fingerprint.py --check PATH
    python3 forensics/tools/abi_surface_fingerprint.py --negative-control

Exit codes: 0 the fingerprint matches (or was recorded); 1 the manifest does not
match the current tree; 2 the check cannot run (missing file, unreadable or
invalid manifest, absent git history for `--record`, failure to build the
negative-control tree) — **fail closed**, never a pass on inability.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

SCHEMA = "openssl-rs.abi-surface-fingerprint.v1"
FORMAT = "sha256(sorted relpath + newline-normalised content, length-prefixed)"
DOMAIN = b"openssl-rs-abi-surface-v1\0"

REPO_ROOT = Path(__file__).resolve().parents[2]

# Derived from src/lib.rs: every crate-root module with neither artifact cfg.
# Kept explicit so a change to the shared surface is a reviewable edit here too.
SURFACE_FILES: tuple[str, ...] = (
    # The ABI declaration module: the exported crypto surface both artifacts name.
    "src/crypto_abi.rs",
    # Layout / ownership leaves named by exported signatures.
    "src/asn1_flags.rs",
    "src/asn1_leaf.rs",
    "src/bio_leaf.rs",
    "src/bio_owned_leaf.rs",
    "src/bio_sys_leaf.rs",
    "src/err_shim.rs",
    "src/runtime/err_reasons.rs",
    "src/evp_leaf.rs",
    "src/init_leaf.rs",
    "src/x509_leaf.rs",
    "src/ffi_guard.rs",
    "src/mem_coords.rs",
    "src/time_leaf.rs",
    "src/member_slot.rs",
    "src/foreign_leaf.rs",
    "src/thread_leaf.rs",
    "src/quic_vlint_leaf.rs",
    "src/packet_leaf.rs",
    "src/ml_kem_leaf.rs",
    "src/nid_leaf.rs",
    "src/dispatch_leaf.rs",
    "src/mac_leaf.rs",
    "src/dir_leaf.rs",
    "src/srp_leaf.rs",
    "src/keygen_leaf.rs",
    "src/dso_leaf.rs",
    "src/dh_leaf.rs",
    "src/params_leaf.rs",
    "src/async_leaf.rs",
    "src/ct_leaf.rs",
    "src/store_leaf.rs",
    "src/refcount.rs",
    "src/status.rs",
    # The owned-buffer/string/secret owner leaf (module directory).
    "src/owned_leaf/mod.rs",
    "src/owned_leaf/owned_buf.rs",
    "src/owned_leaf/owned_str.rs",
    "src/owned_leaf/secret.rs",
)


class CannotRun(Exception):
    """The fingerprint could not be computed; map to exit 2 (fail closed)."""


def _normalise_newlines(data: bytes) -> bytes:
    """Normalise line endings only; every other byte is significant."""
    return data.replace(b"\r\n", b"\n").replace(b"\r", b"\n")


def _read(root: Path, rel: str) -> bytes:
    path = root / rel
    try:
        return path.read_bytes()
    except OSError as exc:
        raise CannotRun(f"cannot read covered file {rel}: {exc}") from exc


def _file_digest(root: Path, rel: str) -> str:
    return hashlib.sha256(_normalise_newlines(_read(root, rel))).hexdigest()


def compute(root: Path) -> tuple[str, dict[str, str]]:
    """Return (fingerprint, {relpath: per-file digest}) for `root`.

    Files are sorted; each record is the relative path, the normalised content
    length, and the content, so no concatenation boundary is ambiguous.
    """
    files = sorted(SURFACE_FILES)
    digest = hashlib.sha256()
    digest.update(DOMAIN)
    per_file: dict[str, str] = {}
    for rel in files:
        content = _normalise_newlines(_read(root, rel))
        encoded = rel.encode("utf-8")
        digest.update(encoded)
        digest.update(b"\0")
        digest.update(len(content).to_bytes(8, "big"))
        digest.update(content)
        per_file[rel] = hashlib.sha256(content).hexdigest()
    return digest.hexdigest(), per_file


def _git_commit(root: Path) -> tuple[str, str]:
    try:
        completed = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as exc:
        raise CannotRun(f"cannot run git to bind the source commit: {exc}") from exc
    full = completed.stdout.strip()
    if completed.returncode != 0 or not full:
        detail = (completed.stderr or "").strip().splitlines()
        raise CannotRun(
            "cannot determine the source commit for --record: "
            + (detail[-1] if detail else "git rev-parse failed")
        )
    return full, full[:9]


def _manifest(root: Path) -> dict:
    fingerprint, per_file = compute(root)
    full, short = _git_commit(root)
    return {
        "schema": SCHEMA,
        "fingerprint": fingerprint,
        "format": FORMAT,
        "newline_normalisation": "CRLF and CR -> LF; no other normalisation",
        "source_commit": short,
        "source_commit_full": full,
        "files": sorted(SURFACE_FILES),
        "file_digests": per_file,
        "generated_by": "forensics/tools/abi_surface_fingerprint.py",
        "note": (
            "This binds the shared ABI source surface to a fingerprint. It does "
            "not prove that any built artifact was compiled from this tree; the "
            "build must record the fingerprint into the artifacts before a "
            "mismatched pair can fail at load (SPLIT-ABI-SURFACE-FINGERPRINT)."
        ),
    }


def _load_manifest(path: Path) -> dict:
    if not path.is_file():
        raise CannotRun(f"manifest is absent: {path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CannotRun(f"manifest is unreadable or not JSON: {path}: {exc}")
    if not isinstance(data, dict) or not data.get("fingerprint"):
        raise CannotRun(f"manifest has no fingerprint field: {path}")
    return data


def _report(fingerprint: str, source_commit: str | None = None) -> None:
    print(f"abi-surface-fingerprint: {fingerprint}")
    print(f"  files covered: {len(SURFACE_FILES)}")
    for rel in sorted(SURFACE_FILES):
        print(f"    {rel}")
    if source_commit:
        print(f"  source commit: {source_commit}")


def record(root: Path, path: Path) -> int:
    manifest = _manifest(root)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    except OSError as exc:
        print(f"abi-surface-fingerprint: NOT_RUN: cannot write {path}: {exc}")
        return 2
    print(
        f"abi-surface-fingerprint: recorded {manifest['fingerprint']} "
        f"({len(manifest['files'])} files, source {manifest['source_commit']}) "
        f"to {path}"
    )
    return 0


def check(root: Path, path: Path) -> int:
    try:
        manifest = _load_manifest(path)
        expected = str(manifest["fingerprint"])
        expected_files = manifest.get("files")
        expected_digests = manifest.get("file_digests")
        actual, actual_digests = compute(root)
    except CannotRun as exc:
        print(f"abi-surface-fingerprint: NOT_RUN: {exc}")
        return 2

    if not isinstance(expected_files, list):
        expected_files = None

    problems: list[str] = []
    if actual != expected:
        problems.append(
            f"fingerprint mismatch: manifest {expected}, tree {actual}"
        )

    if expected_files is not None:
        missing = sorted(set(expected_files) - set(SURFACE_FILES))
        added = sorted(set(SURFACE_FILES) - set(expected_files))
        for rel in missing:
            problems.append(f"covered file no longer in the surface: {rel}")
        for rel in added:
            problems.append(f"surface gained a file the manifest does not cover: {rel}")

    if isinstance(expected_digests, dict):
        changed = sorted(
            rel
            for rel, digest in actual_digests.items()
            if expected_digests.get(rel) != digest
        )
        for rel in changed:
            problems.append(f"content changed: {rel}")

    if problems:
        print(f"abi-surface-fingerprint: FAIL: {len(problems)} mismatch(es)")
        for problem in problems:
            print(f"  {problem}")
        print(
            "  A change to the shared ABI surface requires a rebuilt pair and a "
            "new manifest; do not hand-edit the manifest."
        )
        return 1

    print(
        f"abi-surface-fingerprint: PASS — {actual} matches {path} "
        f"({len(SURFACE_FILES)} files, source {manifest.get('source_commit', '?')})"
    )
    return 0


def negative_control(root: Path) -> int:
    """Mutate one covered file in a temp copy and prove the fingerprint moves."""
    try:
        baseline, _ = compute(root)
    except CannotRun as exc:
        print(f"abi-surface-fingerprint: NOT_RUN: {exc}")
        return 2

    with tempfile.TemporaryDirectory(prefix="abi-surface-nc-") as tmp:
        temp = Path(tmp)
        try:
            for rel in SURFACE_FILES:
                dest = temp / rel
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(root / rel, dest)
        except OSError as exc:
            print(f"abi-surface-fingerprint: NOT_RUN: cannot stage temp tree: {exc}")
            return 2

        target = sorted(SURFACE_FILES)[0]
        try:
            with (temp / target).open("ab") as handle:
                handle.write(b"\n// negative control\n")
        except OSError as exc:
            print(f"abi-surface-fingerprint: NOT_RUN: cannot mutate {target}: {exc}")
            return 2

        try:
            mutated, _ = compute(temp)
        except CannotRun as exc:
            print(f"abi-surface-fingerprint: NOT_RUN: {exc}")
            return 2

    if mutated != baseline:
        print(
            "abi-surface-fingerprint: negative control fired "
            f"(mutating {target} moved the fingerprint {baseline} -> {mutated})"
        )
        return 0
    print(
        "abi-surface-fingerprint: negative control FAILED: mutating "
        f"{target} left the fingerprint unchanged ({baseline})"
    )
    return 1


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--root", default=str(REPO_ROOT), help="source tree root")
    ap.add_argument("--record", metavar="PATH", help="write a manifest")
    ap.add_argument("--check", metavar="PATH", help="verify a manifest")
    ap.add_argument("--negative-control", action="store_true")
    ap.add_argument("--print-files", action="store_true")
    args = ap.parse_args(argv)
    root = Path(args.root).resolve()

    if args.negative_control:
        return negative_control(root)
    if args.record:
        return record(root, Path(args.record))
    if args.check:
        return check(root, Path(args.check))

    try:
        fingerprint, _ = compute(root)
        _, short = _git_commit(root)
    except CannotRun as exc:
        print(f"abi-surface-fingerprint: NOT_RUN: {exc}")
        return 2
    _report(fingerprint, short)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
