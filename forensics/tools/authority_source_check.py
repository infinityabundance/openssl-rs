#!/usr/bin/env python3
"""openssl-rs — verify the admitted authority's compile-time build inputs.

The crate embeds eleven ML-KEM/Argon2 vector files and one SLH-DSA vector file
from the admitted authority's source tree with ``include_str!``.  That tree is
gitignored (``forensics/authorities/src/``), so a pristine ``git archive`` alone
cannot build the *test* profile.  A reviewer found the input unnamed: the build
happened to work because the tree was present on the developer's disk.

This tool makes it a declared, content-addressed input:

* ``forensics/authorities/AUTHORITY_BUILD_INPUTS.3.6.4.txt`` names each file
  with its sha256 and binds the whole tree by the ``root_hash`` recorded in
  ``AUTHORITIES.json`` / ``SOURCE_MANIFEST.3.6.4.json``;
* ``build.rs`` reads the declaration and emits ``rerun-if-changed`` for each
  file (and fails when the tree is present but a declared file is missing);
* ``--check`` recomputes the tree's root hash exactly as
  ``authority_acquire.source_manifest`` does and compares every declared file's
  digest with both the tracked manifest and the bytes on disk.

Exit status: 0 verified; 1 mismatch/missing input; 3 the tree is absent (the
*release* library does not read these files, but the check cannot verify an
absent tree, so it refuses rather than reporting a pass).

SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

REGISTRY = Path("forensics/authorities/AUTHORITIES.json")
DECLARATION = Path("forensics/authorities/AUTHORITY_BUILD_INPUTS.3.6.4.txt")
AUTHORITY_ID = "openssl-3.6.4-production"
TREE = Path("forensics/authorities/src/openssl-3.6.4")

# The files embedded with `include_str!` by src/ml_kem/tests.rs,
# src/slh_dsa/tests.rs and src/provider/kdf.rs. Kept explicit: deriving them by
# grepping the source would silently stop covering a file when the expression
# changes shape, which is the omission this declaration exists to prevent.
COMPILE_TIME_INPUTS = (
    "test/recipes/30-test_evp_data/evppkey_ml_kem_512_keygen.txt",
    "test/recipes/30-test_evp_data/evppkey_ml_kem_768_keygen.txt",
    "test/recipes/30-test_evp_data/evppkey_ml_kem_1024_keygen.txt",
    "test/recipes/30-test_evp_data/evppkey_ml_kem_512_encap.txt",
    "test/recipes/30-test_evp_data/evppkey_ml_kem_768_encap.txt",
    "test/recipes/30-test_evp_data/evppkey_ml_kem_1024_encap.txt",
    "test/recipes/30-test_evp_data/evppkey_ml_kem_512_decap.txt",
    "test/recipes/30-test_evp_data/evppkey_ml_kem_768_decap.txt",
    "test/recipes/30-test_evp_data/evppkey_ml_kem_1024_decap.txt",
    "test/recipes/30-test_evp_data/evppkey_ml_kem_encap_decap.txt",
    "test/recipes/30-test_evp_data/evpkdf_argon2.txt",
    "test/slh_dsa.inc",
)

ROOT_HEADER = "# root_hash "


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_registry_record() -> dict:
    registry = json.loads(REGISTRY.read_text(encoding="utf-8"))
    for record in registry["authorities"]:
        if record["id"] == AUTHORITY_ID:
            return record
    raise SystemExit(f"FATAL: {AUTHORITY_ID} is not admitted in {REGISTRY}")


def tree_root_hash(root: Path) -> tuple[str, int, int]:
    """Reproduce `authority_acquire.source_manifest` exactly.

    The ordering is `sorted(root.rglob("*"))`, not a lexicographic sort of the
    relative strings: the two differ when a directory name is a prefix of a
    sibling's `name-…` form, and the declared root hash was computed the former
    way. Reproducing the wrong order yields a plausible-looking mismatch.
    """
    lines = []
    total = 0
    count = 0
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(root).as_posix()
        lines.append(f"{sha256_file(path)}  {rel}\n")
        total += path.stat().st_size
        count += 1
    return hashlib.sha256("".join(lines).encode("utf-8")).hexdigest(), count, total


def write_declaration() -> int:
    record = load_registry_record()
    manifest_name = record["source_tree"]["manifest"]
    manifest = json.loads(
        (Path("forensics/authorities") / manifest_name).read_text(encoding="utf-8")
    )
    by_path = {entry["path"]: entry for entry in manifest["files"]}
    lines = [
        "# openssl-rs — admitted authority compile-time build inputs.",
        f"# Authority: {AUTHORITY_ID}",
        "# Source tree: forensics/authorities/src/openssl-3.6.4 (gitignored, reproducible)",
        f"# Source manifest: {Path('forensics/authorities') / manifest_name}",
        f"# root_hash {manifest['root_hash']}  file_count {manifest['file_count']} "
        f" total_bytes {manifest['total_bytes']}",
        f"# root_hash_algorithm {manifest['root_hash_algorithm']}",
        "#",
        "# These are the files `src/ml_kem/tests.rs`, `src/slh_dsa/tests.rs` and",
        "# `src/provider/kdf.rs` embed with include_str!. `build.rs` declares each one",
        "# with rerun-if-changed so the untracked tree is a declared build input, not",
        "# something that happens to exist. Verify with",
        "#   python3 forensics/tools/authority_source_check.py --check",
        "# Format: <sha256>  <path relative to the source tree>",
    ]
    for rel in COMPILE_TIME_INPUTS:
        entry = by_path.get(rel)
        if entry is None:
            raise SystemExit(f"FATAL: {rel} is absent from {manifest_name}")
        lines.append(f"{entry['sha256']}  {rel}")
    DECLARATION.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"authority-source: wrote {DECLARATION} ({len(COMPILE_TIME_INPUTS)} inputs)")
    return 0


def check() -> int:
    record = load_registry_record()
    expected_root = record["source_tree"]["root_hash"]
    expected_count = record["source_tree"]["file_count"]
    if not TREE.is_dir():
        print(
            f"authority-source: REFUSED: {TREE} is absent. The release library does not "
            "read it, but the test profile does, and an absent tree cannot be verified."
        )
        return 3
    if not DECLARATION.is_file():
        print(f"authority-source: {DECLARATION} is absent")
        return 1

    declared: dict[str, str] = {}
    header_root = None
    for line in DECLARATION.read_text(encoding="utf-8").splitlines():
        if line.startswith(ROOT_HEADER):
            header_root = line[len(ROOT_HEADER):].split()[0]
        if not line or line.startswith("#"):
            continue
        digest, sep, rel = line.partition("  ")
        if not sep or len(digest) != 64:
            print(f"authority-source: malformed declaration line: {line!r}")
            return 1
        declared[rel] = digest

    missing = [rel for rel in COMPILE_TIME_INPUTS if rel not in declared]
    if missing:
        print(f"authority-source: declaration omits: {', '.join(missing)}")
        return 1
    if header_root is not None and header_root != expected_root:
        print(
            f"authority-source: declaration header root {header_root} != registry "
            f"root {expected_root}"
        )
        return 1

    failures = 0
    for rel in COMPILE_TIME_INPUTS:
        path = TREE / rel
        if not path.is_file():
            print(f"authority-source: declared input is missing: {rel}")
            failures += 1
            continue
        actual = sha256_file(path)
        if actual != declared[rel]:
            print(f"authority-source: {rel} sha256 {actual} != declared {declared[rel]}")
            failures += 1

    root, count, total = tree_root_hash(TREE)
    if root != expected_root:
        print(f"authority-source: tree root {root} != registry root {expected_root}")
        failures += 1
    if count != expected_count:
        print(f"authority-source: tree file count {count} != registry {expected_count}")
        failures += 1
    record_total = record["source_tree"].get("total_bytes")
    if record_total is not None and total != record_total:
        print(f"authority-source: tree bytes {total} != registry {record_total}")
        failures += 1

    if failures:
        return 1
    print(
        f"authority-source: ok: {len(COMPILE_TIME_INPUTS)} declared inputs and the whole "
        f"tree match the registry (root {root}, {count} files, {total} bytes)"
    )
    return 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true")
    mode.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)
    return write_declaration() if args.write else check()


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
