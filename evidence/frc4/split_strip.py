#!/usr/bin/env python3
"""openssl-rs — split a release DSO's debug information and verify the split.

The deployment candidate is built once at `debug = 2`; the DWARF is moved into
a detached companion with `objcopy --only-keep-debug`, and the deployment file
is stripped with `objcopy --strip-debug`. This tool performs that split and
checks that it *is* a split:

* every section retained in the stripped file has byte-identical contents and
  the same size as in the unstripped file (no executable section may change);
* the only sections removed are debug sections;
* the stripped file adds no section;
* the GNU build-id is identical in the unstripped file, the stripped file and
  the detached DWARF;
* the whole-file digests differ, and the difference is exactly the removed
  sections (reported, not asserted away).

It writes a JSON report beside the outputs and prints a human summary.

Usage:
    python3 evidence/frc4/split_strip.py INPUT.so --out-dir DIR
Exit status: 0 the split is verified; 1 a check failed.

SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

DEFAULT_REPORT = "split-report.json"


def run(*argv: str) -> str:
    result = subprocess.run(argv, capture_output=True, text=True, check=False)
    if result.returncode != 0:
        raise RuntimeError(f"{' '.join(argv)} failed: {result.stderr.strip()}")
    return result.stdout


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def sections(path: Path) -> dict[str, dict]:
    """`objdump -h` sections: name -> size / flags / whether it has file contents."""
    lines = run("objdump", "-h", str(path)).splitlines()
    parsed: dict[str, dict] = {}
    header = re.compile(
        r"^\s*\d+\s+(\S+)\s+([0-9a-fA-F]+)\s+[0-9a-fA-F]+\s+[0-9a-fA-F]+\s+"
        r"([0-9a-fA-F]+)\s+\S+\s*$"
    )
    index = 0
    while index < len(lines):
        match = header.match(lines[index])
        if not match:
            index += 1
            continue
        name, size, _file_off = match.group(1), int(match.group(2), 16), match.group(3)
        flags = ""
        if index + 1 < len(lines) and not header.match(lines[index + 1]):
            candidate = lines[index + 1].strip()
            if candidate and not re.match(r"^\s*\d+\s", lines[index + 1]):
                flags = candidate
        parsed[name] = {
            "size": size,
            "flags": flags,
            "has_contents": "CONTENTS" in flags,
            "executable": "CODE" in flags,
        }
        index += 2 if flags else 1
    return parsed


def section_digest(path: Path, name: str, scratch: Path) -> str:
    dump = scratch / "section.bin"
    # Give objcopy an explicit output. With no output it rewrites the input in
    # place (its copy engine always runs), which would change the very file
    # whose digest the report is meant to record. `/dev/null` discards the copy
    # and leaves `path` byte-for-byte untouched.
    run("objcopy", f"--dump-section={name}={dump}", str(path), "/dev/null")
    return sha256_file(dump)


def build_id(path: Path) -> str | None:
    output = run("readelf", "-n", str(path))
    match = re.search(r"Build ID:\s*([0-9a-fA-F]+)", output)
    return match.group(1) if match else None


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="split and verify a DSO's debug information")
    parser.add_argument("input", type=Path)
    parser.add_argument("--out-dir", type=Path, required=True)
    parser.add_argument("--report", type=Path, default=None,
                        help=f"JSON report path (default: OUT_DIR/{DEFAULT_REPORT})")
    args = parser.parse_args(argv)

    source = args.input.resolve()
    out = args.out_dir.resolve()
    out.mkdir(parents=True, exist_ok=True)
    # The file names are derived from the input DSO so one tool can split either
    # member of the distribution pair (libcrypto.so.3 / libssl.so.3). The
    # canonical libcrypto invocation keeps the historical names used by the
    # frc3/frc4 records.
    base = source.name
    if base.endswith(".unstripped"):
        base = base[: -len(".unstripped")]
    unstripped = out / f"{base}.unstripped"
    debug = out / f"{base}.debug"
    stripped = out / f"{base}.stripped"
    report_path = args.report.resolve() if args.report else out / DEFAULT_REPORT
    if source != unstripped:
        subprocess.run(["cp", "-p", str(source), str(unstripped)], check=True)

    run("objcopy", "--only-keep-debug", str(unstripped), str(debug))
    run("objcopy", "--strip-debug", str(unstripped), str(stripped))

    failures: list[str] = []
    before = sections(unstripped)
    after = sections(stripped)
    with tempfile.TemporaryDirectory() as tmp:
        scratch = Path(tmp)
        retained_mismatch = []
        removed = []
        executable_digests: dict[str, str] = {}
        for name, meta in before.items():
            if name not in after:
                removed.append(name)
                continue
            if after[name]["size"] != meta["size"]:
                retained_mismatch.append(
                    f"{name}: size {meta['size']} -> {after[name]['size']}"
                )
                continue
            if meta["has_contents"] and after[name]["has_contents"]:
                source_digest = section_digest(unstripped, name, scratch)
                if source_digest != section_digest(stripped, name, scratch):
                    retained_mismatch.append(f"{name}: contents differ")
                elif meta["executable"]:
                    executable_digests[name] = source_digest
        added = [name for name in after if name not in before]
        executable = [name for name, meta in before.items() if meta["executable"]]
        executable_mismatch = [
            name for name in executable if name in retained_mismatch or name not in after
        ]
        # A single digest over (section name, section contents digest) pairs, so
        # the shipped DSO's executable identity can be recorded beside the
        # sidecar without re-dumping every section later. Names are sorted so
        # the aggregate is independent of section-table order.
        executable_section_set = "".join(
            f"{name}\0{executable_digests[name]}\n"
            for name in sorted(executable_digests)
        )
        executable_section_set_digest = hashlib.sha256(
            executable_section_set.encode("ascii")
        ).hexdigest()

    # Digest the files *after* every objcopy invocation above, so the recorded
    # bytes are the final retained files. (The section dumps pass an explicit
    # output so they must not modify them, but ordering the reads last makes the
    # report self-consistent regardless of tool behaviour.)
    whole = {
        name: {"sha256": sha256_file(path), "size": path.stat().st_size}
        for name, path in (
            ("unstripped", unstripped),
            ("debug", debug),
            ("stripped", stripped),
        )
    }
    ids = {name: build_id(path) for name, path in (
        ("unstripped", unstripped),
        ("debug", debug),
        ("stripped", stripped),
    )}

    if retained_mismatch:
        failures.append(f"retained sections changed: {retained_mismatch}")
    if added:
        failures.append(f"stripped file adds sections: {added}")
    non_debug_removed = [
        name for name in removed if not (name.startswith(".debug") or name.startswith(".zdebug"))
    ]
    if non_debug_removed:
        failures.append(f"non-debug sections removed: {non_debug_removed}")
    if executable_mismatch:
        failures.append(f"executable sections changed: {executable_mismatch}")
    ids_seen = {value for value in ids.values() if value is not None}
    if len(ids_seen) != 1 or any(value is None for value in ids.values()):
        failures.append(f"build-id differs: {ids}")
    if whole["unstripped"]["sha256"] == whole["stripped"]["sha256"]:
        failures.append("stripped digest does not differ from the unstripped digest")

    report = {
        "input": str(source),
        "whole_file": whole,
        "build_id": ids,
        "executable_sections": executable,
        "executable_section_digests": executable_digests,
        "executable_section_set_digest": executable_section_set_digest,
        "removed_sections": removed,
        "retained_section_mismatches": retained_mismatch,
        "added_sections": added,
        "verdict": "VERIFIED" if not failures else "FAILED",
        "failures": failures,
    }
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    print(f"unstripped sha256 {whole['unstripped']['sha256']}  {whole['unstripped']['size']} bytes")
    print(f"debug      sha256 {whole['debug']['sha256']}  {whole['debug']['size']} bytes")
    print(f"stripped   sha256 {whole['stripped']['sha256']}  {whole['stripped']['size']} bytes")
    print(f"build-id   {ids}")
    print(f"executable sections: {executable}")
    print(f"removed sections ({len(removed)}): {removed}")
    for failure in failures:
        print(f"FAIL: {failure}")
    print(f"SPLIT_{report['verdict']}")
    return 0 if not failures else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
