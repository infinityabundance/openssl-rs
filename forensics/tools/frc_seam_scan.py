#!/usr/bin/env python3
"""openssl-rs — test-seam scan of a candidate, with controls, emitting its record.

The release DSO must not contain the deterministic RNG source, the
forced-redraw/forced-nonce/typed-count helpers, the ctgrind declassification
helpers, or the allocation-failure hooks.  This tool scans every artifact form
for the seam token set, asserts the search is not vacuous with a positive
control (a token that must be found) and a negative control (a preserved test
binary that must fire), and writes the counts it measured as JSON.

Usage
-----
    frc_seam_scan.py --candidate-dir DIR --archive PATH \\
        --control PATH --out evidence/frc4/SEAM-SCAN-<id>.json

Exit status: 0 when the seams are absent from every release subject and both
controls fire; 1 otherwise.

SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import tempfile
from pathlib import Path

# The seam token set: deterministic RNG, forced redraw/nonce, typed counts,
# ctgrind declassification, and the allocation-failure hooks.
PATTERN = (
    r"deterministic_test_source|ArmedStream|arm_forced_r_zero|take_forced_r_zero|"
    r"arm_forced_nonce_zero|take_forced_nonce_zero|arm_forced_redraw|take_forced_redraw|"
    r"typed_draw_count|typed_nonce_count|set_typed_disabled|CTGRIND|"
    r"VALGRIND_MAKE_MEM_DEFINED|ctgrind|forced_nonce|forced_redraw|openssl_rs_test_seam|"
    r"test_fail|should_fail|fail_after|sweep_sites|sites_reached|fail_at_site|"
    r"count_start|tally_start|tally_take|live_probe|replace_probe|free_probe"
)

UNSTRIPPED = "libcrypto.so.3.unstripped"
DETACHED_DWARF = "libcrypto.so.3.debug"
STRIPPED = "libcrypto.so.3.stripped"


class ToolAbsent(RuntimeError):
    """An ELF tool the scan needs is not installed.

    That is an environment gap, not a verdict: it is reported as ``NOT_RUN``
    and names the tool, instead of aborting as a traceback.  A tool that is
    present but exits nonzero is still read through ``_run`` (the scan reports
    the resulting absence of symbols), not treated as an environmental skip.
    """

    def __init__(self, tool: str) -> None:
        super().__init__(f"{tool} absent")
        self.tool = tool


def _run(argv: list[str]) -> str:
    try:
        result = subprocess.run(argv, capture_output=True, text=True, check=False)
    except FileNotFoundError as exc:
        # ID-ABSENT-TOOL: nm/readelf/strings is not installed here. Report
        # NOT_RUN rather than turning an environment gap into a failed scan.
        raise ToolAbsent(argv[0]) from exc
    return result.stdout


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _count_lines(text: str) -> int:
    expression = re.compile(PATTERN)
    return sum(1 for line in text.splitlines() if expression.search(line))


def _count_literal(text: str, token: str) -> int:
    return sum(1 for line in text.splitlines() if token in line)


def _count_raw(path: Path) -> int:
    return len(re.findall(PATTERN.encode(), path.read_bytes()))


def scan(path: Path) -> dict:
    return {
        "path": str(path),
        "symtab": _count_lines(_run(["nm", "-a", str(path)])),
        "dynsym": _count_lines(_run(["nm", "-D", str(path)])),
        "strings": _count_lines(_run(["strings", "-a", str(path)])),
        "raw_bytes": _count_raw(path),
    }


def _main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--candidate-dir", type=Path, required=True)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--control", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)

    unstripped = args.candidate_dir / UNSTRIPPED
    dwarf = args.candidate_dir / DETACHED_DWARF
    stripped = args.candidate_dir / STRIPPED

    subjects = {
        "unstripped": scan(unstripped),
        "stripped": scan(stripped),
        "archive": scan(args.archive),
    }

    text_hits = 0
    text_size = 0
    text_sha = None
    with tempfile.TemporaryDirectory() as tmp:
        dump = Path(tmp) / "text.bin"
        try:
            result = subprocess.run(
                ["objcopy", f"--dump-section=.text={dump}", str(stripped)],
                capture_output=True, check=False)
        except FileNotFoundError as exc:
            raise ToolAbsent("objcopy") from exc
        if result.returncode == 0 and dump.is_file():
            text_hits = _count_raw(dump)
            text_size = dump.stat().st_size
            text_sha = _sha256(dump)
    subjects[".text (stripped)"] = {
        "path": ".text", "raw_bytes": text_hits, "size": text_size, "sha256": text_sha,
    }

    dwarf_names = _count_lines(_run(["readelf", "--debug-dump=info", str(dwarf)]))
    subjects["dwarf_names"] = {"path": str(dwarf), "raw_bytes": dwarf_names}

    # Positive controls: tokens that must be findable in the release artifact.
    positive = {
        "ossl_ecdsa_deterministic_sign@unstripped.symtab": _count_literal(
            _run(["nm", "-a", str(unstripped)]), "ossl_ecdsa_deterministic_sign"),
        "ECDSA_do_sign@stripped.dynsym": _count_literal(
            _run(["nm", "-D", str(stripped)]), "ECDSA_do_sign"),
        "crypto/bn/bn_lib.c@stripped.strings": _count_literal(
            _run(["strings", "-a", str(stripped)]), "crypto/bn/bn_lib.c"),
    }

    # Negative control: a preserved test binary that must contain the seams.
    control = scan(args.control)
    control["sha256"] = _sha256(args.control)

    release_seam_free = all(
        value["symtab"] == 0 and value["dynsym"] == 0 and value["strings"] == 0
        and value["raw_bytes"] == 0
        for name, value in subjects.items()
        if name not in {".text (stripped)", "dwarf_names"}
    )
    text_seam_free = text_hits == 0
    dwarf_seam_free = dwarf_names == 0
    positive_ok = all(value > 0 for value in positive.values())
    negative_ok = control["symtab"] > 0 and control["strings"] > 0

    failures = []
    if not release_seam_free:
        failures.append("a release artifact contains a seam token")
    if not text_seam_free:
        failures.append(f".text contains {text_hits} seam token(s)")
    if not dwarf_seam_free:
        failures.append(f"DWARF names contain {dwarf_names} seam token(s)")
    if not positive_ok:
        failures.append(f"positive control did not fire: {positive}")
    if not negative_ok:
        failures.append(f"negative control did not fire: sym={control['symtab']} "
                        f"str={control['strings']}")

    record = {
        "schema": "openssl-rs.frc-seam-scan/v1",
        "pattern": PATTERN,
        "subjects": subjects,
        "positive_controls": positive,
        "negative_control": control,
        "verdict": "ABSENT" if not failures else "FAILED",
        "failures": failures,
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(record, indent=1) + "\n", encoding="utf-8")

    for name, value in subjects.items():
        if name == ".text (stripped)":
            print(f"{name:<24} rawbytes={value['raw_bytes']} size={value['size']}")
        elif name == "dwarf_names":
            print(f"{name:<24} rawbytes={value['raw_bytes']}")
        else:
            print(f"{name:<24} symtab={value['symtab']} dynsym={value['dynsym']} "
                  f"strings={value['strings']} rawbytes={value['raw_bytes']}")
    print(f"positive controls: {positive}")
    print(f"negative control: {args.control} sym={control['symtab']} "
          f"strings={control['strings']} rawbytes={control['raw_bytes']}")
    for failure in failures:
        print(f"FAIL: {failure}")
    print(f"SEAM_SCAN_{record['verdict']}")
    return 0 if not failures else 1


def main(argv: list[str]) -> int:
    try:
        return _main(argv)
    except ToolAbsent as absent:
        print(f"NOT_RUN  frc-seam-scan: external tool {absent.tool!r} is absent; "
              "the seam scan cannot run")
        return 2


if __name__ == "__main__":
    raise SystemExit(main(__import__("sys").argv[1:]))
