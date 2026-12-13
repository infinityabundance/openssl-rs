#!/usr/bin/env python3
"""Controls for the build-equivalence witness.

The witness is load-bearing only if it can be falsified.  These controls build
minimal ELF64 files by hand (no external tools) and show:

* two artefacts whose executable sections are byte-identical produce a witness
  whose ``build_relevant_digest`` is the digest ``claim_consistency``
  recomputes from the repository and whose ``inputs`` re-derive it;
* a single differing byte in one executable section refuses the run, names the
  section, and emits **no** witness -- even though build-id and every
  non-executable section may still differ in the accepting case;
* an executable section present on only one side is refused.

Run directly or via unittest, inside the memory cap:

    python3 forensics/tools/tests/test_build_equivalence.py
"""

from __future__ import annotations

import hashlib
import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1]
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import build_equivalence as be  # noqa: E402
import claim_consistency  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[3]

SHF_WRITE = 0x1
SHF_ALLOC = 0x2
SHF_EXECINSTR = 0x4
SHT_PROGBITS = 1
SHT_NOTE = 7
SHT_NOBITS = 8
NT_GNU_BUILD_ID = 3

EHDR64 = "<16sHHIQQQIHHHHHH"
SHDR64 = "<IIQQQQIIQQ"


def _align(value: int, align: int) -> int:
    return (value + align - 1) & ~(align - 1)


def _note(build_id: str) -> bytes:
    desc = bytes.fromhex(build_id)
    name = b"GNU\0"
    pad = lambda blob: blob + b"\0" * ((4 - len(blob) % 4) % 4)  # noqa: E731
    return struct.pack("<III", len(name), len(desc), NT_GNU_BUILD_ID) + pad(name) + pad(desc)


def make_elf(sections: list[dict]) -> bytes:
    """Build a minimal little-endian ELF64 with the given named sections."""
    entries = [dict(name="", type=0, flags=0, content=b"")] + sections + [
        dict(name=".shstrtab", type=3, flags=0, content=None)]
    shstr = b"\0"
    name_off: dict[str, int] = {}
    for entry in entries:
        name = entry["name"]
        if name not in name_off:
            name_off[name] = len(shstr)
            shstr += name.encode() + b"\0"
    entries[-1]["content"] = shstr

    offset = 64
    blobs: list[tuple[int, bytes]] = []
    shdrs: list[tuple] = []
    for entry in entries:
        sh_type = entry["type"]
        if sh_type == SHT_NOBITS:
            sh_offset = offset
            payload = b""
            size = entry.get("size", 0)
        else:
            offset = _align(offset, 8)
            sh_offset = offset
            payload = entry.get("content") or b""
            size = len(payload)
            offset += len(payload)
        blobs.append((sh_offset, payload))
        shdrs.append((name_off[entry["name"]], sh_type, entry.get("flags", 0),
                      0, sh_offset, size, 0, 0, 1, 0))

    shoff = _align(offset, 8)
    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\0" * 8
    out = bytearray(struct.pack(
        EHDR64, ident, 3, 62, 1, 0, 0, shoff, 0, 64, 56, 0, 64,
        len(entries), len(entries) - 1))
    for sh_offset, payload in blobs:
        if not payload:
            continue
        if len(out) < sh_offset:
            out.extend(b"\0" * (sh_offset - len(out)))
        out[sh_offset:sh_offset + len(payload)] = payload
    if len(out) < shoff:
        out.extend(b"\0" * (shoff - len(out)))
    for header in shdrs:
        out.extend(struct.pack(SHDR64, *header))
    return bytes(out)


def exec_dso(text: bytes, build_id: str, *, comment: bytes = b"toolchain",
             debug: bool = False, with_fini: bool = True) -> bytes:
    sections = [
        dict(name=".note.gnu.build-id", type=SHT_NOTE, flags=SHF_ALLOC,
             content=_note(build_id)),
        dict(name=".init", type=SHT_PROGBITS, flags=SHF_ALLOC | SHF_EXECINSTR,
             content=b"\x48\x83\xec\x08\xe8\x00\x00\x00\x00\x48\x83\xc4\x08\xc3"),
        dict(name=".plt", type=SHT_PROGBITS, flags=SHF_ALLOC | SHF_EXECINSTR,
             content=b"\xff\x25\x00\x00\x00\x00\x68\x00\x00\x00\x00\xe9\x00\x00\x00\x00"),
        dict(name=".plt.got", type=SHT_PROGBITS, flags=SHF_ALLOC | SHF_EXECINSTR,
             content=b"\xff\x25\x00\x00\x00\x00\x66\x90"),
        dict(name=".text", type=SHT_PROGBITS, flags=SHF_ALLOC | SHF_EXECINSTR,
             content=text),
        dict(name=".comment", type=SHT_PROGBITS, flags=0, content=comment),
        dict(name=".data", type=SHT_PROGBITS, flags=SHF_ALLOC | SHF_WRITE,
             content=b"DATA"),
        dict(name=".bss", type=SHT_NOBITS, flags=SHF_ALLOC | SHF_WRITE, size=0x20),
    ]
    if with_fini:
        sections.insert(5, dict(
            name=".fini", type=SHT_PROGBITS, flags=SHF_ALLOC | SHF_EXECINSTR,
            content=b"\x48\x83\xc4\x08\xc3"))
    if debug:
        sections.append(dict(name=".debug_info", type=SHT_PROGBITS, flags=0,
                             content=b"DEBUG-INFO"))
    return make_elf(sections)


BUILD_ID_RELEASE = "00112233445566778899aabbccddeeff"
BUILD_ID_DEBUG = "ffeeddccbbaa99887766554433221100"
TEXT = bytes(range(64))


class BuildEquivalenceTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = Path(self._tmp.name)

    def write(self, name: str, payload: bytes) -> Path:
        path = self.dir / name
        path.write_bytes(payload)
        return path

    def evaluate(self, release: Path, debug: Path) -> dict:
        return be.evaluate(release, debug, REPO_ROOT, ["HEAD"])

    # -- accepting control -------------------------------------------------- #

    def test_identical_exec_sections_emit_witness(self) -> None:
        # Identical code, different build-id, comment and debug presence: the
        # witness is about the instruction stream, not the whole file.
        release = self.write("release.so", exec_dso(
            TEXT, BUILD_ID_RELEASE, comment=b"release-cc", debug=True))
        debug = self.write("debug.so", exec_dso(
            TEXT, BUILD_ID_DEBUG, comment=b"debug-cc", debug=False))
        report = self.evaluate(release, debug)

        self.assertEqual(report["verdict"], "EQUIVALENT", report)
        self.assertTrue(report["executable_sections"]["identical"])
        self.assertNotIn("refusals", [r["code"] for r in report["refusals"]])
        self.assertIn("equivalence_witness", report)

        witness = report["equivalence_witness"]
        expected = claim_consistency.current_build_relevant_digest(REPO_ROOT, "HEAD")
        self.assertEqual(witness["build_relevant_digest"], expected)
        self.assertEqual(len(witness["build_relevant_digest"]), 64)

        # The per-input records must re-derive the aggregate digest.
        inputs = witness["inputs"]
        self.assertTrue(inputs)
        for item in inputs:
            self.assertIn("path", item)
            self.assertIn("git_object", item)
            self.assertEqual(len(item["git_object"]), 40)
            self.assertEqual(len(item["sha256"]), 64)
        records = sorted(
            f"{i['mode']} {i['type']} {i['git_object']}\t{i['path']}".encode()
            for i in inputs)
        recomputed = hashlib.sha256(b"\n".join(records)).hexdigest()
        self.assertEqual(recomputed, witness["build_relevant_digest"])

        artefacts = witness["artefacts"]
        self.assertTrue(artefacts["executable_sections_identical"])
        self.assertEqual(artefacts["compared_executable_sections"],
                         [".init", ".plt", ".plt.got", ".text", ".fini"])
        self.assertEqual(artefacts["release"]["sha256"],
                         hashlib.sha256(release.read_bytes()).hexdigest())
        self.assertEqual(artefacts["debug"]["sha256"],
                         hashlib.sha256(debug.read_bytes()).hexdigest())
        self.assertNotEqual(artefacts["release"]["build_id"],
                            artefacts["debug"]["build_id"])

    # -- refusing controls -------------------------------------------------- #

    def test_one_differing_exec_byte_refuses(self) -> None:
        release = self.write("release.so", exec_dso(TEXT, BUILD_ID_RELEASE))
        corrupted = bytes([TEXT[0] ^ 0x01]) + TEXT[1:]
        debug = self.write("debug.so", exec_dso(corrupted, BUILD_ID_DEBUG))
        report = self.evaluate(release, debug)

        self.assertEqual(report["verdict"], "REFUSED", report)
        self.assertNotIn("equivalence_witness", report)
        refusals = [r for r in report["refusals"]
                    if r["code"] == "EXEC_SECTION_MISMATCH"]
        self.assertEqual([r["section"] for r in refusals], [".text"])
        self.assertEqual(refusals[0]["differing_bytes"], 1)
        self.assertEqual(refusals[0]["first_difference_offset"], 0)

    def test_missing_exec_section_refuses(self) -> None:
        release = self.write("release.so", exec_dso(TEXT, BUILD_ID_RELEASE))
        debug = self.write("debug.so", exec_dso(
            TEXT, BUILD_ID_DEBUG, with_fini=False))
        report = self.evaluate(release, debug)

        self.assertEqual(report["verdict"], "REFUSED", report)
        self.assertNotIn("equivalence_witness", report)
        codes = {(r["code"], r.get("section")) for r in report["refusals"]}
        self.assertIn(("EXEC_SECTION_MISSING", ".fini"), codes)

    # -- CLI exit status ---------------------------------------------------- #

    def test_cli_exit_status_matches_verdict(self) -> None:
        release = self.write("release.so", exec_dso(TEXT, BUILD_ID_RELEASE))
        debug = self.write("debug.so", exec_dso(TEXT, BUILD_ID_DEBUG))
        good = self.dir / "good.json"
        code = be.main(["--release", str(release), "--debug", str(debug),
                        "--root", str(REPO_ROOT), "--source-commit", "HEAD",
                        "--report", str(good), "--quiet"])
        self.assertEqual(code, be.EXIT_EQUIVALENT)
        self.assertEqual(json.loads(good.read_text())["verdict"], "EQUIVALENT")

        corrupted = bytes([TEXT[0] ^ 0xff]) + TEXT[1:]
        bad_debug = self.write("bad.so", exec_dso(corrupted, BUILD_ID_DEBUG))
        bad = self.dir / "bad.json"
        code = be.main(["--release", str(release), "--debug", str(bad_debug),
                        "--root", str(REPO_ROOT), "--source-commit", "HEAD",
                        "--report", str(bad), "--quiet"])
        self.assertEqual(code, be.EXIT_REFUSED)
        self.assertEqual(json.loads(bad.read_text())["verdict"], "REFUSED")


if __name__ == "__main__":
    unittest.main(verbosity=2)
