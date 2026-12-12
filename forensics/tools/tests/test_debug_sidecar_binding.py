#!/usr/bin/env python3
"""Controls for the debug-sidecar binding verifier.

A sidecar is accepted only when four independent checks hold: the GNU build-id
agrees, every executable section in the stripped DSO is byte-identical in the
input that bears the sidecar, the allocatable section table agrees, and the
sidecar's SHA-256 equals the digest recorded in the receipt.  The controls
below build minimal ELF files by hand (no external tools) and show that each
check is load-bearing:

* a correct pair verifies;
* a pair whose build-id matches but whose executable section differs is refused
  with ``EXEC_SECTION_MISMATCH`` -- the key negative control, because a
  build-id alone would have accepted it;
* a wrong recorded digest is refused with ``DEBUG_DIGEST_MISMATCH``;
* an unreadable input is refused, not guessed at.

Run inside the court:

    python3 forensics/tools/tests/test_debug_sidecar_binding.py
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

import debug_sidecar_binding as dsb  # noqa: E402

SHF_WRITE = 0x1
SHF_ALLOC = 0x2
SHF_EXECINSTR = 0x4
SHT_PROGBITS = 1
SHT_NOTE = 7
SHT_NOBITS = 8

EHDR64 = "<16sHHIQQQIHHHHHH"
SHDR64 = "<IIQQQQIIQQ"


def _align(value: int, align: int) -> int:
    return (value + align - 1) & ~(align - 1)


def _note(build_id: str) -> bytes:
    desc = bytes.fromhex(build_id)
    name = b"GNU\0"
    pad = lambda blob: blob + b"\0" * ((4 - len(blob) % 4) % 4)  # noqa: E731
    return struct.pack("<III", len(name), len(desc), dsb.NT_GNU_BUILD_ID) + pad(name) + pad(desc)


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


def unstripped(build_id: str, text: bytes, data: bytes = b"DATA",
               debug: bool = True) -> bytes:
    sections = [
        dict(name=".note.gnu.build-id", type=SHT_NOTE, flags=SHF_ALLOC,
             content=_note(build_id)),
        dict(name=".text", type=SHT_PROGBITS, flags=SHF_ALLOC | SHF_EXECINSTR,
             content=text),
        dict(name=".data", type=SHT_PROGBITS, flags=SHF_ALLOC | SHF_WRITE,
             content=data),
        dict(name=".bss", type=SHT_NOBITS, flags=SHF_ALLOC | SHF_WRITE, size=0x20),
    ]
    if debug:
        sections += [
            dict(name=".debug_info", type=SHT_PROGBITS, flags=0, content=b"INFO"),
            dict(name=".debug_line", type=SHT_PROGBITS, flags=0, content=b"LINE"),
        ]
    return make_elf(sections)


def stripped(build_id: str, text: bytes, data: bytes = b"DATA") -> bytes:
    return make_elf([
        dict(name=".note.gnu.build-id", type=SHT_NOTE, flags=SHF_ALLOC,
             content=_note(build_id)),
        dict(name=".text", type=SHT_PROGBITS, flags=SHF_ALLOC | SHF_EXECINSTR,
             content=text),
        dict(name=".data", type=SHT_PROGBITS, flags=SHF_ALLOC | SHF_WRITE,
             content=data),
        dict(name=".bss", type=SHT_NOBITS, flags=SHF_ALLOC | SHF_WRITE, size=0x20),
    ])


def sidecar(build_id: str, text_size: int, data_size: int,
            exec_nobits: bool = True) -> bytes:
    text = (dict(name=".text", type=SHT_NOBITS, flags=SHF_ALLOC | SHF_EXECINSTR,
                 size=text_size) if exec_nobits else
            dict(name=".text", type=SHT_PROGBITS,
                 flags=SHF_ALLOC | SHF_EXECINSTR, content=b"\x90" * text_size))
    return make_elf([
        dict(name=".note.gnu.build-id", type=SHT_NOTE, flags=SHF_ALLOC,
             content=_note(build_id)),
        text,
        dict(name=".data", type=SHT_NOBITS, flags=SHF_ALLOC | SHF_WRITE,
             size=data_size),
        dict(name=".bss", type=SHT_NOBITS, flags=SHF_ALLOC | SHF_WRITE, size=0x20),
        dict(name=".debug_info", type=SHT_PROGBITS, flags=0, content=b"INFO"),
        dict(name=".debug_line", type=SHT_PROGBITS, flags=0, content=b"LINE"),
    ])


BUILD_ID = "aabbccddeeff00112233445566778899"


class DebugSidecarBindingTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def write(self, name: str, payload: bytes) -> Path:
        path = self.dir / name
        path.write_bytes(payload)
        return path

    def bind(self, stripped_path, sidecar_path, *, input_path=None,
             expect=None, receipt=None, receipt_key=None):
        report_path = self.dir / "binding.json"
        argv = ["--stripped", str(stripped_path), "--sidecar", str(sidecar_path),
                "--report", str(report_path)]
        if input_path is not None:
            argv += ["--input", str(input_path)]
        if expect is not None:
            argv += ["--expect-sha256", expect]
        if receipt is not None:
            argv += ["--receipt", str(receipt), "--receipt-key", receipt_key]
        code = dsb.main(argv)
        return code, json.loads(report_path.read_text(encoding="utf-8"))

    def digest(self, path: Path) -> str:
        return hashlib.sha256(path.read_bytes()).hexdigest()

    # -- controls ---------------------------------------------------------- #

    def test_correct_pair_verifies(self) -> None:
        text = b"\x90" * 32
        inp = self.write("in.so", unstripped(BUILD_ID, text))
        stp = self.write("stripped.so", stripped(BUILD_ID, text))
        dbg = self.write("sidecar.debug", sidecar(BUILD_ID, len(text), 4))
        code, report = self.bind(stp, dbg, input_path=inp, expect=self.digest(dbg))
        self.assertEqual(code, 0, report)
        self.assertEqual(report["verdict"], "VERIFIED")
        for check in ("build_id", "executable_sections", "section_table", "debug_digest"):
            self.assertTrue(report["checks"][check]["ok"], check)
        self.assertEqual(
            [s["name"] for s in report["checks"]["executable_sections"]["sections"]],
            [".text"])

    def test_same_build_id_different_executable_section_is_refused(self) -> None:
        """The key negative control: a shared build-id is not content equality."""
        stp = self.write("stripped.so", stripped(BUILD_ID, b"\x90" * 32))
        inp = self.write("in.so", unstripped(BUILD_ID, b"\xcc" * 32))
        dbg = self.write("sidecar.debug", sidecar(BUILD_ID, 32, 4))
        code, report = self.bind(stp, dbg, input_path=inp, expect=self.digest(dbg))
        self.assertEqual(code, dsb.EXIT_CODES["EXEC_SECTION_MISMATCH"])
        self.assertEqual(
            report["checks"]["executable_sections"]["code"], "EXEC_SECTION_MISMATCH")
        # Build-id still matches: only the content assertion catches this pair.
        self.assertTrue(report["checks"]["build_id"]["ok"])

    def test_wrong_debug_digest_is_refused(self) -> None:
        text = b"\x90" * 32
        inp = self.write("in.so", unstripped(BUILD_ID, text))
        stp = self.write("stripped.so", stripped(BUILD_ID, text))
        dbg = self.write("sidecar.debug", sidecar(BUILD_ID, len(text), 4))
        code, report = self.bind(stp, dbg, input_path=inp, expect="00" * 32)
        self.assertEqual(code, dsb.EXIT_CODES["DEBUG_DIGEST_MISMATCH"])
        self.assertEqual(report["checks"]["debug_digest"]["code"],
                         "DEBUG_DIGEST_MISMATCH")
        self.assertTrue(report["checks"]["executable_sections"]["ok"])

    def test_unreadable_input_is_refused(self) -> None:
        text = b"\x90" * 32
        dbg = self.write("sidecar.debug", sidecar(BUILD_ID, len(text), 4))
        missing = self.dir / "does-not-exist.so"
        code, report = self.bind(missing, dbg, expect=self.digest(dbg))
        self.assertEqual(code, dsb.EXIT_CODES["INPUT_UNREADABLE"])
        self.assertEqual(report["refusals"][0]["code"], "INPUT_UNREADABLE")

    def test_unreadable_sidecar_is_refused(self) -> None:
        text = b"\x90" * 32
        inp = self.write("in.so", unstripped(BUILD_ID, text))
        stp = self.write("stripped.so", stripped(BUILD_ID, text))
        missing = self.dir / "does-not-exist.debug"
        code, report = self.bind(stp, missing, input_path=inp, expect="00" * 32)
        self.assertEqual(code, dsb.EXIT_CODES["SIDECAR_UNREADABLE"])
        self.assertEqual(report["refusals"][0]["code"], "SIDECAR_UNREADABLE")

    def test_non_elf_input_is_refused(self) -> None:
        dbg = self.write("sidecar.debug", sidecar(BUILD_ID, 32, 4))
        junk = self.write("junk.so", b"not an elf at all")
        code, report = self.bind(junk, dbg, expect=self.digest(dbg))
        self.assertEqual(code, dsb.EXIT_CODES["NOT_ELF"])
        self.assertEqual(report["refusals"][0]["code"], "NOT_ELF")

    def test_build_id_mismatch_is_refused(self) -> None:
        text = b"\x90" * 32
        inp = self.write("in.so", unstripped(BUILD_ID, text))
        stp = self.write("stripped.so", stripped(BUILD_ID, text))
        dbg = self.write("sidecar.debug", sidecar("ff" * 20, len(text), 4))
        code, report = self.bind(stp, dbg, input_path=inp, expect=self.digest(dbg))
        self.assertEqual(code, dsb.EXIT_CODES["BUILD_ID_MISMATCH"])
        self.assertEqual(report["checks"]["build_id"]["code"], "BUILD_ID_MISMATCH")

    def test_section_table_mismatch_is_refused(self) -> None:
        text = b"\x90" * 32
        inp = self.write("in.so", unstripped(BUILD_ID, text, data=b"DATADATA"))
        stp = self.write("stripped.so", stripped(BUILD_ID, text, data=b"DATA"))
        dbg = self.write("sidecar.debug", sidecar(BUILD_ID, len(text), 8))
        code, report = self.bind(stp, dbg, input_path=inp, expect=self.digest(dbg))
        self.assertEqual(code, dsb.EXIT_CODES["SECTION_TABLE_MISMATCH"])
        self.assertEqual(report["checks"]["section_table"]["code"],
                         "SECTION_TABLE_MISMATCH")

    def test_missing_input_refuses_byte_equality(self) -> None:
        """Without the unstripped input, executable byte equality is refused."""
        text = b"\x90" * 32
        stp = self.write("stripped.so", stripped(BUILD_ID, text))
        dbg = self.write("sidecar.debug", sidecar(BUILD_ID, len(text), 4))
        code, report = self.bind(stp, dbg, expect=self.digest(dbg))
        self.assertEqual(code, dsb.EXIT_CODES["EXEC_SECTION_UNAVAILABLE"])
        self.assertEqual(report["checks"]["executable_sections"]["code"],
                         "EXEC_SECTION_UNAVAILABLE")
        # The other checks still hold, so the refusal is specific.
        self.assertTrue(report["checks"]["build_id"]["ok"])
        self.assertTrue(report["checks"]["section_table"]["ok"])
        self.assertTrue(report["checks"]["debug_digest"]["ok"])

    def test_receipt_digest_is_honoured(self) -> None:
        text = b"\x90" * 32
        inp = self.write("in.so", unstripped(BUILD_ID, text))
        stp = self.write("stripped.so", stripped(BUILD_ID, text))
        dbg = self.write("sidecar.debug", sidecar(BUILD_ID, len(text), 4))
        receipt = self.write("report.json", json.dumps({
            "whole_file": {"debug": {"sha256": self.digest(dbg)}}}).encode())
        code, report = self.bind(stp, dbg, input_path=inp, receipt=receipt,
                                 receipt_key="whole_file.debug.sha256")
        self.assertEqual(code, 0, report)
        self.assertTrue(report["checks"]["debug_digest"]["ok"])

    def test_receipt_missing_key_is_refused(self) -> None:
        text = b"\x90" * 32
        inp = self.write("in.so", unstripped(BUILD_ID, text))
        stp = self.write("stripped.so", stripped(BUILD_ID, text))
        dbg = self.write("sidecar.debug", sidecar(BUILD_ID, len(text), 4))
        receipt = self.write("report.json", b"{}")
        code, report = self.bind(stp, dbg, input_path=inp, receipt=receipt,
                                 receipt_key="whole_file.debug.sha256")
        self.assertEqual(code, dsb.EXIT_CODES["DEBUG_DIGEST_ABSENT"])
        self.assertEqual(report["checks"]["debug_digest"]["code"],
                         "DEBUG_DIGEST_ABSENT")

    def test_executable_section_missing_from_input_is_refused(self) -> None:
        text = b"\x90" * 32
        inp = self.write("in.so", make_elf([
            dict(name=".note.gnu.build-id", type=SHT_NOTE, flags=SHF_ALLOC,
                 content=_note(BUILD_ID)),
            dict(name=".data", type=SHT_PROGBITS, flags=SHF_ALLOC | SHF_WRITE,
                 content=b"DATA"),
        ]))
        stp = self.write("stripped.so", stripped(BUILD_ID, text))
        dbg = self.write("sidecar.debug", sidecar(BUILD_ID, len(text), 4))
        code, report = self.bind(stp, dbg, input_path=inp, expect=self.digest(dbg))
        self.assertEqual(code, dsb.EXIT_CODES["EXEC_SECTION_MISSING"])
        self.assertEqual(report["checks"]["executable_sections"]["code"],
                         "EXEC_SECTION_MISSING")


if __name__ == "__main__":
    unittest.main(verbosity=2)
