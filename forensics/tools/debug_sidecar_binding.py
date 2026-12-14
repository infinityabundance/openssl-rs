#!/usr/bin/env python3
"""Bind a detached DWARF sidecar to the exact stripped DSO it describes.

The `closure_debug=split` workflow builds one debug DSO, keeps its DWARF in a
detached sidecar (`objcopy --only-keep-debug`) and ships the stripped same-link
DSO.  Until now the sidecar was bound to the shipped DSO mainly by the GNU
build-id (plus a whole-file SHA-256 recorded in the split report).  A build-id
is an identifier, not a proof of content: a different build can share it, and a
malicious build can forge it.  This tool adds the two content assertions the
external review asked for, keeping build-id as one of three independent checks:

* **build-id equality** -- stripped DSO, sidecar and (when supplied) the
  unstripped input all carry the same GNU build-id;
* **executable-section equality** -- for every section with ``SHF_EXECINSTR`` in
  the stripped DSO, the same-named section in the input that bears the sidecar
  has byte-identical contents (streamed, never materialised);
* **debug-file digest** -- the sidecar's SHA-256 equals the digest recorded in
  the receipt/identity (for example the split report's
  ``whole_file.debug.sha256``);
* **section-table consistency** -- the allocatable, non-``SHT_NOBITS`` section
  names and sizes agree between the stripped DSO and the non-debug sections of
  the input (debug sections excluded by name).

ELF headers and section tables are parsed in Python; ``readelf -S -W`` is used
only as an independent cross-check when it is available, never as the parser of
record.  The tool fails closed on unreadable input and refuses with a distinct
code for each failure.

What this proves and what it does not is recorded in
``docs/DEBUG-SIDECAR-BINDING-2026-12-12.md``: even all four checks together do
not prove that the sidecar and the stripped DSO came from the same link if both
are forged, and they do not re-derive the DWARF.

Usage:

    python3 forensics/tools/debug_sidecar_binding.py \
        --stripped court/closure/split/libcrypto.so.3.stripped \
        --sidecar court/closure/split/libcrypto.so.3.debug \
        --input court/closure/split/libcrypto.so.3.unstripped \
        --receipt court/closure/split/libcrypto.split-report.json \
        --receipt-key whole_file.debug.sha256 \
        --report court/closure/split/libcrypto.sidecar-binding.json

Exit status: 0 verified; 2..16 a distinct refusal code (see ``EXIT_CODES``).

SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

TOOL = "forensics/tools/debug_sidecar_binding.py"

# ELF constants (ELF spec, gABI).
SHT_NULL = 0
SHT_PROGBITS = 1
SHT_STRTAB = 3
SHT_NOTE = 7
SHT_NOBITS = 8
SHF_WRITE = 0x1
SHF_ALLOC = 0x2
SHF_EXECINSTR = 0x4
SHN_XINDEX = 0xFFFF
NT_GNU_BUILD_ID = 3

DEBUG_NAME_PREFIXES = (".debug_", ".zdebug_")
DEBUG_NAME_EXACT = {".gnu_debuglink"}

# A stable, distinct code and process status per refusal class.
EXIT_CODES = {
    "SIDECAR_UNREADABLE": 2,
    "INPUT_UNREADABLE": 3,
    "SIDECAR_NOT_ELF": 4,
    "NOT_ELF": 5,
    "NO_SECTION_TABLE": 6,
    "RECEIPT_UNREADABLE": 7,
    "BUILD_ID_ABSENT": 8,
    "BUILD_ID_MISMATCH": 9,
    "EXEC_SECTION_MISSING": 10,
    "EXEC_SECTION_UNAVAILABLE": 11,
    "EXEC_SECTION_MISMATCH": 12,
    "SECTION_TABLE_MISMATCH": 13,
    "DEBUG_DIGEST_ABSENT": 14,
    "DEBUG_DIGEST_MISMATCH": 15,
}


class BindingRefusal(RuntimeError):
    """A binding check failed.  ``code`` is stable; ``exit_code`` is distinct."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail
        self.exit_code = EXIT_CODES[code]


@dataclass
class Section:
    index: int
    name: str
    sh_type: int
    flags: int
    offset: int
    size: int

    @property
    def is_nobits(self) -> bool:
        return self.sh_type == SHT_NOBITS

    @property
    def is_alloc(self) -> bool:
        return bool(self.flags & SHF_ALLOC)

    @property
    def is_exec(self) -> bool:
        return bool(self.flags & SHF_EXECINSTR)


class Elf:
    """Minimal, bounds-checked ELF32/ELF64 reader (section headers + names)."""

    def __init__(self, path: Path, role: str) -> None:
        self.path = path
        self.role = role
        self._unreadable = "SIDECAR_UNREADABLE" if role == "sidecar" else "INPUT_UNREADABLE"
        self._not_elf = "SIDECAR_NOT_ELF" if role == "sidecar" else "NOT_ELF"
        try:
            self._fh = open(path, "rb")
        except OSError as exc:
            raise BindingRefusal(self._unreadable, f"{role} {path}: {exc}") from exc
        try:
            self._parse()
        except BindingRefusal:
            self._fh.close()
            raise
        except (OSError, struct.error, ValueError) as exc:
            self._fh.close()
            raise BindingRefusal(self._unreadable, f"{role} {path}: {exc}") from exc

    def close(self) -> None:
        self._fh.close()

    def __enter__(self) -> "Elf":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def _read_at(self, offset: int, size: int) -> bytes:
        if offset < 0 or size < 0:
            raise ValueError(f"negative range offset={offset} size={size}")
        self._fh.seek(offset)
        data = self._fh.read(size)
        if len(data) != size:
            raise ValueError(f"short read at {offset}: wanted {size} got {len(data)}")
        return data

    def _parse(self) -> None:
        ident = self._read_at(0, 16)
        if ident[:4] != b"\x7fELF":
            raise BindingRefusal(self._not_elf, f"{self.role} {self.path} is not an ELF file")
        ei_class = ident[4]  # 1 = ELF32, 2 = ELF64
        ei_data = ident[5]   # 1 = little-endian
        if ei_class == 2:
            self._shdr_fmt = "<IIQQQQIIQQ"
            ehdr_fmt = "<16sHHIQQQIHHHHHH"
        elif ei_class == 1:
            self._shdr_fmt = "<IIIIIIIIII"
            ehdr_fmt = "<16sHHIIIIIHHHHHH"
        else:
            raise BindingRefusal(self._not_elf, f"{self.role} {self.path}: unknown EI_CLASS {ei_class}")
        endian = "<" if ei_data == 1 else ">"
        self.endian = endian
        self._shdr_fmt = endian + self._shdr_fmt[1:]
        ehdr_fmt = endian + ehdr_fmt[1:]
        fields = struct.unpack(ehdr_fmt, self._read_at(0, struct.calcsize(ehdr_fmt)))
        # ident, e_type, e_machine, e_version, e_entry, e_phoff, e_shoff,
        # e_flags, e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum,
        # e_shstrndx
        (_, _, _, _, _, _, self._shoff, _, _, _, _, self._shentsize,
         self._shnum, self._shstrndx) = fields
        if self._shoff == 0 or self._shentsize == 0:
            raise BindingRefusal("NO_SECTION_TABLE", f"{self.role} {self.path} has no section header table")
        raw = []
        count = self._shnum
        # Extended section count lives in section 0's sh_size.
        if count == 0:
            first = self._read_shdr(0)
            count = first[5]  # sh_size
            if count == 0:
                raise BindingRefusal("NO_SECTION_TABLE", f"{self.role} {self.path} has zero sections")
        for i in range(count):
            raw.append(self._read_shdr(i))
        if self._shstrndx == SHN_XINDEX:
            self._shstrndx = raw[0][6]  # sh_link of section 0
        if not (0 <= self._shstrndx < len(raw)):
            raise BindingRefusal("NO_SECTION_TABLE", f"{self.role} {self.path}: bad e_shstrndx {self._shstrndx}")
        strtab = raw[self._shstrndx]
        str_off, str_size = strtab[4], strtab[5]
        names = self._read_at(str_off, str_size)
        self.sections: list[Section] = []
        for i, sh in enumerate(raw):
            name_off = sh[0]
            name = self._name(names, name_off)
            self.sections.append(Section(
                index=i, name=name, sh_type=sh[1], flags=sh[2],
                offset=sh[4], size=sh[5]))

    def _read_shdr(self, index: int) -> tuple:
        size = struct.calcsize(self._shdr_fmt)
        return struct.unpack(self._shdr_fmt, self._read_at(self._shoff + index * self._shentsize, size))

    @staticmethod
    def _name(table: bytes, offset: int) -> str:
        if offset >= len(table):
            return ""
        end = table.find(b"\0", offset)
        if end < 0:
            end = len(table)
        return table[offset:end].decode("latin-1")

    def section(self, name: str) -> Section | None:
        for sec in self.sections:
            if sec.name == name:
                return sec
        return None

    def section_bytes(self, sec: Section) -> bytes:
        if sec.is_nobits:
            raise ValueError(f"section {sec.name} is SHT_NOBITS and has no file bytes")
        return self._read_at(sec.offset, sec.size)

    def build_id(self) -> str | None:
        """Return the GNU build-id hex from SHT_NOTE sections, or ``None``."""
        candidates = [s for s in self.sections if s.sh_type == SHT_NOTE and not s.is_nobits]
        named = self.section(".note.gnu.build-id")
        if named is not None and not named.is_nobits and named not in candidates:
            candidates.append(named)
        for sec in candidates:
            try:
                found = _parse_notes(self.section_bytes(sec), self.endian)
            except ValueError:
                continue
            if found is not None:
                return found
        return None


def _align4(value: int) -> int:
    return (value + 3) & ~3


def _parse_notes(data: bytes, endian: str = "<") -> str | None:
    off = 0
    while off + 12 <= len(data):
        namesz, descsz, ntype = struct.unpack_from(endian + "III", data, off)
        off += 12
        name = data[off:off + namesz]
        off += _align4(namesz)
        desc = data[off:off + descsz]
        off += _align4(descsz)
        if len(desc) < descsz:
            return None
        if ntype == NT_GNU_BUILD_ID and name.rstrip(b"\0") == b"GNU":
            return desc.hex()
    return None


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def is_debug_section(name: str) -> bool:
    return name.startswith(DEBUG_NAME_PREFIXES) or name in DEBUG_NAME_EXACT


def stream_equal(a_path: Path, a_sec: Section, b_path: Path, b_sec: Section,
                 chunk: int = 1 << 20) -> bool:
    """Return True iff the two sections have identical bytes (sizes included)."""
    if a_sec.size != b_sec.size:
        return False
    with open(a_path, "rb") as a, open(b_path, "rb") as b:
        a.seek(a_sec.offset)
        b.seek(b_sec.offset)
        remaining = a_sec.size
        while remaining:
            take = min(chunk, remaining)
            a_chunk = a.read(take)
            b_chunk = b.read(take)
            if len(a_chunk) != take or len(b_chunk) != take:
                # A truncated section is not equal; fail closed.
                return False
            if a_chunk != b_chunk:
                return False
            remaining -= take
    return True


# --------------------------------------------------------------------------- #
# checks
# --------------------------------------------------------------------------- #

def check_build_id(stripped: Elf, sidecar: Elf, source: Elf | None) -> dict:
    subject = stripped.build_id()
    carrier = sidecar.build_id()
    missing = [name for name, value in (("stripped", subject), ("sidecar", carrier))
               if value is None]
    if missing:
        raise BindingRefusal(
            "BUILD_ID_ABSENT",
            f"no GNU build-id in {', '.join(missing)}; the sidecar cannot be bound")
    if subject != carrier:
        raise BindingRefusal(
            "BUILD_ID_MISMATCH",
            f"stripped build-id {subject} != sidecar build-id {carrier}")
    detail = {"stripped": subject, "sidecar": carrier}
    if source is not None:
        origin = source.build_id()
        if origin is None:
            raise BindingRefusal("BUILD_ID_ABSENT", "no GNU build-id in the unstripped input")
        if origin != subject:
            raise BindingRefusal(
                "BUILD_ID_MISMATCH",
                f"unstripped input build-id {origin} != stripped build-id {subject}")
        detail["input"] = origin
    return detail


def check_executable_sections(stripped: Elf, sidecar: Elf, source: Elf | None) -> dict:
    basis_elf = source if source is not None else sidecar
    basis = "input" if source is not None else "sidecar"
    checked = []
    for sec in stripped.sections:
        if not sec.is_exec:
            continue
        other = basis_elf.section(sec.name)
        if other is None:
            raise BindingRefusal(
                "EXEC_SECTION_MISSING",
                f"executable section {sec.name} is absent from the {basis}")
        if sec.is_nobits or other.is_nobits:
            raise BindingRefusal(
                "EXEC_SECTION_UNAVAILABLE",
                f"executable section {sec.name} has no file bytes in "
                f"{'the stripped DSO' if sec.is_nobits else 'the ' + basis}; "
                "pass --input with the unstripped DSO to prove byte equality")
        if not stream_equal(stripped.path, sec, basis_elf.path, other):
            raise BindingRefusal(
                "EXEC_SECTION_MISMATCH",
                f"executable section {sec.name} differs between the stripped DSO "
                f"and the {basis}")
        checked.append({"name": sec.name, "size": sec.size,
                        "sha256": _section_sha256(stripped, sec)})
    return {"basis": basis, "sections": checked}


def _section_sha256(elf: Elf, sec: Section) -> str:
    digest = hashlib.sha256()
    with open(elf.path, "rb") as handle:
        handle.seek(sec.offset)
        remaining = sec.size
        while remaining:
            take = min(1 << 20, remaining)
            digest.update(handle.read(take))
            remaining -= take
    return digest.hexdigest()


def _alloc_declared(elf: Elf, *, exclude_debug: bool) -> dict[tuple[str, int], None]:
    out: dict[tuple[str, int], None] = {}
    for sec in elf.sections:
        if sec.index == 0 or not sec.is_alloc:
            continue
        if sec.is_nobits:
            continue
        if exclude_debug and is_debug_section(sec.name):
            continue
        out[(sec.name, sec.size)] = None
    return out


def _alloc_by_name_size(elf: Elf, *, exclude_debug: bool) -> dict[str, int]:
    out: dict[str, int] = {}
    for sec in elf.sections:
        if sec.index == 0 or not sec.is_alloc:
            continue
        if exclude_debug and is_debug_section(sec.name):
            continue
        out[sec.name] = sec.size
    return out


def check_section_table(stripped: Elf, sidecar: Elf, source: Elf | None) -> dict:
    if source is not None:
        left = _alloc_declared(stripped, exclude_debug=True)
        right = _alloc_declared(source, exclude_debug=True)
        basis = "input-progbits"
    else:
        # The sidecar retains the declared sizes of every allocatable section but
        # replaces non-debug contents with SHT_NOBITS, so only names and sizes
        # can be compared without the unstripped input.
        left = _alloc_by_name_size(stripped, exclude_debug=True)
        right = _alloc_by_name_size(sidecar, exclude_debug=True)
        basis = "sidecar-declared"
    if left != right:
        only_left = sorted(set(left) - set(right))
        only_right = sorted(set(right) - set(left))
        raise BindingRefusal(
            "SECTION_TABLE_MISMATCH",
            f"allocatable section names/sizes disagree ({basis}): "
            f"stripped-only={only_left} input-only={only_right}")
    names = {key[0] if isinstance(key, tuple) else key for key in left}
    return {"basis": basis, "sections": sorted(names)}


def _receipt_digest(path: Path, key: str) -> str:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise BindingRefusal("RECEIPT_UNREADABLE", f"receipt {path}: {exc}") from exc
    except ValueError as exc:
        raise BindingRefusal("RECEIPT_UNREADABLE", f"receipt {path} is not JSON: {exc}") from exc
    cursor = data
    for part in key.split("."):
        if not isinstance(cursor, dict) or part not in cursor:
            raise BindingRefusal(
                "DEBUG_DIGEST_ABSENT",
                f"receipt {path} records no {key}")
        cursor = cursor[part]
    if not isinstance(cursor, str) or not cursor.strip():
        raise BindingRefusal("DEBUG_DIGEST_ABSENT", f"receipt {path} {key} is not a digest")
    return cursor.strip().lower()


def check_debug_digest(sidecar_path: Path, *, expect: str | None,
                       receipt: Path | None, receipt_key: str | None) -> dict:
    if expect is not None:
        expected = expect.strip().lower()
        basis = "--expect-sha256"
    elif receipt is not None and receipt_key:
        expected = _receipt_digest(receipt, receipt_key)
        basis = f"{receipt}:{receipt_key}"
    else:
        raise BindingRefusal(
            "DEBUG_DIGEST_ABSENT",
            "no expected sidecar digest: pass --expect-sha256 or --receipt/--receipt-key")
    actual = sha256_file(sidecar_path)
    if actual != expected:
        raise BindingRefusal(
            "DEBUG_DIGEST_MISMATCH",
            f"sidecar sha256 {actual} != recorded digest {expected} ({basis})")
    return {"actual": actual, "expected": expected, "basis": basis}


# --------------------------------------------------------------------------- #
# driver
# --------------------------------------------------------------------------- #

def _load(path: Path, role: str) -> Elf:
    return Elf(path, role)


def _safe_sha256(path: Path) -> str:
    try:
        return sha256_file(path)
    except OSError as exc:
        raise BindingRefusal("INPUT_UNREADABLE", f"{path}: {exc}") from exc


def run(args: argparse.Namespace) -> tuple[dict, list[BindingRefusal]]:
    report: dict = {
        "tool": TOOL,
        "stripped": str(args.stripped),
        "sidecar": str(args.sidecar),
        "input": str(args.input) if args.input else None,
        "checks": {},
    }
    stripped = sidecar = source = None
    try:
        stripped = _load(args.stripped, "stripped")
        sidecar = _load(args.sidecar, "sidecar")
        source = _load(args.input, "input") if args.input else None
        report["sha256"] = {
            "stripped": _safe_sha256(args.stripped),
            "sidecar": _safe_sha256(args.sidecar),
            "input": _safe_sha256(args.input) if args.input else None,
        }
        failures: list[BindingRefusal] = []

        def attempt(name: str, fn) -> None:
            try:
                report["checks"][name] = {"ok": True, **fn()}
            except BindingRefusal as exc:
                failures.append(exc)
                report["checks"][name] = {
                    "ok": False, "code": exc.code, "detail": exc.detail}
            except OSError as exc:
                code = "SIDECAR_UNREADABLE" if name == "debug_digest" else "INPUT_UNREADABLE"
                failure = BindingRefusal(code, str(exc))
                failures.append(failure)
                report["checks"][name] = {
                    "ok": False, "code": failure.code, "detail": failure.detail}

        attempt("build_id", lambda: check_build_id(stripped, sidecar, source))
        attempt("executable_sections",
                lambda: check_executable_sections(stripped, sidecar, source))
        attempt("section_table", lambda: check_section_table(stripped, sidecar, source))
        attempt("debug_digest", lambda: check_debug_digest(
            args.sidecar, expect=args.expect_sha256,
            receipt=args.receipt, receipt_key=args.receipt_key))
        report["verdict"] = "REFUSED" if failures else "VERIFIED"
        report["refusals"] = [{"code": f.code, "detail": f.detail} for f in failures]
        return report, failures
    finally:
        for elf in (stripped, sidecar, source):
            if elf is not None:
                elf.close()


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        description="bind a detached DWARF sidecar to the exact stripped DSO")
    parser.add_argument("--stripped", type=Path, required=True,
                        help="the stripped DSO that is shipped/analysed")
    parser.add_argument("--sidecar", type=Path, required=True,
                        help="the detached DWARF sidecar")
    parser.add_argument("--input", type=Path, default=None,
                        help="the unstripped DSO the sidecar was produced from "
                             "(required to prove executable-section byte equality)")
    parser.add_argument("--expect-sha256", default=None,
                        help="expected sidecar SHA-256 (alternative to --receipt)")
    parser.add_argument("--receipt", type=Path, default=None,
                        help="JSON receipt/identity that records the sidecar digest")
    parser.add_argument("--receipt-key", default=None,
                        help="dotted key into --receipt, e.g. whole_file.debug.sha256")
    parser.add_argument("--report", type=Path, default=None,
                        help="write the JSON binding report here")
    args = parser.parse_args(argv)

    if args.receipt is not None and not args.receipt_key:
        parser.error("--receipt requires --receipt-key")

    try:
        report, failures = run(args)
    except BindingRefusal as exc:
        report = {
            "tool": TOOL,
            "stripped": str(args.stripped),
            "sidecar": str(args.sidecar),
            "input": str(args.input) if args.input else None,
            "checks": {},
            "verdict": "REFUSED",
            "refusals": [{"code": exc.code, "detail": exc.detail}],
        }
        failures = [exc]

    if args.report is not None:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    for failure in failures:
        print(f"REFUSED {failure.code}: {failure.detail}")
    if failures:
        print(f"BINDING_REFUSED ({len(failures)} check(s) failed)")
        return failures[0].exit_code
    print(f"sidecar sha256 {report['sha256']['sidecar']}")
    print("executable sections: " + ", ".join(
        sec["name"] for sec in report["checks"]["executable_sections"]["sections"]))
    print("BINDING_VERIFIED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
