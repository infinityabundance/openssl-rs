#!/usr/bin/env python3
"""FRC-10: resolve the P-256 signing kernels to instruction extents.

This is *extent resolution*, not refinement: it names address ranges in a
particular candidate build and the DWARF inlining chain that attributes them.
It says nothing about what the bytes mean.  Every number is read from the
artefacts; a target the DWARF does not describe is reported as such, never
guessed.

Inputs are the retained FRC-4 canonical candidate:

    court/frc4/mech01fix/candidate/libcrypto.so.3         (unstripped, 44ed26db)
    court/frc4/mech01fix/candidate/libcrypto.so.3.debug   (detached DWARF, c39aeb18)

Both digests are verified before anything is read, so an extent can never be
reported against the wrong bytes.

The DWARF reader is readelf, because its `.debug_info` dump carries the DIE
*level*, which is what reconstructs the inlining chain (llvm-dwarfdump's flat
form does not).  Range lists come from `.debug_ranges` and are joined by offset.
Instruction counts come from objdump over the resolved ranges.
"""
from __future__ import annotations

import hashlib
import json
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
DSO = ROOT / "court/frc4/mech01fix/candidate/libcrypto.so.3"
DWARF = ROOT / "court/frc4/mech01fix/candidate/libcrypto.so.3.debug"
OUT = ROOT / "evidence/frc/FRC10-EXTENTS.json"
SCRATCH = ROOT / "court/frc10"  # on disk; the dumps are ~0.5 GB

DSO_SHA256 = "44ed26db2737f0b5d04ee9878e0a5f39b2b83dd8d65c26be7821ba5e12f00941"
DWARF_SHA256 = "c39aeb18dbde3bcb97c1da63983d815aef21d7890227ff22c3a1d80888954113"
BUILD_ID = "7678ec50919585f93226e7dc43ed7bef680d5672"
SOURCE_COMMIT = "eea6f81071cf2a1c3d2176c0c2cdd77a54c10117"

# Compilation-unit DIE offsets in .debug_info that carry the signing path.
# 0x01187650 = openssl_rs cgu.15 (p256.rs, p256/fixed_base.rs, smpl.rs)
# 0x0093990a = openssl_rs cgu.08 (bn/arith.rs; the only mont_n0 caller)
CU_DIES = {0x01187650, 0x0093990A}

# name/linkage fragments that identify each target.  Linkage names are exact;
# ordinary names are matched as DW_AT_name equality to avoid `invert` matching
# the many other inverses in the crate.
TARGETS: dict[str, dict] = {
    "mont_n0": {
        "kind": "function",
        "names": {"mont_n0"},
        "linkage": "5arith7mont_n0",
        "source": {"file": "src/bn/arith.rs", "decl_line": 1592},
        "note": "FRC-1 kernel; -m^-1 mod 2^64 by six Newton rounds",
    },
    "P256Scalar::invert": {
        "kind": "function",
        "names": {"invert"},
        "linkage": "NtB5_10P256Scalar6invert",
        "source": {"file": "src/ec/p256.rs", "decl_line": 1473},
        "note": "Fermat inverse s -> s^(q-2) over the order domain",
    },
    "mont_reduce_into": {
        "kind": "function",
        "names": {"mont_reduce_into"},
        "linkage": "p25616mont_reduce_into",
        "source": {"file": "src/ec/p256.rs", "decl_line": 724},
        "note": "Montgomery reduction over the guarded nine-limb accumulator",
    },
    "P256Scalar::mul": {
        "kind": "function",
        "names": {"mul"},
        "linkage": "NtB5_10P256Scalar3mul",
        "source": {"file": "src/ec/p256.rs", "decl_line": 1422},
        "note": "mont_mul: wide_mul_into + mont_reduce_into; carries the scalar kernel",
    },
    "stage_private_scalar": {
        "kind": "function",
        "names": {"stage_private_scalar"},
        "linkage": "fixed_base20stage_private_scalar",
        "source": {"file": "src/ec/p256/fixed_base.rs", "decl_line": 998},
        "note": "four fixed-offset reads of the fixed-width private scalar",
    },
    "adopts_scalar": {
        "kind": "function",
        "names": {"adopts_scalar"},
        "linkage": "fixed_base13adopts_scalar",
        "source": {"file": "src/ec/p256/fixed_base.rs", "decl_line": 885},
        "note": "admission predicate: stage_private_scalar(..).is_some()",
    },
    "sign_adopted": {
        "kind": "function",
        "names": {"sign_adopted"},
        "linkage": "fixed_base12sign_adopted",
        "source": {"file": "src/ec/p256/fixed_base.rs", "decl_line": 1658},
        "note": "s = k^-1 (m + r d) over adopted operands, then publication",
    },
    "try_sign_scalar_typed": {
        "kind": "function",
        "names": {"try_sign_scalar_typed"},
        "linkage": "fixed_base21try_sign_scalar_typed",
        "source": {"file": "src/ec/p256/fixed_base.rs", "decl_line": 1613},
        "note": "fully typed signing entry (r and k^-1 already P256Scalar)",
    },
    "declassify_coordinate": {
        "kind": "function",
        "names": {"declassify_coordinate"},
        "linkage": "smpl21declassify_coordinate",
        "source": {"file": "src/ec/smpl.rs", "decl_line": 2693},
        "note": "candidate publication boundary: store_coordinate(dst, src.as_limbs())",
    },
    "store_coordinate": {
        "kind": "function",
        "names": {"store_coordinate"},
        "linkage": "smpl16store_coordinate",
        "source": {"file": "src/ec/smpl.rs", "decl_line": 2663},
        "note": "candidate writer: clear, extend_from_slice, normalise_branchless, neg = 0; "
                "installs a value-derived length",
    },
}

# The fixed-width writer the task names is *not* in this candidate's source: it
# was added later.  Recorded as an absence, never resolved to a neighbouring
# function.
ABSENT_FROM_CANDIDATE = {
    "declassify_coordinate_fixed": {
        "linkage": "smpl26declassify_coordinate_fixed",
        "working_tree": {"file": "src/ec/smpl.rs", "decl_line": 2742},
    },
    "store_coordinate_fixed": {
        "linkage": "smpl22store_coordinate_fixed",
        "working_tree": {"file": "src/ec/smpl.rs", "decl_line": 2719},
    },
}

# Manually identified region of the Newton body inside its only production
# caller.  The boundary came from reading the disassembly; the counts below are
# measured by objdump over that region, not copied.  It is explicitly NOT a
# DWARF extent.
MONT_N0_OBSERVED_REGION = (0x39F076, 0x39F0E1)

DIE_RE = re.compile(r"^\s*<(\d+)><([0-9a-f]+)>:\s+Abbrev Number:\s+\d+(?:\s+\((DW_TAG_\w+)\))?")
ATTR_RE = re.compile(r"^\s*<[0-9a-f]+>\s+(DW_AT_\w+)\s*:\s*(.*)$")
CU_RE = re.compile(r"^\s*Compilation Unit @ offset (0x[0-9a-f]+|\d+):")
RANGE_RE = re.compile(r"^\s+([0-9a-f]{8}) ([0-9a-f]{16}) ([0-9a-f]{16})")
RANGE_END_RE = re.compile(r"^\s+([0-9a-f]{8}) <End of list>")

KEEP_ATTRS = {
    "DW_AT_name", "DW_AT_linkage_name", "DW_AT_low_pc", "DW_AT_high_pc",
    "DW_AT_ranges", "DW_AT_abstract_origin", "DW_AT_specification",
    "DW_AT_decl_file", "DW_AT_decl_line", "DW_AT_call_file", "DW_AT_call_line",
    "DW_AT_call_column", "DW_AT_inline", "DW_AT_declaration", "DW_AT_external",
}


def sha256(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def readelf(*args: str, subject: pathlib.Path) -> str:
    return subprocess.run(["readelf", *args, str(subject)], capture_output=True,
                          text=True, check=True).stdout


def readelf_to_file(args: list[str], subject: pathlib.Path, dest: pathlib.Path) -> None:
    """Stream a large readelf dump straight to disk, never through a Python str."""
    with dest.open("w", encoding="utf-8", errors="replace") as fh:
        subprocess.run(["readelf", *args, str(subject)], stdout=fh,
                       stderr=subprocess.DEVNULL, check=True)


def parse_ranges(path: pathlib.Path) -> dict[int, list[list[int]]]:
    """`.debug_ranges` offset -> [(start, end), ...]. No base-selection entries
    occur in this artefact; they are reported if they ever do."""
    out: dict[int, list[list[int]]] = {}
    cur: int | None = None
    with path.open(encoding="utf-8", errors="replace") as fh:
        for line in fh:
            m = RANGE_RE.match(line)
            if m:
                cur = int(m.group(1), 16)
                start, end = int(m.group(2), 16), int(m.group(3), 16)
                out.setdefault(cur, []).append([start, end])
                continue
            if RANGE_END_RE.match(line):
                cur = None
                continue
            if "base address" in line:
                raise SystemExit(f"unexpected base-address range entry: {line!r}")
    return out


def string_value(raw: str) -> str:
    """Strip readelf's `(indirect string, offset: 0x…): ` rendering."""
    v = raw.strip()
    if v.startswith("(") and "): " in v:
        return v.rsplit("): ", 1)[1]
    return v


def die_name(die: dict) -> str:
    return (string_value(die["attrs"].get("DW_AT_name", ""))
            or string_value(die["attrs"].get("DW_AT_linkage_name", "")))


def find_target_cus(path: pathlib.Path) -> set[int]:
    """CU DIE offsets that declare any target, by linkage fragment or name.

    A Rust crate's monomorphised inline instances can reference an abstract
    subprogram in a different compilation unit, so the set cannot be a constant.
    """
    frags = [spec["linkage"] for spec in TARGETS.values()]
    frags += [spec["linkage"] for spec in ABSENT_FROM_CANDIDATE.values()]
    found: set[int] = set()
    cur_cu = None
    with path.open(encoding="utf-8", errors="replace") as fh:
        for line in fh:
            m = DIE_RE.match(line)
            if m:
                if int(m.group(1)) == 0:
                    cur_cu = int(m.group(2), 16)
                continue
            a = ATTR_RE.match(line)
            if not a or cur_cu is None:
                continue
            key, val = a.group(1), a.group(2)
            # Linkage only: a bare DW_AT_name of `mul` or `invert` occurs in many
            # CUs and would retain most of the section for no evidence.
            if key == "DW_AT_linkage_name" and any(f in val for f in frags):
                found.add(cur_cu)
    return found


def parse_info(path: pathlib.Path, cu_set: set[int]) -> dict[int, dict]:
    dies: dict[int, dict] = {}
    stack: dict[int, int] = {}
    retain = False
    cur: dict | None = None
    with path.open(encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if CU_RE.match(line):
                retain = False
                cur = None
                continue

            m = DIE_RE.match(line)
            if m:
                level, off, tag = int(m.group(1)), int(m.group(2), 16), m.group(3)
                if level == 0:
                    retain = off in cu_set
                if not retain or tag is None:
                    cur = None
                    continue
                parent = stack.get(level - 1)
                die = {"offset": off, "level": level, "tag": tag, "attrs": {},
                       "parent": parent if parent in dies else None}
                dies[off] = die
                stack[level] = off
                cur = die
                continue
            a = ATTR_RE.match(line)
            if a and cur is not None and a.group(1) in KEEP_ATTRS:
                key = a.group(1)
                val = a.group(2).strip()
                if key in ("DW_AT_name", "DW_AT_linkage_name"):
                    val = string_value(val)
                cur["attrs"][key] = val
    return dies


def attr_int(raw: str) -> int | None:
    if not raw:
        return None
    m = re.search(r"(0x[0-9a-f]+|\d+)", raw)
    if not m:
        return None
    v = m.group(1)
    return int(v, 16) if v.startswith("0x") else int(v)


def die_ranges(die: dict, ranges: dict[int, list[list[int]]]) -> list[list[int]]:
    lo = attr_int(die["attrs"].get("DW_AT_low_pc", ""))
    if lo is not None:
        hi = attr_int(die["attrs"].get("DW_AT_high_pc", ""))
        if hi is None:
            return []
        # DWARF4 in this build uses an address high_pc (constant-form is rare and
        # would be far below the low_pc); guard by comparing magnitudes.
        if hi <= lo:
            hi = lo + hi
        return [[lo, hi]]
    r = attr_int(die["attrs"].get("DW_AT_ranges", ""))
    if r is not None:
        return ranges.get(r, [])
    return []


def resolve_name(die: dict, dies: dict[int, dict]) -> str | None:
    seen: set[int] = set()
    node: dict | None = die
    while node is not None and node["offset"] not in seen:
        seen.add(node["offset"])
        nm = die_name(node)
        if nm:
            return nm
        nxt = None
        for key in ("DW_AT_abstract_origin", "DW_AT_specification"):
            raw = node["attrs"].get(key)
            off = attr_int(raw) if raw else None
            if off is not None and off in dies:
                nxt = dies[off]
                break
        node = nxt
    return None


def enclosing_chain(die: dict, dies: dict[int, dict]) -> list[dict]:
    chain = []
    p = die.get("parent")
    while p is not None:
        node = dies.get(p)
        if node is None:
            break
        if node["tag"] in ("DW_TAG_subprogram", "DW_TAG_inlined_subroutine"):
            chain.append({
                "tag": node["tag"],
                "name": resolve_name(node, dies) or "",
                "offset": hex(node["offset"]),
            })
        p = node.get("parent")
    return chain


def objdump_instructions(lo: int, hi: int) -> list[tuple[int, int]]:
    """[(address, length)] for each instruction in [lo, hi).  The raw byte
    column is what gives the instruction length, so it must not be suppressed."""
    out = subprocess.run(
        ["objdump", "-d", f"--start-address={lo}", f"--stop-address={hi}",
         str(DSO)],
        capture_output=True, text=True, check=True).stdout
    return parse_objdump(out)


INST_RE = re.compile(r"^\s+([0-9a-f]+):\t((?:[0-9a-f]{2} )+)\s*(.*)$")


def addr2line_frames(addr: int) -> list[dict]:
    """Independent inlining chain for `addr` from addr2line (-f -i)."""
    out = subprocess.run(["addr2line", "-e", str(DSO), "-f", "-i", hex(addr)],
                         capture_output=True, text=True, check=True).stdout.splitlines()
    frames = []
    for i in range(0, len(out) - 1, 2):
        fn = out[i].strip()
        loc = out[i + 1].strip()
        file, _, line = loc.rpartition(":")
        frames.append({"function": fn, "file": file, "line": int(line) if line.isdigit() else line})
    return frames


def parse_objdump(out: str) -> list[tuple[int, int, str]]:
    insns = []
    for line in out.splitlines():
        m = INST_RE.match(line)
        if not m:
            continue
        addr = int(m.group(1), 16)
        length = len(m.group(2).split())
        text = m.group(3).strip()
        mnemonics = text.split()[0] if text else ""
        insns.append((addr, length, mnemonics))
    return insns


def addr2line_lines(addrs: list[int]) -> list[str]:
    out = subprocess.run(["addr2line", "-e", str(DSO), "-f"] + [hex(a) for a in addrs],
                         capture_output=True, text=True, check=True).stdout.splitlines()
    return [out[2 * i + 1].strip() if 2 * i + 1 < len(out) else "?"
            for i in range(len(addrs))]


def bytes_in(ranges: list[list[int]], insns: list[tuple[int, int, str]]) -> tuple[int, int]:
    total = 0
    count = 0
    for lo, hi in ranges:
        for addr, length, _ in insns:
            if lo <= addr < hi:
                total += length
                count += 1
    return total, count


def main() -> int:
    for path, want in ((DSO, DSO_SHA256), (DWARF, DWARF_SHA256)):
        if not path.exists():
            raise SystemExit(f"missing artefact: {path}")
        got = sha256(path)
        if got != want:
            raise SystemExit(f"digest mismatch for {path}: {got} != {want}")

    SCRATCH.mkdir(parents=True, exist_ok=True)
    info_path = SCRATCH / "dwarf-info.txt"
    ranges_path = SCRATCH / "dwarf-ranges.txt"
    readelf_to_file(["--debug-dump=info"], DWARF, info_path)
    readelf_to_file(["--debug-dump=Ranges"], DWARF, ranges_path)

    ranges = parse_ranges(ranges_path)
    cu_set = set(CU_DIES) | find_target_cus(info_path)
    result_cu_set = sorted(cu_set)
    dies = parse_info(info_path, cu_set)

    def match_target(die: dict, spec: dict) -> bool:
        # Linkage is the discriminator when the DIE carries one: the crate has
        # several functions called `invert` and several `*_coordinate*`.
        ln = die["attrs"].get("DW_AT_linkage_name", "")
        if ln:
            return spec["linkage"] in ln
        return die["attrs"].get("DW_AT_name", "") in spec["names"]

    def origin(die: dict) -> dict | None:
        raw = die["attrs"].get("DW_AT_abstract_origin")
        off = attr_int(raw) if raw else None
        return dies.get(off) if off is not None else None

    def specification(die: dict) -> dict | None:
        raw = die["attrs"].get("DW_AT_specification")
        off = attr_int(raw) if raw else None
        return dies.get(off) if off is not None else None

    target_dies: dict[str, list[dict]] = {k: [] for k in TARGETS}
    for die in dies.values():
        if die["tag"] == "DW_TAG_subprogram":
            src = die if (die["attrs"].get("DW_AT_linkage_name")
                          or die["attrs"].get("DW_AT_name")) else specification(die)
            if src is None:
                continue
            for name, spec in TARGETS.items():
                if match_target(src, spec):
                    target_dies[name].append(die)
        elif die["tag"] == "DW_TAG_inlined_subroutine":
            src = origin(die)
            if src is None:
                continue
            spec2 = specification(src) or src
            for name, spec in TARGETS.items():
                if match_target(spec2, spec):
                    target_dies[name].append(die)

    # Symbols from the DSO (authoritative for out-of-line extents).
    nm = subprocess.run(["nm", "-S", "--defined-only", str(DSO)],
                        capture_output=True, text=True, check=True).stdout
    symbols = []
    for line in nm.splitlines():
        parts = line.split()
        if len(parts) == 4:
            symbols.append({"addr": int(parts[0], 16), "size": int(parts[1], 16),
                            "type": parts[2], "name": parts[3]})

    result: dict = {
        "schema": "openssl-rs.frc10.extents/v1",
        "purpose": (
            "name the instruction extents of the P-256 signing kernels in the "
            "retained FRC-4 canonical candidate, and the DWARF inlining chain "
            "that attributes them. Extent resolution is not refinement."),
        "candidate": {
            "dso": {"path": str(DSO.relative_to(ROOT)), "sha256": DSO_SHA256,
                    "build_id": BUILD_ID, "size": DSO.stat().st_size},
            "dwarf": {"path": str(DWARF.relative_to(ROOT)), "sha256": DWARF_SHA256,
                      "size": DWARF.stat().st_size},
            "source_commit": SOURCE_COMMIT,
            "dwarf_version": 4,
            "dwarf_producer": "clang LLVM (rustc version 1.98.1 (48a229cea 2026-09-01))",
            "source_note": (
                "every decl_line in this record is a line in the candidate source "
                "commit eea6f810, not in the staging working tree; the two differ, "
                "e.g. sign_adopted is at 1658 there and 1642 at HEAD"),
        },
        "method": (
            "readelf --debug-dump=info (DIE levels) joined to "
            "--debug-dump=Ranges by list offset; instruction counts from objdump "
            "over the resolved ranges; out-of-line extents cross-checked against "
            "the ELF symbol table"),
        "tools": {
            "readelf": readelf("--version", subject=DWARF).splitlines()[0],
            "objdump": subprocess.run(["objdump", "--version"], capture_output=True,
                                      text=True).stdout.splitlines()[0],
            "nm": subprocess.run(["nm", "--version"], capture_output=True,
                                 text=True).stdout.splitlines()[0],
            "python": sys.version.split()[0],
        },
        "dwarf_scope": {
            "compilation_units_dumped": sorted(hex(c) for c in result_cu_set),
            "compilation_units_expected": sorted(hex(c) for c in CU_DIES),
            "retained_die_count": len(dies),
            "inlined_subroutine_dies_retained": sum(
                1 for d in dies.values() if d["tag"] == "DW_TAG_inlined_subroutine"),
            "note": (
                "the two expected CUs plus every CU that declares a target by linkage "
                "or name are parsed. Inline DIEs ARE present in this debug=2 build "
                "(tens of thousands in cgu.15 alone), so a target with no DIE is a "
                "real absence, not an artefact of -gline-tables-only. "
                "contained_inlined_subroutines is PARTIAL: an inline DIE whose "
                "abstract origin lives in a CU outside the retained set is counted "
                "under <unresolved>; addr2line_entry is the independent chain."),
        },
        "targets": {},
    }

    for name, spec in TARGETS.items():
        tdies = target_dies[name]
        abstract = [d for d in tdies if d["tag"] == "DW_TAG_subprogram"
                    and "DW_AT_low_pc" not in d["attrs"]]
        concrete = [d for d in tdies if d["tag"] == "DW_TAG_subprogram"
                    and "DW_AT_low_pc" in d["attrs"]]
        inline = [d for d in tdies if d["tag"] == "DW_TAG_inlined_subroutine"]

        # Out-of-line symbol(s) with this linkage fragment.
        syms = [s for s in symbols if spec["linkage"] in s["name"]]

        # Inlined descendants of each out-of-line instance: what the extent
        # actually contains, aggregated by callee name.
        def contained(d: dict) -> list[dict]:
            agg: dict[str, dict] = {}
            for other in dies.values():
                if other["tag"] != "DW_TAG_inlined_subroutine":
                    continue
                p = other.get("parent")
                hit = False
                while p is not None:
                    if p == d["offset"]:
                        hit = True
                        break
                    p = dies[p].get("parent") if p in dies else None
                if not hit:
                    continue
                nm = resolve_name(other, dies) or "<unresolved>"
                rs2 = die_ranges(other, ranges)
                e = agg.setdefault(nm, {"name": nm, "ranges": 0, "bytes": 0})
                e["ranges"] += len(rs2)
                e["bytes"] += sum(b - a for a, b in rs2)
            return sorted(agg.values(), key=lambda e: (-e["bytes"], e["name"]))

        instances = []
        for d in concrete:
            rs = die_ranges(d, ranges)
            insns = objdump_instructions(rs[0][0], rs[0][1]) if rs else []
            inst_bytes, inst_count = bytes_in(rs, insns)
            instances.append({
                "kind": "out_of_line",
                "die": hex(d["offset"]),
                "ranges": [[hex(a), hex(b)] for a, b in rs],
                "bytes": sum(b - a for a, b in rs),
                "instruction_bytes": inst_bytes,
                "instructions": inst_count,
                "symbol": next(
                    ({"name": s["name"], "addr": hex(s["addr"]), "size": hex(s["size"])}
                     for s in syms if rs and s["addr"] == rs[0][0]), None) if rs else None,
                "addr2line_entry": addr2line_frames(rs[0][0]) if rs else [],
                "contained_inlined_subroutines": contained(d),
            })

        for d in inline:
            rs = die_ranges(d, ranges)
            chain = enclosing_chain(d, dies)
            inst_bytes = 0
            inst_count = 0
            if rs:
                lo = min(a for a, _ in rs)
                hi = max(b for _, b in rs)
                insns = objdump_instructions(lo, hi)
                inst_bytes, inst_count = bytes_in(rs, insns)
            instances.append({
                "kind": "inlined",
                "die": hex(d["offset"]),
                "ranges": [[hex(a), hex(b)] for a, b in rs],
                "bytes": sum(b - a for a, b in rs),
                "instruction_bytes": inst_bytes,
                "instructions": inst_count,
                "call_site": {
                    "file_index": attr_int(d["attrs"].get("DW_AT_call_file", "")),
                    "line": attr_int(d["attrs"].get("DW_AT_call_line", "")),
                    "column": attr_int(d["attrs"].get("DW_AT_call_column", "")),
                },
                "addr2line_entry": addr2line_frames(rs[0][0]) if rs else [],
                "enclosing_function": chain[0]["name"] if chain else None,
                "inlining_chain": chain,
            })

        combined = sum(i["bytes"] for i in instances)
        if instances:
            resolution = "RESOLVED"
        elif abstract:
            resolution = "ABSTRACT_ONLY_NO_CODE_LOCATED"
        else:
            resolution = "NO_DWARF_RECORD"

        result["targets"][name] = {
            "source": spec["source"],
            "note": spec["note"],
            "abstract_dies": [hex(d["offset"]) for d in abstract],
            "resolve": resolution,
            "abstract_subprogram_count": len(abstract),
            "out_of_line_count": len(concrete),
            "inlined_instance_count": len(inline),
            "instances": instances,
            "combined_bytes": combined,
            "symbols": [{"name": s["name"], "addr": hex(s["addr"]), "size": hex(s["size"])}
                        for s in syms],
        }

    # Absence must be established over the whole DWARF, not only the retained
    # CUs, and independently of DWARF (symbols, raw bytes).
    def count_grep(needle: str, path: pathlib.Path) -> int:
        r = subprocess.run(["grep", "-a", "-c", "-F", needle, str(path)],
                           capture_output=True, text=True)
        return int(r.stdout.strip() or 0) if r.returncode in (0, 1) else -1

    absence = {}
    checks = dict(TARGETS)
    for name, spec in ABSENT_FROM_CANDIDATE.items():
        checks[name] = {"linkage": spec["linkage"], "names": {name}}
    for name, spec in checks.items():
        frag = spec["linkage"]
        absence[name] = {
            "dwarf_linkage_occurrences_whole_debug_info": count_grep(frag, info_path),
            "dwarf_name_occurrences_whole_debug_info": count_grep(name, info_path),
            "dso_symbols_matching": [s["name"] for s in symbols if frag in s["name"]],
            "dso_raw_byte_occurrences": count_grep(frag, DSO),
        }
    result["absence_checks"] = {
        "note": (
            "occurrence counts over the complete .debug_info dump (all 899 CUs) and "
            "over the DSO bytes; a zero here is the evidence that a target has no "
            "DWARF record at all rather than that the retained-CU filter missed it"),
        "targets": absence,
    }

    result["fixed_width_publication"] = {
        "finding": "NOT_PRESENT_IN_CANDIDATE",
        "candidate_source_commit": SOURCE_COMMIT,
        "candidate_source_has_fixed_writer": False,
        "candidate_dwarf_records": 0,
        "candidate_symbols": [],
        "candidate_bytes": "none",
        "candidate_publication_path": {
            "sign_adopted_calls": "declassify_coordinate (fixed_base.rs:1676 in eea6f810)",
            "writer": "store_coordinate (smpl.rs:2663), which calls normalise_branchless",
            "consequence": (
                "the shipped candidate installs a value-derived length on the "
                "published s; the fixed-width writer the task names exists only in "
                "the working tree, introduced by 15c4551e on 2026-11-30 (a descendant "
                "of eea6f810), and has no built bytes to bind"),
        },
        "working_tree_present": True,
    }

    lo, hi = MONT_N0_OBSERVED_REGION
    ins = objdump_instructions(lo, hi)
    mnem = {}
    for _, _, mn in ins:
        mnem[mn] = mnem.get(mn, 0) + 1
    locs = addr2line_lines([a for a, _, _ in ins])
    attributed = sorted({loc.split("/")[-1] for loc in locs})
    result["mont_n0_observation"] = {
        "kind": "DISASSEMBLY_OBSERVATION_NOT_A_DWARF_EXTENT",
        "enclosing_function": "mod_exp_core_consttime_staged",
        "enclosing_symbol": "_RNvNtNtCs1uDuBDmqPpp_10openssl_rs2bn5arith29mod_exp_core_consttime_staged",
        "region": [hex(lo), hex(hi)],
        "bytes": hi - lo,
        "instructions": len(ins),
        "mnemonic_counts": mnem,
        "line_attribution_distinct": attributed,
        "attributed_to_mont_n0_body": any("arith.rs:15" in a or "arith.rs:16" in a
                                         for a in attributed),
        "boundary_method": (
            "the six-round Newton body was identified by reading the disassembly; "
            "the instruction counts are measured over that region by objdump. No "
            "DWARF DIE and no source line names mont_n0 anywhere in this candidate, "
            "so the region is not compiler-attributed"),
    }

    mul = result["targets"]["P256Scalar::mul"]
    mol = [i for i in mul["instances"] if i["kind"] == "out_of_line"]
    if mol:
        mlo, mhi = int(mol[0]["ranges"][0][0], 16), int(mol[0]["ranges"][0][1], 16)
        mins = objdump_instructions(mlo, mhi)
        mraw = subprocess.run(
            ["objdump", "-d", f"--start-address={mlo}", f"--stop-address={mhi}",
             str(DSO)], capture_output=True, text=True, check=True).stdout
        transfers = [ln.strip() for ln in mraw.splitlines()
                     if re.search(r"\b(call|jmp)\b", ln)]
        mentions_reduce = sum(1 for ln in mraw.splitlines() if "589520" in ln)
        mlocs = addr2line_lines([a for a, _, _ in mins])
        mlines = sorted({loc.split("/")[-1] for loc in mlocs})
        def line_no(s: str) -> int | None:
            tail = s.rsplit(":", 1)[-1]
            return int(tail) if tail.isdigit() else None

        reduce_lines = [ln for ln in mlines
                        if (n := line_no(ln)) is not None and 724 <= n <= 760]
        # Callers and references from the machine code. DWARF gives no call-site
        # attribute for an out-of-line callee, so this is the only witness for the
        # edges into these extents.
        full = SCRATCH / "full-disasm.txt"
        if not full.exists():
            with full.open("w", encoding="utf-8", errors="replace") as fh:
                subprocess.run(["objdump", "-d", str(DSO)], stdout=fh,
                               check=True, stderr=subprocess.DEVNULL)
        wanted = {}
        for tname, t in result["targets"].items():
            for inst in t["instances"]:
                if inst["kind"] == "out_of_line" and inst["ranges"]:
                    wanted[tname] = int(inst["ranges"][0][0], 16)
        hdr = re.compile(r"^([0-9a-f]+) <(.+)>:")
        direct = re.compile(
            r"^\s+([0-9a-f]+):\t(?:[0-9a-f]{2} )+\s*call\s+([0-9a-f]+)\b")
        tail = re.compile(
            r"^\s+([0-9a-f]+):\t(?:[0-9a-f]{2} )+\s*jmp\s+([0-9a-f]+)\b")
        ref = re.compile(r"^\s+([0-9a-f]+):")
        caller_edges = {k: [] for k in wanted}
        tail_edges = {k: [] for k in wanted}
        references = {k: [] for k in wanted}
        cur = None
        with full.open(encoding="utf-8", errors="replace") as fh:
            for line in fh:
                m = hdr.match(line)
                if m:
                    cur = m.group(2)
                    continue
                d = direct.match(line)
                if d:
                    tgt = int(d.group(2), 16)
                    for name, addr in wanted.items():
                        if tgt == addr:
                            caller_edges[name].append({
                                "call_site": hex(int(d.group(1), 16)), "caller": cur})
                    continue
                t = tail.match(line)
                if t:
                    tgt = int(t.group(2), 16)
                    for name, addr in wanted.items():
                        if tgt == addr:
                            tail_edges[name].append({
                                "site": hex(int(t.group(1), 16)), "caller": cur})
                    continue
                if "#" in line:
                    a = ref.match(line)
                    if not a:
                        continue
                    for name, addr in wanted.items():
                        if ("%x" % addr) in line.split("#", 1)[1]:
                            references[name].append({
                                "at": hex(int(a.group(1), 16)),
                                "caller": cur,
                                "text": line.split("#", 1)[0].strip()[-40:],
                                "kind": "indirect_or_address_reference",
                            })
        result["callers_from_disassembly"] = {
            "method": "scan of objdump -d over the whole DSO; direct `call <addr>` edges "
                      "and `# <addr>` comment references. This is machine-code evidence, "
                      "not a DWARF call-site attribute",
            "direct_calls": caller_edges,
            "tail_call_jumps": tail_edges,
            "address_references": references,
            "limits": "direct calls only are classified as edges; an address reference is "
                      "reported as a reference, not asserted to be a call",
        }

        result["mont_reduce_into_inline_copy"] = {
            "carrier": "P256Scalar::mul",
            "carrier_ranges": mol[0]["ranges"],
            "carrier_bytes": mol[0]["bytes"],
            "carrier_instructions": mol[0]["instructions"],
            "transfers": transfers,
            "references_to_mont_reduce_into": mentions_reduce,
            "distinct_source_lines": mlines,
            "lines_in_mont_reduce_into_decl_range": reduce_lines,
            "argument": (
                "P256Scalar::mul's source is `wide_mul_into(acc, a, b); "
                "mont_reduce_into(out, &mut acc.0, MODULUS, N0, 1)`. Its extent "
                "contains no reference to mont_reduce_into and no call to it, so the "
                "reduction's body can only be inlined code inside this extent. DWARF "
                "records no inlined_subroutine for mont_reduce_into anywhere, so that "
                "copy is present but not compiler-attributed at any finer granularity "
                "than mont_mul's own line 799"),
            "attribution_limit": (
                "the single transfer in the carrier is a `call *…(%rip)` through the "
                "GOT slot at 0x8f2e28 (the same runtime helper other functions call), "
                "not a call to mont_reduce_into"),
            "classification": "DISASSEMBLY_STRUCTURE_ARGUMENT_NOT_A_DWARF_EXTENT",
        }

    result["reachability"] = {
        "mont_n0": {
            "classification": "ARGUED_NOT_MECHANICALLY_CHECKED",
            "claim": "not reachable from P-256 ECDSA signing in this candidate",
            "source_evidence": [
                "P-256/NIST method table sets field_inv = ossl_ec_GFp_simple_field_inv "
                "(src/ec/nist.rs) and field_inverse_mod_ord = None",
                "ec_field_inverse_mod_ord takes the P-256 fast path try_inverse_order "
                "(src/ec/lib.rs) before any bn_mod_exp_mont_fixed_top call",
                "ossl_ec_GFp_simple_field_inv uses BN_priv_rand_range + field_mul + "
                "BN_mod_inverse, and BN_mod_inverse uses limbs::mod_inverse (not modexp)",
                "the scalar/field kernels use the Mont kernel with compile-time D::N0, "
                "not mont_n0(md[0])",
            ],
            "residual": (
                "a non-admitted group or a caller that reaches bn_mod_exp_mont_fixed_top "
                "directly would still execute mod_exp_core_consttime_staged; the "
                "argument bounds the P-256 signing path, it does not remove the function"),
        },
    }

    result["links"] = [
        {
            "id": "L1",
            "from": "algebraic lemma: m0 * (-m0^-1) == 2^64-1 (mod 2^64) for odd m0",
            "to": "Rust expression `mont_n0`",
            "classification": "MECHANICALLY_CHECKED",
            "basis": "FRC-1: Kani 0.68.0 + CBMC 6.11.0, base and five step instances "
                     "SUCCESS, mutant FAILED; over extracted source text, not the pinned build",
            "would_close": "nothing further at source level; the artefact link is L2",
            "feasible_here": True,
        },
        {
            "id": "L2",
            "from": "Rust expression `mont_n0`",
            "to": "machine instructions",
            "classification": "UNKNOWN",
            "basis": "FRC-1 records the artefact link NOT_RUN. In this candidate there is "
                     "no DWARF DIE, no symbol, no source line; a 107-byte region "
                     "(0x39f076..0x39f0e1) inside mod_exp_core_consttime_staged matches "
                     "6 Newton rounds by pattern only (12 imul, 5 sub, 1 add). Also: "
                     "mont_n0 is not on the P-256 signing path at all (see reachability)",
            "would_close": "emit LLVM IR from the same source and flags and use the "
                           "per-instruction !dbg inlined-at chain; or translation "
                           "validation of that region against the source kernel",
            "feasible_here": "partly: an LLVM-IR build is feasible in the court but was "
                             "not run; translation validation needs an unadmitted tool",
        },
        {
            "id": "L3",
            "from": "ECDSA / P-256 scalar-field lemma: s = k^-1 (m + r d) mod n",
            "to": "Rust sequence in `sign_adopted` (mul, add, mul, to_canonical)",
            "classification": "ARGUED",
            "basis": "docs/P-256-SPEC.md states the equation independently; "
                     "forensics/tools/p256_ecdsa_model.py is an independent model with "
                     "9 controls, but no differential against the crate has run. No "
                     "machine-checked proof of the sequence",
            "would_close": "a Kani proof of sign_adopted's scalar arithmetic against the "
                           "modular equation, or a hax/Lean extraction of the kernel",
            "feasible_here": "Kani 0.68.0 is admitted for source-level BMC; the fixed "
                             "4-limb bounds make a bounded proof plausible, not attempted",
        },
        {
            "id": "L4",
            "from": "Rust `sign_adopted`",
            "to": "machine instructions [0x5b1130,0x5b1f34)",
            "classification": "ARGUED",
            "basis": "DWARF concrete DW_TAG_subprogram (decl 1658) plus inline DIEs for "
                     "its callees, cross-checked by addr2line; that is the compiler's "
                     "attribution, which is evidence of provenance, not of semantics",
            "would_close": "translation validation from IR to machine code, or a "
                           "verified compiler for this kernel",
            "feasible_here": False,
        },
        {
            "id": "L5",
            "from": "Montgomery REDC lemma over four limbs (result < 2m / < 3m)",
            "to": "Rust `mont_reduce_into`",
            "classification": "UNKNOWN",
            "basis": "no campaign proof exists; FRC-1 covers mont_n0 only. The bounded "
                     "loops (4, 9, subtractions in {1,2}) and the mask_barrier discipline "
                     "are argued in comments, not proved",
            "would_close": "a Kani/CBMC proof of the reduction over all 4-limb inputs and "
                           "both subtractions values, with a mutation control",
            "feasible_here": "yes in principle: constant loop bounds, no allocation; Kani "
                             "0.68.0 admitted at source level. Not attempted here",
        },
        {
            "id": "L6",
            "from": "Rust `mont_reduce_into`",
            "to": "machine instructions",
            "classification": "UNKNOWN",
            "basis": "one out-of-line copy is DWARF-resolved at [0x589520,0x58995e), but "
                     "the copy executed by signing (inside P256Scalar::mul) is inlined "
                     "with no inlined_subroutine DIE; the out-of-line call is indirect "
                     "(call *%r12 at 0x57ea1d) with no DWARF call-site attribute",
            "would_close": "LLVM-IR !dbg attribution for the inlined copies, and a "
                           "translation-validation of the reduction body",
            "feasible_here": "partly (IR attribution feasible; semantic proof needs a "
                             "tool not admitted)",
        },
        {
            "id": "L7",
            "from": "Fermat lemma: a^(q-2) == a^-1 (mod q) and a^(p-2) for the field",
            "to": "Rust `P256Scalar::invert` square-and-multiply over ORDER_MINUS_2",
            "classification": "ARGUED",
            "basis": "standard lemma, public constant exponent; no machine-checked proof "
                     "in the campaign",
            "would_close": "a Kani proof that the 256-step schedule computes a^(q-2), or "
                           "a symbolic check of the exponent constant",
            "feasible_here": "yes in principle (fixed 256 iterations); not attempted",
        },
        {
            "id": "L8",
            "from": "Rust `P256Scalar::invert`",
            "to": "machine instructions [0x583a50,0x583fca)",
            "classification": "ARGUED",
            "basis": "DWARF concrete subprogram (decl 1473) with sqr inlined; the products "
                     "are calls to P256Scalar::mul, so the exponentiation is not a single "
                     "extent",
            "would_close": "same as L4",
            "feasible_here": False,
        },
        {
            "id": "L9",
            "from": "fixed-width ingress contract (four fixed offsets, no value index)",
            "to": "Rust `stage_private_scalar` / `adopts_scalar`",
            "classification": "ARGUED",
            "basis": "source-level invariant and the recorded residual (selected address "
                     "depends on the presence mask); the instruction-level claim is the "
                     "extra one this task adds. Observed: every instance reads only the "
                     "constant offsets 0x0/0x8/0x10/0x18 (vectorised to two 16-byte "
                     "movups in the four instances that materialise the value; four "
                     "scalar movs feeding ct_ge in adopts_scalar), guarded only by the "
                     "neg and len==4 class checks; no scaled-index addressing mode",
            "would_close": "a leakage experiment on the exact bytes (FRC-3 ctgrind/keyclass) "
                           "for the address-pattern residual; the static claim is what is "
                           "established here",
            "feasible_here": "static observation done; ctgrind already exists at this "
                             "candidate but was not rerun for this record",
        },
        {
            "id": "L10",
            "from": "Rust `try_sign_scalar_typed`",
            "to": "machine instructions [0x5b5200,0x5b5a6a)",
            "classification": "ARGUED",
            "basis": "DWARF concrete subprogram (decl 1613); calls sign_adopted directly "
                     "(0x5b54c4); import_scalar/import_private_scalar inlined",
            "would_close": "same as L4",
            "feasible_here": False,
        },
        {
            "id": "L11",
            "from": "Rust fixed-width publication `declassify_coordinate_fixed`",
            "to": "machine instructions",
            "classification": "UNKNOWN",
            "basis": "the function is absent from candidate source eea6f810 and from the "
                     "candidate bytes; it was introduced by 15c4551e after the candidate. "
                     "The candidate publishes through declassify_coordinate/store_coordinate, "
                     "which installs a value-derived length (normalise_branchless)",
            "would_close": "a candidate build from a commit that contains the fixed writer, "
                           "then the same extent resolution",
            "feasible_here": "yes but it is a new candidate (FRC-4 freeze), out of scope "
                             "for this analysis",
        },
    ]

    OUT.write_text(json.dumps(result, indent=1) + "\n", encoding="utf-8")
    print(f"wrote {OUT.relative_to(ROOT)}")
    for name, t in result["targets"].items():
        print(f"{name:32s} {t['resolve']:26s} ool={t['out_of_line_count']} "
              f"inl={t['inlined_instance_count']} bytes={t['combined_bytes']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
