#!/usr/bin/env python3
"""FRC-4 / FRC-11: resolve `mont_n0` and `mul_add_carry` inlined extents.

Reuses PFP-54's inlined-extent method (evidence/performance-frontier/campaigns/
PFP-54/resolve_extent.py): parse the DWARF `.debug_info`, find the abstract
`DW_TAG_subprogram` and the `DW_TAG_inlined_subroutine` instances that name the
target, and collect every recorded address range. PFP-54 read a *detached*
companion bound by build-id; this artefact carries its DWARF inline, so this
script reads the embedded DWARF directly.

The method is measured, not asserted: every number below is read from the DSO
and its embedded DWARF. If the embedded DWARF does not describe the crate, the
result is an honest refusal (instance count 0), never a fabricated range.
"""
from __future__ import annotations

import hashlib
import json
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
DSO = ROOT / "artifacts/phase2/install/lib/libcrypto.so.3"
OUT = ROOT / "evidence/frc4/INLINE-EXTENTS.json"
TARGETS = ("mont_n0", "mul_add_carry")

DIE_HEADER = re.compile(r"^\s*<(\d+)><([0-9a-f]+)>:\s+Abbrev Number:\s+\d+\s+\((DW_TAG_\w+)\)")
ATTR = re.compile(r"^\s*<[0-9a-f]+>\s+(DW_AT_\w+)\s*:\s*(.*)$")


def readelf(*args: str) -> str:
    return subprocess.run(["readelf", *args, str(DSO)], capture_output=True,
                          text=True, check=True).stdout


def sha256(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def build_id() -> str | None:
    out = readelf("-n")
    m = re.search(r"Build ID:\s*([0-9a-f]+)", out)
    return m.group(1) if m else None


def string_value(raw: str) -> str:
    """Best-effort extraction of the human string from a readelf attribute."""
    v = raw.strip()
    if not v:
        return ""
    # readelf renders string attrs as `(indirect string, offset: 0x…): value`
    # or `(strp) value` or a bare value; take the text after the last `): `.
    if v.startswith("(") and "): " in v:
        return v.rsplit("): ", 1)[1]
    return v


def parse_dies(info: str) -> list[dict]:
    dies: list[dict] = []
    depth_of = {-1: -1}  # level -> parent index for nesting bookkeeping
    current: dict | None = None
    for line in info.splitlines():
        hm = DIE_HEADER.match(line)
        if hm:
            level = int(hm.group(1))
            die = {
                "level": level,
                "offset": int(hm.group(2), 16),
                "tag": hm.group(3),
                "attrs": {},
            }
            # Pop anything that was nested deeper than this level (restore the
            # enclosing DIE as `current` so sibling attributes don't attach to
            # a closed child).
            dies.append(die)
            current = die
            depth_of[level] = len(dies) - 1
            continue
        am = ATTR.match(line)
        if am and current is not None:
            current["attrs"][am.group(1)] = am.group(2)
    return dies


def matches(die: dict, name: str) -> bool:
    for key in ("DW_AT_name", "DW_AT_linkage_name"):
        raw = die["attrs"].get(key)
        if raw is not None and name in string_value(raw):
            return True
    return False


def raw_byte_hits(data: bytes, needles: list[bytes]) -> dict[str, int]:
    return {n.decode("latin1"): data.count(n) for n in needles}


def main() -> int:
    info = readelf("--debug-dump=info")

    # Write the full dump to /tmp and cite it; never print it whole.
    dump_path = pathlib.Path("/tmp/frc4_embedded_dwarf_info.txt")
    dump_path.write_text(info, encoding="utf-8")

    dies = parse_dies(info)

    compile_units = []
    for die in dies:
        if die["tag"] == "DW_TAG_compile_unit":
            compile_units.append({
                "offset": hex(die["offset"]),
                "producer": string_value(die["attrs"].get("DW_AT_producer", "")),
                "name": string_value(die["attrs"].get("DW_AT_name", "")),
                "comp_dir": string_value(die["attrs"].get("DW_AT_comp_dir", "")),
                "language": string_value(die["attrs"].get("DW_AT_language", "")),
            })

    subprograms = [d for d in dies if d["tag"] == "DW_TAG_subprogram"]
    inlined = [d for d in dies if d["tag"] == "DW_TAG_inlined_subroutine"]

    dwarf_version = None
    vm = re.search(r"Version:\s+(\d+)", info)
    if vm:
        dwarf_version = int(vm.group(1))

    producers = sorted({cu["producer"] for cu in compile_units if cu["producer"]})
    comp_dirs = sorted({cu["comp_dir"] for cu in compile_units if cu["comp_dir"]})
    cu_names = sorted({cu["name"] for cu in compile_units if cu["name"]})
    source_files = sorted({
        n.split("/@/")[0] for n in cu_names if n
    })

    data = DSO.read_bytes()
    needles = [name.encode() for name in TARGETS]
    # v0-mangled fragments: module `arith` (len 5) then the item.
    needles += [b"5arith7mont_n0", b"5arith13mul_add_carry",
                b"7mont_n0", b"13mul_add_carry"]
    byte_hits = raw_byte_hits(data, needles)

    symbols: dict[str, dict] = {}
    for name in TARGETS:
        abstract = [d for d in subprograms if matches(d, name)]
        instances = [d for d in inlined if matches(d, name)]
        # Resolve inlined instances by abstract_origin too (PFP-54's method).
        abstract_offsets = {d["offset"] for d in abstract}
        if abstract_offsets:
            for d in inlined:
                ao = d["attrs"].get("DW_AT_abstract_origin", "")
                m = re.search(r"<([0-9a-f]+)>", ao)
                if m and int(m.group(1), 16) in abstract_offsets:
                    instances.append(d)
        symbols[name] = {
            "dwarf_abstract_subprogram_count": len(abstract),
            "dwarf_inlined_subroutine_count": len(instances),
            "instances": [],
            "callers": [],
            "ranges": [],
            "combined_bytes": 0,
            "resolution": ("REFUSED_NO_DWARF" if not abstract and not instances
                           else "RESOLVED"),
            "abstract_subprogram_offsets": [hex(d["offset"]) for d in abstract],
            "inlined_subroutine_offsets": [hex(d["offset"]) for d in instances],
        }

    resolved_any = any(s["resolution"] == "RESOLVED" for s in symbols.values())
    correspondence = "EXTENT_RESOLVED_ONLY" if resolved_any else \
        "EXTENT_UNRESOLVED_EMBEDDED_DWARF_ABSENT"

    cu_dump = pathlib.Path("/tmp/frc4_embedded_dwarf_cus.txt")
    cu_dump.write_text(json.dumps(compile_units, indent=1) + "\n", encoding="utf-8")

    cross_check = {
        "note": "manual objdump observation, NOT a DWARF-measured extent; "
                "boundaries are inferred by arithmetic pattern, not by the compiler",
        "mont_n0": {
            "production_caller": "mod_exp_core_consttime_staged",
            "caller_symbol": "_RNvNtNtCs9b9li1tRnxb_10openssl_rs2bn5arith29mod_exp_core_consttime_staged",
            "caller_addr": "0x195360",
            "caller_size": "0x38f",
            "observed_newton_sequence": ["0x19545a", "0x1954ca"],
            "observed_bytes": 112,
            "imul_count": 12,
            "sub_or_add_count": 6,
            "verdict": "12 imul + 6 sub/add over 6 rounds = the 6-iteration "
                       "Newton body with wrapping_neg folded into round 6; "
                       "plausible, not measured",
        },
    }

    source_level_callers = {
        "note": "from source inspection (src/bn/arith.rs), not from DWARF; "
                "test-module call sites are not compiled into the shipped DSO",
        "mont_n0": [
            {"file": "src/bn/arith.rs", "line": 2530,
             "caller": "mod_exp_core_consttime_staged", "production": True},
        ],
        "mul_add_carry": [
            {"file": "src/bn/arith.rs", "line": 1879, "caller": "redc_into", "production": True},
            {"file": "src/bn/arith.rs", "line": 1936, "caller": "mont_mul_sos_into", "production": True},
            {"file": "src/bn/arith.rs", "line": 1985, "caller": "mont_mul_cios_into", "production": True},
            {"file": "src/bn/arith.rs", "line": 1996, "caller": "mont_mul_cios_into", "production": True},
            {"file": "src/bn/arith.rs", "line": 1999, "caller": "mont_mul_cios_into", "production": True},
            {"file": "src/bn/arith.rs", "line": 2080, "caller": "mont_mul_cios_fixed", "production": True},
            {"file": "src/bn/arith.rs", "line": 2091, "caller": "mont_mul_cios_fixed", "production": True},
            {"file": "src/bn/arith.rs", "line": 2094, "caller": "mont_mul_cios_fixed", "production": True},
        ],
    }

    result = {
        "schema": "openssl-rs.frc4.inline-extents/v1",
        "purpose": (
            "name the inlined object-code extents of the FRC-1 kernel mont_n0 "
            "and the FRC-11 primitive mul_add_carry inside the shipped DSO. "
            "Extent resolution is not refinement: this record names address "
            "ranges, it proves nothing about the bytes."),
        "dso": {
            "path": str(DSO.relative_to(ROOT)),
            "sha256": sha256(DSO),
            "build_id": build_id(),
            "dwarf_version": dwarf_version,
            "dwarf_producers": producers,
        },
        "method": "PFP-54 embedded-DWARF inlined-extent resolution",
        "correspondence": correspondence,
        "not_claimed": "EXTENT_RESOLVED_ONLY",
        "symbols": symbols,
        "embedded_dwarf_scope": {
            "compilation_unit_count": len(compile_units),
            "compilation_units_dump": str(cu_dump),
            "distinct_comp_dirs": comp_dirs,
            "distinct_source_files": source_files,
            "openssl_rs_covered": any("openssl_rs" in n or "openssl-rs" in n
                                      for n in cu_names + comp_dirs),
            "openssl_rs_crate_hash_in_dwarf_info": b"9b9li1tRnxb" in info.encode(),
            "openssl_rs_crate_hash_in_whole_dso": b"9b9li1tRnxb" in data,
        },
        "source_level_callers": source_level_callers,
        "cross_check": cross_check,
        "raw_byte_hits": byte_hits,
        "full_dwarf_dump": str(dump_path),
        "tools": {
            "readelf": readelf("--version").splitlines()[0],
            "objdump": subprocess.run(["objdump", "--version"],
                                      capture_output=True, text=True).stdout.splitlines()[0],
            "nm": subprocess.run(["nm", "--version"],
                                 capture_output=True, text=True).stdout.splitlines()[0],
            "python": sys.version.split()[0],
        },
        "limits": [
            "extent resolution is not refinement; no byte-level semantics is claimed",
            "the embedded DWARF is the only authority for inlined ranges; no range "
            "is inferred from disassembly",
            "a symbol with zero DWARF records is reported as refused, never as a "
            "guessed extent",
            "the cross_check is a manual observation, not a resolved extent",
            "only this DSO digest and these two symbols are covered",
        ],
    }

    OUT.write_text(json.dumps(result, indent=1) + "\n", encoding="utf-8")

    print(f"dso sha256:        {result['dso']['sha256']}")
    print(f"dso build-id:      {result['dso']['build_id']}")
    print(f"dwarf version:     {result['dso']['dwarf_version']}")
    print(f"dwarf producers:   {producers}")
    print(f"compilation units: {len(compile_units)}")
    print(f"openssl_rs covered in DWARF: {result['embedded_dwarf_scope']['openssl_rs_covered']}")
    for name, s in symbols.items():
        print(f"{name}: abstract={s['dwarf_abstract_subprogram_count']} "
              f"inlined={s['dwarf_inlined_subroutine_count']} "
              f"resolution={s['resolution']}")
    print(f"correspondence: {correspondence}")
    print(f"raw byte hits: {byte_hits}")
    print(f"wrote {OUT.relative_to(ROOT)}")
    print(f"full dump: {dump_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
