#!/usr/bin/env python3
"""Enumerate the retained KEYCLASS-2ec587d7 raw store with sha256 and size.

usage: make_raw_manifest.py RAW_ROOT OUT_JSON SOURCE_ROOT

The root is sha256 over the concatenated "path\\0sha256\\n" for entries sorted
by path, the same construction frc_package.py uses, so a reader can recompute
it from the manifest alone. Symlinks (the campaign-only analysis view) are not
raw samples and are skipped.
"""
import hashlib
import json
import pathlib
import sys


def category(rel: str) -> str:
    name = rel.rsplit("/", 1)[-1]
    if name.endswith(".csv.gz"):
        return "raw-csv"
    if name.endswith(".annotate.txt"):
        return "callgrind-annotate"
    if name.endswith(".bench.log"):
        return "callgrind-log"
    if ".data" in name:
        return "callgrind-raw"
    if name.endswith(".log"):
        return "run-log"
    return "index"


def main(argv):
    raw_root = pathlib.Path(argv[1])
    out_json = pathlib.Path(argv[2])
    source_root = argv[3] if len(argv) > 3 else "evidence/frc3/dso/keyclass-2ec587d7"

    entries = []
    for path in sorted(raw_root.rglob("*")):
        if path.is_symlink() or not path.is_file():
            continue
        rel = path.relative_to(raw_root).as_posix()
        data = path.read_bytes()
        entries.append({
            "path": rel,
            "category": category(rel),
            "size": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
        })

    per_category = {}
    for e in entries:
        c = per_category.setdefault(e["category"], {"files": 0, "bytes": 0})
        c["files"] += 1
        c["bytes"] += e["size"]

    h = hashlib.sha256()
    for e in sorted(entries, key=lambda x: x["path"]):
        h.update(e["path"].encode())
        h.update(b"\0")
        h.update(e["sha256"].encode())
        h.update(b"\n")

    doc = {
        "schema": "openssl-rs.keyclass-2ec587d7-raw-manifest/v1",
        "source_root": source_root,
        "raw_root": "court/frc3/keyclass-2ec587d7-raw",
        "note": (
            "Every raw sample, per-run log, callgrind raw part/annotation and "
            "index for this experiment. Paths are relative to source_root and "
            "raw_root. Root = sha256 over concatenated 'path\\0sha256\\n' for "
            "entries sorted by path. Symlinks are skipped."
        ),
        "file_count": len(entries),
        "total_bytes": sum(e["size"] for e in entries),
        "per_category": per_category,
        "root": h.hexdigest(),
        "entries": entries,
    }
    out_json.write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")
    print(f"files={len(entries)} bytes={doc['total_bytes']} root={doc['root']}")


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
