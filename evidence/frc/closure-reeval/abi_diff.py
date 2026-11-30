#!/usr/bin/env python3
"""Compare the ABI surface of two DSOs plus the source-level #[repr(C)] set.

Usage: abi_diff.py <shipped.so> <candidate.so> <shipped_commit> <candidate_commit>
"""
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]


def dyn_syms(path):
    out = subprocess.run(["readelf", "-W", "--dyn-syms", str(path)],
                         capture_output=True, text=True, check=True).stdout
    rows = {}
    for line in out.splitlines():
        m = re.match(r"\s*\d+:\s+([0-9a-f]+)\s+(\d+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(.*)$", line)
        if not m:
            continue
        value, size, typ, bind, vis, ndx, name = m.groups()
        if not name or ndx == "UND":
            continue
        rows[name.strip()] = {
            "value": int(value, 16), "size": int(size),
            "type": typ, "bind": bind, "vis": vis, "ndx": ndx,
        }
    return rows


def defined_versions(path):
    out = subprocess.run(["readelf", "-W", "-V", str(path)],
                         capture_output=True, text=True, check=True).stdout
    names = []
    for line in out.splitlines():
        m = re.match(r"\s+Name: (\S+)", line)
        if m:
            names.append(m.group(1))
    return sorted(set(names))


def git(commit, path):
    return subprocess.run(["git", "-C", str(ROOT), "show", f"{commit}:{path}"],
                          capture_output=True, text=True, check=True).stdout


def source_files(commit):
    out = subprocess.run(["git", "-C", str(ROOT), "ls-tree", "-r", "--name-only",
                          commit, "--", "src"],
                         capture_output=True, text=True, check=True).stdout
    return [p for p in out.splitlines() if p.endswith(".rs")]


def strip_comments(text):
    out = []
    for line in text.splitlines():
        # remove // comments, keeping strings untouched is not needed: repr(C)
        # fields do not contain URLs in this crate's layout definitions.
        idx = line.find("//")
        if idx >= 0:
            line = line[:idx]
        out.append(line)
    return "\n".join(out)


def match_brace(text, start):
    depth = 0
    i = start
    while i < len(text):
        ch = text[i]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return len(text)


def repr_c_items(commit):
    items = {}
    for path in source_files(commit):
        text = git(commit, path)
        lines = text.splitlines(keepends=True)
        offsets = []
        pos = 0
        for line in lines:
            offsets.append(pos)
            pos += len(line)
        for i, line in enumerate(lines):
            if not re.search(r"#\[repr\(C(?:,[^]]*)?\)\]", line):
                continue
            # find the item start after this attribute
            j = i + 1
            start = offsets[j] if j < len(lines) else pos
            while j < len(lines) and not re.match(
                    r"\s*(?:pub(?:\([^)]*\))?\s+)?(?:unsafe\s+)?(?:struct|enum|union)\b",
                    lines[j]):
                if lines[j].strip().startswith("#["):
                    j += 1
                    continue
                j += 1
                if j < len(lines):
                    start = offsets[j]
            if j >= len(lines):
                continue
            name_m = re.search(r"(?:struct|enum|union)\s+([A-Za-z_][A-Za-z0-9_]*)", lines[j])
            if not name_m:
                continue
            name = name_m.group(1)
            brace = text.find("{", start)
            semi = text.find(";", start)
            if brace < 0 or (0 <= semi < brace):
                body = text[start:semi + 1]
            else:
                body = text[start:match_brace(text, brace)]
            body = strip_comments(body)
            body = re.sub(r"\s+", " ", body).strip()
            items[(path, name)] = body
    return items


def main():
    shipped, candidate, shipped_commit, candidate_commit = sys.argv[1:5]
    a, b = dyn_syms(shipped), dyn_syms(candidate)
    removed = sorted(set(a) - set(b))
    added = sorted(set(b) - set(a))
    changed = []
    for name in sorted(set(a) & set(b)):
        da, db = a[name], b[name]
        diffs = {k: (da[k], db[k]) for k in ("size", "type", "bind", "vis") if da[k] != db[k]}
        if diffs:
            changed.append((name, diffs))
    print(f"defined dynamic symbols: shipped={len(a)} candidate={len(b)}")
    print(f"removed={len(removed)} added={len(added)} changed={len(changed)}")
    for name in removed:
        print(f"REMOVED {name} {a[name]}")
    for name in added:
        print(f"ADDED {name} {b[name]}")
    for name, diffs in changed:
        print(f"CHANGED {name} {diffs}")
    va, vb = defined_versions(shipped), defined_versions(candidate)
    print(f"version-definitions identical: {va == vb} shipped={va} candidate={vb}")

    import sig_diff

    sa = sig_diff.signatures(shipped_commit)
    sb = sig_diff.signatures(candidate_commit)
    print(f"extern C signatures: shipped={len(sa)} candidate={len(sb)} "
          f"changed={sum(1 for n in set(sa) & set(sb) if sa[n] != sb[n])}")

    ra, rb = repr_c_items(shipped_commit), repr_c_items(candidate_commit)
    print(f"\n#[repr(C)] items: shipped={len(ra)} candidate={len(rb)}")
    only_a = sorted(set(ra) - set(rb))
    only_b = sorted(set(rb) - set(ra))
    body_changed = [(k, ra[k], rb[k]) for k in sorted(set(ra) & set(rb)) if ra[k] != rb[k]]
    print(f"removed={len(only_a)} added={len(only_b)} body-changed={len(body_changed)}")
    for k in only_a:
        print(f"REPRC-REMOVED {k[0]}::{k[1]}")
    for k in only_b:
        print(f"REPRC-ADDED {k[0]}::{k[1]}")
    for k, old, new in body_changed:
        print(f"REPRC-CHANGED {k[0]}::{k[1]}")
        print(f"  old: {old}")
        print(f"  new: {new}")

    import hashlib

    def sha(p):
        return hashlib.sha256(Path(p).read_bytes()).hexdigest()

    def build_id(p):
        out = subprocess.run(["readelf", "-n", p], capture_output=True, text=True).stdout
        m = re.search(r"Build ID:\s*([0-9a-f]+)", out)
        return m.group(1) if m else None

    record = {
        "schema": "openssl-rs.frc.consumer-closure-reeval.abi-diff/v1",
        "shipped": {"path": str(shipped), "sha256": sha(shipped), "build_id": build_id(shipped),
                     "source_commit": shipped_commit},
        "candidate": {"path": str(candidate), "sha256": sha(candidate), "build_id": build_id(candidate),
                       "source_commit": candidate_commit},
        "dynamic_symbols": {
            "shipped_defined": len(a), "candidate_defined": len(b),
            "added": added, "removed": removed,
            "size_changed_count": len(changed),
            "size_changed": {name: {"old": diffs["size"][0], "new": diffs["size"][1]}
                             for name, diffs in changed if "size" in diffs},
            "non_size_changes": {name: diffs for name, diffs in changed
                                 if any(k != "size" for k in diffs)},
        },
        "version_suffixes_identical": va == vb,
        "extern_c_signatures": {"shipped": len(sa), "candidate": len(sb),
                                "changed": [n for n in sorted(set(sa) & set(sb)) if sa[n] != sb[n]]},
        "repr_c": {"shipped": len(ra), "candidate": len(rb),
                   "removed": [f"{k[0]}::{k[1]}" for k in only_a],
                   "added": [f"{k[0]}::{k[1]}" for k in only_b],
                   "body_changed": [{"path": k[0], "item": k[1], "old": old, "new": new}
                                    for k, old, new in body_changed]},
        "limits": [
            "arity is not encoded in ELF; the signature comparison is source-level at the two commits",
            "the shipped DSO carries no DWARF for crate types, so a binary struct-layout comparison is not possible",
        ],
        "tools": {
            "objdump": "GNU objdump (GNU Binutils) 2.47",
            "nm": "GNU nm (GNU Binutils) 2.47",
            "readelf": "GNU readelf (GNU Binutils) 2.47",
            "python": sys.version.split()[0],
        },
    }
    out_dir = ROOT / "evidence/frc/closure-reeval"
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "ABI-DIFF.json").write_text(json.dumps(record, indent=1, sort_keys=True) + "\n")
    print(f"\nwrote {out_dir / 'ABI-DIFF.json'}")


if __name__ == "__main__":
    main()
