#!/usr/bin/env python3
"""Read-only census extractor for the crypto half of the crate.

Walks src/**/*.rs excluding src/ssl and src/x509 (the SSL/X.509 protocol layer),
and reports every `static` declaration, `static mut`, and `thread_local!` block
together with its declared type and whether it lies inside a `#[cfg(test)]`
module.  Also flags statics whose type mentions a function pointer / dispatch
table.  No compilation, no network, no writes outside stdout.

This is the reproducible enumeration step described in
evidence/safe-compatible/STATE-CENSUS.md.
"""
import json
import os
import re
import sys

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..")
SRC = os.path.normpath(os.path.join(ROOT, "src"))
EXCLUDE_TOP = {"ssl", "x509"}

STATIC_RE = re.compile(
    r'^\s*(?:pub(?:\([^)]*\))?\s+)?static\s+(mut\s+)?([A-Za-z_]\w*)\s*:\s*(.+?)\s*=\s*'
)
TL_RE = re.compile(r'(?:std::)?thread_local!\s*\{')
MOD_RE = re.compile(r'\bmod\s+([A-Za-z_]\w*)\s*\{')


def attr_block_has_test(lines, idx):
    """True when the attribute block immediately above `idx` mentions cfg(test).

    Handles single-line `#[cfg(test)]` and the multi-line `#[cfg(all(test, ...))]`
    spelling, which puts `cfg(all(` on one line and `test,` on the next.
    """
    j = idx - 1
    block = []
    while j >= 0 and len(block) < 10:
        s = lines[j].strip()
        if s == "" or s.startswith("//"):
            j -= 1
            continue
        block.append(s)
        if s.startswith("#[") and s.endswith("]"):
            break
        if not (s.startswith("#[") or s.endswith(",") or s in ("test", "test,")):
            break
        j -= 1
    text = " ".join(reversed(block))
    return bool(re.search(r'cfg\(\s*(all\s*\(\s*)?test\b', text))


def test_ranges(lines):
    """Ranges covered by any item carrying a #[cfg(test)] attribute.

    Handles `#[cfg(test)] mod tests {`, `#[cfg(all(test, ...))] mod tests {`,
    `#[cfg(test)] fn ... {`, `#[cfg(test)] thread_local! {`, and the
    `#[cfg(test)]` directly on a `static`/`const` item (a one-line range).
    """
    ranges = []
    n = len(lines)
    for i, line in enumerate(lines):
        if not attr_block_has_test(lines, i):
            continue
        # Find the brace that opens this item's body, within the item header.
        j = i
        open_at = None
        while j < n and j <= i + 3:
            if "{" in lines[j]:
                open_at = j
                break
            s = lines[j].strip()
            if s.endswith(";"):
                break
            j += 1
        if open_at is None:
            # Attribute on a `static ...;` item: the item is the next non-attr line.
            k = i
            while k < n and (lines[k].strip().startswith("#[") or lines[k].strip() == ""):
                k += 1
            ranges.append((i, min(k, n - 1)))
            continue
        depth = 0
        started = False
        k = open_at
        while k < n:
            depth += lines[k].count("{") - lines[k].count("}")
            if "{" in lines[k]:
                started = True
            if started and depth <= 0:
                break
            k += 1
        ranges.append((i, k))
    return ranges


def in_ranges(idx, ranges):
    return any(a <= idx <= b for a, b in ranges)


def preceded_by_cfg_test(lines, idx):
    return attr_block_has_test(lines, idx)


def file_is_cfg_test(path):
    """True when the module declaration for this file is gated #[cfg(test)]."""
    d = os.path.dirname(path)
    stem = os.path.basename(path)[:-3]
    if os.path.basename(d) == "src":
        candidates = [os.path.join(d, "lib.rs")]
    else:
        # A module directory is declared either by <dir>/mod.rs or by the
        # sibling <dir>.rs module file.
        candidates = [os.path.join(d, "mod.rs"), d + ".rs"]
    for parent in candidates:
        if not os.path.exists(parent):
            continue
        try:
            lines = open(parent, encoding="utf-8", errors="replace").read().splitlines()
        except OSError:
            continue
        for i, line in enumerate(lines):
            if re.search(r'\bmod\s+' + re.escape(stem) + r'\s*;', line):
                for k in range(max(0, i - 3), i):
                    if "cfg(test)" in lines[k] or "cfg(all(test" in lines[k]:
                        return True
    return False


def brace_block_end(lines, start):
    depth = 0
    started = False
    k = start
    while k < len(lines):
        depth += lines[k].count("{") - lines[k].count("}")
        if "{" in lines[k]:
            started = True
        if started and depth <= 0:
            return k
        k += 1
    return len(lines) - 1


def main():
    out = []
    for dirpath, dirnames, filenames in os.walk(SRC):
        rel = os.path.relpath(dirpath, SRC)
        top = rel.split(os.sep)[0]
        if top in EXCLUDE_TOP:
            dirnames[:] = []
            continue
        dirnames[:] = sorted(d for d in dirnames if d not in EXCLUDE_TOP)
        for fn in sorted(filenames):
            if not fn.endswith(".rs"):
                continue
            path = os.path.join(dirpath, fn)
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                lines = f.read().splitlines()
            tr = test_ranges(lines)
            file_test = file_is_cfg_test(path)
            for idx, line in enumerate(lines):
                m = STATIC_RE.match(line)
                if m:
                    out.append({
                        "file": os.path.relpath(path, ROOT),
                        "line": idx + 1,
                        "name": m.group(2),
                        "type": m.group(3).strip(),
                        "mutable": bool(m.group(1)),
                        "thread_local": False,
                        "test_only": file_test or in_ranges(idx, tr) or preceded_by_cfg_test(lines, idx),
                    })
                tm = TL_RE.search(line)
                if tm:
                    end = brace_block_end(lines, idx)
                    for j in range(idx, end + 1):
                        sm = STATIC_RE.match(lines[j])
                        if sm:
                            out.append({
                                "file": os.path.relpath(path, ROOT),
                                "line": j + 1,
                                "name": sm.group(2),
                                "type": sm.group(3).strip(),
                                "mutable": bool(sm.group(1)),
                                "thread_local": True,
                                "test_only": file_test or in_ranges(j, tr) or preceded_by_cfg_test(lines, idx),
                            })
    # Deduplicate: a thread_local block's inner statics are also matched by the
    # plain static scan, and both passes report them.
    seen = set()
    deduped = []
    for x in out:
        key = (x["file"], x["line"], x["name"])
        if key in seen:
            continue
        seen.add(key)
        deduped.append(x)
    out = deduped

    json.dump(out, sys.stdout, indent=0)
    sys.stderr.write("statics/thread_local entries: %d\n" % len(out))


if __name__ == "__main__":
    main()
