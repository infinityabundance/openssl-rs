#!/usr/bin/env python3
"""Compare extern \"C\" function signatures and no_mangle/export_name items
between two source commits."""
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]


def git(commit, path):
    return subprocess.run(["git", "-C", str(ROOT), "show", f"{commit}:{path}"],
                          capture_output=True, text=True, check=True).stdout


def files(commit):
    out = subprocess.run(["git", "-C", str(ROOT), "ls-tree", "-r", "--name-only",
                          commit, "--", "src"],
                         capture_output=True, text=True, check=True).stdout
    return [p for p in out.splitlines() if p.endswith(".rs")]


def norm(s):
    s = re.sub(r"//[^\n]*", "", s)
    return re.sub(r"\s+", " ", s).strip()


def match_paren(text, start):
    depth = 0
    quote = None
    i = start
    while i < len(text):
        ch = text[i]
        if quote:
            if ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = None
        elif ch in "\"'":
            quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return len(text)


def signatures(commit):
    sigs = {}
    for path in files(commit):
        text = git(commit, path)
        for m in re.finditer(r'extern\s+"C"\s+fn\s+([A-Za-z0-9_]+)', text):
            name = m.group(1)
            open_paren = text.find("(", m.end() - len(name) - 1)
            close = match_paren(text, open_paren)
            tail = text[close:close + 200]
            ret = ""
            rm = re.match(r"\s*->\s*([^{;]+)", tail)
            if rm:
                ret = rm.group(1)
            full = norm(text[m.start():close] + " -> " + ret)
            sigs.setdefault(name, set()).add(full)
    return sigs


def nm_items(commit):
    items = {}
    for path in files(commit):
        text = git(commit, path)
        for m in re.finditer(r'(?:#\[no_mangle\]|#\[export_name\s*=\s*"[^"]*"\])', text):
            tail = text[m.end():m.end() + 400]
            nm = re.match(r'\s*(?:pub\s+)?(?:unsafe\s+)?(?:static|fn|extern)\b[^;{]*', tail, re.S)
            if nm:
                items.setdefault(norm(nm.group(0))[:160], set()).add(path)
    return items


def main():
    a, b = sys.argv[1], sys.argv[2]
    sa, sb = signatures(a), signatures(b)
    print(f"extern C fns: {a}={len(sa)} {b}={len(sb)}")
    print(f"removed names: {sorted(set(sa) - set(sb))}")
    print(f"added names: {sorted(set(sb) - set(sa))}")
    changed = [n for n in sorted(set(sa) & set(sb)) if sa[n] != sb[n]]
    print(f"changed signatures: {len(changed)}")
    for n in changed:
        print(f"  {n}: {sorted(sa[n])} -> {sorted(sb[n])}")
    ia, ib = nm_items(a), nm_items(b)
    print(f"no_mangle/export_name items: {a}={len(ia)} {b}={len(ib)} "
          f"removed={len(set(ia)-set(ib))} added={len(set(ib)-set(ia))}")


if __name__ == "__main__":
    main()
