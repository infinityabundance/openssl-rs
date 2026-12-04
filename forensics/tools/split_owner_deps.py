#!/usr/bin/env python3
"""Derive the single-owner runtime dependency edges in `SPLIT-OWNER-DEPS.tsv`.

Read-only with respect to `src/`. For every line of every Rust source file that
names one of the eight runtime modules the split must own, emit one row:

    tree    module    file    line    source

`tree` classifies the referring file: `ssl` (`src/ssl/`), `apps`
(`src/apps/`), `runtime` (the rest of `src/runtime/`), or `crypto` (every other
module). `source` is the stripped source line; comments and literals are *not*
masked, because a doc comment naming `runtime::mem` is still a dependency edge
a reader must be able to move.

The shape is deliberately occurrence-granular: a line that names the same module
twice produces two identical rows, exactly as the committed table records it (a
multi-line `use` tree is still one edge, at its opening line). Text is matched
with a boundary after the module name so `runtime::mem_coords` is not counted
as `runtime::mem`.

Usage:
    python3 forensics/tools/split_owner_deps.py            # rewrite the TSV
    python3 forensics/tools/split_owner_deps.py --check    # exit 1 on drift
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / 'src'
OUT = ROOT / 'forensics/rt-split/SPLIT-OWNER-DEPS.tsv'

# Longest first: `thread_events` / `threads_common` before `thread`.
MODULES = (
    'thread_events',
    'threads_common',
    'dso_shared',
    'err_state',
    'thread',
    'mem',
    'err',
    'init',
)
MODULE_RE = re.compile(r'runtime::(' + '|'.join(MODULES) + r')\b')

HEADER = 'tree\tmodule\tfile\tline\tsource\n'


def tree_of(rel: Path) -> str:
    parts = rel.parts
    if parts[0] == 'ssl':
        return 'ssl'
    if parts[0] == 'apps':
        return 'apps'
    if parts[0] == 'runtime':
        return 'runtime'
    return 'crypto'


def rows():
    out = []
    for path in sorted(SRC.rglob('*.rs')):
        rel = path.relative_to(SRC)
        tree = tree_of(rel)
        try:
            text = path.read_text(encoding='utf-8', errors='replace')
        except OSError:
            continue
        for lineno, line in enumerate(text.splitlines(), 1):
            for match in MODULE_RE.finditer(line):
                out.append(
                    (tree, match.group(1), f'src/{rel.as_posix()}', str(lineno), line.strip())
                )
    # The committed table is ordered by file path, then line; `tree` is a label,
    # not a sort key. Occurrence order within one line is preserved by the stable
    # sort.
    out.sort(key=lambda row: (row[2], int(row[3])))
    return out


def render() -> str:
    return HEADER + ''.join(
        f'{tree}\t{module}\t{file}\t{line}\t{source}\n'
        for tree, module, file, line, source in rows()
    )


def main(argv: list[str]) -> int:
    text = render()
    if '--check' in argv:
        current = OUT.read_text(encoding='utf-8') if OUT.exists() else ''
        if current != text:
            print(f'{OUT}: drift from derived table', file=sys.stderr)
            return 1
        print(f'{OUT}: matches derived table')
        return 0
    OUT.write_text(text, encoding='utf-8')
    print(f'wrote {OUT} ({text.count(chr(10)) - 1} edges)')
    return 0


if __name__ == '__main__':
    raise SystemExit(main(sys.argv[1:]))
