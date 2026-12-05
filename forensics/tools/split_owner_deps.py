#!/usr/bin/env python3
"""Derive the single-owner crypto dependency edges in `SPLIT-OWNER-DEPS.tsv`.

Read-only with respect to `src/`. For every line of every Rust source file that
names one of the non-root crypto subtrees the split must own, emit one row:

    tree    module    file    line    source

`tree` classifies the referring file: `ssl` (`src/ssl/`), `apps`
(`src/apps/`), `runtime` (the rest of `src/runtime/`), or `crypto` (every other
module). `module` is the top-level crypto subtree named (`runtime`, `asn1`,
`evp`, `x509`, ...). `source` is the stripped source line; comments and
literals are *not* masked, because a doc comment naming `evp::pkey` is still a
dependency edge a reader must be able to move.

The shape is deliberately occurrence-granular: a line that names the same
subtree twice produces two identical rows, exactly as the committed table
records it (a multi-line `use` tree is still one edge, at its opening line).

A reference is counted only in the crate-qualified form `crate::<owner>::`,
the same form the archive-split `E0433` measurement counts. This excludes a
nested path such as `crate::x509::store` from being attributed to the `store`
owner, and it does not miscount a local alias (`ct::SSL_kRSA`) or an app
dispatch (`ec::main`). Prose references such as a doc comment's bare
`x509::dane` are not compile dependencies and are not counted. Test-only
support (`test_support`, behind `#[cfg(test)]`) is not an owner; every other
non-root crypto module the SSL artifact references is. `ssl` and `apps` are
referring trees, never owners.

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

# Longest first where one name is a prefix of another (`asn1_flags` before
# `asn1`). The `crate::` prefix is required, so a nested path such as
# `crate::x509::store` is not counted as the `store` owner.
OWNER_TREES = (
    'crypto_async',
    'asn1_flags',
    'asn1_leaf',
    'crypto_abi',
    'provider',
    'packet',
    'params',
    'digest',
    'pkcs12',
    'pkcs7',
    'engine',
    'ml_kem',
    'ml_dsa',
    'modes',
    'x509',
    'asn1',
    'runtime',
    'evp',
    'pem',
    'rsa',
    'dsa',
    'sm2',
    'rand',
    'mac',
    'cms',
    'ocsp',
    'store',
    'srp',
    'ffi',
    'bn',
    'context',
    'dh',
    'ec',
    'ct',
    'ts',
)
OWNER_RE = re.compile(r'\bcrate::(' + '|'.join(OWNER_TREES) + r')::')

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
            for match in OWNER_RE.finditer(line):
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
