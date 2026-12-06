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

The owner census counts occurrences. It does **not** say whether an edge
duplicates state: a `#[repr(C)]` type or a pure function behaves identically
from either library, while a module holding a global, a thread-local, or a
once-cell represents state both artifacts would define. `classify_module`
resolves each owner to its source and scans it (comments and literals stripped,
`#[cfg(test)]` items ignored) for `static` items, `thread_local!`, `OnceLock`,
`OnceCell` and `lazy_static`. The second table, `SPLIT-OWNER-CLASS.tsv`, records
the verdict and the file/line that decides it.

Usage:
    python3 forensics/tools/split_owner_deps.py            # rewrite both TSVs
    python3 forensics/tools/split_owner_deps.py --check    # exit 1 on drift
    python3 forensics/tools/split_owner_deps.py --classify runtime::err,evp
"""

from __future__ import annotations

import re
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / 'src'
OUT = ROOT / 'forensics/rt-split/SPLIT-OWNER-DEPS.tsv'
CLASS_OUT = ROOT / 'forensics/rt-split/SPLIT-OWNER-CLASS.tsv'

# Longest first where one name is a prefix of another (`asn1_flags` before
# `asn1`). The `crate::` prefix is required, so a nested path such as
# `crate::x509::store` is not counted as the `store` owner.
OWNER_TREES = (
    'crypto_async',
    'asn1_flags',
    'asn1_leaf',
    'crypto_abi',
    'mem_coords',
    'owned_leaf',
    'refcount',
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
    'ffi_guard',
    'ffi',
    'bn',
    'context',
    'dh',
    'ec',
    'ct',
    'ts',
)
OWNER_RE = re.compile(r'\bcrate::(' + '|'.join(OWNER_TREES) + r')::')

# A module is STATEFUL if any code line holds state the two artifacts would
# each define: a `static` item (including `static mut`, immutable tables and
# atomics), a thread-local, or a once-cell. `'static` lifetimes are excluded by
# the negative look-behind; comments and literals are stripped beforehand, so a
# doc comment saying "no statics" does not count.
STATE_PATTERNS = (
    ('thread_local!', re.compile(r'thread_local\s*!')),
    ('OnceLock', re.compile(r'\bOnceLock\b')),
    ('OnceCell', re.compile(r'\bOnceCell\b')),
    ('lazy_static', re.compile(r'\blazy_static\b')),
    ('static', re.compile(r"(?<![\w'])static\s+(?:mut\s+)?[A-Za-z_]")),
)
CFG_TEST_RE = re.compile(r'#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]')
CLASS_HEADER = 'owner\tverdict\tssl_edges\tdeciding_file\tdeciding_line\tevidence\n'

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


def resolve_module(name: str):
    """Return the Rust files of `name` (`runtime::err`, `evp`, ...), or None."""
    parts = name.split('::')
    base = SRC.joinpath(*parts[:-1]) if len(parts) > 1 else SRC
    last = parts[-1]
    directory = base / last
    single = base / f'{last}.rs'
    if directory.is_dir():
        return sorted(directory.rglob('*.rs'))
    if single.is_file():
        return [single]
    if name == 'crypto_async':  # `src/async/mod.rs`, renamed because `async` is a keyword
        return sorted((SRC / 'async').rglob('*.rs'))
    return None


def strip_noncode(text: str) -> str:
    """Blank comments, strings and char literals, preserving line structure."""
    out: list[str] = []
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c == '/' and i + 1 < n and text[i + 1] == '/':
            while i < n and text[i] != '\n':
                out.append(' ')
                i += 1
            continue
        if c == '/' and i + 1 < n and text[i + 1] == '*':
            depth = 1
            out.append('  ')
            i += 2
            while i < n and depth:
                if text.startswith('/*', i):
                    depth += 1
                    out.append('  ')
                    i += 2
                elif text.startswith('*/', i):
                    depth -= 1
                    out.append('  ')
                    i += 2
                else:
                    out.append('\n' if text[i] == '\n' else ' ')
                    i += 1
            continue
        if c == 'r' and i + 1 < n and text[i + 1] in '#"':
            j = i + 1
            hashes = 0
            while j < n and text[j] == '#':
                hashes += 1
                j += 1
            if j < n and text[j] == '"':
                terminator = '"' + '#' * hashes
                out.extend(' ' for _ in range(j - i + 1))
                i = j + 1
                while i < n:
                    if text.startswith(terminator, i):
                        out.extend(' ' for _ in range(len(terminator)))
                        i += len(terminator)
                        break
                    out.append('\n' if text[i] == '\n' else ' ')
                    i += 1
                continue
        if c == '"':
            out.append(' ')
            i += 1
            while i < n:
                if text[i] == '\\' and i + 1 < n:
                    out.append('\n' if text[i + 1] == '\n' else ' ')
                    out.append(' ')
                    i += 2
                    continue
                if text[i] == '"':
                    out.append(' ')
                    i += 1
                    break
                out.append('\n' if text[i] == '\n' else ' ')
                i += 1
            continue
        if c == "'" and i + 2 < n and text[i + 2] == "'" and text[i + 1] != '\\':
            out.append('   ')
            i += 3
            continue
        out.append(c)
        i += 1
    return ''.join(out)


def drop_test_items(text: str) -> str:
    """Blank items annotated `#[cfg(test)]`; test-only statics are not state."""
    out: list[str] = []
    depth = 0
    pending = False
    for line in text.splitlines(keepends=True):
        blank = ''.join('\n' if ch == '\n' else ' ' for ch in line)
        if depth > 0:
            depth = max(0, depth + line.count('{') - line.count('}'))
            out.append(blank)
            continue
        if CFG_TEST_RE.search(line):
            pending = True
        if pending:
            depth = max(0, depth + line.count('{') - line.count('}'))
            out.append(blank)
            if depth > 0:
                pending = False
            elif ';' in line:
                pending = False
            continue
        out.append(line)
    return ''.join(out)


def classify_module(name: str):
    """Return (verdict, deciding_file, deciding_line, evidence) for `name`."""
    paths = resolve_module(name)
    if paths is None:
        return ('UNRESOLVED', '-', '-', 'no source path')
    for path in paths:
        try:
            raw = path.read_text(encoding='utf-8', errors='replace')
        except OSError:
            continue
        code = drop_test_items(strip_noncode(raw))
        for lineno, line in enumerate(code.splitlines(), 1):
            for kind, pattern in STATE_PATTERNS:
                if pattern.search(line):
                    rel = path.relative_to(ROOT).as_posix()
                    return ('STATEFUL', rel, str(lineno), kind)
    rel = paths[0].relative_to(ROOT).as_posix()
    return ('STATELESS', rel, '-', 'no state token')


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


def ssl_edges_by_owner() -> Counter:
    return Counter(
        module for tree, module, *_ in rows() if tree == 'ssl'
    )


def classification_rows():
    ssl = ssl_edges_by_owner()
    return [
        (owner, *classify_module(owner), ssl.get(owner, 0))
        for owner in sorted(OWNER_TREES)
    ]


def render_class() -> str:
    return CLASS_HEADER + ''.join(
        f'{owner}\t{verdict}\t{ssl_edges}\t{file}\t{line}\t{evidence}\n'
        for owner, verdict, file, line, evidence, ssl_edges in classification_rows()
    )


def ssl_totals():
    ssl = ssl_edges_by_owner()
    totals = Counter()
    for owner, count in ssl.items():
        totals[classify_module(owner)[0]] += count
    return ssl, totals


def main(argv: list[str]) -> int:
    if '--classify' in argv:
        at = argv.index('--classify')
        names = argv[at + 1].split(',') if at + 1 < len(argv) else []
        for name in names:
            verdict, file, line, evidence = classify_module(name)
            print(f'{name}\t{verdict}\t{file}\t{line}\t{evidence}')
        return 0

    text = render()
    class_text = render_class()
    if '--check' in argv:
        status = 0
        for path, expected in ((OUT, text), (CLASS_OUT, class_text)):
            current = path.read_text(encoding='utf-8') if path.exists() else ''
            if current != expected:
                print(f'{path}: drift from derived table', file=sys.stderr)
                status = 1
            else:
                print(f'{path}: matches derived table')
        return status
    OUT.write_text(text, encoding='utf-8')
    CLASS_OUT.write_text(class_text, encoding='utf-8')
    ssl, totals = ssl_totals()
    print(f'wrote {OUT} ({text.count(chr(10)) - 1} edges)')
    print(f'wrote {CLASS_OUT} ({len(OWNER_TREES)} owners)')
    print(f'ssl -> STATEFUL owner: {totals["STATEFUL"]} edges')
    print(f'ssl -> STATELESS owner: {totals["STATELESS"]} edges')
    print(f'ssl -> UNRESOLVED owner: {totals["UNRESOLVED"]} edges')
    print(f'ssl total (old metric, kept for continuity): {sum(ssl.values())} edges')
    return 0


if __name__ == '__main__':
    raise SystemExit(main(sys.argv[1:]))
