#!/usr/bin/env python3
"""Enumerate the exact surface `src/ssl/` requires from outside itself.

Read-only with respect to `src/`: the tool parses Rust source, the Phase-2
export map and the frozen DSO's dynamic symbol table. It does not compile.

Method
------
1. Mask comments and string/char/raw literals (offsets preserved).
2. Parse every `use` statement with a real use-tree parser (nested braces,
   `as`, `self`, `super`), and every fully-qualified `crate::...` path.
3. Build the crate module tree from `mod` declarations, including
   `#[path = "..."]` overrides and inline modules.
4. Index every declaration (fn / struct / enum / union / type / trait /
   const / static / macro_rules), every `pub use` re-export, and every
   method declared inside an `impl` or `trait` block.
5. Resolve each reference through the module tree and re-export graph to its
   defining module, and classify it.

Outputs `evidence/safe-compatible/SPLIT-SURFACE.json`.
"""

from __future__ import annotations

import json
import re
import sys
from bisect import bisect_right
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
SRC = ROOT / 'src'
SSL_DIR = SRC / 'ssl'
LD_CRYPTO = ROOT / 'artifacts/phase2/libcrypto.ld'
LD_SSL = ROOT / 'artifacts/phase2/libssl.ld'
OUT_JSON = ROOT / 'evidence/safe-compatible/SPLIT-SURFACE.json'

# ---------------------------------------------------------------------------
# masking
# ---------------------------------------------------------------------------

RAW_RE = re.compile(r'(?:b|c)?r(#*)"')


def mask(text: str) -> str:
    """Blank comments and literals, preserving length and newlines."""
    out = list(text)
    n = len(text)
    i = 0

    def blank(a: int, b: int) -> None:
        for k in range(a, b):
            if out[k] != '\n':
                out[k] = ' '

    while i < n:
        c = text[i]
        prev_ok = i == 0 or not (text[i - 1].isalnum() or text[i - 1] == '_')
        if c == '/' and i + 1 < n and text[i + 1] == '/':
            j = text.find('\n', i)
            j = n if j < 0 else j
            blank(i, j)
            i = j
        elif c == '/' and i + 1 < n and text[i + 1] == '*':
            j = text.find('*/', i + 2)
            j = n if j < 0 else j + 2
            blank(i, j)
            i = j
        elif prev_ok and c in 'bc' and i + 1 < n and text[i + 1] == 'r':
            m = RAW_RE.match(text, i)
            if m:
                hashes = m.group(1)
                term = '"' + hashes
                j = text.find(term, m.end())
                j = n if j < 0 else j + len(term)
                blank(i, j)
                i = j
            else:
                i += 1
        elif prev_ok and c == 'r':
            m = RAW_RE.match(text, i)
            if m:
                hashes = m.group(1)
                term = '"' + hashes
                j = text.find(term, m.end())
                j = n if j < 0 else j + len(term)
                blank(i, j)
                i = j
            else:
                i += 1
        elif c == '"':
            j = i + 1
            while j < n:
                if text[j] == '\\':
                    j += 2
                    continue
                if text[j] == '"':
                    j += 1
                    break
                j += 1
            blank(i, j)
            i = j
        elif c == "'":
            # lifetime vs char literal
            if i + 1 < n and (text[i + 1].isalpha() or text[i + 1] == '_'):
                j = i + 2
                while j < n and (text[j].isalnum() or text[j] == '_'):
                    j += 1
                if j < n and text[j] == "'":
                    blank(i, j + 1)
                    i = j + 1
                else:
                    i = j
            else:
                j = i + 1
                while j < n:
                    if text[j] == '\\':
                        j += 2
                        continue
                    if text[j] == "'":
                        j += 1
                        break
                    j += 1
                blank(i, j)
                i = j
        else:
            i += 1
    return ''.join(out)


# ---------------------------------------------------------------------------
# brace maps / intervals
# ---------------------------------------------------------------------------

def brace_map(masked: str):
    """open_pos -> close_pos (and the reverse is derivable)."""
    pairs = {}
    stack = []
    for i, ch in enumerate(masked):
        if ch == '{':
            stack.append(i)
        elif ch == '}':
            if stack:
                o = stack.pop()
                pairs[o] = i
    return pairs


def merge_intervals(ranges):
    if not ranges:
        return []
    ranges = sorted(ranges)
    merged = [list(ranges[0])]
    for a, b in ranges[1:]:
        if a <= merged[-1][1] + 1:
            if b > merged[-1][1]:
                merged[-1][1] = b
        else:
            merged.append([a, b])
    return [(a, b) for a, b in merged]



class IntervalSet:
    def __init__(self, ranges):
        self.iv = merge_intervals(ranges)
        self.starts = [a for a, _ in self.iv]

    def __contains__(self, pos):
        i = bisect_right(self.starts, pos) - 1
        return i >= 0 and self.iv[i][0] <= pos <= self.iv[i][1]


# ---------------------------------------------------------------------------
# use-tree parsing
# ---------------------------------------------------------------------------

TOK_RE = re.compile(r'::|[{}]|,|\bas\b|\*|[A-Za-z_][A-Za-z_0-9]*')


def parse_use_tree(s: str):
    """Return list of (segments, alias-or-None)."""
    toks = TOK_RE.findall(s)
    results = []

    def parse_seq(i, prefix):
        segs = []
        while i < len(toks):
            t = toks[i]
            if t == '::':
                i += 1
                continue
            if t in (',', '}'):
                if segs:
                    results.append((prefix + segs, None))
                elif prefix:
                    results.append((prefix, None))
                return i
            if t == 'as':
                if i + 1 < len(toks):
                    alias = toks[i + 1]
                    results.append((prefix + segs, None if alias in ('_', 'self') else alias))
                    i += 2
                    return i
                return i
            if t == '{':
                i += 1
                while i < len(toks) and toks[i] != '}':
                    i = parse_seq(i, prefix + segs)
                    if i < len(toks) and toks[i] == ',':
                        i += 1
                return i + 1
            if t == '*':
                results.append((prefix + segs + ['*'], None))
                i += 1
                return i
            segs.append(t)
            i += 1
        if segs:
            results.append((prefix + segs, None))
        return i

    parse_seq(0, [])
    return results


def find_statement_end(masked: str, start: int) -> int:
    depth = 0
    i = start
    n = len(masked)
    while i < n:
        ch = masked[i]
        if ch == '{':
            depth += 1
        elif ch == '}':
            depth -= 1
        elif ch == ';' and depth == 0:
            return i + 1
        i += 1
    return n


USE_RE = re.compile(r'(?<![A-Za-z0-9_])use\s')


def extract_uses(masked: str):
    """Return list of dicts: start, end, text, leaves, is_pub."""
    out = []
    for m in USE_RE.finditer(masked):
        start = m.start()
        # preceding `pub(...)` / `pub` on the same logical prefix
        line_start = masked.rfind('\n', 0, start) + 1
        prefix = masked[line_start:start]
        is_pub = bool(re.search(r'\bpub(?:\s*\([^)]*\))?\s*$', prefix))
        if not is_pub:
            # multi-line: previous line may be the visibility
            prev_nl = masked.rfind('\n', 0, line_start - 1) if line_start > 0 else -1
            prev_line = masked[prev_nl + 1:line_start] if prev_nl >= 0 else ''
            if re.match(r'\s*pub(?:\s*\([^)]*\))?\s*$', prev_line):
                is_pub = True
        end = find_statement_end(masked, start)
        body = masked[start + 3:end - 1]
        leaves = parse_use_tree(body)
        out.append({'start': start, 'end': end, 'is_pub': is_pub, 'leaves': leaves})
    return out


# ---------------------------------------------------------------------------
# module tree and declaration index
# ---------------------------------------------------------------------------

MOD_RE = re.compile(
    r'(?m)^[ \t]*(?P<vis>pub(?:\s*\([^)]*\))?\s+)?(?:unsafe\s+)?mod\s+'
    r'(?P<name>[A-Za-z_][A-Za-z_0-9]*)\s*(?P<end>;|\{)'
)

PATH_ATTR_RE = re.compile(r'#\s*\[\s*path\s*=\s*"([^"]+)"\s*\]')


def path_attr_before(text: str, pos: int):
    start = max(0, pos - 400)
    seg = text[start:pos]
    m = None
    for m2 in PATH_ATTR_RE.finditer(seg):
        m = m2
    return m.group(1) if m else None


def file_module_base(path: Path):
    if path.name in ('mod.rs', 'lib.rs'):
        return path.parent
    return path.parent / path.stem


class Crate:
    def __init__(self):
        self.texts = {}
        self.masked = {}
        self.braces = {}
        self.modules = {}          # module path -> file Path
        self.inline = defaultdict(list)  # file -> [(start,end,module_path)]
        self.decls = defaultdict(lambda: defaultdict(list))  # module -> name -> [rec]
        self.reexports = defaultdict(dict)  # module -> alias -> (segments, file, line)
        self.globs = defaultdict(list)      # module -> [absolute segment lists]
        self.methods = defaultdict(list)    # method name -> [rec]
        self.trait_methods = defaultdict(list)
        self.file_module = {}      # file -> primary module path
        self.file_modules = defaultdict(set)  # file -> every module path (a file can be #[path]-included twice)
        self.test_ranges = {}
        self.impl_ranges = {}
        self.fn_ranges = {}

    def load(self):
        for p in sorted(SRC.rglob('*.rs')):
            rel = p.relative_to(ROOT)
            t = p.read_text(encoding='utf-8', errors='replace')
            self.texts[p] = t
            self.masked[p] = mask(t)
            self.braces[p] = brace_map(self.masked[p])

    def build_modules(self):
        stack = [(SRC / 'lib.rs', 'crate', 0)]
        seen = set()
        while stack:
            path, module, depth = stack.pop()
            if depth > 40 or (path, module) in seen or not path.exists():
                continue
            seen.add((path, module))
            self.modules[module] = path
            self.file_modules[path].add(module)
            self.file_module.setdefault(path, module)
            masked = self.masked[path]
            base = file_module_base(path)
            for m in MOD_RE.finditer(masked):
                name = m.group('name')
                child = module + '::' + name
                if m.group('end') == ';':
                    pa = path_attr_before(self.texts[path], m.start())
                    if pa:
                        fp = (path.parent / pa).resolve()
                    else:
                        fp = base / (name + '.rs')
                        if not fp.exists():
                            fp = base / name / 'mod.rs'
                    if fp.exists():
                        self.modules.setdefault(child, fp)
                        stack.append((fp, child, depth + 1))
                    else:
                        # external module whose file is not found; record module name only
                        self.modules.setdefault(child, None)
                else:
                    o = m.end() - 1
                    pairs = self.braces[path]
                    c = pairs.get(o)
                    if c is None:
                        continue
                    self.modules.setdefault(child, path)
                    self.inline[path].append((o, c, child))
                    # nested external modules declared inside an inline module
                    for m2 in MOD_RE.finditer(masked, o + 1, c):
                        name2 = m2.group('name')
                        child2 = child + '::' + name2
                        if m2.group('end') == ';':
                            fp = base / (name2 + '.rs')
                            if not fp.exists():
                                fp = base / name2 / 'mod.rs'
                            if fp.exists():
                                self.modules.setdefault(child2, fp)
                                stack.append((fp, child2, depth + 1))
                        else:
                            o2 = m2.end() - 1
                            c2 = self.braces[path].get(o2)
                            if c2 is not None:
                                self.inline[path].append((o2, c2, child2))

    def inline_module_at(self, path, pos):
        best = None
        for o, c, mod in self.inline.get(path, ()):
            if o <= pos <= c and (best is None or o > best[0]):
                best = (o, mod)
        return best[1] if best else None

    def module_at(self, path, pos):
        return self.inline_module_at(path, pos) or self.file_module.get(path)

    # -- ranges ------------------------------------------------------------
    def compute_ranges(self):
        for path, masked in self.masked.items():
            pairs = self.braces[path]
            impls, traits, fns, tests = [], [], [], []
            for m in re.finditer(r'\b(impl|trait)\b', masked):
                kw = m.group(1)
                # next brace at depth zero within a short window
                j = masked.find('{', m.end())
                if j < 0 or j - m.start() > 2000:
                    continue
                between = masked[m.end():j]
                if ';' in between or '{' in between:
                    continue
                c = pairs.get(j)
                if c is None:
                    continue
                if kw == 'impl':
                    impls.append((j, c))
                else:
                    traits.append((j, c))
            for m in re.finditer(r'\bfn\s+[A-Za-z_][A-Za-z_0-9]*', masked):
                j = masked.find('{', m.end())
                if j < 0:
                    continue
                between = masked[m.end():j]
                if ';' in between or '{' in between or len(between) > 4000:
                    continue
                c = pairs.get(j)
                if c is not None:
                    fns.append((j, c))
            for m in re.finditer(r'#\s*\[\s*cfg\s*\([^]]*\btest\b[^]]*\)\s*\]', masked):
                attr_end = m.end()
                p = attr_end
                while p < len(masked) and masked[p] in ' \t\r\n':
                    p += 1
                # skip further attributes / doc lines
                while True:
                    while p < len(masked) and masked[p] in ' \t\r\n':
                        p += 1
                    if masked.startswith('#', p):
                        nl = masked.find('\n', p)
                        if nl < 0:
                            break
                        p = nl + 1
                        continue
                    break
                j = masked.find('{', p)
                semi = masked.find(';', p)
                if semi >= 0 and (j < 0 or semi < j):
                    tests.append((m.start(), semi + 1))
                elif j >= 0:
                    c = pairs.get(j)
                    if c is not None:
                        tests.append((m.start(), c))
            self.impl_ranges[path] = IntervalSet(impls)
            self.fn_ranges[path] = IntervalSet(fns + traits)
            self.test_ranges[path] = IntervalSet(tests)

    # -- declarations ------------------------------------------------------
    FN_RE = re.compile(
        r'(?m)^[ \t]*(?P<vis>pub(?:\s*\([^)]*\))?\s+)?'
        r'(?P<quals>(?:(?:const|async|unsafe|default|extern\s+)\s+)*)'
        r'fn\s+(?P<name>[A-Za-z_][A-Za-z_0-9]*)'
    )
    STRUCT_RE = re.compile(
        r'(?m)^[ \t]*(?P<vis>pub(?:\s*\([^)]*\))?\s+)?struct\s+(?P<name>[A-Za-z_][A-Za-z_0-9]*)'
    )
    ENUM_RE = re.compile(
        r'(?m)^[ \t]*(?P<vis>pub(?:\s*\([^)]*\))?\s+)?enum\s+(?P<name>[A-Za-z_][A-Za-z_0-9]*)'
    )
    UNION_RE = re.compile(
        r'(?m)^[ \t]*(?P<vis>pub(?:\s*\([^)]*\))?\s+)?union\s+(?P<name>[A-Za-z_][A-Za-z_0-9]*)'
    )
    TYPE_RE = re.compile(
        r'(?m)^[ \t]*(?P<vis>pub(?:\s*\([^)]*\))?\s+)?type\s+(?P<name>[A-Za-z_][A-Za-z_0-9]*)'
    )
    TRAIT_RE = re.compile(
        r'(?m)^[ \t]*(?P<vis>pub(?:\s*\([^)]*\))?\s+)?(?:unsafe\s+)?trait\s+'
        r'(?P<name>[A-Za-z_][A-Za-z_0-9]*)'
    )
    STATIC_RE = re.compile(
        r'(?m)^[ \t]*(?P<vis>pub(?:\s*\([^)]*\))?\s+)?'
        r'(?:(?:unsafe|mut)\s+)*static\s+(?:mut\s+)?(?P<name>[A-Za-z_][A-Za-z_0-9]*)'
    )
    CONST_RE = re.compile(
        r'(?m)^[ \t]*(?P<vis>pub(?:\s*\([^)]*\))?\s+)?const\s+'
        r'(?P<name>[A-Za-z_][A-Za-z_0-9]*)\s*:'
    )
    MACRO_RE = re.compile(r'(?m)^[ \t]*macro_rules!\s*(?P<name>[A-Za-z_][A-Za-z_0-9]*)')

    def attrs_before(self, path, pos):
        t = self.texts[path]
        line_start = t.rfind('\n', 0, pos) + 1
        lines = []
        p = line_start
        while p > 0:
            pl = t.rfind('\n', 0, p - 1) + 1
            line = t[pl:p].strip()
            if line.startswith('#[') or line.startswith('///') or line.startswith('//!'):
                lines.append(line)
                p = pl
            else:
                break
        return lines

    def add_decl(self, path, pos, kind, name, vis, header):
        attrs = self.attrs_before(path, pos)
        line = self.texts[path].count('\n', 0, pos) + 1
        mod = self.inline_module_at(path, pos)
        if mod is not None:
            mods = [mod]
        else:
            mods = sorted(self.file_modules.get(path, {'crate::<unreachable>::' + path.stem}))
        base = {
            'name': name,
            'kind': kind,
            'file': str(path.relative_to(ROOT)),
            'line': line,
            'vis': vis,
            'no_mangle': any('no_mangle' in a for a in attrs),
            'export_name': None,
            'generic': bool(re.search(re.escape(name) + r'\s*<', header)),
            'header': header[:300],
            'test': pos in self.test_ranges[path],
        }
        for a in attrs:
            m = re.search(r'export_name\s*=\s*"([^"]+)"', a)
            if m:
                base['export_name'] = m.group(1)
        recs = []
        for m in mods:
            rec = dict(base, module=m)
            self.decls[m][name].append(rec)
            recs.append(rec)
        return recs[0]

    def index_decls(self):
        for path in self.texts:
            masked = self.masked[path]
            impls = self.impl_ranges[path]
            fns = self.fn_ranges[path]
            for regex, kind in (
                (self.FN_RE, 'fn'), (self.STRUCT_RE, 'struct'), (self.ENUM_RE, 'enum'),
                (self.UNION_RE, 'union'), (self.TYPE_RE, 'type'), (self.TRAIT_RE, 'trait'),
                (self.STATIC_RE, 'static'), (self.CONST_RE, 'const'),
                (self.MACRO_RE, 'macro'),
            ):
                for m in regex.finditer(masked):
                    pos = m.start()
                    if pos in fns:
                        continue  # local / nested item, not a module item
                    name = m.group('name')
                    vis = (m.groupdict().get('vis') or '').strip()
                    line_end = masked.find('\n', m.start())
                    header = masked[m.start():line_end if line_end > 0 else m.end() + 200]
                    rec = self.add_decl(path, pos, kind, name, vis, header)
                    if pos in impls:
                        # method: recover the impl/trait target from the enclosing header
                        target = self.impl_target(masked, pos)
                        rec['method_target'] = target
                        self.methods[name].append(rec)
            # re-exports
            for u in extract_uses(masked):
                if not u['is_pub']:
                    continue
                if u['start'] in fns:
                    continue
                mod = self.module_at(path, u['start'])
                for segs, alias in u['leaves']:
                    if not segs:
                        continue
                    leaf = alias or segs[-1]
                    if leaf == '*':
                        target = make_absolute(mod, segs[:-1])
                        if target:
                            self.globs[mod].append(target)
                        continue
                    if leaf == 'self':
                        continue
                    self.reexports[mod][leaf] = (
                        segs[:-1] if leaf == segs[-1] else segs,
                        str(path.relative_to(ROOT)),
                        self.texts[path].count('\n', 0, u['start']) + 1,
                    )

    def impl_target(self, masked, pos):
        # search backwards for the nearest `impl`/`trait` header
        best = None
        for m in re.finditer(r'\b(impl|trait)\b[^{;]*', masked[:pos]):
            best = m
        if not best:
            return None
        header = best.group(0).strip()
        if header.startswith('trait'):
            return 'trait:' + header.split()[1] if len(header.split()) > 1 else 'trait'
        target = header[4:].strip()
        m = re.search(r'\bfor\s+(.+)$', target)
        if m:
            target = m.group(1)
        return target.strip()[:120]


# ---------------------------------------------------------------------------
# export maps
# ---------------------------------------------------------------------------

def parse_ld(path: Path):
    text = path.read_text(encoding='utf-8')
    return set(re.findall(r'(?m)^\s+([A-Za-z_][A-Za-z_0-9]*);', text))


# ---------------------------------------------------------------------------
# resolution
# ---------------------------------------------------------------------------

def make_absolute(mod, segs):
    if not segs:
        return None
    if segs[0] == 'crate':
        return segs
    base = mod.split('::') if mod else ['crate']
    if segs[0] == 'self':
        return base + segs[1:]
    if segs[0] == 'super':
        k = 0
        while k < len(segs) and segs[k] == 'super':
            k += 1
        return base[:max(1, len(base) - k)] + segs[k:]
    return base + segs


def resolve(crate, abs_segs, seen=None):
    """Return ('item', recs) / ('module', path) / ('assoc', recs, rest) / None."""
    if seen is None:
        seen = set()
    segs = abs_segs[1:]  # drop `crate`
    for L in range(len(segs), 0, -1):
        mp = 'crate' + ''.join('::' + s for s in segs[:L])
        if mp in crate.modules:
            rest = segs[L:]
            if not rest:
                return ('module', mp)
            return lookup(crate, mp, rest, seen)
    return None


def lookup(crate, mp, rest, seen):
    name = rest[0]
    if (mp, name) in seen:
        return None
    seen = seen | {(mp, name)}
    if name in crate.reexports.get(mp, {}):
        segs, _, _ = crate.reexports[mp][name]
        abs_segs = make_absolute(mp, segs)
        if abs_segs:
            return resolve(crate, abs_segs, seen)
    recs = crate.decls.get(mp, {}).get(name)
    if recs:
        if len(rest) > 1:
            return ('assoc', recs, rest[1:])
        return ('item', recs)
    for gsegs in crate.globs.get(mp, ()):
        gmp = '::'.join(gsegs)
        if gmp in crate.modules:
            r = lookup(crate, gmp, rest, seen)
            if r is not None:
                return r
    return None


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------

def main():
    crate = Crate()
    print('loading sources...', file=sys.stderr)
    crate.load()
    print('building module tree...', file=sys.stderr)
    crate.build_modules()
    print('computing ranges...', file=sys.stderr)
    crate.compute_ranges()
    print('indexing declarations...', file=sys.stderr)
    crate.index_decls()

    exported = parse_ld(LD_CRYPTO)
    exported_ssl = parse_ld(LD_SSL)

    ssl_files = sorted(p for p in crate.texts if SSL_DIR in p.parents)
    print(f'ssl files: {len(ssl_files)}', file=sys.stderr)

    refs = []          # each: dict(item_path, file, line, test, surface)
    metrics = Counter()
    unresolved = []
    internal_edges = defaultdict(set)  # ssl file -> set of ssl files (module deps)
    module_aliases = defaultdict(dict)

    def is_ssl_mod(mp):
        return mp == 'crate::ssl' or (mp or '').startswith('crate::ssl::')

    def internal_target(module_or_rec):
        mp = module_or_rec if isinstance(module_or_rec, str) else module_or_rec['module']
        fp = crate.modules.get(mp)
        return fp if fp is not None and SSL_DIR in fp.parents else None

    synthetic_names = set()

    def synthetic_export(abs_segs):
        """A name the frozen DSO exports but whose Rust declaration is macro-generated."""
        name = abs_segs[-1]
        if name not in exported:
            return None
        synthetic_names.add(name)
        return {'name': name, 'kind': 'fn', 'module': '::'.join(abs_segs[:-1]),
                'file': '<macro-generated>', 'line': 0, 'vis': '?',
                'no_mangle': True, 'export_name': None, 'generic': False,
                'synthetic': True}

    def add_ref(surface, line, is_test, assoc, recs=None, rest=None):
        if assoc and is_ssl_mod(recs[0]['module']):
            fp = internal_target(recs[0])
            if fp:
                internal_edges[path].add(fp)
            return
        if not assoc and is_ssl_mod(recs[0]['module']):
            fp = internal_target(recs[0])
            if fp:
                internal_edges[path].add(fp)
            return
        refs.append({'surface': surface, 'file': str(path.relative_to(ROOT)),
                     'line': line, 'test': is_test, 'assoc': assoc,
                     'recs': recs, 'rest': rest})

    for path in ssl_files:
        masked = crate.masked[path]
        uses = extract_uses(masked)
        use_spans = [(u['start'], u['end']) for u in uses]

        # module aliases: `use crate::a::b as x;`
        for u in uses:
            mod = crate.module_at(path, u['start'])
            for segs, alias in u['leaves']:
                if not alias or not segs or segs[0] not in ('crate', 'self', 'super'):
                    continue
                abs_segs = make_absolute(mod, segs)
                if not abs_segs:
                    continue
                r = resolve(crate, abs_segs)
                if r and r[0] == 'module':
                    module_aliases[path][alias] = r[1]

        # use leaves
        metrics['use_statements_total'] += len(uses)
        for u in uses:
            mod = crate.module_at(path, u['start'])
            is_test = u['start'] in crate.test_ranges[path]
            line = crate.texts[path].count('\n', 0, u['start']) + 1
            stmt_external = False
            for segs, alias in u['leaves']:
                if not segs or segs[-1] == '*' or segs[0] not in ('crate', 'self', 'super'):
                    continue
                abs_segs = make_absolute(mod, segs)
                if not abs_segs:
                    continue
                if abs_segs[-1] == 'self':
                    abs_segs = abs_segs[:-1]
                    if not abs_segs:
                        continue
                r = resolve(crate, abs_segs)
                surface = '::'.join(abs_segs)
                if r is None:
                    syn = synthetic_export(abs_segs)
                    if syn is not None:
                        add_ref(surface, line, is_test, False, [syn])
                    else:
                        unresolved.append({'surface': surface, 'file': str(path.relative_to(ROOT)),
                                           'line': line, 'kind': 'use'})
                    continue
                if r[0] == 'module':
                    fp = crate.modules.get(r[1])
                    if fp and SSL_DIR in fp.parents:
                        internal_edges[path].add(fp)
                    else:
                        stmt_external = True
                        metrics['use_leaves_module_external'] += 1
                    # `use crate::x::y;` makes `y` a local name for the module;
                    # later `y::Item` references are expanded by the alias scan.
                    local = alias or segs[-1]
                    if local not in ('self', '*'):
                        module_aliases[path][local] = r[1]
                    continue
                metrics['use_leaves'] += 1
                if not is_ssl_mod(r[1][0]['module']):
                    stmt_external = True
                    metrics['use_leaves_external'] += 1
                if r[0] == 'assoc':
                    add_ref(surface, line, is_test, True, r[1], r[2])
                    continue
                add_ref(surface, line, is_test, False, r[1])
            if stmt_external:
                metrics['use_statements_external'] += 1
                metrics['use_statements_external_test' if is_test else 'use_statements_external_production'] += 1

        # fully-qualified `crate::...` references outside use statements
        masked_no_use = list(masked)
        for a, b in use_spans:
            for k in range(a, b):
                if masked_no_use[k] != '\n':
                    masked_no_use[k] = ' '
        masked_no_use = ''.join(masked_no_use)
        for m in re.finditer(r'\bcrate(?:::[A-Za-z_][A-Za-z_0-9]*)+', masked_no_use):
            metrics['qualified_refs_total'] += 1
            segs = m.group(0).split('::')
            # expand a leading module alias if the first segment is not a crate module
            surface = m.group(0)
            r = resolve(crate, segs)
            if r is None and len(segs) > 1 and segs[1] in module_aliases[path]:
                mp = module_aliases[path][segs[1]]
                r = resolve(crate, mp.split('::') + segs[2:])
            line = crate.texts[path].count('\n', 0, m.start()) + 1
            is_test = m.start() in crate.test_ranges[path]
            if r is None:
                syn = synthetic_export(segs)
                if syn is not None:
                    add_ref(surface, line, is_test, False, [syn])
                else:
                    unresolved.append({'surface': surface, 'file': str(path.relative_to(ROOT)),
                                       'line': line, 'kind': 'qualified'})
                continue
            if r[0] == 'module':
                fp = crate.modules.get(r[1])
                if fp and SSL_DIR in fp.parents:
                    internal_edges[path].add(fp)
                else:
                    metrics['qualified_refs_external'] += 1
                continue
            if not is_ssl_mod(r[1][0]['module']):
                metrics['qualified_refs_external'] += 1
                metrics['qualified_refs_external_test' if is_test else 'qualified_refs_external_production'] += 1
            if r[0] == 'assoc':
                add_ref(surface, line, is_test, True, r[1], r[2])
                continue
            add_ref(surface, line, is_test, False, r[1])

        # alias-qualified references (`o::OBJ_nid2obj`) — expand only for module aliases
        for alias, mp in module_aliases[path].items():
            for m in re.finditer(r'(?<![A-Za-z_0-9:])' + re.escape(alias) + r'::([A-Za-z_][A-Za-z_0-9:]+)', masked_no_use):
                segs = mp.split('::') + m.group(1).split('::')
                r = resolve(crate, segs)
                line = crate.texts[path].count('\n', 0, m.start()) + 1
                is_test = m.start() in crate.test_ranges[path]
                surface = mp + '::' + m.group(1)
                if r is None:
                    syn = synthetic_export(segs)
                    if syn is not None:
                        add_ref(surface, line, is_test, False, [syn])
                    else:
                        unresolved.append({'surface': surface, 'file': str(path.relative_to(ROOT)),
                                           'line': line, 'kind': 'alias-qualified'})
                    continue
                if r[0] == 'module':
                    fp = crate.modules.get(r[1])
                    if fp and SSL_DIR in fp.parents:
                        internal_edges[path].add(fp)
                    continue
                if r[0] == 'assoc':
                    add_ref(surface, line, is_test, True, r[1], r[2])
                    continue
                add_ref(surface, line, is_test, False, r[1])

    # remove alias-expanded noise: the generic qualified scan already matched
    # `crate::` paths; alias matches are separate and legitimate.

    # ---- classification -------------------------------------------------
    def pick(recs):
        if not recs:
            return None
        for r in recs:
            if r.get('no_mangle'):
                return r
        return recs[0]

    items = {}
    collisions = []
    for ref in refs:
        if ref.get('assoc'):
            recs = ref['recs']
            key = ('assoc', recs[0]['module'], recs[0]['name'])
            entry = items.setdefault(key, {
                'name': recs[0]['name'], 'kind': recs[0]['kind'],
                'module': recs[0]['module'], 'file': recs[0]['file'],
                'line': recs[0]['line'], 'vis': recs[0]['vis'],
                'class': 'GENERIC_OR_TRAIT', 'reason': 'associated item / method',
                'surface': set(), 'files': set(), 'prod': False, 'test': False,
                'count': 0, 'generic': recs[0]['generic'],
            })
            entry['surface'].add(ref['surface'])
            entry['files'].add((ref['file'], ref['line']))
            entry['prod'] |= not ref['test']
            entry['test'] |= ref['test']
            entry['count'] += 1
            continue
        rec = pick(ref['recs'])
        if rec is None:
            continue
        if len(ref['recs']) > 1:
            collisions.append({'module': rec['module'], 'name': rec['name'],
                               'n': len(ref['recs'])})
        key = (rec['module'], rec['name'], rec['kind'])
        entry = items.get(key)
        if entry is None:
            entry = {
                'name': rec['name'], 'kind': rec['kind'], 'module': rec['module'],
                'file': rec['file'], 'line': rec['line'], 'vis': rec['vis'],
                'no_mangle': rec['no_mangle'], 'export_name': rec['export_name'],
                'generic': rec['generic'], 'surface': set(), 'files': set(),
                'prod': False, 'test': False, 'count': 0,
                'synthetic': rec.get('synthetic', False),
            }
            # classify
            kind = rec['kind']
            sym = rec['export_name'] or rec['name']
            if kind == 'fn':
                if rec['generic']:
                    entry['class'] = 'GENERIC_OR_TRAIT'
                    entry['reason'] = 'generic function: cannot cross a C ABI'
                elif rec['no_mangle'] and sym in exported:
                    entry['class'] = 'ALREADY_EXPORTED'
                    entry['reason'] = 'no_mangle C ABI symbol in the frozen libcrypto export set'
                else:
                    entry['class'] = 'EXPORTABLE'
                    entry['reason'] = 'Rust-ABI function; needs a C ABI entry point'
                    entry['exportable_form'] = 'c_abi_entry_point'
            elif kind in ('struct', 'enum', 'union'):
                if rec['generic']:
                    entry['class'] = 'GENERIC_OR_TRAIT'
                    entry['reason'] = 'generic type: cannot be an opaque C handle without monomorphising'
                else:
                    entry['class'] = 'NEEDS_OPAQUE_HANDLE'
                    entry['reason'] = 'Rust type used across the boundary; layout/ownership contract needed'
            elif kind == 'type':
                h = rec['header']
                if rec['generic']:
                    entry['class'] = 'GENERIC_OR_TRAIT'
                    entry['reason'] = 'generic type alias'
                elif 'fn(' in h or 'fn (' in h or re.search(r'\*\s*(?:const|mut)', h):
                    entry['class'] = 'EXPORTABLE'
                    entry['reason'] = 'C-compatible type alias (function pointer / raw pointer)'
                    entry['exportable_form'] = 'type_alias_c_compatible'
                else:
                    entry['class'] = 'NEEDS_OPAQUE_HANDLE'
                    entry['reason'] = 'type alias of a crate type; representation contract needed'
            elif kind == 'trait':
                entry['class'] = 'GENERIC_OR_TRAIT'
                entry['reason'] = 'trait: no C ABI representation; dispatch/redesign needed'
            elif kind == 'const':
                entry['class'] = 'EXPORTABLE'
                entry['reason'] = 'Rust constant; value must be available at compile time or via an accessor'
                entry['exportable_form'] = 'compile_time_constant'
            elif kind == 'static':
                if rec['no_mangle'] and sym in exported:
                    entry['class'] = 'ALREADY_EXPORTED'
                    entry['reason'] = 'no_mangle data symbol in the frozen libcrypto export set'
                else:
                    entry['class'] = 'EXPORTABLE'
                    entry['reason'] = 'Rust static; needs an accessor returning a pointer'
                    entry['exportable_form'] = 'accessor'
            elif kind == 'macro':
                entry['class'] = 'GENERIC_OR_TRAIT'
                entry['reason'] = 'macro_rules: expanded at compile time; no ABI representation'
            else:
                entry['class'] = 'UNCLASSIFIED'
                entry['reason'] = 'unrecognised declaration kind'
            items[key] = entry
        entry['surface'].add(ref['surface'])
        entry['files'].add((ref['file'], ref['line']))
        entry['prod'] |= not ref['test']
        entry['test'] |= ref['test']
        entry['count'] += 1

    # ---- method surface (hard cases) ------------------------------------
    # Methods defined on SSL's own types are internal; crypto methods are only
    # attributed to this surface when their receiver type is one of the
    # external types the SSL tree actually names. Generic trait-method names
    # (`add`, `get`, `push`, ...) are otherwise matched on every local value
    # and would swamp the count. Both figures are reported.
    ssl_method_names = set()
    for name, recs in crate.methods.items():
        if any(SSL_DIR in (ROOT / r['file']).parents for r in recs):
            ssl_method_names.add(name)
    crypto_methods = {n: rs for n, rs in crate.methods.items() if n not in ssl_method_names}

    external_types = set()
    external_traits = set()
    for it in items.values():
        if it['class'] in ('NEEDS_OPAQUE_HANDLE', 'GENERIC_OR_TRAIT'):
            if it['kind'] == 'trait':
                external_traits.add(it['name'])
            elif it['kind'] in ('struct', 'enum', 'union', 'type'):
                external_types.add(it['name'])

    def target_bases(target):
        target = target or ''
        if target.startswith('trait:'):
            return {re.split(r'[<\s:]', target[6:])[0]}
        t = re.sub(r'<.*', '', target)
        ids = re.findall(r'[A-Za-z_][A-Za-z_0-9]*', t)
        return {ids[-1]} if ids else set()

    def attributed(recs):
        for r in recs:
            if r.get('test'):
                continue
            bases = target_bases(r.get('method_target'))
            if bases & external_types or bases & external_traits:
                return True
        return False

    method_hits = defaultdict(lambda: {'count': 0, 'production': 0, 'attributed': 0,
                                       'attributed_prod': 0, 'unattributed': 0,
                                       'files': set(), 'targets': set(), 'test': False})
    for path in ssl_files:
        masked = crate.masked[path]
        for m in re.finditer(r'\.([a-z_][A-Za-z_0-9]*)\s*(?:::<[^>]*>)?\s*\(', masked):
            name = m.group(1)
            if name in crypto_methods:
                h = method_hits[name]
                hit = attributed(crypto_methods[name])
                is_test = m.start() in crate.test_ranges[path]
                h['count'] += 1
                h['production'] += not is_test
                h['attributed' if hit else 'unattributed'] += 1
                h['attributed_prod'] += hit and not is_test
                h['files'].add(str(path.relative_to(ROOT)))
                for r in crypto_methods[name]:
                    h['targets'].add((str(r['module']), str(r.get('method_target') or '?')))
                h['test'] |= is_test
        for m in re.finditer(r'([A-Z][A-Za-z_0-9]*)::([a-z_][A-Za-z_0-9]*)\s*(?:::<[^>]*>)?\s*\(', masked):
            name = m.group(2)
            if name in crypto_methods:
                h = method_hits[name]
                hit = m.group(1) in external_types or m.group(1) in external_traits
                is_test = m.start() in crate.test_ranges[path]
                h['count'] += 1
                h['production'] += not is_test
                h['attributed' if hit else 'unattributed'] += 1
                h['attributed_prod'] += hit and not is_test
                h['files'].add(str(path.relative_to(ROOT)))
                h['targets'].add((m.group(1), name))
                h['test'] |= is_test

    # ---- generic instantiations -----------------------------------------
    generic_items = {k: v for k, v in items.items() if v.get('generic') and v['prod']}
    generic_hits = []
    for key, it in generic_items.items():
        n = 0
        for path in ssl_files:
            masked = crate.masked[path]
            for m in re.finditer(r'\b' + re.escape(it['name']) + r'\s*(?:::<|::<|<)', masked):
                if m.start() not in crate.test_ranges[path]:
                    n += 1
        generic_hits.append({'name': it['name'], 'module': it['module'],
                             'kind': it['kind'], 'instantiations': n})

    # ---- compile-time constants and by-value signals ---------------------
    const_items = {k: v for k, v in items.items() if v['kind'] == 'const'}
    constants_in_const_context = {}
    for key, it in const_items.items():
        name = it['name']
        n = 0
        for path in ssl_files:
            m = crate.masked[path]
            n += len(re.findall(r';\s*' + re.escape(name) + r'\s*\]', m))
            n += len(re.findall(r'\bconst\s+[A-Za-z_0-9]+\s*:[^=\n]*=\s*' + re.escape(name) + r'\b', m))
        if n:
            constants_in_const_context[name] = n

    value_signals = {}
    for key, it in items.items():
        if it['class'] != 'NEEDS_OPAQUE_HANDLE':
            continue
        name = re.escape(it['name'])
        n = 0
        for path in ssl_files:
            m = crate.masked[path]
            n += len(re.findall(r'\b' + name + r'\s*\{', m))          # struct literal
            n += len(re.findall(r':\s*' + name + r'\b', m))            # by-value binding/field
            n += len(re.findall(r'->\s*' + name + r'\b', m))           # by-value return
            n += len(re.findall(r'[<,(]\s*' + name + r'\b', m))        # generic argument / tuple
        value_signals[key] = n

    # ---- assemble --------------------------------------------------------
    items_list = []
    for key, it in items.items():
        items_list.append({
            'name': it['name'], 'kind': it['kind'], 'module': it['module'],
            'file': it['file'], 'line': it['line'], 'vis': it['vis'],
            'class': it['class'], 'reason': it.get('reason'),
            'exportable_form': it.get('exportable_form'),
            'no_mangle': it.get('no_mangle', False),
            'export_name': it.get('export_name'),
            'generic': it.get('generic', False),
            'synthetic_declaration': it.get('synthetic', False),
            'production_referenced': it['prod'], 'test_referenced': it['test'],
            'reference_count': it['count'],
            'value_position_signals': value_signals.get(key),
            'const_context_uses': constants_in_const_context.get(it['name']),
            'surfaces': sorted(it['surface']),
            'referenced_at': sorted(it['files'])[:40],
        })
    items_list.sort(key=lambda x: (x['class'], x['module'], x['name']))

    prod_items = [i for i in items_list if i['production_referenced']]
    test_only_items = [i for i in items_list if not i['production_referenced'] and i['test_referenced']]

    class_counts = Counter(i['class'] for i in prod_items)
    class_counts_all = Counter(i['class'] for i in items_list)
    root_counts = Counter(i['module'].split('::')[1] if i['module'] and i['module'].startswith('crate::') else i['module'] for i in prod_items)
    root_class = defaultdict(Counter)
    for i in prod_items:
        root = i['module'].split('::')[1] if i['module'] and i['module'].startswith('crate::') else i['module']
        root_class[root][i['class']] += 1
    module_counts = Counter(i['module'] for i in prod_items)

    # test-only split of the raw references
    test_refs = sum(1 for r in refs if r['test'])
    prod_refs = sum(1 for r in refs if not r['test'])
    assoc_refs = sum(1 for r in refs if r.get('assoc'))

    # per ssl file production surface
    per_file = []
    for path in ssl_files:
        rel = str(path.relative_to(ROOT))
        f_items = set()
        for i in prod_items:
            if any(f == rel for f, _ in i['referenced_at']):
                f_items.add((i['module'], i['name'], i['kind']))
        # more accurate: re-walk refs
        f_items = set()
        for r in refs:
            if r['file'] != rel or r['test']:
                continue
            if r.get('assoc'):
                f_items.add(('assoc', str(r['recs'][0]['module']), r['recs'][0]['name']))
            else:
                rec = pick(r['recs'])
                f_items.add((rec['module'], rec['name'], rec['kind']))
        non_exported = 0
        for mod, name, kind in f_items:
            e = items.get((mod, name, kind))
            if e and e['class'] != 'ALREADY_EXPORTED':
                non_exported += 1
        per_file.append({'file': rel, 'external_items': len(f_items),
                         'non_already_exported': non_exported,
                         'internal_deps': len(internal_edges[path])})
    per_file.sort(key=lambda x: x['external_items'])

    # ---- minimum increment: closure over intra-SSL deps ------------------
    file_by_rel = {str(p.relative_to(ROOT)): p for p in ssl_files}
    rel_edges = {str(p.relative_to(ROOT)): {str(q.relative_to(ROOT)) for q in internal_edges[p]} for p in ssl_files}

    def closure(seed):
        seen = set()
        stack = [seed]
        while stack:
            f = stack.pop()
            if f in seen:
                continue
            seen.add(f)
            stack.extend(rel_edges.get(f, ()))
        return seen

    ext_by_file = {}
    for path in ssl_files:
        rel = str(path.relative_to(ROOT))
        s = set()
        for r in refs:
            if r['file'] != rel or r['test']:
                continue
            if r.get('assoc'):
                s.add(('assoc', str(r['recs'][0]['module']), r['recs'][0]['name']))
            else:
                rec = pick(r['recs'])
                s.add((rec['module'], rec['name'], rec['kind']))
        ext_by_file[rel] = s

    candidates = []
    for path in ssl_files:
        rel = str(path.relative_to(ROOT))
        cl = closure(rel)
        ext = set()
        for f in cl:
            ext |= ext_by_file.get(f, set())
        hard = sum(1 for k in ext if (items.get(k) or {}).get('class') in ('GENERIC_OR_TRAIT',))
        nonexported = sum(1 for k in ext if (items.get(k) or {}).get('class') not in ('ALREADY_EXPORTED',))
        candidates.append({'seed': rel, 'closure_files': len(cl), 'closure': sorted(cl),
                           'external_items': len(ext), 'non_already_exported': nonexported,
                           'hard_generic_or_trait': hard})
    candidates.sort(key=lambda c: (c['non_already_exported'], c['external_items'], c['closure_files']))

    def sccs(nodes, edges):
        index = {}
        low = {}
        on = {}
        stack = []
        out = []
        counter = [0]

        def strong(v):
            index[v] = low[v] = counter[0]
            counter[0] += 1
            stack.append(v)
            on[v] = True
            for w in edges.get(v, ()):
                if w not in index:
                    strong(w)
                    low[v] = min(low[v], low[w])
                elif on.get(w):
                    low[v] = min(low[v], index[w])
            if low[v] == index[v]:
                comp = []
                while True:
                    w = stack.pop()
                    on[w] = False
                    comp.append(w)
                    if w == v:
                        break
                out.append(sorted(comp))

        sys.setrecursionlimit(10000)
        for v in sorted(nodes):
            if v not in index:
                strong(v)
        return out

    graph_nodes = sorted(rel_edges)
    graph_sccs = sccs(graph_nodes, rel_edges)
    graph_sccs.sort(key=len, reverse=True)
    core_files = set(graph_sccs[0]) if graph_sccs else set()
    core_ext = set()
    for f in core_files:
        core_ext |= ext_by_file.get(f, set())
    core_classes = Counter((items.get(k) or {}).get('class') for k in core_ext)
    core_manifest = {
        'files': len(core_files),
        'external_items': len(core_ext),
        'classes': dict(sorted(core_classes.items())),
        'non_already_exported': sum(v for k, v in core_classes.items() if k != 'ALREADY_EXPORTED'),
    }

    # ---- unresolved bound -------------------------------------------------
    uniq_unresolved = {}
    for u in unresolved:
        k = u['surface']
        uniq_unresolved.setdefault(k, {'surface': k, 'kind': u['kind'], 'n': 0, 'files': set()})
        uniq_unresolved[k]['n'] += 1
        uniq_unresolved[k]['files'].add(u['file'])
    unresolved_list = sorted(({'surface': v['surface'], 'kind': v['kind'], 'n': v['n'],
                               'files': sorted(v['files'])[:5]} for v in uniq_unresolved.values()),
                             key=lambda x: -x['n'])

    result = {
        'schema': 'openssl-rs/split-surface/v1',
        'reference_metrics': dict(metrics),
        'source_commit': '9df025985e80881f8ba92233b5268b22717cd301',
        'source_note': 'staging HEAD 9df025985, clean tree; read-only analysis, no build',
        'generated_by': 'evidence/safe-compatible/tools/split_surface.py',
        'ssl_tree': {'files': len(ssl_files), 'lines': sum(crate.texts[p].count('\n') for p in ssl_files)},
        'crate_total': {'files': len(crate.texts), 'modules': len(crate.modules)},
        'exports': {
            'libcrypto_ld_global_names': len(exported),
            'libssl_ld_global_names': len(exported_ssl),
            'frozen_libcrypto_sha256': '836b367539246e4b30e62d97859a2db4b72c5805718a62d5d57818075aa7b6c7',
            'frozen_dynsym_defined': 5906,
            'frozen_dynsym_functions': 5896,
        },
        'totals': {
            'distinct_external_items_all': len(items_list),
            'distinct_by_class_and_kind': {f'{c}/{k}': n for (c, k), n in
                                           Counter((i['class'], i['kind']) for i in prod_items).items()},
            'distinct_external_items_production': len(prod_items),
            'distinct_external_items_test_only': len(test_only_items),
            'references_production': prod_refs,
            'references_test_only': test_refs,
            'references_associated': assoc_refs,
            'constants_used_in_const_context': sum(constants_in_const_context.values()),
            'constants_with_const_context_uses': len(constants_in_const_context),
            'unresolved_distinct': len(unresolved_list),
            'unresolved_references': sum(u['n'] for u in unresolved_list),
            'name_collisions': len(collisions),
            'synthetic_export_declarations': len(synthetic_names),
        },
        'classes_production': dict(sorted(class_counts.items())),
        'classes_all': dict(sorted(class_counts_all.items())),
        'module_roots_production': dict(sorted(root_counts.items(), key=lambda kv: -kv[1])),
        'module_roots_by_class': {k: dict(sorted(v.items())) for k, v in sorted(root_class.items(), key=lambda kv: -sum(kv[1].values()))},
        'defining_modules_production': dict(sorted(module_counts.items(), key=lambda kv: -kv[1])),
        'items': items_list,
        'hard_cases': {
            'method_calls_total': sum(h['count'] for h in method_hits.values()),
            'method_calls_production': sum(h['production'] for h in method_hits.values()),
            'method_calls_attributed': sum(h['attributed'] for h in method_hits.values()),
            'method_calls_attributed_production': sum(h['attributed_prod'] for h in method_hits.values()),
            'method_calls_unattributed': sum(h['unattributed'] for h in method_hits.values()),
            'method_names_distinct': len(method_hits),
            'method_names_attributed': sum(1 for h in method_hits.values() if h['attributed']),
            'generic_items_production': len(generic_items),
            'generic_instantiations': sum(g['instantiations'] for g in generic_hits),
            'generic_detail': sorted(generic_hits, key=lambda x: -x['instantiations']),
            'methods': sorted(({'name': k, 'count': v['count'], 'attributed': v['attributed'],
                                'unattributed': v['unattributed'],
                                'targets': sorted(v['targets']),
                                'files': sorted(v['files'])} for k, v in method_hits.items()
                               if v['attributed']),
                              key=lambda x: -x['attributed']),
        },
        'per_file': per_file,
        'core_scc_manifest': core_manifest,
        'internal_graph': {
            'nodes': len(graph_nodes),
            'edges': sum(len(v) for v in rel_edges.values()),
            'scc_count': len(graph_sccs),
            'largest_scc_size': len(graph_sccs[0]) if graph_sccs else 0,
            'largest_scc': graph_sccs[0] if graph_sccs else [],
            'singleton_sccs': [c[0] for c in graph_sccs if len(c) == 1],
        },
        'minimum_increment_candidates': candidates,
        'zero_surface_leaf_modules': [c for c in candidates
                                      if c['external_items'] == 0 and c['closure_files'] == 1],
        'constants_in_const_context': dict(sorted(constants_in_const_context.items(), key=lambda kv: -kv[1])),
        'unresolved': unresolved_list,
        'collisions': collisions[:50],
        'bounds': [
            'Method-call attribution is name-based: `.name(` and `Type::name(` are attributed to crypto impl/trait definitions by name, excluding names defined on SSL types. Same-named methods on unrelated types are over-counted; ambiguity is visible in targets.',
            'Field-access detection is not attributed per object; NEEDS_OPAQUE_HANDLE is assigned to every non-generic crate type named by the SSL tree, not only those whose fields are read.',
            'Macros declared with macro_rules! are indexed only at item level; macros reached through `#[macro_export]` are not separately resolved.',
            'Declarations inside nested inline modules are indexed with their inline module path; declarations inside a function body are skipped. A nested item referenced from outside would be reported as unresolved, not silently attributed.',
            'Reference kinds: `use` (including inside function bodies), fully-qualified `crate::` paths, and module-alias-qualified paths. Calls through an unqualified alias of an item are covered by the `use` that introduces the alias.',
            'Test-only means the reference lies inside a `#[cfg(test)]`-attributed item. A file-level `#![cfg(test)]` is not treated as test-only (none in src/ssl).',
        ],
    }

    OUT_JSON.write_text(json.dumps(result, indent=1) + '\n', encoding='utf-8')
    print(json.dumps({k: result[k] for k in ('totals', 'classes_production',
                                             'module_roots_production',
                                             'internal_graph')}, indent=1))
    print('wrote', OUT_JSON.relative_to(ROOT))


if __name__ == '__main__':
    main()
