#!/usr/bin/env python3
"""Cross-check the ABI signatures in ``src/crypto_abi.rs`` against their definitions.

Why this exists
---------------
``SSL-ABI-SIGNATURE-PARITY`` is open because the definition-side ``const _``
coercions in ``src/crypto_abi.rs`` are compiled only in the crypto
configuration.  In the SSL build the declarations are therefore checked to
*parse* but not to agree with the implementation.  This tool supplies the
missing, build-independent half: it reads the two sides from source text and
compares them without invoking ``rustc`` or ``cargo``.

What it reports
---------------
For every symbol that carries a definition-side coercion
(``const _: ... = crate::path::SYMBOL;``) it emits::

    {"SYMBOL": {"declaration": "(...)", "definition": "(...)", "status": ...}}

``status`` is ``agree``, ``disagree`` or ``unresolved``.  ``unresolved`` means
the resolver could not locate the definition (a tool limitation, not a pass).
Types are normalised to a **fully qualified** identity: whitespace is collapsed,
every inline ``crate::a::b::T`` path is canonicalised through ``pub use``
re-export chains, and every bare name is resolved through the defining file's
``use`` graph (or its own local ``struct``/``enum``/``type`` declarations).  A
name that cannot be resolved stays bare.  Two types that share a final segment
but resolve to different paths therefore **do not** match: they are reported as
a disagreement, never silently absorbed as equal.

What it does not do
-------------------
It does not compile anything, so it says nothing about layout, ABI, calling
convention or symbol visibility.  The compiler coercion remains authoritative
in the crypto configuration; this is a source-level parity check that every
build can run.

SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Optional, Tuple


# --------------------------------------------------------------------------
# Lexical helpers
# --------------------------------------------------------------------------


def strip_comments(text: str) -> str:
    """Remove ``//`` and nested ``/* ... */`` comments, preserving strings."""
    out: List[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == '"':
            out.append(ch)
            i += 1
            while i < n:
                out.append(text[i])
                if text[i] == "\\" and i + 1 < n:
                    out.append(text[i + 1])
                    i += 2
                    continue
                if text[i] == '"':
                    i += 1
                    break
                i += 1
        elif text.startswith("//", i):
            j = text.find("\n", i)
            if j < 0:
                break
            i = j
        elif text.startswith("/*", i):
            depth = 1
            i += 2
            while i < n and depth:
                if text.startswith("/*", i):
                    depth += 1
                    i += 2
                elif text.startswith("*/", i):
                    depth -= 1
                    i += 2
                else:
                    i += 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def find_matching(text: str, open_idx: int, open_ch: str, close_ch: str) -> int:
    """Return the index of the delimiter matching ``text[open_idx]``."""
    depth = 0
    i = open_idx
    while i < len(text):
        ch = text[i]
        if ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def split_top_level(text: str, sep: str = ",") -> List[str]:
    """Split on ``sep`` ignoring commas inside parens, generics and brackets."""
    parts: List[str] = []
    start = 0
    depth = 0
    i = 0
    while i < len(text):
        ch = text[i]
        if ch in "(<[":
            depth += 1
        elif ch in ")>]":
            # ``->`` and ``=>`` are arrows, not generic closers.
            if ch == ">" and i > 0 and text[i - 1] in "-=":
                pass
            else:
                depth -= 1
        elif ch == sep and depth == 0:
            parts.append(text[start:i])
            start = i + 1
        i += 1
    parts.append(text[start:])
    return parts


def _param_type(part: str) -> str:
    """Drop a parameter name and its attributes, returning only the type."""
    part = re.sub(r"#\[[^\]]*\]", " ", part).strip()
    depth = 0
    i = 0
    while i < len(part):
        ch = part[i]
        if ch in "(<[":
            depth += 1
        elif ch in ")>]":
            if ch == ">" and i > 0 and part[i - 1] in "-=":
                pass
            else:
                depth -= 1
        elif ch == ":" and depth == 0:
            # Skip ``::`` path separators; the first single colon is the split.
            if (i + 1 < len(part) and part[i + 1] == ":") or (
                i > 0 and part[i - 1] == ":"
            ):
                i += 1
                continue
            return part[i + 1 :].strip()
        i += 1
    return part


def _canon_type(raw: str) -> str:
    # Whitespace is not significant; path qualification is (see ``_qualify``).
    text = re.sub(r"\s+", " ", raw).strip()
    # Formatting inside expanded fn-pointer types is not significant.
    text = re.sub(r"\(\s+", "(", text)
    text = re.sub(r"\s+\)", ")", text)
    text = re.sub(r",\s*(?=[)>])", "", text)
    text = re.sub(r",\s*", ", ", text)
    return text


def _type_key(raw: str) -> str:
    key = re.sub(r"\s+", "", raw)
    return re.sub(r",(?=[)>])", "", key)


# --------------------------------------------------------------------------
# Fully qualified type identity (import / re-export aware)
# --------------------------------------------------------------------------


def _expand_use(expr: str) -> List[Tuple[str, str]]:
    """Expand one ``use`` target into ``(local_name, crate_path)`` pairs."""
    expr = expr.strip()
    if expr.endswith("*") or expr == "*":
        return []
    brace = expr.find("{")
    if brace >= 0:
        prefix = expr[:brace].strip()
        body = expr[brace + 1 : expr.rfind("}")]
        out: List[Tuple[str, str]] = []
        for item in split_top_level(body):
            item = item.strip()
            if not item or item == "*":
                continue
            joiner = "" if prefix.endswith("::") else "::"
            out.extend(_expand_use(prefix + joiner + item))
        return out
    alias = re.match(r"^(.*?)\s+as\s+([A-Za-z_][A-Za-z0-9_]*)$", expr)
    if alias:
        return [(alias.group(2), re.sub(r"\s+", "", alias.group(1)))]
    path = re.sub(r"\s+", "", expr)
    return [(path.rsplit("::", 1)[-1], path)]


def _resolve_relative(
    path: str,
    module: Tuple[str, ...],
    local_module: Optional[Callable[[Tuple[str, ...]], bool]] = None,
) -> Optional[str]:
    """Turn a ``use`` path into a crate path.

    ``crate::``/``self::``/``super::`` are resolved lexically.  A path that
    begins with a bare identifier is an *edition-2018 uniform path*: it names
    either an extern crate or a module local to the current one.  Only the
    latter is a crate path, so the caller supplies ``local_module`` to ask the
    filesystem.  Without it a bare path stays unresolved, as before.
    """
    parts = path.split("::")
    if not parts:
        return None
    if parts[0] == "crate":
        resolved: List[str] = list(parts[1:])
    elif parts[0] == "self":
        resolved = [*module, *parts[1:]]
    elif parts[0] == "super":
        base = list(module)
        i = 0
        while i < len(parts) and parts[i] == "super":
            if base:
                base.pop()
            i += 1
        resolved = [*base, *parts[i:]]
    elif (
        local_module is not None
        and len(parts) >= 2
        and local_module(tuple([*module, *parts[:-1]]))
    ):
        resolved = [*module, *parts]
    else:
        return None
    return "crate::" + "::".join(resolved)


def _parse_uses(
    text: str,
    require_pub: bool,
    module: Tuple[str, ...] = (),
    local_module: Optional[Callable[[Tuple[str, ...]], bool]] = None,
) -> Dict[str, str]:
    """Map local names to crate paths from a file's ``use`` statements."""
    clean = strip_comments(text)
    visibility = (
        r"pub(?:\s*\([^)]*\))?\s+"
        if require_pub
        else r"(?:pub(?:\s*\([^)]*\))?\s+)?"
    )
    pattern = re.compile(
        r"\b" + visibility + r"use\s+([^;]+?)\s*;",
        re.DOTALL,
    )
    imports: Dict[str, str] = {}
    for match in pattern.finditer(clean):
        for local, path in _expand_use(match.group(1)):
            resolved = _resolve_relative(path, module, local_module)
            if resolved is not None:
                imports.setdefault(local, resolved)
    return imports


def parse_local_imports(
    text: str,
    module: Tuple[str, ...] = (),
    local_module: Optional[Callable[[Tuple[str, ...]], bool]] = None,
) -> Dict[str, str]:
    """Map names imported into a file (``use`` or ``pub use``)."""
    return _parse_uses(
        text, require_pub=False, module=module, local_module=local_module
    )


def parse_reexports(
    text: str,
    module: Tuple[str, ...] = (),
    local_module: Optional[Callable[[Tuple[str, ...]], bool]] = None,
) -> Dict[str, str]:
    """Map names a module re-exports with ``pub use``."""
    return _parse_uses(
        text, require_pub=True, module=module, local_module=local_module
    )


def parse_glob_imports(text: str, module: Tuple[str, ...] = ()) -> Tuple[Tuple[str, ...], ...]:
    """Return the module paths named by ``use ...::*;`` glob imports."""
    clean = strip_comments(text)
    pattern = re.compile(
        r"\b(?:pub(?:\s*\([^)]*\))?\s+)?use\s+((?:crate|self|super)::[^;]*?\*)\s*;",
        re.DOTALL,
    )
    modules: List[Tuple[str, ...]] = []
    for match in pattern.finditer(clean):
        stem = re.sub(r"\s+", "", match.group(1))[:-1].rstrip(":")
        resolved = _resolve_relative(stem, module)
        if resolved is None:
            continue
        parts = tuple(resolved.split("::")[1:])
        if parts not in modules:
            modules.append(parts)
    return tuple(modules)


class Canonicalizer:
    """Follow ``pub use`` chains to a type's defining crate path."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self._reexports: Dict[Tuple[str, ...], Dict[str, str]] = {}
        self._texts: Dict[Tuple[str, ...], str] = {}

    def _module_file(self, module: Tuple[str, ...]) -> Optional[Path]:
        if not module:
            return None
        target = (self.root / "src").joinpath(*module)
        for candidate in (target.with_suffix(".rs"), target / "mod.rs"):
            if candidate.is_file():
                return candidate
        return None

    def _module_text(self, module: Tuple[str, ...]) -> str:
        if module not in self._texts:
            path = self._module_file(module)
            self._texts[module] = (
                path.read_text(encoding="utf-8") if path else ""
            )
        return self._texts[module]

    def _module_reexports(self, module: Tuple[str, ...]) -> Dict[str, str]:
        if module not in self._reexports:
            self._reexports[module] = parse_reexports(
                self._module_text(module), module, self.module_exists
            )
        return self._reexports[module]

    def module_exists(self, module: Tuple[str, ...]) -> bool:
        """Whether ``crate::<module>`` names a real source module."""
        return self._module_file(module) is not None

    def exports(self, name: str, module: Tuple[str, ...]) -> Optional[str]:
        """Return the canonical path of ``name`` if ``module`` exports it."""
        reexported = self._module_reexports(module).get(name)
        if reexported is not None:
            return self.canonical_path(reexported)
        text = strip_comments(self._module_text(module))
        if re.search(
            r"\bpub\s+(?:struct|enum|union|trait|type)\s+"
            + re.escape(name)
            + r"\b",
            text,
        ):
            return self.canonical_path(
                "crate::" + "::".join([*module, name])
            )
        return None

    def canonical_path(self, path: str) -> str:
        parts = path.split("::")
        if not parts or parts[0] != "crate":
            return path
        seen = set()
        module = tuple(parts[1:-1])
        leaf = parts[-1]
        full = "crate::" + "::".join([*module, leaf])
        while full not in seen:
            seen.add(full)
            target = self._module_reexports(module).get(leaf)
            if target is None:
                break
            full = target
            parts = full.split("::")
            module = tuple(parts[1:-1])
            leaf = parts[-1]
        return full


@dataclass(frozen=True)
class Scope:
    """The module a type text appears in, used to resolve bare type names."""

    module: Tuple[str, ...] = ()
    imports: Dict[str, str] = field(default_factory=dict)
    defined: frozenset = field(default_factory=frozenset)
    globs: Tuple[Tuple[str, ...], ...] = ()
    canon: Optional[Canonicalizer] = None
    aliases: Optional["AliasResolver"] = None


_QUALIFIED_TOKEN = re.compile(
    r"(?:[A-Za-z_][A-Za-z0-9_]*::)+[A-Za-z_][A-Za-z0-9_]*"
)


def _qualify(text: str, scope: Scope) -> str:
    """Resolve every type name in ``text`` to a fully qualified crate path."""
    canon = scope.canon

    def canonical(path: str) -> str:
        return canon.canonical_path(path) if canon is not None else path

    def replace_path(match: "re.Match[str]") -> str:
        path = match.group(0)
        parts = path.split("::")
        if parts[0] == "crate":
            return canonical(path)
        if parts[0] == "self":
            return canonical("::".join(["crate", *scope.module, *parts[1:]]))
        if parts[0] == "super":
            # ``super::`` climbs out of the module the text appears in; without
            # this a definition-side ``super::T`` never meets its absolute path.
            base = list(scope.module)
            i = 0
            while i < len(parts) and parts[i] == "super":
                if base:
                    base.pop()
                i += 1
            return canonical("::".join(["crate", *base, *parts[i:]]))
        return path

    text = _QUALIFIED_TOKEN.sub(replace_path, text)

    def replace_bare(name: str, base: str) -> str:
        return re.sub(
            r"(?<![A-Za-z0-9_:])" + re.escape(name) + r"(?![A-Za-z0-9_:])",
            base,
            text,
        )

    for local, target in scope.imports.items():
        text = replace_bare(local, canonical(target))
    for name in scope.defined:
        if name in scope.imports:
            continue
        local_path = "crate::" + "::".join([*scope.module, name])
        text = replace_bare(name, canonical(local_path))
    if scope.globs and canon is not None:
        bare = sorted(
            set(
                re.findall(
                    r"(?<![A-Za-z0-9_:])[A-Za-z_][A-Za-z0-9_]*(?![A-Za-z0-9_:])",
                    text,
                )
            )
        )
        for token in bare:
            if token in scope.imports or token in scope.defined:
                continue
            for module in scope.globs:
                resolved = canon.exports(token, module)
                if resolved is not None:
                    text = replace_bare(token, resolved)
                    break
    return text


_ALIAS_DEPTH = 8


def parse_type_aliases(text: str) -> Dict[str, str]:
    """Return ``type NAME = <type>;`` aliases defined in one source file."""
    clean = strip_comments(text)
    aliases: Dict[str, str] = {}
    for match in re.finditer(r"\btype\s+([A-Za-z_][A-Za-z0-9_]*)", clean):
        i = match.end()
        while i < len(clean) and clean[i].isspace():
            i += 1
        if i < len(clean) and clean[i] == "<":
            close = find_matching(clean, i, "<", ">")
            if close < 0:
                continue
            i = close + 1
        while i < len(clean) and clean[i].isspace():
            i += 1
        if i >= len(clean) or clean[i] != "=":
            continue
        i += 1
        depth = 0
        k = i
        while k < len(clean):
            ch = clean[k]
            if ch in "(<[":
                depth += 1
            elif ch in ")>]":
                if ch == ">" and k > 0 and clean[k - 1] in "-=":
                    pass
                else:
                    depth -= 1
            elif ch == ";" and depth == 0:
                break
            k += 1
        aliases[match.group(1)] = _canon_type(clean[i:k])
    return aliases


def expand_aliases(
    text: str, aliases: Dict[str, str], depth: int = 0
) -> str:
    """Replace locally-defined type aliases with their canonical definitions."""
    if depth >= _ALIAS_DEPTH or not aliases:
        return text
    out: List[str] = []
    changed = False
    i = 0
    while i < len(text):
        match = re.match(r"[A-Za-z_][A-Za-z0-9_]*", text[i:])
        if match:
            name = match.group(0)
            if name in aliases:
                out.append(expand_aliases(aliases[name], aliases, depth + 1))
                changed = True
            else:
                out.append(name)
            i += len(name)
        else:
            out.append(text[i])
            i += 1
    result = "".join(out)
    return _canon_type(result) if changed else text


class AliasResolver:
    """Expand fully-qualified references to ``type`` aliases defined elsewhere.

    A signature may name a type through an imported alias
    (``use crate::asn1::layout::D2iOfVoid;``).  ``_qualify`` resolves that name
    to the alias's defining path, but a path is still the alias, not its
    expansion.  This resolver follows such a path into its defining module and
    returns the expansion qualified in that module's own scope, so a caller and
    a definition that spell the same underlying type differently compare equal.
    """

    def __init__(self, canon: Canonicalizer) -> None:
        self.canon = canon
        self._aliases: Dict[Tuple[str, ...], Dict[str, str]] = {}
        self._scopes: Dict[Tuple[str, ...], Scope] = {}

    def _text(self, module: Tuple[str, ...]) -> str:
        if module:
            return self.canon._module_text(module)
        path = self.canon.root / "src" / "lib.rs"
        return path.read_text(encoding="utf-8") if path.is_file() else ""

    def _aliases_for(self, module: Tuple[str, ...]) -> Dict[str, str]:
        if module not in self._aliases:
            self._aliases[module] = parse_type_aliases(self._text(module))
        return self._aliases[module]

    def _scope_for(self, module: Tuple[str, ...]) -> Scope:
        if module not in self._scopes:
            clean = strip_comments(self._text(module))
            self._scopes[module] = Scope(
                module=module,
                imports=parse_local_imports(clean, module, self.canon.module_exists),
                defined=frozenset(
                    re.findall(
                        r"\b(?:struct|enum|union|trait)\s+"
                        r"([A-Za-z_][A-Za-z0-9_]*)",
                        clean,
                    )
                ),
                globs=parse_glob_imports(clean, module),
                canon=self.canon,
                aliases=self,
            )
        return self._scopes[module]

    def expand(
        self,
        path: str,
        depth: int = 0,
        seen: frozenset = frozenset(),
    ) -> Optional[str]:
        """Return the expansion of ``path`` if it names a visible alias.

        ``seen`` carries the alias paths on the current expansion chain: a
alias that expands to itself (directly or through others) stops at the
        repeated path instead of recursing forever.
        """
        parts = path.split("::")
        if len(parts) < 2 or parts[0] != "crate":
            return None
        module = tuple(parts[1:-1])
        leaf = parts[-1]
        aliases = self._aliases_for(module)
        if leaf not in aliases:
            return None
        if depth >= _ALIAS_DEPTH or path in seen:
            return None
        scope = self._scope_for(module)
        expansion = expand_aliases(_canon_type(aliases[leaf]), aliases)
        expansion = _qualify(expansion, scope)
        return _expand_qualified_aliases(
            expansion, self, depth + 1, seen | {path}
        )


_QUALIFIED_ALIAS = re.compile(
    r"(?<![A-Za-z0-9_])crate(?:::[A-Za-z_][A-Za-z0-9_]*)+"
)


def _expand_qualified_aliases(
    text: str,
    resolver: Optional[AliasResolver],
    depth: int = 0,
    seen: frozenset = frozenset(),
) -> str:
    """Expand fully-qualified ``type`` aliases already present in ``text``."""
    if resolver is None or depth >= _ALIAS_DEPTH:
        return text

    changed = False

    def replace(match: "re.Match[str]") -> str:
        nonlocal changed
        expansion = resolver.expand(match.group(0), depth, seen)
        if expansion is None:
            return match.group(0)
        changed = True
        return expansion

    result = _QUALIFIED_ALIAS.sub(replace, text)
    return _canon_type(result) if changed else text


@dataclass(frozen=True)
class Signature:
    params: Tuple[str, ...]
    ret: str

    def render(self) -> str:
        return "(" + ", ".join(self.params) + ") -> " + self.ret

    def key(self) -> Tuple[Tuple[str, ...], str]:
        return (
            tuple(_type_key(p) for p in self.params),
            _type_key(self.ret),
        )


def _signature_from_params(
    params_raw: str,
    ret_raw: str,
    aliases: Optional[Dict[str, str]] = None,
    scope: Optional[Scope] = None,
) -> Signature:
    aliases = aliases or {}
    params: List[str] = []
    for part in split_top_level(params_raw):
        part = part.strip()
        if not part:
            continue
        if part == "...":
            params.append("...")
        else:
            canon = expand_aliases(_canon_type(_param_type(part)), aliases)
            if scope is not None:
                canon = _qualify(canon, scope)
                canon = _expand_qualified_aliases(canon, scope.aliases)
            params.append(canon)
    ret = _canon_type(ret_raw) if ret_raw.strip() else "()"
    ret = expand_aliases(ret, aliases)
    if scope is not None:
        ret = _qualify(ret, scope)
        ret = _expand_qualified_aliases(ret, scope.aliases)
    return Signature(tuple(params), ret)


def parse_fn_at(
    text: str, fn_idx: int
) -> Optional[Tuple[Optional[str], str, str]]:
    """Parse ``fn [name](params) [-> ret]`` starting at ``fn_idx``."""
    i = fn_idx + 2
    while i < len(text) and text[i].isspace():
        i += 1
    name: Optional[str] = None
    if i < len(text) and text[i] != "(":
        match = re.match(r"[A-Za-z_][A-Za-z0-9_]*", text[i:])
        if not match:
            return None
        name = match.group(0)
        i += len(name)
        while i < len(text) and text[i].isspace():
            i += 1
    if i >= len(text) or text[i] != "(":
        return None
    close = find_matching(text, i, "(", ")")
    if close < 0:
        return None
    params_raw = text[i + 1 : close]
    j = close + 1
    while j < len(text) and text[j].isspace():
        j += 1
    ret_raw = ""
    if text.startswith("->", j):
        j += 2
        depth = 0
        k = j
        while k < len(text):
            ch = text[k]
            if ch in "(<[":
                depth += 1
            elif ch in ")>]":
                if ch == ">" and k > 0 and text[k - 1] in "-=":
                    pass
                else:
                    depth -= 1
            elif depth == 0 and ch in "{;":
                break
            k += 1
        ret_raw = text[j:k]
    return name, params_raw, ret_raw


def _signature_from_fn_type(
    fn_type: str,
    aliases: Optional[Dict[str, str]] = None,
    scope: Optional[Scope] = None,
) -> Optional[Signature]:
    match = re.search(r"\bfn\b", fn_type)
    if not match:
        return None
    parsed = parse_fn_at(fn_type, match.start())
    if not parsed:
        return None
    _, params_raw, ret_raw = parsed
    return _signature_from_params(params_raw, ret_raw, aliases, scope)


# --------------------------------------------------------------------------
# Parsing the two sides
# --------------------------------------------------------------------------


_EXTERN_BLOCK = re.compile(r'(?:unsafe\s+)?extern\s+"C"\s*\{')


def parse_declarations(
    text: str,
    aliases: Optional[Dict[str, str]] = None,
    scope: Optional[Scope] = None,
) -> Dict[str, Signature]:
    """Return every symbol declared in an ``extern "C"`` block."""
    clean = strip_comments(text)
    aliases = aliases if aliases is not None else parse_type_aliases(text)
    declarations: Dict[str, Signature] = {}
    for block in _EXTERN_BLOCK.finditer(clean):
        open_idx = clean.index("{", block.start())
        close = find_matching(clean, open_idx, "{", "}")
        if close < 0:
            continue
        body = clean[open_idx + 1 : close]
        for match in re.finditer(r"\bfn\b", body):
            parsed = parse_fn_at(body, match.start())
            if not parsed:
                continue
            name, params_raw, ret_raw = parsed
            if name is None:
                # A function-pointer type inside a parameter, not a declaration.
                continue
            declarations[name] = _signature_from_params(
                params_raw, ret_raw, aliases, scope
            )
    return declarations


@dataclass(frozen=True)
class Coercion:
    declared_type: str
    rhs: str


def parse_coercions(text: str) -> List[Coercion]:
    """Return every ``const _: <fn type> = <path>;`` item."""
    clean = strip_comments(text)
    coercions: List[Coercion] = []
    token = "const _:"
    position = 0
    while True:
        start = clean.find(token, position)
        if start < 0:
            break
        eq = clean.find("=", start + len(token))
        semi = clean.find(";", eq + 1) if eq >= 0 else -1
        if eq < 0 or semi < 0:
            break
        declared_type = clean[start + len(token) : eq].strip()
        rhs = clean[eq + 1 : semi].strip()
        coercions.append(Coercion(declared_type, rhs))
        position = semi + 1
    return coercions


def parse_definition_refs(coercions: Iterable[Coercion]) -> Dict[str, List[str]]:
    """Map each symbol to the module segments named by its definition coercion."""
    refs: Dict[str, List[str]] = {}
    for coercion in coercions:
        rhs = re.sub(r"\s+", "", coercion.rhs)
        if not rhs.startswith("crate::"):
            continue
        parts = rhs.split("::")
        if len(parts) < 3:
            continue
        symbol = parts[-1]
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", symbol):
            continue
        refs[symbol] = parts[1:-1]
    return refs


def parse_declaration_coercion_types(
    coercions: Iterable[Coercion],
    aliases: Optional[Dict[str, str]] = None,
    scope: Optional[Scope] = None,
) -> Dict[str, Signature]:
    """Fallback declaration types taken from bare-symbol coercions."""
    aliases = aliases or {}
    fallback: Dict[str, Signature] = {}
    for coercion in coercions:
        rhs = re.sub(r"\s+", "", coercion.rhs)
        if rhs.startswith("crate::") or not re.fullmatch(
            r"[A-Za-z_][A-Za-z0-9_]*", rhs
        ):
            continue
        signature = _signature_from_fn_type(coercion.declared_type, aliases, scope)
        if signature is not None:
            fallback.setdefault(rhs, signature)
    return fallback


def _mask_strings(text: str) -> str:
    """Blank the contents of ``"..."`` literals, preserving offsets.

    Structural scanning (macro bodies and invocations) must not be confused by
    braces, commas or ``macro!``-looking text inside a string.  The mask keeps
    the same length so indices still address the original text.
    """
    out = list(text)
    i = 0
    n = len(text)
    while i < n:
        if text[i] != '"':
            i += 1
            continue
        out[i] = " "
        i += 1
        while i < n:
            if text[i] == "\\" and i + 1 < n:
                out[i] = out[i + 1] = " "
                i += 2
                continue
            ch = text[i]
            out[i] = " "
            i += 1
            if ch == '"':
                break
    return "".join(out)


_MACRO_PARAM = re.compile(
    r"\$([A-Za-z_][A-Za-z0-9_]*)\s*:\s*([A-Za-z_][A-Za-z0-9_]*)"
)


def _parse_macro_arms(clean_body: str, masked_body: str) -> List[Tuple[List[str], str]]:
    """Parse ``(pattern) => { expansion }`` arms of one ``macro_rules!``.

    Returns ``(parameter names, expansion text)`` per arm.  An arm containing a
    repetition (``$(...)``) or any shape this parser does not understand makes
    the whole macro ineligible, so an unproven expansion is never guessed.
    """
    arms: List[Tuple[List[str], str]] = []
    i = 0
    n = len(masked_body)
    while i < n:
        while i < n and masked_body[i] in " \t\r\n;":
            i += 1
        if i >= n:
            break
        if masked_body[i] != "(":
            return []
        close = find_matching(masked_body, i, "(", ")")
        if close < 0:
            return []
        pattern = clean_body[i + 1 : close]
        j = close + 1
        while j < n and masked_body[j].isspace():
            j += 1
        if not masked_body.startswith("=>", j):
            return []
        j += 2
        while j < n and masked_body[j].isspace():
            j += 1
        if j >= n or masked_body[j] not in "{([":
            return []
        open_ch = masked_body[j]
        close_ch = {"{": "}", "(": ")", "[": "]"}[open_ch]
        end = find_matching(masked_body, j, open_ch, close_ch)
        if end < 0:
            return []
        expansion = clean_body[j + 1 : end]
        if "$(" in pattern or "$(" in expansion or "$[" in expansion:
            return []
        params = [param for param, _kind in _MACRO_PARAM.findall(pattern)]
        arms.append((params, expansion))
        i = end + 1
    return arms


def _parse_macro_defs(text: str) -> Dict[str, List[Tuple[List[str], str]]]:
    """Return ``macro_name -> arms`` for the ``macro_rules!`` in one file."""
    clean = strip_comments(text)
    masked = _mask_strings(clean)
    defs: Dict[str, List[Tuple[List[str], str]]] = {}
    for match in re.finditer(
        r"\bmacro_rules!\s*([A-Za-z_][A-Za-z0-9_]*)\s*\{", masked
    ):
        name = match.group(1)
        brace = masked.find("{", match.end() - 1)
        end = find_matching(masked, brace, "{", "}")
        if end < 0:
            continue
        arms = _parse_macro_arms(clean[brace + 1 : end], masked[brace + 1 : end])
        if arms:
            defs[name] = arms
    return defs


def _substitute_macro(
    expansion: str, bindings: Dict[str, str]
) -> Optional[str]:
    """Textually substitute metavariables, or return ``None`` if unsure.

    A metavariable left unbound (``$crate``, an omitted arm parameter) or any
    residual repetition sigil means the true expansion is not established by
    this simple template rule, so the caller must decline.
    """
    if re.search(r"\$\(|\$\[|\$\{", expansion):
        return None

    def replace(match: "re.Match[str]") -> str:
        name = match.group(1)
        return bindings.get(name, match.group(0))

    substituted = re.sub(r"\$([A-Za-z_][A-Za-z0-9_]*)", replace, expansion)
    if re.search(r"\$(?:[A-Za-z_]|\(|\[|\{)", substituted):
        return None
    return substituted


def _find_fn_signature(
    clean: str,
    symbol: str,
    aliases: Dict[str, str],
    scope: Scope,
) -> Optional[Signature]:
    """Score every ``fn SYMBOL(...)`` in already comment-stripped text."""
    pattern = re.compile(r"\bfn\s+" + re.escape(symbol) + r"\s*\(")
    best: Optional[Signature] = None
    best_score = -1
    for match in pattern.finditer(clean):
        parsed = parse_fn_at(clean, match.start())
        if not parsed:
            continue
        name, params_raw, ret_raw = parsed
        if name != symbol:
            continue
        prefix = clean[max(0, match.start() - 200) : match.start()]
        score = 0
        if re.search(r'extern\s+"C"', prefix):
            score += 2
        if re.search(r"\bpub\b", prefix):
            score += 1
        if score > best_score:
            best_score = score
            best = _signature_from_params(params_raw, ret_raw, aliases, scope)
    return best


def _macro_definitions(
    clean: str, scope: Scope
) -> Dict[str, List[Tuple[List[str], str]]]:
    """Collect macros defined here and those imported by name into this module."""
    defs = _parse_macro_defs(clean)
    canon = scope.canon
    if canon is None:
        return defs
    for name, path in scope.imports.items():
        if name in defs:
            continue
        parts = path.split("::")
        if parts[0] != "crate" or len(parts) < 3 or parts[-1] != name:
            continue
        found = _parse_macro_defs(canon._module_text(tuple(parts[1:-1])))
        if name in found:
            defs[name] = found[name]
    return defs


def _split_macro_args(clean: str, masked: str) -> List[str]:
    """Split macro arguments on top-level commas, ignoring string contents.

    ``masked`` must be ``_mask_strings(clean)``; the split points come from
    ``masked`` so a comma inside a doc string is not a separator, but the
    returned slices are taken from ``clean`` so arguments keep their text.
    """
    parts: List[str] = []
    start = 0
    depth = 0
    i = 0
    while i < len(masked):
        ch = masked[i]
        if ch in "(<[":
            depth += 1
        elif ch in ")>]":
            if ch == ">" and i > 0 and masked[i - 1] in "-=":
                pass
            else:
                depth -= 1
        elif ch == "," and depth == 0:
            parts.append(clean[start:i])
            start = i + 1
        i += 1
    parts.append(clean[start:])
    return parts


def _expand_macro_definitions(
    clean: str,
    symbol: str,
    aliases: Dict[str, str],
    scope: Scope,
) -> Optional[Signature]:
    """Resolve ``symbol`` from a deterministic macro invocation.

    Only single-arm (or uniquely arity-matched) templates without repetition
    are expanded.  The substituted body is parsed by the same signature code
    as a literal definition, so type identity is enforced exactly as before.
    """
    masked = _mask_strings(clean)
    defs = _macro_definitions(clean, scope)
    signatures: List[Signature] = []
    for name, arms in defs.items():
        for inv in re.finditer(r"\b" + re.escape(name) + r"\s*!", masked):
            j = inv.end()
            while j < len(masked) and masked[j].isspace():
                j += 1
            if j >= len(masked) or masked[j] not in "([{":
                continue
            open_ch = masked[j]
            close_ch = {"(": ")", "[": "]", "{": "}"}[open_ch]
            end = find_matching(masked, j, open_ch, close_ch)
            if end < 0:
                continue
            args = _split_macro_args(
                clean[j + 1 : end], masked[j + 1 : end]
            )
            matching = [arm for arm in arms if len(arm[0]) == len(args)]
            if len(matching) != 1:
                # No arm (wrong arity) or several indistinguishable arms: the
                # expansion is not determined, so decline rather than guess.
                continue
            params, expansion = matching[0]
            expanded = _substitute_macro(
                expansion, dict(zip(params, args))
            )
            if expanded is None:
                continue
            signature = _find_fn_signature(
                strip_comments(expanded), symbol, aliases, scope
            )
            if signature is not None:
                signatures.append(signature)
    if not signatures:
        return None
    if len({sig.key() for sig in signatures}) != 1:
        # Two invocations in the same module disagree about the same symbol;
        # no single expansion can be attributed, so decline.
        return None
    return signatures[0]


def parse_definition(
    text: str,
    symbol: str,
    module: Iterable[str] = (),
    canon: Optional[Canonicalizer] = None,
    resolver: Optional[AliasResolver] = None,
) -> Optional[Signature]:
    """Find the exported ``fn SYMBOL`` in a module's source text."""
    clean = strip_comments(text)
    aliases = parse_type_aliases(clean)
    if resolver is None and canon is not None:
        resolver = AliasResolver(canon)
    scope = Scope(
        module=tuple(module),
        imports=parse_local_imports(
            clean,
            tuple(module),
            canon.module_exists if canon is not None else None,
        ),
        defined=frozenset(
            re.findall(
                r"\b(?:struct|enum|union|trait)\s+([A-Za-z_][A-Za-z0-9_]*)",
                clean,
            )
        ),
        globs=parse_glob_imports(clean, tuple(module)),
        canon=canon,
        aliases=resolver,
    )
    signature = _find_fn_signature(clean, symbol, aliases, scope)
    if signature is not None:
        return signature
    return _expand_macro_definitions(clean, symbol, aliases, scope)


def resolve_definition(
    root: Path,
    module_parts: List[str],
    symbol: str,
    canon: Optional[Canonicalizer] = None,
    resolver: Optional[AliasResolver] = None,
) -> Optional[Signature]:
    """Resolve ``crate::a::b::SYMBOL`` to ``src/a/b.rs`` or ``src/a/b/mod.rs``.

    A module may only re-export ``SYMBOL`` (``pub use sub::SYMBOL;``); the
    definition then lives in the re-export target, not in the named module's
    file.  Follow the same ``pub use`` chain the type canonicaliser uses, so a
    re-exported definition is located instead of being reported unresolved.
    """
    base = root / "src"
    current = list(module_parts)
    seen = set()
    while True:
        key = tuple(current)
        if key in seen:
            return None
        seen.add(key)
        if not current:
            candidates = [base / "lib.rs"]
        else:
            module = base.joinpath(*current)
            candidates = [module.with_suffix(".rs"), module / "mod.rs"]
        for candidate in candidates:
            if not candidate.is_file():
                continue
            signature = parse_definition(
                candidate.read_text(encoding="utf-8"),
                symbol,
                current,
                canon,
                resolver,
            )
            if signature is not None:
                return signature
        if canon is None:
            return None
        target = canon.canonical_path("crate::" + "::".join([*current, symbol]))
        parts = target.split("::")
        if parts[0] != "crate" or len(parts) < 2:
            return None
        current = parts[1:-1]


# --------------------------------------------------------------------------
# Manifest
# --------------------------------------------------------------------------


def build_manifest(root: Path, abi_path: str = "src/crypto_abi.rs") -> Dict[str, dict]:
    text = (root / abi_path).read_text(encoding="utf-8")
    canon = Canonicalizer(root)
    resolver = AliasResolver(canon)
    aliases = parse_type_aliases(text)
    declaration_scope = Scope(
        module=(),
        imports=parse_local_imports(text, (), canon.module_exists),
        defined=frozenset(
            re.findall(
                r"\b(?:struct|enum|union|trait)\s+([A-Za-z_][A-Za-z0-9_]*)",
                strip_comments(text),
            )
        ),
        globs=parse_glob_imports(text),
        canon=canon,
        aliases=resolver,
    )
    declarations = parse_declarations(text, aliases, declaration_scope)
    coercions = parse_coercions(text)
    definition_refs = parse_definition_refs(coercions)
    fallback = parse_declaration_coercion_types(
        coercions, aliases, declaration_scope
    )

    symbols = set(declarations) | set(definition_refs) | set(fallback)
    manifest: Dict[str, dict] = {}
    for symbol in sorted(symbols):
        declared = declarations.get(symbol) or fallback.get(symbol)
        definition: Optional[Signature] = None
        if symbol in definition_refs:
            definition = resolve_definition(
                root, definition_refs[symbol], symbol, canon, resolver
            )
        if declared is None or definition is None:
            status = "unresolved"
        elif declared.key() == definition.key():
            status = "agree"
        else:
            status = "disagree"
        manifest[symbol] = {
            "declaration": declared.render() if declared else None,
            "definition": definition.render() if definition else None,
            "status": status,
        }
    return manifest


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Compare src/crypto_abi.rs extern declarations with their Rust "
            "definitions without compiling.  Emits a sorted JSON manifest."
        ),
        epilog=(
            "--check exits non-zero only when a symbol is 'disagree'.  An "
            "'unresolved' symbol means the resolver could not locate the "
            "definition; that is a tool limitation, not a pass, and it does "
            "not fail --check."
        ),
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help=(
            "print each disagreement and exit non-zero if any; unresolved "
            "symbols are reported but do not fail the check"
        ),
    )
    parser.add_argument(
        "--root",
        default=str(Path(__file__).resolve().parents[2]),
        help="repository root (default: the checkout containing this tool)",
    )
    parser.add_argument(
        "--abi",
        default="src/crypto_abi.rs",
        help="path of the ABI declaration file, relative to --root",
    )
    args = parser.parse_args(argv)

    manifest = build_manifest(Path(args.root).resolve(), args.abi)
    counts = {"agree": 0, "disagree": 0, "unresolved": 0}
    for record in manifest.values():
        counts[record["status"]] += 1

    if args.check:
        for symbol, record in manifest.items():
            if record["status"] == "disagree":
                print(f"DISAGREE {symbol}")
                print(f"  declaration: {record['declaration']}")
                print(f"  definition:  {record['definition']}")
        print(
            "agree={agree} disagree={disagree} unresolved={unresolved}".format(
                **counts
            ),
            file=sys.stderr,
        )
        print(
            "note: 'unresolved' is a resolver limitation and does not fail "
            "--check; only 'disagree' does.",
            file=sys.stderr,
        )
        return 1 if counts["disagree"] else 0

    print(json.dumps(manifest, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
