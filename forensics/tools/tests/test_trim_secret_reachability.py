#!/usr/bin/env python3
"""Structural guard: `trim_secret` must not become production-reachable.

Why this gate exists
--------------------
`src/bn/barrett.rs::trim_secret` derives a *length* from secret limbs and uses
that length as both the size of a new allocation and the count of a
`copy_from_slice` (the recorded T8 residual). Today it is reached only from
test-only code, so the value-dependent length is not an attack channel. The
review that accepted the residue made that conditional: it "would become a real
channel the moment production code called it."

This control turns that conditional into a checked invariant over the source
tree:

  * no file other than an **explicitly allowlisted path** may call
    `trim_secret`;
  * inside the definition file, no call may sit in a production (non-`cfg(test)`)
    item unless it is the one documented link, `BarrettCtx::reduce`, whose only
    non-test caller is `reduce_wide_impl` reached with `fixed == false` from the
    `#[cfg(test)]` oracle `reduce_wide`;
  * `reduce` itself must not acquire a new non-test caller.

The allowlist holds literal repository-relative paths (plus one literal caller
name); it is never a `test` substring match, so a file named `production.rs` or
a function named `contest` cannot slip through.

The negative controls below prove the detector fires: a synthetic call in a
foreign file and a synthetic production caller are both refused, and a
`#[cfg(test)]` call is accepted. This is a *source* control, not a timing
measurement: it establishes reachability, not constant-time behaviour.

SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import re
import unittest
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Optional

REPO_ROOT = Path(__file__).resolve().parents[3]
SRC_ROOT = REPO_ROOT / "src"

DEFINITION_FILE = "src/bn/barrett.rs"

# Explicit, repository-relative paths only. Do not derive these from a `test`
# substring: the whole point is that a new production file fails here.
ALLOWED_CALL_FILES: frozenset[str] = frozenset({DEFINITION_FILE})

# The single function permitted to call `trim_secret` from a non-`cfg(test)`
# item. Its test-only reachability is argued in
# `forensics/TRIM-SECRET-REACHABILITY.md` and pinned by
# `test_cfg_test_gates_the_reachability_chain`.
ALLOWED_NON_TEST_CALLER = "reduce"

_CALL_RE = re.compile(r"\btrim_secret\s*\(")
_DEF_RE = re.compile(r"\bfn\s+trim_secret\s*\(")
_REDUCE_CALL_RE = re.compile(r"\.\s*reduce\s*\(")
_FN_RE = re.compile(
    r"\b(?:pub(?:\s*\([^)]*\))?\s+)?(?:unsafe\s+)?(?:const\s+)?fn\s+([A-Za-z0-9_]+)"
)
_MOD_RE = re.compile(r"\bmod\s+([A-Za-z0-9_]+)")
_IMPL_RE = re.compile(r"\bimpl\b")
_CFG_TEST_RE = re.compile(r"#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]")


@dataclass(frozen=True)
class CallSite:
    file: str  # repository-relative POSIX path
    line: int
    enclosing: Optional[str]
    in_test: bool


def _strip_line_comment(line: str) -> str:
    """Drop a `//` comment so doc/line comments are never mistaken for calls."""
    cut = line.find("//")
    return line if cut == -1 else line[:cut]


def scan_source(text: str) -> list[dict]:
    """Return one record per code line with its enclosing function and test scope.

    A lightweight brace/token scan is enough here: we only need to know which
    `fn`/`mod`/`impl` encloses a line and whether that enclosure is gated by
    `#[cfg(test)]`. Syntax the scanner cannot model (strings containing braces)
    would produce a loud false positive rather than a silent pass.
    """
    scopes: list[dict] = []
    brace_stack: list[Optional[dict]] = []
    pending_test = False
    pending_item: Optional[dict] = None
    records: list[dict] = []

    for line_no, raw in enumerate(text.splitlines(), 1):
        code = _strip_line_comment(raw)
        stripped = code.strip()
        is_cfg_line = bool(_CFG_TEST_RE.search(code))

        item_name: Optional[str] = None
        if stripped and not stripped.startswith("#"):
            match = _FN_RE.search(code)
            if match:
                item_name = match.group(1)
            else:
                match = _MOD_RE.search(code)
                if match:
                    item_name = match.group(1)
                elif _IMPL_RE.search(code):
                    item_name = "<impl>"

        if is_cfg_line:
            pending_test = True
        elif pending_test and item_name is None and stripped:
            # A `#[cfg(test)]` that decorates a statement (not an item) must not
            # leak onto a later item.
            pending_test = False

        enclosing = scopes[-1]["name"] if scopes else None
        in_test = scopes[-1]["is_test"] if scopes else False
        records.append(
            {
                "line": line_no,
                "code": code,
                "enclosing": enclosing,
                "in_test": in_test,
            }
        )

        if item_name is not None:
            pending_item = {"name": item_name, "is_test": pending_test or in_test}
            pending_test = False

        for ch in code:
            if ch == "{":
                if pending_item is not None:
                    scope = pending_item
                    pending_item = None
                    scopes.append(scope)
                    brace_stack.append(scope)
                else:
                    brace_stack.append(None)
            elif ch == "}":
                if brace_stack:
                    popped = brace_stack.pop()
                    if popped is not None and scopes and scopes[-1] is popped:
                        scopes.pop()

    return records


def calls_in_text(rel_path: str, text: str) -> list[CallSite]:
    """Every `trim_secret(...)` call site, excluding the definition."""
    out: list[CallSite] = []
    for rec in scan_source(text):
        code = rec["code"]
        if not _CALL_RE.search(code) or _DEF_RE.search(code):
            continue
        out.append(
            CallSite(
                file=rel_path,
                line=rec["line"],
                enclosing=rec["enclosing"],
                in_test=rec["in_test"],
            )
        )
    return out


def iter_rust_files(root: Path) -> Iterable[Path]:
    for path in sorted(root.rglob("*.rs")):
        if path.is_file():
            yield path


def gather_calls() -> list[CallSite]:
    calls: list[CallSite] = []
    for path in iter_rust_files(SRC_ROOT):
        text = path.read_text(encoding="utf-8", errors="replace")
        if "trim_secret" not in text:
            continue
        rel = path.relative_to(REPO_ROOT).as_posix()
        calls.extend(calls_in_text(rel, text))
    return calls


def violations(calls: Iterable[CallSite]) -> list[str]:
    """The checked invariant: no production call outside the explicit allowlist."""
    problems: list[str] = []
    for call in calls:
        if call.file not in ALLOWED_CALL_FILES:
            problems.append(
                f"{call.file}:{call.line}: trim_secret called from non-allowlisted file"
            )
        if not call.in_test and call.enclosing != ALLOWED_NON_TEST_CALLER:
            problems.append(
                f"{call.file}:{call.line}: trim_secret called from production "
                f"caller {call.enclosing!r}"
            )
    return problems


class TrimSecretReachabilityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.calls = gather_calls()

    def test_definition_is_private_and_unique(self) -> None:
        defs: list[tuple[str, int, str]] = []
        for path in iter_rust_files(SRC_ROOT):
            rel = path.relative_to(REPO_ROOT).as_posix()
            for line_no, raw in enumerate(
                path.read_text(encoding="utf-8", errors="replace").splitlines(), 1
            ):
                code = _strip_line_comment(raw).strip()
                if _DEF_RE.search(code):
                    defs.append((rel, line_no, code))
        self.assertEqual(
            [d[0] for d in defs],
            [DEFINITION_FILE],
            f"expected exactly one trim_secret definition: {defs}",
        )
        self.assertFalse(
            defs[0][2].startswith("pub"),
            f"trim_secret must stay module-private: {defs[0][2]!r}",
        )

    def test_no_call_outside_allowlisted_files(self) -> None:
        foreign = [c for c in self.calls if c.file not in ALLOWED_CALL_FILES]
        self.assertEqual(
            foreign, [], f"trim_secret called from a non-allowlisted file: {foreign}"
        )

    def test_no_production_call_today(self) -> None:
        """The current tree's exactly-one non-test call is the argued chain."""
        non_test = [c for c in self.calls if not c.in_test]
        self.assertEqual(
            len(non_test),
            1,
            f"expected exactly one non-cfg(test) call site: {non_test}",
        )
        call = non_test[0]
        self.assertEqual(call.file, DEFINITION_FILE)
        self.assertEqual(
            call.enclosing,
            ALLOWED_NON_TEST_CALLER,
            f"the non-test call must stay in `reduce`: {call}",
        )

    def test_reduce_has_no_new_non_test_caller(self) -> None:
        """`reduce` is only reached, outside tests, from `reduce_wide_impl`."""
        text = (REPO_ROOT / DEFINITION_FILE).read_text(encoding="utf-8")
        offenders: list[int] = []
        for rec in scan_source(text):
            if rec["in_test"]:
                continue
            if not _REDUCE_CALL_RE.search(rec["code"]):
                continue
            if rec["enclosing"] != "reduce_wide_impl":
                offenders.append(rec["line"])
        self.assertEqual(
            offenders,
            [],
            "BarrettCtx::reduce gained a non-test caller outside "
            f"reduce_wide_impl at lines {offenders}; this can make trim_secret "
            "production-reachable",
        )

    def test_cfg_test_gates_the_reachability_chain(self) -> None:
        """The oracle and the signed oracle must remain `#[cfg(test)]`."""
        text = (REPO_ROOT / DEFINITION_FILE).read_text(encoding="utf-8")
        lines = text.splitlines()

        def preceding_is_cfg_test(index: int) -> bool:
            j = index - 1
            while j >= 0:
                stripped = lines[j].strip()
                if stripped == "" or stripped.startswith("#[") or stripped.startswith("///"):
                    if _CFG_TEST_RE.search(lines[j]):
                        return True
                    j -= 1
                    continue
                return False
            return False

        for needle in ("fn reduce_wide(", "fn mul_mod_signed(", "mod tests {"):
            indices = [i for i, line in enumerate(lines) if needle in line]
            self.assertTrue(indices, f"could not locate {needle!r}")
            for index in indices:
                self.assertTrue(
                    preceding_is_cfg_test(index),
                    f"{needle!r} at line {index + 1} is no longer #[cfg(test)]-gated",
                )

    def test_current_tree_is_clean(self) -> None:
        self.assertEqual(violations(self.calls), [])

    # --- negative / positive controls -------------------------------------
    def test_negative_control_synthetic_production_file_is_caught(self) -> None:
        synthetic = [CallSite("src/bn/mont.rs", 1, "mont_mul", in_test=False)]
        problems = violations(synthetic)
        self.assertTrue(problems, "a production file call was not refused")
        self.assertTrue(any("non-allowlisted file" in p for p in problems), problems)

    def test_negative_control_synthetic_production_caller_is_caught(self) -> None:
        source = (
            "fn production_use(x: &[Limb]) {\n"
            "    let _ = trim_secret(x);\n"
            "}\n"
        )
        calls = calls_in_text(DEFINITION_FILE, source)
        self.assertEqual(len(calls), 1, f"scanner missed the synthetic call: {calls}")
        self.assertFalse(calls[0].in_test)
        self.assertEqual(calls[0].enclosing, "production_use")
        self.assertTrue(
            violations(calls), "a synthetic production caller was not refused"
        )

    def test_positive_control_cfg_test_call_is_accepted(self) -> None:
        source = (
            "#[cfg(test)]\n"
            "fn test_use(x: &[Limb]) {\n"
            "    let _ = trim_secret(x);\n"
            "}\n"
        )
        calls = calls_in_text(DEFINITION_FILE, source)
        self.assertEqual(len(calls), 1, f"scanner missed the synthetic call: {calls}")
        self.assertTrue(calls[0].in_test)
        self.assertEqual(violations(calls), [])


if __name__ == "__main__":
    unittest.main()
