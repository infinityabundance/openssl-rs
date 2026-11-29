#!/usr/bin/env python3
"""Refuse to run project work outside a subagent.

See `docs/AGENT-INTERLOCK.md`. The orchestrator may run `git`, `cargo publish`
and `gh api`; every other command must carry `OPENSSL_RS_SUBAGENT=1`.

The guard is advisory for processes that bypass it and binding for those that
call it. It is deliberately small: a decision, a refusal message, and an exit
code that cannot be mistaken for success.

Usage
-----
    python3 tools/agent-interlock/guard.py -- git status      # allowed
    python3 tools/agent-interlock/guard.py -- cargo build     # refused
    OPENSSL_RS_SUBAGENT=1 python3 tools/agent-interlock/guard.py -- cargo build

SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import os
import subprocess
import sys
from typing import Callable

MARKER = "OPENSSL_RS_SUBAGENT"
REFUSED = 99

# first word -> predicate over the remaining words
ALLOWED: dict[str, Callable[[list[str]], bool]] = {
    "git": lambda args: True,
    "cargo": lambda args: bool(args) and args[0] == "publish",
    "gh": lambda args: bool(args) and args[0] == "api",
}


def decision(argv: list[str], marker: bool) -> tuple[bool, str]:
    if marker:
        return True, "subagent marker present"
    if not argv:
        return False, "no command"
    head = os.path.basename(argv[0])
    predicate = ALLOWED.get(head)
    if predicate is None:
        return False, f"{head!r} is project work; run it in a subagent"
    if not predicate(argv[1:]):
        return False, f"{head} {' '.join(argv[1:])!r} is project work; run it in a subagent"
    return True, f"{head} is an orchestrator-permitted command"


def main(argv: list[str]) -> int:
    if argv and argv[0] == "--":
        argv = argv[1:]
    if not argv:
        print(__doc__.splitlines()[0], file=sys.stderr)
        return 1

    allowed, why = decision(argv, os.environ.get(MARKER) == "1")
    if not allowed:
        print(
            f"[AGENT-INTERLOCK] refused: {why}.\n"
            f"  Rule: docs/AGENT-INTERLOCK.md. Only git, cargo publish and gh api "
            f"run directly; set {MARKER}=1 inside a subagent.",
            file=sys.stderr,
        )
        return REFUSED

    return subprocess.run(argv, check=False).returncode


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
