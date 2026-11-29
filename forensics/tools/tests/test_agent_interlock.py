#!/usr/bin/env python3
"""Controls for the orchestrator interlock (`docs/AGENT-INTERLOCK.md`)."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[3] / "tools" / "agent-interlock"
sys.path.insert(0, str(TOOLS))

import guard  # noqa: E402


class Decision(unittest.TestCase):
    def test_git_is_permitted_without_the_marker(self) -> None:
        allowed, _ = guard.decision(["git", "status"], marker=False)
        self.assertTrue(allowed)

    def test_cargo_publish_is_permitted(self) -> None:
        allowed, _ = guard.decision(["cargo", "publish", "--no-verify"], marker=False)
        self.assertTrue(allowed)

    def test_gh_api_is_permitted(self) -> None:
        allowed, _ = guard.decision(["gh", "api", "repos/x"], marker=False)
        self.assertTrue(allowed)

    def test_a_build_is_refused_without_the_marker(self) -> None:
        allowed, why = guard.decision(["cargo", "build"], marker=False)
        self.assertFalse(allowed)
        self.assertIn("subagent", why)

    def test_cargo_test_and_docker_and_python_are_refused(self) -> None:
        for command in (["cargo", "test"], ["docker", "ps"], ["python3", "-c", "1"]):
            allowed, _ = guard.decision(command, marker=False)
            self.assertFalse(allowed, command)

    def test_the_marker_permits_everything(self) -> None:
        allowed, why = guard.decision(["cargo", "build"], marker=True)
        self.assertTrue(allowed)
        self.assertIn("marker", why)

    def test_an_absolute_path_is_classified_by_its_basename(self) -> None:
        allowed, _ = guard.decision(["/usr/bin/git", "log"], marker=False)
        self.assertTrue(allowed)


if __name__ == "__main__":
    unittest.main(verbosity=2)
