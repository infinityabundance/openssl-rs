#!/usr/bin/env python3
"""Run one command under an explicit cgroup cap and record what it cost.

The court is a thin, auditable wrapper around ``systemd-run --user --scope``:
the target is executed in a transient scope with ``MemoryMax`` and
``MemorySwapMax=0``, and a small in-scope probe reports the target's peak RSS,
the scope's cgroup ``memory.peak``, the elapsed time and the OOM counters.  The
outer process captures the probe result on a sentinel line and emits one JSON
document; the target's own output is forwarded to stderr unchanged.

``--cold-warm`` runs the same command twice (labelled ``cold`` then ``warm``),
so an opt-in cache can be measured without a second invocation.

The unit tests inject a mock runner and never require systemd:

    python3 -m unittest forensics.tools.tests.test_memory_court -v

Example (a 4 GiB court over a cache-backed freshness run):

    python3 forensics/tools/memory_court.py run --cap 4G --cold-warm \\
        --artifact /tmp/facts.sqlite -- \\
        /usr/bin/python3 forensics/tools/evidence_currency.py --root . \\
        --freshness --incremental-index /tmp/facts.sqlite
"""

from __future__ import annotations

import argparse
import json
import os
import re
import resource
import shutil
import subprocess
import sys
import time
from typing import Any, Callable, Sequence

SCHEMA = "memory-court/1"
SENTINEL = "MEMORY_COURT_JSON "
_CAP_RE = re.compile(r"^\s*(\d+)\s*([KMGkmg])?(?:i?[Bb])?\s*$")
_UNIT = {"": 1, "k": 1024, "m": 1024**2, "g": 1024**3}

Runner = Callable[..., subprocess.CompletedProcess]


class MemoryCourtError(RuntimeError):
    """The court could not establish or parse a result."""


def parse_cap(text: str) -> int:
    """Parse ``4G``/``4096M``/``4294967296`` into bytes; reject zero/negative."""
    match = _CAP_RE.match(str(text))
    if match is None:
        raise MemoryCourtError(f"not a memory cap: {text!r}")
    value = int(match.group(1)) * _UNIT[(match.group(2) or "").lower()]
    if value <= 0:
        raise MemoryCourtError(f"memory cap must be positive: {text!r}")
    return value


def build_systemd_command(
    target: Sequence[str],
    cap_bytes: int,
    *,
    probe_python: str | None = None,
    probe_script: str | None = None,
    systemd_run: str = "systemd-run",
) -> list[str]:
    """Build the ``systemd-run --scope`` invocation that wraps the probe."""
    python = probe_python or sys.executable
    script = probe_script or os.path.abspath(__file__)
    return [
        systemd_run,
        "--user",
        "--scope",
        "--quiet",
        "-p",
        f"MemoryMax={int(cap_bytes)}",
        "-p",
        "MemorySwapMax=0",
        "--",
        python,
        script,
        "--probe",
        "--",
        *target,
    ]


def cgroup_directory() -> str | None:
    """The cgroup-v2 directory of the current process, or ``None``."""
    try:
        with open("/proc/self/cgroup", encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if line.startswith("0::"):
                    relative = line.split("::", 1)[1].lstrip("/")
                    return os.path.join("/sys/fs/cgroup", relative)
    except OSError:
        return None
    return None


def _read_int_file(path: str) -> int | None:
    try:
        with open(path, encoding="utf-8") as handle:
            return int(handle.read().strip())
    except (OSError, ValueError):
        return None


def read_cgroup_peak(directory: str | None = None) -> int | None:
    """The scope's ``memory.peak`` in bytes, if cgroup v2 exposes it."""
    path = directory or cgroup_directory()
    return None if path is None else _read_int_file(os.path.join(path, "memory.peak"))


def read_oom_events(directory: str | None = None) -> dict[str, int]:
    """Parse ``memory.events`` (``oom``/``oom_kill`` counters)."""
    path = directory or cgroup_directory()
    events: dict[str, int] = {}
    if path is None:
        return events
    try:
        with open(os.path.join(path, "memory.events"), encoding="utf-8") as handle:
            for line in handle:
                parts = line.split()
                if len(parts) == 2 and parts[1].isdigit():
                    events[parts[0]] = int(parts[1])
    except OSError:
        return events
    return events


def artifact_bytes(path: str | None) -> int | None:
    if not path:
        return None
    try:
        return os.path.getsize(path)
    except OSError:
        return None


_METRIC_PATTERNS = {
    "blobs_hashed": r"blobs hashed=(\d+)",
    "index_hits": r"\bhits=(\d+)",
    "index_misses": r"\bmisses=(\d+)",
    "index_facts": r"\bfacts=(\d+)",
    "index_errors": r"errors=(\d+)",
    "changed_objects": r"changed_objects=(\d+)",
    "affected_records": r"affected_records=(\d+)",
    "unaffected_records": r"unaffected_records=(\d+)",
    "skipped_records": r"skipped=(\d+)",
}


def extract_metrics(text: str) -> dict[str, Any]:
    """Pull the evidence-currency counters the court cares about from output."""
    metrics: dict[str, Any] = {}
    for name, pattern in _METRIC_PATTERNS.items():
        match = re.search(pattern, text)
        if match is not None:
            metrics[name] = int(match.group(1))
    classifications = re.search(r"^classifications: .*$", text, re.MULTILINE)
    if classifications is not None:
        metrics["classifications"] = classifications.group(0)
    merkle = re.search(r"^incremental merkle: root=(\S*) ", text, re.MULTILINE)
    if merkle is not None:
        metrics["merkle_root"] = merkle.group(1)
    hits = metrics.get("index_hits")
    misses = metrics.get("index_misses")
    if isinstance(hits, int) and isinstance(misses, int) and hits + misses:
        metrics["cache_hit_rate"] = round(hits / (hits + misses), 4)
    return metrics


def parse_probe_sentinel(stdout: str) -> dict[str, Any] | None:
    """Return the last sentinel JSON payload in ``stdout``, or ``None``."""
    for line in reversed(stdout.splitlines()):
        if line.startswith(SENTINEL):
            try:
                return json.loads(line[len(SENTINEL):])
            except json.JSONDecodeError as exc:
                raise MemoryCourtError(f"malformed probe payload: {exc}") from exc
    return None


def run_once(
    target: Sequence[str],
    *,
    cap_bytes: int,
    label: str = "run",
    artifact: str | None = None,
    runner: Runner = subprocess.run,
    timeout: float | None = None,
    systemd_run: str = "systemd-run",
    probe_python: str | None = None,
) -> dict[str, Any]:
    """Run ``target`` once under the cap and return one result record."""
    command = build_systemd_command(
        target,
        cap_bytes,
        probe_python=probe_python,
        systemd_run=systemd_run,
    )
    before = artifact_bytes(artifact)
    completed = runner(
        command,
        capture_output=True,
        text=True,
        check=False,
        timeout=timeout,
    )
    stdout = completed.stdout or ""
    stderr = completed.stderr or ""
    probe = parse_probe_sentinel(stdout)
    if probe is None:
        tail = (stderr or stdout)[-2000:]
        raise MemoryCourtError(
            f"court probe produced no result (exit {completed.returncode}): {tail}"
        )
    visible = "\n".join(
        line for line in stdout.splitlines() if not line.startswith(SENTINEL)
    )
    if visible:
        print(visible, file=sys.stderr)
    if stderr:
        print(stderr, file=sys.stderr, end="")
    after = artifact_bytes(artifact)
    result: dict[str, Any] = {
        "schema": SCHEMA,
        "label": label,
        "cap_bytes": int(cap_bytes),
        "command": list(target),
        "outer_returncode": completed.returncode,
        **probe,
        "artifact": artifact,
        "artifact_bytes_before": before,
        "artifact_bytes_after": after,
        "metrics": extract_metrics(stdout + "\n" + stderr),
    }
    return result


def run_cold_warm(
    target: Sequence[str],
    *,
    cap_bytes: int,
    artifact: str | None = None,
    runner: Runner = subprocess.run,
    timeout: float | None = None,
    systemd_run: str = "systemd-run",
    probe_python: str | None = None,
) -> dict[str, Any]:
    """Run the same command twice (cold, then warm) and emit both records."""
    runs = [
        run_once(
            target,
            cap_bytes=cap_bytes,
            label=label,
            artifact=artifact,
            runner=runner,
            timeout=timeout,
            systemd_run=systemd_run,
            probe_python=probe_python,
        )
        for label in ("cold", "warm")
    ]
    return {
        "schema": SCHEMA,
        "cap_bytes": int(cap_bytes),
        "command": list(target),
        "runs": runs,
    }


def _probe_main(target: Sequence[str]) -> int:
    """In-scope probe: run the target, then report cost on a sentinel line."""
    started = time.monotonic()
    completed = subprocess.run(list(target))
    elapsed = time.monotonic() - started
    maxrss = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    # Linux reports KiB; macOS reports bytes.
    rss_bytes = int(maxrss) * (1 if sys.platform == "darwin" else 1024)
    directory = cgroup_directory()
    payload = {
        "probe": True,
        "exit_code": completed.returncode,
        "elapsed_s": round(elapsed, 3),
        "peak_rss_bytes": rss_bytes,
        "cgroup_peak_bytes": read_cgroup_peak(directory),
        "cgroup_path": directory,
        "oom_events": read_oom_events(directory),
    }
    print(SENTINEL + json.dumps(payload, sort_keys=True), flush=True)
    return completed.returncode


def main(argv: Sequence[str] | None = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    if arguments and arguments[0] == "--probe":
        rest = arguments[1:]
        if rest and rest[0] == "--":
            rest = rest[1:]
        if not rest:
            print("memory_court: --probe requires a command", file=sys.stderr)
            return 2
        return _probe_main(rest)

    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    subparsers = parser.add_subparsers(dest="command_name")
    run = subparsers.add_parser("run", help="run a command in the memory court")
    run.add_argument("--cap", default="4G", help="cgroup MemoryMax (e.g. 4G)")
    run.add_argument("--label", default="run", help="label for a single run")
    run.add_argument(
        "--cold-warm",
        action="store_true",
        help="run twice (cold then warm) and emit both records",
    )
    run.add_argument("--artifact", default=None, help="file to size before/after")
    run.add_argument("--timeout", type=float, default=None, help="outer timeout (s)")
    run.add_argument("command", nargs=argparse.REMAINDER, help="-- CMD [ARG...]")
    args = parser.parse_args(arguments)

    if args.command_name != "run":
        parser.error("a subcommand is required: run")
    command = list(args.command)
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        parser.error("no command supplied (use: run -- CMD [ARG...])")
    if shutil.which("systemd-run") is None:
        print("memory_court: systemd-run is not available", file=sys.stderr)
        return 2

    cap_bytes = parse_cap(args.cap)
    try:
        if args.cold_warm:
            payload = run_cold_warm(
                command,
                cap_bytes=cap_bytes,
                artifact=args.artifact,
                timeout=args.timeout,
            )
        else:
            payload = run_once(
                command,
                cap_bytes=cap_bytes,
                label=args.label,
                artifact=args.artifact,
                timeout=args.timeout,
            )
    except (MemoryCourtError, OSError) as exc:
        print(f"memory_court: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(payload, indent=2, sort_keys=True))
    if args.cold_warm:
        codes = [run_record.get("exit_code") for run_record in payload["runs"]]
    else:
        codes = [payload.get("exit_code")]
    return 0 if all(code == 0 for code in codes) else 1


if __name__ == "__main__":
    sys.exit(main())
