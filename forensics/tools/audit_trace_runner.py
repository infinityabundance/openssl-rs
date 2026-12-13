#!/usr/bin/env python3
"""Run the analysis under a Python audit hook and record its file opens.

This is the fallback channel for ``read_set_trace.py`` when ``strace`` is
absent.  It is an **interpreter-level** witness, not a syscall trace: before
the analysis starts it installs ``sys.addaudithook`` and records every
``open`` audit event (raised by both ``builtins.open`` and ``os.open``) as a
trace line, then executes the analysis in the same interpreter with
``runpy.run_path(..., run_name="__main__")``.

Trace format (one event per line, each naming exactly one path)::

    # trace_kind=python-audit-hook interpreter=CPython-3.12.3 argv=["..."]
    open("/abs/path/to/input", O_RDONLY) = 0
    open("/abs/path/to/output", O_WRONLY|O_CREAT|O_TRUNC) = 0

The header is a ``#`` comment, which ``read_set_trace.parse_trace_text``
already skips as a non-event; its ``trace_kind=`` token is what
``read_set_trace.parse_trace_header`` reads.  The ``open`` line shape is the
same shape ``read_set_trace`` parses for an ``open`` syscall, so the existing
scope rules (declared roots, write-only skipping, out-of-scope listing) apply
unchanged.  Recording the flags is what keeps a write-only output (the
edge-record sidecar, the captured element-7 JSON) from being mistaken for an
undeclared input.

Scope
-----
An audit hook observes Python-level ``open``/``os.open`` calls made in *this*
interpreter.  It does **not** see subprocess syscalls, kernel-visible opens
that bypass Python's file objects (``os.pread``/``mmap``/``read`` on an
already-open fd), ``dlopen`` of a library at the C level with no Python file
object, or anything in another process.  It is independent of the read-set
recorder's own bookkeeping -- it observes the interpreter rather than the
analysis's claim about itself -- but it is not a syscall-level proof.  See
``docs/CI.md`` and ``docs/REACHABILITY-COMPLETENESS-SCOPE-2026-12-12.md``.

The trace is opened (and the header written) *before* the hook is installed,
so the witness file never records its own creation.  Callers should still
place it outside the receipt's declared input roots; the CI wiring uses
``court/closure/read-set-trace.raw``.

Usage::

    python3 forensics/tools/audit_trace_runner.py --trace TRACE ENTRY [ARGS...]

``sys.argv`` is set to ``[ENTRY, *ARGS]`` for the analysis.  The analysis's
exit code is preserved.  A non-``SystemExit`` exception is not caught (its
traceback is the observation); only ``SystemExit`` is translated back to the
runner's exit code.  If the trace file cannot be written the runner refuses
(exit 3) before running the analysis.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import runpy
import sys

TRACE_KIND = "python-audit-hook"
EXIT_TRACE_UNWRITABLE = 3

# ``os.open`` raises the same ``open`` event as ``builtins.open`` on current
# CPython.  A future/alternate implementation that emits ``os.open`` is
# accepted too; the argument order is disambiguated in the hook.
_OPEN_EVENTS = frozenset({"open", "os.open"})

# Flags reported symbolically where the platform defines them; the access
# mode (O_RDONLY/O_WRONLY/O_RDWR) is always emitted, because that is what
# ``read_set_trace`` uses to decide whether an open is a read.
_EXTRA_FLAGS = (
    "O_CREAT",
    "O_TRUNC",
    "O_APPEND",
    "O_EXCL",
    "O_CLOEXEC",
    "O_DIRECTORY",
    "O_NOFOLLOW",
    "O_NONBLOCK",
)


def _path_from_arg(raw):
    """Decode an audit-event path argument, or ``None`` if it is not a path."""
    if raw is None or isinstance(raw, int):
        return None
    try:
        text = os.fsdecode(raw)
    except (TypeError, ValueError):
        return None
    if not text:
        return None
    return text if os.path.isabs(text) else os.path.abspath(text)


def _flags_token(flags, mode):
    """A symbolic ``O_*`` token for one open event.

    ``flags`` is the integer from the audit event (``None`` for the
    hypothetical ``os.open`` shape).  ``mode`` is the string mode for
    ``builtins.open`` (``None`` for ``os.open``).  The access mode is taken
    from the integer when present, otherwise inferred from the string.
    """
    value = flags if isinstance(flags, int) else None
    access = None
    if value is not None:
        accmode = value & getattr(os, "O_ACCMODE", 0o3)
        if accmode == getattr(os, "O_WRONLY", 0o1):
            access = "O_WRONLY"
        elif accmode == getattr(os, "O_RDWR", 0o2):
            access = "O_RDWR"
        else:
            access = "O_RDONLY"
    if isinstance(mode, str):
        if "+" in mode:
            access = "O_RDWR"
        elif any(ch in mode for ch in "wax"):
            if access in (None, "O_RDONLY"):
                access = "O_WRONLY"
    names = [access or "O_RDONLY"]
    if value is not None:
        for name in _EXTRA_FLAGS:
            bit = getattr(os, name, None)
            if bit and (value & bit) == bit:
                names.append(name)
    return "|".join(names)


def _format_event(path, flags, mode):
    escaped = path.replace("\\", "\\\\").replace('"', '\\"')
    return f'open("{escaped}", {_flags_token(flags, mode)}) = 0'


def make_hook(write, state):
    """Build an audit hook that forwards path-bearing open events to ``write``."""

    def hook(event, args):
        if not state.get("active"):
            return
        if event not in _OPEN_EVENTS or not args:
            return
        path = _path_from_arg(args[0])
        if path is None:
            return
        mode = args[1] if len(args) > 1 else None
        flags = args[2] if len(args) > 2 else None
        # A hypothetical ``os.open`` event may carry (path, flags, mode).
        if event == "os.open" and isinstance(mode, int) and not isinstance(flags, int):
            mode, flags = flags, mode
        try:
            write(_format_event(path, flags, mode) + "\n")
        except Exception as exc:  # a write failure is recorded, not raised
            state["write_error"] = f"{type(exc).__name__}: {exc}"

    return hook


def _header_line(program_argv):
    interpreter = f"{platform.python_implementation()}-{platform.python_version()}"
    return (
        f"# trace_kind={TRACE_KIND} interpreter={interpreter} "
        f"argv={json.dumps(program_argv, ensure_ascii=True)}"
    )


def _exit_code(exc):
    code = exc.code
    if code is None:
        return 0
    if isinstance(code, bool):
        return int(code)
    if isinstance(code, int):
        return code
    print(code, file=sys.stderr)
    return 1


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Record interpreter-level open events around the analysis.")
    parser.add_argument("--trace", required=True,
                        help="trace file to write (place it outside the "
                             "receipt's declared input roots)")
    parser.add_argument("entry",
                        help="the analysis script (runpy 'run_name=__main__')")
    parser.add_argument("program_args", nargs=argparse.REMAINDER,
                        help="arguments forwarded to the analysis")
    args = parser.parse_args(argv)

    program_args = list(args.program_args)
    if program_args and program_args[0] == "--":
        program_args = program_args[1:]
    program_argv = [args.entry, *program_args]

    try:
        handle = open(args.trace, "w", encoding="utf-8", buffering=1)
    except OSError as exc:
        print(f"audit-trace-runner: cannot write trace {args.trace!r}: {exc}",
              file=sys.stderr)
        return EXIT_TRACE_UNWRITABLE

    state = {"active": True, "write_error": None}

    try:
        handle.write(_header_line(program_argv) + "\n")
        handle.flush()
    except OSError as exc:
        state["active"] = False
        handle.close()
        print(f"audit-trace-runner: cannot write trace {args.trace!r}: {exc}",
              file=sys.stderr)
        return EXIT_TRACE_UNWRITABLE

    sys.addaudithook(make_hook(handle.write, state))
    sys.argv = program_argv

    code = None
    try:
        runpy.run_path(args.entry, run_name="__main__")
    except SystemExit as exc:
        code = _exit_code(exc)
    finally:
        state["active"] = False
        try:
            handle.flush()
            handle.close()
        except OSError as exc:
            if state["write_error"] is None:
                state["write_error"] = f"{type(exc).__name__}: {exc}"

    if state["write_error"] is not None:
        print(f"audit-trace-runner: trace write failed: {state['write_error']}",
              file=sys.stderr)
        return EXIT_TRACE_UNWRITABLE
    return code if code is not None else 0


if __name__ == "__main__":
    sys.exit(main())
