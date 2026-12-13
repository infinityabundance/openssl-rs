#!/usr/bin/env python3
"""Independent process-level comparison against the analysis read-set witness.

The closure records what it *believes* it read in
``precision.analysis_read_set.read_set`` (``inputs[]`` with
``path``/``size``/``sha256``).  That is a self-report: a whole-file input the
derivation opened through a channel it does not record leaves the witness
incomplete without the witness noticing.

This tool challenges the self-report with an *independent* trace of the
operating system's file opens:

    strace -f -y -e trace=openat,open -o trace.log -- python3 ...consumer_closure.py

and compares the executed process tree's opens against the recorded read set.
It is a verification instrument, not a proof: see ``SCOPE`` below.

Trace input
-----------
``--trace`` accepts either

* one path per line (blank lines and ``#`` comments ignored), or
* ``strace`` output for ``openat``/``open``/``stat``/``lstat``/``newfstatat``/
  ``statx``/``access``/``faccessat``/``faccessat2``, with or without the
  ``[pid N]`` / ``N `` ``-f`` prefix and with or without ``-y`` fd annotations
  (``openat(3</dir>, "rel", ...) = 4</dir/rel>``), or
* a ``python-audit-hook`` trace produced by ``audit_trace_runner.py``: a
  leading ``# trace_kind=python-audit-hook ...`` header followed by one
  ``open("path", FLAGS) = 0`` line per interpreter-level open.  The header is
  ignored as an event and its ``trace_kind`` (and interpreter/argv, when
  present) is recorded in the report.

Paths are normalised: a path that exists is resolved with ``realpath`` (so a
symlink is compared as its target); a path that does not exist is merely
normalised (``normpath``).  Relative paths are resolved against the ``openat``
dirfd annotation when present, otherwise against ``--cwd`` (default: the
process working directory).

Comparison scope
----------------
The trace is compared only inside the receipt's declared input roots:

* ``candidate prefix`` -- ``candidate_identity.install_prefix`` (a directory),
* ``consumer binary's directory`` -- the directory of ``artifact_identity.path``,
* ``sidecar`` -- ``candidate_identity.debug_file.path`` (a file),
* ``inventory`` -- ``source_identity.inventory_path`` (a file),
* ``edge-record sidecar`` -- ``edge_provenance.records_path`` (a file).

A path in the read set's ``inputs[]`` is *declared*.  The read set's
``expected[]`` is the witness's own declaration of dependencies, so
``expected - inputs`` is a declared dependency the recorded set lacks.

Outcomes (distinct exit codes)
------------------------------
* ``TRACE_MATCHES`` (0): every in-scope traced path is declared and every
  declared input was opened.
* ``TRACE_MISSING_INPUT`` (3): the trace opened a declared dependency that the
  read set's ``inputs[]`` lacks (a path in ``expected - inputs``, or an exact
  file root from the receipt metadata that is not recorded).
* ``TRACE_UNDECLARED_ROOT`` (4): the trace opened a path under a declared
  directory root that is neither in ``inputs[]`` nor in ``expected[]`` -- the
  uninstrumented input channel this tool exists to detect.
* ``TRACE_NOT_OPENED`` (5): a path in ``inputs[]`` was never opened by the
  traced process tree.
* ``TRACE_UNREADABLE`` (2): the trace is absent, empty, malformed, or the read
  set has no recorded inputs.  Fail closed: an empty trace is never a pass.
* ``TRACE_NOT_RUN`` (6): ``--not-run`` was requested (e.g. ``strace`` absent);
  the receipt is annotated ``traced: false`` and this is never reported as a
  match.

When several failure classes apply, the reported status is the first of
``UNREADABLE``, ``MISSING_INPUT``, ``UNDECLARED_ROOT``, ``NOT_OPENED``; every
class is still enumerated in the report.

Write-only opens (``O_WRONLY`` without ``O_RDWR``) are not reads and are listed
under ``write_only_skipped`` rather than compared.  This matters because the
edge-record sidecar is an *output*: creating it must not be read as an
undeclared input.

Declaration-hashing opens
-------------------------
The recorder hashes a declared input it was not already handed a digest for
(``ReadSetRecorder.record`` without ``digest=``), and it records exactly those
opens in the read set's ``hasher_opens`` field.  That open is **not** an analysis
read: the analysis may never consume the file.  The comparison subtracts the
declared hasher opens from the observed opens for each *declared* input, then
matches only if at least one residual analysis open remains.  A declared input
whose every traced open is the recorder's hashing open is listed in
``declaration_hasher`` and counted as ``not_opened`` -- never ``matched`` -- so
declaring a file cannot make it appear observed (over-declaration is detected).
Subtraction is restricted to declared inputs, so a malformed ``hasher_opens``
row naming a non-declared path cannot mask an undeclared finding.

Residual weakness: ``hasher_opens`` is produced *inside* the traced process by
the recorder, from its own hashing calls.  It is mechanically derived rather
than free-form, and it now accounts for the recorder's own opens, but it is
still a process self-report: an analysis that opened a declared input through a
channel the recorder does not instrument, or that under-reported its hashing
opens, would have that open counted as an analysis read.  Over-reporting is
fail-closed (it can only turn a match into ``not_opened``); under-reporting is
the unfixed direction.  This is a real improvement over counting the recorder's
own opens as reads, not a syscall-level separation.

Result-aware classification
---------------------------
A trace line carries a syscall result when it ends ``= N``.  One that ends
``= -1`` (whatever the errno) is a **failed attempt**: listed under
``failed_attempts`` and never a read, because no bytes were consumed.  A
successful open (``= N`` with ``N >= 0``) of a **directory** -- detected from
an ``O_DIRECTORY`` flag or an existing directory on disk -- is a
``directory_probe``: listed and never a read.  Only a successful open of a
**regular file** counts as a read for ``matched`` / ``missing_input`` /
``undeclared_root`` / ``not_opened``.  This is the difference between an
*open attempt* (a loader probing sibling/hwcaps variants, a directory search)
and an actual input.

The ``python-audit-hook`` channel records interpreter-level ``open`` calls with
a synthetic ``= 0``; it has no real syscall result.  Its events are therefore
treated as **attempts** and the report is labelled ``result_known: false``.
Attempt-based matching still applies (a declared input that is merely
attempted counts as opened), but **an attempt of an undeclared path under a
declared root remains a finding** (``TRACE_UNDECLARED_ROOT``): success is
unknown, so an attempt-only trace can never be a pass for an undeclared path.

Out-of-scope paths (not under any declared root and not declared) are listed,
never failed.  Interpreter/system paths (``/usr/lib/python*``,
``/etc/ld.so.cache``, locales, ``/proc``, ``/sys``, ``/dev``, system libraries)
are labelled ``system-or-interpreter``; anything else is labelled
``outside-declared-roots`` so a reviewer can see it.

SCOPE
-----
Tracing instruments the observed process tree (``strace -f`` follows
descendants).  It does **not** prove the absence of channels outside that tree:
a detached/nested daemon, a process that outlives the trace, or a read of an
already-open (inherited) fd via ``pread``/``mmap``/``read`` on an fd opened
before tracing starts is invisible.  The CI wiring traces exactly
``openat,open``; ``stat``/``access`` are parsed when present in a manual trace
but are not captured by that wiring.  ``strace`` can be blocked by
``ptrace_scope`` or seccomp; an empty result is ``TRACE_UNREADABLE``, never a
pass.  A ``TRACE_MATCHES`` result means *the traced opens agree with the
recorded inputs*, not that the read set is universally complete.  The fallback
channel is a Python audit hook (``audit_trace_runner.py``): it observes
interpreter-level ``open``/``os.open`` calls in the same process only, so it
cannot see subprocess syscalls, ``pread`` on an already-open fd, or C-level
file access.  It is independent of the recorder's bookkeeping but is not a
syscall-level proof.  A leading ``# trace_kind=...`` header names the channel
and is recorded in the report; it never relaxes the scope rules above.

Run inside the court so paths resolve in the same filesystem as the trace:

    python3 forensics/tools/read_set_trace.py \\
        --receipt court/closure/openssh-split-debug-closure.json \\
        --trace court/closure/read-set-trace.raw --summary
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path

SCHEMA = "openssl-rs/campaign/safe-c33/read-set-trace/v1"
READ_SET_SCHEMA = "openssl-rs/campaign/safe-c33/analysis-read-set-files/v1"

STATUS_MATCHES = "TRACE_MATCHES"
STATUS_MISSING_INPUT = "TRACE_MISSING_INPUT"
STATUS_UNDECLARED_ROOT = "TRACE_UNDECLARED_ROOT"
STATUS_NOT_OPENED = "TRACE_NOT_OPENED"
STATUS_UNREADABLE = "TRACE_UNREADABLE"
STATUS_NOT_RUN = "TRACE_NOT_RUN"

EXIT_CODES = {
    STATUS_MATCHES: 0,
    STATUS_UNREADABLE: 2,
    STATUS_MISSING_INPUT: 3,
    STATUS_UNDECLARED_ROOT: 4,
    STATUS_NOT_OPENED: 5,
    STATUS_NOT_RUN: 6,
}

# Precedence when more than one class applies (see module docstring).
STATUS_PRECEDENCE = (
    STATUS_UNREADABLE,
    STATUS_MISSING_INPUT,
    STATUS_UNDECLARED_ROOT,
    STATUS_NOT_OPENED,
)

# Syscalls this parser understands.  The CI wiring captures only openat/open.
PARSED_SYSCALLS = frozenset({
    "openat", "open", "stat", "lstat", "newfstatat", "statx",
    "access", "faccessat", "faccessat2",
})
DEFAULT_TRACED_SYSCALLS = "openat,open"

# Trace channels that observe an open *attempt* but carry no syscall result.
# The audit hook sees the interpreter's ``open`` call before it completes, so
# its synthetic ``= 0`` is not a verified success: every event is an attempt.
RESULT_UNKNOWN_TRACE_KINDS = frozenset({"python-audit-hook"})

# Interpreted-runner/system paths that are not inputs.  Only consulted for a
# path that is not under any declared root.
_SYSTEM_PREFIXES = (
    "/proc", "/sys", "/dev",
    "/usr/lib", "/usr/local/lib", "/lib", "/lib64", "/usr/lib64",
    "/usr/share/locale", "/usr/lib/locale", "/usr/share/zoneinfo",
    "/etc/ld.so.cache", "/etc/ld.so.preload", "/etc/localtime",
    "/etc/locale.alias", "/etc/nsswitch.conf", "/etc/host.conf",
    "/etc/resolv.conf", "/etc/hosts", "/etc/gai.conf",
    "/etc/passwd", "/etc/group",
    "/usr/bin", "/bin", "/usr/sbin", "/sbin",
)

_SYSCALL_RE = re.compile(r"^(?:\[pid\s+\d+\]\s+|\d+\s+)?([a-z_][a-z0-9_]*)\(")
_QUOTED_RE = re.compile(r'"((?:[^"\\]|\\.)*)"')
_DIRFD_RE = re.compile(r"^(?:AT_FDCWD|(\d+)<([^>]*)>)")
_RESULT_RE = re.compile(r"\)\s+=\s+(-?\d+)")
_ERRNO_RE = re.compile(r"\)\s+=\s+-1\s+([A-Z][A-Z0-9_]*)")
_OCTAL_RE = re.compile(r"^0?[0-7]+$")
_ESCAPE_RE = re.compile(r"\\(x[0-9a-fA-F]{2}|[0-7]{1,3}|.)")

_HEADER_TRACE_KIND_RE = re.compile(r"\btrace_kind=(\S+)")
_HEADER_INTERPRETER_RE = re.compile(
    r"\binterpreter=(.*?)(?=\s+(?:argv|trace_kind)=|$)")
_HEADER_ARGV_RE = re.compile(r"\bargv=(\[.*\])")


# --------------------------------------------------------------------------- #
# Path normalisation
# --------------------------------------------------------------------------- #
def normalize_path(path, cwd=None):
    """Resolve symlinks when the file exists; otherwise normalise the path."""
    if path is None:
        return None
    text = str(path)
    if not text:
        return text
    if not os.path.isabs(text):
        base = cwd if cwd is not None else os.getcwd()
        text = os.path.join(base, text)
    if os.path.exists(text):
        return os.path.realpath(text)
    return os.path.normpath(text)


def _is_under(path, root):
    root = root.rstrip(os.sep) or os.sep
    return path == root or path.startswith(root + os.sep)


def _system_reason(path):
    for prefix in _SYSTEM_PREFIXES:
        if path == prefix or path.startswith(prefix + os.sep):
            if "python" in path or "/locale" in path:
                return "interpreter" if "python" in path else "locale"
            return "system-or-interpreter"
    if "/locale/" in path or path.endswith("/locale"):
        return "locale"
    return None


def parse_trace_header(text):
    """Read a ``#``-comment trace header, including ``trace_kind``.

    A ``python-audit-hook`` trace begins with a comment line such as::

        # trace_kind=python-audit-hook interpreter=CPython-3.12.3 argv=[...]

    The header is not an event (``parse_trace_text`` skips ``#`` lines), so
    the scope rules are unchanged; this only surfaces the capture channel.
    """
    header = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line.startswith("#"):
            continue
        body = line.lstrip("#").strip()
        match = _HEADER_TRACE_KIND_RE.search(body)
        if match is None:
            continue
        header["trace_kind"] = match.group(1)
        interpreted = _HEADER_INTERPRETER_RE.search(body)
        if interpreted is not None:
            header["interpreter"] = interpreted.group(1).strip()
        argv = _HEADER_ARGV_RE.search(body)
        if argv is not None:
            try:
                header["argv"] = json.loads(argv.group(1))
            except json.JSONDecodeError:
                header["argv_raw"] = argv.group(1)
        header["raw"] = body
    return header


# --------------------------------------------------------------------------- #
# Trace parsing
# --------------------------------------------------------------------------- #
def _unescape(text):
    def repl(match):
        token = match.group(1)
        if token.startswith("x") and len(token) == 3:
            return chr(int(token[1:], 16))
        if token.isdigit():
            return chr(int(token, 8))
        return {"n": "\n", "t": "\t", "r": "\r", "\\": "\\", '"': '"'}.get(
            token, token)

    return _ESCAPE_RE.sub(repl, text)


def _flags_token(args):
    """The token after the path argument of an open/openat call."""
    q = _QUOTED_RE.search(args)
    if q is None:
        return ""
    rest = args[q.end():].lstrip()
    if rest.startswith(","):
        rest = rest[1:]
    return rest.split(",", 1)[0].strip()


def _write_only(token):
    if not token:
        return False
    if "O_WRONLY" in token and "O_RDWR" not in token:
        return True
    head = token.split("|", 1)[0].strip()
    if _OCTAL_RE.match(head):
        try:
            flags = int(head, 8)
        except ValueError:
            return False
        return (flags & 0o3) == 0o1
    return False


def _extract_path(args, name, cwd):
    q = _QUOTED_RE.search(args)
    if q is None:
        return None
    path = _unescape(q.group(1))
    if not os.path.isabs(path):
        first = args.split(",", 1)[0].strip()
        dirfd = _DIRFD_RE.match(first)
        if dirfd and dirfd.group(2) is not None:
            path = os.path.join(dirfd.group(2), path)
        else:
            path = os.path.join(cwd, path)
    return path


def parse_trace_text(text, cwd=None, trace_kind=None):
    """Parse plain-path or ``strace`` trace text into path events.

    Each event records ``result_known`` (whether a real syscall result is
    present), ``ok`` (success, meaningful only when ``result_known``),
    ``errno`` (for a failed attempt), and ``directory_flag`` (an
    ``O_DIRECTORY`` open).  For a channel in ``RESULT_UNKNOWN_TRACE_KINDS`` the
    result is not trusted even when the line shows ``= 0``: the event is an
    attempt and ``result_known`` is false.
    """
    cwd = cwd if cwd is not None else os.getcwd()
    channel_known = trace_kind not in RESULT_UNKNOWN_TRACE_KINDS
    events = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("+++") or line.startswith("---"):
            continue
        match = _SYSCALL_RE.match(line)
        if match is not None:
            name = match.group(1)
            if name not in PARSED_SYSCALLS:
                continue
            start = line.find("(")
            args = line[start + 1:]
            close = args.rfind(") =")
            if close < 0:
                close = args.rfind(")")
            if close >= 0:
                args = args[:close]
            path = _extract_path(args, name, cwd)
            if path is None:
                continue
            result = _RESULT_RE.search(line)
            if channel_known:
                result_known = result is not None
                ok = True if result is None else int(result.group(1)) >= 0
            else:
                result_known = False
                ok = True
            errno = None
            if result_known and not ok:
                errno_match = _ERRNO_RE.search(line)
                errno = errno_match.group(1) if errno_match else None
            flags = _flags_token(args)
            write_only = (name in ("open", "openat")
                          and _write_only(flags))
            directory_flag = (name in ("open", "openat")
                              and "O_DIRECTORY" in flags)
            events.append({"syscall": name, "path": path, "ok": ok,
                           "result_known": result_known, "errno": errno,
                           "write_only": write_only,
                           "directory_flag": directory_flag})
            continue
        # A plain path line.  Skip obvious non-path strace chatter.
        if line.startswith("?"):
            continue
        events.append({"syscall": "path", "path": line, "ok": True,
                       "result_known": False, "errno": None,
                       "write_only": False, "directory_flag": False})
    return events


# --------------------------------------------------------------------------- #
# Read-set loading and root derivation
# --------------------------------------------------------------------------- #
def _input_path(row):
    if isinstance(row, dict):
        return row.get("path")
    return str(row)


def _hasher_open_counts(read_set, repo):
    """Normalised ``path -> opens`` from a read set's ``hasher_opens``.

    The read set may express the recorder's declaration-hashing opens as a
    list of ``{"path", "opens"}`` rows, a list of bare paths, or a ``{path:
    opens}`` mapping.  These are the opens the recorder itself performed to
    compute a declared input's digest; they are not analysis reads.  A row for
    a path that is not a declared input is ignored here (the caller applies
    subtraction only to declared paths), so a malformed read set cannot use
    this field to mask an undeclared finding.
    """
    raw = read_set.get("hasher_opens")
    if not raw:
        return {}
    if isinstance(raw, dict):
        pairs = list(raw.items())
    else:
        pairs = []
        for row in raw:
            if isinstance(row, dict):
                pairs.append((row.get("path"), row.get("opens", 1)))
            else:
                pairs.append((str(row), 1))
    counts = {}
    for path, opens in pairs:
        if not path:
            continue
        try:
            count = int(opens)
        except (TypeError, ValueError):
            count = 1
        if count <= 0:
            continue
        key = normalize_path(str(path), cwd=str(repo))
        counts[key] = counts.get(key, 0) + count
    return counts


def nested_read_set(doc):
    """Return the live ``read_set`` dict inside a receipt/read-set document."""
    if not isinstance(doc, dict):
        return None
    if "inputs" in doc and str(doc.get("schema", "")).endswith("read-set-files/v1"):
        return doc
    read_set = doc.get("read_set")
    if isinstance(read_set, dict) and "inputs" in read_set:
        return read_set
    analysis = doc.get("analysis_read_set")
    if isinstance(analysis, dict) and isinstance(analysis.get("read_set"), dict):
        return analysis["read_set"]
    precision = doc.get("precision")
    if isinstance(precision, dict):
        analysis = precision.get("analysis_read_set")
        if isinstance(analysis, dict) and isinstance(analysis.get("read_set"), dict):
            return analysis["read_set"]
    return None


def load_document(path):
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def _rebase(declared, candidates, repo):
    """Resolve a receipt-relative declaration against absolute read-set paths."""
    if declared is None:
        return None
    text = str(declared)
    if not text:
        return None
    if os.path.isabs(text):
        return normalize_path(text)
    relative = os.path.normpath(text)
    suffix = os.sep + relative
    for candidate in candidates:
        if candidate == relative or candidate.endswith(suffix):
            return normalize_path(candidate)
    needle = suffix + os.sep
    for candidate in candidates:
        index = candidate.find(needle)
        if index >= 0:
            return normalize_path(candidate[:index + len(needle) - 1])
    return normalize_path(os.path.join(str(repo), relative))


def derive_roots(receipt, read_set, repo, extra_roots=()):
    """The declared input roots, from receipt metadata plus explicit --root."""
    candidates = []
    for row in (read_set.get("inputs") or []):
        path = _input_path(row)
        if path:
            candidates.append(normalize_path(path, cwd=str(repo)))
    for path in (read_set.get("expected") or []):
        candidates.append(normalize_path(str(path), cwd=str(repo)))

    roots = []

    def add(kind, path, scope, basis):
        if path:
            roots.append({"kind": kind, "path": path,
                          "scope": scope, "basis": basis})

    if isinstance(receipt, dict):
        candidate = receipt.get("candidate_identity") or {}
        artifact = receipt.get("artifact_identity") or {}
        source = receipt.get("source_identity") or {}
        edge = receipt.get("edge_provenance") or {}

        prefix = _rebase(candidate.get("install_prefix"), candidates, repo)
        add("candidate_prefix", prefix, "dir",
            "candidate_identity.install_prefix")

        binary = _rebase(artifact.get("path"), candidates, repo)
        if binary:
            add("consumer_binary_dir", os.path.dirname(binary), "dir",
                "artifact_identity.path")

        sidecar = candidate.get("debug_file")
        if isinstance(sidecar, dict):
            sidecar = sidecar.get("path")
        add("sidecar", _rebase(sidecar, candidates, repo), "file",
            "candidate_identity.debug_file")

        add("inventory", _rebase(source.get("inventory_path"), candidates, repo),
            "file", "source_identity.inventory_path")
        add("edge_record_sidecar",
            _rebase(edge.get("records_path"), candidates, repo),
            "file", "edge_provenance.records_path")

    for extra in extra_roots:
        path = normalize_path(extra, cwd=str(repo))
        scope = "file" if os.path.isfile(path) else "dir"
        add("explicit", path, scope, "--root")

    # Stable order, de-duplicated by (kind, path).
    seen = set()
    unique = []
    for root in roots:
        key = (root["kind"], root["path"])
        if key in seen:
            continue
        seen.add(key)
        unique.append(root)
    return unique


# --------------------------------------------------------------------------- #
# Comparison
# --------------------------------------------------------------------------- #
def _base_report(status, *, traced=False):
    return {
        "schema": SCHEMA,
        "status": status,
        "traced": bool(traced),
        "trace_kind": None,
        "trace_header": {},
        "counts": {},
        "result_known": None,
        "roots": [],
        "declared_inputs": [],
        "declaration_hasher": [],
        "matched": [],
        "missing_input": [],
        "undeclared_root": [],
        "not_opened": [],
        "out_of_scope": [],
        "write_only_skipped": [],
        "failed_attempts": [],
        "directory_probe": [],
        "note": "",
    }


def _select_status(report):
    if report["missing_input"]:
        return STATUS_MISSING_INPUT
    if report["undeclared_root"]:
        return STATUS_UNDECLARED_ROOT
    if report["not_opened"]:
        return STATUS_NOT_OPENED
    return STATUS_MATCHES


def evaluate(events, read_set, receipt=None, repo=None, extra_roots=(),
             syscalls=DEFAULT_TRACED_SYSCALLS, detail_path=None,
             trace_header=None):
    """Compare parsed trace events with the recorded read set."""
    repo = Path(repo) if repo is not None else Path.cwd()
    header = trace_header or {}
    inputs = read_set.get("inputs") or []
    expected = read_set.get("expected") or []

    declared = {}
    for row in inputs:
        path = _input_path(row)
        if path:
            declared[normalize_path(path, cwd=str(repo))] = path
    expected_set = set()
    for path in expected:
        expected_set.add(normalize_path(str(path), cwd=str(repo)))
    declared_expected = expected_set - set(declared)
    # The recorder's own declaration-hashing opens, normalised per path.  These
    # are not analysis reads and are subtracted below (for declared inputs
    # only) so a declaration cannot make an input appear observed.
    hasher_counts = _hasher_open_counts(read_set, repo)
    # A read set that declares nothing has no witness to compare against.
    if not declared and not expected_set:
        report = _base_report(STATUS_UNREADABLE)
        report["trace_kind"] = header.get("trace_kind")
        report["trace_header"] = header
        report["note"] = "the read set records and declares no inputs; refusing"
        return report

    roots = derive_roots(receipt, read_set, repo, extra_roots)
    root_files = {root["path"] for root in roots if root["scope"] == "file"}
    dir_roots = [root for root in roots if root["scope"] == "dir"]

    records = {}
    open_counts = {}
    write_only = {}
    result_known_events = []
    for event in events:
        path = event.get("path")
        if not path:
            continue
        normal = normalize_path(path, cwd=str(repo))
        if event.get("write_only"):
            write_only.setdefault(normal, event)
            continue
        result_known_events.append(bool(event.get("result_known", True)))
        record = records.setdefault(normal, {})
        if not event.get("result_known", True):
            record.setdefault("attempt", event)
            # An attempt is an observed open on a result-unknown channel.
            open_counts[normal] = open_counts.get(normal, 0) + 1
        elif not event.get("ok", True):
            # A failed attempt consumed no bytes: not an open, not counted.
            record.setdefault("failed", event)
        else:
            is_dir = (bool(event.get("directory_flag"))
                      or os.path.isdir(normal))
            record.setdefault("dir" if is_dir else "read", event)
            if not is_dir:
                open_counts[normal] = open_counts.get(normal, 0) + 1

    report = _base_report(STATUS_MATCHES)
    report["trace_kind"] = header.get("trace_kind")
    report["trace_header"] = header
    report["trace_source"] = detail_path
    report["syscalls_declared"] = [s for s in str(syscalls).split(",") if s]
    report["syscalls_observed"] = sorted(
        {event.get("syscall") for record in records.values()
         for event in record.values()
         if event.get("syscall") not in (None, "path")})
    report["result_known"] = (
        bool(result_known_events) and all(result_known_events))
    report["roots"] = roots
    report["declared_inputs"] = sorted(declared)
    report["declared_read_set_complete"] = read_set.get("read_set_complete")
    report["hasher_opens_declared"] = sorted(hasher_counts)

    # Observed opens not attributable to the recorder's declaration hashing.
    # Subtraction is applied only to declared inputs: a ``hasher_opens`` row
    # naming a non-declared path is ignored so it cannot mask a finding.
    analysis_opens = {}
    for normal, observed in open_counts.items():
        accounted = hasher_counts.get(normal, 0) if normal in declared else 0
        analysis_opens[normal] = max(0, observed - accounted)

    opened = set()

    def _classify(normal, event):
        if normal in declared:
            report["matched"].append(normal)
            return
        if normal in declared_expected or normal in root_files:
            report["missing_input"].append({
                "path": normal,
                "syscall": event.get("syscall"),
                "source": ("expected" if normal in declared_expected
                           else "declared_root"),
            })
            return
        under = next((root for root in dir_roots
                      if _is_under(normal, root["path"])), None)
        if under is not None:
            report["undeclared_root"].append({
                "path": normal,
                "syscall": event.get("syscall"),
                "root": under["kind"],
                "root_path": under["path"],
                "result_known": bool(event.get("result_known", True)),
            })
        else:
            reason = _system_reason(normal) or "outside-declared-roots"
            report["out_of_scope"].append({
                "path": normal, "syscall": event.get("syscall"),
                "reason": reason})

    for normal, record in records.items():
        has_analysis_open = analysis_opens.get(normal, 0) >= 1
        if "read" in record:
            if has_analysis_open:
                opened.add(normal)
                _classify(normal, record["read"])
            # else: every traced open of this path was the declaration hasher's;
            # it is reported in ``declaration_hasher`` and, if declared, as
            # ``not_opened`` -- never as ``matched``.
        elif "dir" in record:
            event = record["dir"]
            report["directory_probe"].append({
                "path": normal,
                "syscall": event.get("syscall"),
                "root": next((root["kind"] for root in dir_roots
                              if _is_under(normal, root["path"])), None),
            })
        elif "failed" in record:
            event = record["failed"]
            report["failed_attempts"].append({
                "path": normal,
                "syscall": event.get("syscall"),
                "errno": event.get("errno"),
            })
        elif "attempt" in record:
            event = record["attempt"]
            if has_analysis_open:
                if normal in declared:
                    # Attempt-based matching is permitted only for a declared
                    # input; an undeclared attempt stays a finding below.
                    opened.add(normal)
                _classify(normal, event)

    # A declared input whose every traced open is the recorder's declaration
    # hashing open was not read by the analysis.  Report it explicitly; because
    # it is not in ``opened`` it also lands in ``not_opened`` and fails the
    # trace, so over-declaration is detected rather than self-fulfilled.
    for normal in sorted(hasher_counts):
        if normal not in declared:
            continue
        if analysis_opens.get(normal, 0) >= 1:
            continue
        report["declaration_hasher"].append({
            "path": normal,
            "hasher_opens": hasher_counts[normal],
            "observed_opens": open_counts.get(normal, 0),
        })

    for normal in sorted(declared):
        if normal not in opened:
            report["not_opened"].append({"path": normal,
                                         "recorded": declared[normal]})

    report["write_only_skipped"] = sorted(write_only)
    report["matched"] = sorted(report["matched"])
    report["missing_input"].sort(key=lambda row: row["path"])
    report["undeclared_root"].sort(key=lambda row: row["path"])
    report["out_of_scope"].sort(key=lambda row: row["path"])
    report["failed_attempts"].sort(key=lambda row: row["path"])
    report["directory_probe"].sort(key=lambda row: row["path"])
    report["declaration_hasher"].sort(key=lambda row: row["path"])

    if not events:
        report["status"] = STATUS_UNREADABLE
        report["note"] = ("the trace is empty; an empty trace is never a pass")
    else:
        report["status"] = _select_status(report)
        if report["status"] == STATUS_MATCHES:
            suffix = ""
            if hasher_counts:
                suffix = (
                    "; the recorder's declaration-hashing opens were "
                    "subtracted and are not counted as analysis reads")
            if report["result_known"]:
                report["note"] = (
                    "every traced in-scope regular-file open is declared and "
                    "every declared input was successfully opened; failed "
                    "attempts and directory probes are listed, not reads; "
                    "this is scoped to the declared roots and does not prove "
                    "channels outside the traced process tree" + suffix)
            else:
                report["note"] = (
                    "the trace carries no syscall result (result_known: "
                    "false); declared inputs are matched by attempt, and an "
                    "undeclared attempt under a declared root remains a "
                    "finding, but success of any traced open is unknown, so "
                    "this is not a syscall-level proof" + suffix)
        else:
            report["note"] = (
                "the trace and the recorded read set disagree; see the "
                "per-class lists")
            if report["declaration_hasher"]:
                report["note"] += (
                    "; a declared input whose only traced opens were the "
                    "recorder's declaration-hashing opens is listed in "
                    "declaration_hasher and counted as unread (not_opened)")

    report["traced"] = report["status"] not in (
        STATUS_UNREADABLE, STATUS_NOT_RUN)
    for key in ("matched", "missing_input", "undeclared_root", "not_opened",
                "out_of_scope", "write_only_skipped", "declared_inputs",
                "declaration_hasher", "failed_attempts", "directory_probe"):
        report["counts"][key] = len(report[key])
    return report


def not_run_report(reason, receipt=None, detail_path=None):
    report = _base_report(STATUS_NOT_RUN)
    report["traced"] = False
    report["trace_source"] = detail_path
    report["reason"] = reason
    report["note"] = ("the independent trace did not run; this is NOT a pass "
                      "and the receipt is annotated traced: false")
    return report


# --------------------------------------------------------------------------- #
# Receipt annotation and output
# --------------------------------------------------------------------------- #
def annotate_receipt(path, report):
    """Attach ``traced`` / ``trace`` metadata to the receipt's read set.

    The witnessed set (``inputs``/``root``) is not touched: the read-set root
    digest covers only ``(path, size, sha256)`` tuples, so adding metadata does
    not change it.
    """
    document = load_document(path)
    read_set = nested_read_set(document)
    if read_set is None:
        return False
    read_set["traced"] = bool(report.get("traced"))
    read_set["trace"] = {
        "schema": SCHEMA,
        "status": report.get("status"),
        "traced": bool(report.get("traced")),
        "trace_kind": report.get("trace_kind"),
        "trace_header": report.get("trace_header"),
        "trace_source": report.get("trace_source"),
        "result_known": report.get("result_known"),
        "syscalls_declared": report.get("syscalls_declared"),
        "syscalls_observed": report.get("syscalls_observed"),
        "counts": report.get("counts"),
        "detail_path": report.get("trace_detail_path"),
        "note": report.get("note"),
    }
    Path(path).write_text(json.dumps(document, indent=2) + "\n",
                          encoding="utf-8")
    return True


def _emit(report, args):
    text = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.json:
        path = Path(args.json)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    if args.summary:
        counts = report.get("counts") or {}
        print(f"read-set trace: {report['status']} "
              f"traced={str(report['traced']).lower()} "
              f"inputs={counts.get('declared_inputs', 0)} "
              f"matched={counts.get('matched', 0)} "
              f"declaration_hasher={counts.get('declaration_hasher', 0)} "
              f"undeclared_root={counts.get('undeclared_root', 0)} "
              f"missing_input={counts.get('missing_input', 0)} "
              f"not_opened={counts.get('not_opened', 0)} "
              f"failed_attempts={counts.get('failed_attempts', 0)} "
              f"directory_probe={counts.get('directory_probe', 0)} "
              f"out_of_scope={counts.get('out_of_scope', 0)}",
              file=sys.stderr)


def _build_parser():
    parser = argparse.ArgumentParser(
        description="Compare an openat/open trace with the analysis read set.")
    parser.add_argument("--trace", help="trace log path, or - for stdin")
    parser.add_argument("--receipt", help="closure receipt JSON")
    parser.add_argument("--read-set",
                        help="the read-set JSON itself (instead of --receipt)")
    parser.add_argument("--repo", default=".",
                        help="repository root used to rebase receipt paths "
                             "(default: the current directory)")
    parser.add_argument("--cwd", default=None,
                        help="base for relative trace paths (default: cwd)")
    parser.add_argument("--root", action="append", default=[],
                        help="extra declared input root (repeatable)")
    parser.add_argument("--syscalls", default=DEFAULT_TRACED_SYSCALLS,
                        help="the syscalls the capture traced (recorded in "
                             "the report; default: openat,open)")
    parser.add_argument("--json", help="write the report JSON here")
    parser.add_argument("--annotate-receipt", action="store_true",
                        help="write traced/trace metadata into the receipt")
    parser.add_argument("--not-run", action="store_true",
                        help="record TRACE_NOT_RUN (e.g. strace absent)")
    parser.add_argument("--reason", default="strace absent",
                        help="reason for --not-run")
    parser.add_argument("--summary", action="store_true",
                        help="print a one-line summary to stderr")
    return parser


def main(argv):
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.not_run:
        if not args.receipt:
            print("read-set trace: --not-run requires --receipt", file=sys.stderr)
            return EXIT_CODES[STATUS_UNREADABLE]
        report = not_run_report(args.reason)
        report["trace_detail_path"] = args.json
        _emit(report, args)
        if args.annotate_receipt:
            annotate_receipt(args.receipt, report)
        return EXIT_CODES[STATUS_NOT_RUN]

    if not args.trace or not (args.receipt or args.read_set):
        print("read-set trace: --trace and (--receipt or --read-set) are "
              "required", file=sys.stderr)
        report = _base_report(STATUS_UNREADABLE)
        report["note"] = "missing required arguments; refusing"
        _emit(report, args)
        return EXIT_CODES[STATUS_UNREADABLE]

    try:
        if args.trace == "-":
            trace_text = sys.stdin.read()
        else:
            trace_text = Path(args.trace).read_text(encoding="utf-8")
    except OSError as exc:
        report = _base_report(STATUS_UNREADABLE)
        report["note"] = f"cannot read trace: {exc}"
        _emit(report, args)
        return EXIT_CODES[STATUS_UNREADABLE]

    try:
        if args.read_set:
            read_set = load_document(args.read_set)
            read_set = nested_read_set(read_set) or read_set
            receipt = None
        else:
            receipt = load_document(args.receipt)
            read_set = nested_read_set(receipt)
    except (OSError, json.JSONDecodeError) as exc:
        report = _base_report(STATUS_UNREADABLE)
        report["note"] = f"cannot read read set: {exc}"
        _emit(report, args)
        return EXIT_CODES[STATUS_UNREADABLE]

    if not isinstance(read_set, dict):
        report = _base_report(STATUS_UNREADABLE)
        report["note"] = "the read set is absent or not an object; refusing"
        _emit(report, args)
        return EXIT_CODES[STATUS_UNREADABLE]

    cwd = args.cwd or os.getcwd()
    trace_header = parse_trace_header(trace_text)
    events = parse_trace_text(trace_text, cwd=cwd,
                             trace_kind=trace_header.get("trace_kind"))
    repo = Path(args.repo).resolve()
    report = evaluate(events, read_set, receipt=receipt, repo=repo,
                      extra_roots=args.root, syscalls=args.syscalls,
                      detail_path=args.trace, trace_header=trace_header)
    report["trace_detail_path"] = args.json
    _emit(report, args)
    if args.annotate_receipt:
        if args.receipt is None:
            print("read-set trace: --annotate-receipt requires --receipt",
                  file=sys.stderr)
        elif not annotate_receipt(args.receipt, report):
            print("read-set trace: receipt has no read-set field to annotate",
                  file=sys.stderr)
    return EXIT_CODES[report["status"]]


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
