#!/usr/bin/env python3
"""dudect-style Welch t-test timing lab (FRC-3, in-house harness).

`ctgrind` and `dudect` are absent on this venue, so this tool supplies the
*measurement* half of a relational timing test and states, explicitly, what it
does and does not establish.  It is a statistical leakage detector, not a
constant-time proof.

Leakage model (named, so the claim never exceeds the instrument)
---------------------------------------------------------------

- **Observation.**  One scalar per operation: the wall-clock duration of a
  single operation, measured with `time.perf_counter_ns()` (monotonic, highest
  available clock).  For a subject the operation is one subprocess invocation of
  the command template; for the in-tool controls it is one payload call.
- **Threat model.**  A same-core, sequential, user-mode local attacker who can
  time the whole operation but cannot evict caches, cannot co-locate a process
  to probe cache sets, and cannot observe speculative or branch-predictor state.
- **What the scalar sees.**  Only aggregate latency: a difference in the
  *means* (Welch t-test) of the fixed and random input classes.
- **What it cannot see.**  Cache sets / cache-line addresses, branch-predictor
  state, speculative execution, the compiled machine code, memory-access
  addresses, power / electromagnetic emanations, OS scheduling internals, and
  any per-instruction or per-address leakage.  The artefact's machine code is
  **not analysed**.
- **Statistical honesty.**  A low ``|t|`` is **not** a proof of constant time
  (absence of evidence is not evidence of absence).  A high ``|t|`` is a
  *detectable* timing difference between classes — it does not, by itself, prove
  the difference is secret-dependent rather than a confound.

Verdicts
--------

- ``NO_LEAK_DETECTED`` — no difference detected by *this instrument under this
  model*: ``|t| < band`` with enough samples.  It is **not** a constant-time
  claim and not a claim about cache-set, branch-predictor, speculative or
  address-level leakage, which this instrument cannot see.
- ``LEAK`` — ``|t| >= band`` (a detectable difference, not necessarily a
  secret-dependent one).
- ``INCONCLUSIVE`` — the measurement ran but too few samples survived per class
  to draw a conclusion; deliberately distinct from ``NO_LEAK_DETECTED``.
- ``REFUSED`` (a raised ``Refusal``, never a verdict) — the subject exited
  nonzero, its output failed verification, the machine is loaded, or the trim
  fraction is invalid.  A refusal produces no verdict about timing.

Method
------

For each measurement the input class is chosen from a deterministic, seeded,
interleaved order (one RNG stream); the random-class content is drawn from a
second, independently-seeded stream so the class order does not shift when the
content changes.  A warmup is run and discarded, then ``samples`` measurements
are taken.  The raw samples are kept on disk (``--raw-out``) and the per-class
mean, variance and count of the **raw** samples are the primary figures; the
Welch t-statistic is computed on the raw samples.  The same statistic computed
after the top and bottom ``trim`` fraction of each class is discarded is
reported only as a secondary *sensitivity* figure — trimming is a sensitivity
choice, not a substitute for characterising the distribution.

Subject integrity
-----------------

Every subject invocation is validated: a nonzero exit status is a refusal (the
exit code and first stderr bytes are named), never a sample.  When
``--expect-stdout <sha256>`` is given, the subject's stdout for a representative
input of *each* class is hashed and compared outside the timed region; a
mismatch is a refusal.

Controls
--------

- **Negative control** — a deliberately data-dependent loop *inside this tool*:
  its iteration count is a function of the input byte.  It **must** produce
  ``|t| >= band`` (the detector fires).
- **Positive control** — a fixed-cost loop whose iteration count is independent
  of the input.  It **must** produce ``|t| < band``.

The tool refuses to report a result when fewer than ``--min-samples`` samples
survive per class, or when the machine is loaded: it reads
``/proc/pressure/cpu`` and refuses when ``some.avg10`` exceeds
``--cpu-pressure`` (a fraction of 1).

Usage
-----

    python3 forensics/tools/timing_lab.py \\
        --command 'artifacts/phase2/openssl dgst -sha256 {path}' \\
        --length 1048576 --json evidence/frc3/TIMING.json

The ``{path}`` placeholder writes the input to a temporary file; without it the
input is piped to the command's stdin.  Omitting ``--command`` runs the two
controls only.

SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import random
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

REPO_ROOT = Path(__file__).resolve().parents[2]
SCHEMA = "openssl-rs.timing-lab/v1"
PRESSURE_PATH = "/proc/pressure/cpu"
MEMINFO_PATH = "/proc/meminfo"

DEFAULT_BAND = 4.5
DEFAULT_MIN_SAMPLES = 30
DEFAULT_CPU_PRESSURE = 0.5
DEFAULT_TRIM = 0.1

# Refusal codes (stable identifiers).
LAB_LOADED = "TIMING_LAB_LOADED"
LAB_BAD_TRIM = "TIMING_LAB_BAD_TRIM"
LAB_DIGEST_MISMATCH = "TIMING_LAB_DIGEST_MISMATCH"
LAB_SUBJECT_FAILED = "TIMING_LAB_SUBJECT_FAILED"
LAB_OUTPUT_MISMATCH = "TIMING_LAB_OUTPUT_MISMATCH"

# Payload constants for the in-tool controls.
_MUL = 6364136223846793005
_INC = 1442695040888963407
_MASK = (1 << 64) - 1
_CONST_ROUNDS = 150_000


class Refusal(RuntimeError):
    def __init__(self, code: str, detail: str) -> None:
        super().__init__(detail)
        self.code = code
        self.detail = detail


def _fixed_payload(byte: int) -> int:
    """A fixed-cost loop: the iteration count does not depend on ``byte``."""
    acc = byte
    for _ in range(_CONST_ROUNDS):
        acc = (acc * _MUL + _INC) & _MASK
    return acc


def _variable_payload(byte: int) -> int:
    """A data-dependent loop: iteration count is a function of ``byte``.

    ``byte`` in [0, 255] yields ``500 + byte * 500`` iterations, i.e. 500..128000,
    so the fixed class (byte 0x00) is fast and constant while the random class
    spans the whole range — the detector must fire.
    """
    rounds = 500 + byte * 500
    acc = byte
    for _ in range(rounds):
        acc = (acc * _MUL + _INC) & _MASK
    return acc


def _mean_var(values: list[float]) -> tuple[float, float]:
    if not values:
        return 0.0, 0.0
    n = len(values)
    mean = sum(values) / n
    if n == 1:
        return mean, 0.0
    var = sum((x - mean) * (x - mean) for x in values) / (n - 1)
    return mean, var


def trim(values: list[float], fraction: float) -> list[float]:
    """Discard the top and bottom ``fraction`` of ``values`` (per tail)."""
    if fraction < 0.0:
        raise Refusal(LAB_BAD_TRIM, f"trim fraction must be >= 0, got {fraction}")
    if fraction >= 0.5:
        raise Refusal(LAB_BAD_TRIM, f"trim fraction {fraction} discards every sample")
    ordered = sorted(values)
    if fraction == 0.0:
        return ordered
    k = int(len(ordered) * fraction)
    if k == 0:
        return ordered
    return ordered[k:-k]


def welch_t(a: list[float], b: list[float]) -> float:
    """Welch two-sample t-statistic; NaN when fewer than 2 samples a side."""
    n_a, n_b = len(a), len(b)
    if n_a < 2 or n_b < 2:
        return math.nan
    mean_a, var_a = _mean_var(a)
    mean_b, var_b = _mean_var(b)
    denom = math.sqrt(var_a / n_a + var_b / n_b)
    if denom == 0.0:
        return 0.0 if mean_a == mean_b else math.inf
    return (mean_a - mean_b) / denom


def _stats(values: list[float]) -> dict:
    mean, var = _mean_var(values)
    return {"n": len(values), "mean_ns": mean, "variance_ns2": var}


def summarize(
    timings: dict[int, list[float]],
    band: float,
    min_samples: int,
    trim_fraction: float,
) -> dict:
    raw_a = timings.get(0, [])
    raw_b = timings.get(1, [])
    n_a, n_b = len(raw_a), len(raw_b)
    t_raw = welch_t(raw_a, raw_b)
    trimmed_a = trim(raw_a, trim_fraction)
    trimmed_b = trim(raw_b, trim_fraction)
    t_trim = welch_t(trimmed_a, trimmed_b)

    if n_a < min_samples or n_b < min_samples:
        verdict = "INCONCLUSIVE"
    elif math.isinf(t_raw):
        verdict = "LEAK"
    elif math.isnan(t_raw):
        verdict = "INCONCLUSIVE"
    elif abs(t_raw) >= band:
        verdict = "LEAK"
    else:
        verdict = "NO_LEAK_DETECTED"

    return {
        "band": band,
        "min_samples": min_samples,
        "trim_fraction": trim_fraction,
        "t": None if (math.isnan(t_raw) or math.isinf(t_raw)) else t_raw,
        "verdict": verdict,
        "raw": {
            "fixed": _stats(raw_a),
            "random": _stats(raw_b),
        },
        "trimmed": {
            "t": None if (math.isnan(t_trim) or math.isinf(t_trim)) else t_trim,
            "fixed": _stats(trimmed_a),
            "random": _stats(trimmed_b),
        },
    }


def measure(
    runner: Callable[[bytes], None],
    length: int,
    samples: int,
    seed: int,
    warmup: int,
) -> dict[int, list[float]]:
    """Run the interleaved measurement; returns per-class nanosecond timings."""
    order_rng = random.Random(seed)
    content_rng = random.Random(seed ^ 0x9E3779B97F4A7C15)
    for i in range(warmup):
        data = bytes(length) if i % 2 == 0 else content_rng.randbytes(length)
        runner(data)
    order = [order_rng.getrandbits(1) for _ in range(samples)]
    timings: dict[int, list[float]] = {0: [], 1: []}
    for cls in order:
        data = bytes(length) if cls == 0 else content_rng.randbytes(length)
        start = time.perf_counter_ns()
        runner(data)
        timings[cls].append(time.perf_counter_ns() - start)
    return timings


def _run_subject(
    argv: list[str],
    *,
    data: bytes,
    uses_file: bool,
    capture_stdout: bool,
) -> bytes:
    """Run the subject once; return its stdout (``b""`` when not captured).

    A nonzero exit status is a refusal of the whole measurement, never a sample:
    the exit code and the first stderr bytes are named in the error.
    """
    if uses_file:
        fd, path = tempfile.mkstemp()
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
            completed = subprocess.run(
                [token.replace("{path}", path) for token in argv],
                stdout=subprocess.PIPE if capture_stdout else subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                check=False,
            )
        finally:
            try:
                os.unlink(path)
            except OSError:
                pass
    else:
        completed = subprocess.run(
            argv,
            input=data,
            stdout=subprocess.PIPE if capture_stdout else subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            check=False,
        )
    if completed.returncode != 0:
        first = completed.stderr[:256] if completed.stderr else b""
        raise Refusal(
            LAB_SUBJECT_FAILED,
            f"subject exited with code {completed.returncode}; first stderr bytes: {first!r}",
        )
    return completed.stdout


def make_subject_runner(command: str) -> tuple[Callable[[bytes], None], bool]:
    """Build a runner that feeds ``bytes`` to the command; ``(runner, uses_file)``."""
    argv = shlex.split(command)
    uses_file = "{path}" in command

    def runner(data: bytes) -> None:
        _run_subject(argv, data=data, uses_file=uses_file, capture_stdout=False)

    return runner, uses_file


def verify_subject_output(
    command: str,
    length: int,
    seed: int,
    expect_stdout: str | Callable[[bytes, bytes], bool] | None,
) -> None:
    """Verify the subject's stdout for a representative input of each class.

    Runs outside the timed region, once per input class (fixed = zeros, random =
    deterministic bytes).  ``expect_stdout`` is either a lowercase hex SHA-256 of
    the expected stdout, or a predicate ``(input_bytes, stdout_bytes) -> bool``.
    A mismatch is a refusal; the subject's exit status is also validated here.
    """
    if expect_stdout is None:
        return
    argv = shlex.split(command)
    uses_file = "{path}" in command
    content_rng = random.Random(seed ^ 0x9E3779B97F4A7C15)
    for cls, data in ((0, bytes(length)), (1, content_rng.randbytes(length))):
        stdout = _run_subject(argv, data=data, uses_file=uses_file, capture_stdout=True)
        if callable(expect_stdout):
            ok = bool(expect_stdout(data, stdout))
        else:
            ok = hashlib.sha256(stdout).hexdigest() == expect_stdout
        if not ok:
            raise Refusal(
                LAB_OUTPUT_MISMATCH,
                f"subject stdout for input class {cls} does not match --expect-stdout",
            )


def run_control(kind: str, samples: int, seed: int, warmup: int) -> dict[int, list[float]]:
    payload = _variable_payload if kind == "negative" else _fixed_payload
    return measure(lambda data: payload(data[0]), 1, samples, seed, warmup)


def _parse_pressure_line(line: str, prefix: str) -> dict:
    out: dict = {}
    for part in line.split()[1:]:
        if part.startswith("avg10="):
            out[prefix + "avg10"] = float(part.split("=", 1)[1])
        elif part.startswith("avg60="):
            out[prefix + "avg60"] = float(part.split("=", 1)[1])
        elif part.startswith("avg300="):
            out[prefix + "avg300"] = float(part.split("=", 1)[1])
        elif part.startswith("total="):
            out[prefix + "total"] = int(part.split("=", 1)[1])
    return out


def read_cpu_pressure(path: str = PRESSURE_PATH) -> dict | None:
    """Parse ``/proc/pressure/cpu`` into ``some_avg10`` etc.; None if unreadable."""
    if not os.path.exists(path):
        return None
    result: dict = {}
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            if line.startswith("some "):
                result.update(_parse_pressure_line(line, "some_"))
            elif line.startswith("full "):
                result.update(_parse_pressure_line(line, "full_"))
    return result or None


def read_mem_available_gib(path: str = MEMINFO_PATH) -> float | None:
    if not os.path.exists(path):
        return None
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            if line.startswith("MemAvailable:"):
                return int(line.split()[1]) / (1024 * 1024)
    return None


def check_load(pressure: dict | None, threshold: float) -> tuple[bool, Refusal | None]:
    if pressure is None:
        return False, Refusal(LAB_LOADED, "cannot read /proc/pressure/cpu; refusing to measure")
    some = pressure.get("some_avg10", pressure.get("some_avg60", 0.0))
    if some > threshold:
        return False, Refusal(
            LAB_LOADED,
            f"CPU pressure some.avg10={some} exceeds threshold {threshold}; refusing to measure",
        )
    return True, None


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _write_raw_samples(raw_blocks: dict, path: str) -> None:
    """Write the untrimmed per-class nanosecond samples to ``path`` (JSON)."""
    document: dict = {
        "schema": "openssl-rs.timing-lab.raw/v1",
        "note": "untrimmed per-class wall-clock samples in nanoseconds; class 0 = fixed, 1 = random",
    }
    for label, timings in raw_blocks.items():
        if timings is None:
            document[label] = None
        else:
            document[label] = {
                "fixed": timings.get(0, []),
                "random": timings.get(1, []),
            }
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(document, indent=1) + "\n", encoding="utf-8")


def build_document(
    *,
    command: str | None,
    length: int,
    subject_samples: int,
    control_samples: int,
    seed: int,
    warmup: int,
    trim_fraction: float,
    band: float,
    min_samples: int,
    cpu_pressure_threshold: float,
    expect_sha256: str | None,
    expect_stdout: str | Callable[[bytes, bytes], bool] | None = None,
    raw_out: str | None = None,
    pressure: dict | None = None,
    mem_available_gib: float | None = None,
) -> dict:
    doc: dict = {
        "schema": SCHEMA,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "tool": "forensics/tools/timing_lab.py",
        "leakage_model": {
            "observation": "wall-clock time per operation via time.perf_counter_ns(); one scalar per operation",
            "operation": "one subprocess invocation (subject) or one in-tool payload call (controls)",
            "threat_model": (
                "same-core, sequential, user-mode local attacker; no cache eviction, "
                "no co-located cache-set probing, no speculative/branch-predictor cross-talk"
            ),
            "in_scope": ["aggregate operation latency (mean/variance difference between input classes)"],
            "out_of_scope": [
                "cache sets / cache-line addresses",
                "branch predictor state",
                "speculative execution",
                "compiled machine code (not analysed)",
                "memory-access addresses",
                "power / electromagnetic emanations",
                "OS scheduling internals",
                "instruction-level leakage",
            ],
            "statistical_note": (
                "a low |t| is not a proof of constant time; a high |t| is a detectable "
                "timing difference, not necessarily a secret-dependent leak"
            ),
        },
        "machine": {
            "cpu_pressure_some_avg10": (pressure or {}).get("some_avg10"),
            "cpu_pressure_some_avg60": (pressure or {}).get("some_avg60"),
            "cpu_pressure_some_avg300": (pressure or {}).get("some_avg300"),
            "cpu_pressure_full_avg10": (pressure or {}).get("full_avg10"),
            "cpu_pressure_threshold": cpu_pressure_threshold,
            "mem_available_gib": mem_available_gib,
        },
        "subject": None,
        "negative_control": None,
        "positive_control": None,
        "limitations": [
            "a low |t| is not a proof of constant time",
            "the artefact's machine code is not analysed",
            "the observation is aggregate wall-clock, so cache-set, branch-predictor, "
            "speculative and address-level leakage is invisible",
            "for the subprocess subject, process startup and file I/O are inside the "
            "timed region and dilute the operation signal",
        ],
    }

    raw_blocks: dict = {"subject": None}

    if command:
        argv = shlex.split(command)
        executable = Path(argv[0])
        if not executable.is_file():
            resolved = shutil.which(argv[0])
            executable = Path(resolved) if resolved else executable
        digest = sha256_file(executable) if executable.is_file() else None
        if expect_sha256:
            # A digestion request that cannot measure the executable must refuse.
            # Previously a `None` digest slipped past this check, so an expected
            # digest was silently unenforced whenever the path did not resolve.
            if digest is None:
                raise Refusal(
                    LAB_DIGEST_MISMATCH,
                    f"cannot measure a digest for {argv[0]!r}; --expect-sha256 is unenforced",
                )
            if digest != expect_sha256:
                raise Refusal(
                    LAB_DIGEST_MISMATCH,
                    f"subject digest {digest} does not match --expect-sha256 {expect_sha256}",
                )
        verify_subject_output(command, length, seed, expect_stdout)
        runner, uses_file = make_subject_runner(command)
        timings = measure(runner, length, subject_samples, seed, warmup)
        raw_blocks["subject"] = timings
        doc["subject"] = {
            "command": command,
            "input_mode": "file" if uses_file else "stdin",
            "input_length_bytes": length,
            "executable_sha256": digest,
            "expect_sha256": expect_sha256,
            "expect_stdout": (
                expect_stdout
                if isinstance(expect_stdout, str)
                else ("<predicate>" if expect_stdout is not None else None)
            ),
            "samples_requested": subject_samples,
            "warmup": warmup,
            "seed": seed,
            **summarize(timings, band, min_samples, trim_fraction),
        }

    negative_timings = run_control("negative", control_samples, seed, warmup)
    positive_timings = run_control("positive", control_samples, seed, warmup)
    raw_blocks["negative_control"] = negative_timings
    raw_blocks["positive_control"] = positive_timings

    doc["negative_control"] = {
        "description": "in-tool data-dependent loop; iteration count is a function of the input byte",
        "samples_requested": control_samples,
        "warmup": warmup,
        "seed": seed,
        **summarize(negative_timings, band, min_samples, trim_fraction),
    }
    doc["positive_control"] = {
        "description": "in-tool fixed-cost loop; iteration count is independent of the input byte",
        "samples_requested": control_samples,
        "warmup": warmup,
        "seed": seed,
        **summarize(positive_timings, band, min_samples, trim_fraction),
    }

    if raw_out:
        _write_raw_samples(raw_blocks, raw_out)
    return doc


def _fmt_stats(stats: dict | None) -> str:
    stats = stats or {}
    return (
        f"n={stats.get('n')} mean={stats.get('mean_ns', 0.0):.1f}ns "
        f"var={stats.get('variance_ns2', 0.0):.1f}"
    )


def _render(block: dict | None) -> list[str]:
    if block is None:
        return []
    lines = []
    raw = block.get("raw", {})
    trimmed = block.get("trimmed", {})
    t = block.get("t")
    t_trim = trimmed.get("t")
    lines.append(
        f"  verdict={block.get('verdict')}  band={block.get('band')}  "
        f"t_raw={t if t is None else round(t, 3)}"
    )
    lines.append(f"  raw      fixed : {_fmt_stats(raw.get('fixed'))}")
    lines.append(f"  raw      random: {_fmt_stats(raw.get('random'))}")
    lines.append(
        f"  trimmed  (sensitivity) t={t_trim if t_trim is None else round(t_trim, 3)}"
    )
    lines.append(f"  trimmed  fixed : {_fmt_stats(trimmed.get('fixed'))}")
    lines.append(f"  trimmed  random: {_fmt_stats(trimmed.get('random'))}")
    return lines


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--command", default=None, help="command template; {path} = input file, else stdin")
    parser.add_argument("--length", type=int, default=64, help="input length in bytes for the subject")
    parser.add_argument("--samples", type=int, default=1000, dest="subject_samples", help="subject measurements")
    parser.add_argument("--control-samples", type=int, default=200, help="measurements per control")
    parser.add_argument("--seed", type=int, default=42, help="deterministic seed for the class order")
    parser.add_argument("--warmup", type=int, default=25, help="warmup measurements (discarded)")
    parser.add_argument("--trim", type=float, default=DEFAULT_TRIM, dest="trim_fraction", help="tail fraction to discard per class")
    parser.add_argument("--band", type=float, default=DEFAULT_BAND, help="|t| threshold for the LEAK verdict")
    parser.add_argument("--min-samples", type=int, default=DEFAULT_MIN_SAMPLES, help="report INCONCLUSIVE below this many samples per class")
    parser.add_argument("--cpu-pressure", type=float, default=DEFAULT_CPU_PRESSURE, help="refuse when some.avg10 exceeds this")
    parser.add_argument("--expect-sha256", default=None, help="expected sha256 of the subject executable")
    parser.add_argument(
        "--expect-stdout",
        default=None,
        help="expected sha256 of the subject stdout, verified for both input classes outside the timed region",
    )
    parser.add_argument("--raw-out", default=None, help="write the untrimmed per-class samples to this JSON path")
    parser.add_argument("--json", default=None, help="write the measurement document to this path ('-' = stdout)")
    args = parser.parse_args(argv)

    pressure = read_cpu_pressure()
    mem_available_gib = read_mem_available_gib()
    ok, refusal = check_load(pressure, args.cpu_pressure)
    if not ok:
        print(f"[{refusal.code}] {refusal.detail}", file=sys.stderr)
        return 1

    try:
        document = build_document(
            command=args.command,
            length=args.length,
            subject_samples=args.subject_samples,
            control_samples=args.control_samples,
            seed=args.seed,
            warmup=args.warmup,
            trim_fraction=args.trim_fraction,
            band=args.band,
            min_samples=args.min_samples,
            cpu_pressure_threshold=args.cpu_pressure,
            expect_sha256=args.expect_sha256,
            expect_stdout=args.expect_stdout,
            raw_out=args.raw_out,
            pressure=pressure,
            mem_available_gib=mem_available_gib,
        )
    except Refusal as refusal:
        print(f"[{refusal.code}] {refusal.detail}", file=sys.stderr)
        return 1

    for label, block in (
        ("subject", document["subject"]),
        ("negative control", document["negative_control"]),
        ("positive control", document["positive_control"]),
    ):
        if block is None:
            continue
        print(label + ":")
        for line in _render(block):
            print(line)
    print(
        f"machine: some.avg10={document['machine']['cpu_pressure_some_avg10']} "
        f"mem_available_gib={document['machine']['mem_available_gib']}"
    )

    if args.json:
        text = json.dumps(document, indent=1) + "\n"
        if args.json == "-":
            sys.stdout.write(text)
        else:
            Path(args.json).parent.mkdir(parents=True, exist_ok=True)
            Path(args.json).write_text(text, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
