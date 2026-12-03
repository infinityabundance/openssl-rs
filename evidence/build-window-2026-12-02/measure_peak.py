#!/usr/bin/env python3
"""Measure a single child's peak RSS and wall time (evidence helper, 2026-12-02).

Run inside the court container from /work:

    python3 evidence/build-window-2026-12-02/measure_peak.py <script> [args...]

It runs `python3 <script> [args...]` with cwd=/work, captures the child's output
in /tmp/_peak_stdout, and prints one `command=... exit=... peak_rss_kb=...
elapsed_s=...` line. The child's exit status is propagated. `ru_maxrss` is in
KiB on Linux and is the wait4 rusage for the child.
"""
import resource
import subprocess
import sys
import time

argv = sys.argv[1:]
start = time.monotonic()
with open("/tmp/_peak_stdout", "wb") as out:
    proc = subprocess.run([sys.executable, *argv], stdout=out,
                          stderr=subprocess.STDOUT, cwd="/work")
elapsed = time.monotonic() - start
rusage = resource.getrusage(resource.RUSAGE_CHILDREN)
print("command=%s exit=%d peak_rss_kb=%d elapsed_s=%.3f"
      % (" ".join(argv), proc.returncode, rusage.ru_maxrss, elapsed))
sys.exit(proc.returncode)
