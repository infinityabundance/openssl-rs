#!/usr/bin/env python3
"""Memory guard for the reference-model test suites.

Incident 2026-12-02-1 arose from running these suites while the host was below
the AGENTS.md section 24 memory floor with zero free swap. This wrapper refuses
to start the suite unless the floor is met, so the same mistake cannot recur.

Usage:
    python3 forensics/reference/guard.py forensics.reference.test_mlkem_kem_ref [-v]

Exit codes:
    0   suite ran and passed (forwarded)
    non-zero   suite exit (forwarded)
    3   REFUSED: the section 24 floor is not met
"""

import os
import sys

FLOOR_AVAILABLE_KIB = 4 * 1024 * 1024  # 4 GiB in kB


def read_meminfo():
    values = {}
    with open("/proc/meminfo", "r", encoding="ascii") as handle:
        for line in handle:
            key, _, rest = line.partition(":")
            parts = rest.split()
            if parts and parts[0].isdigit():
                values[key.strip()] = int(parts[0])
    return values


def main(argv):
    if len(argv) < 2:
        sys.stderr.write("usage: guard.py <unittest.module> [unittest args]\n")
        return 2

    info = read_meminfo()
    available_kib = info.get("MemAvailable", 0)
    swapfree_kib = info.get("SwapFree", 0)

    reasons = []
    if available_kib < FLOOR_AVAILABLE_KIB:
        reasons.append(
            "MemAvailable %.2f GiB < 4.00 GiB floor"
            % (available_kib / 1024.0 / 1024.0)
        )
    if swapfree_kib == 0:
        reasons.append("SwapFree == 0")

    if reasons:
        sys.stderr.write(
            "REFUSED (AGENTS.md section 24): %s; MemAvailable=%.2f GiB, "
            "SwapFree=%.2f GiB. No suite was started.\n"
            % (
                "; ".join(reasons),
                available_kib / 1024.0 / 1024.0,
                swapfree_kib / 1024.0 / 1024.0,
            )
        )
        return 3

    module = argv[1]
    sys.stderr.write(
        "guard: MemAvailable=%.2f GiB, SwapFree=%.2f GiB; starting %s\n"
        % (
            available_kib / 1024.0 / 1024.0,
            swapfree_kib / 1024.0 / 1024.0,
            module,
        )
    )
    os.execv(sys.executable, [sys.executable, "-m", "unittest", *argv[1:]])


if __name__ == "__main__":
    sys.exit(main(sys.argv))
