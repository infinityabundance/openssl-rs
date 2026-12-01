#!/usr/bin/env python3
"""openssl-rs — derive and check the Phase-18 per-core-module unsafe ceilings.

Why this exists
---------------
`artifacts/phase18/unsafe-bounds.json` is the authored ceiling the
`HOSTILE-BOUNDARY-REGISTER` court compares a fresh **shipped** footprint
against.  A ceiling table that nobody can reproduce is an assertion, not a
bound: a reader cannot tell whether a number was measured, copied, or raised to
make a failing court green.  This tool makes the table mechanical.

The basis (stated, and encoded below)
-------------------------------------
The project total is held **fixed** (the sum of the existing ceilings:
52,943 `unsafe_sites` and 9,777 `extern "C" fn`).  The per-module allocation is
proportional to each module's **shipped count at the pinned baseline commit
`fb1903ed3`**, i.e. where the module stood before the current conversion work —
not to its current count, which is the quantity being bounded.  Three rules
turn the entitlement into a ceiling:

  * **pre-existing overage** — a module that is above its old ceiling but has
    not grown since the baseline gets `rebase_shipped`: the old value was an
    all-source measurement, and the shipped count it is now compared against
    was already able to exceed it before this change.  This corrects a stale
    allocation; it does not reward growth.
  * **justified growth** — a module whose growth is attributed to a named
    mechanism in `artifacts/phase18/unsafe-growth-attribution.json` gets
    `rebase_shipped`.
  * **finding** — a module whose growth is *not* justified keeps its old
    ceiling.  Its growth therefore remains an excess the court reports; a
    reallocation may never absorb it.

Every remaining module receives the proportional share of what is left, with a
floor of its `rebase_shipped` (a reallocation must not manufacture a violation)
and largest-remainder rounding, so the sum is exactly the fixed total.

`--check` re-derives every ceiling from the recorded inputs and fails on any
mismatch.  It reads no source tree and no network.  `--audit` additionally scans
the live tree and prints the current violations; that is the same comparison the
court makes.

SPDX-License-Identifier: Apache-2.0
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from atlas_common import REPO_ROOT, rel  # noqa: E402

BOUNDS = REPO_ROOT / "artifacts" / "phase18" / "unsafe-bounds.json"
SCHEMA = "openssl-rs/unsafe-bounds/v1"
METRICS = ("unsafe_sites", "extern_c_fns")


def derive(allocation: dict, metric: str) -> dict[str, int]:
    """The ceiling table the recorded allocation inputs produce for one metric.

    Pure function of the authored inputs: no source scan, no clock, no host
    value.  `check()` compares its result with the committed `bounds`.
    """
    total = allocation["metric_totals"][metric]
    weights = allocation["weights"][metric]
    old = allocation["old_ceilings"][metric]
    rebase = allocation["rebase_shipped"][metric]
    justified = set(allocation["justified_growth"][metric])
    findings = set(allocation["findings"][metric])
    pre_existing = set(allocation["pre_existing_overage"][metric])
    modules = sorted(weights)

    fixed: dict[str, int] = {}
    for module in modules:
        if module in justified or module in pre_existing:
            fixed[module] = rebase[module]
        elif module in findings:
            fixed[module] = old[module]
    rest = [m for m in modules if m not in fixed]
    budget = total - sum(fixed.values())
    weight_total = sum(weights[m] for m in rest)
    if weight_total == 0:
        raise ValueError(f"{metric}: every module is fixed; no weight to allocate")
    for module in rest:
        fixed[module] = max(rebase[module], (budget * weights[module]) // weight_total)
    # `fixed` already holds the justified/pre-existing/finding modules; only the
    # residual allocation of `rest` must sum to `budget`.
    remainder = budget - sum(fixed[module] for module in rest)
    # Largest remainder, then weight, then name: deterministic and checkable.
    order = sorted(rest, key=lambda m: (weights[m], m), reverse=True)
    index = 0
    while remainder != 0:
        module = order[index % len(order)]
        if remainder > 0:
            fixed[module] += 1
            remainder -= 1
        elif fixed[module] > rebase[module]:
            fixed[module] -= 1
            remainder += 1
        index += 1
        if index > 10_000_000:
            raise ValueError(f"{metric}: largest-remainder distribution did not converge")
    if sum(fixed.values()) != total:
        raise ValueError(f"{metric}: derived {sum(fixed.values())} != fixed total {total}")
    return fixed


def check(doc: dict) -> list[str]:
    """Every way the committed table disagrees with its recorded derivation."""
    problems: list[str] = []
    if doc.get("schema") != SCHEMA:
        problems.append(f"schema {doc.get('schema')!r} != {SCHEMA!r}")
    allocation = doc.get("allocation")
    if not isinstance(allocation, dict):
        return problems + ["no `allocation` block: the table has no written basis"]
    bounds = doc.get("bounds") or {}
    for metric in METRICS:
        try:
            derived = derive(allocation, metric)
        except (KeyError, ValueError, TypeError) as exc:
            problems.append(f"{metric}: cannot derive: {exc}")
            continue
        for module, ceiling in sorted(derived.items()):
            recorded = (bounds.get(module) or {}).get(metric)
            if recorded != ceiling:
                problems.append(
                    f"{metric}: {module} ceiling {recorded!r} != derived {ceiling}")
        extra = sorted(set(bounds) - set(derived))
        if extra:
            problems.append(f"{metric}: bounded modules with no weight: {extra}")
        total = allocation["metric_totals"][metric]
        if sum(derived.values()) != total:
            problems.append(f"{metric}: derived total != {total}")
        findings = set(allocation["findings"][metric])
        old = allocation["old_ceilings"][metric]
        for module in sorted(findings):
            if (bounds.get(module) or {}).get(metric) != old.get(module):
                problems.append(
                    f"{metric}: finding {module} was raised above its old ceiling")
    return problems


def audit(doc: dict) -> tuple[list[str], int]:
    """The live growth check: shipped counts above the committed ceilings."""
    import unsafe_footprint

    footprint = unsafe_footprint.scan()
    bounds = doc.get("bounds") or {}
    default = doc.get("default") or {m: 0 for m in METRICS}
    violations: list[str] = []
    excess = 0
    for row in footprint["modules"]:
        if row["classification"] != "core":
            continue
        ceiling = bounds.get(row["module"], default)
        for metric in METRICS:
            measured = row.get(f"shipped_{metric}", row.get(metric, 0))
            limit = ceiling.get(metric, 0)
            if measured > limit:
                excess += measured - limit
                violations.append(
                    f"{row['module']} {metric}: {limit} -> {measured} "
                    f"(+{measured - limit})")
    return violations, excess


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--check", action="store_true",
                    help="re-derive every ceiling and fail on a mismatch (default)")
    ap.add_argument("--audit", action="store_true",
                    help="also scan src/**/*.rs and report current violations")
    ap.parse_args(argv)
    doc = json.loads(BOUNDS.read_text(encoding="utf-8"))
    problems = check(doc)
    for problem in problems:
        print(f"FAIL {problem}")
    if problems:
        return 1
    print(f"OK {rel(BOUNDS)}: every ceiling reproduces from the recorded basis")
    if argv and "--audit" in argv:
        violations, excess = audit(doc)
        print(f"live violations={len(violations)} excess={excess}")
        for violation in violations:
            print(f"  {violation}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
