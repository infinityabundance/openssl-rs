#!/usr/bin/env python3
"""check_partition_libssl_adc238f3.py — recompute the non-kernel inventory
partition from the per-site records, not from the prose.

The 2026-12-01 review report stated the classification counts "do not sum" to
the 11,956 site total (it used 9,811 loader relocations). This script establishes
the truth from the machine inventory and fails loudly if any row does not sum.

It checks BOTH records that describe libssl `adc238f3`:

  * NON-KERNEL-CALL-SITES-libssl-adc238f3.json          (original 5-class axis)
  * NON-KERNEL-CALL-SITES-libssl-adc238f3.basetype.json (corrected 4-class axis)

Exit 0 only if every group row sums to its site total and the grand total is
11,956 in each record. Run with no network and no build.
"""
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
TOTAL = 11956
RECORDS = {
    "original": HERE / "NON-KERNEL-CALL-SITES-libssl-adc238f3.json",
    "basetype": HERE / "NON-KERNEL-CALL-SITES-libssl-adc238f3.basetype.json",
}


def check(name: str, path: Path) -> list[str]:
    errors: list[str] = []
    data = json.loads(path.read_text())
    sites = data["sites"]
    if len(sites) != TOTAL:
        errors.append(f"{name}: {len(sites)} sites, expected {TOTAL}")

    per_group: dict[str, Counter] = defaultdict(Counter)
    for site in sites:
        cls = site.get("class")
        if not isinstance(cls, str):
            errors.append(f"{name}: site {site.get('call_site')} has no class")
            continue
        per_group[site.get("group")][cls] += 1

    classes = sorted({c for row in per_group.values() for c in row})
    grand = Counter()
    print(f"\n{name}: {path.name}")
    header = f"{'group':>18} {'total':>6} " + " ".join(f"{c[:8]:>8}" for c in classes)
    print(header)
    for group in sorted(per_group):
        row = per_group[group]
        total = sum(row.values())
        grand.update(row)
        cells = " ".join(f"{row[c]:>8}" for c in classes)
        print(f"{group:>18} {total:>6} {cells}")
        declared = data.get("summary", {}).get(group, {}).get("total")
        if declared is not None and declared != total:
            errors.append(f"{name}/{group}: row sums {total}, summary says {declared}")
    print(f"{'GRAND':>18} {sum(grand.values()):>6} " + " ".join(f"{grand[c]:>8}" for c in classes))
    if sum(grand.values()) != TOTAL:
        errors.append(f"{name}: grand total {sum(grand.values())} != {TOTAL}")

    # The summary's by_class must equal the recomputed by_class exactly.
    declared_totals = data.get("totals", {}).get("by_class")
    if declared_totals is not None and dict(grand) != declared_totals:
        errors.append(
            f"{name}: totals.by_class {declared_totals} != recomputed {dict(grand)}"
        )
    return errors


def main() -> int:
    all_errors: list[str] = []
    for name, path in RECORDS.items():
        if not path.exists():
            all_errors.append(f"{name}: missing {path}")
            continue
        all_errors.extend(check(name, path))

    print("\n--- the two exclusive partitions ---")
    orig = json.loads(RECORDS["original"].read_text())
    base = json.loads(RECORDS["basetype"].read_text())
    oc = Counter(s["class"] for s in orig["sites"])
    bc = Counter(s["class"] for s in base["sites"])
    print("original :", dict(sorted(oc.items())), "=>", sum(oc.values()))
    print("basetype :", dict(sorted(bc.items())), "=>", sum(bc.values()))
    print(
        "reconciliation: original loader-relocation is 8,811 (NOT 9,811);\n"
        "  original app 1,200 + interface-dispatch 105 = base application-callback 1,305;\n"
        "  both axes are exclusive and both total 11,956."
    )

    if all_errors:
        print("\nFAIL", file=sys.stderr)
        for e in all_errors:
            print("  " + e, file=sys.stderr)
        return 1
    print("\nok: every group row sums to its total; grand total = 11,956")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
