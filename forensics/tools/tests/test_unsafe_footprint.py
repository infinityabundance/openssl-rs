#!/usr/bin/env python3
"""Controls for the shipped/test-only split in forensics/tools/unsafe_footprint.py.

Run directly (`python3 forensics/tools/tests/test_unsafe_footprint.py`) or with
`python3 -m unittest discover -s forensics/tools/tests -p 'test_*.py'`.

The controls are deliberately small:

  1. every per-construct split satisfies `shipped + test_only == total`, and a
     `#[cfg(test)]` module's unsafe block is classified test-only;
  2. the Phase-18 growth check compares the shipped count, so a module above its
     ceiling only because of `#[cfg(test)]` code does not fail, while a module
     above it on shipped code does.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))

import phase18_courts  # noqa: E402
import unsafe_footprint as uf  # noqa: E402

SRC = """\
pub(crate) unsafe fn shipped_helper(p: *mut u8) {
    unsafe { *p = 1; }
}

#[cfg(test)]
mod tests {
    #[test]
    fn t() {
        unsafe { core::ptr::null_mut::<u8>().write(1); }
    }
}
"""


class ShippedTestSplit(unittest.TestCase):
    def setUp(self) -> None:
        code = uf.code_only(SRC)
        self.module_ranges, self.item_ranges, _ = uf._cfg.find_cfg_test_ranges(code)
        self.split = uf._partitioned_metrics(
            SRC,
            is_test_file=False,
            module_ranges=self.module_ranges,
            item_ranges=self.item_ranges,
        )

    def test_partition_is_complete(self) -> None:
        for metric in uf.PARTITION_METRICS:
            self.assertEqual(
                self.split["shipped"][metric] + self.split["test_only"][metric],
                uf._metrics(SRC)[metric],
                metric,
            )

    def test_cfg_test_block_is_test_only(self) -> None:
        self.assertEqual(self.split["test_only"]["unsafe_blocks"], 1)
        self.assertEqual(self.split["shipped"]["unsafe_blocks"], 1)
        self.assertEqual(self.split["shipped"]["unsafe_fns"], 1)
        self.assertEqual(self.split["test_only"]["unsafe_fns"], 0)


class GrowthReadsShipped(unittest.TestCase):
    bounds = {
        "bounds": {"m": {"unsafe_sites": 10, "extern_c_fns": 0}},
        "default": {"unsafe_sites": 0, "extern_c_fns": 0},
    }

    def _row(self, shipped: int, total: int) -> dict:
        return {
            "module": "m",
            "classification": "core",
            "shipped_unsafe_sites": shipped,
            "unsafe_sites": total,
            "shipped_extern_c_fns": 0,
            "extern_c_fns": 0,
        }

    def test_test_only_growth_does_not_fail(self) -> None:
        problems = phase18_courts.unsafe_footprint_growth(
            self.bounds, {"modules": [self._row(shipped=9, total=99)]}
        )
        self.assertEqual(problems, [])

    def test_shipped_growth_fails(self) -> None:
        problems = phase18_courts.unsafe_footprint_growth(
            self.bounds, {"modules": [self._row(shipped=11, total=11)]}
        )
        self.assertEqual(len(problems), 1)
        self.assertIn("grew shipped unsafe_sites", problems[0])


if __name__ == "__main__":
    unittest.main()
