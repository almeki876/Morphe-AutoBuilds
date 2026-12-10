#!/usr/bin/env python3
"""Fail if unittest discovery collects fewer tests than the floor.

D-2 / C8-03: 17 tests once lived as module-level plain functions
that ``unittest discover`` (the CI gate) never collected, and an
earlier incident silently lost ~160 tests.  Discovery count is
therefore checked against a floor: any drop — a deleted file, a
renamed class, a collection error swallowed upstream — fails the
Repository Validation workflow.

When tests are added or removed *deliberately*, update
``MINIMUM_DISCOVERED_TESTS`` in this file (the single recorded
place) in the same change.
"""

from __future__ import annotations

import os
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# Discovered-test floor for `python3 -m unittest discover tests -t .`.
# Recorded value: 1993 (R9 consolidation: 1952 + 15 R9-X + 13 R9-B04
# + 6 W3-02 + 8 A7-02 seeding - 1 force_sources_from_apps deletion,
# verified by `python -m unittest discover tests -t .` reporting
# "Ran 1993 tests" OK on the merged wt-final tree — so deleting any
# test file now fails).
MINIMUM_DISCOVERED_TESTS = 1993


def main() -> int:
    os.chdir(ROOT)
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    # Match the CI gate's collection mode (`discover tests -t .`):
    # modules load as the `tests` package, which also runs the
    # environment pinning in tests/__init__.py.
    suite = unittest.TestLoader().discover(
        "tests", top_level_dir=str(ROOT)
    )
    count = suite.countTestCases()
    print(
        f"Discovered {count} tests "
        f"(floor: {MINIMUM_DISCOVERED_TESTS})."
    )
    if count < MINIMUM_DISCOVERED_TESTS:
        print(
            "error: discovered test count dropped below the floor; "
            "tests were lost or stopped being collected. If the "
            "removal was deliberate, lower MINIMUM_DISCOVERED_TESTS "
            "in scripts/check_test_count.py in the same change.",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
