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
# test file now fails). The 2026-12-10 wt-remove-ja batch (Japanese-
# resources gate abolished by legislative ruling) rewrote the gate
# tests in place — count unchanged, floor stays 1993.  The
# 2026-12-10 HQ-A1 batch (deterministic fail-fast / leg budget /
# resume / ETA / breaker cause) added 14 tests in
# tests/test_hq_a1_remediation.py — floor 1993 + 14 = 2007.  The
# 2026-12-10 HQ-A2 batch (content-based dispatch, HQ-C-04) added 13
# tests in tests/test_hq_a2_content_dispatch.py and the HQ-B batch
# (dispenser lifecycle HQ-C-05 / arch vocabulary HQ-H-02) added 7 —
# consolidated floor 2007 + 13 + 7 = 2027.  The 2026-12-10 HQ-D
# batch (build budget HQ-C-11 / trigger anchor HQ-C-12 /
# viability gate HQ-M-48) added 14 tests in
# tests/test_hq_d_remediation.py -- floor 2027 + 14 = 2041.  The
# 2026-12-10 HQ-F batch (cross-module download test, HQ-C-14) added
# 4 tests in tests/test_hq_cross_module_download.py -- consolidated
# floor 2041 + 4 = 2045.  The 2026-12-10 HQ-E batch (tripwire,
# HQ-C-02) added 20 tests in tests/test_hq_e_tripwire.py --
# floor 2045 + 20 = 2065.  The 2026-12-10 Phase-2 wave-1 batches
# (R1 release notes +27, R2 release-details redaction +7, T2 tool
# supply +12, L2 links/status +13, C2 cache/state +14, E2 tripwire
# archive +9, HERM hermetic tests +0) were consolidated into
# wt-hq-fix on 2026-12-10 per Fresh-Auditor order A-F1 --
# floor 2065 + 82 = 2147.  HQ-B2 (build integrity, +17 in tests/test_hq_b2_remediation.py) consolidated 2026-12-10 -- floor 2147 + 17 = 2164.
MINIMUM_DISCOVERED_TESTS = 2164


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
