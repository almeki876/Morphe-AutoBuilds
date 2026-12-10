"""Viability gate for downstream release phases (HQ-M-48).

Counts successful (app, source) pairs from the collected build
reports. When the count is zero, scan-final-apks and create-release
must be skipped (recorded as skipped by GitHub Actions) instead of
starting expensive phases that can only fail; this job writes the
summary note explaining the skip. Partial success is unchanged.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
if str(REPOSITORY_ROOT) not in sys.path:
    sys.path.insert(0, str(REPOSITORY_ROOT))

from scripts.virustotal_gate import successful_pairs_from_reports  # noqa: E402


def count_successful_pairs(report_root: Path = Path("build-results")) -> int:
    return len(successful_pairs_from_reports(report_root))


def main() -> int:
    count = count_successful_pairs()
    print(f"Successful build pairs: {count}")
    output = os.getenv("GITHUB_OUTPUT", "")
    if output:
        with open(output, "a", encoding="utf-8") as handle:
            handle.write(f"successful_pairs={count}\n")
    summary = os.getenv("GITHUB_STEP_SUMMARY", "")
    if summary:
        with open(summary, "a", encoding="utf-8") as handle:
            if count == 0:
                handle.write(
                    "## Build Viability: No Successful Pairs\n\n"
                    "Zero successful (app, source) pairs were built, so "
                    "scan-final-apks and create-release are skipped "
                    "(recorded as skipped) instead of starting phases "
                    "that cannot produce a release (HQ-M-48).\n"
                )
            else:
                handle.write(
                    f"## Build Viability\n\n{count} successful "
                    "(app, source) pair(s); downstream phases proceed.\n"
                )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
