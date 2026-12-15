#!/usr/bin/env python3
"""Fold per-leg VirusTotal scan deltas into the daily usage ledger.

PDCA P-63: each download leg records its scan-side VT consumption
as ``vt-usage-delta.json`` (see scripts/scan_virustotal.py), which
rides the leg-meta bundle into the create-release job under
``vt-usage/``.  Every leg starts from the same committed ledger,
so legs cannot commit it themselves; this step sums the deltas
into ``virustotal-api-usage.json`` once, and the persist job
commits the result.  Recovery-side consumption is recorded
directly by scripts/recover_virustotal_results.py.

Telemetry only: a malformed delta warns and is skipped, a corrupt
ledger warns and is left untouched -- accounting never blocks a
release.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.virustotal_report import record_vt_api_usage  # noqa: E402

LEDGER = Path("virustotal-api-usage.json")
DELTA_DIR = Path("vt-usage")


def aggregate(
    delta_dir: Path = DELTA_DIR, ledger: Path = LEDGER
) -> int:
    """Sum deltas into the ledger; return total requests folded."""
    total = 0
    if not delta_dir.is_dir():
        print("No VT usage deltas collected; ledger untouched.")
        return 0
    by_day_source: dict[tuple[str, str], int] = {}
    for path in sorted(delta_dir.rglob("*.json")):
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
            requests = payload["requests"]
            day = str(payload["day"])
            source = str(payload.get("source") or "scan")
            if (
                isinstance(requests, bool)
                or not isinstance(requests, int)
                or requests < 0
            ):
                raise ValueError(f"bad requests value {requests!r}")
        except (OSError, ValueError, KeyError, TypeError) as error:
            print(f"::warning::Skipping VT usage delta {path}: {error}")
            continue
        key = (day, source)
        by_day_source[key] = by_day_source.get(key, 0) + requests
    for (day, source), requests in sorted(by_day_source.items()):
        if requests <= 0:
            continue
        try:
            summary = record_vt_api_usage(
                ledger, requests, source=source, day=day
            )
        except Exception as error:  # telemetry must not block publish
            print(f"::warning::Could not record VT usage: {error}")
            continue
        total += requests
        print(
            f"VT usage ledger: +{requests} {source} request(s) on "
            f"{day} (total {summary['total']})"
        )
        if summary.get("over_threshold"):
            print(
                "::warning::VirusTotal daily API usage reached the "
                "warning threshold; see the usage ledger."
            )
    return total


def main() -> int:
    aggregate()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
