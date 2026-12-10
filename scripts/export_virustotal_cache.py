"""Export the portable VirusTotal SHA cache from a scan report.

The workflow owns artifact transport and release upload. This module owns only
report validation and deterministic cache serialization so it can be tested
without GitHub Actions.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import time
from typing import Any

from scripts.virustotal_report import cache_max_age_seconds, parse_cache_entry


CACHE_VERSION = 1


def portable_cache(payload: dict[str, Any]) -> dict[str, Any]:
    cache = payload.get("cache")
    if not isinstance(cache, dict) or cache.get("version") != CACHE_VERSION:
        raise ValueError("VirusTotal report does not contain a v1 portable cache")
    results = cache.get("results")
    if not isinstance(results, dict):
        raise ValueError("VirusTotal portable cache has no results map")
    # Apply the scanner loader's per-entry validation (C3-05/C5-13):
    # the export is re-uploaded as the next release's cache asset, so
    # exporting entries the loader would drop — incomplete, keyed
    # under a different hash, verdict-inconsistent or expired —
    # would perpetuate evidence no run actually validated.
    validated: dict[str, Any] = {}
    dropped = 0
    now = time.time()
    max_age = cache_max_age_seconds()
    for sha256, entry in results.items():
        if not isinstance(sha256, str) or parse_cache_entry(
            sha256, entry, now=now, max_age_seconds=max_age
        ) is None:
            dropped += 1
            continue
        validated[sha256] = entry
    if dropped:
        print(
            f"::warning::Dropped {dropped} invalid or expired "
            "VirusTotal cache entry(ies) during export.",
            flush=True,
        )
    return {"version": CACHE_VERSION, "results": validated}


def export_cache(report_path: Path, output_path: Path) -> int:
    payload = json.loads(report_path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("VirusTotal report root must be a JSON object")
    cache = portable_cache(payload)
    temporary = output_path.with_name(f".{output_path.name}.part")
    temporary.write_text(
        json.dumps(cache, ensure_ascii=False, separators=(",", ":")) + "\n",
        encoding="utf-8",
    )
    temporary.replace(output_path)
    return len(cache["results"])


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("report", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()

    count = export_cache(args.report, args.output)
    print(f"Prepared {count} cached SHA-256 result(s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
