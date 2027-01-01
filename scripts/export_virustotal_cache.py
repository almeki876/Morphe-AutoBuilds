"""Export the portable VirusTotal SHA cache from a scan report.

Fresh rule (2027-01-01): verdicts are never reused across runs, so
no verdict is ever exported.  The export always writes an empty
v1 cache object (count 0); the shape is kept so release asset
handling that expects the file keeps working, and any verdict a
stale report still carries is dropped here instead of being
perpetuated into the next release's cache asset.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any


CACHE_VERSION = 1


def _payload_problems(payload: object) -> list[str]:
    """Shape defects in a report payload (empty list when valid).

    A missing cache/results is valid (nothing to export); a
    present-but-malformed one is not, and must not be silently
    indistinguishable from a clean empty report.
    """
    if not isinstance(payload, dict):
        return [f"report root is {type(payload).__name__}, not an object"]
    problems: list[str] = []
    if "results" in payload and not isinstance(payload["results"], list):
        problems.append("results is not a list")
    if "failures" in payload and not isinstance(payload["failures"], list):
        problems.append("failures is not a list")
    cache = payload.get("cache")
    if cache is not None:
        if not isinstance(cache, dict):
            problems.append("cache is not an object")
        else:
            if cache.get("version") != CACHE_VERSION:
                problems.append(
                    f"cache version {cache.get('version')!r} is not "
                    f"{CACHE_VERSION}"
                )
            if not isinstance(cache.get("results"), dict):
                problems.append("cache.results is missing or not an object")
    return problems


def portable_cache(payload: dict[str, Any]) -> dict[str, Any]:
    """The portable cache for a report: always empty (fresh rule).

    An invalid payload still exports the empty cache (fail-closed:
    no verdict can leak), but never silently -- each shape defect
    is logged as a warning so a corrupt report is distinguishable
    from a clean empty one (2027-01-01 judicial order).
    """
    for problem in _payload_problems(payload):
        print(
            "::warning::export_virustotal_cache: invalid VirusTotal "
            f"report payload ({problem}); exporting an empty cache "
            "and dropping any verdicts it carries.",
            file=sys.stderr,
            flush=True,
        )
    return {"version": CACHE_VERSION, "results": {}}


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
    return 0


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("report", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()

    count = export_cache(args.report, args.output)
    print(f"Prepared {count} cached SHA-256 result(s) (verdict reuse abolished)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
