#!/usr/bin/env python3
"""Guarded manual dispatch of build.yml (PDCA P-51).

A manual ``gh workflow run build.yml`` used to bypass both guards
operations.yml applies before dispatching: the API quota budget
check and the duplicate-dispatch coverage check.  A manual run
could therefore start into an exhausted quota (and die mid-run,
2026-12-11) or duplicate a live run covering the same inputs
(serialized by the concurrency queue, so the API/runner cost is
paid twice).

Use this wrapper for manual dispatches instead:

    python3 scripts/dispatch_build.py --apps youtube,tasker
    python3 scripts/dispatch_build.py --sources morphe
    python3 scripts/dispatch_build.py --all --confirm-full-build

It estimates the leg count the same way operations.yml does,
refuses when visible API headroom is below the dispatch budget
(scripts/check_dispatch_quota.py; unreadable quota proceeds),
refuses when a live run already covers the request
(.github/scripts/dispatch_coverage.py), and only then dispatches.
The build entry re-checks quota as a backstop, so even a direct
dispatch cannot start into a proven-exhausted quota.

Exit codes: 0 = dispatched (or --dry-run would dispatch),
3 = deferred/refused by a guard, 2 = dispatch command failed.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts import check_dispatch_quota  # noqa: E402

# All configured legs, including the 3 paid/oversize legs skipped
# with recorded reasons (2026-12-26).  The Obtainium bulk catalog
# lists every leg; a full build only builds the unskipped ones.
# 2027-01-01: 147 + 10 kazexor legs (12-app comparison) = 157.
# tests/test_kazexor_12apps_20270101.py pins this to the config.
TOTAL_LEGS = 157
FULL_RUN_LEGS = TOTAL_LEGS - 3


def _load_dispatch_coverage():
    path = ROOT / ".github" / "scripts" / "dispatch_coverage.py"
    spec = importlib.util.spec_from_file_location("dispatch_coverage", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def estimate_legs(sources: str, apps: str, build_all: bool) -> int:
    """Same leg estimate operations.yml uses before dispatch."""
    app_list = [a for a in apps.split(",") if a.strip()]
    if build_all or sources.strip() or not app_list:
        return FULL_RUN_LEGS
    return len(app_list)


def find_covering_run(repository: str, requested: dict) -> dict | None:
    """Live build run already covering ``requested``, or None.

    Fail open (None) when the run list cannot be read, matching
    dispatch_coverage.py's contract: a guard must not block a
    dispatch it cannot prove is a duplicate.
    """
    try:
        result = subprocess.run(
            [
                "gh", "run", "list", "--workflow", "build.yml",
                "--repo", repository, "--limit", "50",
                "--json", "databaseId,status,displayTitle",
            ],
            check=False, text=True, capture_output=True, timeout=120,
        )
        if result.returncode != 0:
            return None
        runs = json.loads(result.stdout or "[]")
    except Exception:  # noqa: BLE001 - fail open, see docstring
        return None
    if not isinstance(runs, list):
        return None
    return _load_dispatch_coverage().find_covering_run(runs, requested)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", required=True, help="owner/repo")
    parser.add_argument("--sources", default="",
                        help="updated_sources (csv)")
    parser.add_argument("--apps", default="",
                        help="updated_apps (csv)")
    parser.add_argument("--apks", default="[]",
                        help="apk_updated_apps (JSON array)")
    parser.add_argument("--source-tags", default="{}",
                        help="source_tags (JSON object)")
    parser.add_argument("--all", action="store_true",
                        help="full build (build_all_sources=true)")
    parser.add_argument("--confirm-full-build", action="store_true",
                        help="required with --all (HQ-C-12)")
    parser.add_argument("--dry-run", action="store_true",
                        help="run the guards, print the command, "
                             "do not dispatch")
    args = parser.parse_args(argv)

    if args.all and not args.confirm_full_build:
        print("Full build refused: pass --confirm-full-build (HQ-C-12).")
        return 3
    try:
        apks = json.loads(args.apks)
        if not isinstance(apks, list):
            raise ValueError("not a list")
    except ValueError:
        print(f"--apks must be a JSON array: {args.apks!r}")
        return 3

    legs = estimate_legs(args.sources, args.apps, args.all)
    quota_status = check_dispatch_quota.main(["--legs", str(legs)])
    if quota_status == 3:
        print("Dispatch deferred: API headroom below the budget.")
        return 3

    requested = {
        "sources": {s.strip() for s in args.sources.split(",") if s.strip()},
        "apps": {a.strip() for a in args.apps.split(",") if a.strip()},
        "apks": {str(a) for a in apks},
        "all": bool(args.all),
    }
    covering = find_covering_run(args.repo, requested)
    if covering is not None:
        print(
            f"Build run {covering.get('databaseId')} already covers "
            "this request; not dispatching a duplicate."
        )
        return 3

    command = [
        "gh", "workflow", "run", "build.yml",
        "--repo", args.repo, "--ref", "main",
        "-f", f"source_tags={args.source_tags}",
        "-f", f"updated_sources={args.sources}",
        "-f", f"updated_apps={args.apps}",
        "-f", f"apk_updated_apps={args.apks}",
        "-f", f"build_all_sources={'true' if args.all else 'false'}",
        "-f", f"confirm_full_build="
              f"{'true' if args.confirm_full_build else 'false'}",
    ]
    if args.dry_run:
        print("Would dispatch:", " ".join(command))
        return 0
    result = subprocess.run(command, check=False, text=True,
                            capture_output=True, timeout=120)
    if result.returncode != 0:
        print((result.stderr or result.stdout or "").strip())
        return 2
    print("Build workflow dispatched.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
