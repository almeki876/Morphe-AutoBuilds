#!/usr/bin/env python3
"""Decide whether a live build run already covers a requested build.

Used by operations.yml (check-upstream) as its duplicate-dispatch
guard, and by build-all-apps.yml (with ``--all``) to coalesce
duplicate full builds (C7-07): a request for a full build is covered
only by a live run that is itself a full build. build.yml carries
its dispatch inputs in its run name:

    Build and Release APKs [sources=<csv> apps=<csv> apks=<json> all=<bool>]

and `gh run list --json databaseId,status,displayTitle` exposes them.
A requested build is *covered* when some live run (status
in_progress, queued, or pending — pending is what a run held by the
build-and-release concurrency group reports, AO-X-09) was dispatched
with build_all_sources=true, or with supersets of the requested
sources, apps, and apk-updated apps.

Covered requests are skipped without loss: the live run builds the
same inputs, and upstream state only advances on success, so anything
not actually built is re-detected by the next check. Unparseable run
titles never count as covering (fail open toward dispatching).

Exit status: 0 when covered (the covering run's databaseId is printed
on stdout), 1 when not covered or when the run list cannot be read.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

LIVE_STATUSES = frozenset({"in_progress", "queued", "pending"})

_TITLE_RE = re.compile(
    r"sources=(?P<sources>\S*)"
    r" apps=(?P<apps>\S*)"
    r" apks=(?P<apks>\[[^\]]*\])"
    r" all=(?P<all>true|false)"
)


def _csv(value: str) -> set[str]:
    return {item for item in (part.strip() for part in value.split(",")) if item}


def parse_run_inputs(display_title: str) -> dict | None:
    """Extract the dispatch inputs encoded in a build.yml run name."""
    match = _TITLE_RE.search(display_title or "")
    if match is None:
        return None
    try:
        apks = json.loads(match.group("apks"))
    except json.JSONDecodeError:
        return None
    if not isinstance(apks, list):
        return None
    return {
        "sources": _csv(match.group("sources")),
        "apps": _csv(match.group("apps")),
        "apks": {str(app) for app in apks},
        "all": match.group("all") == "true",
    }


def run_covers(run_inputs: dict | None, requested: dict) -> bool:
    if run_inputs is None:
        return False
    if requested.get("all"):
        # A full-build request is covered only by a live full build;
        # a narrower run must never suppress it (AO-WF-05).
        return bool(run_inputs["all"])
    if run_inputs["all"]:
        return True
    return (
        requested["sources"] <= run_inputs["sources"]
        and requested["apps"] <= run_inputs["apps"]
        and requested["apks"] <= run_inputs["apks"]
    )


def find_covering_run(runs: list[dict], requested: dict) -> dict | None:
    for run in runs:
        if run.get("status") not in LIVE_STATUSES:
            continue
        if run_covers(parse_run_inputs(str(run.get("displayTitle", ""))), requested):
            return run
    return None


def _requested_from_args(args: argparse.Namespace) -> dict | None:
    try:
        apks = json.loads(args.apks) if args.apks else []
    except json.JSONDecodeError:
        return None
    if not isinstance(apks, list):
        return None
    return {
        "sources": _csv(args.sources),
        "apps": _csv(args.apps),
        "apks": {str(app) for app in apks},
        "all": bool(args.all),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs", required=True,
                        help="path to `gh run list --json databaseId,status,displayTitle` output")
    parser.add_argument("--sources", default="", help="requested updated_sources (csv)")
    parser.add_argument("--apps", default="", help="requested updated_apps (csv)")
    parser.add_argument("--apks", default="[]", help="requested apk_updated_apps (JSON array)")
    parser.add_argument("--all", action="store_true",
                        help="the request is a full build (build_all_sources=true)")
    args = parser.parse_args(argv)

    requested = _requested_from_args(args)
    if requested is None:
        print("dispatch_coverage: unparseable requested apk list; dispatching", file=sys.stderr)
        return 1
    try:
        runs = json.loads(Path(args.runs).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        print(f"dispatch_coverage: cannot read run list ({error}); dispatching", file=sys.stderr)
        return 1
    if not isinstance(runs, list):
        print("dispatch_coverage: run list is not a JSON array; dispatching", file=sys.stderr)
        return 1

    covering = find_covering_run(runs, requested)
    if covering is None:
        return 1
    print(covering.get("databaseId", ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
