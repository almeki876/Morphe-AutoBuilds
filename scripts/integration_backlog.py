#!/usr/bin/env python3
"""Integration backlog visibility (efficiency audit #2).

Rule: finished batches are integrated within 20 minutes; a backlog
older than that is reported with its count and oldest age under
blockers.  This script makes the backlog measurable instead of
anecdotal: it scans sibling worktrees for uncommitted changes and
reports how many there are and how old the oldest one is (file
mtime), warning when the oldest exceeds 20 minutes.

Usage: ``python3 scripts/integration_backlog.py [DIR ...]`` -- with
no directories it discovers worktrees via ``git worktree list``.
``--json`` for machine consumption; ``--fail-on-warn`` to exit 2
when the backlog is over the threshold.  Local only: no network,
no polling.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from pathlib import Path

WARN_AGE_SECONDS = 20 * 60


def parse_worktree_list(text: str) -> list[str]:
    """Worktree paths from ``git worktree list --porcelain`` output."""
    paths = []
    for line in text.splitlines():
        if line.startswith("worktree "):
            paths.append(line[len("worktree "):].strip())
    return paths


def discover_worktrees(runner=subprocess.run) -> list[str]:
    result = runner(
        ["git", "worktree", "list", "--porcelain"],
        check=False, capture_output=True, text=True, timeout=60,
    )
    if result.returncode != 0:
        return []
    return parse_worktree_list(result.stdout or "")


def parse_status_paths(text: str) -> list[str]:
    """Changed paths from ``git status --porcelain`` output."""
    paths = []
    for line in text.splitlines():
        if len(line) < 4:
            continue
        path = line[3:].strip()
        if " -> " in path:  # rename: the new path is what exists
            path = path.split(" -> ", 1)[1].strip()
        if len(path) >= 2 and path[0] == '"' and path[-1] == '"':
            path = path[1:-1]
        if path:
            paths.append(path)
    return paths


def _git_status_paths(directory: Path) -> list[str]:
    result = subprocess.run(
        ["git", "-C", str(directory), "status", "--porcelain"],
        check=False, capture_output=True, text=True, timeout=60,
    )
    if result.returncode != 0:
        return []
    return parse_status_paths(result.stdout or "")


def summarize(entries: list[dict], now: float) -> dict:
    """Pure roll-up of per-worktree entries into the backlog report."""
    total = sum(entry["uncommitted_count"] for entry in entries)
    ages = [
        entry["oldest_age_seconds"]
        for entry in entries
        if entry["oldest_age_seconds"] is not None
    ]
    oldest = max(ages) if ages else None
    return {
        "worktrees": entries,
        "total_uncommitted": total,
        "oldest_age_seconds": oldest,
        "warn_threshold_seconds": WARN_AGE_SECONDS,
        "warn": bool(total and oldest is not None
                     and oldest > WARN_AGE_SECONDS),
    }


def scan_worktrees(
    directories,
    now: float | None = None,
    status_fn=None,
) -> dict:
    """Scan directories for uncommitted changes and their ages.

    ``status_fn(directory) -> [relative paths]`` is injectable so
    tests can use tmp dirs without a git repository; the default
    shells out to ``git status``.
    """
    moment = time.time() if now is None else now
    status = status_fn or _git_status_paths
    entries = []
    for directory in directories:
        root = Path(directory)
        changed = status(root)
        oldest_age = None
        oldest_file = None
        for relative in changed:
            try:
                mtime = (root / relative).stat().st_mtime
            except OSError:
                continue  # deleted file: counted, but has no age
            age = max(0.0, moment - mtime)
            if oldest_age is None or age > oldest_age:
                oldest_age = age
                oldest_file = relative
        entries.append(
            {
                "path": str(root),
                "uncommitted_count": len(changed),
                "oldest_age_seconds": oldest_age,
                "oldest_file": oldest_file,
            }
        )
    return summarize(entries, moment)


def render(report: dict) -> str:
    lines = [
        "integration backlog: "
        f"{report['total_uncommitted']} uncommitted change(s) "
        f"across {len(report['worktrees'])} worktree(s)"
    ]
    for entry in report["worktrees"]:
        if entry["uncommitted_count"]:
            age = entry["oldest_age_seconds"]
            age_text = (
                f", oldest {age / 60:.1f} min ({entry['oldest_file']})"
                if age is not None
                else ""
            )
            lines.append(
                f"- {entry['path']}: "
                f"{entry['uncommitted_count']} uncommitted{age_text}"
            )
    if report["warn"]:
        lines.append(
            "WARNING: integration backlog exceeds 20 minutes "
            f"(oldest {report['oldest_age_seconds'] / 60:.1f} min, "
            f"{report['total_uncommitted']} change(s)); report count "
            "and oldest age under blockers and integrate now."
        )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "directories", nargs="*",
        help="worktree directories (default: git worktree list)",
    )
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--fail-on-warn", action="store_true")
    args = parser.parse_args(argv)
    directories = args.directories or discover_worktrees()
    report = scan_worktrees(directories)
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(render(report))
    return 2 if (args.fail_on_warn and report["warn"]) else 0


if __name__ == "__main__":
    sys.exit(main())
