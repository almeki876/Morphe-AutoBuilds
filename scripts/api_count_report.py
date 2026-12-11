#!/usr/bin/env python3
"""Aggregate GitHub API-call counters and rate-limit snapshots.

Instrumentation for the 2026-12-11 API-call reduction: every job
runs with MORPHE_API_COUNT_FILE set (scripts/draft_release.py
appends one JSON line per gh invocation, with "calls" adjustments
for paginated pages and "files" for multi-file uploads), and the
count file rides the leg/tail artifacts back to the
report-run-summary job.  This script sums them by job label and
operation, takes a ``gh api rate_limit`` snapshot (that endpoint
does not consume quota), and renders the run-summary section so
each run reports its measured API spend and remaining headroom
instead of an estimate.

Modes:
- ``--snapshot LABEL``: print/record one rate-limit snapshot
  (phase boundary: run start, pre-publish, run end).  With
  ``--snapshot-file`` the snapshot JSON is written for artifact
  hand-over; with ``--summary`` it is appended to
  $GITHUB_STEP_SUMMARY.
- ``--count-dir DIR`` (repeatable): aggregate every
  ``api-count*.jsonl`` under DIR (downloaded artifacts lay each
  job's file in its own directory).
- ``--count-file FILE`` (repeatable): aggregate one count file.

Counting is advisory: a missing/unreadable count file or a failed
rate-limit read warns and still exits 0 -- measurement must never
fail the run it measures.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path


def rate_limit_snapshot(label: str) -> dict | None:
    """Core quota snapshot via `gh api rate_limit` (quota-free)."""
    try:
        result = subprocess.run(
            ["gh", "api", "rate_limit"],
            check=False, text=True, capture_output=True, timeout=60,
        )
        if result.returncode != 0:
            print(
                "::warning::rate-limit snapshot "
                f"{label} failed: "
                f"{(result.stderr or result.stdout or '').strip()[:200]}"
            )
            return None
        core = json.loads(result.stdout or "{}")["resources"]["core"]
        return {
            "label": label,
            "remaining": int(core["remaining"]),
            "limit": int(core["limit"]),
            "reset": int(core["reset"]),
            "at": int(time.time()),
        }
    except Exception as error:  # noqa: BLE001 - advisory
        print(f"::warning::rate-limit snapshot {label} unusable: {error}")
        return None


def aggregate(paths: list[Path]) -> dict:
    """Sum count records: total calls, by job, by op, by site."""
    by_job: Counter[str] = Counter()
    by_op: Counter[str] = Counter()
    by_site: Counter[str] = Counter()
    records = 0
    total = 0
    for path in paths:
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except OSError:
            continue
        for line in lines:
            line = line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(record, dict):
                continue
            calls = record.get("calls")
            calls = int(calls) if isinstance(calls, int) and calls > 0 else 1
            # A multi-file upload is one invocation but one POST
            # per file inside gh.
            files = record.get("files")
            if isinstance(files, int) and files > 1:
                calls += files - 1
            records += 1
            total += calls
            by_job[str(record.get("job") or "unlabeled")] += calls
            by_op[str(record.get("op") or "unknown")] += calls
            by_site[str(record.get("site") or "unknown")] += calls
    return {
        "total_calls": total,
        "records": records,
        "files_read": len(paths),
        "by_job": dict(by_job.most_common()),
        "by_op": dict(by_op.most_common()),
        "by_site": dict(by_site.most_common()),
    }


def find_count_files(directories: list[Path]) -> list[Path]:
    found: list[Path] = []
    for directory in directories:
        if directory.is_file():
            found.append(directory)
        elif directory.is_dir():
            found.extend(sorted(directory.rglob("api-count*.jsonl")))
    return found


def render_markdown(
    summary: dict, snapshots: list[dict]
) -> str:
    lines = [
        "## GitHub API Calls (measured)",
        "",
        f"- Counted API calls (draft_release gh surface, paginated "
        f"pages and per-file upload POSTs included): "
        f"**{summary['total_calls']}** from {summary['records']} "
        f"record(s) in {summary['files_read']} job count file(s).",
    ]
    for snapshot in snapshots:
        lines.append(
            f"- Rate limit at {snapshot['label']}: "
            f"{snapshot['remaining']} of {snapshot['limit']} core "
            f"calls remaining (reset epoch {snapshot['reset']})."
        )
    if summary["by_job"]:
        lines += ["", "| Job | Calls |", "| --- | ---: |"]
        lines += [
            f"| {job} | {calls} |"
            for job, calls in summary["by_job"].items()
        ]
    if summary["by_op"]:
        lines += ["", "| Operation | Calls |", "| --- | ---: |"]
        lines += [
            f"| {op} | {calls} |"
            for op, calls in list(summary["by_op"].items())[:20]
        ]
    lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--snapshot", default="", help="Snapshot label")
    parser.add_argument("--snapshot-file", default="")
    parser.add_argument(
        "--snapshot-dir", default="",
        help="Directory of snapshot JSON files from earlier phases",
    )
    parser.add_argument("--count-dir", action="append", default=[])
    parser.add_argument("--count-file", action="append", default=[])
    parser.add_argument(
        "--summary", action="store_true",
        help="Append the report to $GITHUB_STEP_SUMMARY",
    )
    parser.add_argument("--json-out", default="")
    args = parser.parse_args(argv)

    snapshots: list[dict] = []
    if args.snapshot_dir:
        directory = Path(args.snapshot_dir)
        if directory.is_dir():
            for path in sorted(directory.rglob("rate-limit-*.json")):
                try:
                    payload = json.loads(path.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    continue
                if isinstance(payload, dict) and "remaining" in payload:
                    snapshots.append(payload)
    if args.snapshot:
        snapshot = rate_limit_snapshot(args.snapshot)
        if snapshot is not None:
            snapshots.append(snapshot)
            print(
                f"Rate limit ({args.snapshot}): "
                f"{snapshot['remaining']} of {snapshot['limit']} "
                "core calls remaining."
            )
            if args.snapshot_file:
                Path(args.snapshot_file).write_text(
                    json.dumps(snapshot, sort_keys=True) + "\n",
                    encoding="utf-8",
                )

    paths = find_count_files(
        [Path(item) for item in args.count_dir]
        + [Path(item) for item in args.count_file]
    )
    summary = aggregate(paths)
    if paths or snapshots:
        markdown = render_markdown(summary, snapshots)
        print(markdown)
        if args.summary:
            summary_path = os.environ.get("GITHUB_STEP_SUMMARY", "")
            if summary_path:
                with open(summary_path, "a", encoding="utf-8") as handle:
                    handle.write(markdown + "\n")
    if args.json_out:
        Path(args.json_out).write_text(
            json.dumps(
                {"summary": summary, "snapshots": snapshots},
                indent=2, sort_keys=True,
            )
            + "\n",
            encoding="utf-8",
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
