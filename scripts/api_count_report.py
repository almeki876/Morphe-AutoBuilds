#!/usr/bin/env python3
"""Aggregate GitHub API-call counters and rate-limit snapshots.

Instrumentation for the 2026-12-11 API-call reduction: every job
runs with MORPHE_API_COUNT_FILE set (scripts/draft_release.py
appends one JSON line per gh invocation, with "calls" adjustments
for paginated pages and "files" for multi-file uploads), and the
count file rides the leg/tail artifacts back to the
report-run-summary job.  This script sums them by job label and
operation, takes a ``gh api rate_limit`` snapshot (that endpoint
does not consume quota), and renders the run-summary section.

Efficiency audit #2: the counted surface is ONLY the
draft_release.py gh invocations.  Every other gh/API call site in
the repository (workflows, other scripts, src) is uncounted, so the
rendered total is labelled a PARTIAL COUNT and must never be used
to argue remaining headroom.  ``scan_call_sites`` inventories the
repository's call sites so the uncounted surface is listed next to
the count, and a reconciliation test pins that the counted surface
is a subset of the inventory (the inventory cannot silently miss
the one surface that is counted).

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
import re
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path

# The only call surface the counters instrument (draft_release.py
# appends to MORPHE_API_COUNT_FILE).  Everything the inventory finds
# outside this set is uncounted spend.
COUNTED_SURFACE = frozenset({"scripts/draft_release.py"})

_CALL_SITE_PATTERNS = (
    ("gh-api", re.compile(r"\bgh\s+api\b")),
    ("api.github.com", re.compile(r"api\.github\.com")),
    ("gh-subprocess", re.compile(r"""\[\s*["']gh["']""")),
    (
        "gh-cli",
        re.compile(
            r"\bgh\s+(?:issue|release|run|workflow|pr|repo|auth)\b"
        ),
    ),
    # PDCA P-15: PyGithub call sites spend the same quota but match
    # none of the gh patterns above (the base-APK cache listing in
    # src/apk_cache.py was invisible to the inventory).  Inventory
    # them so the uncounted surface cannot hide a whole client.
    ("pygithub", re.compile(r"\bGithub\s*\(")),
    (
        "pygithub-call",
        re.compile(
            r"\.(?:get_repo|get_release|get_releases|get_assets|"
            r"upload_asset|delete_asset|create_git_release|"
            r"get_issue|get_issues|create_issue)\s*\("
        ),
    ),
)


def scan_call_sites(root: Path) -> list[dict]:
    """Inventory gh/API call sites under scripts/, src/ and workflows.

    One record per matching line: {path (repo-relative), line, kind}.
    This is a lexical inventory, not a call graph -- its job is to
    make the uncounted surface visible and reconcilable, so a
    mention in a comment may list a file that spends nothing; that
    errs toward over-listing the uncounted surface, never hiding it.
    """
    root = Path(root)
    candidates: list[Path] = []
    for relative, pattern in (
        ("scripts", "*.py"),
        ("src", "**/*.py"),
        (".github/workflows", "*.yml"),
        (".github/workflows", "*.yaml"),
    ):
        directory = root / relative
        if directory.is_dir():
            candidates.extend(sorted(directory.glob(pattern)))
    sites: list[dict] = []
    for path in candidates:
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except OSError:
            continue
        relative_path = path.relative_to(root).as_posix()
        for number, line in enumerate(lines, start=1):
            for kind, pattern in _CALL_SITE_PATTERNS:
                if pattern.search(line):
                    sites.append(
                        {
                            "path": relative_path,
                            "line": number,
                            "kind": kind,
                            "counted": relative_path in COUNTED_SURFACE,
                        }
                    )
                    break
    return sites


def inventory_summary(sites: list[dict]) -> dict:
    """Counted vs uncounted files from a call-site inventory."""
    counted_files = sorted(
        {site["path"] for site in sites if site["counted"]}
    )
    uncounted_files = sorted(
        {site["path"] for site in sites if not site["counted"]}
    )
    return {
        "counted_surface": sorted(COUNTED_SURFACE),
        "counted_files_found": counted_files,
        "uncounted_files": uncounted_files,
        "call_sites": len(sites),
        "uncounted_call_sites": sum(
            1 for site in sites if not site["counted"]
        ),
    }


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
    summary: dict,
    snapshots: list[dict],
    inventory: dict | None = None,
) -> str:
    lines = [
        "## GitHub API Calls (partial count)",
        "",
        f"- Partial count: **{summary['total_calls']}** counted API "
        f"call(s) from {summary['records']} record(s) in "
        f"{summary['files_read']} job count file(s). Only the "
        "draft_release gh surface is counted (paginated pages and "
        "per-file upload POSTs included); every other gh/API call "
        "site in the repository is uncounted, so this total is a "
        "partial count, not the run's API spend.",
        "- Do not infer remaining headroom from this partial count.",
    ]
    for snapshot in snapshots:
        lines.append(
            f"- Rate-limit snapshot at {snapshot['label']} (quota "
            f"read, not derived from the partial count): "
            f"{snapshot['remaining']} of {snapshot['limit']} core "
            f"calls remaining (reset epoch {snapshot['reset']})."
        )
    if inventory is not None:
        lines += [
            "",
            f"- Call-site inventory: {inventory['call_sites']} "
            f"site(s) in scripts/, src/ and .github/workflows/; "
            f"{inventory['uncounted_call_sites']} site(s) in "
            f"{len(inventory['uncounted_files'])} file(s) are "
            "outside the counted draft_release surface and are "
            "not in the partial count above:",
        ]
        lines += [
            f"  - `{path}`" for path in inventory["uncounted_files"]
        ]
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
    parser.add_argument(
        "--inventory-root",
        default=str(Path(__file__).resolve().parents[1]),
        help="repository root for the call-site inventory",
    )
    parser.add_argument(
        "--no-inventory", action="store_true",
        help="skip the call-site inventory section",
    )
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
    inventory = None
    if not args.no_inventory:
        inventory = inventory_summary(
            scan_call_sites(Path(args.inventory_root))
        )
    if paths or snapshots:
        markdown = render_markdown(summary, snapshots, inventory)
        print(markdown)
        if args.summary:
            summary_path = os.environ.get("GITHUB_STEP_SUMMARY", "")
            if summary_path:
                with open(summary_path, "a", encoding="utf-8") as handle:
                    handle.write(markdown + "\n")
    if args.json_out:
        Path(args.json_out).write_text(
            json.dumps(
                {
                    "summary": summary,
                    "snapshots": snapshots,
                    "partial_count": True,
                    "inventory": inventory,
                },
                indent=2, sort_keys=True,
            )
            + "\n",
            encoding="utf-8",
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
