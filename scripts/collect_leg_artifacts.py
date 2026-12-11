#!/usr/bin/env python3
"""Collect per-leg build-status files from downloaded Actions artifacts.

Hybrid handoff (item C, decided on evidence 2026-12-11): large APKs
stay on draft-release assets -- artifact storage quota was exhausted
by APK artifacts (probe run 48194937058 failed even a tiny upload;
see draft_release.py) and one split run's APKs are gigabytes, while
release assets are not quota-limited.  The small per-leg
build-status payloads (kilobytes) move to short-lived artifacts
(``leg-status-<app>-<source>``, retention 1 day) instead: that
removes one draft upload per leg (46 per split run) and lets
status-only tail jobs skip draft asset-list pagination entirely,
at negligible artifact-storage cost.  The draft release remains
the APK transfer hub and final publication vehicle.

``actions/download-artifact`` with ``pattern: leg-status-*`` and a
``path:`` lays each artifact out in its own directory.  This script
merges them into ``<root>/build-results/``, the exact layout the
draft collect produced, so downstream scripts are unchanged.

Fail-soft per leg (5ca9d52a semantics): a missing or malformed leg
directory is warned about and skipped; the leg is then absent from
build-results and the existing check_release_assets exclusion +
issue path handles it.  This script never fails the job for a
single leg.
"""
from __future__ import annotations

import argparse
import shutil
import sys
from pathlib import Path

PREFIX = "leg-status-"


def collect(artifacts_dir: Path, root: Path) -> dict[str, int]:
    counts = {"legs": 0, "status_files": 0, "skipped": 0}
    if not artifacts_dir.is_dir():
        print(f"::warning::no leg artifacts directory at {artifacts_dir}")
        return counts
    for leg_dir in sorted(p for p in artifacts_dir.iterdir() if p.is_dir()):
        name = leg_dir.name
        if not name.startswith(PREFIX):
            continue
        pair = name[len(PREFIX):]
        # App and source names both contain hyphens, so the pair is
        # read from the manifest the upload leg wrote, never parsed
        # out of the artifact name.
        manifest = {}
        manifest_path = leg_dir / "leg-manifest.txt"
        if manifest_path.is_file():
            for line in manifest_path.read_text(encoding="utf-8").splitlines():
                key, _, value = line.partition("=")
                manifest[key.strip()] = value.strip()
        app, source = manifest.get("app", ""), manifest.get("source", "")
        if not app or not source:
            print(f"::warning::skipping leg artifact {name} without manifest")
            counts["skipped"] += 1
            continue
        counts["legs"] += 1
        status_dir = leg_dir / "build-status"
        if status_dir.is_dir():
            target = root / "build-results"
            target.mkdir(parents=True, exist_ok=True)
            for entry in sorted(status_dir.iterdir()):
                if entry.is_file():
                    shutil.copy2(entry, target / entry.name)
                    counts["status_files"] += 1
        else:
            print(f"::warning::leg {pair} has no build-status; excluded downstream")
    print(
        "leg artifacts collected: "
        + ", ".join(f"{k}={v}" for k, v in counts.items())
    )
    return counts


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifacts-dir", default="leg-artifacts")
    parser.add_argument("--root", default=".")
    args = parser.parse_args(argv)
    collect(Path(args.artifacts_dir), Path(args.root))
    return 0


if __name__ == "__main__":
    sys.exit(main())
