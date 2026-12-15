#!/usr/bin/env python3
"""Collect per-leg build-status files from downloaded Actions artifacts.

Hybrid handoff (item C, decided on evidence 2026-12-11): large APKs
stay on draft-release assets -- artifact storage quota was exhausted
by APK artifacts (2026-12; see SETUP.md P-93 inventory) (probe run 48194937058 failed even a tiny upload;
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
merges them into ``<root>/build-results/`` and mirrors them into
``<root>/failure-results/``, the exact layout the draft collect
produced (build- and download-results both merge into
failure-results there), so downstream scripts are unchanged.  The
mirror is load-bearing: the per-app reporter and the run
summarizer read failure-results, so without it every Patch-phase
status -- including Patch failures -- was invisible to them while
the Download success for the same leg suppressed the fallback
issue.

Leg-meta artifacts (2026-12-11 API reduction, item 2): the download
leg also uploads its leg-meta bundle (download status, provider
outcomes, base-input metadata, apk-sources, VT report -- kilobytes)
as ``leg-meta-<app>-<source>`` after the same bundle lands on the
draft.  Same-run consumers restore it from the artifact instead of
paying asset-table pagination plus one asset download per leg in
every tail job; the draft copy remains authoritative for
resume-from-draft, where the original run's artifacts are gone.
Callers compare the restored leg count (``--summary-file``) with
the matrix size and fall back to the draft collect for any gap, so
a missing/corrupt artifact degrades to the old path, never to a
silently missing leg.

Fail-soft per leg (5ca9d52a semantics): a missing or malformed leg
directory is warned about and skipped; the leg is then absent from
build-results and the existing check_release_assets exclusion +
issue path handles it.  This script never fails the job for a
single leg.
"""
from __future__ import annotations

import argparse
import json
import shutil
import sys
from pathlib import Path

PREFIX = "leg-status-"
LEG_META_PREFIX = "leg-meta-"


def _read_manifest(leg_dir: Path) -> dict[str, str]:
    manifest: dict[str, str] = {}
    manifest_path = leg_dir / "leg-manifest.txt"
    if manifest_path.is_file():
        for line in manifest_path.read_text(encoding="utf-8").splitlines():
            key, _, value = line.partition("=")
            manifest[key.strip()] = value.strip()
    return manifest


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
        manifest = _read_manifest(leg_dir)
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
            # Mirror into failure-results like the draft collect
            # does: the reporter/summarizer read Patch statuses
            # from there.
            merged = root / "failure-results"
            merged.mkdir(parents=True, exist_ok=True)
            for entry in sorted(status_dir.iterdir()):
                if entry.is_file():
                    shutil.copy2(entry, target / entry.name)
                    shutil.copy2(entry, merged / entry.name)
                    counts["status_files"] += 1
        else:
            print(f"::warning::leg {pair} has no build-status; excluded downstream")
    print(
        "leg artifacts collected: "
        + ", ".join(f"{k}={v}" for k, v in counts.items())
    )
    return counts


def collect_leg_meta(
    artifacts_dir: Path,
    root: Path,
    *,
    only: set[str] | None = None,
) -> dict[str, int]:
    """Restore leg-meta bundles from downloaded artifacts.

    Returns {"legs": restored, "skipped": n, plus per-group file
    counts}.  A leg counts as restored only when its bundle
    verifies (manifest + digests) and restores; anything else is
    skipped with a warning so the caller falls back to the draft
    collect for the gap.
    """
    counts: dict[str, int] = {"legs": 0, "skipped": 0}
    if not artifacts_dir.is_dir():
        print(f"::warning::no leg-meta artifacts directory at {artifacts_dir}")
        return counts
    # Import here so the leg-status path stays dependency-free;
    # draft_release is stdlib-only.
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import draft_release

    for leg_dir in sorted(p for p in artifacts_dir.iterdir() if p.is_dir()):
        name = leg_dir.name
        if not name.startswith(LEG_META_PREFIX):
            continue
        manifest = _read_manifest(leg_dir)
        app, source = manifest.get("app", ""), manifest.get("source", "")
        bundle = leg_dir / draft_release.BUNDLE_LEG_META
        if not app or not source or not bundle.is_file():
            print(
                f"::warning::skipping leg-meta artifact {name} "
                "without manifest/bundle; draft collect fallback "
                "covers this leg"
            )
            counts["skipped"] += 1
            continue
        try:
            restored = draft_release.restore_leg_meta_bundle(
                bundle, app, source, root, only=only
            )
        except Exception as error:  # noqa: BLE001 - fail-soft per leg
            print(
                f"::warning::leg-meta artifact {name} quarantined "
                f"({error}); draft collect fallback covers this leg"
            )
            counts["skipped"] += 1
            continue
        counts["legs"] += 1
        for group, number in restored.items():
            counts[group] = counts.get(group, 0) + number
    print(
        "leg-meta artifacts collected: "
        + ", ".join(f"{k}={v}" for k, v in sorted(counts.items()))
    )
    return counts


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifacts-dir", default="leg-artifacts")
    parser.add_argument("--leg-meta-dir", default="")
    parser.add_argument(
        "--only",
        default="",
        help="Comma-separated groups to restore from leg-meta "
        "artifacts (default: all)",
    )
    parser.add_argument(
        "--summary-file",
        default="",
        help="Write leg-meta restore counts as JSON here (the "
        "workflow compares legs against the matrix size to decide "
        "the draft-collect fallback)",
    )
    parser.add_argument("--root", default=".")
    args = parser.parse_args(argv)
    root = Path(args.root)
    collect(Path(args.artifacts_dir), root)
    if args.leg_meta_dir:
        only = {
            item.strip() for item in args.only.split(",") if item.strip()
        } or None
        counts = collect_leg_meta(
            Path(args.leg_meta_dir), root, only=only
        )
        if args.summary_file:
            Path(args.summary_file).write_text(
                json.dumps(counts, sort_keys=True) + "\n",
                encoding="utf-8",
            )
    return 0


if __name__ == "__main__":
    sys.exit(main())
