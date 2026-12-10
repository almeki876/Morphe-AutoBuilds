#!/usr/bin/env python3
"""Seed versionCodes into the recorded APK state (A7-02 migration).

Update detection (``check_apk_versions.py``) compares the recorded
``apk_<app>`` anchor against newly resolved releases by name AND code
(``classify_release_change``), so a versionName-preserving hotfix that
only raises the versionCode is visible.  Records written before A7-02
carry a bare version name only; for those entries the comparison
cannot prove a code change until the app's next successful build
rewrites the anchor in ``code (name)`` form.

This script shortens that migration without any downloads: for every
recorded entry that is still a bare name it looks the versionCode up
in evidence that already exists in the workspace, in priority order:

1. base-APK input manifests (``manifest.json`` — the W1-05 download
   manifest that has always carried the downloaded file's own
   ``version_code`` next to its ``version``),
2. patch-bundle cache metadata (``cache-manifest.json``), used only
   if an entry ever carries an app identity with a code — the current
   format records bundle file hashes only, so it normally yields
   nothing,
3. the committed release-details archive (``build-report.json``),
   used only if a report ever carries a ``version_code`` — current
   reports do not, so it normally yields nothing.

A code is applied only when the source's version NAME matches the
recorded name exactly: the seeded value therefore has the same
``_version_order_key`` as the recorded one (the key is computed on the
name part), so the monotonicity guard in ``save_successful_state``
accepts the write — it only *adds* a code to an existing anchor, it
never moves the anchor.  A source whose name disagrees is skipped and
reported; two sources in the winning tier that disagree on the code
are a conflict and are also skipped.  Apps with no in-repo code
source stay bare (natural migration on their next build) and are
listed in the output.

The script is self-disabling: code-qualified entries are never
touched, and when no bare entries remain it changes nothing.  The
persist job runs it after ``save_successful_state.py`` — the publish
merge inside that script rebuilds the state file from origin/main and
would drop seed-only changes, so the seeds are written afterwards and
published by the job's commit step instead.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import json
from pathlib import Path
import sys


REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
if str(REPOSITORY_ROOT) not in sys.path:
    sys.path.insert(0, str(REPOSITORY_ROOT))

from scripts.save_successful_state import (  # noqa: E402
    STATE_FILE,
    _read_state,
    _version_order_key,
    _write_state,
)
from src.versioning import (  # noqa: E402
    VersionCandidate,
    canonical_version,
    parse_candidate,
)


# Directories scanned for base-APK input manifests, in the layouts the
# download legs and the persist snapshot produce.
DEFAULT_BASE_MANIFEST_ROOTS = (
    Path("base-apk-inputs"),
    Path("base-apk-input"),
    Path("persist-inputs") / "base-apk-inputs",
)
# Directories scanned for patch-bundle cache metadata.
DEFAULT_BUNDLE_CACHE_ROOTS = (
    Path("patch-bundle-cache"),
    Path("persist-inputs") / "patch-bundle-cache",
)
DEFAULT_RELEASE_DETAILS_ROOT = Path("release-details")


@dataclass
class SeedReport:
    """Outcome of one seeding pass over the recorded state."""

    seeded: dict[str, str] = field(default_factory=dict)
    mismatched: list[dict] = field(default_factory=list)
    conflicted: list[dict] = field(default_factory=list)
    unseeded: list[str] = field(default_factory=list)
    already_qualified: list[str] = field(default_factory=list)


def _load_json(path: Path) -> dict | None:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        print(f"::warning::Could not read seed source {path}: {error}")
        return None
    return payload if isinstance(payload, dict) else None


def _record(
    found: dict[str, list[tuple[str, str]]], payload: dict
) -> None:
    """Collect one (name, code) pair from a manifest-shaped payload."""
    app = str(payload.get("app_name") or "").strip()
    name = str(payload.get("version") or "").strip()
    code = str(payload.get("version_code") or "").strip()
    if app and name and code.isdigit():
        found.setdefault(app, []).append((name, code))


def _base_manifest_codes(
    roots: tuple[Path, ...],
) -> dict[str, list[tuple[str, str]]]:
    """Tier 1: versionCodes from base-APK input manifests."""
    found: dict[str, list[tuple[str, str]]] = {}
    for root in roots:
        if not root.is_dir():
            continue
        for path in sorted(root.rglob("manifest.json")):
            payload = _load_json(path)
            if payload is not None:
                _record(found, payload)
    return found


def _bundle_cache_codes(
    roots: tuple[Path, ...],
) -> dict[str, list[tuple[str, str]]]:
    """Tier 2: versionCodes from patch-bundle cache metadata, if any.

    The current ``cache-manifest.json`` format records bundle file
    hashes per patch source — no APK identities — so this normally
    yields nothing.  The scan stays so a future format that does carry
    app codes is picked up without a code change here.
    """
    found: dict[str, list[tuple[str, str]]] = {}
    for root in roots:
        if not root.is_dir():
            continue
        for path in sorted(root.rglob("cache-manifest.json")):
            payload = _load_json(path)
            if payload is None:
                continue
            _record(found, payload)
            files = payload.get("files")
            if isinstance(files, list):
                for entry in files:
                    if isinstance(entry, dict):
                        _record(found, entry)
    return found


def _release_details_codes(
    root: Path,
) -> dict[str, list[tuple[str, str]]]:
    """Tier 3: versionCodes from the committed release-details archive.

    Current ``build-report.json`` files carry the version name only,
    so this normally yields nothing; it is the last resort if a future
    report format records the code too.
    """
    found: dict[str, list[tuple[str, str]]] = {}
    if not root.is_dir():
        return found
    for path in sorted(root.rglob("build-report.json")):
        payload = _load_json(path)
        if payload is not None:
            _record(found, payload)
    return found


def collect_code_sources(
    base_roots: tuple[Path, ...] = DEFAULT_BASE_MANIFEST_ROOTS,
    bundle_roots: tuple[Path, ...] = DEFAULT_BUNDLE_CACHE_ROOTS,
    details_root: Path = DEFAULT_RELEASE_DETAILS_ROOT,
) -> list[dict[str, list[tuple[str, str]]]]:
    """All code sources, highest priority first."""
    return [
        _base_manifest_codes(base_roots),
        _bundle_cache_codes(bundle_roots),
        _release_details_codes(details_root),
    ]


def seed_state(
    state: dict, sources: list[dict[str, list[tuple[str, str]]]]
) -> tuple[dict, SeedReport]:
    """Return ``(new_state, report)`` with bare anchors code-qualified.

    Only ``apk_<app>`` entries whose value is a bare version name are
    candidates.  A candidate is rewritten to ``code (name)`` form
    only when a source names the SAME version name; the monotonicity
    guard key is verified unchanged before the write is accepted.
    """
    new_state = dict(state)
    report = SeedReport()
    for key in sorted(state):
        if not key.startswith("apk_"):
            continue
        raw = state[key]
        if not isinstance(raw, str) or not raw.strip():
            continue
        app = key[len("apk_"):]
        parsed = parse_candidate(raw)
        if parsed is not None and parsed.code is not None:
            report.already_qualified.append(app)
            continue
        recorded_name = parsed.name if parsed is not None else raw.strip()

        matched_codes: set[str] = set()
        saw_candidate = False
        found_descriptions: list[str] = []
        for tier in sources:
            tier_codes: set[str] = set()
            for name, code in tier.get(app, []):
                saw_candidate = True
                found_descriptions.append(f"{code} ({name})")
                if canonical_version(name) == recorded_name:
                    tier_codes.add(code)
            if tier_codes:
                # Highest-priority tier with a name-matching code wins.
                matched_codes = tier_codes
                break

        if not saw_candidate:
            report.unseeded.append(app)
            continue
        if not matched_codes:
            report.mismatched.append(
                {
                    "app": app,
                    "recorded": recorded_name,
                    "found": sorted(set(found_descriptions)),
                }
            )
            continue
        if len(matched_codes) != 1:
            report.conflicted.append(
                {
                    "app": app,
                    "recorded": recorded_name,
                    "codes": sorted(matched_codes),
                }
            )
            continue

        code = next(iter(matched_codes))
        seeded_value = VersionCandidate(
            name=recorded_name, code=code
        ).describe()
        if seeded_value == raw:
            # The code adds nothing to the recorded spelling (a bare
            # numeric name whose code equals the name): the anchor is
            # already as qualified as the format allows.
            report.already_qualified.append(app)
            continue
        if _version_order_key(seeded_value) != _version_order_key(raw):
            # Defensive: a seeded write must never move the anchor.
            # Name equality above already guarantees this; refuse
            # rather than regress the recorded version if the order
            # contract ever changes.
            report.conflicted.append(
                {
                    "app": app,
                    "recorded": recorded_name,
                    "codes": [code],
                    "reason": "order key would change",
                }
            )
            continue
        new_state[key] = seeded_value
        report.seeded[app] = seeded_value
    return new_state, report


def _print_report(report: SeedReport) -> None:
    for app, value in sorted(report.seeded.items()):
        print(f"Seeded recorded versionCode for {app}: {value}")
    for item in report.mismatched:
        print(
            f"::warning::Not seeding {item['app']}: recorded version "
            f"{item['recorded']!r} does not match any in-repo source "
            f"({', '.join(item['found'])}); keeping the bare name."
        )
    for item in report.conflicted:
        print(
            f"::warning::Not seeding {item['app']}: in-repo sources "
            f"disagree on the versionCode for {item['recorded']!r} "
            f"({', '.join(item['codes'])}); keeping the bare name."
        )
    if report.unseeded:
        print(
            "No in-repo versionCode source for: "
            + ", ".join(report.unseeded)
            + " (left bare; natural migration on their next build)."
        )
    print(
        f"Version-code seeding: {len(report.seeded)} seeded, "
        f"{len(report.mismatched)} name-mismatched, "
        f"{len(report.conflicted)} conflicted, "
        f"{len(report.unseeded)} without a source, "
        f"{len(report.already_qualified)} already code-qualified."
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Seed versionCodes into bare recorded apk_<app> anchors "
            "in last-tags.json from in-repo evidence only."
        )
    )
    parser.add_argument("--state", type=Path, default=STATE_FILE)
    parser.add_argument(
        "--base-manifest-root",
        type=Path,
        action="append",
        dest="base_manifest_roots",
        help="Directory holding base-APK input manifests "
        "(repeatable; defaults cover the persist-job layouts).",
    )
    parser.add_argument(
        "--bundle-cache-root",
        type=Path,
        action="append",
        dest="bundle_cache_roots",
        help="Directory holding patch-bundle cache metadata "
        "(repeatable).",
    )
    parser.add_argument(
        "--release-details-root",
        type=Path,
        default=DEFAULT_RELEASE_DETAILS_ROOT,
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Report what would change without writing the state file.",
    )
    args = parser.parse_args(argv)

    state = _read_state(args.state)
    sources = collect_code_sources(
        base_roots=(
            tuple(args.base_manifest_roots)
            if args.base_manifest_roots
            else DEFAULT_BASE_MANIFEST_ROOTS
        ),
        bundle_roots=(
            tuple(args.bundle_cache_roots)
            if args.bundle_cache_roots
            else DEFAULT_BUNDLE_CACHE_ROOTS
        ),
        details_root=args.release_details_root,
    )
    new_state, report = seed_state(state, sources)
    _print_report(report)
    if report.seeded and not args.dry_run:
        _write_state(new_state, args.state)
        print(f"Wrote seeded state to {args.state}.")
    elif report.seeded:
        print("Dry run: state file left unchanged.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
