"""Generate the JST timestamp release tag and expose it as a step output."""

from __future__ import annotations

import json
import os
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

# GitHub allows at most 1,000 assets per release, and the per-run
# draft is the transfer hub for the whole matrix.  The guard below
# runs BEFORE any build minute is spent: when the workflow supplies
# EXPECTED_MATRIX, the projected asset count must leave headroom
# under the limit, or the run fails here with the reason instead of
# dying mid-build with HTTP 422.
#
# History: the one-asset-per-file transfer measured 12 assets per
# successful target (audit A-Min-R1, corrected by HQ-C-10):
# download-status 1, provider-outcomes 1, base-input 3,
# base-manifest 1 (manifest.json duplicated as its own kind),
# apk-sources 1, vt-report 2, build-status 2, patched APK 1 -- so
# a 90-target run projected 1,087 and this guard refused to start
# full runs (at 84 targets the run actually needed ~1,015, over
# the limit, discovered only after hours of building as HTTP 422
# during finalization).
#
# LEG-02 aggregation (scripts/draft_release.py) bundles each
# producer step's small payloads into ONE tar asset per target.
# Only the base APK (so manifest-only/details collects never
# download it) and the patched APK (the published release's own
# asset) stay unbundled.  The per-target count is now 6:
#   download-meta bundle 1  (download-status + provider-outcomes)
#   base APK             1  (unbundled base-input transfer asset)
#   base-meta bundle     1  (manifest.json, origin.json,
#                            apk-sources.json; collect derives the
#                            base-manifests group from it, so the
#                            duplicate base-manifest asset is gone)
#   vt-report bundle     1  (virustotal_base_results.json + .md)
#   build-status bundle  1  ({app}-{source}-build.txt + .json)
#   patched APK          1  (plain upload by the upload leg)
# Run-level assets (uploaded once per run, not per target):
#   final VT results 2, consolidated base VT report 2, VT hash
#   cache 1, gate exclusions 1, SHA256SUMS.txt 1  =  7.
# A full 90-target run therefore projects 90 x 6 + 7 = 547 assets,
# well under the limit; the guard stays as the backstop for matrix
# growth (it trips at 166 targets).
GITHUB_ASSET_LIMIT = 1000
ASSETS_PER_TARGET_ESTIMATE = 6
RUN_LEVEL_ASSET_ESTIMATE = 7

PER_TARGET_BREAKDOWN = (
    "download-meta bundle 1, base APK 1, base-meta bundle 1, "
    "vt-report bundle 1, build-status bundle 1, patched APK 1"
)


def projected_asset_count(matrix: list) -> int:
    return len(matrix) * ASSETS_PER_TARGET_ESTIMATE + RUN_LEVEL_ASSET_ESTIMATE


def main() -> int:
    raw_matrix = os.environ.get("EXPECTED_MATRIX", "").strip()
    if raw_matrix:
        try:
            matrix = json.loads(raw_matrix)
        except json.JSONDecodeError:
            matrix = None
        if not isinstance(matrix, list):
            # Audit m-3: a set-but-unparseable / non-list matrix used
            # to skip the asset-count guard silently (check_release_
            # assets.py raises on the same input).  Fail loudly here
            # too — this guard runs before any build minute is spent.
            print(
                "::error::EXPECTED_MATRIX is set but is not a JSON "
                "array; refusing to start without the asset-count "
                "guard."
            )
            return 1
        if isinstance(matrix, list):
            projected = projected_asset_count(matrix)
            if projected >= GITHUB_ASSET_LIMIT:
                print(
                    "::error::EXPECTED_MATRIX lists "
                    f"{len(matrix)} build target(s); at "
                    f"{ASSETS_PER_TARGET_ESTIMATE} assets per target "
                    f"({PER_TARGET_BREAKDOWN}) plus "
                    f"{RUN_LEVEL_ASSET_ESTIMATE} run-level assets, "
                    f"the projection is {len(matrix)} x "
                    f"{ASSETS_PER_TARGET_ESTIMATE} + "
                    f"{RUN_LEVEL_ASSET_ESTIMATE} = {projected} "
                    f"assets on its draft release, at/over GitHub's "
                    f"{GITHUB_ASSET_LIMIT}-asset-per-release limit. "
                    "Refusing to start: split the run or aggregate "
                    "transfer assets first."
                )
                return 1
    tag = datetime.now(ZoneInfo("Asia/Tokyo")).strftime("%Y.%m.%d.%H%M")
    # HQ-M-35: tag generation used to have NO existence/uniqueness
    # check — a collision with an already-published release was
    # discovered only in ensure_draft, after the download/build
    # stages had already burned their cost.  When the repository is
    # known, check here, before anything expensive happens.
    repository = os.environ.get("GITHUB_REPOSITORY", "").strip()
    if repository:
        try:
            from scripts.draft_release import ReleaseInfoError, release_info
        except ImportError:  # plain-script run (scripts/ on sys.path)
            from draft_release import ReleaseInfoError, release_info  # type: ignore[no-redef]
        try:
            existing = release_info(tag, repository)
        except ReleaseInfoError as error:
            print(
                f"::error::Could not verify that release tag {tag} "
                f"is unused in {repository}: {error}. Refusing to "
                "start without the uniqueness check (HQ-M-35)."
            )
            return 1
        if existing is not None:
            state = "draft" if existing.get("isDraft") else "published"
            print(
                f"::error::Release tag {tag} already exists in "
                f"{repository} as a {state} release. Refusing to "
                "start: wait a minute and re-run so a fresh tag is "
                "generated (HQ-M-35)."
            )
            return 1
    output = os.getenv("GITHUB_OUTPUT")
    if not output:
        raise RuntimeError("GITHUB_OUTPUT is required")
    with Path(output).open("a", encoding="utf-8") as handle:
        handle.write(f"release_tag={tag}\n")
    print(f"Release tag: {tag}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
