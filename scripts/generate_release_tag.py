"""Generate the JST timestamp release tag and expose it as a step output."""

from __future__ import annotations

import json
import os
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

# GitHub allows at most 1,000 assets per release, and the per-run
# draft is the transfer hub for the whole matrix, so the hub
# approaches the limit around 90-100 targets (C4-10).  The guard
# below runs BEFORE any build minute is spent: when the workflow
# supplies EXPECTED_MATRIX, the projected asset count must leave
# headroom under the limit, or the run fails here with the reason
# instead of dying mid-build with HTTP 422.
#
# The coefficients are MEASURED from the transfer-asset producers
# (audit A-Min-R1), not estimated.  One successful target uploads
# exactly 10 assets to the run draft (see .github/workflows/build.yml
# and the recording scripts):
#   download-status  1  ({app}-{source}-download.txt)
#   base-input       3  (the APK, manifest.json, origin.json)
#   apk-sources      1  (apk-sources.json)
#   vt-report        2  (virustotal_base_results.json + .md)
#   build-status     2  ({app}-{source}-build.txt + {app}-{source}.json)
#   patched APK      1  (plain upload by the build leg)
# Run-level assets (uploaded once per run, not per target):
#   final VT results 2, consolidated base VT report 2, VT hash
#   cache 1, gate exclusions 1, SHA256SUMS.txt 1  =  7.
GITHUB_ASSET_LIMIT = 1000
ASSETS_PER_TARGET_ESTIMATE = 10
RUN_LEVEL_ASSET_ESTIMATE = 7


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
                    f"~{ASSETS_PER_TARGET_ESTIMATE} transfer assets "
                    f"per target the run would need ~{projected} "
                    f"assets on its draft release, at/over GitHub's "
                    f"{GITHUB_ASSET_LIMIT}-asset-per-release limit. "
                    "Refusing to start: split the run or aggregate "
                    "transfer assets first."
                )
                return 1
    tag = datetime.now(ZoneInfo("Asia/Tokyo")).strftime("%Y.%m.%d.%H%M")
    output = os.getenv("GITHUB_OUTPUT")
    if not output:
        raise RuntimeError("GITHUB_OUTPUT is required")
    with Path(output).open("a", encoding="utf-8") as handle:
        handle.write(f"release_tag={tag}\n")
    print(f"Release tag: {tag}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
