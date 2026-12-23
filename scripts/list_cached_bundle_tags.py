"""List draft patch-bundle cache tags for a contents:read consumer job.

The bundle cache lives in a draft release, which a contents:read
token cannot see.  The check-upstream job deliberately keeps its
token read-only, so this runs as a small contents:write pre-job and
hands the tag map over as a job output
(``CACHED_BUNDLE_TAGS_JSON`` / ``CACHED_BUNDLE_TAGS_KNOWN``).

Exit code is always 0: an unknown listing is reported as
``known=false`` and the consumer falls back to the last recorded
tags instead of claiming no cached bundle exists.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


def main() -> int:
    from src import patch_bundle_cache

    tags, known = patch_bundle_cache.get_cached_bundle_tags_with_status()
    print(
        f"cached bundle tags: known={str(known).lower()} "
        f"sources={len(tags)}"
    )
    output_file = os.environ.get("GITHUB_OUTPUT")
    if output_file:
        with open(output_file, "a", encoding="utf-8") as handle:
            handle.write(
                "cached_bundle_tags_json="
                + json.dumps(tags, separators=(",", ":"), sort_keys=True)
                + "\n"
            )
            handle.write(
                f"cached_bundle_tags_known={str(known).lower()}\n"
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
