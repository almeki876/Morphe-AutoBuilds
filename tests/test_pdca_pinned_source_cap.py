"""Regression: pinned patch source must not resolve past its pin.

2026-12-16 23:00 cycle: upstream paresh-patches v1.20.1-dev.1 vs
tools-manifest pin v1.20.1.  The source tag resolved to the dev
tag, the download gate refused the unpinned bundle, tools/paresh
stayed empty, and the bundle-cache completeness gate failed the
whole run (gboard/tasker collateral).  Until the pin auto-follow
verifies a new release by two routes and bumps the pin (P-19),
the source tag holds at the pin.
"""

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts import check_upstream_sources, resolve_build_tools
from scripts.update_patch_bundle_cache import source_dirs_to_cache

PARESH = {
    "name": "paresh",
    "owner": "Paresh-Maheshwari",
    "repo": "paresh-patches",
    "ref": "latest",
    "gitlab": True,
}


class PinnedSourceCapTests(unittest.TestCase):
    def test_check_upstream_holds_paresh_at_pin(self):
        with mock.patch.object(
            check_upstream_sources,
            "latest_gitlab_tag",
            return_value="v1.20.1-dev.1",
        ):
            self.assertEqual(
                check_upstream_sources.resolve_source_tag(PARESH), "v1.20.1"
            )

    def test_unpinned_source_tag_unchanged(self):
        source = {
            "name": "dh6k",
            "owner": "dh6k",
            "repo": "dh6k-patches",
            "ref": "latest",
            "gitlab": False,
        }
        with mock.patch.object(
            check_upstream_sources, "latest_tag", return_value="v1.10.0-dev.6"
        ):
            self.assertEqual(
                check_upstream_sources.resolve_source_tag(source),
                "v1.10.0-dev.6",
            )

    def test_resolve_build_tools_caps_supplied_tag(self):
        environ = {
            "SOURCE_TAGS_JSON": json.dumps({"paresh": "v1.20.1-dev.1"})
        }
        with mock.patch.object(
            resolve_build_tools, "iter_sources", return_value=[PARESH], create=True
        ):
            resolved = resolve_build_tools.resolve_all(environ)
        self.assertEqual(resolved, {"paresh": "v1.20.1"})

    def test_source_dirs_to_cache_skips_bin(self):
        with tempfile.TemporaryDirectory() as tmp:
            tools = Path(tmp)
            for name in ("bin", "paresh", "dh6k"):
                (tools / name).mkdir()
            (tools / "stray.txt").write_text("x")
            dirs = source_dirs_to_cache(tools, ["dh6k", "paresh"])
            self.assertEqual([d.name for d in dirs], ["dh6k", "paresh"])


if __name__ == "__main__":
    unittest.main()
