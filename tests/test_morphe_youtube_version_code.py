"""Morphe YouTube/YT Music must keep versionCode at INT_MAX.

Shipped builds up to 2026.12.03.2334 carried versionCode
2147483647 (the bundle's Change version code default). When dynamic
patch selection stopped selecting that patch, 2026.12.11.2233 shipped
the stock codes (1561177001 / 91551240), so Android rejected the
update as a downgrade (PackageInstaller STATUS_FAILURE_INVALID,
shown by ObtainX as failureInvalid). The patch must stay explicitly
force-enabled with the INT_MAX option so updates never downgrade.
"""

from __future__ import annotations

import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


class MorpheYoutubeVersionCodeTest(unittest.TestCase):
    def test_change_version_code_force_enabled_at_int_max(self) -> None:
        config = json.loads((ROOT / "my-patch-config.json").read_text())
        entries = {
            (e["app_name"], e["source"]): e for e in config["patch_list"]
        }
        for app in ("youtube", "youtube-music"):
            entry = entries[(app, "morphe")]
            self.assertIn("Change version code", entry.get("force_enable", []))
            options = {
                (o["patch"], o["key"]): o["value"]
                for o in entry.get("options", [])
            }
            self.assertEqual(
                options.get(("Change version code", "versionCode")),
                "2147483647",
            )


if __name__ == "__main__":
    unittest.main()
