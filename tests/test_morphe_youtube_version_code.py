"""Morphe YouTube/YT Music must keep versionCode at INT_MAX.

Shipped builds up to 2026.12.03.2334 carried versionCode
2147483647 (the bundle's Change version code default). The bundle
then dropped that patch, so 2026.12.11.2233 shipped the stock codes
(1561177001 / 91551240) and Android rejected the update as a
downgrade (PackageInstaller STATUS_FAILURE_INVALID, shown by
ObtainX as failureInvalid). The build now pins INT_MAX into the
manifest itself before alignment and signing.
"""

from __future__ import annotations

import importlib.util
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
_SPEC = importlib.util.spec_from_file_location(
    "manifest_split_fix", ROOT / "src" / "manifest_split_fix.py"
)
fix = importlib.util.module_from_spec(_SPEC)
sys.modules["manifest_split_fix"] = fix
_SPEC.loader.exec_module(fix)
sys.path.insert(0, str(ROOT / "tests"))
from test_manifest_split_fix import _binary_manifest  # noqa: E402


class SetVersionCodeTests(unittest.TestCase):
    def test_sets_int_max_on_root_manifest(self) -> None:
        original = _binary_manifest(["extra"])
        fixed = fix.set_version_code(original, 2147483647)
        self.assertEqual(len(fixed), len(original))
        # versionCode is attribute index 1 in the fixture (data=7).
        pool_size = struct.unpack_from("<I", fixed, 8 + 4)[0]
        attrs_at = 8 + pool_size + 16 + 20
        raw_value, size, zero, dtype, data = struct.unpack_from(
            "<IHBBI", fixed, attrs_at + 20 + 8
        )
        self.assertEqual(raw_value, 0xFFFFFFFF)
        self.assertEqual((size, zero, dtype), (8, 0, 0x10))
        self.assertEqual(data, 2147483647)

    def test_build_pins_before_alignment(self) -> None:
        text = (ROOT / "src" / "__main__.py").read_text(encoding="utf-8")
        pin = text.index("manifest_split_fix.rewrite_version_code(output_apk, 2147483647)")
        align = text.index("_align_apk(output_apk)")
        self.assertLess(pin, align)
        self.assertIn('app_name in ("youtube", "youtube-music")', text)


if __name__ == "__main__":
    unittest.main()
