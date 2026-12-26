"""versionCode must never regress below the published maximum.

2026-12-13: AdGuard shipped 4.14.68 vc10330100 after 4.16.1
vc42421001, Sleep as Android vc231105 after vc231112, plus five
more same-shape regressions (file-manager, camscanner, tasker,
threads, windscribe-vpn). Android rejects each update as a
downgrade (failureInvalid). The build raises a below-floor
versionCode to the package's historical maximum before signing
and re-checks the signed APK; the successful-state job advances
the registry after publication.
"""

from __future__ import annotations

import json
import struct
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))
from test_manifest_split_fix import _attr, _pool  # noqa: E402

from src import manifest_split_fix, version_code_floor  # noqa: E402


def _manifest(package: str, code: int) -> bytes:
    names = ["manifest", "package", "versionCode", package]
    pool = _pool(names)
    attrs = [_attr(1, raw=3, dtype=0x03, data=3), _attr(2, data=code)]
    element = struct.pack("<IIHHHHHH", 0xFFFFFFFF, 0, 20, 20, len(attrs), 0, 0, 0)
    start_body = element + b"".join(attrs)
    start = (
        struct.pack("<HHIII", 0x0102, 16, 16 + len(start_body), 1, 0xFFFFFFFF)
        + start_body
    )
    end_body = struct.pack("<II", 0xFFFFFFFF, 0)
    end = struct.pack("<HHIII", 0x0103, 16, 16 + len(end_body), 1, 0xFFFFFFFF) + end_body
    body = pool + start + end
    return struct.pack("<HHI", 3, 8, 8 + len(body)) + body


def _apk(path: Path, package: str, code: int) -> Path:
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("AndroidManifest.xml", _manifest(package, code))
        archive.writestr("classes.dex", b"dex\n035\0" + b"x" * 64)
    return path


class VersionCodeFloorTests(unittest.TestCase):
    def test_reads_package_and_version_code(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            apk = _apk(Path(tmp) / "a.apk", "com.adguard.android", 10330100)
            self.assertEqual(
                manifest_split_fix.package_and_version_code(apk),
                ("com.adguard.android", 10330100),
            )

    def test_below_floor_is_raised_to_historical_maximum(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            apk = _apk(Path(tmp) / "a.apk", "com.adguard.android", 10330100)
            package, code, floor = version_code_floor.apply_floor(
                apk, {"com.adguard.android": 42421001}
            )
            self.assertEqual((package, code, floor), ("com.adguard.android", 42421001, 42421001))
            self.assertEqual(
                manifest_split_fix.package_and_version_code(apk),
                ("com.adguard.android", 42421001),
            )

    def test_at_or_above_floor_is_unchanged(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            apk = _apk(Path(tmp) / "a.apk", "com.example.app", 500)
            before = apk.read_bytes()
            self.assertEqual(
                version_code_floor.apply_floor(apk, {"com.example.app": 500}),
                ("com.example.app", 500, 500),
            )
            self.assertEqual(apk.read_bytes(), before)

    def test_unknown_package_passes_through(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            apk = _apk(Path(tmp) / "a.apk", "com.new.app", 1)
            self.assertEqual(
                version_code_floor.apply_floor(apk, {}), ("com.new.app", 1, 0)
            )
            self.assertEqual(
                version_code_floor.verify_floor(apk, {}), ("com.new.app", 1)
            )

    def test_verify_floor_fails_closed_below_floor(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            apk = _apk(Path(tmp) / "a.apk", "com.urbandroid.sleep", 231105)
            with self.assertRaises(version_code_floor.VersionCodeFloorError):
                version_code_floor.verify_floor(
                    apk, {"com.urbandroid.sleep": 231112}
                )

    def test_registry_covers_the_seven_regressions(self) -> None:
        floors = version_code_floor.load_floors()
        expected = {
            "com.adguard.android": 42421001,
            "com.urbandroid.sleep": 231112,
            "com.alphainventor.filemanager": 2403085,
            "com.intsig.camscanner": 72701,
            "net.dinglisch.android.taskerm": 5454,
            "com.instagram.barcelona.morphe": 510406926,
            "com.windscribe.vpn": 2361,
            "bill.youtube": 2147483647,
            "bill.youtube.music": 2147483647,
        }
        for package, floor in expected.items():
            self.assertGreaterEqual(floors.get(package, 0), floor, package)

    def test_merge_only_moves_up(self) -> None:
        merged = version_code_floor.merge_floors(
            {"a": 10, "b": 5}, {"a": 3, "b": 9, "c": 1}
        )
        self.assertEqual(merged, {"a": 10, "b": 9, "c": 1})

    def test_build_applies_and_verifies_floor(self) -> None:
        text = (ROOT / "src" / "__main__.py").read_text(encoding="utf-8")
        apply_at = text.index("version_code_floor.apply_floor(output_apk)")
        align_at = text.index("_align_apk(output_apk)")
        verify_at = text.index("version_code_floor.verify_floor(signed_apk)")
        self.assertLess(apply_at, align_at)
        self.assertLess(align_at, verify_at)

    def test_floor_code_is_declared_output_identity(self) -> None:
        # Run 49061530783: the signed AdGuard APK at the floor code
        # was rejected by the identity gate expecting the base code.
        from src import version_code_floor
        from src.__main__ import PatchConfig, _declared_output_identity

        _, codes = _declared_output_identity(
            "com.adguard.android",
            "rushiranpise",
            PatchConfig(app_name="adguard", source="rushiranpise"),
        )
        # Derive from the registry: the floor advances as newer
        # AdGuard builds publish (42421001 -> 42423001, 2026-12-26).
        floor = version_code_floor.load_floors()["com.adguard.android"]
        self.assertIn(str(floor), codes)

    def test_successful_state_advances_floors(self) -> None:
        from scripts import save_successful_state as state

        with tempfile.TemporaryDirectory() as tmp:
            # Real layout (PDCA P-01): collect flattens each leg's
            # report to build-results/{app}-{source}.json.  The old
            # fixture invented build-results/adguard/build-report.json,
            # which no producer writes, so the test was green while
            # floor advancement never ran in production.
            root = Path(tmp) / "build-results"
            root.mkdir(parents=True)
            (root / "adguard-rushiranpise.json").write_text(
                json.dumps(
                    {
                        "app_name": "adguard",
                        "source": "rushiranpise",
                        "status": "success",
                        "output_package": "com.adguard.android",
                        "output_version_code": 42421001,
                    }
                ),
                encoding="utf-8",
            )
            floors_path = Path(tmp) / "version-code-floors.json"
            floors_path.write_text(
                json.dumps({"com.adguard.android": 10330100}), encoding="utf-8"
            )
            self.assertTrue(state._advance_version_code_floors(root, floors_path, withheld=set(), excluded=set()))
            self.assertEqual(
                json.loads(floors_path.read_text(encoding="utf-8")),
                {"com.adguard.android": 42421001},
            )
            # Idempotent: no change, no rewrite claim.
            self.assertFalse(state._advance_version_code_floors(root, floors_path, withheld=set(), excluded=set()))


if __name__ == "__main__":
    unittest.main()
