"""Tests for the A7-02 version-code seeding migration.

The seeding pass qualifies bare recorded ``apk_<app>`` anchors with
the versionCode found in in-repo evidence.  It must only ever ADD a
code to an existing anchor: a source whose version name disagrees
with the recorded name is skipped, disagreeing sources are skipped,
and a second pass must change nothing.
"""

import json
import tempfile
import unittest
from pathlib import Path

from scripts import seed_version_codes as seed


def _write_json(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload), encoding="utf-8")


def _manifest(root: Path, app: str, version: str, code: object) -> None:
    _write_json(
        root / app / "manifest.json",
        {
            "app_name": app,
            "source": "morphe",
            "arch": "universal",
            "version": version,
            "version_code": code,
            "path": f"{app}.apk",
            "sha256": "0" * 64,
        },
    )


def _sources(root: Path) -> list[dict]:
    return seed.collect_code_sources(
        base_roots=(root / "base",),
        bundle_roots=(root / "bundles",),
        details_root=root / "details",
    )


class SeedVersionCodesTests(unittest.TestCase):
    def test_base_manifest_hit_seeds_code(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _manifest(root / "base", "nova", "8.8.6", "88600")
            state = {"apk_nova": "8.8.6", "morphe": "v2.6.0-dev.4"}
            new_state, report = seed.seed_state(state, _sources(root))
        self.assertEqual(new_state["apk_nova"], "88600 (8.8.6)")
        # Non-APK state keys are never touched.
        self.assertEqual(new_state["morphe"], "v2.6.0-dev.4")
        self.assertEqual(report.seeded, {"nova": "88600 (8.8.6)"})
        self.assertEqual(report.unseeded, [])

    def test_name_mismatch_is_skipped_and_reported(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _manifest(root / "base", "nova", "8.8.6", "88600")
            state = {"apk_nova": "9.0.6"}
            new_state, report = seed.seed_state(state, _sources(root))
        self.assertEqual(new_state["apk_nova"], "9.0.6")
        self.assertEqual(report.seeded, {})
        self.assertEqual(len(report.mismatched), 1)
        self.assertEqual(report.mismatched[0]["app"], "nova")
        self.assertEqual(report.mismatched[0]["recorded"], "9.0.6")

    def test_no_source_lists_app_as_unseeded(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state = {"apk_nova": "8.8.6"}
            new_state, report = seed.seed_state(state, _sources(root))
        self.assertEqual(new_state, state)
        self.assertEqual(report.unseeded, ["nova"])
        self.assertEqual(report.seeded, {})

    def test_second_run_is_idempotent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _manifest(root / "base", "nova", "8.8.6", "88600")
            state = {"apk_nova": "8.8.6"}
            once, first = seed.seed_state(state, _sources(root))
            twice, second = seed.seed_state(once, _sources(root))
        self.assertEqual(first.seeded, {"nova": "88600 (8.8.6)"})
        self.assertEqual(twice, once)
        self.assertEqual(second.seeded, {})
        self.assertEqual(second.already_qualified, ["nova"])

    def test_already_qualified_entry_is_untouched(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _manifest(root / "base", "nova", "8.8.6", "99999")
            state = {"apk_nova": "88600 (8.8.6)"}
            new_state, report = seed.seed_state(state, _sources(root))
        self.assertEqual(new_state["apk_nova"], "88600 (8.8.6)")
        self.assertEqual(report.seeded, {})
        self.assertEqual(report.already_qualified, ["nova"])

    def test_conflicting_codes_for_same_name_are_skipped(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _manifest(root / "base" / "a", "nova", "8.8.6", "88600")
            _manifest(root / "base" / "b", "nova", "8.8.6", "88601")
            state = {"apk_nova": "8.8.6"}
            new_state, report = seed.seed_state(state, _sources(root))
        self.assertEqual(new_state["apk_nova"], "8.8.6")
        self.assertEqual(report.seeded, {})
        self.assertEqual(len(report.conflicted), 1)
        self.assertEqual(
            report.conflicted[0]["codes"], ["88600", "88601"]
        )

    def test_release_details_are_a_lower_priority_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # No base manifest: a build report that (hypothetically)
            # carries a code is used instead.
            _write_json(
                root
                / "details"
                / "2027.01.01.0000"
                / "apps"
                / "nova"
                / "developer"
                / "build-report.json",
                {
                    "app_name": "nova",
                    "version": "8.8.6",
                    "version_code": "88600",
                    "status": "success",
                },
            )
            state = {"apk_nova": "8.8.6"}
            new_state, report = seed.seed_state(state, _sources(root))
        self.assertEqual(new_state["apk_nova"], "88600 (8.8.6)")
        self.assertEqual(report.seeded, {"nova": "88600 (8.8.6)"})

    def test_cli_writes_state_and_dry_run_does_not(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state_path = root / "last-tags.json"
            _write_json(state_path, {"apk_nova": "8.8.6"})
            _manifest(root / "base", "nova", "8.8.6", "88600")
            argv = [
                "--state",
                str(state_path),
                "--base-manifest-root",
                str(root / "base"),
                "--bundle-cache-root",
                str(root / "bundles"),
                "--release-details-root",
                str(root / "details"),
            ]
            self.assertEqual(seed.main([*argv, "--dry-run"]), 0)
            self.assertEqual(
                json.loads(state_path.read_text(encoding="utf-8")),
                {"apk_nova": "8.8.6"},
            )
            self.assertEqual(seed.main(argv), 0)
            self.assertEqual(
                json.loads(state_path.read_text(encoding="utf-8")),
                {"apk_nova": "88600 (8.8.6)"},
            )


if __name__ == "__main__":
    unittest.main()
