"""Remediation tests for audit round 7, Auditor B (R7-B-06 / R7-B-07).

R7-B-06 / A7-02: update detection compares the (name, code) pair;
a code-only hotfix re-release is an update and a versionCode
decrease is a downgrade that never dispatches as UPDATED.
R7-B-07: the monotonicity guard covers source tags, the Morphe
pair, and simultaneous merges — not apk_* keys only.
"""
from __future__ import annotations

import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from scripts import save_successful_state as state  # noqa: E402
from src.versioning import VersionCandidate  # noqa: E402


def _load(name: str, relative: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


check = _load("check_apk_versions_r7b", "scripts/check_apk_versions.py")


def _cand(name: str, code: str | None = None) -> VersionCandidate:
    return VersionCandidate(name=name, code=code)


class CompareRecordedVersionTests(unittest.TestCase):
    def test_code_only_hotfix_is_updated(self) -> None:
        self.assertEqual(
            check.compare_recorded_version("2508 (6.106.7)", _cand("6.106.7", "2509")),
            "updated",
        )

    def test_same_name_and_code_is_unchanged(self) -> None:
        self.assertEqual(
            check.compare_recorded_version("2508 (6.106.7)", _cand("6.106.7", "2508")),
            "unchanged",
        )

    def test_code_decrease_is_downgrade_not_updated(self) -> None:
        self.assertEqual(
            check.compare_recorded_version("2509 (6.106.7)", _cand("6.106.7", "2508")),
            "downgrade",
        )

    def test_code_decrease_wins_over_name_change(self) -> None:
        self.assertEqual(
            check.compare_recorded_version("2509 (6.106.7)", _cand("6.106.8", "2508")),
            "downgrade",
        )

    def test_legacy_bare_record_with_same_name_is_unchanged(self) -> None:
        # Migration compatibility (A7-02): a bare-name record must not
        # trigger a one-time full-matrix rebuild when the code arrives.
        self.assertEqual(
            check.compare_recorded_version("6.106.7", _cand("6.106.7", "2508")),
            "unchanged",
        )

    def test_legacy_bare_record_with_new_name_is_updated(self) -> None:
        self.assertEqual(
            check.compare_recorded_version("6.106.7", _cand("6.106.8", "2509")),
            "updated",
        )

    def test_no_record_is_updated(self) -> None:
        self.assertEqual(
            check.compare_recorded_version("", _cand("6.106.7", "2508")),
            "updated",
        )

    def test_mirror_candidate_without_code_uses_name(self) -> None:
        self.assertEqual(
            check.compare_recorded_version("2508 (6.106.7)", _cand("6.106.8")),
            "updated",
        )
        self.assertEqual(
            check.compare_recorded_version("2508 (6.106.7)", _cand("6.106.7")),
            "unchanged",
        )

    def test_name_only_change_with_known_codes_is_updated(self) -> None:
        self.assertEqual(
            check.compare_recorded_version("100 (1.0)", _cand("2.0", "200")),
            "updated",
        )


class DescribeBuiltVersionTests(unittest.TestCase):
    def test_code_is_recorded_with_name(self) -> None:
        self.assertEqual(
            state._describe_built_version("6.106.7", 2508),
            "2508 (6.106.7)",
        )
        self.assertEqual(
            state._describe_built_version("6.106.7", "2508"),
            "2508 (6.106.7)",
        )

    def test_missing_or_bad_code_falls_back_to_name(self) -> None:
        self.assertEqual(state._describe_built_version("6.106.7", None), "6.106.7")
        self.assertEqual(state._describe_built_version("6.106.7", ""), "6.106.7")
        self.assertEqual(
            state._describe_built_version("6.106.7", "not-a-code"), "6.106.7"
        )


class SuccessfulApkVersionsTests(unittest.TestCase):
    def _manifest(self, root: Path, app: str, source: str, version: str,
                  code) -> None:
        directory = root / f"{app}-{source}"
        directory.mkdir(parents=True, exist_ok=True)
        payload: dict = {
            "app_name": app,
            "source": source,
            "version": version,
        }
        if code is not None:
            payload["version_code"] = code
        (directory / "manifest.json").write_text(
            json.dumps(payload), encoding="utf-8"
        )

    def test_recorded_version_carries_code(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._manifest(root, "myapp", "src", "6.106.7", 2508)
            resolved = state.successful_apk_versions(
                root, {"myapp"}, set(), frozenset()
            )
        self.assertEqual(resolved, {"myapp": "2508 (6.106.7)"})

    def test_missing_code_records_bare_name(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._manifest(root, "myapp", "src", "6.106.7", None)
            resolved = state.successful_apk_versions(
                root, {"myapp"}, set(), frozenset()
            )
        self.assertEqual(resolved, {"myapp": "6.106.7"})


class SourceTagMonotonicityTests(unittest.TestCase):
    def test_rewound_source_tag_is_kept(self) -> None:
        current = {"hoomans": "v2.6.3"}
        state.advance_successful_source_tags(
            current, {"hoomans": "v2.6.2"}, {"hoomans"}, set()
        )
        self.assertEqual(current["hoomans"], "v2.6.3")

    def test_newer_source_tag_advances(self) -> None:
        current = {"hoomans": "v2.6.3"}
        state.advance_successful_source_tags(
            current, {"hoomans": "v2.6.4"}, {"hoomans"}, set()
        )
        self.assertEqual(current["hoomans"], "v2.6.4")

    def test_first_record_is_stored(self) -> None:
        current: dict = {}
        state.advance_successful_source_tags(
            current, {"hoomans": "v2.6.3"}, {"hoomans"}, set()
        )
        self.assertEqual(current["hoomans"], "v2.6.3")

    def test_non_version_tag_still_assigns(self) -> None:
        # Hashes/words have no order; the guard must not judge them.
        current = {"hoomans": "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0"}
        state.advance_successful_source_tags(
            current,
            {"hoomans": "b1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0"},
            {"hoomans"},
            set(),
        )
        self.assertEqual(
            current["hoomans"], "b1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0"
        )


class ConcurrentMergeTests(unittest.TestCase):
    def test_source_tag_keeps_newer_remote_value(self) -> None:
        merged = state._merge_concurrent_state(
            {"hoomans": "v2.6.3"},
            {"hoomans": "v2.6.4"},
            {"hoomans": "v2.6.5"},
        )
        self.assertEqual(merged["hoomans"], "v2.6.5")

    def test_source_tag_keeps_newer_local_value(self) -> None:
        merged = state._merge_concurrent_state(
            {"hoomans": "v2.6.3"},
            {"hoomans": "v2.6.6"},
            {"hoomans": "v2.6.5"},
        )
        self.assertEqual(merged["hoomans"], "v2.6.6")

    def test_morphe_cli_keeps_newer_value(self) -> None:
        merged = state._merge_concurrent_state(
            {"morphe_cli": "v2.6.3"},
            {"morphe_cli": "v2.6.3"},
            {"morphe_cli": "v2.6.4"},
        )
        self.assertEqual(merged["morphe_cli"], "v2.6.4")

    def test_non_version_keys_keep_old_plain_assignment(self) -> None:
        merged = state._merge_concurrent_state(
            {"some_flag": "a"},
            {"some_flag": "b"},
            {"some_flag": "c"},
        )
        self.assertEqual(merged["some_flag"], "b")


class MorphePairRewindTests(unittest.TestCase):
    def test_older_pair_would_rewind(self) -> None:
        current = {"morphe_cli": "v2.6.3", "morphe": "v1.0.0"}
        self.assertTrue(
            state._morphe_pair_would_rewind(current, ("v2.6.2", "v1.0.0"))
        )
        self.assertTrue(
            state._morphe_pair_would_rewind(current, ("v2.6.3", "v0.9.9"))
        )

    def test_newer_or_equal_pair_does_not_rewind(self) -> None:
        current = {"morphe_cli": "v2.6.3", "morphe": "v1.0.0"}
        self.assertFalse(
            state._morphe_pair_would_rewind(current, ("v2.6.4", "v1.0.1"))
        )
        self.assertFalse(
            state._morphe_pair_would_rewind(current, ("v2.6.3", "v1.0.0"))
        )

    def test_missing_record_never_rewinds(self) -> None:
        self.assertFalse(
            state._morphe_pair_would_rewind({}, ("v2.6.3", "v1.0.0"))
        )


if __name__ == "__main__":
    unittest.main()
