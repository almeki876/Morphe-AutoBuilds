import tempfile
import unittest
from pathlib import Path

from scripts import save_successful_state as state


def _write(root: Path, app: str, source: str, status: str) -> None:
    (root / f"{app}-{source}-build.txt").write_text(
        f"app={app}\nsource={source}\nsource_name=x\nphase=Patch\nstatus={status}\n"
        "\ntraceback_or_error_tail<<EOF\nstatus=failure appears in a log tail\nEOF\n",
        encoding="utf-8",
    )


class PartialStatePersistenceTests(unittest.TestCase):
    def test_only_failed_sources_and_apps_stay_pending(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(root, "github", "hoo-dles", "failure")
            _write(root, "youtube", "morphe", "success")
            _write(root, "tiktok", "icysymmetra", "cancelled")
            sources, apps = state.build_outcomes(root)
        self.assertEqual(sources, {"hoo-dles", "icysymmetra"})
        self.assertEqual(apps, {"github", "tiktok"})

    def test_log_tail_text_is_not_parsed_as_status(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(root, "youtube", "morphe", "success")
            self.assertEqual(state.build_outcomes(root), (set(), set()))

    def test_gboard_failure_keeps_all_integrated_sources_pending(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(root, "gboard", "jason", "failure")
            sources, _ = state.build_outcomes(root)
        self.assertEqual(sources, {"jason", "adobo", "morning-entree", "rambler-enhancements", "gboard-tweaks", "encarnian"})

    def test_missing_directory_means_no_failures(self) -> None:
        self.assertEqual(state.build_outcomes(Path("/nonexistent-dir")), (set(), set()))

    def test_successful_builds_identify_only_successful_targets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(root, "youtube", "morphe", "success")
            _write(root, "tiktok", "icysymmetra", "failure")
            sources, apps = state.successful_builds(root)
        self.assertEqual(sources, {"morphe"})
        self.assertEqual(apps, {"youtube"})

    def test_successful_gboard_build_advances_its_integrated_sources(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(root, "gboard", "jason", "success")
            sources, apps = state.successful_builds(root)
        self.assertEqual(sources, {"jason", "adobo", "morning-entree", "rambler-enhancements", "gboard-tweaks", "encarnian"})
        self.assertEqual(apps, {"gboard"})

    def test_only_successfully_built_sources_advance_to_resolved_tag(self) -> None:
        current = {"healthy": "v1", "not-built": "v1", "failed": "v1"}
        state.advance_successful_source_tags(
            current,
            {"healthy": "v2", "not-built": "v2", "failed": "v2"},
            {"healthy", "failed"},
            {"failed"},
        )
        self.assertEqual(current, {"healthy": "v2", "not-built": "v1", "failed": "v1"})

    def test_apk_versions_come_only_from_successful_build_inputs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name, app, version in (
                ("youtube", "youtube", "21.5.0"),
                ("failed", "tiktok", "47.0.0"),
                ("not-built", "github", "1.2.0"),
            ):
                artifact = root / name
                artifact.mkdir()
                (artifact / "manifest.json").write_text(
                    f'{{"app_name":"{app}","version":"{version}"}}',
                    encoding="utf-8",
                )
            result = state.successful_apk_versions(
                root,
                {"youtube", "tiktok"},
                {"tiktok"},
            )
        self.assertEqual(result, {"youtube": "21.5.0"})

    def test_conflicting_successful_apk_versions_are_not_advanced(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name, version in (("one", "1.0"), ("two", "2.0")):
                artifact = root / name
                artifact.mkdir()
                (artifact / "manifest.json").write_text(
                    f'{{"app_name":"youtube","version":"{version}"}}',
                    encoding="utf-8",
                )
            result = state.successful_apk_versions(root, {"youtube"}, set())
        self.assertEqual(result, {})

    def _write_manifest(
        self, root: Path, name: str, app: str, source: str, version: str
    ) -> None:
        artifact = root / name
        artifact.mkdir()
        (artifact / "manifest.json").write_text(
            f'{{"app_name":"{app}","source":"{source}","version":"{version}"}}',
            encoding="utf-8",
        )

    def test_per_source_divergent_versions_record_the_newest_built(self) -> None:
        # Run 2026.12.08.1110: hoomans built poweramp on build-1025 while
        # mwbra130 built it on build-1031; both succeeded legitimately.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write_manifest(
                root, "hoomans", "poweramp", "hoomans", "build-1025-bundle-play"
            )
            self._write_manifest(
                root, "mwbra130", "poweramp", "mwbra130", "build-1031-bundle-play"
            )
            result = state.successful_apk_versions(root, {"poweramp"}, set())
        self.assertEqual(result, {"poweramp": "build-1031-bundle-play"})

    def test_newest_built_version_uses_numeric_not_lexicographic_order(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write_manifest(root, "one", "youtube", "one", "21.5.0")
            self._write_manifest(root, "two", "youtube", "two", "21.13.164")
            result = state.successful_apk_versions(root, {"youtube"}, set())
        self.assertEqual(result, {"youtube": "21.13.164"})

    def test_conflicting_versions_within_one_source_are_not_advanced(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write_manifest(root, "one", "youtube", "morphe", "1.0")
            self._write_manifest(root, "two", "youtube", "morphe", "2.0")
            self._write_manifest(root, "three", "youtube", "other", "2.0")
            result = state.successful_apk_versions(root, {"youtube"}, set())
        self.assertEqual(result, {})

    def test_corrupt_state_file_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "last-tags.json"
            path.write_text("{not json", encoding="utf-8")
            with self.assertRaises(RuntimeError):
                state._read_state(path)
            self.assertEqual(state._read_state(path.with_name("missing.json")), {})


if __name__ == "__main__":
    unittest.main()
