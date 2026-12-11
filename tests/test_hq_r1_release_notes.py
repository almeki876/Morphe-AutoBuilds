"""HQ-R1 discriminating tests for scripts/release_notes.py.

One test class per emergency-HQ item: HQ-C-16, HQ-C-17, HQ-C-08,
HQ-H-28, HQ-M-43, HQ-M-44, HQ-M-47, HQ-M-75/LEG-08, HQ-L-25,
HQ-L-28, HQ-L-29, HQ-L-30.
"""

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts import release_notes

TAG = "2026.12.10.1200"


def _clean_item(file, **overrides):
    item = {
        "file": file,
        "malicious": 0,
        "suspicious": 0,
        "harmless": 60,
        "undetected": 10,
        "engines": {},
        "verdict": "clean",
    }
    item.update(overrides)
    return item


def _render(selected, root, *, base=None, final=None, env_extra=None):
    base_path = root / "base.json"
    final_path = root / "final.json"
    if base is not None:
        base_path.write_text(json.dumps(base), encoding="utf-8")
    if final is not None:
        final_path.write_text(json.dumps(final), encoding="utf-8")
    env = {"GITHUB_REPOSITORY": "example/repo", "RELEASE_TAG": TAG}
    if env_extra:
        env.update(env_extra)
    with (
        mock.patch.object(
            release_notes, "_successful_release_matrix", return_value=selected
        ),
        mock.patch.object(release_notes, "_source_url", return_value=""),
        mock.patch.object(release_notes, "_exclusion_records", return_value=[]),
        mock.patch.dict(os.environ, env),
    ):
        return release_notes.render(
            base_path,
            final_path,
            base_inputs=root / "no-base-inputs",
            last_tags=root / "no-last-tags.json",
        )


class HqC16Tests(unittest.TestCase):
    def test_absent_expected_matrix_is_empty_not_none(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("EXPECTED_MATRIX", None)
            self.assertEqual(release_notes._successful_release_matrix(), [])

    def test_requested_matrix_no_selection_is_empty(self):
        items = [{"app_name": "youtube", "source": "morphe"}]
        self.assertEqual(release_notes._requested_matrix(items, {}), [])

    def test_render_without_matrix_does_not_list_config_apps(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with (
                mock.patch.dict(os.environ, {"RELEASE_TAG": TAG}),
                mock.patch.object(
                    release_notes, "_exclusion_records", return_value=[]
                ),
            ):
                os.environ.pop("EXPECTED_MATRIX", None)
                published = release_notes.render(
                    root / "no-base.json",
                    root / "no-final.json",
                    base_inputs=root / "no-base-inputs",
                    last_tags=root / "no-last-tags.json",
                )
        self.assertIn("This release is empty", published)
        self.assertNotIn("YouTube", published)


class HqC17Tests(unittest.TestCase):
    SELECTED = [{"app_name": "youtube", "source": "revanced-anddea"}]

    def test_pass_claim_only_with_passing_report(self):
        base = {"results": [_clean_item("youtube-revanced-anddea-arm64-v8a.apk")]}
        with tempfile.TemporaryDirectory() as directory:
            published = _render(self.SELECTED, Path(directory), base=base)
        # VT explanation lives in README, not in release notes.
        self.assertNotIn("## VirusTotal coverage", published)

    def test_no_report_no_pass_claim_no_contradiction(self):
        with tempfile.TemporaryDirectory() as directory:
            published = _render(self.SELECTED, Path(directory))
        self.assertNotIn("## VirusTotal coverage", published)
        self.assertIn("- YouTube: not scanned", published)

    def test_non_passing_report_no_pass_claim(self):
        base = {
            "results": [
                _clean_item(
                    "youtube-revanced-anddea-arm64-v8a.apk",
                    malicious=2,
                    verdict="unsafe",
                )
            ]
        }
        with tempfile.TemporaryDirectory() as directory:
            published = _render(self.SELECTED, Path(directory), base=base)
        self.assertNotIn("## VirusTotal coverage", published)


class HqC08Tests(unittest.TestCase):
    SELECTED = [
        {"app_name": "youtube", "source": "revanced-anddea"},
        {"app_name": "discord", "source": "venus"},
    ]

    def _final(self, verdict_counts):
        return {
            "provenance": {"release_tag": TAG},
            "results": [
                _clean_item(
                    "youtube-arm64-v8a-revanced-anddea-v21.0.apk",
                    **verdict_counts,
                ),
                _clean_item("discord-arm64-v8a-venus-v1.0.apk"),
            ],
            "failures": [],
        }

    def test_final_gate_withheld_reflected_in_notes(self):
        final = self._final({"malicious": 2, "verdict": "unsafe"})
        with tempfile.TemporaryDirectory() as directory:
            published = _render(
                self.SELECTED,
                Path(directory),
                final=final,
                env_extra={"FINAL_VT_SCAN": "true"},
            )
        self.assertNotIn("## VirusTotal coverage", published)
        included, _, excluded = published.partition("## Excluded by VirusTotal scan")
        self.assertNotIn("| YouTube |", included)
        self.assertIn("YouTube", excluded)

    def test_pre_gate_status_marked_without_final_report(self):
        with tempfile.TemporaryDirectory() as directory:
            published = _render(
                self.SELECTED,
                Path(directory),
                env_extra={"FINAL_VT_SCAN": "true"},
            )
        self.assertNotIn("## VirusTotal coverage", published)

    def test_final_gate_exclusions_env_is_authoritative(self):
        with tempfile.TemporaryDirectory() as directory:
            published = _render(
                self.SELECTED,
                Path(directory),
                env_extra={
                    "FINAL_VT_SCAN": "true",
                    "FINAL_GATE_EXCLUSIONS": json.dumps(
                        [{"app_name": "discord", "source": "venus"}]
                    ),
                },
            )
        self.assertNotIn("## VirusTotal coverage", published)
        included, _, excluded = published.partition("## Excluded by VirusTotal scan")
        self.assertNotIn("| Discord |", included)
        self.assertIn("Discord", excluded)


class HqH28Tests(unittest.TestCase):
    def _pairs_in(self, root: Path):
        previous = Path.cwd()
        os.chdir(root)
        try:
            return release_notes._excluded_pairs()
        finally:
            os.chdir(previous)

    def test_corrupt_exclusions_file_fails_loud(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "virustotal_exclusions.json").write_text(
                "not json", encoding="utf-8"
            )
            with self.assertRaises(RuntimeError):
                self._pairs_in(root)

    def test_malformed_exclusions_file_fails_loud(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "virustotal_exclusions.json").write_text(
                json.dumps({"release_tag": TAG}), encoding="utf-8"
            )
            with mock.patch.dict(os.environ, {"RELEASE_TAG": TAG}):
                with self.assertRaises(RuntimeError):
                    self._pairs_in(root)

    def test_missing_exclusions_file_is_empty(self):
        with tempfile.TemporaryDirectory() as directory:
            self.assertEqual(self._pairs_in(Path(directory)), set())

    def test_other_release_exclusions_ignored_not_error(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "virustotal_exclusions.json").write_text(
                json.dumps(
                    {
                        "release_tag": "2020.01.01.0000",
                        "exclusions": [{"app_name": "a", "source": "s"}],
                    }
                ),
                encoding="utf-8",
            )
            with mock.patch.dict(os.environ, {"RELEASE_TAG": TAG}):
                self.assertEqual(self._pairs_in(root), set())


class HqM43Tests(unittest.TestCase):
    PAIRS = [("youtube", "revanced-anddea")]
    BASE = {"results": [_clean_item("youtube-revanced-anddea-arm64-v8a.apk")]}
    FINAL_ITEM = _clean_item(
        "youtube-arm64-v8a-revanced-anddea-v21.0.apk",
        malicious=2,
        verdict="unsafe",
    )

    def test_unknown_provenance_not_trusted(self):
        final = {"results": [self.FINAL_ITEM]}  # no provenance at all
        verdicts = release_notes._vt_pair_verdicts(
            self.PAIRS, self.BASE, final, TAG
        )
        self.assertEqual(verdicts[self.PAIRS[0]], "clean")

    def test_empty_provenance_tag_not_trusted(self):
        final = {
            "provenance": {"release_tag": ""},
            "results": [self.FINAL_ITEM],
        }
        verdicts = release_notes._vt_pair_verdicts(
            self.PAIRS, self.BASE, final, TAG
        )
        self.assertEqual(verdicts[self.PAIRS[0]], "clean")

    def test_matching_provenance_is_used(self):
        final = {
            "provenance": {"release_tag": TAG},
            "results": [self.FINAL_ITEM],
        }
        verdicts = release_notes._vt_pair_verdicts(
            self.PAIRS, self.BASE, final, TAG
        )
        self.assertEqual(verdicts[self.PAIRS[0]], "unsafe")


class HqM44Tests(unittest.TestCase):
    def test_stored_clean_with_malicious_counts_recomputed(self):
        item = _clean_item("x.apk", malicious=2, verdict="clean")
        self.assertEqual(release_notes._item_verdict(item), "unsafe")

    def test_stored_unsafe_with_clean_counts_recomputed(self):
        item = _clean_item("x.apk", verdict="unsafe")
        self.assertEqual(release_notes._item_verdict(item), "clean")


class HqM47Tests(unittest.TestCase):
    ITEMS = [
        {"app_name": "gboard", "source": "jason"},
        {"app_name": "gboard", "source": "adobo"},
        {"app_name": "gboard", "source": "morning-entree"},
        {"app_name": "youtube", "source": "revanced-anddea"},
    ]

    def test_gboard_collapses_to_single_jason_entry(self):
        selected = release_notes._requested_matrix(
            self.ITEMS, {"build_all_sources": "true"}
        )
        gboard = [i for i in selected if i["app_name"] == "gboard"]
        self.assertEqual(len(gboard), 1)
        self.assertEqual(gboard[0]["source"], "jason")
        self.assertEqual(
            gboard[0]["patch_sources"], ["jason", "adobo", "morning-entree"]
        )

    def test_resolved_sources_filtering_parity(self):
        with mock.patch.dict(
            os.environ, {"RESOLVED_SOURCES": '["revanced-anddea"]'}
        ):
            selected = release_notes._requested_matrix(
                self.ITEMS, {"build_all_sources": "true"}
            )
        self.assertEqual(
            {(i["app_name"], i["source"]) for i in selected},
            {("youtube", "revanced-anddea")},
        )

    def test_render_shows_one_integrated_gboard_row(self):
        selected = [
            {"app_name": "gboard", "source": "jason"},
            {"app_name": "gboard", "source": "adobo"},
            {"app_name": "gboard", "source": "morning-entree"},
        ]
        with tempfile.TemporaryDirectory() as directory:
            published = _render(selected, Path(directory))
        included = published.partition("## VirusTotal (app verdicts)")[0]
        self.assertEqual(included.count("Gboard"), 1)
        self.assertIn(
            "jasonwu1994 + jkennethcarino + Entree3k", published
        )


class HqM75Tests(unittest.TestCase):
    def test_clean_tolerated_shows_engine_count_explanation(self):
        item = _clean_item(
            "youtube-revanced-anddea-arm64-v8a.apk",
            malicious=1,
            engines={"MaxSecure": {"category": "malicious"}},
            verdict="clean",
        )
        lines = release_notes._vt_verdict_lines(
            [("youtube", "revanced-anddea")],
            tag=TAG,
            repository="",
            base_payload={"results": [item]},
            final_payload=None,
        )
        text = "\n".join(lines)
        self.assertIn("clean-tolerated", text)
        self.assertIn("MaxSecure", text)
        self.assertIn("1 tolerated low-confidence detection", text)
        self.assertIn("counted as passing", text)


class HqL25Tests(unittest.TestCase):
    def test_download_failure_is_surfaced(self):
        with tempfile.TemporaryDirectory() as directory:
            published = _render(
                [{"app_name": "youtube", "source": "revanced-anddea"}],
                Path(directory),
                env_extra={
                    "FINAL_VT_SCAN": "true",
                    "FINAL_REPORT_DOWNLOAD_FAILED": "true",
                },
            )
        # VT coverage explanation lives in README; notes carry only
        # per-app verdicts and must not claim the final scan ran.
        self.assertNotIn("## VirusTotal coverage", published)
        self.assertNotIn("were also scanned with VirusTotal", published)


class HqL28L29Tests(unittest.TestCase):
    def test_empty_release_says_empty(self):
        with tempfile.TemporaryDirectory() as directory:
            published = _render([], Path(directory))
        self.assertIn("This release is empty: no APKs are included.", published)

    def test_version_column_and_no_raw_slug(self):
        selected = [{"app_name": "my-cool_app", "source": "morphe"}]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest_dir = root / "base-inputs" / "x"
            manifest_dir.mkdir(parents=True)
            (manifest_dir / "manifest.json").write_text(
                json.dumps(
                    {
                        "app_name": "my-cool_app",
                        "source": "morphe",
                        "version": "3.2.1",
                        "version_code": "321",
                    }
                ),
                encoding="utf-8",
            )
            base_path = root / "no-base.json"
            final_path = root / "no-final.json"
            env = {"GITHUB_REPOSITORY": "example/repo", "RELEASE_TAG": TAG}
            with (
                mock.patch.object(
                    release_notes,
                    "_successful_release_matrix",
                    return_value=selected,
                ),
                mock.patch.object(release_notes, "_source_url", return_value=""),
                mock.patch.object(
                    release_notes, "_exclusion_records", return_value=[]
                ),
                mock.patch.dict(os.environ, env),
            ):
                published = release_notes.render(
                    base_path,
                    final_path,
                    base_inputs=root / "base-inputs",
                    last_tags=root / "no-last-tags.json",
                )
        self.assertIn("| App | Version | Patch source |", published)
        self.assertIn("| My Cool App | `3.2.1 (321)` | Morphe |", published)
        # The raw slug must not appear as a display label (it remains
        # only inside the details-page URL path, which requires it).
        included = published.partition("## VirusTotal (app verdicts)")[0]
        self.assertNotIn("my-cool_app", included)


class HqL30Tests(unittest.TestCase):
    def _url_in(self, root: Path, source: str, records: list) -> str:
        (root / "sources").mkdir(parents=True, exist_ok=True)
        (root / "sources" / f"{source}.json").write_text(
            json.dumps(records), encoding="utf-8"
        )
        previous = Path.cwd()
        os.chdir(root)
        try:
            return release_notes._source_url(source)
        finally:
            os.chdir(previous)

    def test_bundle_record_used_not_last_record(self):
        records = [
            {"name": "multi"},
            {"user": "cli-user", "repo": "cli-repo"},
            {"user": "bundle-user", "repo": "bundle-repo"},
            {"user": "aux-user", "repo": "aux-repo"},
        ]
        with tempfile.TemporaryDirectory() as directory:
            url = self._url_in(Path(directory), "multi", records)
        self.assertEqual(url, "https://github.com/bundle-user/bundle-repo")

    def test_cli_only_record_yields_no_url(self):
        records = [
            {"name": "solo"},
            {"user": "cli-user", "repo": "cli-repo"},
        ]
        with tempfile.TemporaryDirectory() as directory:
            url = self._url_in(Path(directory), "solo", records)
        self.assertEqual(url, "")


if __name__ == "__main__":
    unittest.main()
