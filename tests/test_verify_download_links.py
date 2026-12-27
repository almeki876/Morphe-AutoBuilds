import json
import tempfile
import unittest
from pathlib import Path

from scripts import verify_download_links as vdl
from scripts.generate_direct_download_md import render as render_direct
from scripts.generate_obtainium_md import _encode_href, render_import_files

TARGETS = [
    ("youtube", "morphe"),
    ("prime-video-android-tv", "ajstrick81"),
    ("prime-video-android-tv", "ajstrick81-clone"),
]

ASSETS = [
    "youtube-arm64-v8a-morphe-v21.04.223.apk",
    "prime-video-android-tv-armeabi-v7a-ajstrick81-v6.24.7.apk",
    "prime-video-android-tv-armeabi-v7a-ajstrick81-clone-v6.24.7.apk",
]


def _seed_catalog() -> str:
    """A one-button catalog; the generator derives the rest from it."""
    payload = {
        "id": "temp.seed",
        "url": "https://github.com/almeki876/Morphe-AutoBuilds",
        "author": "almeki876",
        "name": "YouTube (Morphe)",
        "preferredApkIndex": 0,
        "additionalSettings": json.dumps(
            {"apkFilterRegEx": r"^youtube-.*-morphe-.*\.apk$"}
        ),
        "overrideSource": None,
        "allowIdChange": True,
    }
    return (
        "# Catalog\n\n## [Morphe](https://example.invalid/morphe)\n\n"
        f"### YouTube (Morphe)\n\n<a href=\"{_encode_href(payload)}\">x</a>\n"
    )


def _history(names):
    return [
        {
            "tag_name": "2026.12.09.1200",
            "draft": False,
            "published_at": "2026-12-09T03:00:00Z",
            "assets": [
                {
                    "name": name,
                    "browser_download_url": f"https://example.invalid/download/{name}",
                }
                for name in names
            ],
        }
    ]


class VerifyDownloadLinksTests(unittest.TestCase):
    def _root(self, tmp: str, names=ASSETS) -> Path:
        root = Path(tmp)
        (root / "my-patch-config.json").write_text(
            json.dumps(
                {
                    "patch_list": [
                        {"app_name": app, "source": source} for app, source in TARGETS
                    ]
                }
            ),
            encoding="utf-8",
        )
        (root / "sources").mkdir()
        for source, user in (("morphe", "MorpheApp"), ("ajstrick81", "ajstrick81")):
            (root / "sources" / f"{source}.json").write_text(
                json.dumps(
                    [
                        {"name": source},
                        {"user": user, "repo": f"{source}-patches"},
                    ]
                ),
                encoding="utf-8",
            )
        history = _history(names)
        # Direct catalog first: Obtainium generation reads published
        # targets from it (C2), mirroring save_successful_state order.
        for filename, language in (
            ("Morphe-AutoBuilds-Direct-Download.md", "en"),
            ("Morphe-AutoBuilds-Direct-Download.ja.md", "ja"),
        ):
            (root / filename).write_text(
                render_direct(
                    history,
                    source_root=root / "sources",
                    config_path=root / "my-patch-config.json",
                    language=language,
                ),
                encoding="utf-8",
            )
        files = render_import_files(
            _seed_catalog(),
            config_path=root / "my-patch-config.json",
            source_root=root / "sources",
        )
        for relative, content in files.items():
            path = root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
        return root

    def test_consistent_catalogs_pass(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self._root(tmp)
            problems = vdl.verify(root, _history(ASSETS), repair=False)
            self.assertEqual(problems.items, [])

    def test_drift_is_reported_and_repaired(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self._root(tmp)
            direct = root / "Morphe-AutoBuilds-Direct-Download.md"
            direct.write_text(direct.read_text(encoding="utf-8") + "tampered\n", encoding="utf-8")
            problems = vdl.verify(root, _history(ASSETS), repair=False)
            self.assertTrue(any("drift" in item for item in problems.items))
            repaired = vdl.verify(root, _history(ASSETS), repair=True)
            self.assertEqual(repaired.items, [])
            again = vdl.verify(root, _history(ASSETS), repair=False)
            self.assertEqual(again.items, [])

    def test_missing_asset_is_unrepairable(self):
        with tempfile.TemporaryDirectory() as tmp:
            names = [n for n in ASSETS if "youtube" not in n]
            root = self._root(tmp, names)
            problems = vdl.verify(root, _history(names), repair=True)
            # C2/C3: the never-published target loses its button and
            # is reported as unpublished (no pending record here)
            # instead of as a button matching no asset.
            self.assertTrue(
                any("youtube/morphe" in item and "unpublished" in item for item in problems.items),
                problems.items,
            )

    def test_unmatched_newest_release_asset_is_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            names = ASSETS + ["mystery-app-arm64-v8a-unknown-v1.0.apk"]
            root = self._root(tmp, names)
            problems = vdl.verify(root, _history(names), repair=True)
            self.assertTrue(
                any("mystery-app" in item for item in problems.items), problems.items
            )

    def test_cross_matching_filter_is_reported(self):
        payload = {
            "id": "temp.crossmatch",
            "url": "https://github.com/almeki876/Morphe-AutoBuilds",
            "author": "almeki876",
            "name": "Prime Video (Android TV)",
            "preferredApkIndex": 0,
            "additionalSettings": json.dumps(
                {"apkFilterRegEx": r"^prime\-video\-android\-tv-.*-ajstrick81-.*\.apk$"}
            ),
            "overrideSource": None,
            "allowIdChange": True,
        }
        text = (
            "# Catalog\n\n## [ajstrick81](https://example.invalid/src)\n\n"
            f"### Prime Video (Android TV)\n\n<a href=\"{_encode_href(payload)}\">x</a>\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = self._root(tmp)
            problems = vdl.Problems()
            vdl._simulate_obtainium(text, _history(ASSETS), root, problems)
            self.assertTrue(
                any("also matches" in item for item in problems.items), problems.items
            )


if __name__ == "__main__":
    unittest.main()


class PendingTargetTests(unittest.TestCase):
    """C3: unpublished targets are pending with a deadline, never hidden."""

    def _pending(self, entries, today, registry=None):
        from datetime import date as _date

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "my-patch-config.json").write_text(
                json.dumps({"patch_list": entries}), encoding="utf-8"
            )
            problems = vdl.Problems()
            original = vdl.PENDING_TARGETS
            if registry is not None:
                vdl.PENDING_TARGETS = registry
            try:
                vdl._check_pending(root, [], problems, today=_date.fromisoformat(today))
            finally:
                vdl.PENDING_TARGETS = original
            return problems

    def test_registered_pending_within_deadline_is_not_a_problem(self):
        problems = self._pending(
            [{"app_name": "gmail", "source": "bearinmindcat"}], "2026-12-27"
        )
        self.assertEqual(problems.items, [])
        self.assertEqual(len(problems.pending), 1)
        self.assertIn("deadline 2027-01-02", problems.pending[0])
        self.assertIn("Pending", problems.render_markdown())

    def test_pending_past_deadline_escalates_to_problem(self):
        problems = self._pending(
            [{"app_name": "gmail", "source": "bearinmindcat"}], "2027-01-03"
        )
        self.assertEqual(problems.pending, [])
        self.assertTrue(any("pending-expired" in i for i in problems.items))

    def test_unregistered_unpublished_is_a_problem_immediately(self):
        problems = self._pending(
            [{"app_name": "newapp", "source": "newsrc"}], "2026-12-27"
        )
        self.assertTrue(any("unpublished" in i for i in problems.items))

    def test_skip_with_valid_review_after_is_pending_then_expires(self):
        entry = {
            "app_name": "minecraft", "source": "hajs110208",
            "skip_build": True, "skip_reason": "paid app",
            "review_after": "2027-01-26",
        }
        within = self._pending([entry], "2026-12-27")
        self.assertEqual(within.items, [])
        self.assertIn("paid app", within.pending[0])
        past = self._pending([entry], "2027-01-27")
        self.assertTrue(any("pending-expired" in i for i in past.items))

    def test_vt_withheld_pending_shows_reason(self):
        problems = self._pending(
            [{"app_name": "swift-backup", "source": "okish"}], "2026-12-27"
        )
        self.assertEqual(problems.items, [])
        self.assertIn("VirusTotal", problems.pending[0])
