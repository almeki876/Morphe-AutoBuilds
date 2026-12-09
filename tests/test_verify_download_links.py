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
        files = render_import_files(
            _seed_catalog(),
            config_path=root / "my-patch-config.json",
            source_root=root / "sources",
        )
        for relative, content in files.items():
            path = root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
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
            self.assertTrue(
                any("YouTube" in item and "matches no asset" in item for item in problems.items),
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
