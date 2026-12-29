import json
import tempfile
import unittest
from pathlib import Path

from scripts import verify_download_links as vdl
from scripts.generate_direct_download_md import render as render_direct
from scripts.generate_obtainium_md import (
    REQUIRED_SETTINGS,
    _encode_href,
    render_import_files,
)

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


def _entry_catalog(filt, **overrides):
    settings = {"apkFilterRegEx": filt, **REQUIRED_SETTINGS, **overrides}
    payload = {
        "id": "temp.sim",
        "url": "https://github.com/almeki876/Morphe-AutoBuilds",
        "author": "almeki876",
        "name": "YouTube (Morphe)",
        "preferredApkIndex": 0,
        "additionalSettings": json.dumps(settings),
        "overrideSource": None,
        "allowIdChange": True,
    }
    return (
        "# Catalog\n\n## [Morphe](https://example.invalid/morphe)\n\n"
        f"### YouTube (Morphe)\n\n<a href=\"{_encode_href(payload)}\">x</a>\n"
    )


def _release(tag, day, names, prerelease=False):
    return {
        "tag_name": tag,
        "draft": False,
        "prerelease": prerelease,
        "published_at": f"2026-12-{day:02d}T00:00:00Z",
        "assets": [
            {"name": n, "browser_download_url": f"https://example.invalid/{n}"}
            for n in names
        ],
    }


class SimulationTests(unittest.TestCase):
    """2026-12-29: simulation replays the client, not an asset pool.

    Deliberately broken registrations — the replaced-source filter
    from the real device, fallback off, drifted required settings,
    and a match older than the client's 100-release page — must
    each fail, while a healthy incremental registration passes.
    """

    YOUTUBE = "youtube-arm64-v8a-morphe-v21.04.223.apk"
    OTHER = "prime-video-android-tv-armeabi-v7a-ajstrick81-v6.24.7.apk"
    FILTER = r"^youtube-.*-morphe-.*\.apk$"

    def _simulate(self, catalog, releases):
        with tempfile.TemporaryDirectory() as tmp:
            root = VerifyDownloadLinksTests()._root(tmp)
            problems = vdl.Problems()
            vdl._simulate_obtainium(catalog, releases, root, problems)
            return problems.items

    def test_healthy_incremental_registration_passes_via_fallback(self):
        releases = [
            _release("newest", 20, [self.OTHER]),
            _release("older", 19, [self.YOUTUBE]),
        ]
        self.assertEqual(self._simulate(_entry_catalog(self.FILTER), releases), [])

    def test_replaced_source_filter_fails(self):
        releases = [
            _release("2026.12.28.2315", 28, [self.YOUTUBE]),
            _release(
                "2026.11.18.2134",
                18,
                ["youtube-arm64-v8a-hoo-dles-v20.51.39.apk"],
            ),
        ]
        items = self._simulate(
            _entry_catalog(r"^youtube-.*-hoo\-dles-.*\.apk$"), releases
        )
        self.assertTrue(any("matches no configured target" in i for i in items), items)

    def test_fallback_off_fails_when_app_absent_from_newest(self):
        releases = [
            _release("newest", 20, [self.OTHER]),
            _release("older", 19, [self.YOUTUBE]),
        ]
        items = self._simulate(
            _entry_catalog(self.FILTER, fallbackToOlderReleases=False), releases
        )
        self.assertTrue(any("[settings]" in i for i in items), items)
        self.assertTrue(any("matches no asset" in i for i in items), items)

    def test_settings_drift_fails_even_when_filter_matches(self):
        releases = [_release("newest", 20, [self.YOUTUBE])]
        items = self._simulate(
            _entry_catalog(self.FILTER, versionDetection="standard"), releases
        )
        self.assertTrue(
            any("[settings]" in i and "versionDetection" in i for i in items), items
        )

    def test_match_older_than_client_window_fails(self):
        releases = [
            _release(f"r{index}", 28, [self.OTHER])
            for index in range(vdl.CLIENT_RELEASE_WINDOW)
        ]
        # Distinct, descending dates inside the plausible window.
        for index, release in enumerate(releases):
            release["published_at"] = f"2026-12-28T{23 - index // 60:02d}:{59 - index % 60:02d}:00Z"
        releases.append(_release("ancient", 1, [self.YOUTUBE]))
        items = self._simulate(_entry_catalog(self.FILTER), releases)
        self.assertTrue(any("matches no asset" in i for i in items), items)

    def test_sparse_old_release_inside_client_window_passes(self):
        # Newest asset is >370 days older than the newest release but
        # inside the client's 100-release page: the client finds it,
        # so the simulation must not condemn it (judicial audit
        # 2026-12-29).
        releases = [
            _release("newest", 28, [self.OTHER]),
            {
                "tag_name": "ancient-but-in-page",
                "draft": False,
                "prerelease": False,
                "published_at": "2025-01-01T00:00:00Z",
                "assets": [
                    {
                        "name": self.YOUTUBE,
                        "browser_download_url": "https://example.invalid/x",
                    }
                ],
            },
        ]
        self.assertEqual(self._simulate(_entry_catalog(self.FILTER), releases), [])

    def test_verify_e2e_rejects_tampered_committed_catalog(self):
        # Production path: a committed catalog with drifted settings
        # must fail verify() (as drift), never pass silently.
        with tempfile.TemporaryDirectory() as tmp:
            root = VerifyDownloadLinksTests()._root(tmp)
            catalog = root / "Morphe-AutoBuilds-Obtainium.md"
            text = catalog.read_text(encoding="utf-8")
            tampered = text.replace(
                "fallbackToOlderReleases%5C%22%3Atrue",
                "fallbackToOlderReleases%5C%22%3Afalse",
            )
            self.assertNotEqual(tampered, text)
            catalog.write_text(tampered, encoding="utf-8")
            problems = vdl.verify(root, _history(ASSETS), repair=False)
            self.assertTrue(problems.items, "tampered catalog passed verify()")

    def test_integer_one_is_not_true_for_required_settings(self):
        releases = [_release("newest", 20, [self.YOUTUBE])]
        items = self._simulate(
            _entry_catalog(self.FILTER, fallbackToOlderReleases=1), releases
        )
        self.assertTrue(
            any("[settings]" in i and "fallbackToOlderReleases" in i for i in items),
            items,
        )

    def test_prerelease_only_match_uses_entry_setting(self):
        releases = [_release("pre", 20, [self.YOUTUBE], prerelease=True)]
        self.assertEqual(self._simulate(_entry_catalog(self.FILTER), releases), [])
        items = self._simulate(
            _entry_catalog(self.FILTER, includePrereleases=False), releases
        )
        self.assertTrue(any("matches no asset" in i for i in items), items)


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
