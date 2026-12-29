import json
import re
import tempfile
import unittest
import urllib.parse
from pathlib import Path

from scripts.generate_obtainium_md import (
    REQUIRED_SETTINGS,
    _encode_href,
    _entry_filter,
    _with_filter,
    _with_required_settings,
    _without_virustotal_scan,
    apk_filter,
    detect_migrations,
    parse_catalog,
    render,
    render_import_files,
)

ROOT = Path(__file__).resolve().parents[1]


def _filters(text: str) -> dict[str, str]:
    result = {}
    for name, href in re.findall(r'### (.+)\n\n<a href="([^"]+)"', text):
        raw = urllib.parse.parse_qs(urllib.parse.urlparse(href).query)["r"][0]
        payload = json.loads(raw[len("obtainium://app/") :])
        result[name] = json.loads(payload["additionalSettings"])["apkFilterRegEx"]
    return result


class ApkFilterTests(unittest.TestCase):
    def test_escapes_segments(self):
        self.assertEqual(
            apk_filter("prime-video-android-tv", "ajstrick81-clone", ["prime-video-android-tv"]),
            r"^prime\-video\-android\-tv-.*-ajstrick81\-clone-.*\.apk$",
        )

    def test_source_prefix_lookahead(self):
        """A base source's filter must not swallow its clone's assets."""
        apps = ["prime-video-android-tv"]
        sources = ["ajstrick81", "ajstrick81-clone"]
        self.assertEqual(
            apk_filter("prime-video-android-tv", "ajstrick81", apps, sources),
            r"^prime\-video\-android\-tv-.*-ajstrick81-(?!clone-).*\.apk$",
        )
        self.assertEqual(
            apk_filter("prime-video-android-tv", "ajstrick81-clone", apps, sources),
            r"^prime\-video\-android\-tv-.*-ajstrick81\-clone-.*\.apk$",
        )

    def test_prefix_lookahead(self):
        apps = ["youtube", "youtube-music"]
        self.assertEqual(
            apk_filter("youtube", "morphe", apps),
            r"^youtube-(?!music-).*-morphe-.*\.apk$",
        )
        self.assertEqual(
            apk_filter("youtube-music", "morphe", apps),
            r"^youtube\-music-.*-morphe-.*\.apk$",
        )
        brave_apps = ["brave", "brave-beta", "brave-nightly"]
        self.assertEqual(
            apk_filter("brave", "dh6k", brave_apps),
            r"^brave-(?!beta-|nightly-).*-dh6k-.*\.apk$",
        )


class CatalogRenderTests(unittest.TestCase):
    def test_current_catalog_is_stable(self):
        """Regenerating the committed catalog must be a no-op."""
        text = (ROOT / "Morphe-AutoBuilds-Obtainium.md").read_text(encoding="utf-8")
        self.assertEqual(
            render(text, config_path=ROOT / "my-patch-config.json", source_root=ROOT / "sources"),
            text,
        )

    def test_new_combined_target_gains_one_button_not_two(self):
        """A newly added combined target must not also gain a separate
        button for its covered extra source (Mi Fitness, 2026-12-26)."""
        text = (ROOT / "Morphe-AutoBuilds-Obtainium.md").read_text(encoding="utf-8")
        stripped = re.sub(
            r"### Mi Fitness \(callMeBeyonder \+ d3vv3\)\n\n<a href=\"[^\"]+\">.*?</a>\n",
            "",
            text,
            flags=re.DOTALL,
        )
        rendered = render(
            stripped,
            config_path=ROOT / "my-patch-config.json",
            source_root=ROOT / "sources",
        )
        self.assertEqual(rendered.count("### Mi Fitness"), 1)
        self.assertIn("### Mi Fitness (callMeBeyonder + d3vv3)", rendered)
        self.assertNotIn("### Mi Fitness (d3vv3)", rendered)

    def test_clone_button_follows_base_button(self):
        text = (ROOT / "Morphe-AutoBuilds-Obtainium.md").read_text(encoding="utf-8")
        _header, sections = parse_catalog(text)
        ajstrick = next(s for s in sections if "ajstrick81" in s["url"])
        names = [entry["name"] for entry in ajstrick["entries"]]
        base = names.index("Prime Video (Android TV)")
        self.assertEqual(names[base + 1], "Prime Video (Android TV) (Clone)")
        self.assertEqual(
            _filters(text)["Prime Video (Android TV) (Clone)"],
            r"^prime\-video\-android\-tv-.*-ajstrick81\-clone-.*\.apk$",
        )

    def test_missing_target_gains_a_button_and_stale_one_is_dropped(self):
        existing = (ROOT / "Morphe-AutoBuilds-Obtainium.md").read_text(encoding="utf-8")
        header, sections = parse_catalog(existing)
        dh6k = next(s for s in sections if "dh6k" in s["url"])
        brave = next(e for e in dh6k["entries"] if e["name"] == "Brave")
        text = header + f"## [{dh6k['label'] }]({dh6k['url']})\n\n"
        text += (
            f"### Brave\n\n<a href=\"{brave['href']}\">"
            '<img src="x" alt="Get it on Obtainium" width="180"></a>\n\n'
        )
        with tempfile.TemporaryDirectory() as tmp:
            config_path = Path(tmp) / "config.json"
            config_path.write_text(
                json.dumps(
                    {
                        "patch_list": [
                            {"app_name": "brave", "source": "dh6k"},
                            {"app_name": "brave-beta", "source": "dh6k"},
                        ]
                    }
                ),
                encoding="utf-8",
            )
            rendered = render(text, config_path=config_path, source_root=ROOT / "sources", published_targets={("brave", "dh6k"), ("brave-beta", "dh6k")})
        filters = _filters(rendered)
        self.assertEqual(filters["Brave Beta"], r"^brave\-beta-.*-dh6k-.*\.apk$")
        self.assertNotIn("Brave Nightly", filters)

    def test_misplaced_entry_moves_to_its_sources_section(self):
        text = (ROOT / "Morphe-AutoBuilds-Obtainium.md").read_text(encoding="utf-8")
        _header, sections = parse_catalog(text)
        rookie = next(s for s in sections if "RookieEnough" in s["url"])
        self.assertNotIn("Amazon Shopping", [e["name"] for e in rookie["entries"]])
        rushiranpise = next(s for s in sections if "rushiforai" in s["url"])
        self.assertIn("Amazon Shopping", [e["name"] for e in rushiranpise["entries"]])


class ImportFileTests(unittest.TestCase):
    def _files(self):
        text = (ROOT / "Morphe-AutoBuilds-Obtainium.md").read_text(encoding="utf-8")
        return text, render_import_files(
            text, config_path=ROOT / "my-patch-config.json", source_root=ROOT / "sources"
        )

    def test_import_payloads_are_the_button_payloads(self):
        text, files = self._files()
        _header, sections = parse_catalog(text)
        button_payloads = [e["payload"] for s in sections for e in s["entries"]]
        imported = json.loads(files["obtainium-apps.json"])["apps"]
        self.assertEqual(imported, button_payloads)
        ids = [p["id"] for p in imported]
        self.assertEqual(len(ids), len(set(ids)), "import ids must be unique")

    def test_import_generation_is_deterministic(self):
        _text, first = self._files()
        _text2, second = self._files()
        self.assertEqual(first, second)

    def test_subsets_partition_the_full_import(self):
        _text, files = self._files()
        full = json.loads(files["obtainium-apps.json"])["apps"]
        subset_ids = []
        for name, content in files.items():
            if name.startswith("obtainium/"):
                subset_ids.extend(p["id"] for p in json.loads(content)["apps"])
        self.assertEqual(sorted(subset_ids), sorted(p["id"] for p in full))
        jason = json.loads(files["obtainium/obtainium-apps-jason.json"])["apps"]
        self.assertEqual([p["name"] for p in jason], ["Gboard (Jason + Adobo + Morning-Entree)"])

    def test_new_button_requires_a_template(self):
        with tempfile.TemporaryDirectory() as tmp:
            config_path = Path(tmp) / "config.json"
            config_path.write_text(
                json.dumps({"patch_list": [{"app_name": "brave", "source": "dh6k"}]}),
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                render("# empty\n", config_path=config_path, source_root=ROOT / "sources", published_targets={("brave", "dh6k")})


def _settings(payload: dict) -> dict:
    return json.loads(payload["additionalSettings"])


class VirusTotalScanTests(unittest.TestCase):
    """Client-side VT scanning must stay off (ObtainX failureInvalid).

    The pipeline VirusTotal-gates the original APK server-side; a
    client-side rescan is fail-safe and blocks patched APKs carrying
    a generic PUP detection, so every generated entry forces
    ``enableVirusTotalScan`` to ``false``.
    """

    def _catalog_text(self) -> str:
        return (ROOT / "Morphe-AutoBuilds-Obtainium.md").read_text(encoding="utf-8")

    def test_all_committed_entries_disable_virustotal_scan(self):
        _header, sections = parse_catalog(self._catalog_text())
        payloads = [e["payload"] for s in sections for e in s["entries"]]
        payloads += json.loads(
            (ROOT / "obtainium-apps.json").read_text(encoding="utf-8")
        )["apps"]
        for subset in sorted((ROOT / "obtainium").glob("*.json")):
            payloads += json.loads(subset.read_text(encoding="utf-8"))["apps"]
        self.assertTrue(payloads)
        for payload in payloads:
            self.assertIs(
                _settings(payload)["enableVirusTotalScan"],
                False,
                payload["name"],
            )

    def test_regeneration_forces_scan_off_and_keeps_other_settings(self):
        # Flip every button back to scan-on, the way the catalog was
        # before the fix; regeneration must turn it off everywhere
        # without touching any other setting byte.
        _header, sections = parse_catalog(self._catalog_text())
        originals = {e["payload"]["name"]: e["payload"] for s in sections for e in s["entries"]}
        flipped = self._catalog_text().replace(
            "enableVirusTotalScan%5C%22%3Afalse", "enableVirusTotalScan%5C%22%3Atrue"
        ).replace(
            "enableVirusTotalScan%5C%22:false", "enableVirusTotalScan%5C%22:true"
        ).replace(
            "enableVirusTotalScan%5C%22%3A%20false",
            "enableVirusTotalScan%5C%22%3A%20true",
        )
        self.assertNotEqual(flipped, self._catalog_text())
        files = render_import_files(
            flipped, config_path=ROOT / "my-patch-config.json", source_root=ROOT / "sources"
        )
        for payload in json.loads(files["obtainium-apps.json"])["apps"]:
            self.assertIs(_settings(payload)["enableVirusTotalScan"], False, payload["name"])
            self.assertEqual(
                payload["additionalSettings"],
                originals[payload["name"]]["additionalSettings"],
                payload["name"],
            )

    def test_new_button_inherits_scan_off_from_scan_on_template(self):
        _header, sections = parse_catalog(self._catalog_text())
        dh6k = next(s for s in sections if "dh6k" in s["url"])
        brave = next(e for e in dh6k["entries"] if e["name"] == "Brave")
        template = json.loads(json.dumps(brave["payload"]))
        template["additionalSettings"] = template["additionalSettings"].replace(
            '"enableVirusTotalScan":false', '"enableVirusTotalScan":true'
        )
        self.assertIs(_settings(template)["enableVirusTotalScan"], True)
        text = (
            f"## [{dh6k['label'] }]({dh6k['url']})\n\n"
            f"### Brave\n\n<a href=\"{_encode_href(template)}\">"
            '<img src="x" alt="Get it on Obtainium" width="180"></a>\n\n'
        )
        with tempfile.TemporaryDirectory() as tmp:
            config_path = Path(tmp) / "config.json"
            config_path.write_text(
                json.dumps(
                    {
                        "patch_list": [
                            {"app_name": "brave", "source": "dh6k"},
                            {"app_name": "brave-beta", "source": "dh6k"},
                        ]
                    }
                ),
                encoding="utf-8",
            )
            rendered = render(text, config_path=config_path, source_root=ROOT / "sources", published_targets={("brave", "dh6k"), ("brave-beta", "dh6k")})
        _header, rendered_sections = parse_catalog(rendered)
        payloads = {e["name"]: e["payload"] for s in rendered_sections for e in s["entries"]}
        self.assertEqual(sorted(payloads), ["Brave", "Brave Beta"])
        for name, payload in payloads.items():
            self.assertIs(_settings(payload)["enableVirusTotalScan"], False, name)

    def test_missing_setting_is_added_off_and_false_is_byte_stable(self):
        missing = {"additionalSettings": '{"apkFilterRegEx":"^x$"}'}
        added = _without_virustotal_scan(missing)
        self.assertIs(_settings(added)["enableVirusTotalScan"], False)
        self.assertEqual(_settings(added)["apkFilterRegEx"], "^x$")
        spaced = {
            "additionalSettings": '{"enableVirusTotalScan": true, "apkFilterRegEx": "^x$"}'
        }
        self.assertEqual(
            _without_virustotal_scan(spaced)["additionalSettings"],
            '{"enableVirusTotalScan": false, "apkFilterRegEx": "^x$"}',
        )
        already_off = {"additionalSettings": '{"enableVirusTotalScan":false}'}
        self.assertIs(_without_virustotal_scan(already_off), already_off)

    def test_youtube_morphe_filters_match_real_assets_without_cross_matching(self):
        # Real asset names from release 2026.12.11.2233; the filters
        # were never the failure -- the client-side VT scan was.
        apps = {
            p["name"]: p
            for p in json.loads((ROOT / "obtainium-apps.json").read_text(encoding="utf-8"))[
                "apps"
            ]
        }
        youtube = _settings(apps["YouTube (Morphe)"])["apkFilterRegEx"]
        music = _settings(apps["YouTube Music (Morphe)"])["apkFilterRegEx"]
        youtube_asset = "youtube-arm64-v8a-morphe-v21.23.492.apk"
        music_asset = "youtube-music-arm64-v8a-morphe-v9.15.51.apk"
        self.assertRegex(youtube_asset, youtube)
        self.assertNotRegex(music_asset, youtube)
        self.assertRegex(music_asset, music)
        self.assertNotRegex(youtube_asset, music)

    def test_regeneration_is_idempotent_and_matches_committed_files(self):
        files = render_import_files(
            self._catalog_text(),
            config_path=ROOT / "my-patch-config.json",
            source_root=ROOT / "sources",
        )
        again = render_import_files(
            files["Morphe-AutoBuilds-Obtainium.md"],
            config_path=ROOT / "my-patch-config.json",
            source_root=ROOT / "sources",
        )
        self.assertEqual(files, again)
        for relative, content in files.items():
            self.assertEqual(
                (ROOT / relative).read_text(encoding="utf-8"), content, relative
            )


class PublishedGateTests(unittest.TestCase):
    """C2: only targets with a published APK get a registration button."""

    def _config(self, tmp):
        config_path = Path(tmp) / "config.json"
        config_path.write_text(
            json.dumps(
                {
                    "patch_list": [
                        {"app_name": "brave", "source": "dh6k"},
                        {"app_name": "brave-beta", "source": "dh6k"},
                    ]
                }
            ),
            encoding="utf-8",
        )
        return config_path

    def _seed(self):
        text = (ROOT / "Morphe-AutoBuilds-Obtainium.md").read_text(encoding="utf-8")
        _header, sections = parse_catalog(text)
        dh6k = next(s for s in sections if "dh6k" in s["url"])
        brave = next(e for e in dh6k["entries"] if e["name"] == "Brave")
        return (
            f"## [{dh6k['label'] }]({dh6k['url']})\n\n"
            f"### Brave\n\n<a href=\"{brave['href']}\">"
            '<img src="x" alt="Get it on Obtainium" width="180"></a>\n\n'
        )

    def test_unpublished_target_gets_no_button_and_existing_is_dropped(self):
        with tempfile.TemporaryDirectory() as tmp:
            rendered = render(
                self._seed(),
                config_path=self._config(tmp),
                source_root=ROOT / "sources",
                published_targets={("brave-beta", "dh6k")},
            )
        filters = _filters(rendered)
        self.assertIn("Brave Beta", filters)
        self.assertNotIn("Brave", filters)

    def test_button_is_added_automatically_after_first_publication(self):
        with tempfile.TemporaryDirectory() as tmp:
            config_path = self._config(tmp)
            before = render(
                self._seed(), config_path=config_path,
                source_root=ROOT / "sources",
                published_targets={("brave", "dh6k")},
            )
            self.assertNotIn("Brave Beta", _filters(before))
            after = render(
                before, config_path=config_path,
                source_root=ROOT / "sources",
                published_targets={("brave", "dh6k"), ("brave-beta", "dh6k")},
            )
        self.assertIn("Brave Beta", _filters(after))

    def test_missing_published_catalog_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                render(
                    self._seed(), config_path=self._config(tmp),
                    source_root=ROOT / "sources",
                )


class RequiredSettingsTests(unittest.TestCase):
    """2026-12-29: required settings are forced, not just preserved.

    A template button whose fallback/prerelease/pseudo-version
    settings drifted used to propagate that drift to every new
    button and survive regeneration on existing ones; on a device
    with incremental releases that is a registration that can never
    see an update.
    """

    def test_broken_settings_are_repaired(self):
        broken = {
            "additionalSettings": json.dumps(
                {
                    "apkFilterRegEx": r"^github-.*-amfakh-.*\.apk$",
                    "includePrereleases": False,
                    "fallbackToOlderReleases": False,
                    "sortMethodChoice": "version",
                    "versionDetection": "standard",
                    "autoApkFilterByArch": False,
                    "enableVirusTotalScan": True,
                }
            )
        }
        fixed = _settings(_with_required_settings(broken))
        for key, required in REQUIRED_SETTINGS.items():
            self.assertEqual(fixed[key], required, key)
        self.assertEqual(fixed["apkFilterRegEx"], r"^github-.*-amfakh-.*\.apk$")

    def test_missing_settings_are_added_and_correct_is_byte_stable(self):
        missing = {"additionalSettings": '{"apkFilterRegEx":"^x$"}'}
        fixed = _settings(_with_required_settings(missing))
        for key, required in REQUIRED_SETTINGS.items():
            self.assertEqual(fixed[key], required, key)
        correct = {
            "additionalSettings": json.dumps(
                {"apkFilterRegEx": "^x$", **REQUIRED_SETTINGS}
            )
        }
        self.assertIs(_with_required_settings(correct), correct)

    def test_missing_additional_settings_does_not_crash(self):
        payload: dict = {}
        self.assertEqual(_entry_filter(payload), "")
        fixed = _with_required_settings(_with_filter(payload, "^x$"))
        settings = _settings(fixed)
        self.assertEqual(settings["apkFilterRegEx"], "^x$")
        for key, required in REQUIRED_SETTINGS.items():
            self.assertEqual(settings[key], required, key)

    def test_all_committed_entries_carry_required_settings(self):
        text = (ROOT / "Morphe-AutoBuilds-Obtainium.md").read_text(encoding="utf-8")
        _header, sections = parse_catalog(text)
        payloads = [e["payload"] for s in sections for e in s["entries"]]
        payloads += json.loads(
            (ROOT / "obtainium-apps.json").read_text(encoding="utf-8")
        )["apps"]
        self.assertTrue(payloads)
        for payload in payloads:
            settings = _settings(payload)
            for key, required in REQUIRED_SETTINGS.items():
                self.assertEqual(settings.get(key), required, (payload["name"], key))


def _release(tag, when, names, draft=False):
    return {
        "tag_name": tag,
        "draft": draft,
        "prerelease": False,
        "published_at": when,
        "assets": [
            {"name": name, "browser_download_url": f"https://example.invalid/{name}"}
            for name in names
        ],
    }


class MigrationTests(unittest.TestCase):
    """Source replacements must reach existing registrations as data."""

    HISTORY = [
        _release(
            "2026.12.28.2315",
            "2026-12-28T15:01:48Z",
            [
                "github-arm64-v8a-amfakh-v1.289.1.apk",
                "wps-office-arm64-v8a-gindoki19-v26.12.1.apk",
            ],
        ),
        _release(
            "2026.11.18.2134",
            "2026-11-18T12:59:06Z",
            [
                "github-arm64-v8a-hoo-dles-v1.271.1.apk",
                "wps-office-arm64-v8a-hoo-dles-v18.24.apk",
            ],
        ),
        _release(
            "draft",
            "2026-12-29T00:00:00Z",
            ["github-arm64-v8a-ghost-v9.apk"],
            draft=True,
        ),
    ]
    TARGETS = [("github", "amfakh"), ("wps-office", "gindoki19")]

    def test_detects_replaced_sources_from_history(self):
        records = detect_migrations(self.HISTORY, self.TARGETS)
        self.assertEqual(
            [(r["app"], r["oldSource"], r["lastSeenReleaseTag"]) for r in records],
            [
                ("github", "hoo-dles", "2026.11.18.2134"),
                ("wps-office", "hoo-dles", "2026.11.18.2134"),
            ],
        )

    def test_migration_table_and_json_are_generated_and_persist(self):
        text = (ROOT / "Morphe-AutoBuilds-Obtainium.md").read_text(encoding="utf-8")
        with tempfile.TemporaryDirectory() as tmp:
            config_path = Path(tmp) / "my-patch-config.json"
            config_path.write_text(
                json.dumps(
                    {
                        "patch_list": [
                            {"app_name": app, "source": source}
                            for app, source in self.TARGETS
                        ]
                    }
                ),
                encoding="utf-8",
            )
            files = render_import_files(
                text,
                config_path=config_path,
                source_root=ROOT / "sources",
                published_targets=set(self.TARGETS),
                releases=self.HISTORY,
            )
            catalog = files["Morphe-AutoBuilds-Obtainium.md"]
            self.assertIn("Needs attention", catalog)
            self.assertIn("hoo-dles (2026.11.18.2134)", catalog)
            self.assertIn(r"`^github-.*-amfakh-.*\.apk$`", catalog)
            self.assertIn(r"`^wps\-office-.*-gindoki19-.*\.apk$`", catalog)
            document = json.loads(files["obtainium-migrations.json"])
            by_app = {r["app"]: r for r in document["migrations"]}
            self.assertEqual(
                by_app["github"]["oldFilter"], r"^github-.*-hoo\-dles-.*\.apk$"
            )
            self.assertEqual(
                by_app["wps-office"]["replacements"][0]["source"], "gindoki19"
            )
            # Persistence: with the records on disk and no history
            # supplied, regeneration keeps the guidance (idempotent).
            (Path(tmp) / "obtainium-migrations.json").write_text(
                files["obtainium-migrations.json"], encoding="utf-8"
            )
            again = render_import_files(
                catalog,
                config_path=config_path,
                source_root=ROOT / "sources",
                published_targets=set(self.TARGETS),
            )
            self.assertEqual(again["Morphe-AutoBuilds-Obtainium.md"], catalog)
            self.assertEqual(
                again["obtainium-migrations.json"], files["obtainium-migrations.json"]
            )

    def test_revived_source_is_not_a_migration(self):
        # Stored record for a pair that is current again must vanish
        # from table and JSON instead of advising a self-replacement.
        text = (ROOT / "Morphe-AutoBuilds-Obtainium.md").read_text(encoding="utf-8")
        with tempfile.TemporaryDirectory() as tmp:
            config_path = Path(tmp) / "my-patch-config.json"
            config_path.write_text(
                json.dumps(
                    {
                        "patch_list": [
                            {"app_name": app, "source": source}
                            for app, source in self.TARGETS
                        ]
                    }
                ),
                encoding="utf-8",
            )
            files = render_import_files(
                text,
                config_path=config_path,
                source_root=ROOT / "sources",
                published_targets=set(self.TARGETS),
                migrations=[
                    {
                        "app": "github",
                        "oldSource": "amfakh",
                        "lastSeenReleaseTag": "2026.12.28.2315",
                        "lastSeenAt": "2026-12-28T15:01:48Z",
                    }
                ],
            )
            self.assertEqual(json.loads(files["obtainium-migrations.json"])["migrations"], [])
            self.assertNotIn("amfakh (2026.12.28.2315)", files["Morphe-AutoBuilds-Obtainium.md"])

    def test_committed_migrations_cover_the_real_device_case(self):
        document = json.loads(
            (ROOT / "obtainium-migrations.json").read_text(encoding="utf-8")
        )
        records = {
            (r["app"], r["oldSource"]): r for r in document["migrations"]
        }
        github = records[("github", "hoo-dles")]
        self.assertEqual(github["lastSeenReleaseTag"], "2026.11.18.2134")
        self.assertEqual(github["replacements"][0]["source"], "amfakh")
        wps = records[("wps-office", "hoo-dles")]
        self.assertEqual(wps["replacements"][0]["source"], "gindoki19")
        # No record may claim a current pair is a migration.
        from scripts.generate_direct_download_md import configured_target_order

        current = {
            (a.casefold(), s.casefold())
            for a, s in configured_target_order(ROOT / "my-patch-config.json")
        }
        for record in document["migrations"]:
            self.assertNotIn(
                (record["app"].casefold(), record["oldSource"].casefold()), current
            )


if __name__ == "__main__":
    unittest.main()
