"""Dynamic version resolution: no hardcoded versionName/versionCode pins.

Target versions come from the patch bundle's supported-versions metadata;
versionCodes are resolved at runtime from live provider listings through
src.play_version_resolver, cached per (package, versionName) with the
winning source recorded, and never silently replaced by a literal.
"""

from __future__ import annotations

import json
import logging
import types
import unittest
from pathlib import Path
from unittest import mock

from src import google_play_metadata, play_version_resolver, providers
from src.versioning import VersionCandidate, discovered_version_code


def _fake_provider(code: str | None, host_group: str | None = None):
    module = types.SimpleNamespace()
    calls: list[str] = []

    def resolve(package, candidates):
        calls.append(package)
        if code is None:
            return [VersionCandidate(name=candidates[0].name)]
        return [VersionCandidate(name=candidates[0].name, code=code)]

    module.resolve_candidate_identities = resolve
    module.calls = calls
    if host_group:
        module.IDENTITY_HOST_GROUP = host_group
    return module


class ConfigPinAuditTests(unittest.TestCase):
    def test_no_hardcoded_version_pins_except_justified(self) -> None:
        """Every app config is pin-free except the documented exception.

        apps/apkmirror/gboard.json keeps its variant-specific versionName:
        APKMirror lists several variants (incl. the lite build) under one
        package and the patch bundle metadata cannot disambiguate the
        arm64 variant, so no reliable dynamic source exists for it.
        """
        justified = {Path("apps/apkmirror/gboard.json")}
        offenders = []
        for path in sorted(Path("apps").rglob("*.json")):
            data = json.loads(path.read_text(encoding="utf-8"))
            if str(data.get("version") or "").strip():
                if path not in justified:
                    offenders.append(f"{path}: version pin")
            if str(data.get("version_code") or "").strip():
                offenders.append(f"{path}: version_code pin")
            if data.get("fallback_versions"):
                offenders.append(f"{path}: fallback_versions pin")
        self.assertEqual(offenders, [])

    def test_migrated_configs_load_and_have_no_pin(self) -> None:
        from src.versioning import pinned_candidate

        for app, provider in [
            ("discord", "apkpure"),
            ("windscribe-vpn", "apkpure"),
            ("windscribe-vpn", "apkmirror"),
            ("crunchyroll", "apkmirror"),
            ("twitch-android-tv", "apkmirror"),
        ]:
            config = providers.load_config(app, provider)
            self.assertIsNotNone(config, f"{app}/{provider}")
            self.assertIsNone(pinned_candidate(config or {}), f"{app}/{provider}")


class ResolveVersionCodeTests(unittest.TestCase):
    def setUp(self) -> None:
        play_version_resolver.clear_resolution_cache()
        self.addCleanup(play_version_resolver.clear_resolution_cache)

    def _walk(self, modules, priority):
        return (
            mock.patch.object(providers, "IDENTITY_MODULES", modules),
            mock.patch.object(
                providers, "IDENTITY_RESOLUTION_PRIORITY", priority
            ),
            mock.patch(
                "src.google_play_metadata.resolve_candidate_identities",
                side_effect=lambda package, cands: list(cands),
            ),
        )

    def test_resolves_from_first_answering_source_and_records_it(self) -> None:
        fake = _fake_provider("424242", "fake.example")
        patches = self._walk({"fake": fake}, ("fake",))
        for patcher in patches:
            patcher.start()
        try:
            code = play_version_resolver.resolve_version_code(
                "com.example.app", "9.9", context="test leg"
            )
        finally:
            for patcher in reversed(patches):
                patcher.stop()
        self.assertEqual(code, "424242")
        self.assertEqual(
            play_version_resolver.resolution_source("com.example.app", "9.9"),
            "fake",
        )
        # The code also lands in the discovered-code table for other legs.
        self.assertEqual(
            discovered_version_code("com.example.app", "9.9"), "424242"
        )

    def test_cache_hit_avoids_requery(self) -> None:
        fake = _fake_provider("777", "fake.example")
        patches = self._walk({"fake": fake}, ("fake",))
        for patcher in patches:
            patcher.start()
        try:
            first = play_version_resolver.resolve_version_code(
                "com.example.cache", "1.0", context="test leg"
            )
            second = play_version_resolver.resolve_version_code(
                "com.example.cache", "1.0", context="test leg"
            )
        finally:
            for patcher in reversed(patches):
                patcher.stop()
        self.assertEqual(first, second)
        self.assertEqual(len(fake.calls), 1)

    def test_priority_first_source_wins(self) -> None:
        high = _fake_provider("111", "high.example")
        low = _fake_provider("222", "low.example")
        patches = self._walk(
            {"high": high, "low": low}, ("high", "low")
        )
        for patcher in patches:
            patcher.start()
        try:
            code = play_version_resolver.resolve_version_code(
                "com.example.prio", "2.0", context="test leg"
            )
        finally:
            for patcher in reversed(patches):
                patcher.stop()
        self.assertEqual(code, "111")
        self.assertEqual(
            play_version_resolver.resolution_source("com.example.prio", "2.0"),
            "high",
        )

    def test_disagreement_between_sources_is_logged(self) -> None:
        high = _fake_provider("111", "high.example")
        low = _fake_provider("222", "low.example")
        patches = self._walk(
            {"high": high, "low": low}, ("high", "low")
        )
        for patcher in patches:
            patcher.start()
        try:
            with self.assertLogs(level="WARNING") as logs:
                code = play_version_resolver.resolve_version_code(
                    "com.example.split", "3.0", context="test leg"
                )
        finally:
            for patcher in reversed(patches):
                patcher.stop()
        self.assertEqual(code, "111")
        joined = "\n".join(logs.output)
        self.assertIn("disagreement", joined)
        self.assertIn("111", joined)
        self.assertIn("222", joined)

    def test_unresolved_raises_with_per_source_ledger(self) -> None:
        empty = _fake_provider(None, "empty.example")
        patches = self._walk({"empty": empty}, ("empty",))
        for patcher in patches:
            patcher.start()
        try:
            with self.assertRaises(
                play_version_resolver.VersionCodeResolutionError
            ) as caught:
                play_version_resolver.resolve_version_code(
                    "com.example.missing", "4.0", context="history leg"
                )
        finally:
            for patcher in reversed(patches):
                patcher.stop()
        message = str(caught.exception)
        self.assertIn("history leg", message)
        self.assertIn("empty: no-code", message)


class PlayMetadataParsingTests(unittest.TestCase):
    def test_gplaydl_details_fixture_maps_name_and_code(self) -> None:
        details = types.SimpleNamespace(
            package="com.example.play",
            version_string="7.7.7",
            version_code=70707,
        )
        identity = google_play_metadata._identity(details, "com.example.play")
        self.assertIsNotNone(identity)
        assert identity is not None
        self.assertEqual(identity.name, "7.7.7")
        self.assertEqual(identity.code, "70707")

    def test_gplaydl_details_for_other_package_rejected(self) -> None:
        details = types.SimpleNamespace(
            package="com.example.other",
            version_string="7.7.7",
            version_code=70707,
        )
        self.assertIsNone(
            google_play_metadata._identity(details, "com.example.play")
        )


class ApkpureLegResolutionTests(unittest.TestCase):
    def test_history_lookup_resolves_code_dynamically(self) -> None:
        from src import apkpure

        captured: dict = {}

        def fake_history(candidate, app_name, config):
            captured["candidate"] = candidate
            return "https://d.apkpure.net/b/example.apk"

        config = {"name": "example", "package": "com.example.leg", "version": ""}
        with (
            mock.patch.object(
                apkpure, "_history_download_for_candidate", fake_history
            ),
            mock.patch.object(
                apkpure.play_version_resolver,
                "resolve_version_code",
                return_value="60606",
            ) as resolve,
        ):
            link = apkpure.get_download_link_for_candidate(
                VersionCandidate(name="6.0"), "example", config
            )
        self.assertEqual(link, "https://d.apkpure.net/b/example.apk")
        self.assertEqual(captured["candidate"].code, "60606")
        resolve.assert_called_once()

    def test_history_lookup_without_resolvable_code_logs_reason(self) -> None:
        from src import apkpure

        config = {"name": "example", "package": "com.example.leg", "version": ""}
        with (
            mock.patch.object(
                apkpure, "_history_download_for_candidate", return_value=None
            ),
            mock.patch.object(apkpure, "_direct_download_for_candidate", return_value=None),
            mock.patch.object(apkpure, "_html_download_link", return_value=None),
            mock.patch.object(
                apkpure.play_version_resolver,
                "resolve_version_code",
                side_effect=play_version_resolver.VersionCodeResolutionError(
                    "ledger: no source answered"
                ),
            ),
        ):
            with self.assertLogs(level="WARNING") as logs:
                link = apkpure.get_download_link_for_candidate(
                    VersionCandidate(name="6.0"), "example", config
                )
        self.assertIsNone(link)
        self.assertIn("history route is unavailable", "\n".join(logs.output))


if __name__ == "__main__":
    unittest.main()
