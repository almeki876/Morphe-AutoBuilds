from __future__ import annotations

import unittest
from unittest import mock

from src import github


CONFIG = {
    "user": "AdguardTeam",
    "repo": "AdguardForAndroid",
    "tag": "latest",
    "include_prereleases": False,
    "asset_pattern": "adguard-{version}.apk",
    "package": "com.adguard.android",
    "version": "",
}


def _release(tag: str, *asset_names: str) -> dict:
    return {
        "tag_name": tag,
        "assets": [
            {
                "name": name,
                "browser_download_url": (
                    f"https://github.com/AdguardTeam/AdguardForAndroid"
                    f"/releases/download/{tag}/{name}"
                ),
            }
            for name in asset_names
        ],
    }


LATEST = _release("v4.16.1", "adguard-4.16.1.apk", "adguard-tv-4.16.1.apk")
OLDER = _release("v4.15.2", "adguard-4.15.2.apk", "adguard-tv-4.15.2.apk")


def _fake_detect(user: str, repo: str, tag: str, include_prereleases: bool = True):
    if tag == "latest":
        return LATEST
    if tag == "v4.15.2":
        return OLDER
    raise ValueError(f"no release {tag}")


class GetLatestVersionTest(unittest.TestCase):
    def test_strips_leading_v_from_tag(self) -> None:
        with mock.patch.object(
            github.utils, "detect_github_release", side_effect=_fake_detect
        ):
            self.assertEqual(github.get_latest_version("adguard", CONFIG), "4.16.1")


class GetDownloadLinkTest(unittest.TestCase):
    def test_latest_version_matches_in_resolved_release(self) -> None:
        with mock.patch.object(
            github.utils, "detect_github_release", side_effect=_fake_detect
        ) as detect:
            link = github.get_download_link("4.16.1", "adguard", CONFIG)
        self.assertTrue(link.endswith("/v4.16.1/adguard-4.16.1.apk"))
        # No historical lookup is needed when the resolved release matches.
        self.assertEqual([call.args[2] for call in detect.call_args_list], ["latest"])

    def test_tv_asset_is_not_matched(self) -> None:
        tv_only = _release("v4.16.1", "adguard-tv-4.16.1.apk")
        with mock.patch.object(
            github.utils,
            "detect_github_release",
            side_effect=lambda u, r, t, include_prereleases=True: tv_only
            if t == "latest"
            else (_ for _ in ()).throw(ValueError("no release")),
        ):
            self.assertIsNone(github.get_download_link("4.16.1", "adguard", CONFIG))

    def test_older_version_resolves_its_own_release(self) -> None:
        # Regression: a floating "latest" tag used to make every non-latest
        # request fail, because assets were only ever matched against the
        # newest release.
        with mock.patch.object(
            github.utils, "detect_github_release", side_effect=_fake_detect
        ) as detect:
            link = github.get_download_link("4.15.2", "adguard", CONFIG)
        self.assertTrue(link.endswith("/v4.15.2/adguard-4.15.2.apk"))
        tried_tags = [call.args[2] for call in detect.call_args_list]
        self.assertEqual(tried_tags[0], "latest")
        self.assertIn("v4.15.2", tried_tags)

    def test_unknown_version_returns_none(self) -> None:
        with mock.patch.object(
            github.utils, "detect_github_release", side_effect=_fake_detect
        ):
            self.assertIsNone(github.get_download_link("3.0.0", "adguard", CONFIG))

    def test_wildcard_pattern_keeps_legacy_behaviour(self) -> None:
        config = {**CONFIG, "asset_pattern": "nova-*.apk"}
        nova_latest = _release("v9.0", "nova-9.0.apk", "nova-9.0.TV.apk")
        with mock.patch.object(
            github.utils,
            "detect_github_release",
            side_effect=lambda u, r, t, include_prereleases=True: nova_latest,
        ) as detect:
            link = github.get_download_link("8.0", "nova", config)
        # The wildcard asset cannot be version-checked by name; the resolved
        # release's asset is returned and the manifest gate validates it.
        self.assertTrue(link.endswith("/v9.0/nova-9.0.apk"))
        self.assertEqual(len(detect.call_args_list), 1)


if __name__ == "__main__":
    unittest.main()
