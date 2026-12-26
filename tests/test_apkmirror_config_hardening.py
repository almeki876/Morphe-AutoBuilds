"""Hardening checks for hand-written APKMirror configs.

Background: two production failures were pure config typos that every
existing check let through --

* viber: ``release_prefix`` was ``"viber"`` while APKMirror titles the
  release ``rakuten-viber-messenger-...``, so the constructed release URL
  could never exist;
* netflix-ninja: ``name`` was ``"netflix-ninja"`` (the package codename)
  while APKMirror lists the app as ``netflix-android-tv``.

These tests add offline, heuristic validation on top of
``providers.validate_all_configs()`` / ``scripts.validate_repository``.
They cannot prove a slug matches the live listing (that needs the
network); they catch the *shapes* of the two failures above and broken
URL construction.  See ``ConfigHardeningScopeTests`` and the module
docstring in the report for what is intentionally out of scope.
"""

from __future__ import annotations

import json
import os
import re
import unittest
from pathlib import Path

from src import apkmirror, providers
from scripts import validate_repository

ROOT = Path(__file__).resolve().parents[1]
APPS = ROOT / "apps"

_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]*$")

# Generic category words that legitimately appear as the last package
# segment and as a trailing APKMirror name token (``brave-browser``,
# ``windscribe-vpn``, ``amazon-shopping``...).  A trailing name token
# equal to the package leaf is only suspicious when it is *not* one of
# these and is not attested as a standalone product name elsewhere.
GENERIC_LEAF_WORDS = {
    "android", "app", "bank", "beta", "book", "browser", "calendar",
    "camera", "chat", "clock", "cloud", "contacts", "drive", "editor",
    "excel", "files", "free", "gallery", "go", "hd", "home", "keyboard",
    "launcher", "lite", "mail", "manager", "maps", "messages", "mini",
    "mobile", "music", "news", "nightly", "notes", "office", "online",
    "pay", "photo", "photos", "player", "plus", "pro", "radio",
    "reader", "recorder", "scanner", "settings", "shop", "shopping",
    "store", "tv", "video", "vpn", "weather", "web", "word", "world",
}


def _tokens(value: str | None) -> list[str]:
    return [t for t in re.split(r"-", (value or "").casefold()) if t]


def _provider_names(app_name: str) -> dict[str, str]:
    """All configured ``name`` values for one app, keyed by provider."""
    names: dict[str, str] = {}
    if APPS.is_dir():
        for provider_dir in sorted(APPS.iterdir()):
            path = provider_dir / f"{app_name}.json"
            if provider_dir.is_dir() and path.is_file():
                try:
                    data = json.loads(path.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError):
                    continue
                if isinstance(data, dict) and data.get("name"):
                    names[provider_dir.name] = str(data["name"])
    return names


def slug_hygiene_errors(config: dict, context: str) -> list[str]:
    errors: list[str] = []
    for field in ("name", "org"):
        value = config.get(field)
        if value is None:
            continue
        if not isinstance(value, str) or not _SLUG_RE.fullmatch(value):
            errors.append(
                f"{context}: {field} {value!r} is not a lowercase APKMirror slug"
            )
        elif "--" in value or value.endswith("-"):
            errors.append(f"{context}: {field} {value!r} has a malformed hyphen run")
    prefix = config.get("release_prefix")
    if prefix is not None:
        if (
            not isinstance(prefix, str)
            or not prefix.strip()
            or prefix != prefix.casefold()
            or any(ch.isspace() for ch in prefix)
        ):
            errors.append(
                f"{context}: release_prefix {prefix!r} must be a non-empty "
                "lowercase slug without whitespace"
            )
    uploads_url = config.get("uploads_url")
    if uploads_url:
        match = re.search(r"[?&]appcategory=([^&]+)", str(uploads_url))
        if not match or match.group(1) != config.get("name"):
            errors.append(
                f"{context}: uploads_url appcategory must equal name "
                f"{config.get('name')!r}"
            )
    return errors


def prefix_errors(config: dict, context: str, other_names: dict[str, str]) -> list[str]:
    """Heuristics for a wrong ``release_prefix``.

    Error tier (zero false positives on the current tree, verified by
    ``AllApkMirrorConfigHardeningTests``):

    * the prefix shares no hyphen token with name, org or the app id --
      a completely unrelated word cannot reproduce the release slug;
    * the prefix is a single token that merely repeats ``name`` while
      another provider config carries a longer (>= 3 token) public
      title containing that token -- the viber failure shape: the
      one-word prefix adds nothing over the default, yet a longer
      official title exists in-repo, so the short prefix is almost
      certainly not the full release title.

    Warning tier (returned separately by ``prefix_warnings``): an
    explicit prefix equal to ``name`` is redundant -- the code defaults
    to ``name`` -- and deserves a human re-check against the listing.
    """
    prefix = config.get("release_prefix")
    if not prefix:
        return []
    errors: list[str] = []
    name = str(config.get("name") or "")
    known_tokens = (
        set(_tokens(name))
        | set(_tokens(str(config.get("org") or "")))
        | set(_tokens(context.rsplit("/", 1)[-1].removesuffix(".json")))
    )
    if not (set(_tokens(str(prefix))) & known_tokens):
        errors.append(
            f"{context}: release_prefix {prefix!r} shares no token with "
            f"name/org/app id and cannot reproduce the release slug"
        )
    if _tokens(str(prefix)) == _tokens(name) and len(_tokens(str(prefix))) == 1:
        token = _tokens(str(prefix))[0]
        longer = [
            other
            for other in other_names.values()
            if len(_tokens(other)) >= 3 and token in _tokens(other)
        ]
        if longer:
            errors.append(
                f"{context}: release_prefix {prefix!r} merely repeats name "
                f"while a longer public title exists in-repo ({longer[0]!r}); "
                "the APKMirror release title is probably longer than the prefix"
            )
    return errors


def prefix_warnings(config: dict, context: str) -> list[str]:
    prefix = config.get("release_prefix")
    if prefix and _tokens(str(prefix)) == _tokens(str(config.get("name") or "")):
        return [
            f"{context}: release_prefix {prefix!r} repeats name and adds no "
            "information over the default; re-check it against the live listing"
        ]
    return []


def codename_errors(config: dict, context: str, other_names: dict[str, str]) -> list[str]:
    """Detect a package codename leaking into the APKMirror slug.

    Netflix shape: ``name`` is ``netflix-ninja`` -- brand + package leaf
    (``com.netflix.ninja``) -- while the leaf is an internal codename,
    not the public product name.  A trailing name/prefix token equal to
    the package leaf is an error only when the leaf is not a generic
    category word and no other provider config attests the leaf as a
    standalone product name (``recorder``, ``word``...).
    """
    package = str(config.get("package") or "").casefold()
    leaf = package.rsplit(".", 1)[-1] if package else ""
    if not leaf or leaf in GENERIC_LEAF_WORDS:
        return []
    if any(str(other).casefold() == leaf for other in other_names.values()):
        return []
    errors: list[str] = []
    for field in ("name", "release_prefix"):
        tokens = _tokens(str(config.get(field) or ""))
        if leaf in tokens and tokens.index(leaf) > 0:
            errors.append(
                f"{context}: {field} {config.get(field)!r} ends in package "
                f"codename {leaf!r} (from {package}); APKMirror slugs use "
                "the public product name, not the package codename"
            )
    return errors


def config_errors(
    config: dict, context: str, other_names: dict[str, str]
) -> list[str]:
    return (
        slug_hygiene_errors(config, context)
        + prefix_errors(config, context, other_names)
        + codename_errors(config, context, other_names)
    )


class _RootCwd(unittest.TestCase):
    """providers/validate_repository use repo-relative paths."""

    def setUp(self) -> None:
        self._cwd = Path.cwd()
        os.chdir(ROOT)

    def tearDown(self) -> None:
        os.chdir(self._cwd)


class AllApkMirrorConfigHardeningTests(_RootCwd):
    def _all_configs(self):
        for path in sorted((APPS / "apkmirror").glob("*.json")):
            config = json.loads(path.read_text(encoding="utf-8"))
            others = {
                provider: name
                for provider, name in _provider_names(path.stem).items()
                if provider != "apkmirror"
            }
            yield path, config, others

    def test_no_config_trips_the_heuristics(self) -> None:
        failures: list[str] = []
        warnings: list[str] = []
        for path, config, others in self._all_configs():
            context = f"apps/apkmirror/{path.name}"
            failures.extend(config_errors(config, context, others))
            warnings.extend(prefix_warnings(config, context))
        for warning in warnings:  # warning tier: visible, not blocking
            print(f"WARNING: {warning}")
        self.assertEqual(failures, [])

    def test_url_builders_return_strings_for_addressable_configs(self) -> None:
        """Task (a): URL construction must not raise and must return a
        string whenever org+name address the app; without org it must
        return None (search fallback is the designed behaviour)."""
        for path, config, _ in self._all_configs():
            context = f"apps/apkmirror/{path.name}"
            org, name = config.get("org"), config.get("name")
            app_url = apkmirror._configured_app_url(config)
            uploads_url = apkmirror._configured_uploads_url(config)
            if org and name:
                self.assertEqual(
                    app_url, f"{apkmirror.BASE_URL}/apk/{org}/{name}/", context
                )
                self.assertIsInstance(uploads_url, str, context)
                self.assertTrue(
                    uploads_url.startswith(
                        f"{apkmirror.BASE_URL}/uploads/?appcategory="
                    ),
                    f"{context}: {uploads_url}",
                )
            else:
                self.assertIsNone(app_url, context)

    def test_pinned_versions_build_release_urls(self) -> None:
        """Task (a): every version-pinned config with org+name builds a
        well-formed release URL for its pinned version, without raising."""
        pinned = 0
        for path, config, _ in self._all_configs():
            version = str(config.get("version") or "").strip()
            if not version:
                continue
            pinned += 1
            context = f"apps/apkmirror/{path.name}"
            self.assertTrue(apkmirror._version_slug(version), context)
            if not (config.get("org") and config.get("name")):
                # No org slug: release URL is None by design; discovery
                # falls back to package search.
                self.assertIsNone(
                    apkmirror._configured_release_url(version, config), context
                )
                continue
            url = apkmirror._configured_release_url(version, config)
            self.assertIsInstance(url, str, context)
            self.assertTrue(
                url.startswith(
                    f"{apkmirror.BASE_URL}/apk/{config['org']}/{config['name']}/"
                ),
                f"{context}: {url}",
            )
            self.assertTrue(url.endswith("-release/"), f"{context}: {url}")
        self.assertGreater(pinned, 0)

    def test_existing_validators_still_pass(self) -> None:
        self.assertEqual(providers.validate_all_configs(), [])
        self.assertEqual(validate_repository.validate().errors, [])


class FixtureDetectionTests(unittest.TestCase):
    """The two historical failures, embedded as fixtures, must trip the
    heuristics; nearby correct configs must not."""

    VIBER_PREFIX_FIXTURE = {
        "name": "viber",
        "org": "viber-media-s-a-r-l",
        "package": "com.viber.voip",
        "release_prefix": "viber",  # pre-fix value; real title is longer
        "version": "",
    }
    NETFLIX_NAME_FIXTURE = {
        "name": "netflix-ninja",  # pre-fix value; listing is netflix-android-tv
        "org": "netflix-inc",
        "package": "com.netflix.ninja",
        "version": "",
    }

    def test_viber_prefix_fixture_is_flagged(self) -> None:
        errors = config_errors(
            self.VIBER_PREFIX_FIXTURE,
            "apps/apkmirror/viber.json",
            {"apkpure": "viber-safe-chats-and-calls"},
        )
        self.assertTrue(any("release_prefix" in e for e in errors), errors)

    def test_netflix_name_fixture_is_flagged(self) -> None:
        errors = config_errors(
            self.NETFLIX_NAME_FIXTURE,
            "apps/apkmirror/netflix-ninja.json",
            {"apkpure": "netflix-ninja", "uptodown": "netflix-inc-netflix"},
        )
        self.assertTrue(any("codename" in e for e in errors), errors)

    def test_unrelated_prefix_is_flagged(self) -> None:
        config = {
            "name": "example-player",
            "org": "example",
            "package": "com.example.player",
            "release_prefix": "zz-unrelated-thing",
        }
        errors = config_errors(config, "apps/apkmirror/example.json", {})
        self.assertTrue(any("shares no token" in e for e in errors), errors)

    def test_correct_configs_are_not_flagged(self) -> None:
        good = [
            (
                {"name": "lightroom", "org": "adobe",
                 "package": "com.adobe.lrmobile",
                 "release_prefix": "lightroom-photo-video-editor"},
                {"apkpure": "adobe-lightroom-photo-editor"},
            ),
            (
                {"name": "viber", "org": "viber-media-s-a-r-l",
                 "package": "com.viber.voip",
                 "release_prefix": "rakuten-viber-messenger"},
                {"apkpure": "viber-safe-chats-and-calls"},
            ),
            (
                {"name": "brave-browser", "org": "brave-software",
                 "package": "com.brave.browser"},
                {"apkpure": "brave-browser"},
            ),
            (
                {"name": "microsoft-word", "org": "microsoft-corporation",
                 "package": "com.microsoft.office.word"},
                {"apkpure": "word"},
            ),
            (
                {"name": "google-recorder", "org": "google-inc",
                 "package": "com.google.android.apps.recorder"},
                {"apkpure": "recorder"},
            ),
            (
                {"name": "youtube-music", "org": "google-inc",
                 "package": "com.google.android.apps.youtube.music"},
                {},
            ),
            (
                {"name": "amazon-shopping", "org": "amazon-mobile-llc",
                 "package": "com.amazon.mShop.android.shopping"},
                {"apkpure": "amazon-shopping"},
            ),
        ]
        for config, others in good:
            self.assertEqual(
                config_errors(config, "apps/apkmirror/x.json", others),
                [],
                config,
            )


class ConfigHardeningScopeTests(unittest.TestCase):
    """Pin the documented limits so nobody over-trusts these checks."""

    def test_heuristics_cannot_verify_live_listing(self) -> None:
        # A slug that is well-formed, token-related and codename-free but
        # simply not the live listing title passes every offline check.
        plausible_but_unverified = {
            "name": "viber",
            "org": "viber-media-s-a-r-l",
            "package": "com.viber.voip",
            "release_prefix": "viber-messenger",
        }
        self.assertEqual(
            config_errors(
                plausible_but_unverified,
                "apps/apkmirror/viber.json",
                {"apkpure": "viber-safe-chats-and-calls"},
            ),
            [],
        )


if __name__ == "__main__":
    unittest.main()
